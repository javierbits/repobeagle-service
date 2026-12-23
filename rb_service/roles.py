"""Independently scheduled service roles with explicit mode gating."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import time
from collections import Counter
from pathlib import Path
from typing import Any

from . import admission, cfdeploy, curated, discovery, modes as mode_flags
from .db import State
from .health import components as health_components
from .health import env_verifier as health_env_verifier
from .health import measure
from .live import LIVE_PROJECT, push_live
from .pipeline import write_pipeline
from .providers import Budget, HuggingFaceAdapter, adapter_for
from .providers.base import RepoRef
from .publish import Publisher
from .scheduler import spec_id
from .sources import revision


def role_discovery(
    state: State,
    *,
    adapter: Any | None = None,
    now: float | None = None,
    max_pages: int = 3,
    catalog_pages: int = 0,
    curated_folder: str | Path | None = None,
    curated_commit: str | None = None,
    curated_lookup=None,
    reconcile_limit: int | None = None,
) -> dict[str, Any]:
    """Observe curated sources, recent model listings and the full catalog.  Never enqueues."""
    now = now if now is not None else time.time()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    result: dict[str, Any] = {}
    if curated_folder is not None and curated_commit:
        result["curated_import"] = curated.import_if_changed(
            state,
            curated_folder,
            source_commit=curated_commit,
            now=now_iso,
        )
    if state.curated_members():
        result["curated_reconcile"] = curated.reconcile_curated(
            state,
            lookup=curated_lookup,
            limit=reconcile_limit,
            now=now_iso,
        )
    if adapter is not None:
        result["recent"] = discovery.run_sweep(
            state,
            adapter,
            adapter.provider,
            now=now,
            max_pages=max_pages,
            initial_window_seconds=86400,
        )
        if catalog_pages > 0:
            result["catalog"] = discovery.run_sweep(
                state,
                adapter,
                adapter.provider,
                stream="catalog",
                now=now,
                max_pages=catalog_pages,
            )
    return result


def role_admission(
    state: State,
    *,
    spec: str | None = None,
    action: str | None = None,
    resolver=None,
    config: admission.AdmissionConfig | None = None,
    modes: dict[str, bool] | None = None,
    now: float | None = None,
    limit: int = 100,
    dry_run: bool | None = None,
) -> dict[str, Any]:
    modes = mode_flags.effective_modes(modes or {})
    if dry_run is None:
        dry_run = modes["admission_dry_run"] or not modes["admission_enabled"]
    now = now if now is not None else time.time()
    spec = spec or state.spec
    if not action:
        raise ValueError("admission requires a configured action")
    counts: Counter[str] = Counter()
    enqueued = 0
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    events = discovery.candidates_to_events(
        state,
        limit=limit,
        spec=spec,
        action=action,
        now=now_iso,
    )
    effective_config = config or admission.AdmissionConfig()
    pending_jobs = int(
        state.conn.execute("SELECT COUNT(*) FROM queue WHERE failure IS NULL").fetchone()[0]
    )
    curated_reserved = min(
        max(0, effective_config.curated_reserve_slots),
        max(0, effective_config.max_queue_jobs // 4),
    )
    withdrawn_errors = {
        "inaccessible",
        "gated",
        "private",
        "disabled",
        "not_found",
        "withdrawn",
    }
    for event in events:
        before = None
        expected = 0
        expected_visibility = None
        expected_absent = False
        if resolver is not None and not dry_run:
            priority, _ = admission.compute_priority(event, effective_config, now)
            if priority >= effective_config.reserve_priority:
                capacity_blocked = (
                    pending_jobs >= effective_config.max_queue_jobs + effective_config.reserve_slots
                )
            else:
                capacity_blocked = pending_jobs >= effective_config.max_queue_jobs or (
                    priority < effective_config.priority_curated
                    and pending_jobs >= max(0, effective_config.max_queue_jobs - curated_reserved)
                )
            if capacity_blocked:
                counts["defer"] += 1
                candidate_id = event.get("candidate_id")
                if candidate_id:
                    until = time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ",
                        time.gmtime(now + effective_config.defer_seconds),
                    )
                    state.mark_candidate_state(candidate_id, "deferred", deferred_until=until)
                continue
        if resolver is not None:
            if not dry_run:
                before = state.repository(event["repo"])
                expected = int(before["head_generation"] or 0) if before is not None else 0
                expected_visibility = before["visibility"] if before is not None else None
                expected_absent = before is None
            try:
                info = resolver(event["repo"])
            except Exception:
                info = {"error": "lookup_failed"}
            if isinstance(info, str):
                info = {"sha": info}
            if not isinstance(info, dict):
                info = {"error": "invalid_lookup"}
            error = info.get("error")
            sha = info.get("sha")
            if error or not sha:
                if isinstance(error, str) and error in withdrawn_errors:
                    visibility = (
                        error if error in ("private", "gated", "disabled") else "unavailable"
                    )
                    if not dry_run:
                        applied = state.set_visibility(
                            event["repo"],
                            visibility,
                            source="admission",
                            observed_at=now_iso,
                            expected_generation=expected,
                            expected_visibility=expected_visibility,
                            expected_absent=expected_absent,
                        )
                        if not applied:
                            event["resolution_conflict"] = True
                            event["authoritative"] = True
                    if not event.get("resolution_conflict"):
                        event["visibility"] = visibility
                        event["authoritative"] = True
                else:
                    # Transient lookup failure: retry later, do not consume.
                    event["lookup_failed"] = True
                    event["authoritative"] = True
            else:
                try:
                    sha = revision(str(sha))
                except ValueError:
                    event["lookup_failed"] = True
                    event["authoritative"] = True
                else:
                    visibility = str(info.get("visibility") or "public")
                    if not dry_run:
                        # Authoritative resolution advances provenance and
                        # revokes prior-head approvals before admission. The
                        # expected generation/visibility fences a slow resolver
                        # against concurrent head or visibility changes.
                        observed = state.record_observation(
                            event["repo"],
                            sha,
                            source="admission",
                            observed_at=now_iso,
                            visibility=visibility,
                            expected_generation=expected,
                            expected_visibility=expected_visibility,
                            expected_absent=expected_absent,
                        )
                        if not observed.get("applied", True):
                            event["resolution_conflict"] = True
                            event["authoritative"] = True
                    event["sha"] = sha
                    event["visibility"] = visibility
                    event["authoritative"] = True
        else:
            # Recent listings are not authoritative heads until resolved.
            event["authoritative"] = bool(event.get("curated"))
        decision = admission.admit(state, event, config, now=now, dry_run=dry_run)
        counts[decision["decision"]] += 1
        if decision.get("enqueued"):
            enqueued += 1
            pending_jobs += 1
        candidate_id = event.get("candidate_id")
        if not dry_run and candidate_id:
            if decision["decision"] == "defer":
                state.mark_candidate_state(
                    candidate_id, "deferred", deferred_until=decision["earliest_eligible"]
                )
            elif decision["decision"] == "hold" and decision["reason"] in (
                "authoritative_head_required",
                "authoritative_lookup_failed",
                "authoritative_resolution_conflict",
            ):
                until = time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ",
                    time.gmtime(now + (config or admission.AdmissionConfig()).defer_seconds),
                )
                state.mark_candidate_state(candidate_id, "deferred", deferred_until=until)
            else:
                state.mark_candidate_state(candidate_id, "processed")
    return {
        "processed": len(events),
        "dry_run": dry_run,
        "enqueued": enqueued,
        "decisions": dict(sorted(counts.items())),
    }


def role_worker(
    state: State,
    *,
    modes: dict[str, bool],
    out_dir: str | Path,
    spec: dict[str, Any] | None = None,
    process_fn=None,
    workers: int = 1,
    limit: int | None = 1,
    timeout: int = 180,
    log=None,
) -> dict[str, Any]:
    if not mode_flags.role_enabled("worker", modes):
        return {"skipped": "scan_disabled"}
    if spec is None:
        raise ValueError("worker requires an isolated scan specification")
    from .isolation import validate_spec

    validate_spec(spec)
    if process_fn is None:
        from .poller import process_queue as process_fn
    return process_fn(
        state,
        out_dir=str(out_dir),
        workers=workers,
        limit=limit,
        timeout=timeout,
        spec=spec,
        log=log,
    )


def role_staging(
    state: State,
    *,
    modes: dict[str, bool],
    vault: str | Path,
    out: str | Path,
    full: bool = False,
    promote_key: str | Path | None = None,
    promote_pub: str | Path | None = None,
    promote_limit: int = 100,
    expiry_days: int = 30,
    raw_dir: str | Path | None = None,
) -> dict[str, Any]:
    if not mode_flags.role_enabled("staging", modes):
        return {"skipped": "publish_disabled"}
    vault = Path(vault)
    vault.mkdir(parents=True, exist_ok=True, mode=0o700)
    publisher = Publisher(vault / "publisher.sqlite3", out)
    try:
        synced = publisher.sync(state)
        promoted: dict[str, Any] = {"promoted": 0, "failed_count": 0}
        freshness = None
        if (
            promote_key
            and promote_pub
            and Path(promote_key).is_file()
            and Path(promote_pub).is_file()
        ):
            from .release import CosignSigner

            signer = CosignSigner(promote_key, promote_pub)
            moment = time.time()
            issued = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))
            expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment + 7 * 86400))
            authority = os.environ.get("RB_RELEASE_AUTHORITY") or "repobeagle-vps"
            doc = {
                "schema": "catalog-manifest",
                "schema_version": 1,
                "generation": int(moment),
                "issued_at": issued,
                "expires_at": expires,
                "authority": authority,
                "signed_manifest": True,
            }
            data = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
            digest = hashlib.sha256(data).hexdigest()
            bundle = signer.sign(data)
            if not signer.verify(data, bundle):
                raise ValueError("catalog manifest signing verification failed")
            publisher._write(f"manifests/{digest}.json", data)
            publisher._write(f"manifests/{digest}.sigstore.json", bundle)
            freshness = {
                "as_of": issued,
                "expires_at": expires,
                "signed_manifest": f"manifests/{digest}.json",
                "authority": authority,
            }
        if modes.get("promote_enabled") and promote_key and promote_pub:
            from .promote import promote_current

            promoted = promote_current(
                state,
                publisher,
                raw_dir or Path(state.path).parent / "raw",
                promote_key,
                promote_pub,
                expiry_days=expiry_days,
                limit=promote_limit,
            )
        rendered = publisher.render(full=full, freshness=freshness)
        pipeline = write_pipeline(state, out)
        return {
            "synced": synced,
            "rendered": rendered,
            "pipeline": pipeline["counts"],
            "signed": bool(promoted.get("promoted")),
            "catalog_signed": bool(freshness),
            "promoted": bool(promoted.get("promoted")),
            "promotion": promoted,
        }
    finally:
        publisher.db.close()


def role_deploy(
    *,
    modes: dict[str, bool],
    out: str | Path,
    account_id: str,
    project: str,
    token_file: str | Path,
    branch: str = "main",
    state_file: str | Path | None = None,
    force: bool = False,
    request=None,
) -> dict[str, Any]:
    if not mode_flags.role_enabled("deploy", modes):
        return {"skipped": "deploy_disabled"}
    token = cfdeploy.read_token_file(token_file)
    kwargs: dict[str, Any] = {
        "token": token,
        "account_id": account_id,
        "project": project,
        "branch": branch,
        "state_file": state_file,
        "force": force,
    }
    if request is not None:
        kwargs["request"] = request
    return cfdeploy.deploy_pages(out, **kwargs)


def role_live(
    state,
    *,
    modes: dict[str, bool],
    out: str | Path,
    token_file: str | Path,
    account_id: str,
    project: str = LIVE_PROJECT,
    state_file: str | Path | None = None,
    force: bool = False,
    request=None,
    now: float | None = None,
    log=None,
) -> dict[str, Any]:
    if not mode_flags.role_enabled("live", modes):
        return {"skipped": "live_disabled"}
    return push_live(
        state,
        out=out,
        token_file=token_file,
        account_id=account_id,
        project=project,
        state_file=state_file,
        force=force,
        request=request,
        now=now,
        log=log,
    )


def role_health(
    state: State,
    *,
    spec: str,
    max_age: int,
    now: str | None = None,
    root: str | Path | None = None,
    observer_db: str | Path | None = None,
    image: str | None = None,
    require_signed: bool = False,
    verifier: Any = None,
    expected_authority: str | None = None,
    metrics_db: str | Path | None = None,
    alert_db: str | Path | None = None,
    alert_state: str | Path | None = None,
    alert_config: Any = None,
    goal_queue_age: int = 900,
    disk_reserve_gib: int = 32,
) -> dict[str, Any]:
    """Run component checks, record metrics/alerts and refresh the heartbeat."""
    from datetime import datetime, UTC
    import sqlite3
    from . import alerts as alerts_mod, metrics as metrics_mod
    from .publish import atomic, encode

    started = time.time()
    now_iso = now or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    root_path = Path(root).resolve() if root is not None else None
    if verifier is None:
        verifier = health_env_verifier()
    if expected_authority is None:
        expected_authority = __import__("os").environ.get("RB_RELEASE_AUTHORITY") or None
    status = health_components(
        state.conn,
        spec,
        root=root_path,
        observer_db=observer_db,
        now=now_iso,
        max_age=max_age,
        goal_queue_age=goal_queue_age,
        disk_reserve_gib=disk_reserve_gib,
        image=image,
        alert_state=alert_state,
        require_signed=require_signed,
        verifier=verifier,
        expected_authority=expected_authority,
    )
    now_epoch = time.mktime(time.strptime(now_iso, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    try:
        from .db import parse_ts

        now_epoch = parse_ts(now_iso).timestamp()
    except Exception:
        pass
    found = alerts_mod.evaluate_alerts(status, alert_config, now=now_epoch)
    alert_summary = None
    if alert_db is not None:
        manager = alerts_mod.AlertManager(
            alert_db,
            state_path=alert_state
            if isinstance(alert_state, (str, Path))
            else (root_path / "alerts.json" if root_path is not None else None),
        )
        sink = None
        webhook = os.environ.get("RB_ALERT_WEBHOOK_URL")
        webhook_file = os.environ.get("RB_ALERT_WEBHOOK_URL_FILE")
        if not webhook and webhook_file and Path(webhook_file).is_file():
            webhook = Path(webhook_file).read_text(encoding="utf-8").strip()
        if webhook:
            sink = alerts_mod.webhook_sink(webhook)
        try:
            alert_summary = manager.process(found, now=now_epoch, config=alert_config, sink=sink)
        finally:
            manager.close()
        status["components"]["alerts"] = {
            "ok": alert_summary.get("delivery_failures", 0) == 0,
            "status": "active" if alert_summary.get("sink_enabled") else "disabled",
            "active_alerts": len(alert_summary.get("active", [])),
            "promote_blocked": alert_summary.get("promote_blocked"),
            "delivery_failures": alert_summary.get("delivery_failures"),
            "updated": now_iso,
        }
        if alert_summary.get("delivery_failures", 0):
            status["reasons"] = sorted(set(status.get("reasons", [])) | {"alert_delivery_failed"})
        else:
            status["reasons"] = [
                reason
                for reason in status.get("reasons", [])
                if reason
                not in ("alert_delivery_failed", "delivery_failed", "alert_state_unreadable")
            ]
        components_ok = all(
            not (isinstance(component, dict) and component.get("ok") is False)
            for component in status.get("components", {}).values()
        )
        status["ok"] = bool(components_ok and not status["reasons"])
        status["ready"] = status["ok"]
    status["active_alerts"] = len(found)
    if alert_summary is not None:
        status["alert_summary"] = alert_summary
    if metrics_db is not None:
        conn = sqlite3.connect(str(metrics_db))
        try:
            metrics_mod.record_pass(
                conn,
                {
                    "role": "health",
                    "started_at": now_iso,
                    "ended_at": now_iso,
                    "wall_seconds": max(0.0, time.time() - started),
                    "failure_class": None if status.get("ok") else "unhealthy",
                    "notes": {
                        "reasons": status.get("reasons", []),
                        "alerts": len(found),
                    },
                },
            )
        finally:
            conn.close()
    if root_path is not None:
        heartbeat_doc = {
            "ok": bool(status.get("ok")),
            "live": True,
            "reasons": status.get("reasons", []),
            "spec": spec,
            "updated": now_epoch,
            "components": status.get("components", {}),
        }
        atomic(root_path / "heartbeat.json", encode(heartbeat_doc))
    return status


def provider_resolver(repo: str) -> dict[str, Any]:
    """Resolve an authoritative provider head with one bounded request."""
    ref = RepoRef.from_key(repo)
    adapter = adapter_for(ref)
    budget = Budget(
        max_pages=1, max_requests=1, max_total_bytes=2 * 1024 * 1024, deadline_seconds=10
    )
    try:
        result = adapter.resolve_head(ref, budget)
    except Exception:
        return {"error": "lookup_failed"}
    if not result.ok:
        return {
            "error": result.error_class or "lookup_failed",
            "visibility": result.visibility,
        }
    return {"sha": result.sha, "visibility": result.visibility}


def _spec_action(spec_path: Path) -> str | None:
    if not spec_path.is_file():
        return None
    try:
        doc = json.loads(spec_path.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    if isinstance(doc.get("action"), str) and doc["action"]:
        return doc["action"]
    args = doc.get("args")
    if isinstance(args, list):
        for index, item in enumerate(args):
            if item == "--action" and index + 1 < len(args):
                return str(args[index + 1])
            if isinstance(item, str) and item.startswith("--action="):
                return item.split("=", 1)[1]
    return None


def run_role(role: str, root: str | Path, *, mode_file: str | Path | None = None, **kwargs):
    root = Path(root).resolve()
    modes = mode_flags.load_modes(mode_file)
    db_path = root / "state.sqlite3"
    spec_path = root / "spec.json"
    spec_id_value = spec_id(spec_path) if spec_path.is_file() else "legacy"
    # All roles share a writer fence with backup/upgrade (exclusive writer.lock).
    lock_handle = open(root / "writer.lock", "a+")
    try:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError as exc:
        lock_handle.close()
        raise RuntimeError("writer lock is held; maintenance in progress") from exc
    state = None
    try:
        state = State(db_path, spec_id_value)
        if role == "discovery":
            adapter = kwargs.pop("adapter", None)
            if adapter is None:
                adapter = HuggingFaceAdapter()
            folder = kwargs.pop("curated_folder", None)
            commit = kwargs.pop("curated_commit", None)
            if folder is None:
                candidate = root / "tools"
                if (candidate / "index-repos.txt").is_file():
                    folder = candidate
            if folder is not None and not commit:
                commit = os.environ.get("RB_CURATED_COMMIT")
                if not commit:
                    marker = root / "curated.commit"
                    if marker.is_file():
                        commit = marker.read_text(encoding="utf-8").strip()
            return role_discovery(
                state,
                adapter=adapter,
                curated_folder=folder,
                curated_commit=commit,
                **kwargs,
            )
        if role == "admission":
            action = (
                kwargs.pop("action", None)
                or __import__("os").environ.get("RB_ADMISSION_ACTION")
                or _spec_action(spec_path)
            )
            resolver = kwargs.pop("resolver", None) or provider_resolver
            return role_admission(
                state,
                spec=kwargs.pop("spec", None) or spec_id_value,
                action=action,
                resolver=resolver,
                modes=modes,
                **kwargs,
            )
        if role == "worker":
            if not spec_path.is_file():
                raise ValueError("worker requires spec.json for isolated scanning")
            try:
                spec_doc = json.loads(spec_path.read_bytes())
            except ValueError as exc:
                raise ValueError("worker spec.json is invalid") from exc
            if not isinstance(spec_doc, dict):
                raise ValueError("worker spec.json must be an object")
            return role_worker(
                state,
                modes=modes,
                out_dir=kwargs.pop("out_dir", root / "raw"),
                spec=spec_doc,
                **kwargs,
            )
        if role == "staging":
            return role_staging(
                state,
                modes=modes,
                vault=kwargs.pop("vault", root / "vault"),
                out=kwargs.pop("out", root / "site"),
                promote_key=kwargs.pop("promote_key", None) or os.environ.get("RB_EVIDENCE_KEY"),
                promote_pub=kwargs.pop("promote_pub", None) or os.environ.get("RB_EVIDENCE_PUB"),
                promote_limit=int(
                    kwargs.pop("promote_limit", None) or os.environ.get("RB_PROMOTE_LIMIT") or 100
                ),
                expiry_days=int(
                    kwargs.pop("expiry_days", None)
                    or os.environ.get("RB_EVIDENCE_EXPIRY_DAYS")
                    or 30
                ),
                raw_dir=kwargs.pop("raw_dir", root / "raw"),
                **kwargs,
            )
        if role == "deploy":
            return role_deploy(
                modes=modes,
                out=kwargs.pop("out", root / "site"),
                account_id=kwargs.pop("account_id"),
                project=kwargs.pop("project"),
                token_file=kwargs.pop("token_file"),
                branch=kwargs.pop("branch", "main"),
                state_file=kwargs.pop("state_file", None) or root / "cloudflare-deploy.json",
                force=kwargs.pop("force", False),
                **kwargs,
            )
        if role == "live":
            return role_live(
                state,
                modes=modes,
                out=kwargs.pop("out", root / "live-site"),
                token_file=kwargs.pop("token_file"),
                account_id=kwargs.pop("account_id"),
                project=kwargs.pop("project", LIVE_PROJECT),
                state_file=kwargs.pop("state_file", None) or root / "live-state.json",
                force=kwargs.pop("force", False),
                **kwargs,
            )
        if role == "health":
            spec_doc = json.loads(spec_path.read_bytes()) if spec_path.is_file() else {}
            image = spec_doc.get("image") if isinstance(spec_doc, dict) else None
            return role_health(
                state,
                spec=spec_id_value,
                max_age=int(kwargs.pop("max_age", 1500)),
                root=kwargs.pop("root", root),
                observer_db=kwargs.pop(
                    "observer_db",
                    __import__("os").environ.get("RB_OBSERVER_DB"),
                ),
                image=kwargs.pop("image", image),
                require_signed=kwargs.pop(
                    "require_signed",
                    __import__("os").environ.get("RB_REQUIRE_SIGNED") == "1",
                ),
                metrics_db=kwargs.pop("metrics_db", root / "metrics.sqlite3"),
                alert_db=kwargs.pop("alert_db", root / "alerts.sqlite3"),
                alert_state=kwargs.pop("alert_state", root / "alerts.json"),
                **kwargs,
            )
        raise ValueError("unknown role")
    finally:
        if state is not None:
            state.close()
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        finally:
            lock_handle.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "role",
        choices=["discovery", "admission", "worker", "staging", "deploy", "live", "health"],
    )
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--mode-file", type=Path)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--max-pages", type=int, default=3)
    parser.add_argument("--catalog-pages", type=int, default=0)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--max-age", type=int, default=1500)
    parser.add_argument("--curated-folder", type=Path)
    parser.add_argument("--curated-commit")
    parser.add_argument("--action")
    parser.add_argument("--max-queue-jobs", type=int)
    parser.add_argument("--max-provider-share", type=float)
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--account-id")
    parser.add_argument("--project")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--signing-key", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--promote-limit", type=int)
    parser.add_argument("--expiry-days", type=int)
    parser.add_argument("--deploy-state", type=Path)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    kwargs: dict[str, Any] = {}
    if args.signing_key:
        kwargs["promote_key"] = args.signing_key
    if args.public_key:
        kwargs["promote_pub"] = args.public_key
    if args.promote_limit is not None:
        kwargs["promote_limit"] = args.promote_limit
    if args.expiry_days is not None:
        kwargs["expiry_days"] = args.expiry_days
    if args.role == "discovery":
        if args.catalog_pages < 0:
            parser.error("--catalog-pages must not be negative")
        kwargs.update(
            max_pages=args.max_pages,
            catalog_pages=args.catalog_pages,
            curated_folder=args.curated_folder,
            curated_commit=args.curated_commit,
        )
    elif args.role == "admission":
        kwargs["limit"] = args.limit or 100
        if args.action:
            kwargs["action"] = args.action
        config_kwargs: dict[str, Any] = {}
        if args.max_queue_jobs is not None:
            if args.max_queue_jobs < 1:
                parser.error("--max-queue-jobs must be positive")
            config_kwargs["max_queue_jobs"] = args.max_queue_jobs
        if args.max_provider_share is not None:
            if not 0 < args.max_provider_share <= 1:
                parser.error("--max-provider-share must be in (0, 1]")
            config_kwargs["max_provider_share"] = args.max_provider_share
        if config_kwargs:
            kwargs["config"] = admission.AdmissionConfig(**config_kwargs)
    elif args.role == "worker":
        if args.workers < 1:
            parser.error("--workers must be positive")
        kwargs["limit"] = args.limit or 1
        kwargs["workers"] = args.workers
    elif args.role == "staging":
        kwargs["full"] = args.full
    elif args.role == "deploy":
        if not args.account_id or not args.project or args.token_file is None:
            parser.error("deploy requires --account-id, --project and --token-file")
        kwargs.update(
            account_id=args.account_id,
            project=args.project,
            branch=args.branch,
            token_file=args.token_file,
            state_file=args.deploy_state,
            force=args.force,
        )
    elif args.role == "live":
        if not args.account_id or not args.project or args.token_file is None:
            parser.error("live requires --account-id, --project and --token-file")
        kwargs.update(
            account_id=args.account_id,
            project=args.project,
            token_file=args.token_file,
            state_file=args.deploy_state,
            force=args.force,
        )
    elif args.role == "health":
        kwargs["max_age"] = args.max_age
    result = run_role(args.role, args.root, mode_file=args.mode_file, **kwargs)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
