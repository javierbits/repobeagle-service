"""Read-only pilot health signals and aggregated component readiness."""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

from .db import parse_ts, utcnow
from .scheduler import spec_id

GIB = 1024**3


def measure(db, spec, max_age, now=None):
    now = now or utcnow()

    def age(when):
        return (
            max(0, int((parse_ts(now) - parse_ts(when)).total_seconds()))
            if when
            else None
        )

    def scalar(sql, *args):
        return db.execute(sql, args).fetchone()[0]

    def metadata(key):
        return scalar("SELECT max(value) FROM meta WHERE key=?", key)

    queued, failed, expired, oldest = db.execute(
        """
        SELECT count(*) FILTER(WHERE failure IS NULL),
            count(*) FILTER(WHERE failure IS NOT NULL),
            count(*) FILTER(WHERE lease IS NOT NULL AND expires<=?),
            min(enqueued_at) FILTER(WHERE failure IS NULL)
        FROM queue WHERE spec=?""",
        (now, spec),
    ).fetchone()
    latest = scalar("SELECT max(scanned_at) FROM scans WHERE spec=?", spec)
    reconcile = metadata("last_reconcile:" + spec)
    poll = metadata("last_poll:" + spec)
    checks = [t for t in (reconcile, poll) if t]
    seconds = age(max(checks)) if checks else None
    waiting = age(oldest)
    reasons = []
    if seconds is None or seconds > max_age:
        reasons.append("discovery_stale")
    if waiting is not None and waiting > max_age:
        reasons.append("queue_stale")
    if failed:
        reasons.append("failed_jobs")
    if expired:
        reasons.append("expired_leases")
    return {
        "ok": not reasons,
        "reasons": reasons,
        "spec": spec,
        "queued": queued,
        "failed": failed,
        "expired_leases": expired,
        "oldest_queue_seconds": waiting,
        "last_scan": latest,
        "last_reconcile": reconcile,
        "last_poll": poll,
        "discovery_age_seconds": seconds,
        "unavailable": scalar(
            "SELECT count(*) FROM meta WHERE key LIKE 'unavailable:%' AND value!=''"
        ),
        "partial_attempts": scalar(
            "SELECT count(*) FROM scans WHERE spec=? AND complete=0", spec
        ),
    }


def _age(now: str, when: str | None) -> int | None:
    if not when:
        return None
    try:
        return max(0, int((parse_ts(now) - parse_ts(when)).total_seconds()))
    except (ValueError, TypeError):
        return None


def _observer_component(path: str | Path | None, now: str) -> dict[str, Any]:
    if not path:
        return {"ok": None, "status": "not_configured"}
    path = Path(path)
    if not path.is_file():
        return {"ok": False, "status": "missing", "reason": "observer_db_missing"}
    try:
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        conn.execute("PRAGMA query_only=ON")
        try:
            progress = conn.execute(
                "SELECT started, watermark FROM progress WHERE id=1"
            ).fetchone()
            last = conn.execute(
                "SELECT max(at) FROM passes"
            ).fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"ok": False, "status": "error", "reason": type(exc).__name__}
    if progress is None or progress[0] is None:
        return {"ok": False, "status": "empty", "reason": "no_progress"}
    started, watermark = int(progress[0]), progress[1]
    ends = started + 7 * 86400
    now_epoch = parse_ts(now).timestamp()
    if now_epoch >= ends:
        return {
            "ok": True,
            "status": "completed",
            "started": started,
            "ends": ends,
            "last_pass": last,
            "watermark": watermark,
        }
    age = max(0, int(now_epoch - last)) if last else None
    return {
        "ok": age is not None and age <= 1800,
        "status": "in_progress" if age is not None and age <= 1800 else "stale",
        "started": started,
        "ends": ends,
        "last_pass": last,
        "watermark": watermark,
        "age_seconds": age,
    }


def _signed_component(
    root: Path | None, now: str, *, require_signed: bool
) -> dict[str, Any]:
    if root is None:
        return {"ok": None, "status": "not_configured"}
    candidates = [
        root / "site" / "v1" / "manifest.json",
        root / "origin" / "manifest.json",
        root / "v1" / "manifest.json",
    ]
    path = next((p for p in candidates if p.is_file()), None)
    if path is None:
        return {
            "ok": not require_signed,
            "status": "missing",
            "reason": "no_catalog_manifest",
        }
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return {"ok": False, "status": "invalid", "reason": "unreadable_manifest"}
    freshness = doc.get("freshness") if isinstance(doc.get("freshness"), dict) else {}
    expires = freshness.get("expires_at")
    signed = freshness.get("signed_manifest") or doc.get("authority")
    expired = False
    if expires:
        try:
            expired = parse_ts(expires).timestamp() <= parse_ts(now).timestamp()
        except ValueError:
            expired = True
    ok = not expired and (bool(signed) or not require_signed)
    return {
        "ok": ok,
        "status": "expired" if expired else "valid" if ok else "unsigned",
        "path": str(path.relative_to(root)),
        "as_of": freshness.get("as_of") or doc.get("as_of"),
        "expires_at": expires,
        "signed": bool(signed),
        "generation": doc.get("generation"),
        "reason": (
            "signed_generation_expired"
            if expired
            else "unsigned_generation"
            if require_signed and not signed
            else None
        ),
    }


def _image_component(
    image: str | None, inspector: Any = None
) -> dict[str, Any]:
    if not image:
        return {"ok": None, "status": "not_configured"}
    if inspector is not None:
        ok = bool(inspector(image))
        return {"ok": ok, "status": "available" if ok else "missing"}
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image],
            check=False,
            capture_output=True,
            timeout=10,
        )
        ok = proc.returncode == 0 and bool(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        ok = False
    return {"ok": ok, "status": "available" if ok else "missing"}


def components(
    conn: sqlite3.Connection,
    spec: str,
    *,
    root: str | Path | None = None,
    observer_db: str | Path | None = None,
    now: str | None = None,
    max_age: int = 1500,
    goal_queue_age: int = 900,
    disk_reserve_gib: int = 32,
    image: str | None = None,
    image_inspector: Any = None,
    alert_state: str | Path | dict[str, Any] | None = None,
    require_signed: bool = False,
) -> dict[str, Any]:
    """Aggregate liveness/readiness signals without mutating state."""
    now = now or utcnow()
    root_path = Path(root).resolve() if root else None
    base = measure(conn, spec, max_age, now)
    reasons: list[str] = []

    # Database access.
    try:
        conn.execute("SELECT 1 FROM meta LIMIT 1").fetchone()
        db_component = {"ok": True}
    except sqlite3.Error as exc:
        db_component = {"ok": False, "reason": type(exc).__name__}
        reasons.append("database_unavailable")

    # Discovery progress per provider (provider keys optional).
    providers: dict[str, Any] = {}
    for row in conn.execute(
        "SELECT key,value FROM meta WHERE key LIKE 'provider_reconcile:%' "
        "OR key LIKE 'provider_poll:%'"
    ):
        kind, _, provider = row["key"].partition(":")
        providers.setdefault(provider, {})[kind] = row["value"]
    discovery_age = base["discovery_age_seconds"]
    discovery_ok = discovery_age is not None and discovery_age <= max_age
    discovery = {
        "ok": discovery_ok,
        "age_seconds": discovery_age,
        "last_reconcile": base["last_reconcile"],
        "last_poll": base["last_poll"],
        "providers": providers,
        "no_work": base["queued"] == 0,
        "reason": "discovery_stale" if not discovery_ok else None,
    }
    if not discovery_ok:
        reasons.append("discovery_stale")

    # Queue readiness, leases and retries.
    now_iso = now
    queued = int(
        conn.execute(
            "SELECT count(*) FROM queue WHERE spec=? AND failure IS NULL", (spec,)
        ).fetchone()[0]
    )
    delayed = int(
        conn.execute(
            "SELECT count(*) FROM queue WHERE spec=? AND failure IS NULL "
            "AND available_at IS NOT NULL AND available_at>?",
            (spec, now_iso),
        ).fetchone()[0]
    )
    ready = queued - delayed
    failed = int(
        conn.execute(
            "SELECT count(*) FROM queue WHERE spec=? AND failure IS NOT NULL", (spec,)
        ).fetchone()[0]
    )
    expired = int(
        conn.execute(
            "SELECT count(*) FROM queue WHERE spec=? AND lease IS NOT NULL AND expires<=?",
            (spec, now_iso),
        ).fetchone()[0]
    )
    oldest_row = conn.execute(
        "SELECT min(enqueued_at) FROM queue WHERE spec=? AND failure IS NULL", (spec,)
    ).fetchone()[0]
    oldest_age = _age(now_iso, oldest_row)
    queue_ok = (
        failed == 0
        and expired == 0
        and (oldest_age is None or oldest_age <= goal_queue_age)
    )
    queue = {
        "ok": queue_ok,
        "ready": ready,
        "delayed": delayed,
        "queued": queued,
        "failed": failed,
        "expired_leases": expired,
        "oldest_queue_seconds": oldest_age,
        "no_work": queued == 0,
        "reason": (
            "failed_jobs"
            if failed
            else "expired_leases"
            if expired
            else "oldest_ready_exceeded"
            if oldest_age is not None and oldest_age > goal_queue_age
            else None
        ),
    }
    if not queue_ok:
        reasons.append(queue["reason"])

    # Stale observations: latest observed repo timestamp.
    latest_observed = None
    try:
        latest_observed = conn.execute(
            "SELECT max(updated_at) FROM repos"
        ).fetchone()[0]
    except sqlite3.Error:
        pass
    observation_age = _age(now_iso, latest_observed)
    observation_limit = max(3600, max_age * 4)
    observations = {
        "ok": observation_age is not None and observation_age <= observation_limit,
        "age_seconds": observation_age,
        "limit_seconds": observation_limit,
        "reason": (
            "observations_stale"
            if observation_age is None or observation_age > observation_limit
            else None
        ),
    }
    if not observations["ok"]:
        reasons.append("observations_stale")

    # Signed generation/freshness.
    signed = _signed_component(root_path, now_iso, require_signed=require_signed)
    if signed["ok"] is False:
        reasons.append(signed.get("reason") or "signed_generation_invalid")

    # Disk reserve.
    if root_path is not None:
        free = shutil.disk_usage(root_path).free
        storage = {
            "ok": free >= disk_reserve_gib * GIB,
            "free_bytes": free,
            "reserve_gib": disk_reserve_gib,
            "reason": None if free >= disk_reserve_gib * GIB else "storage_hold",
        }
    else:
        storage = {"ok": None, "status": "not_configured"}
    if storage["ok"] is False:
        reasons.append("storage_hold")

    image_component = _image_component(image, image_inspector)
    if image_component["ok"] is False:
        reasons.append("image_unavailable")

    # Alert delivery state.
    alert_component: dict[str, Any]
    if isinstance(alert_state, dict):
        alert_component = dict(alert_state)
    elif alert_state:
        path = Path(alert_state)
        if path.is_file():
            try:
                alert_component = json.loads(path.read_bytes())
            except (OSError, ValueError):
                alert_component = {"ok": False, "reason": "alert_state_unreadable"}
        else:
            alert_component = {"ok": None, "status": "not_configured"}
    else:
        alert_component = {"ok": None, "status": "not_configured"}
    if alert_component.get("ok") is False:
        reasons.append(alert_component.get("reason") or "alert_delivery_failed")

    observer = _observer_component(observer_db, now_iso)
    if observer.get("ok") is False:
        reasons.append("observer_" + str(observer.get("status") or "failed"))

    critical_ok = (
        db_component["ok"]
        and discovery["ok"]
        and queue["ok"]
        and observations["ok"]
        and storage["ok"] is not False
        and image_component["ok"] is not False
        and signed["ok"] is not False
        and alert_component.get("ok") is not False
        and observer.get("ok") is not False
    )
    return {
        "ok": bool(critical_ok),
        "ready": bool(critical_ok),
        "live": True,
        "reasons": sorted(set(reasons)),
        "spec": spec,
        "updated": now_iso,
        "components": {
            "database": db_component,
            "discovery": discovery,
            "queue": queue,
            "observations": observations,
            "signed_generation": signed,
            "storage": storage,
            "image": image_component,
            "alerts": alert_component,
            "observer": observer,
            "heartbeat": {
                "ok": True,
                "last_scan": base["last_scan"],
                "partial_attempts": base["partial_attempts"],
            },
        },
        "quality": {
            "partial_attempts": base["partial_attempts"],
            "unavailable": base["unavailable"],
        },
        "base": base,
    }


def components_from_path(
    db_path: str | Path,
    spec: str,
    **kwargs: Any,
) -> dict[str, Any]:
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    try:
        return components(conn, spec, **kwargs)
    finally:
        conn.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", required=True, type=Path)
    p.add_argument("--spec", required=True)
    p.add_argument("--max-age", required=True, type=int)
    p.add_argument("--root", type=Path)
    p.add_argument("--observer-db", type=Path)
    p.add_argument("--goal-queue-age", type=int, default=900)
    p.add_argument("--require-signed", action="store_true")
    a = p.parse_args()
    db = sqlite3.connect(a.db.resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        result = components(
            db,
            spec_id(a.spec),
            root=a.root,
            observer_db=a.observer_db,
            max_age=a.max_age,
            goal_queue_age=a.goal_queue_age,
            require_signed=a.require_signed,
        )
        print(json.dumps(result, sort_keys=True))
    finally:
        db.close()
    raise SystemExit(0 if result["ok"] else 1)
