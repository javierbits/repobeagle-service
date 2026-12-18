"""Independently scheduled service roles with explicit mode gating."""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from . import admission, curated, discovery, modes as mode_flags
from .db import State
from .health import measure
from .providers import HuggingFaceAdapter, adapter_for
from .providers.base import RepoRef
from .publish import Publisher
from .scheduler import spec_id


def role_discovery(
    state: State,
    *,
    adapter: Any | None = None,
    now: float | None = None,
    max_pages: int = 3,
    curated_folder: str | Path | None = None,
    curated_commit: str | None = None,
    curated_lookup=None,
    reconcile_limit: int | None = None,
) -> dict[str, Any]:
    """Observe curated sources and recent model listings.  Never enqueues."""
    now = now if now is not None else time.time()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    result: dict[str, Any] = {}
    if curated_folder is not None and curated_commit:
        result["curated_import"] = curated.import_curated(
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
        )
    return result


def role_admission(
    state: State,
    *,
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
    counts: Counter[str] = Counter()
    enqueued = 0
    events = discovery.candidates_to_events(state, limit=limit)
    for event in events:
        decision = admission.admit(
            state, event, config, now=now, dry_run=dry_run
        )
        counts[decision["decision"]] += 1
        if decision.get("enqueued"):
            enqueued += 1
        candidate_id = event.get("candidate_id")
        if not dry_run and candidate_id:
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
) -> dict[str, Any]:
    if not mode_flags.role_enabled("staging", modes):
        return {"skipped": "publish_disabled"}
    vault = Path(vault)
    vault.mkdir(parents=True, exist_ok=True, mode=0o700)
    publisher = Publisher(vault / "publisher.sqlite3", out)
    try:
        synced = publisher.sync(state)
        rendered = publisher.render(full=full)
        return {"synced": synced, "rendered": rendered}
    finally:
        publisher.db.close()


def role_health(
    state: State,
    *,
    spec: str,
    max_age: int,
    now: str | None = None,
) -> dict[str, Any]:
    return measure(state.conn, spec, max_age, now)


def run_role(role: str, root: str | Path, *, mode_file: str | Path | None = None, **kwargs):
    root = Path(root).resolve()
    modes = mode_flags.load_modes(mode_file)
    db_path = root / "state.sqlite3"
    spec_path = root / "spec.json"
    spec_id_value = spec_id(spec_path) if spec_path.is_file() else "legacy"
    state = State(db_path, spec_id_value)
    try:
        if role == "discovery":
            adapter = kwargs.pop("adapter", None)
            if adapter is None:
                adapter = HuggingFaceAdapter()
            return role_discovery(state, adapter=adapter, **kwargs)
        if role == "admission":
            return role_admission(state, modes=modes, **kwargs)
        if role == "worker":
            spec_doc = (
                json.loads(spec_path.read_bytes()) if spec_path.is_file() else None
            )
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
                **kwargs,
            )
        if role == "health":
            return role_health(
                state,
                spec=spec_id_value,
                max_age=int(kwargs.pop("max_age", 1500)),
                **kwargs,
            )
        raise ValueError("unknown role")
    finally:
        state.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["discovery", "admission", "worker", "staging", "health"])
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--mode-file", type=Path)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--max-pages", type=int, default=3)
    parser.add_argument("--max-age", type=int, default=1500)
    parser.add_argument("--curated-folder", type=Path)
    parser.add_argument("--curated-commit")
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args(argv)
    kwargs: dict[str, Any] = {}
    if args.role == "discovery":
        kwargs.update(
            max_pages=args.max_pages,
            curated_folder=args.curated_folder,
            curated_commit=args.curated_commit,
        )
    elif args.role == "admission":
        kwargs["limit"] = args.limit or 100
    elif args.role == "worker":
        kwargs["limit"] = args.limit or 1
    elif args.role == "staging":
        kwargs["full"] = args.full
    elif args.role == "health":
        kwargs["max_age"] = args.max_age
    result = run_role(args.role, args.root, mode_file=args.mode_file, **kwargs)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
