"""Public, bounded snapshot of discovery and scan work for the static site."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import specs
from .publish import atomic, encode


def _iso_now(now: float | None = None) -> str:
    if now is None:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _public_rows(state, sql: str, args: tuple[Any, ...] = ()) -> list[Any]:
    return state.conn.execute(sql, args).fetchall()


def pipeline_snapshot(
    state,
    *,
    now: float | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Return only public repository identities and bounded operational facts.

    Failure text, leases, private repository names and scanner diagnostics are
    deliberately excluded: this object is published as static JSON.
    """
    spec = state.spec
    now_iso = _iso_now(now)
    public_join = (
        "LEFT JOIN repositories r ON r.canonical_key=q.repo "
        "LEFT JOIN repository_aliases a ON a.alias_key=q.repo "
        "LEFT JOIN repositories ar ON ar.id=a.repo_id "
    )
    public_where = "COALESCE(r.visibility, ar.visibility, 'public')='public'"
    queue_counts = state.conn.execute(
        f"""SELECT
            SUM(CASE WHEN q.failure IS NULL AND q.lease IS NULL THEN 1 ELSE 0 END) AS queued,
            SUM(CASE WHEN q.failure IS NULL AND q.lease IS NOT NULL THEN 1 ELSE 0 END) AS in_progress,
            SUM(CASE WHEN q.failure IS NOT NULL THEN 1 ELSE 0 END) AS failed,
            COUNT(*) AS total
        FROM queue q {public_join}
        WHERE q.spec=? AND {public_where}""",
        (spec,),
    ).fetchone()
    candidate_counts = state.conn.execute(
        """SELECT state, COUNT(*) AS n FROM discovery_candidates GROUP BY state"""
    ).fetchall()
    candidates = {str(row["state"]): int(row["n"]) for row in candidate_counts}
    scan_counts = state.conn.execute(
        """SELECT COUNT(*) AS n FROM scans s
        LEFT JOIN repositories r ON r.canonical_key=s.repo
        LEFT JOIN repository_aliases a ON a.alias_key=s.repo
        LEFT JOIN repositories ar ON ar.id=a.repo_id
        WHERE COALESCE(s.status,'completed')='completed'
          AND COALESCE(r.visibility, ar.visibility, 'public')='public'"""
    ).fetchone()
    repositories = state.conn.execute(
        "SELECT COUNT(*) FROM repositories WHERE visibility='public'"
    ).fetchone()[0]
    in_progress = _public_rows(
        state,
        f"""SELECT q.repo, q.sha, q.claimed_at, q.expires, q.attempts, q.priority
        FROM queue q {public_join}
        WHERE q.spec=? AND q.failure IS NULL AND q.lease IS NOT NULL AND {public_where}
        ORDER BY q.priority DESC, q.claimed_at, q.rowid LIMIT ?""",
        (spec, limit),
    )
    queued = _public_rows(
        state,
        f"""SELECT q.repo, q.sha, q.enqueued_at, q.attempts, q.priority
        FROM queue q {public_join}
        WHERE q.spec=? AND q.failure IS NULL AND q.lease IS NULL AND {public_where}
        ORDER BY q.priority DESC, q.enqueued_at, q.rowid LIMIT ?""",
        (spec, limit),
    )
    recent = _public_rows(
        state,
        f"""SELECT s.repo, s.sha, s.verdict, s.outcome, s.action, s.complete, s.scanned_at
        FROM scans s
        LEFT JOIN repositories r ON r.canonical_key=s.repo
        LEFT JOIN repository_aliases a ON a.alias_key=s.repo
        LEFT JOIN repositories ar ON ar.id=a.repo_id
        WHERE COALESCE(s.status,'completed')='completed'
          AND COALESCE(r.visibility, ar.visibility, 'public')='public'
        ORDER BY s.scanned_at DESC, s.id DESC LIMIT ?""",
        (limit,),
    )

    def row_dict(row: Any, when_key: str) -> dict[str, Any]:
        item = dict(row)
        item["when"] = item.get(when_key) or ""
        return item

    return {
        "schema": "pipeline",
        "schema_version": 1,
        "as_of": now_iso,
        "counts": {
            "queued": int(queue_counts["queued"] or 0),
            "in_progress": int(queue_counts["in_progress"] or 0),
            "failed": int(queue_counts["failed"] or 0),
            "queue_total": int(queue_counts["total"] or 0),
            "catalog_candidates": int(candidates.get("candidate", 0)),
            "deferred_candidates": int(candidates.get("deferred", 0)),
            "processed_candidates": int(candidates.get("processed", 0)),
            "scans_completed": int(scan_counts["n"] or 0),
            "public_repositories": int(repositories or 0),
        },
        "in_progress": [row_dict(row, "claimed_at") for row in in_progress],
        "queued": [row_dict(row, "enqueued_at") for row in queued],
        "recent": [row_dict(row, "scanned_at") for row in recent],
    }


def write_pipeline(
    state, out: str | Path, *, now: float | None = None, limit: int = 50
) -> dict[str, Any]:
    doc = pipeline_snapshot(state, now=now, limit=limit)
    atomic(Path(out) / "v1/pipeline.json", encode(doc))
    return doc


class _ReadOnlyState:
    def __init__(self, conn: sqlite3.Connection, spec: str):
        self.conn = conn
        self.spec = spec


def refresh_pipeline(
    root: str | Path,
    output: str | Path,
    *,
    now: float | None = None,
    limit: int = 60,
) -> dict[str, Any]:
    """Write the dedicated same-origin public pipeline snapshot.

    Read-only SQLite connection: this feed never takes the writer lock or
    modifies scan state, and its file lives outside the rsync-managed site.
    """
    root = Path(root)
    state_path = root / "state.sqlite3"
    if not state_path.is_file():
        raise FileNotFoundError(f"state database is missing: {state_path}")
    spec_path = root / "spec.json"
    spec_value = specs.spec_id(spec_path) if spec_path.is_file() else "legacy"
    conn = sqlite3.connect(f"file:{state_path.resolve()}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=2000")
        doc = pipeline_snapshot(_ReadOnlyState(conn, spec_value), now=now, limit=limit)
    finally:
        conn.close()
    atomic(Path(output), encode(doc), mode=0o644)
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=60)
    parser.add_argument("--now", type=float)
    args = parser.parse_args(argv)
    try:
        doc = refresh_pipeline(args.root, args.output, now=args.now, limit=args.limit)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(
        json.dumps(
            {"ok": True, "as_of": doc["as_of"], "counts": doc["counts"]},
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
