"""Fenced rollback between retained public catalog generations.

Verifies the target generation's status, manifest/snapshot digests and exact
row counts before atomically switching `catalog_state.active_generation` and
incrementing `cache_epoch`. Refuses concurrent writers and stale operator
expectations. Never deletes scans, raw reports, history or prior generations.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rb_service.sqlcompat import Connection, DBError, connect_mysql, connect_sqlite

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
COUNT_TABLES = (
    ("repositories", "catalog_repositories"),
    ("revisions", "catalog_revisions"),
    ("assessments", "catalog_assessments"),
    ("withdrawals", "catalog_withdrawals"),
    ("pipeline", "catalog_pipeline"),
)


class RollbackError(RuntimeError):
    """Projection rollback validation or fencing failed."""


def _normalize_now(now: str | None) -> str:
    if now is None:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not isinstance(now, str) or not ISO_TS_RE.fullmatch(now):
        raise RollbackError("now must be an ISO-8601 UTC timestamp ending in Z")
    try:
        dt = datetime.fromisoformat(now.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError as exc:
        raise RollbackError("invalid now timestamp") from exc
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_counts(raw: Any) -> dict[str, int]:
    if not isinstance(raw, str) or not raw:
        raise RollbackError("generation counts_json is missing")
    try:
        counts = json.loads(raw)
    except ValueError as exc:
        raise RollbackError("generation counts_json is invalid") from exc
    if not isinstance(counts, dict):
        raise RollbackError("generation counts_json must be an object")
    out: dict[str, int] = {}
    for key, _table in COUNT_TABLES:
        value = counts.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise RollbackError(f"generation count {key} is invalid")
        out[key] = value
    if set(counts) - {key for key, _ in COUNT_TABLES}:
        raise RollbackError("generation counts_json has unknown keys")
    if out["pipeline"] != 1:
        raise RollbackError("generation pipeline count must be 1")
    return out


def verify_generation(conn: Connection, generation: int) -> dict[str, Any]:
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise RollbackError("generation must be a positive integer")
    row = conn.execute(
        "SELECT generation, status, snapshot_digest, source_snapshot_digest, created_at, "
        "activated_at, counts_json, manifest_digest FROM catalog_generations WHERE generation=%s",
        (generation,),
    ).fetchone()
    if row is None:
        raise RollbackError(f"generation {generation} does not exist")
    status = row["status"]
    if status not in ("active", "retired"):
        raise RollbackError(f"generation {generation} is not retained (status={status})")
    for key in ("snapshot_digest", "source_snapshot_digest", "manifest_digest"):
        if not HEX64_RE.fullmatch(str(row[key] or "")):
            raise RollbackError(f"generation {generation} has invalid {key}")
    for key in ("created_at", "activated_at"):
        if not isinstance(row[key], str) or not row[key].strip():
            raise RollbackError(f"generation {generation} lacks {key}")
    counts = _parse_counts(row["counts_json"])
    actual: dict[str, int] = {}
    for key, table in COUNT_TABLES:
        result = conn.execute(
            f"SELECT COUNT(*) AS n FROM {table} WHERE generation=%s", (generation,)
        ).fetchone()
        actual[key] = int(result["n"] if result else 0)
    if actual != counts:
        raise RollbackError(
            f"generation {generation} row counts do not match: expected {counts}, found {actual}"
        )
    return {
        "generation": generation,
        "status": status,
        "snapshot_digest": row["snapshot_digest"],
        "source_snapshot_digest": row["source_snapshot_digest"],
        "manifest_digest": row["manifest_digest"],
        "created_at": row["created_at"],
        "activated_at": row["activated_at"],
        "counts": counts,
    }


def list_generations(conn: Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT generation, status, snapshot_digest, manifest_digest, created_at, activated_at, "
        "counts_json FROM catalog_generations ORDER BY generation DESC"
    ).fetchall()
    out = []
    for row in rows:
        try:
            counts = _parse_counts(row["counts_json"])
        except RollbackError:
            counts = None
        out.append(
            {
                "generation": int(row["generation"]),
                "status": row["status"],
                "snapshot_digest": row["snapshot_digest"],
                "manifest_digest": row["manifest_digest"],
                "created_at": row["created_at"],
                "activated_at": row["activated_at"],
                "counts": counts,
            }
        )
    return out


def rollback_projection(
    conn: Connection,
    target_generation: int,
    *,
    expected_active_generation: int | None = None,
    data_dir: str | Path | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    if isinstance(target_generation, bool) or not isinstance(target_generation, int):
        raise RollbackError("target generation must be an integer")
    if expected_active_generation is not None and (
        isinstance(expected_active_generation, bool)
        or not isinstance(expected_active_generation, int)
    ):
        raise RollbackError("expected active generation must be an integer")
    now_iso = _normalize_now(now)
    lock_handle = None
    if data_dir is not None:
        root = Path(data_dir)
        if not root.is_dir():
            raise RollbackError("data directory is missing")
        lock_handle = (root / "writer.lock").open("a+")
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            lock_handle.close()
            raise RollbackError("writer is busy; freeze all roles before rollback") from exc
    try:
        target = verify_generation(conn, target_generation)
        state = conn.execute(
            "SELECT active_generation, cache_epoch, updated_at FROM catalog_state WHERE id=1"
        ).fetchone()
        if state is None:
            raise RollbackError("catalog_state row is missing")
        current = int(state["active_generation"])
        epoch = int(state["cache_epoch"])
        if expected_active_generation is not None and current != expected_active_generation:
            raise RollbackError(
                f"active generation changed: expected {expected_active_generation}, found {current}"
            )
        if current == target_generation:
            return {
                "ok": True,
                "changed": False,
                "active_generation": current,
                "previous_generation": current,
                "cache_epoch": epoch,
                "manifest_digest": target["manifest_digest"],
                "counts": target["counts"],
                "verified_at": now_iso,
            }
        if target["status"] != "retired":
            raise RollbackError(
                f"target generation {target_generation} must be retired (status={target['status']})"
            )
        with conn.transaction():
            updated = conn.execute(
                "UPDATE catalog_state SET active_generation=%s, cache_epoch=cache_epoch+1, "
                "updated_at=%s WHERE id=1 AND active_generation=%s",
                (target_generation, now_iso, current),
            )
            if updated.rowcount != 1:
                raise RollbackError("active generation changed concurrently")
            conn.execute(
                "UPDATE catalog_generations SET status='retired' "
                "WHERE generation=%s AND status='active'",
                (current,),
            )
            switched = conn.execute(
                "UPDATE catalog_generations SET status='active', activated_at=%s "
                "WHERE generation=%s AND status='retired'",
                (now_iso, target_generation),
            )
            if switched.rowcount != 1:
                raise RollbackError("target generation status changed concurrently")
            active_rows = conn.execute(
                "SELECT generation FROM catalog_generations WHERE status='active'"
            ).fetchall()
            if [int(row["generation"]) for row in active_rows] != [target_generation]:
                raise RollbackError("generation status invariant failed after rollback")
            new_state = conn.execute(
                "SELECT active_generation, cache_epoch FROM catalog_state WHERE id=1"
            ).fetchone()
            if new_state is None or int(new_state["active_generation"]) != target_generation:
                raise RollbackError("catalog_state invariant failed after rollback")
        return {
            "ok": True,
            "changed": True,
            "active_generation": target_generation,
            "previous_generation": current,
            "cache_epoch": int(new_state["cache_epoch"]),
            "manifest_digest": target["manifest_digest"],
            "counts": target["counts"],
            "verified_at": now_iso,
        }
    finally:
        if lock_handle is not None:
            try:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            finally:
                lock_handle.close()


def _connect(args) -> Connection:
    if args.sqlite_db is not None:
        return connect_sqlite(args.sqlite_db)
    dsn = os.environ.get(args.dsn_env, "")
    if not dsn:
        raise RollbackError(f"{args.dsn_env} is not set")
    return connect_mysql(dsn)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("list", "rollback"):
        command = sub.add_parser(name)
        command.add_argument("--dsn-env", default="RB_ORACLE_MYSQL_DSN")
        command.add_argument("--sqlite-db", type=Path, help="offline test adapter only")
        if name == "rollback":
            command.add_argument("--to-generation", type=int, required=True)
            command.add_argument("--expected-active-generation", type=int)
            command.add_argument("--data-dir", type=Path)
            command.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        conn = _connect(args)
        try:
            if args.cmd == "list":
                result = {"ok": True, "generations": list_generations(conn)}
            else:
                result = rollback_projection(
                    conn,
                    args.to_generation,
                    expected_active_generation=args.expected_active_generation,
                    data_dir=args.data_dir,
                    now=args.now,
                )
        finally:
            conn.close()
    except (RollbackError, DBError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
