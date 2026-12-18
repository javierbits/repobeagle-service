"""Numbered, reversible migrations with preflight, backup and invariants.

Rollback: stop all writers, restore the printed pre-migration SQLite backup
into a clean path without WAL sidecars and use the prior service revision.
"""

from __future__ import annotations

import argparse
import fcntl
import os
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

from .db import (
    LATEST_SCHEMA_VERSION,
    PROVENANCE_ALTER,
    SCHEMA,
    _split_sql,
    apply_admission_schema,
    apply_operations_schema,
    apply_provenance_schema,
    repository_id,
    schema_version,
    utcnow,
)
from .sources import HOSTS, identity, revision

LEGACY_REBUILD = (
    """BEGIN IMMEDIATE;
 ALTER TABLE scans RENAME TO old_scans;
 ALTER TABLE queue RENAME TO old_queue;
 DROP INDEX IF EXISTS idx_scans_repo_time;
 DROP INDEX IF EXISTS idx_scans_sha;
 """
    + SCHEMA[SCHEMA.index("CREATE TABLE") :]
    + """
 INSERT INTO scans(id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,
   verdict,counts_json,complete,tools_ok,report_path,scanned_sha)
   SELECT id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,
   verdict,counts_json,complete,tools_ok,report_path,scanned_sha FROM old_scans;
 INSERT INTO queue(repo,sha,enqueued_at,attempts,available_at)
   SELECT repo,sha,enqueued_at,attempts,available_at FROM old_queue;
 DROP TABLE old_scans;
 DROP TABLE old_queue;
 """
)


def _statements(script: str) -> list[str]:
    out: list[str] = []
    buf = ""
    for line in script.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            text = buf.strip()
            if text:
                out.append(text)
            buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out


def _table_count(conn: sqlite3.Connection, table: str) -> int:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    if not exists:
        return 0
    return int(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0])


def _preflight(conn: sqlite3.Connection, version: int) -> None:
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "scans" not in tables and "queue" not in tables and "repos" not in tables:
        raise ValueError("unrecognized database: no scan, queue or repository tables")
    for table, repo_col, sha_col in (
        ("scans", "repo", "sha"),
        ("queue", "repo", "sha"),
        ("repos", "repo", "last_seen_sha"),
    ):
        if table not in tables:
            continue
        for row in conn.execute(f"SELECT {repo_col}, {sha_col} FROM {table}"):
            repo, sha = row[0], row[1]
            if repo is not None:
                identity(str(repo))
            if sha is not None:
                revision(str(sha))
    if version >= 1:
        columns = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
        if "spec" not in columns:
            raise ValueError("schema version mismatch: scans.spec missing")


def _backfill_v2(conn: sqlite3.Connection) -> None:
    now = utcnow()
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    unavailable = set()
    if "meta" in tables:
        unavailable = {
            row[0].removeprefix("unavailable:")
            for row in conn.execute(
                "SELECT key FROM meta WHERE key LIKE 'unavailable:%' AND value!=''"
            )
        }
    repo_info: dict[str, dict[str, Any]] = {}

    def touch(repo: str, **values: Any) -> dict[str, Any]:
        info = repo_info.setdefault(
            repo,
            {
                "sha": None,
                "last_modified": None,
                "first_seen": None,
                "updated_at": None,
                "last_scan": None,
                "latest_scan_sha": None,
                "revisions": {},
                "specs": set(),
            },
        )
        for key, value in values.items():
            if value is None:
                continue
            if key in ("first_seen",):
                if info[key] is None or value < info[key]:
                    info[key] = value
            elif key in ("updated_at", "last_scan"):
                if info[key] is None or value > info[key]:
                    info[key] = value
            elif key == "sha":
                info[key] = value
            else:
                info[key] = value
        return info

    if "repos" in tables:
        for row in conn.execute(
            "SELECT repo,last_seen_sha,last_modified,first_seen,updated_at FROM repos"
        ):
            if row[0] is None:
                continue
            touch(
                row[0],
                sha=row[1],
                last_modified=row[2],
                first_seen=row[3],
                updated_at=row[4],
            )
    if "scans" in tables:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
        spec_expr = "spec" if "spec" in cols else "'legacy'"
        for row in conn.execute(f"SELECT repo,sha,scanned_at,{spec_expr} FROM scans ORDER BY id"):
            if row[0] is None or row[1] is None:
                continue
            info = touch(
                row[0],
                first_seen=row[2],
                updated_at=row[2],
                last_scan=row[2],
                latest_scan_sha=row[1],
            )
            rev = info["revisions"].setdefault(
                row[1], {"first": row[2], "last": row[2], "availability": "assessed"}
            )
            if row[2] and (rev["first"] is None or row[2] < rev["first"]):
                rev["first"] = row[2]
            if row[2] and (rev["last"] is None or row[2] > rev["last"]):
                rev["last"] = row[2]
            if row[3]:
                info["specs"].add(str(row[3]))
    if "queue" in tables:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(queue)")}
        spec_expr = "spec" if "spec" in cols else "'legacy'"
        for row in conn.execute(f"SELECT repo,sha,enqueued_at,{spec_expr} FROM queue"):
            if row[0] is None or row[1] is None:
                continue
            info = touch(row[0], first_seen=row[2], updated_at=row[2])
            info["revisions"].setdefault(
                row[1], {"first": row[2], "last": row[2], "availability": "queued"}
            )
            if row[3]:
                info["specs"].add(str(row[3]))

    for repo in sorted(repo_info):
        info = repo_info[repo]
        host, owner, name = identity(repo)
        provider = HOSTS[host]
        rid = repository_id(repo)
        latest = info["sha"] or info["latest_scan_sha"]
        if latest is None:
            # Pick a deterministic existing revision if only scans/queue exist.
            latest = sorted(info["revisions"])[-1] if info["revisions"] else None
        generation = 1 if latest else 0
        visibility = "unavailable" if repo in unavailable else "public"
        conn.execute(
            "INSERT OR IGNORE INTO repositories(id,provider,host,owner,name,provider_id,"
            "canonical_key,visibility,latest_observed_sha,head_generation,first_seen,"
            "updated_at,last_success,last_attempt,next_due) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
            (
                rid,
                provider,
                host,
                owner,
                name,
                None,
                repo,
                visibility,
                latest,
                generation,
                info["first_seen"] or info["updated_at"],
                info["updated_at"],
                info["last_scan"],
                info["last_scan"],
            ),
        )
        conn.execute(
            "INSERT OR IGNORE INTO repository_aliases(alias_key,repo_id,reason,created_at) "
            "VALUES(?,?,?,?)",
            (repo, rid, "backfill", now),
        )
        if latest:
            conn.execute(
                "INSERT OR IGNORE INTO head_events(repo_id,from_sha,to_sha,observed_at,"
                "source,confidence,event_key) VALUES(?,?,?,?,?,?,?)",
                (
                    rid,
                    None,
                    latest,
                    info["updated_at"] or now,
                    "backfill",
                    "confirmed",
                    f"backfill:{rid}:{latest}",
                ),
            )
        for sha, rev in sorted(info["revisions"].items()):
            conn.execute(
                "INSERT INTO revisions(repo_id,sha,first_observed,last_observed,"
                "provider_timestamp,availability) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(repo_id,sha) DO UPDATE SET "
                "first_observed=COALESCE(revisions.first_observed, excluded.first_observed), "
                "last_observed=excluded.last_observed",
                (
                    rid,
                    sha,
                    rev["first"],
                    rev["last"],
                    info["last_modified"] if sha == info["sha"] else None,
                    rev["availability"],
                ),
            )
        for spec in sorted(info["specs"] or {"legacy"}):
            schema_v = 2 if spec.startswith("v2:") else 1
            conn.execute(
                "INSERT OR IGNORE INTO scan_specs(spec_id,canonical_json,action,"
                "tool_provenance,schema_version,approval,created_at) VALUES(?,?,?,?,?,?,?)",
                (spec, "{}", None, "{}", schema_v, None, now),
            )


def _restore_backup(path: Path, backup: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(path) + suffix)
        if suffix and candidate.exists():
            candidate.unlink()
    shutil.copyfile(backup, path)
    os.chmod(path, 0o600)


def migrate(path, apply=False):
    path = Path(path).resolve(strict=True)
    lock_handle = open(str(path) + ".lock", "a+")
    try:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        lock_handle.close()
        raise RuntimeError("active service writers hold the state lock") from exc
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        version = schema_version(conn)
        if version is None:
            raise ValueError("empty database has no schema")
        if version > LATEST_SCHEMA_VERSION:
            raise RuntimeError(
                f"database schema version {version} is newer than supported {LATEST_SCHEMA_VERSION}"
            )
        counts = {t: _table_count(conn, t) for t in ("queue", "repos", "scans")}
        if version == LATEST_SCHEMA_VERSION:
            return dict(counts, current=True, schema_version=version)
        _preflight(conn, version)
        if not apply:
            return dict(counts, schema_version=version)
        backup = path.with_name(path.name + f".pre-migration-v{version}")
        if backup.exists():
            for suffix in range(1, 1000):
                candidate = path.with_name(path.name + f".pre-migration-v{version}.{suffix}")
                if not candidate.exists():
                    backup = candidate
                    break
            else:
                raise RuntimeError("too many pre-migration backup files")
        backup.touch(mode=0o600, exist_ok=False)
        dest = sqlite3.connect(backup)
        try:
            conn.backup(dest)
        finally:
            dest.close()
        conn.execute("PRAGMA foreign_keys=OFF")
        try:
            conn.execute("BEGIN IMMEDIATE")
            if version == 0:
                for statement in _statements(LEGACY_REBUILD):
                    upper = statement.strip().rstrip(";").strip().upper()
                    if upper in ("BEGIN IMMEDIATE", "BEGIN", "COMMIT"):
                        continue
                    conn.execute(statement)
            if version < 2:
                apply_provenance_schema(conn)
                _backfill_v2(conn)
            if version < 3:
                apply_admission_schema(conn)
            if version < 4:
                apply_operations_schema(conn)
            after = {t: _table_count(conn, t) for t in ("queue", "repos", "scans")}
            if after != counts:
                raise RuntimeError(f"row count mismatch: {counts} -> {after}")
            violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise RuntimeError("foreign key violation after migration")
            if schema_version(conn) != LATEST_SCHEMA_VERSION:
                raise RuntimeError("schema version not recorded")
            if version < 2:
                repo_count = int(conn.execute("SELECT count(*) FROM repositories").fetchone()[0])
                expected_repos = len(
                    {
                        r[0]
                        for r in conn.execute(
                            "SELECT repo FROM repos UNION SELECT repo FROM scans UNION SELECT repo FROM queue"
                        )
                    }
                )
                if repo_count != expected_repos:
                    raise RuntimeError("repository backfill mismatch")
            conn.commit()
            return dict(
                counts,
                backup=str(backup),
                schema_version=LATEST_SCHEMA_VERSION,
            )
        except Exception as exc:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            conn.close()
            try:
                _restore_backup(path, backup)
            except Exception as restore_exc:
                raise RuntimeError(
                    f"migration failed and backup restore failed: {restore_exc}"
                ) from exc
            raise
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        finally:
            lock_handle.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("database")
    p.add_argument("--apply", action="store_true")
    args = p.parse_args()
    print(migrate(args.database, args.apply))
