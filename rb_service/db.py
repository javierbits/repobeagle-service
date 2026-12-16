"""SQLite state for the continuous Hugging Face scan service.

One row per scanned (repo, commit, ruleset, scanner version); the queue tracks commits
waiting to be scanned. All writes go through one connection guarded by a lock so worker
threads can record results safely.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS repos (
    repo TEXT PRIMARY KEY,
    last_seen_sha TEXT,
    last_modified TEXT,
    first_seen TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    ruleset TEXT,
    ruleset_version TEXT,
    scanner_version TEXT,
    profile TEXT,
    verdict TEXT,
    counts_json TEXT,
    complete INTEGER,
    tools_ok INTEGER,
    report_path TEXT,
    scanned_sha TEXT,
    UNIQUE(repo, sha, ruleset_version, scanner_version)
);

CREATE INDEX IF NOT EXISTS idx_scans_repo_time ON scans(repo, scanned_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha);

CREATE TABLE IF NOT EXISTS queue (
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    enqueued_at TEXT NOT NULL,
    claimed_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TEXT,
    PRIMARY KEY (repo, sha)
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(text: str) -> datetime:
    return datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(timezone.utc)


def iso_before(ts: str, **kwargs) -> str:
    return (parse_ts(ts) - timedelta(**kwargs)).strftime("%Y-%m-%dT%H:%M:%SZ")


class State:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # -- meta -------------------------------------------------------------
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self.conn.commit()

    # -- repos ------------------------------------------------------------
    def upsert_repo(self, repo: str, sha: str, last_modified: str | None) -> None:
        now = utcnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO repos(repo, last_seen_sha, last_modified, first_seen, updated_at) "
                "VALUES(?, ?, ?, ?, ?) "
                "ON CONFLICT(repo) DO UPDATE SET last_seen_sha = excluded.last_seen_sha, "
                "last_modified = excluded.last_modified, updated_at = excluded.updated_at",
                (repo, sha, last_modified, now, now),
            )
            self.conn.commit()

    # -- queue ------------------------------------------------------------
    def enqueue(self, repo: str, sha: str) -> bool:
        now = utcnow()
        with self._lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO queue(repo, sha, enqueued_at) VALUES(?, ?, ?)",
                (repo, sha, now),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def claim(self, limit: int, now: str | None = None) -> list[dict[str, Any]]:
        """Atomically claim up to `limit` ready queue rows."""
        now = now or utcnow()
        with self._lock:
            rows = self.conn.execute(
                "SELECT repo, sha, attempts FROM queue "
                "WHERE claimed_at IS NULL AND (available_at IS NULL OR available_at <= ?) "
                "ORDER BY enqueued_at LIMIT ?",
                (now, max(1, int(limit))),
            ).fetchall()
            if rows:
                self.conn.executemany(
                    "UPDATE queue SET claimed_at = ? WHERE repo = ? AND sha = ?",
                    [(now, r["repo"], r["sha"]) for r in rows],
                )
                self.conn.commit()
            return [dict(r) for r in rows]

    def finish(self, repo: str, sha: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM queue WHERE repo = ? AND sha = ?", (repo, sha))
            self.conn.commit()

    def retry(self, repo: str, sha: str, attempts: int, backoff_seconds: int = 300) -> None:
        now = utcnow()
        available = (parse_ts(now) + timedelta(seconds=backoff_seconds)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._lock:
            self.conn.execute(
                "UPDATE queue SET claimed_at = NULL, attempts = ?, available_at = ? "
                "WHERE repo = ? AND sha = ?",
                (attempts + 1, available, repo, sha),
            )
            self.conn.commit()

    def release_claims(self) -> int:
        """Return claims left behind by a crashed process to the queue."""
        with self._lock:
            cur = self.conn.execute(
                "UPDATE queue SET claimed_at = NULL WHERE claimed_at IS NOT NULL"
            )
            self.conn.commit()
            return cur.rowcount

    def queue_size(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM queue").fetchone()
            return int(row["n"])

    # -- scans ------------------------------------------------------------
    def record_scan(
        self,
        *,
        repo: str,
        sha: str,
        scanned_at: str,
        meta: dict[str, Any],
        verdict: str,
        counts: dict[str, Any],
        complete: bool,
        tools_ok: bool,
        report_path: str,
    ) -> int:
        ruleset_version = str(meta.get("ruleset_version") or "unknown")
        scanner_version = str(meta.get("scanner_version") or meta.get("version") or "unknown")
        # report["version"] is the scanner version; it is not inside meta.
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO scans(repo, sha, scanned_at, ruleset, ruleset_version, "
                "scanner_version, profile, verdict, counts_json, complete, tools_ok, "
                "report_path, scanned_sha) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(repo, sha, ruleset_version, scanner_version) DO UPDATE SET "
                "scanned_at = excluded.scanned_at, verdict = excluded.verdict, "
                "counts_json = excluded.counts_json, complete = excluded.complete, "
                "tools_ok = excluded.tools_ok, report_path = excluded.report_path, "
                "scanned_sha = excluded.scanned_sha, profile = excluded.profile",
                (
                    repo,
                    sha,
                    scanned_at,
                    meta.get("ruleset"),
                    ruleset_version,
                    scanner_version,
                    meta.get("profile"),
                    verdict,
                    json.dumps(counts or {}, sort_keys=True),
                    int(bool(complete)),
                    int(bool(tools_ok)),
                    report_path,
                    meta.get("scanned_sha") or meta.get("commit"),
                ),
            )
            self.conn.commit()
            if cur.lastrowid:
                return int(cur.lastrowid)
            row = self.conn.execute(
                "SELECT id FROM scans WHERE repo = ? AND sha = ? AND ruleset_version = ? "
                "AND scanner_version = ?",
                (repo, sha, ruleset_version, scanner_version),
            ).fetchone()
            return int(row["id"]) if row else 0

    def has_scan(self, repo: str, sha: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM scans WHERE repo = ? AND sha = ? LIMIT 1", (repo, sha)
            ).fetchone()
            return row is not None

    def latest_scan(self, repo: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM scans WHERE repo = ? ORDER BY scanned_at DESC, id DESC LIMIT 1",
                (repo,),
            ).fetchone()
            return dict(row) if row else None

    def latest_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT s.* FROM scans s WHERE s.id = ("
                "  SELECT s2.id FROM scans s2 WHERE s2.repo = s.repo "
                "  ORDER BY s2.scanned_at DESC, s2.id DESC LIMIT 1"
                ") ORDER BY s.repo"
            ).fetchall()
            return [dict(r) for r in rows]

    def history(self, repo: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM scans WHERE repo = ? ORDER BY scanned_at DESC, id DESC",
                (repo,),
            ).fetchall()
            return [dict(r) for r in rows]

    def all_history(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM scans ORDER BY repo, scanned_at DESC, id DESC"
            ).fetchall()
        out: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            out.setdefault(row["repo"], []).append(dict(row))
        return out

    def enqueue_stale_ruleset(self, ruleset_version: str) -> int:
        """Queue the latest commit of every repo whose latest scan used another ruleset version."""
        queued = 0
        for row in self.latest_scans():
            if str(row.get("ruleset_version") or "") != ruleset_version:
                if self.enqueue(row["repo"], row["sha"]):
                    queued += 1
        return queued

    def stats(self) -> dict[str, Any]:
        with self._lock:
            scans = int(self.conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"])
            repos = int(
                self.conn.execute("SELECT COUNT(DISTINCT repo) AS n FROM scans").fetchone()["n"]
            )
            seen = int(self.conn.execute("SELECT COUNT(*) AS n FROM repos").fetchone()["n"])
            queue = int(self.conn.execute("SELECT COUNT(*) AS n FROM queue").fetchone()["n"])
            verdicts = {
                r["verdict"]: int(r["n"])
                for r in self.conn.execute(
                    "SELECT s.verdict, COUNT(*) AS n FROM scans s WHERE s.id = ("
                    "  SELECT s2.id FROM scans s2 WHERE s2.repo = s.repo "
                    "  ORDER BY s2.scanned_at DESC, s2.id DESC LIMIT 1"
                    ") GROUP BY s.verdict"
                ).fetchall()
            }
        return {
            "repos": repos,
            "seen_repos": seen,
            "scans": scans,
            "queue": queue,
            "verdicts": verdicts,
        }
