"""Durable discovery, leased work and immutable scan attempts."""

from __future__ import annotations

import json
import random
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .sources import identity, revision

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
    spec TEXT NOT NULL DEFAULT 'legacy',
    report_digest TEXT,
    action TEXT,
    outcome TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_repo_time ON scans(repo, scanned_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha);
CREATE INDEX IF NOT EXISTS idx_scan_attempt ON scans(repo,sha,spec,id DESC);

CREATE TABLE IF NOT EXISTS queue (
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    enqueued_at TEXT NOT NULL,
    claimed_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TEXT,
    spec TEXT NOT NULL DEFAULT 'legacy',
    lease TEXT,
    expires TEXT,
    failure TEXT,
    priority INTEGER DEFAULT 0,
    PRIMARY KEY (repo, sha, spec)
);

-- Keep exactly one outstanding change marker per repository. IDs are monotonic
-- across restarts and coalesce repeated observations before the next publish.
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, repo TEXT NOT NULL UNIQUE
);
CREATE TRIGGER IF NOT EXISTS new_source AFTER INSERT ON repos BEGIN
    DELETE FROM changes WHERE repo=NEW.repo;
    INSERT INTO changes(repo) VALUES(NEW.repo);
END;
CREATE TRIGGER IF NOT EXISTS moved_source AFTER UPDATE OF last_seen_sha ON repos
WHEN OLD.last_seen_sha IS NOT NEW.last_seen_sha BEGIN
    DELETE FROM changes WHERE repo=NEW.repo;
    INSERT INTO changes(repo) VALUES(NEW.repo);
END;
CREATE TRIGGER IF NOT EXISTS scan_ready AFTER INSERT ON scans BEGIN
    DELETE FROM changes WHERE repo=NEW.repo;
    INSERT INTO changes(repo) VALUES(NEW.repo);
END;
CREATE TRIGGER IF NOT EXISTS source_unavailable AFTER INSERT ON meta
WHEN NEW.key LIKE 'unavailable:%' AND NEW.value!='' BEGIN
    DELETE FROM changes WHERE repo=substr(NEW.key,13);
    INSERT INTO changes(repo) VALUES(substr(NEW.key,13));
END;
CREATE TRIGGER IF NOT EXISTS availability_changed AFTER UPDATE OF value ON meta
WHEN NEW.key LIKE 'unavailable:%' AND (NEW.value='')!=(OLD.value='') BEGIN
    DELETE FROM changes WHERE repo=substr(NEW.key,13);
    INSERT INTO changes(repo) VALUES(substr(NEW.key,13));
END;
INSERT OR IGNORE INTO meta(key,value) VALUES('catalog_id',lower(hex(randomblob(16))));
"""


def utcnow() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(text: str) -> datetime:
    return datetime.fromisoformat(str(text)).astimezone(UTC)


def iso_before(ts: str, **kwargs) -> str:
    return (parse_ts(ts) - timedelta(**kwargs)).strftime("%Y-%m-%dT%H:%M:%SZ")


class State:
    def __init__(self, path: str | Path, spec="legacy"):
        self.spec = spec
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            columns = {r[1] for r in self.conn.execute("PRAGMA table_info(scans)")}
            if columns and "spec" not in columns:
                self.conn.close()
                raise RuntimeError(
                    "Run python -m rb_service.migrate DATABASE before opening legacy state"
                )
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # -- meta -------------------------------------------------------------
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT value FROM meta WHERE key = ?", (key,)
            ).fetchone()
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
        identity(repo)
        revision(sha)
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
    def enqueue(self, repo, sha, priority=0):
        identity(repo)
        revision(sha)
        with self._lock, self.conn:
            return (
                self.conn.execute(
                    "INSERT OR IGNORE INTO queue(repo,sha,enqueued_at,spec,priority) VALUES(?,?,?,?,?)",
                    (repo, sha, utcnow(), self.spec, priority),
                ).rowcount
                > 0
            )

    def claim(self, limit, now=None, seconds=120):
        now = now or utcnow()
        until = iso_before(now, seconds=-seconds)
        with self._lock, self.conn:
            rows = self.conn.execute(
                """
            UPDATE queue SET lease=lower(hex(randomblob(16))),claimed_at=?,expires=? WHERE rowid IN
            (SELECT rowid FROM queue WHERE spec=? AND failure IS NULL
              AND (lease IS NULL OR expires<=?) AND (available_at IS NULL OR available_at<=?)
              ORDER BY priority DESC,enqueued_at,rowid LIMIT ?) RETURNING *""",
                (now, until, self.spec, now, now, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def heartbeat(self, leases):
        now = utcnow()
        with self._lock, self.conn:
            self.conn.executemany(
                "UPDATE queue SET expires=? WHERE lease=? AND expires>?",
                [(iso_before(now, seconds=-120), lease, now) for lease in leases],
            )

    def retry(self, row, max_attempts, error):
        attempts = row["attempts"] + 1
        delay = min(3600, 60 * 2 ** min(attempts, 6)) + random.randrange(30)
        with self._lock, self.conn:
            self.conn.execute(
                """UPDATE queue SET lease=NULL,claimed_at=NULL,expires=NULL,attempts=?,
             available_at=?,failure=? WHERE lease=? AND expires>?""",
                (
                    attempts,
                    iso_before(utcnow(), seconds=-delay),
                    error if attempts >= max_attempts else None,
                    row["lease"],
                    utcnow(),
                ),
            )

    def finish(self, repo, sha, lease):
        cur = self.conn.execute(
            "DELETE FROM queue WHERE repo=? AND sha=? AND spec=? AND lease=? AND expires>?",
            (repo, sha, self.spec, lease, utcnow()),
        )
        if not cur.rowcount:
            raise RuntimeError("expired or superseded lease")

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
        lease: str | None = None,
    ) -> int:
        ruleset_version = str(meta.get("ruleset_version") or "unknown")
        scanner_version = str(
            meta.get("scanner_version") or meta.get("version") or "unknown"
        )
        # report["version"] is the scanner version; it is not inside meta.
        identity(repo)
        revision(sha)
        with self._lock, self.conn:
            if lease is not None:
                self.finish(repo, sha, lease)
            cur = self.conn.execute(
                """INSERT INTO scans
              (repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,
               counts_json,complete,tools_ok,report_path,scanned_sha,spec,report_digest,action,outcome)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    repo,
                    sha,
                    scanned_at,
                    meta.get("ruleset"),
                    ruleset_version,
                    scanner_version,
                    meta.get("profile"),
                    verdict,
                    json.dumps(counts, sort_keys=True),
                    int(complete),
                    int(tools_ok),
                    report_path,
                    meta.get("scanned_sha") or meta.get("commit"),
                    self.spec,
                    meta.get("report_digest"),
                    meta.get("action"),
                    meta.get("outcome"),
                ),
            )
            return int(cur.lastrowid)

    def has_scan(self, repo: str, sha: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM scans WHERE repo = ? AND sha = ? AND spec=? LIMIT 1",
                (repo, sha, self.spec),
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
                head = self.conn.execute(
                    "SELECT last_seen_sha FROM repos WHERE repo=?", (row["repo"],)
                ).fetchone()
                if self.enqueue(row["repo"], head[0] if head else row["sha"]):
                    queued += 1
        return queued

    def stats(self) -> dict[str, Any]:
        with self._lock:
            scans = int(
                self.conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"]
            )
            repos = int(
                self.conn.execute(
                    "SELECT COUNT(DISTINCT repo) AS n FROM scans"
                ).fetchone()["n"]
            )
            seen = int(
                self.conn.execute("SELECT COUNT(*) AS n FROM repos").fetchone()["n"]
            )
            queue = int(
                self.conn.execute("SELECT COUNT(*) AS n FROM queue").fetchone()["n"]
            )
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
            "failed": self.conn.execute(
                "SELECT COUNT(*) FROM queue WHERE failure IS NOT NULL"
            ).fetchone()[0],
            "verdicts": verdicts,
        }
