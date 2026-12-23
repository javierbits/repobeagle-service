"""Durable discovery, leased work, immutable attempts and provenance."""

from __future__ import annotations

import fcntl
import hashlib
import json
import random
import re
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import specs
from .sources import HOSTS, identity, revision

LATEST_SCHEMA_VERSION = 4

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

PROVENANCE_ALTER = [
    "ALTER TABLE queue ADD COLUMN estimated_cost REAL",
    "ALTER TABLE queue ADD COLUMN reason TEXT",
    "ALTER TABLE queue ADD COLUMN retry_class TEXT",
    "ALTER TABLE queue ADD COLUMN request_generation INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE queue ADD COLUMN lease_generation INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE scans ADD COLUMN started_at TEXT",
    "ALTER TABLE scans ADD COLUMN ended_at TEXT",
    "ALTER TABLE scans ADD COLUMN lease_generation INTEGER",
    "ALTER TABLE scans ADD COLUMN worker TEXT",
    "ALTER TABLE scans ADD COLUMN status TEXT",
    "ALTER TABLE scans ADD COLUMN exit_code INTEGER",
    "ALTER TABLE scans ADD COLUMN tool_inventory TEXT",
    "ALTER TABLE scans ADD COLUMN missing_checks TEXT",
    "ALTER TABLE scans ADD COLUMN bytes INTEGER",
    "ALTER TABLE scans ADD COLUMN spec_json TEXT",
    "ALTER TABLE scans ADD COLUMN raw_digest TEXT",
]

PROVENANCE_TABLES = """
CREATE TABLE IF NOT EXISTS repositories (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    host TEXT NOT NULL,
    owner TEXT NOT NULL,
    name TEXT NOT NULL,
    provider_id TEXT,
    canonical_key TEXT NOT NULL UNIQUE,
    visibility TEXT NOT NULL DEFAULT 'public',
    latest_observed_sha TEXT,
    head_generation INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT,
    updated_at TEXT,
    last_success TEXT,
    last_attempt TEXT,
    next_due TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_repositories_provider_native
    ON repositories(provider, host, provider_id) WHERE provider_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS repository_aliases (
    alias_key TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL REFERENCES repositories(id),
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revisions (
    repo_id TEXT NOT NULL REFERENCES repositories(id),
    sha TEXT NOT NULL,
    first_observed TEXT,
    last_observed TEXT,
    provider_timestamp TEXT,
    manifest_id TEXT,
    availability TEXT,
    PRIMARY KEY(repo_id, sha)
);
CREATE TABLE IF NOT EXISTS head_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id TEXT NOT NULL REFERENCES repositories(id),
    from_sha TEXT,
    to_sha TEXT,
    observed_at TEXT NOT NULL,
    source TEXT,
    confidence TEXT,
    event_key TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_head_events_repo ON head_events(repo_id, id DESC);
CREATE TABLE IF NOT EXISTS scan_specs (
    spec_id TEXT PRIMARY KEY,
    canonical_json TEXT NOT NULL,
    action TEXT,
    tool_provenance TEXT,
    schema_version INTEGER NOT NULL,
    approval TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS current_assessments (
    repo_id TEXT NOT NULL REFERENCES repositories(id),
    action TEXT NOT NULL,
    policy_family TEXT NOT NULL,
    desired_spec TEXT,
    head_generation INTEGER,
    chosen_evidence_id INTEGER,
    release_id TEXT,
    expiry TEXT,
    state TEXT,
    reason TEXT,
    updated_at TEXT,
    PRIMARY KEY(repo_id, action, policy_family)
);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id INTEGER NOT NULL REFERENCES scans(id),
    repo_id TEXT NOT NULL REFERENCES repositories(id),
    sha TEXT NOT NULL,
    action TEXT,
    scope TEXT,
    coverage TEXT,
    head_generation INTEGER,
    spec_hash TEXT,
    raw_digest TEXT NOT NULL,
    disclosure_digest TEXT NOT NULL,
    release_policy TEXT,
    reviewer TEXT NOT NULL,
    policy_revision TEXT NOT NULL,
    decision TEXT NOT NULL,
    reviewed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_repo_sha ON approvals(repo_id, sha, id DESC);
CREATE TABLE IF NOT EXISTS events_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    published_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_outbox_unpublished ON events_outbox(seq) WHERE published_at IS NULL;
CREATE TABLE IF NOT EXISTS consumer_checkpoints (
    consumer TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_queue_due ON queue(spec, failure, lease, expires, available_at, priority, enqueued_at);
CREATE INDEX IF NOT EXISTS idx_scans_repo_sha_spec ON scans(repo, sha, spec, id DESC);
"""


ADMISSION_TABLES = """
CREATE TABLE IF NOT EXISTS admission_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id TEXT,
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    spec TEXT,
    action TEXT,
    decision TEXT NOT NULL,
    reason TEXT,
    priority INTEGER,
    earliest_eligible TEXT,
    estimated_cost REAL,
    provider TEXT,
    observed_at TEXT,
    created_at TEXT NOT NULL,
    event_key TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_admission_decisions_repo ON admission_decisions(repo, created_at DESC);
CREATE TABLE IF NOT EXISTS curated_sources (
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    source_commit TEXT,
    digest TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(name, source_commit, digest)
);
CREATE TABLE IF NOT EXISTS curated_members (
    repo TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    next_due TEXT,
    removed_at TEXT,
    reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_curated_members_due ON curated_members(state, next_due);
CREATE TABLE IF NOT EXISTS discovery_checkpoints (
    provider TEXT NOT NULL,
    stream TEXT NOT NULL,
    cursor TEXT,
    complete_watermark TEXT,
    sweep_id TEXT,
    sweep_started TEXT,
    status TEXT NOT NULL DEFAULT 'idle',
    reason TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(provider, stream)
);
CREATE TABLE IF NOT EXISTS discovery_candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    host TEXT NOT NULL,
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    modified_at TEXT,
    created_at TEXT,
    visibility TEXT,
    future INTEGER NOT NULL DEFAULT 0,
    first_observed TEXT NOT NULL,
    sweep_id TEXT NOT NULL,
    cursor_digest TEXT,
    row_identity TEXT NOT NULL,
    event_key TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL DEFAULT 'candidate'
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_discovery_candidates_sweep
    ON discovery_candidates(provider, repo, sha, modified_at, sweep_id);
CREATE TABLE IF NOT EXISTS manual_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    operator TEXT NOT NULL,
    reason TEXT NOT NULL,
    repo TEXT NOT NULL,
    action TEXT,
    spec TEXT,
    status TEXT NOT NULL DEFAULT 'recorded',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_inbox (
    delivery_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    repo_hint TEXT,
    received_at TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT
);
"""


def utcnow() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(text: str) -> datetime:
    return datetime.fromisoformat(str(text)).astimezone(UTC)


def iso_before(ts: str, **kwargs) -> str:
    return (parse_ts(ts) - timedelta(**kwargs)).strftime("%Y-%m-%dT%H:%M:%SZ")


def repository_id(repo: str) -> str:
    host, owner, name = identity(repo)
    provider = HOSTS[host]
    raw = f"{provider}\x00{host}\x00{owner}\x00{name}".encode("utf-8")
    return "repo:" + hashlib.sha256(raw).hexdigest()[:24]


def schema_version(conn: sqlite3.Connection) -> int | None:
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not tables:
        return None
    if "meta" in tables:
        row = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if row is not None and row[0] is not None:
            try:
                return int(row[0])
            except (TypeError, ValueError):
                return 0
    if "scans" in tables:
        columns = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
        return 1 if "spec" in columns else 0
    return 0


def apply_provenance_schema(conn: sqlite3.Connection) -> None:
    """Add v2 columns and tables.  Assumes a transaction is managed by caller."""
    queue_cols = {r[1] for r in conn.execute("PRAGMA table_info(queue)")}
    scan_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    for statement in PROVENANCE_ALTER:
        table, _, column = statement.split()[2], None, statement.split()[5]
        cols = queue_cols if table == "queue" else scan_cols
        if column not in cols:
            conn.execute(statement)
            cols.add(column)
    for statement in _split_sql(PROVENANCE_TABLES):
        conn.execute(statement)
    conn.execute(
        "INSERT INTO meta(key,value) VALUES('schema_version',?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        ("2",),
    )


def apply_admission_schema(conn: sqlite3.Connection) -> None:
    """Add v3 admission, discovery, curated, manual and webhook tables."""
    for statement in _split_sql(ADMISSION_TABLES):
        conn.execute(statement)
    conn.execute(
        "INSERT INTO meta(key,value) VALUES('schema_version',?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        ("3",),
    )


V4_ALTER = [
    ("discovery_candidates", "source", "TEXT NOT NULL DEFAULT 'recent'"),
    ("discovery_candidates", "deferred_until", "TEXT"),
    ("discovery_checkpoints", "last_modified", "TEXT"),
    ("approvals", "reason", "TEXT"),
]


def apply_operations_schema(conn: sqlite3.Connection) -> None:
    """Add v4 columns for provenance, deferred work and restart-safe ordering."""
    for table, column, ddl in V4_ALTER:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    conn.execute(
        "INSERT INTO meta(key,value) VALUES('schema_version',?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        ("4",),
    )


def _split_sql(script: str) -> list[str]:
    """Split simple DDL statements (no triggers in PROVENANCE_TABLES)."""
    return [part.strip() for part in script.split(";") if part.strip()]


class State:
    def __init__(self, path: str | Path, spec="legacy"):
        self.spec = spec
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._lock_handle = None
        if str(self.path) != ":memory:":
            self._lock_handle = open(str(self.path) + ".lock", "a+")
            fcntl.flock(self._lock_handle.fileno(), fcntl.LOCK_SH)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA busy_timeout=5000")
            version = schema_version(self.conn)
            if version is None:
                self.conn.executescript(SCHEMA)
                apply_provenance_schema(self.conn)
                apply_admission_schema(self.conn)
                apply_operations_schema(self.conn)
                self.conn.commit()
            elif version != LATEST_SCHEMA_VERSION:
                self.conn.close()
                if self._lock_handle is not None:
                    fcntl.flock(self._lock_handle.fileno(), fcntl.LOCK_UN)
                    self._lock_handle.close()
                    self._lock_handle = None
                raise RuntimeError(
                    "Run python -m rb_service.migrate DATABASE --apply before opening "
                    f"state at schema version {version}"
                )
            else:
                violations = self.conn.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    self.conn.close()
                    if self._lock_handle is not None:
                        fcntl.flock(self._lock_handle.fileno(), fcntl.LOCK_UN)
                        self._lock_handle.close()
                        self._lock_handle = None
                    raise RuntimeError("foreign key violation in state database")

    def close(self) -> None:
        with self._lock:
            self.conn.close()
            if self._lock_handle is not None:
                try:
                    fcntl.flock(self._lock_handle.fileno(), fcntl.LOCK_UN)
                finally:
                    self._lock_handle.close()
                    self._lock_handle = None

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

    def delete_meta(self, key: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM meta WHERE key = ?", (key,))
            self.conn.commit()

    def compare_and_set_meta(self, key: str, expected: str | None, value: str | None) -> bool:
        """Atomically replace a meta value only if it still matches expected."""
        with self._lock, self.conn:
            if value is None:
                if expected is None:
                    self.conn.execute("DELETE FROM meta WHERE key = ? AND value IS NULL", (key,))
                    return (
                        self.conn.execute("SELECT 1 FROM meta WHERE key = ?", (key,)).fetchone()
                        is None
                    )
                cur = self.conn.execute(
                    "DELETE FROM meta WHERE key = ? AND value = ?",
                    (key, expected),
                )
                return cur.rowcount == 1
            if expected is None:
                cur = self.conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING",
                    (key, value),
                )
                return cur.rowcount == 1
            cur = self.conn.execute(
                "UPDATE meta SET value = ? WHERE key = ? AND value = ?",
                (value, key, expected),
            )
            return cur.rowcount == 1

    # -- repositories / observations --------------------------------------
    def _ensure_repository_locked(
        self,
        repo: str,
        *,
        visibility: str | None = None,
        provider_id: str | None = None,
        now: str | None = None,
    ) -> sqlite3.Row:
        host, owner, name = identity(repo)
        provider = HOSTS[host]
        now = now or utcnow()
        row = self.conn.execute(
            "SELECT * FROM repositories WHERE canonical_key=?", (repo,)
        ).fetchone()
        if row is None:
            alias = self.conn.execute(
                "SELECT r.* FROM repository_aliases a JOIN repositories r ON r.id=a.repo_id "
                "WHERE a.alias_key=?",
                (repo,),
            ).fetchone()
            row = alias
        if row is None and provider_id:
            row = self.conn.execute(
                "SELECT * FROM repositories WHERE provider=? AND host=? AND provider_id=?",
                (provider, host, provider_id),
            ).fetchone()
        if row is None:
            rid = repository_id(repo)
            self.conn.execute(
                "INSERT INTO repositories(id,provider,host,owner,name,provider_id,"
                "canonical_key,visibility,head_generation,first_seen,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,0,?,?)",
                (
                    rid,
                    provider,
                    host,
                    owner,
                    name,
                    provider_id,
                    repo,
                    visibility or "public",
                    now,
                    now,
                ),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO repository_aliases(alias_key,repo_id,reason,created_at) "
                "VALUES(?,?,?,?)",
                (repo, rid, "initial", now),
            )
            row = self.conn.execute("SELECT * FROM repositories WHERE id=?", (rid,)).fetchone()
        else:
            rid = row["id"]
            if row["canonical_key"] != repo:
                self.conn.execute(
                    "INSERT OR IGNORE INTO repository_aliases(alias_key,repo_id,reason,created_at) "
                    "VALUES(?,?,?,?)",
                    (repo, rid, "alias", now),
                )
            if visibility is not None and row["visibility"] != visibility:
                self.conn.execute(
                    "UPDATE repositories SET visibility=?, updated_at=? WHERE id=?",
                    (visibility, now, rid),
                )
            if provider_id and not row["provider_id"]:
                self.conn.execute(
                    "UPDATE repositories SET provider_id=? WHERE id=?",
                    (provider_id, rid),
                )
            row = self.conn.execute("SELECT * FROM repositories WHERE id=?", (rid,)).fetchone()
        return row

    def resolve_repository_id(self, repo: str) -> str | None:
        identity(repo)
        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM repositories WHERE canonical_key=?", (repo,)
            ).fetchone()
            if row:
                return row["id"]
            alias = self.conn.execute(
                "SELECT repo_id FROM repository_aliases WHERE alias_key=?", (repo,)
            ).fetchone()
            return alias["repo_id"] if alias else None

    def repository(self, repo: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM repositories WHERE canonical_key=?", (repo,)
            ).fetchone()
            if row is None:
                alias = self.conn.execute(
                    "SELECT r.* FROM repository_aliases a JOIN repositories r ON r.id=a.repo_id "
                    "WHERE a.alias_key=?",
                    (repo,),
                ).fetchone()
                row = alias
            return dict(row) if row else None

    def list_repositories(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                dict(r)
                for r in self.conn.execute(
                    "SELECT * FROM repositories ORDER BY canonical_key"
                ).fetchall()
            ]

    def record_observation(
        self,
        repo: str,
        sha: str,
        last_modified: str | None = None,
        *,
        visibility: str = "public",
        source: str = "observe",
        observed_at: str | None = None,
        provider_id: str | None = None,
        expected_generation: int | None = None,
        expected_visibility: str | None = None,
        expected_absent: bool = False,
        next_due: str | None = None,
    ) -> dict[str, Any]:
        """Atomically record visibility, head, revision, invalidation and outbox."""
        identity(repo)
        revision(sha)
        now = observed_at or utcnow()
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                if (
                    expected_generation is not None
                    or expected_visibility is not None
                    or expected_absent
                ):
                    existing = self.conn.execute(
                        "SELECT r.* FROM repositories r WHERE r.canonical_key=? "
                        "UNION SELECT r.* FROM repository_aliases a JOIN repositories r "
                        "ON r.id=a.repo_id WHERE a.alias_key=? LIMIT 1",
                        (repo, repo),
                    ).fetchone()
                    if existing is None or provider_id:
                        if existing is None and provider_id:
                            existing = self.conn.execute(
                                "SELECT * FROM repositories WHERE provider=? AND host=? "
                                "AND provider_id=?",
                                (
                                    HOSTS[identity(repo)[0]],
                                    identity(repo)[0],
                                    provider_id,
                                ),
                            ).fetchone()
                    conflict = False
                    if expected_absent:
                        conflict = existing is not None
                    elif existing is None:
                        conflict = (
                            expected_generation not in (None, 0) or expected_visibility is not None
                        )
                    else:
                        if expected_generation is not None and int(
                            existing["head_generation"] or 0
                        ) != int(expected_generation):
                            conflict = True
                        elif (
                            expected_visibility is not None
                            and existing["visibility"] != expected_visibility
                        ):
                            conflict = True
                    if conflict:
                        self.conn.rollback()
                        return {
                            "applied": False,
                            "repo_id": existing["id"] if existing is not None else None,
                            "previous_sha": existing["latest_observed_sha"]
                            if existing is not None
                            else None,
                            "observed_sha": sha,
                            "head_generation": int(existing["head_generation"] or 0)
                            if existing is not None
                            else None,
                            "transitioned": False,
                        }
                existing_visibility_row = self.conn.execute(
                    "SELECT r.visibility FROM repositories r WHERE r.canonical_key=? "
                    "UNION SELECT r.visibility FROM repository_aliases a "
                    "JOIN repositories r ON r.id=a.repo_id WHERE a.alias_key=? LIMIT 1",
                    (repo, repo),
                ).fetchone()
                previous_visibility = (
                    existing_visibility_row["visibility"]
                    if existing_visibility_row is not None
                    else None
                )
                rep = self._ensure_repository_locked(
                    repo,
                    visibility=visibility,
                    provider_id=provider_id,
                    now=now,
                )
                rid = rep["id"]
                canonical_repo = rep["canonical_key"]
                current_generation = int(rep["head_generation"] or 0)
                previous = rep["latest_observed_sha"]
                transitioned = previous != sha
                generation = current_generation
                if transitioned:
                    generation += 1
                    self.conn.execute(
                        "UPDATE repositories SET latest_observed_sha=?, head_generation=?, "
                        "visibility=?, updated_at=?, next_due=COALESCE(?, next_due) WHERE id=?",
                        (sha, generation, visibility, now, next_due, rid),
                    )
                    self.conn.execute(
                        "INSERT OR IGNORE INTO head_events(repo_id,from_sha,to_sha,observed_at,"
                        "source,confidence,event_key) VALUES(?,?,?,?,?,?,?)",
                        (
                            rid,
                            previous,
                            sha,
                            now,
                            source,
                            "confirmed",
                            f"{rid}:{generation}:{sha}",
                        ),
                    )
                    self._outbox_locked(
                        f"head:{rid}:{generation}:{sha}",
                        "head_observed",
                        {
                            "repo_id": rid,
                            "repo": repo,
                            "from_sha": previous,
                            "to_sha": sha,
                            "generation": generation,
                            "source": source,
                            "visibility": visibility,
                            "observed_at": now,
                        },
                        now,
                    )
                    invalidate_reason = (
                        "head_changed" if visibility == "public" else f"visibility:{visibility}"
                    )
                    invalidated = self.conn.execute(
                        "UPDATE current_assessments SET state=?, reason=?, "
                        "head_generation=?, updated_at=? WHERE repo_id=?",
                        (
                            "pending" if visibility == "public" else "withdrawn",
                            invalidate_reason,
                            generation,
                            now,
                            rid,
                        ),
                    )
                    if invalidated.rowcount:
                        self._outbox_locked(
                            f"invalidate:{rid}:{generation}:{sha}",
                            "assessment_invalidated",
                            {
                                "repo_id": rid,
                                "repo": repo,
                                "sha": sha,
                                "generation": generation,
                                "reason": invalidate_reason,
                                "observed_at": now,
                            },
                            now,
                        )
                    if previous:
                        self._revoke_approvals_locked(rid, "head_changed", now, sha=previous)
                else:
                    if visibility != previous_visibility:
                        generation = current_generation + 1
                    self.conn.execute(
                        "UPDATE repositories SET visibility=?, head_generation=?, "
                        "updated_at=?, next_due=COALESCE(?, next_due) WHERE id=?",
                        (visibility, generation, now, next_due, rid),
                    )
                    if visibility != "public":
                        self.conn.execute(
                            "UPDATE current_assessments SET state='withdrawn', reason=?, "
                            "updated_at=? WHERE repo_id=?",
                            (f"visibility:{visibility}", now, rid),
                        )
                        self._revoke_approvals_locked(rid, f"visibility:{visibility}", now)
                    if visibility != previous_visibility:
                        self._touch_change_locked(canonical_repo)
                # Legacy table kept in sync for existing publisher/poller paths.
                self.conn.execute(
                    "INSERT INTO repos(repo, last_seen_sha, last_modified, first_seen, updated_at) "
                    "VALUES(?, ?, ?, ?, ?) "
                    "ON CONFLICT(repo) DO UPDATE SET last_seen_sha = excluded.last_seen_sha, "
                    "last_modified = excluded.last_modified, updated_at = excluded.updated_at",
                    (canonical_repo, sha, last_modified, now, now),
                )
                self.conn.execute(
                    "INSERT INTO revisions(repo_id,sha,first_observed,last_observed,"
                    "provider_timestamp,availability) VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(repo_id,sha) DO UPDATE SET last_observed=excluded.last_observed, "
                    "provider_timestamp=COALESCE(excluded.provider_timestamp, provider_timestamp), "
                    "availability=excluded.availability",
                    (rid, sha, now, now, last_modified, "observed"),
                )
                self.conn.commit()
                return {
                    "applied": True,
                    "repo_id": rid,
                    "previous_sha": previous,
                    "observed_sha": sha,
                    "head_generation": generation,
                    "transitioned": transitioned,
                }
            except Exception:
                self.conn.rollback()
                raise

    def upsert_repo(self, repo: str, sha: str, last_modified: str | None) -> None:
        self.record_observation(repo, sha, last_modified, source="upsert")

    def set_visibility(
        self,
        repo: str,
        visibility: str,
        *,
        source: str = "observe",
        observed_at: str | None = None,
        expected_generation: int | None = None,
        expected_visibility: str | None = None,
        expected_absent: bool = False,
    ) -> bool:
        identity(repo)
        now = observed_at or utcnow()
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self.conn.execute(
                    "SELECT r.* FROM repositories r WHERE r.canonical_key=? "
                    "UNION SELECT r.* FROM repository_aliases a JOIN repositories r "
                    "ON r.id=a.repo_id WHERE a.alias_key=? LIMIT 1",
                    (repo, repo),
                ).fetchone()
                if expected_absent:
                    if existing is not None:
                        self.conn.rollback()
                        return False
                elif existing is None:
                    if expected_generation not in (None, 0) or expected_visibility is not None:
                        self.conn.rollback()
                        return False
                else:
                    if expected_generation is not None and int(
                        existing["head_generation"] or 0
                    ) != int(expected_generation):
                        self.conn.rollback()
                        return False
                    if (
                        expected_visibility is not None
                        and existing["visibility"] != expected_visibility
                    ):
                        self.conn.rollback()
                        return False
                rep = self._ensure_repository_locked(repo, visibility=visibility, now=now)
                rid = rep["id"]
                canonical_repo = rep["canonical_key"]
                new_generation = int(existing["head_generation"] or 0) if existing else 0
                if existing is not None and existing["visibility"] != visibility:
                    new_generation += 1
                self.conn.execute(
                    "UPDATE repositories SET visibility=?, head_generation=?, updated_at=? WHERE id=?",
                    (visibility, new_generation, now, rid),
                )
                if visibility != "public":
                    changed = self.conn.execute(
                        "UPDATE current_assessments SET state='withdrawn', reason=?, updated_at=? "
                        "WHERE repo_id=?",
                        (f"visibility:{visibility}", now, rid),
                    )
                    self._revoke_approvals_locked(rid, f"visibility:{visibility}", now)
                    self._outbox_locked(
                        f"visibility:{rid}:{visibility}:{now}",
                        "visibility_changed",
                        {
                            "repo_id": rid,
                            "repo": repo,
                            "visibility": visibility,
                            "source": source,
                            "invalidated": changed.rowcount,
                            "observed_at": now,
                        },
                        now,
                    )
                self._touch_change_locked(canonical_repo)
                self.conn.commit()
                return True
            except Exception:
                self.conn.rollback()
                raise

    def rename_repository(
        self, old_repo: str, new_repo: str, *, provider_id: str | None = None
    ) -> dict[str, Any]:
        old_host, _, _ = identity(old_repo)
        new_host, _, _ = identity(new_repo)
        if old_host != new_host:
            raise ValueError("renames cannot change provider host")
        now = utcnow()
        with self._lock, self.conn:
            old_row = self.conn.execute(
                "SELECT * FROM repositories WHERE canonical_key=?", (old_repo,)
            ).fetchone()
            if old_row is None:
                alias = self.conn.execute(
                    "SELECT repo_id FROM repository_aliases WHERE alias_key=?",
                    (old_repo,),
                ).fetchone()
                if alias:
                    old_row = self.conn.execute(
                        "SELECT * FROM repositories WHERE id=?", (alias["repo_id"],)
                    ).fetchone()
            if old_row is None:
                raise ValueError("unknown repository for rename")
            conflict = self.conn.execute(
                "SELECT id FROM repositories WHERE canonical_key=? AND id!=?",
                (new_repo, old_row["id"]),
            ).fetchone()
            if conflict:
                raise ValueError("target canonical key already exists")
            host, owner, name = identity(new_repo)
            old_canonical = old_row["canonical_key"]
            self.conn.execute(
                "UPDATE repositories SET canonical_key=?, owner=?, name=?, "
                "provider_id=COALESCE(?, provider_id), updated_at=? WHERE id=?",
                (new_repo, owner, name, provider_id, now, old_row["id"]),
            )
            for alias_key in {old_repo, old_canonical, new_repo}:
                self.conn.execute(
                    "INSERT INTO repository_aliases(alias_key,repo_id,reason,created_at) "
                    "VALUES(?,?,?,?) ON CONFLICT(alias_key) DO UPDATE SET repo_id=excluded.repo_id",
                    (alias_key, old_row["id"], "renamed", now),
                )
            self.conn.execute(
                "UPDATE OR REPLACE repos SET repo=? WHERE repo=?",
                (new_repo, old_canonical),
            )
            for touched in {old_repo, old_canonical, new_repo}:
                self._touch_change_locked(touched)
            self._outbox_locked(
                f"rename:{old_row['id']}:{old_repo}:{new_repo}",
                "repository_renamed",
                {
                    "repo_id": old_row["id"],
                    "from_key": old_repo,
                    "to_key": new_repo,
                    "provider_id": provider_id or old_row["provider_id"],
                    "observed_at": now,
                },
                now,
            )
            return {
                "repo_id": old_row["id"],
                "from_key": old_repo,
                "to_key": new_repo,
            }

    # -- outbox -----------------------------------------------------------
    def _touch_change_locked(self, repo: str) -> None:
        self.conn.execute("DELETE FROM changes WHERE repo=?", (repo,))
        self.conn.execute("INSERT INTO changes(repo) VALUES(?)", (repo,))

    def _outbox_locked(
        self, idempotency_key: str, kind: str, payload: dict[str, Any], now: str
    ) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO events_outbox(idempotency_key,kind,payload,created_at) "
            "VALUES(?,?,?,?)",
            (idempotency_key, kind, json.dumps(payload, sort_keys=True), now),
        )

    def record_event(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str,
        now: str | None = None,
    ) -> None:
        with self._lock, self.conn:
            self._outbox_locked(idempotency_key, kind, payload, now or utcnow())

    def pending_outbox(self, consumer: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self.conn:
            row = self.conn.execute(
                "SELECT last_seq FROM consumer_checkpoints WHERE consumer=?",
                (consumer,),
            ).fetchone()
            last = int(row["last_seq"]) if row else 0
            max_seq = int(
                self.conn.execute("SELECT COALESCE(MAX(seq),0) FROM events_outbox").fetchone()[0]
            )
            if last > max_seq:
                # A restored database can have a lower sequence.  Replay with
                # idempotency keys; the receiver deduplicates.
                last = 0
                self.conn.execute(
                    "INSERT INTO consumer_checkpoints(consumer,last_seq,updated_at) "
                    "VALUES(?,0,?) ON CONFLICT(consumer) DO UPDATE SET last_seq=0, "
                    "updated_at=excluded.updated_at",
                    (consumer, utcnow()),
                )
            rows = self.conn.execute(
                "SELECT * FROM events_outbox WHERE seq>? ORDER BY seq LIMIT ?",
                (last, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_outbox_published(self, seq: int) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE events_outbox SET published_at=COALESCE(published_at,?), "
                "attempts=attempts+1 WHERE seq=?",
                (utcnow(), int(seq)),
            )

    def advance_consumer(self, consumer: str, seq: int) -> None:
        now = utcnow()
        with self._lock, self.conn:
            row = self.conn.execute(
                "SELECT last_seq FROM consumer_checkpoints WHERE consumer=?",
                (consumer,),
            ).fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO consumer_checkpoints(consumer,last_seq,updated_at) VALUES(?,?,?)",
                    (consumer, int(seq), now),
                )
            elif int(row["last_seq"]) < int(seq):
                self.conn.execute(
                    "UPDATE consumer_checkpoints SET last_seq=?, updated_at=? WHERE consumer=?",
                    (int(seq), now, consumer),
                )

    # -- specs / assessments / approvals ----------------------------------
    def register_spec(self, doc: dict[str, Any], *, approval: str | None = None) -> str:
        fid = specs.fingerprint(doc)
        version = specs.spec_schema_version(fid)
        action = specs.infer_action(doc)
        now = utcnow()
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO scan_specs(spec_id,canonical_json,action,"
                "tool_provenance,schema_version,approval,created_at) VALUES(?,?,?,?,?,?,?)",
                (
                    fid,
                    specs.canonical_json(doc),
                    action,
                    json.dumps(doc.get("tool_versions") or {}, sort_keys=True),
                    version,
                    approval,
                    now,
                ),
            )
        return fid

    def attempt_bindings(self, attempt_id: int) -> dict[str, Any]:
        """Derive immutable approval bindings from a stored attempt."""
        if not isinstance(attempt_id, int) or isinstance(attempt_id, bool) or attempt_id <= 0:
            raise ValueError("invalid attempt id")
        with self._lock:
            scan = self.conn.execute("SELECT * FROM scans WHERE id=?", (attempt_id,)).fetchone()
            if scan is None:
                raise ValueError("unknown attempt")
            if scan["status"] != "completed":
                raise ValueError("attempt is not eligible")
            if not scan["report_digest"]:
                raise ValueError("attempt has no report digest")
            if not scan["action"]:
                raise ValueError("attempt has no action")
            scope = "repository"
            if scan["spec_json"]:
                try:
                    spec_doc = json.loads(scan["spec_json"])
                    if isinstance(spec_doc, dict) and isinstance(spec_doc.get("selection"), str):
                        scope = spec_doc["selection"]
                except ValueError:
                    pass
            try:
                missing = json.loads(scan["missing_checks"] or "[]")
            except ValueError:
                missing = []
            coverage = json.dumps(
                {
                    "complete": bool(scan["complete"]),
                    "tools_ok": bool(scan["tools_ok"]),
                    "missing_checks": missing,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            rep = self._resolve_repository_row(scan["repo"])
            return {
                "repo": scan["repo"],
                "repo_id": rep["id"] if rep else None,
                "sha": scan["sha"],
                "action": scan["action"],
                "spec_hash": scan["spec"],
                "scope": scope,
                "coverage": coverage,
                "raw_digest": scan["report_digest"],
                "outcome": scan["outcome"],
                "head_generation": int(rep["head_generation"] or 0) if rep else None,
                "visibility": rep["visibility"] if rep else None,
                "latest_observed_sha": rep["latest_observed_sha"] if rep else None,
            }

    def _resolve_repository_row(self, repo: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT r.* FROM repositories r WHERE r.canonical_key=? "
            "UNION SELECT r.* FROM repository_aliases a JOIN repositories r "
            "ON r.id=a.repo_id WHERE a.alias_key=? LIMIT 1",
            (repo, repo),
        ).fetchone()

    def select_assessment(
        self,
        repo: str,
        *,
        action: str,
        policy_family: str,
        attempt_id: int,
        spec: str,
        head_generation: int,
        release_id: str | None = None,
        expiry: str | None = None,
        state: str = "verified",
        reason: str | None = None,
    ) -> bool:
        """Conditionally select an attempt only if it is still the current head."""
        now = utcnow()
        identity(repo)
        if not isinstance(attempt_id, int) or isinstance(attempt_id, bool) or attempt_id <= 0:
            return False
        if (
            not isinstance(head_generation, int)
            or isinstance(head_generation, bool)
            or head_generation < 0
        ):
            return False
        if spec != self.spec:
            return False
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                rep = self._ensure_repository_locked(repo, now=now)
                rid = rep["id"]
                if rep["visibility"] != "public":
                    self.conn.rollback()
                    return False
                if int(rep["head_generation"] or 0) != head_generation:
                    self.conn.rollback()
                    return False
                scan = self.conn.execute(
                    "SELECT * FROM scans WHERE id=? AND repo=?",
                    (attempt_id, repo),
                ).fetchone()
                if scan is None:
                    self.conn.rollback()
                    return False
                if rep["latest_observed_sha"] != scan["sha"]:
                    self.conn.rollback()
                    return False
                if scan["status"] != "completed":
                    self.conn.rollback()
                    return False
                if scan["action"] != action or scan["spec"] != spec:
                    self.conn.rollback()
                    return False
                latest_attempt = self.conn.execute(
                    "SELECT max(id) FROM scans WHERE repo=? AND sha=? AND action=? "
                    "AND status='completed'",
                    (repo, scan["sha"], action),
                ).fetchone()[0]
                if latest_attempt != attempt_id:
                    self.conn.rollback()
                    return False
                if scan["outcome"] == "ALLOW":
                    try:
                        missing = json.loads(scan["missing_checks"] or "[]")
                    except ValueError:
                        self.conn.rollback()
                        return False
                    if not scan["complete"] or not scan["tools_ok"] or missing:
                        self.conn.rollback()
                        return False
                self.conn.execute(
                    "INSERT INTO current_assessments(repo_id,action,policy_family,desired_spec,"
                    "head_generation,chosen_evidence_id,release_id,expiry,state,reason,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(repo_id,action,policy_family) DO UPDATE SET "
                    "desired_spec=excluded.desired_spec, head_generation=excluded.head_generation, "
                    "chosen_evidence_id=excluded.chosen_evidence_id, release_id=excluded.release_id, "
                    "expiry=excluded.expiry, state=excluded.state, reason=excluded.reason, "
                    "updated_at=excluded.updated_at",
                    (
                        rid,
                        action,
                        policy_family,
                        spec,
                        head_generation,
                        attempt_id,
                        release_id,
                        expiry,
                        state,
                        reason,
                        now,
                    ),
                )
                self._outbox_locked(
                    f"assessment:{rid}:{action}:{policy_family}:{attempt_id}:{head_generation}",
                    "assessment_selected",
                    {
                        "repo_id": rid,
                        "repo": repo,
                        "action": action,
                        "policy_family": policy_family,
                        "attempt_id": attempt_id,
                        "spec": spec,
                        "head_generation": head_generation,
                        "release_id": release_id,
                        "state": state,
                        "observed_at": now,
                    },
                    now,
                )
                self.conn.commit()
                return True
            except Exception:
                self.conn.rollback()
                raise

    def current_assessment(
        self, repo: str, action: str = "load", policy_family: str = "builtin"
    ) -> dict[str, Any] | None:
        rid = self.resolve_repository_id(repo)
        if not rid:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM current_assessments WHERE repo_id=? AND action=? "
                "AND policy_family=?",
                (rid, action, policy_family),
            ).fetchone()
            return dict(row) if row else None

    def invalidate_assessments(self, repo: str, reason: str, *, sha: str | None = None) -> int:
        rid = self.resolve_repository_id(repo)
        if not rid:
            return 0
        now = utcnow()
        with self._lock, self.conn:
            if sha is None:
                cur = self.conn.execute(
                    "UPDATE current_assessments SET state='withdrawn', reason=?, "
                    "updated_at=? WHERE repo_id=?",
                    (reason, now, rid),
                )
            else:
                cur = self.conn.execute(
                    "UPDATE current_assessments SET state='withdrawn', reason=?, "
                    "updated_at=? WHERE repo_id=? AND chosen_evidence_id IN ("
                    "SELECT id FROM scans WHERE repo=? AND sha=?)",
                    (reason, now, rid, repo, sha),
                )
            return int(cur.rowcount)

    def record_approval(
        self,
        *,
        attempt_id: int,
        repo: str,
        sha: str,
        raw_digest: str | None = None,
        disclosure_digest: str,
        reviewer: str,
        policy_revision: str,
        decision: str,
        action: str | None = None,
        scope: str | None = None,
        coverage: str | None = None,
        head_generation: int | None = None,
        spec_hash: str | None = None,
        release_policy: str | None = None,
        reason: str | None = None,
    ) -> int:
        identity(repo)
        revision(sha)
        if decision not in ("approved", "rejected", "revoked"):
            raise ValueError("invalid approval decision")
        if not reviewer or not policy_revision:
            raise ValueError("reviewer and policy revision are required")
        if not isinstance(disclosure_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", disclosure_digest
        ):
            raise ValueError("valid disclosure digest is required")
        if not release_policy:
            raise ValueError("release policy is required")
        for field, value in (
            ("raw_digest", raw_digest),
            ("action", action),
            ("scope", scope),
            ("coverage", coverage),
            ("head_generation", head_generation),
            ("spec_hash", spec_hash),
        ):
            if value in (None, ""):
                raise ValueError(f"{field} binding is required")
        if not isinstance(attempt_id, int) or isinstance(attempt_id, bool) or attempt_id <= 0:
            raise ValueError("invalid attempt id")
        if (
            not isinstance(head_generation, int)
            or isinstance(head_generation, bool)
            or head_generation < 0
        ):
            raise ValueError("invalid head generation binding")
        now = utcnow()
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                bindings = self.attempt_bindings(attempt_id)
                if bindings["repo"] != repo or bindings["sha"] != sha:
                    raise ValueError("attempt repository or revision mismatch")
                if raw_digest != bindings["raw_digest"]:
                    raise ValueError("raw digest does not match attempt")
                if action != bindings["action"]:
                    raise ValueError("action does not match attempt")
                if spec_hash != bindings["spec_hash"]:
                    raise ValueError("specification does not match attempt")
                if spec_hash != self.spec:
                    raise ValueError("attempt specification is not active")
                if scope != bindings["scope"]:
                    raise ValueError("scope does not match attempt")
                if coverage != bindings["coverage"]:
                    raise ValueError("coverage does not match attempt")
                rep = self._ensure_repository_locked(repo, now=now)
                if rep["latest_observed_sha"] != sha:
                    raise ValueError("attempt is not the current observed head")
                if rep["visibility"] != "public":
                    raise ValueError("repository is not public")
                current_generation = int(rep["head_generation"] or 0)
                if head_generation != current_generation:
                    raise ValueError("head generation mismatch")
                latest_attempt = self.conn.execute(
                    "SELECT max(id) FROM scans WHERE repo=? AND sha=? "
                    "AND action=? AND status='completed'",
                    (repo, sha, bindings["action"]),
                ).fetchone()[0]
                if latest_attempt != attempt_id:
                    raise ValueError("attempt is superseded by a newer completed attempt")
                cur = self.conn.execute(
                    "INSERT INTO approvals(attempt_id,repo_id,sha,action,scope,coverage,"
                    "head_generation,spec_hash,raw_digest,disclosure_digest,release_policy,"
                    "reviewer,policy_revision,decision,reviewed_at,reason) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        attempt_id,
                        rep["id"],
                        sha,
                        bindings["action"],
                        bindings["scope"],
                        bindings["coverage"],
                        current_generation,
                        bindings["spec_hash"],
                        bindings["raw_digest"],
                        disclosure_digest,
                        release_policy,
                        reviewer,
                        policy_revision,
                        decision,
                        now,
                        reason,
                    ),
                )
                self.conn.commit()
                return int(cur.lastrowid)
            except Exception:
                self.conn.rollback()
                raise

    def _revoke_approvals_locked(
        self,
        repo_id: str,
        reason: str,
        now: str,
        *,
        sha: str | None = None,
        reviewer: str = "system",
    ) -> int:
        query = "SELECT * FROM approvals WHERE repo_id=? AND decision='approved'"
        args: list[Any] = [repo_id]
        if sha is not None:
            query += " AND sha=?"
            args.append(sha)
        rows = self.conn.execute(query + " ORDER BY id", args).fetchall()
        for row in rows:
            self.conn.execute(
                "INSERT INTO approvals(attempt_id,repo_id,sha,action,scope,coverage,"
                "head_generation,spec_hash,raw_digest,disclosure_digest,release_policy,"
                "reviewer,policy_revision,decision,reviewed_at,reason) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    row["attempt_id"],
                    row["repo_id"],
                    row["sha"],
                    row["action"],
                    row["scope"],
                    row["coverage"],
                    row["head_generation"],
                    row["spec_hash"],
                    row["raw_digest"],
                    row["disclosure_digest"],
                    row["release_policy"],
                    reviewer,
                    row["policy_revision"],
                    "revoked",
                    now,
                    reason,
                ),
            )
        return len(rows)

    def complete_withdrawal(
        self,
        repo: str,
        sha: str,
        reason: str,
        marker_key: str,
        expected_marker_raw: str | None,
        settled_marker_raw: str | None,
    ) -> bool:
        """Atomically revoke approvals, invalidate assessments and settle marker."""
        rid = self.resolve_repository_id(repo)
        now = utcnow()
        with self._lock:
            try:
                if not self.conn.in_transaction:
                    self.conn.execute("BEGIN IMMEDIATE")
                row = self.conn.execute(
                    "SELECT value FROM meta WHERE key = ?", (marker_key,)
                ).fetchone()
                current = row["value"] if row else None
                if current != expected_marker_raw:
                    self.conn.rollback()
                    return False
                if rid:
                    count = self._revoke_approvals_locked(
                        rid,
                        f"withdrawn:{reason}",
                        now,
                        sha=sha,
                        reviewer="withdrawal",
                    )
                    if count:
                        self._outbox_locked(
                            f"approval-revoked:{rid}:{sha}:{now}",
                            "approval_revoked",
                            {
                                "repo_id": rid,
                                "repo": repo,
                                "sha": sha,
                                "reason": f"withdrawn:{reason}",
                            },
                            now,
                        )
                    self.conn.execute(
                        "UPDATE current_assessments SET state='withdrawn', reason=?, "
                        "updated_at=? WHERE repo_id=? AND chosen_evidence_id IN ("
                        "SELECT id FROM scans WHERE repo=? AND sha=?)",
                        (f"withdrawn:{reason}", now, rid, repo, sha),
                    )
                if settled_marker_raw is None:
                    self.conn.execute("DELETE FROM meta WHERE key = ?", (marker_key,))
                else:
                    self.conn.execute(
                        "INSERT INTO meta(key, value) VALUES(?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (marker_key, settled_marker_raw),
                    )
                self.conn.commit()
                return True
            except Exception:
                self.conn.rollback()
                raise

    def revoke_approvals(
        self, repo: str, sha: str, reason: str, *, reviewer: str = "withdrawal"
    ) -> int:
        """Persist revocation rows superseding prior approvals for this revision."""
        rid = self.resolve_repository_id(repo)
        if not rid:
            return 0
        now = utcnow()
        with self._lock, self.conn:
            count = self._revoke_approvals_locked(rid, reason, now, sha=sha, reviewer=reviewer)
            if count:
                self._outbox_locked(
                    f"approval-revoked:{rid}:{sha}:{now}",
                    "approval_revoked",
                    {"repo_id": rid, "repo": repo, "sha": sha, "reason": reason},
                    now,
                )
            return count

    def valid_approval(
        self,
        repo: str,
        sha: str,
        raw_digest: str,
        disclosure_digest: str | None = None,
        *,
        attempt_id: int | None = None,
        action: str | None = None,
        spec_hash: str | None = None,
        release_policy: str | None = None,
        head_generation: int | None = None,
        scope: str | None = None,
        coverage: str | None = None,
    ) -> dict[str, Any] | None:
        rid = self.resolve_repository_id(repo)
        if not rid:
            return None
        with self._lock:
            rep = self.conn.execute("SELECT * FROM repositories WHERE id=?", (rid,)).fetchone()
            if rep is None or rep["visibility"] != "public" or rep["latest_observed_sha"] != sha:
                return None
            query = "SELECT * FROM approvals WHERE repo_id=? AND sha=? AND raw_digest=?"
            args: list[Any] = [rid, sha, raw_digest]
            if disclosure_digest is not None:
                query += " AND disclosure_digest=?"
                args.append(disclosure_digest)
            if attempt_id is not None:
                if not isinstance(attempt_id, int) or isinstance(attempt_id, bool):
                    return None
                query += " AND attempt_id=?"
                args.append(attempt_id)
            if action is not None:
                query += " AND action=?"
                args.append(action)
            if spec_hash is not None:
                query += " AND spec_hash=?"
                args.append(spec_hash)
            if release_policy is not None:
                query += " AND release_policy=?"
                args.append(release_policy)
            if scope is not None:
                query += " AND scope=?"
                args.append(scope)
            if coverage is not None:
                query += " AND coverage=?"
                args.append(coverage)
            if head_generation is not None:
                if not isinstance(head_generation, int) or isinstance(head_generation, bool):
                    return None
                query += " AND head_generation=?"
                args.append(head_generation)
            row = self.conn.execute(query + " ORDER BY id DESC LIMIT 1", args).fetchone()
            if row is None or row["decision"] != "approved":
                return None
            if int(row["head_generation"] or 0) != int(rep["head_generation"] or 0):
                return None
            if row["spec_hash"] != self.spec:
                return None
            attempt = self.conn.execute(
                "SELECT * FROM scans WHERE id=? AND repo=? AND sha=? AND status='completed'",
                (int(row["attempt_id"]), repo, sha),
            ).fetchone()
            if (
                attempt is None
                or attempt["report_digest"] != row["raw_digest"]
                or attempt["action"] != row["action"]
                or attempt["spec"] != row["spec_hash"]
            ):
                return None
            latest_attempt = self.conn.execute(
                "SELECT max(id) FROM scans WHERE repo=? AND sha=? "
                "AND action=? AND status='completed'",
                (repo, sha, row["action"]),
            ).fetchone()[0]
            if latest_attempt != int(row["attempt_id"]):
                return None
            return dict(row)

    # -- queue ------------------------------------------------------------
    def enqueue(
        self,
        repo,
        sha,
        priority=0,
        *,
        reason: str | None = None,
        estimated_cost: float | None = None,
        request_generation: int | None = None,
        spec: str | None = None,
    ):
        identity(repo)
        revision(sha)
        now = utcnow()
        target_spec = spec or self.spec
        with self._lock, self.conn:
            rep = self._ensure_repository_locked(repo, now=now)
            generation = (
                int(request_generation)
                if request_generation is not None
                else int(rep["head_generation"] or 0)
            )
            inserted = (
                self.conn.execute(
                    "INSERT OR IGNORE INTO queue(repo,sha,enqueued_at,spec,priority,"
                    "reason,estimated_cost,request_generation) VALUES(?,?,?,?,?,?,?,?)",
                    (repo, sha, now, target_spec, priority, reason, estimated_cost, generation),
                ).rowcount
                > 0
            )
            if inserted:
                self._outbox_locked(
                    f"enqueue:{rep['id']}:{sha}:{target_spec}:{generation}",
                    "job_enqueued",
                    {
                        "repo_id": rep["id"],
                        "repo": repo,
                        "sha": sha,
                        "spec": target_spec,
                        "priority": priority,
                        "reason": reason,
                        "request_generation": generation,
                        "enqueued_at": now,
                    },
                    now,
                )
            return inserted

    def claim(self, limit, now=None, seconds=120):
        now = now or utcnow()
        until = iso_before(now, seconds=-seconds)
        with self._lock, self.conn:
            rows = self.conn.execute(
                """
            UPDATE queue SET lease=lower(hex(randomblob(16))),claimed_at=?,expires=?,
                lease_generation=lease_generation+1 WHERE rowid IN
            (SELECT rowid FROM queue WHERE spec=? AND failure IS NULL
              AND (lease IS NULL OR expires<=?) AND (available_at IS NULL OR available_at<=?)
              ORDER BY (priority + MIN(1000, MAX(0, (strftime('%s', ?) - strftime('%s', enqueued_at)) / 60))) DESC,
                       enqueued_at,rowid LIMIT ?) RETURNING *""",
                (now, until, self.spec, now, now, now, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def heartbeat(self, leases):
        now = utcnow()
        until = iso_before(now, seconds=-120)
        with self._lock, self.conn:
            for item in leases:
                if isinstance(item, dict):
                    lease = item["lease"]
                    generation = item.get("lease_generation")
                elif isinstance(item, (tuple, list)):
                    lease = item[0]
                    generation = item[1] if len(item) > 1 else None
                else:
                    lease, generation = item, None
                if generation is None:
                    self.conn.execute(
                        "UPDATE queue SET expires=? WHERE lease=? AND expires>?",
                        (until, lease, now),
                    )
                else:
                    self.conn.execute(
                        "UPDATE queue SET expires=? WHERE lease=? AND lease_generation=? "
                        "AND expires>?",
                        (until, lease, int(generation), now),
                    )

    def retry(self, row, max_attempts, error, *, retry_class=None):
        attempts = row["attempts"] + 1
        delay = min(3600, 60 * 2 ** min(attempts, 6)) + random.randrange(30)
        now = utcnow()
        generation = row.get("lease_generation") if isinstance(row, dict) else None
        with self._lock, self.conn:
            sql = (
                "UPDATE queue SET lease=NULL,claimed_at=NULL,expires=NULL,attempts=?,"
                "available_at=?,failure=?,retry_class=? WHERE lease=? AND expires>?"
            )
            args: list[Any] = [
                attempts,
                iso_before(now, seconds=-delay),
                error if attempts >= max_attempts else None,
                retry_class,
                row["lease"],
                now,
            ]
            if generation is not None:
                sql += " AND lease_generation=?"
                args.append(int(generation))
            self.conn.execute(sql, args)

    def _finish_locked(self, repo, sha, lease, generation=None):
        sql = "DELETE FROM queue WHERE repo=? AND sha=? AND spec=? AND lease=? AND expires>?"
        args: list[Any] = [repo, sha, self.spec, lease, utcnow()]
        if generation is not None:
            sql += " AND lease_generation=?"
            args.append(int(generation))
        cur = self.conn.execute(sql, args)
        if not cur.rowcount:
            raise RuntimeError("expired or superseded lease")

    def finish(self, repo, sha, lease, generation=None):
        with self._lock, self.conn:
            self._finish_locked(repo, sha, lease, generation)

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
        lease_generation: int | None = None,
        started_at: str | None = None,
        ended_at: str | None = None,
        worker: str | None = None,
        status: str = "completed",
        exit_code: int | None = None,
        tool_inventory: dict[str, Any] | str | None = None,
        missing_checks: list[str] | str | None = None,
        bytes: int | None = None,
        spec_json: str | None = None,
        raw_digest: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
    ) -> int:
        ruleset_version = str(meta.get("ruleset_version") or "unknown")
        scanner_version = str(meta.get("scanner_version") or meta.get("version") or "unknown")
        identity(repo)
        revision(sha)
        action_value = action if action is not None else meta.get("action")
        outcome_value = outcome if outcome is not None else meta.get("outcome")
        raw_value = raw_digest or meta.get("report_digest")
        if tool_inventory is None:
            inventory = meta.get("tools") or {}
        elif isinstance(tool_inventory, str):
            inventory = tool_inventory
        else:
            inventory = json.dumps(tool_inventory, sort_keys=True)
        if isinstance(inventory, dict):
            inventory = json.dumps(inventory, sort_keys=True)
        if missing_checks is None:
            missing = "[]"
        elif isinstance(missing_checks, str):
            missing = missing_checks
        else:
            missing = json.dumps(list(missing_checks))
        with self._lock, self.conn:
            if lease is not None:
                self._finish_locked(repo, sha, lease, lease_generation)
            cur = self.conn.execute(
                """INSERT INTO scans
              (repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,
               counts_json,complete,tools_ok,report_path,scanned_sha,spec,report_digest,action,outcome,
               started_at,ended_at,lease_generation,worker,status,exit_code,tool_inventory,
               missing_checks,bytes,spec_json,raw_digest)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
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
                    action_value,
                    outcome_value,
                    started_at,
                    ended_at or scanned_at,
                    lease_generation,
                    worker,
                    status,
                    exit_code,
                    inventory,
                    missing,
                    bytes,
                    spec_json,
                    raw_value,
                ),
            )
            scan_id = int(cur.lastrowid)
            rep = self._ensure_repository_locked(repo, now=scanned_at)
            rid = rep["id"]
            self.conn.execute(
                "UPDATE repositories SET last_attempt=?, "
                "last_success=CASE WHEN ?='completed' THEN ? ELSE last_success END WHERE id=?",
                (scanned_at, status, scanned_at, rid),
            )
            self.conn.execute(
                "INSERT INTO revisions(repo_id,sha,first_observed,last_observed,availability) "
                "VALUES(?,?,?,?,?) ON CONFLICT(repo_id,sha) DO UPDATE SET "
                "last_observed=excluded.last_observed, availability=excluded.availability",
                (
                    rid,
                    sha,
                    scanned_at,
                    scanned_at,
                    "assessed" if status == "completed" else "attempted",
                ),
            )
            self._outbox_locked(
                f"attempt:{rid}:{scan_id}",
                "scan_attempt_recorded",
                {
                    "repo_id": rid,
                    "repo": repo,
                    "sha": sha,
                    "scan_id": scan_id,
                    "spec": self.spec,
                    "status": status,
                    "verdict": verdict,
                    "complete": bool(complete),
                    "scanned_at": scanned_at,
                },
                scanned_at,
            )
            return scan_id

    # -- admission / discovery / curated / manual / webhook ---------------
    def apply_admission(
        self,
        *,
        repo: str,
        sha: str,
        spec: str,
        action: str | None,
        decision: str,
        reason: str | None,
        priority: int,
        earliest_eligible: str | None,
        estimated_cost: float | None,
        provider: str | None,
        observed_at: str | None,
        event_key: str | None = None,
        now: str | None = None,
        _in_transaction: bool = False,
    ) -> dict[str, Any]:
        identity(repo)
        revision(sha)
        now = now or utcnow()

        def apply() -> dict[str, Any]:
            rep = self._ensure_repository_locked(repo, now=now)
            existing = (
                self.conn.execute(
                    "SELECT * FROM admission_decisions WHERE event_key=?",
                    (event_key,),
                ).fetchone()
                if event_key
                else None
            )
            previous_decision = existing["decision"] if existing is not None else None
            if existing is None:
                cur = self.conn.execute(
                    "INSERT INTO admission_decisions(repo_id,repo,sha,spec,action,"
                    "decision,reason,priority,earliest_eligible,estimated_cost,provider,"
                    "observed_at,created_at,event_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        rep["id"],
                        repo,
                        sha,
                        spec,
                        action,
                        decision,
                        reason,
                        int(priority),
                        earliest_eligible,
                        estimated_cost,
                        provider,
                        observed_at,
                        now,
                        event_key,
                    ),
                )
                decision_id = int(cur.lastrowid)
                changed = True
            else:
                decision_id = int(existing["id"])
                changed = previous_decision != decision
                if (
                    changed
                    or existing["reason"] != reason
                    or existing["earliest_eligible"] != earliest_eligible
                ):
                    self.conn.execute(
                        "UPDATE admission_decisions SET decision=?,reason=?,priority=?,"
                        "earliest_eligible=?,estimated_cost=?,observed_at=? WHERE id=?",
                        (
                            decision,
                            reason,
                            int(priority),
                            earliest_eligible,
                            estimated_cost,
                            observed_at,
                            decision_id,
                        ),
                    )
            enqueued = False
            if decision in ("enqueue", "repair") and changed:
                generation = int(rep["head_generation"] or 0)
                inserted = (
                    self.conn.execute(
                        "INSERT OR IGNORE INTO queue(repo,sha,enqueued_at,spec,priority,reason,"
                        "estimated_cost,request_generation) VALUES(?,?,?,?,?,?,?,?)",
                        (
                            repo,
                            sha,
                            now,
                            spec,
                            int(priority),
                            reason,
                            estimated_cost,
                            generation,
                        ),
                    ).rowcount
                    > 0
                )
                if inserted:
                    enqueued = True
                    self._outbox_locked(
                        f"enqueue:{rep['id']}:{sha}:{spec}:{generation}",
                        "job_enqueued",
                        {
                            "repo_id": rep["id"],
                            "repo": repo,
                            "sha": sha,
                            "spec": spec,
                            "priority": int(priority),
                            "reason": reason,
                            "request_generation": generation,
                            "enqueued_at": now,
                        },
                        now,
                    )
            return {"decision_id": decision_id, "enqueued": enqueued}

        if _in_transaction:
            return apply()
        with self._lock, self.conn:
            return apply()

    def admission_decisions(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM admission_decisions ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_discovery_checkpoint(self, provider: str, stream: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM discovery_checkpoints WHERE provider=? AND stream=?",
                (provider, stream),
            ).fetchone()
            return dict(row) if row else None

    def save_discovery_checkpoint(
        self,
        provider: str,
        stream: str,
        *,
        cursor: str | None,
        complete_watermark: str | None,
        sweep_id: str | None,
        sweep_started: str | None,
        status: str,
        reason: str | None = None,
        expected_cursor: Any = None,
        expected_sweep_id: Any = None,
        check_expected: bool = False,
        now: str | None = None,
        last_modified: str | None = None,
    ) -> bool:
        now = now or utcnow()
        with self._lock, self.conn:
            return self._save_checkpoint_locked(
                provider,
                stream,
                cursor=cursor,
                complete_watermark=complete_watermark,
                sweep_id=sweep_id,
                sweep_started=sweep_started,
                status=status,
                reason=reason,
                expected_cursor=expected_cursor,
                expected_sweep_id=expected_sweep_id,
                check_expected=check_expected,
                now=now,
                last_modified=last_modified,
            )

    def _save_checkpoint_locked(
        self,
        provider: str,
        stream: str,
        *,
        cursor: str | None,
        complete_watermark: str | None,
        sweep_id: str | None,
        sweep_started: str | None,
        status: str,
        reason: str | None,
        expected_cursor: Any,
        expected_sweep_id: Any,
        check_expected: bool,
        now: str,
        last_modified: str | None = None,
    ) -> bool:
        if check_expected:
            if expected_cursor is None and expected_sweep_id is None:
                cur = self.conn.execute(
                    "UPDATE discovery_checkpoints SET cursor=?,complete_watermark=?,"
                    "sweep_id=?,sweep_started=?,status=?,reason=?,updated_at=?,last_modified=? "
                    "WHERE provider=? AND stream=? AND cursor IS NULL AND sweep_id IS NULL",
                    (
                        cursor,
                        complete_watermark,
                        sweep_id,
                        sweep_started,
                        status,
                        reason,
                        now,
                        last_modified,
                        provider,
                        stream,
                    ),
                )
                if cur.rowcount:
                    return True
                cur = self.conn.execute(
                    "INSERT OR IGNORE INTO discovery_checkpoints(provider,stream,cursor,"
                    "complete_watermark,sweep_id,sweep_started,status,reason,updated_at,last_modified) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        provider,
                        stream,
                        cursor,
                        complete_watermark,
                        sweep_id,
                        sweep_started,
                        status,
                        reason,
                        now,
                        last_modified,
                    ),
                )
                return cur.rowcount > 0
            cur = self.conn.execute(
                "UPDATE discovery_checkpoints SET cursor=?,complete_watermark=?,sweep_id=?,"
                "sweep_started=?,status=?,reason=?,updated_at=?,last_modified=? "
                "WHERE provider=? AND stream=? AND cursor IS ? AND sweep_id IS ?",
                (
                    cursor,
                    complete_watermark,
                    sweep_id,
                    sweep_started,
                    status,
                    reason,
                    now,
                    last_modified,
                    provider,
                    stream,
                    expected_cursor,
                    expected_sweep_id,
                ),
            )
            return cur.rowcount > 0
        self.conn.execute(
            "INSERT INTO discovery_checkpoints(provider,stream,cursor,complete_watermark,"
            "sweep_id,sweep_started,status,reason,updated_at,last_modified) "
            "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(provider,stream) DO UPDATE SET "
            "cursor=excluded.cursor,complete_watermark=excluded.complete_watermark,"
            "sweep_id=excluded.sweep_id,sweep_started=excluded.sweep_started,"
            "status=excluded.status,reason=excluded.reason,updated_at=excluded.updated_at,"
            "last_modified=excluded.last_modified",
            (
                provider,
                stream,
                cursor,
                complete_watermark,
                sweep_id,
                sweep_started,
                status,
                reason,
                now,
                last_modified,
            ),
        )
        return True

    def record_discovery_page(
        self,
        provider: str,
        stream: str,
        rows: list[dict[str, Any]],
        *,
        cursor: str | None,
        complete_watermark: str | None,
        sweep_id: str | None,
        sweep_started: str | None,
        status: str,
        reason: str | None,
        expected_cursor: Any = None,
        expected_sweep_id: Any = None,
        check_expected: bool = False,
        now: str | None = None,
        last_modified: str | None = None,
    ) -> dict[str, Any]:
        """Persist one page's candidates and checkpoint in one transaction."""
        now = now or utcnow()
        with self._lock, self.conn:
            saved = self._save_checkpoint_locked(
                provider,
                stream,
                cursor=cursor,
                complete_watermark=complete_watermark,
                sweep_id=sweep_id,
                sweep_started=sweep_started,
                status=status,
                reason=reason,
                expected_cursor=expected_cursor,
                expected_sweep_id=expected_sweep_id,
                check_expected=check_expected,
                now=now,
                last_modified=last_modified,
            )
            if not saved:
                return {"saved": False, "inserted": 0, "inserted_candidates": 0}
            inserted = 0
            inserted_candidates = 0
            for row in rows:
                cur = self.conn.execute(
                    "INSERT OR IGNORE INTO discovery_candidates(provider,host,repo,sha,"
                    "modified_at,created_at,visibility,future,first_observed,sweep_id,"
                    "cursor_digest,row_identity,event_key,state,source) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        row["provider"],
                        row["host"],
                        row["repo"],
                        row["sha"],
                        row.get("modified_at"),
                        row.get("created_at"),
                        row.get("visibility"),
                        int(bool(row.get("future"))),
                        row["first_observed"],
                        row["sweep_id"],
                        row.get("cursor_digest"),
                        row["row_identity"],
                        row["event_key"],
                        row.get("state", "candidate"),
                        row.get("source", "recent"),
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
                    if not row.get("future"):
                        inserted_candidates += 1
            return {
                "saved": True,
                "inserted": inserted,
                "inserted_candidates": inserted_candidates,
            }

    def list_discovery_candidates(
        self, *, state: str = "candidate", limit: int = 100
    ) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM discovery_candidates WHERE state=? "
                "ORDER BY CASE WHEN source='curated' THEN 0 ELSE 1 END, id LIMIT ?",
                (state, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_admission_candidates(
        self, *, now: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        now = now or utcnow()
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM discovery_candidates WHERE state='candidate' "
                "OR (state='deferred' AND (deferred_until IS NULL OR deferred_until<=?)) "
                "ORDER BY CASE source WHEN 'curated' THEN 0 WHEN 'recent' THEN 1 "
                "WHEN 'catalog' THEN 2 ELSE 3 END, "
                "CASE WHEN state='candidate' THEN 0 ELSE 1 END, id LIMIT ?",
                (now, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_candidate_state(
        self, candidate_id: int, state: str, *, deferred_until: str | None = None
    ) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE discovery_candidates SET state=?,deferred_until=? WHERE id=?",
                (state, deferred_until, int(candidate_id)),
            )

    def add_candidate(
        self,
        *,
        provider: str,
        host: str,
        repo: str,
        sha: str,
        source: str,
        visibility: str = "public",
        observed_at: str | None = None,
        sweep_id: str | None = None,
        event_key: str | None = None,
    ) -> int:
        identity(repo)
        revision(sha)
        now = observed_at or utcnow()
        sweep_id = sweep_id or f"curated:{source}"
        row_identity = hashlib.sha256(
            f"{repo}\x00{sha}\x00{source}\x00{now}".encode("utf-8")
        ).hexdigest()[:32]
        event_key = (
            event_key
            or hashlib.sha256(
                f"{provider}\x00{repo}\x00{sha}\x00{sweep_id}\x00{now}\x00{row_identity}".encode(
                    "utf-8"
                )
            ).hexdigest()
        )
        with self._lock, self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO discovery_candidates(provider,host,repo,sha,"
                "modified_at,created_at,visibility,future,first_observed,sweep_id,"
                "cursor_digest,row_identity,event_key,state,source) "
                "VALUES(?,?,?,?,NULL,NULL,?,0,?,?,?,?,?,?,?)",
                (
                    provider,
                    host,
                    repo,
                    sha,
                    visibility,
                    now,
                    sweep_id,
                    "curated",
                    row_identity,
                    event_key,
                    "candidate",
                    source,
                ),
            )
            return int(cur.lastrowid) if cur.rowcount else 0

    def apply_curated_import(
        self,
        sources: list[dict[str, Any]],
        proposed: dict[str, str],
        *,
        now: str | None = None,
    ) -> dict[str, Any]:
        now = now or utcnow()
        with self._lock, self.conn:
            for source in sources:
                self.conn.execute(
                    "INSERT INTO curated_sources(name,path,source_commit,"
                    "digest,imported_at,active) VALUES(?,?,?,?,?,1) "
                    "ON CONFLICT(name,source_commit,digest) DO UPDATE SET "
                    "path=excluded.path,imported_at=excluded.imported_at,active=1",
                    (
                        source["name"],
                        source["path"],
                        source.get("source_commit"),
                        source["digest"],
                        now,
                    ),
                )
                self.conn.execute(
                    "UPDATE curated_sources SET active=0 WHERE name=? AND "
                    "(source_commit IS NOT ? OR digest!=?)",
                    (
                        source["name"],
                        source.get("source_commit"),
                        source["digest"],
                    ),
                )
            existing = {
                r["repo"]: dict(r) for r in self.conn.execute("SELECT * FROM curated_members")
            }
            added = sorted(set(proposed) - set(existing))
            removed = sorted(
                repo
                for repo, row in existing.items()
                if row["state"] == "active" and repo not in proposed
            )
            reinstated = sorted(
                repo
                for repo, row in existing.items()
                if row["state"] != "active" and repo in proposed
            )
            for repo in added:
                self.conn.execute(
                    "INSERT INTO curated_members(repo,source,state,first_seen,last_seen,"
                    "next_due,removed_at,reason) VALUES(?,?,?,?,?,?,NULL,?)",
                    (repo, proposed[repo], "active", now, now, now, "imported"),
                )
            for repo in reinstated:
                self.conn.execute(
                    "UPDATE curated_members SET source=?,state='active',last_seen=?,"
                    "next_due=?,removed_at=NULL,reason=? WHERE repo=?",
                    (proposed[repo], now, now, "reinstated", repo),
                )
            for repo in proposed:
                if repo in existing and repo not in reinstated:
                    # Preserve next_due so reordering/adding sources cannot skip.
                    self.conn.execute(
                        "UPDATE curated_members SET source=?,last_seen=? WHERE repo=?",
                        (proposed[repo], now, repo),
                    )
            for repo in removed:
                self.conn.execute(
                    "UPDATE curated_members SET state='review_removed',removed_at=?,"
                    "next_due=NULL,reason=? WHERE repo=?",
                    (now, "removed_from_curated_lists", repo),
                )
            self._outbox_locked(
                f"curated:{now}:{len(added)}:{len(removed)}:{len(proposed)}",
                "curated_membership_changed",
                {
                    "added": added,
                    "removed": removed,
                    "reinstated": reinstated,
                    "active": len(proposed),
                    "observed_at": now,
                },
                now,
            )
            return {
                "added": added,
                "removed": removed,
                "reinstated": reinstated,
                "unchanged": len(set(proposed) & set(existing)) - len(reinstated),
                "active": len(proposed),
            }

    def due_curated_members(
        self, now: str | None = None, limit: int | None = None
    ) -> list[dict[str, Any]]:
        now = now or utcnow()
        sql = (
            "SELECT * FROM curated_members WHERE state='active' AND "
            "(next_due IS NULL OR next_due<=?) ORDER BY next_due, repo"
        )
        args: list[Any] = [now]
        if limit is not None:
            sql += " LIMIT ?"
            args.append(int(limit))
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def mark_curated_checked(self, repo: str, next_due: str, *, now: str | None = None) -> None:
        now = now or utcnow()
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE curated_members SET last_seen=?,next_due=? WHERE repo=?",
                (now, next_due, repo),
            )

    def curated_members(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                dict(r)
                for r in self.conn.execute("SELECT * FROM curated_members ORDER BY repo").fetchall()
            ]

    def record_manual_request(
        self,
        *,
        request_id: str,
        operator: str,
        reason: str,
        repo: str,
        action: str | None = None,
        spec: str | None = None,
        now: str | None = None,
    ) -> int:
        identity(repo)
        now = now or utcnow()
        with self._lock, self.conn:
            try:
                cur = self.conn.execute(
                    "INSERT INTO manual_requests(request_id,operator,reason,repo,action,"
                    "spec,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (request_id, operator, reason, repo, action, spec, "recorded", now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("duplicate manual request id") from exc
            self._outbox_locked(
                f"manual:{request_id}",
                "manual_request_recorded",
                {
                    "request_id": request_id,
                    "operator": operator,
                    "reason": reason,
                    "repo": repo,
                    "action": action,
                    "spec": spec,
                    "observed_at": now,
                },
                now,
            )
            return int(cur.lastrowid)

    def migrate_spec_queue(self, old_spec: str, new_spec: str, *, now: str | None = None) -> int:
        """Move pending/retryable queue work to a new spec and reset old retries."""
        if not isinstance(old_spec, str) or not old_spec:
            raise ValueError("old spec is required")
        if not isinstance(new_spec, str) or not new_spec:
            raise ValueError("new spec is required")
        if old_spec == new_spec:
            return 0
        now = now or utcnow()
        with self._lock, self.conn:
            self.conn.execute(
                "DELETE FROM queue WHERE spec=? AND (repo,sha) IN "
                "(SELECT repo,sha FROM queue WHERE spec=?)",
                (old_spec, new_spec),
            )
            cursor = self.conn.execute(
                "UPDATE queue SET spec=?,enqueued_at=?,attempts=0,lease=NULL,claimed_at=NULL,"
                "expires=NULL,failure=NULL,retry_class=NULL,available_at=NULL,"
                "lease_generation=0 WHERE spec=?",
                (new_spec, now, old_spec),
            )
            migrated = int(cursor.rowcount)
            if migrated:
                self._outbox_locked(
                    f"spec-migrate:{now}:{old_spec}:{new_spec}",
                    "spec_queue_migrated",
                    {
                        "old_spec": old_spec,
                        "new_spec": new_spec,
                        "migrated": migrated,
                        "observed_at": now,
                    },
                    now,
                )
            return migrated

    def mark_policy_change(
        self,
        old_spec: str | None,
        new_spec: str,
        *,
        reason: str,
        action: str | None = None,
        now: str | None = None,
    ) -> dict[str, Any]:
        now = now or utcnow()
        with self._lock, self.conn:
            sql = "SELECT * FROM current_assessments WHERE desired_spec=?"
            args: list[Any] = [old_spec]
            if old_spec is None:
                sql = "SELECT * FROM current_assessments"
                args = []
            if action:
                sql += " AND action=?"
                args.append(action)
            rows = self.conn.execute(sql, args).fetchall()
            marked = 0
            enqueued = 0
            affected: list[str] = []
            for row in rows:
                self.conn.execute(
                    "UPDATE current_assessments SET state='stale', reason=?, updated_at=? "
                    "WHERE repo_id=? AND action=? AND policy_family=?",
                    (
                        f"policy_changed:{reason}",
                        now,
                        row["repo_id"],
                        row["action"],
                        row["policy_family"],
                    ),
                )
                marked += 1
                repo = self.conn.execute(
                    "SELECT canonical_key FROM repositories WHERE id=?",
                    (row["repo_id"],),
                ).fetchone()
                if not repo:
                    continue
                repo_key = repo["canonical_key"]
                affected.append(repo_key)
                head = self.conn.execute(
                    "SELECT latest_observed_sha,head_generation FROM repositories WHERE id=?",
                    (row["repo_id"],),
                ).fetchone()
                sha = head["latest_observed_sha"] if head else None
                if not sha:
                    continue
                exists = self.conn.execute(
                    "SELECT 1 FROM scans WHERE repo=? AND sha=? AND spec=? AND complete=1 "
                    "AND tools_ok=1 LIMIT 1",
                    (repo_key, sha, new_spec),
                ).fetchone()
                if exists:
                    continue
                inserted = (
                    self.conn.execute(
                        "INSERT OR IGNORE INTO queue(repo,sha,enqueued_at,spec,priority,reason,"
                        "request_generation) VALUES(?,?,?,?,?,?,?)",
                        (
                            repo_key,
                            sha,
                            now,
                            new_spec,
                            50,
                            f"policy_change:{reason}",
                            int(head["head_generation"] or 0),
                        ),
                    ).rowcount
                    > 0
                )
                if inserted:
                    enqueued += 1
            self._outbox_locked(
                f"policy:{now}:{old_spec}:{new_spec}:{reason}",
                "policy_changed",
                {
                    "old_spec": old_spec,
                    "new_spec": new_spec,
                    "reason": reason,
                    "action": action,
                    "assessments_marked": marked,
                    "jobs_enqueued": enqueued,
                    "affected": sorted(set(affected)),
                    "observed_at": now,
                },
                now,
            )
            return {
                "assessments_marked": marked,
                "jobs_enqueued": enqueued,
                "affected": sorted(set(affected)),
            }

    def record_webhook_delivery(
        self,
        *,
        delivery_id: str,
        provider: str,
        event_type: str,
        payload_digest: str,
        repo_hint: str | None,
        status: str = "recorded",
        reason: str | None = None,
        now: str | None = None,
    ) -> bool:
        now = now or utcnow()
        with self._lock, self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO webhook_inbox(delivery_id,provider,event_type,"
                "payload_digest,repo_hint,received_at,status,reason) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    delivery_id,
                    provider,
                    event_type,
                    payload_digest,
                    repo_hint,
                    now,
                    status,
                    reason,
                ),
            )
            return cur.rowcount > 0

    def has_scan(self, repo: str, sha: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM scans WHERE repo = ? AND sha = ? AND spec=? LIMIT 1",
                (repo, sha, self.spec),
            ).fetchone()
            return row is not None

    def has_eligible_scan(self, repo: str, sha: str, *, require_complete: bool = True) -> bool:
        return self.eligible_attempt(repo, sha, require_complete=require_complete) is not None

    def eligible_attempt(
        self, repo: str, sha: str, *, require_complete: bool = True
    ) -> dict[str, Any] | None:
        """Distinct eligibility query: partial attempts do not satisfy complete work."""
        sql = "SELECT * FROM scans WHERE repo=? AND sha=? AND spec=?"
        if require_complete:
            sql += " AND complete=1 AND tools_ok=1"
        sql += " ORDER BY id DESC LIMIT 1"
        with self._lock:
            row = self.conn.execute(sql, (repo, sha, self.spec)).fetchone()
            return dict(row) if row else None

    def should_enqueue(self, repo: str, sha: str, *, max_repair_attempts: int = 2) -> bool:
        """Bounded repair policy: stop retrying deterministic partial coverage."""
        if self.eligible_attempt(repo, sha) is not None:
            return False
        with self._lock:
            partial = int(
                self.conn.execute(
                    "SELECT count(*) FROM scans WHERE repo=? AND sha=? AND spec=? "
                    "AND (complete=0 OR tools_ok=0)",
                    (repo, sha, self.spec),
                ).fetchone()[0]
            )
        return partial < max(0, int(max_repair_attempts))

    def latest_scan(self, repo: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM scans WHERE repo = ? "
                "AND COALESCE(status,'completed') NOT IN ('lease_lost','rejected') "
                "ORDER BY scanned_at DESC, id DESC LIMIT 1",
                (repo,),
            ).fetchone()
            return dict(row) if row else None

    def latest_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT s.* FROM scans s WHERE s.id = ("
                "  SELECT s2.id FROM scans s2 WHERE s2.repo = s.repo "
                "  AND COALESCE(s2.status,'completed') NOT IN ('lease_lost','rejected') "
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
            "failed": self.conn.execute(
                "SELECT COUNT(*) FROM queue WHERE failure IS NOT NULL"
            ).fetchone()[0],
            "verdicts": verdicts,
        }
