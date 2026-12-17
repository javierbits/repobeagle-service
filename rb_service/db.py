"""Durable discovery, leased work, immutable attempts and provenance."""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import specs
from .sources import HOSTS, identity, revision

LATEST_SCHEMA_VERSION = 2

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
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if not tables:
        return None
    if "meta" in tables:
        row = conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone()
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
        (str(LATEST_SCHEMA_VERSION),),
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
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA busy_timeout=5000")
            version = schema_version(self.conn)
            if version is None:
                self.conn.executescript(SCHEMA)
                apply_provenance_schema(self.conn)
                self.conn.commit()
            elif version != LATEST_SCHEMA_VERSION:
                self.conn.close()
                raise RuntimeError(
                    "Run python -m rb_service.migrate DATABASE --apply before opening "
                    f"state at schema version {version}"
                )
            else:
                violations = self.conn.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    self.conn.close()
                    raise RuntimeError("foreign key violation in state database")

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
            row = self.conn.execute(
                "SELECT * FROM repositories WHERE id=?", (rid,)
            ).fetchone()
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
            row = self.conn.execute(
                "SELECT * FROM repositories WHERE id=?", (rid,)
            ).fetchone()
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
        next_due: str | None = None,
    ) -> dict[str, Any]:
        """Atomically record visibility, head, revision, invalidation and outbox."""
        identity(repo)
        revision(sha)
        now = observed_at or utcnow()
        with self._lock, self.conn:
            rep = self._ensure_repository_locked(
                repo,
                visibility=visibility,
                provider_id=provider_id,
                now=now,
            )
            rid = rep["id"]
            current_generation = int(rep["head_generation"] or 0)
            if expected_generation is not None and current_generation != expected_generation:
                return {
                    "applied": False,
                    "repo_id": rid,
                    "previous_sha": rep["latest_observed_sha"],
                    "observed_sha": sha,
                    "head_generation": current_generation,
                    "transitioned": False,
                }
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
                invalidated = self.conn.execute(
                    "UPDATE current_assessments SET state='pending', reason='head_changed', "
                    "head_generation=?, updated_at=? WHERE repo_id=?",
                    (generation, now, rid),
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
                            "reason": "head_changed",
                            "observed_at": now,
                        },
                        now,
                    )
            else:
                self.conn.execute(
                    "UPDATE repositories SET visibility=?, updated_at=?, "
                    "next_due=COALESCE(?, next_due) WHERE id=?",
                    (visibility, now, next_due, rid),
                )
            # Legacy table kept in sync for existing publisher/poller paths.
            self.conn.execute(
                "INSERT INTO repos(repo, last_seen_sha, last_modified, first_seen, updated_at) "
                "VALUES(?, ?, ?, ?, ?) "
                "ON CONFLICT(repo) DO UPDATE SET last_seen_sha = excluded.last_seen_sha, "
                "last_modified = excluded.last_modified, updated_at = excluded.updated_at",
                (repo, sha, last_modified, now, now),
            )
            self.conn.execute(
                "INSERT INTO revisions(repo_id,sha,first_observed,last_observed,"
                "provider_timestamp,availability) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(repo_id,sha) DO UPDATE SET last_observed=excluded.last_observed, "
                "provider_timestamp=COALESCE(excluded.provider_timestamp, provider_timestamp), "
                "availability=excluded.availability",
                (rid, sha, now, now, last_modified, "observed"),
            )
            return {
                "applied": True,
                "repo_id": rid,
                "previous_sha": previous,
                "observed_sha": sha,
                "head_generation": generation,
                "transitioned": transitioned,
            }

    def upsert_repo(self, repo: str, sha: str, last_modified: str | None) -> None:
        self.record_observation(repo, sha, last_modified, source="upsert")

    def set_visibility(
        self,
        repo: str,
        visibility: str,
        *,
        source: str = "observe",
        observed_at: str | None = None,
    ) -> None:
        identity(repo)
        now = observed_at or utcnow()
        with self._lock, self.conn:
            rep = self._ensure_repository_locked(repo, visibility=visibility, now=now)
            rid = rep["id"]
            self.conn.execute(
                "UPDATE repositories SET visibility=?, updated_at=? WHERE id=?",
                (visibility, now, rid),
            )
            if visibility != "public":
                changed = self.conn.execute(
                    "UPDATE current_assessments SET state='withdrawn', reason=?, updated_at=? "
                    "WHERE repo_id=?",
                    (f"visibility:{visibility}", now, rid),
                )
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
            self.conn.execute(
                "UPDATE repositories SET canonical_key=?, owner=?, name=?, "
                "provider_id=COALESCE(?, provider_id), updated_at=? WHERE id=?",
                (new_repo, owner, name, provider_id, now, old_row["id"]),
            )
            self.conn.execute(
                "INSERT INTO repository_aliases(alias_key,repo_id,reason,created_at) "
                "VALUES(?,?,?,?) ON CONFLICT(alias_key) DO UPDATE SET repo_id=excluded.repo_id",
                (new_repo, old_row["id"], "renamed", now),
            )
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
    def _outbox_locked(
        self, idempotency_key: str, kind: str, payload: dict[str, Any], now: str
    ) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO events_outbox(idempotency_key,kind,payload,created_at) "
            "VALUES(?,?,?,?)",
            (idempotency_key, kind, json.dumps(payload, sort_keys=True), now),
        )

    def pending_outbox(self, consumer: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self.conn:
            row = self.conn.execute(
                "SELECT last_seq FROM consumer_checkpoints WHERE consumer=?",
                (consumer,),
            ).fetchone()
            last = int(row["last_seq"]) if row else 0
            max_seq = int(
                self.conn.execute(
                    "SELECT COALESCE(MAX(seq),0) FROM events_outbox"
                ).fetchone()[0]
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
                    "INSERT INTO consumer_checkpoints(consumer,last_seq,updated_at) "
                    "VALUES(?,?,?)",
                    (consumer, int(seq), now),
                )
            elif int(row["last_seq"]) < int(seq):
                self.conn.execute(
                    "UPDATE consumer_checkpoints SET last_seq=?, updated_at=? "
                    "WHERE consumer=?",
                    (int(seq), now, consumer),
                )

    # -- specs / assessments / approvals ----------------------------------
    def register_spec(
        self, doc: dict[str, Any], *, approval: str | None = None
    ) -> str:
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
        with self._lock, self.conn:
            rep = self._ensure_repository_locked(repo, now=now)
            rid = rep["id"]
            if int(rep["head_generation"] or 0) != int(head_generation):
                return False
            scan = self.conn.execute(
                "SELECT * FROM scans WHERE id=? AND repo=?", (int(attempt_id), repo)
            ).fetchone()
            if scan is None:
                return False
            if rep["latest_observed_sha"] != scan["sha"]:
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
                    int(head_generation),
                    int(attempt_id),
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
                    "attempt_id": int(attempt_id),
                    "spec": spec,
                    "head_generation": int(head_generation),
                    "release_id": release_id,
                    "state": state,
                    "observed_at": now,
                },
                now,
            )
            return True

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

    def invalidate_assessments(self, repo: str, reason: str) -> int:
        rid = self.resolve_repository_id(repo)
        if not rid:
            return 0
        now = utcnow()
        with self._lock, self.conn:
            cur = self.conn.execute(
                "UPDATE current_assessments SET state='withdrawn', reason=?, updated_at=? "
                "WHERE repo_id=?",
                (reason, now, rid),
            )
            return int(cur.rowcount)

    def record_approval(
        self,
        *,
        attempt_id: int,
        repo: str,
        sha: str,
        raw_digest: str,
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
    ) -> int:
        identity(repo)
        revision(sha)
        now = utcnow()
        with self._lock, self.conn:
            rep = self._ensure_repository_locked(repo, now=now)
            rid = rep["id"]
            scan = self.conn.execute(
                "SELECT * FROM scans WHERE id=? AND repo=? AND sha=?",
                (int(attempt_id), repo, sha),
            ).fetchone()
            if scan is None:
                raise ValueError("unknown attempt for approval")
            gen = (
                int(head_generation)
                if head_generation is not None
                else int(rep["head_generation"] or 0)
            )
            cur = self.conn.execute(
                "INSERT INTO approvals(attempt_id,repo_id,sha,action,scope,coverage,"
                "head_generation,spec_hash,raw_digest,disclosure_digest,release_policy,"
                "reviewer,policy_revision,decision,reviewed_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    int(attempt_id),
                    rid,
                    sha,
                    action,
                    scope,
                    coverage,
                    gen,
                    spec_hash,
                    raw_digest,
                    disclosure_digest,
                    release_policy,
                    reviewer,
                    policy_revision,
                    decision,
                    now,
                ),
            )
            return int(cur.lastrowid)

    def valid_approval(
        self,
        repo: str,
        sha: str,
        raw_digest: str,
        disclosure_digest: str | None = None,
    ) -> dict[str, Any] | None:
        rid = self.resolve_repository_id(repo)
        if not rid:
            return None
        with self._lock:
            rep = self.conn.execute(
                "SELECT * FROM repositories WHERE id=?", (rid,)
            ).fetchone()
            if (
                rep is None
                or rep["visibility"] != "public"
                or rep["latest_observed_sha"] != sha
            ):
                return None
            query = (
                "SELECT * FROM approvals WHERE repo_id=? AND sha=? AND raw_digest=? "
                "AND decision='approved' AND head_generation=?"
            )
            args: list[Any] = [rid, sha, raw_digest, int(rep["head_generation"] or 0)]
            if disclosure_digest is not None:
                query += " AND disclosure_digest=?"
                args.append(disclosure_digest)
            row = self.conn.execute(
                query + " ORDER BY id DESC LIMIT 1", args
            ).fetchone()
            return dict(row) if row else None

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
    ):
        identity(repo)
        revision(sha)
        now = utcnow()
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
                    (repo, sha, now, self.spec, priority, reason, estimated_cost, generation),
                ).rowcount
                > 0
            )
            if inserted:
                self._outbox_locked(
                    f"enqueue:{rep['id']}:{sha}:{self.spec}:{generation}",
                    "job_enqueued",
                    {
                        "repo_id": rep["id"],
                        "repo": repo,
                        "sha": sha,
                        "spec": self.spec,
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
              ORDER BY priority DESC,enqueued_at,rowid LIMIT ?) RETURNING *""",
                (now, until, self.spec, now, now, limit),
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
        sql = (
            "DELETE FROM queue WHERE repo=? AND sha=? AND spec=? AND lease=? AND expires>?"
        )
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
        scanner_version = str(
            meta.get("scanner_version") or meta.get("version") or "unknown"
        )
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
                (rid, sha, scanned_at, scanned_at, "assessed" if status == "completed" else "attempted"),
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

    def has_scan(self, repo: str, sha: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM scans WHERE repo = ? AND sha = ? AND spec=? LIMIT 1",
                (repo, sha, self.spec),
            ).fetchone()
            return row is not None

    def has_eligible_scan(
        self, repo: str, sha: str, *, require_complete: bool = True
    ) -> bool:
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
