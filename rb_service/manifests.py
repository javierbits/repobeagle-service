"""Immutable revision manifests in a private sidecar database."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .providers.base import (
    BUDGET_EXCEEDED,
    Budget,
    ManifestEntry,
    ManifestResult,
    ProviderError,
    RepoRef,
    check_sha,
    utc_iso,
)
from .sources import identity, revision

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_SCHEMA = """
CREATE TABLE IF NOT EXISTS manifests (
    manifest_id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    host TEXT NOT NULL,
    sha TEXT NOT NULL,
    adapter_version TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    visibility TEXT NOT NULL,
    complete INTEGER NOT NULL,
    reason TEXT,
    tree_digest TEXT NOT NULL,
    byte_count INTEGER NOT NULL,
    item_count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_manifests_repo_time
    ON manifests(repo_id, observed_at DESC);
CREATE TABLE IF NOT EXISTS manifest_items (
    manifest_id TEXT NOT NULL REFERENCES manifests(manifest_id),
    path TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER,
    git_oid TEXT,
    lfs_sha256 TEXT,
    provider_digest TEXT,
    digest_algorithm TEXT,
    identity_quality TEXT NOT NULL,
    PRIMARY KEY (manifest_id, path)
);
CREATE INDEX IF NOT EXISTS idx_manifest_items_path
    ON manifest_items(manifest_id, path);
"""

KINDS = {"file", "symlink", "submodule"}
ALGORITHMS = {"sha256", "git-sha1", "git-sha256"}
QUALITIES = {"lfs_sha256", "provider_sha256", "git_oid", "unknown"}
VISIBILITIES = {"public", "private", "gated", "disabled", "unknown"}
MAX_PATH_BYTES = 4096
MAX_PATH_COMPONENTS = 128
MAX_COMPONENT_BYTES = 255
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_SHA = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


@dataclass(frozen=True)
class Manifest:
    manifest_id: str
    repo_id: str
    provider: str
    host: str
    sha: str
    adapter_version: str
    observed_at: str
    visibility: str
    complete: bool
    reason: str | None
    tree_digest: str
    byte_count: int
    item_count: int
    entries: tuple[ManifestEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "repo_id": self.repo_id,
            "provider": self.provider,
            "host": self.host,
            "sha": self.sha,
            "adapter_version": self.adapter_version,
            "observed_at": self.observed_at,
            "visibility": self.visibility,
            "complete": self.complete,
            "reason": self.reason,
            "tree_digest": self.tree_digest,
            "byte_count": self.byte_count,
            "item_count": self.item_count,
        }


def init_schema(conn: sqlite3.Connection) -> None:
    conn.row_factory = sqlite3.Row
    conn.executescript(MANIFEST_SCHEMA)
    conn.commit()


def validate_path(path: Any) -> str:
    if not isinstance(path, str) or not path:
        raise ValueError("manifest path must be a non-empty string")
    if "\x00" in path or "\\" in path:
        raise ValueError("invalid manifest path character")
    try:
        encoded = path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("path is not valid UTF-8") from exc
    if len(encoded) > MAX_PATH_BYTES:
        raise ValueError("manifest path too long")
    if path.startswith("/") or path.endswith("/"):
        raise ValueError("manifest path must be relative")
    parts = path.split("/")
    if len(parts) > MAX_PATH_COMPONENTS:
        raise ValueError("manifest path has too many components")
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError("invalid manifest path component")
        if len(part.encode("utf-8")) > MAX_COMPONENT_BYTES:
            raise ValueError("manifest path component too long")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in part):
            raise ValueError("control character in manifest path")
    return path


def _validate_oid(value: Any, label: str, *, required_len: int | None = None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"invalid {label}")
    value = value.lower()
    if required_len == 64 and not _HEX64.fullmatch(value):
        raise ValueError(f"invalid {label}")
    if required_len == 40 and not _HEX40.fullmatch(value):
        raise ValueError(f"invalid {label}")
    if required_len is None and not _HEX_SHA.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def validate_entry(entry: ManifestEntry) -> ManifestEntry:
    path = validate_path(entry.path)
    if entry.kind not in KINDS:
        raise ValueError("invalid manifest entry kind")
    size = entry.size
    if size is not None:
        if isinstance(size, bool) or not isinstance(size, int):
            raise ValueError("invalid manifest entry size")
        if size < 0 or size > 2**63 - 1:
            raise ValueError("manifest entry size out of range")
    if entry.kind == "file" and size is None:
        # Allowed only for incomplete manifests; validated by caller.
        pass
    git_oid = _validate_oid(entry.git_oid, "git oid")
    lfs_sha256 = _validate_oid(entry.lfs_sha256, "lfs sha256", required_len=64)
    provider_digest = _validate_oid(entry.provider_digest, "provider digest")
    algorithm = entry.digest_algorithm
    if algorithm is not None and algorithm not in ALGORITHMS:
        raise ValueError("invalid digest algorithm")
    if algorithm == "sha256" and provider_digest and not _HEX64.fullmatch(provider_digest):
        raise ValueError("sha256 digest length mismatch")
    if algorithm in ("git-sha1", "git-sha256") and provider_digest:
        expected = 40 if algorithm == "git-sha1" else 64
        if len(provider_digest) != expected:
            raise ValueError("git digest length mismatch")
    quality = entry.identity_quality or "unknown"
    if quality not in QUALITIES:
        raise ValueError("invalid identity quality")
    return ManifestEntry(
        path=path,
        kind=entry.kind,
        size=size,
        git_oid=git_oid,
        lfs_sha256=lfs_sha256,
        provider_digest=provider_digest,
        digest_algorithm=algorithm,
        identity_quality=quality,
    )


def canonical_record(entry: ManifestEntry) -> dict[str, Any]:
    return {
        "path": entry.path,
        "kind": entry.kind,
        "size": entry.size,
        "git_oid": entry.git_oid,
        "lfs_sha256": entry.lfs_sha256,
        "provider_digest": entry.provider_digest,
        "digest_algorithm": entry.digest_algorithm,
        "identity_quality": entry.identity_quality or "unknown",
    }


def compute_tree_digest(entries: Iterable[ManifestEntry]) -> str:
    ordered = sorted(entries, key=lambda e: e.path.encode("utf-8"))
    payload = json.dumps(
        [canonical_record(e) for e in ordered],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(
        f"repobeagle-manifest:v{MANIFEST_SCHEMA_VERSION}\n".encode("utf-8") + payload
    ).hexdigest()


def normalize_entries(
    entries: Iterable[ManifestEntry], *, complete: bool
) -> tuple[tuple[ManifestEntry, ...], str, int]:
    normalized: list[ManifestEntry] = []
    exact_paths: set[str] = set()
    normalized_paths: dict[str, str] = {}
    for raw in entries:
        entry = validate_entry(raw)
        if complete and entry.kind == "file" and entry.size is None:
            raise ValueError("complete manifest file entry missing size")
        if entry.path in exact_paths:
            raise ValueError("duplicate manifest path")
        exact_paths.add(entry.path)
        norm = unicodedata.normalize("NFC", entry.path).casefold()
        if norm in normalized_paths and normalized_paths[norm] != entry.path:
            raise ValueError("normalized path collision")
        normalized_paths[norm] = entry.path
        normalized.append(entry)
    normalized.sort(key=lambda e: e.path.encode("utf-8"))
    tree_digest = compute_tree_digest(normalized)
    byte_count = sum(
        e.size
        for e in normalized
        if e.kind == "file" and isinstance(e.size, int)
    )
    return tuple(normalized), tree_digest, byte_count


def manifest_id_for(
    *,
    repo_id: str,
    sha: str,
    adapter_version: str,
    complete: bool,
    reason: str | None,
    tree_digest: str,
    byte_count: int,
    item_count: int,
) -> str:
    header = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "repo_id": repo_id,
        "sha": sha,
        "adapter_version": adapter_version,
        "complete": bool(complete),
        "reason": reason,
        "tree_digest": tree_digest,
        "byte_count": byte_count,
        "item_count": item_count,
    }
    data = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(
        f"repobeagle-manifest-id:v{MANIFEST_SCHEMA_VERSION}\n".encode("utf-8") + data
    ).hexdigest()


def store_manifest(
    conn: sqlite3.Connection,
    *,
    repo_id: str,
    sha: str,
    adapter_version: str,
    observed_at: str | None,
    visibility: str,
    complete: bool,
    reason: str | None,
    entries: Iterable[ManifestEntry],
) -> Manifest:
    init_schema(conn)
    host, _, _ = identity(repo_id)
    ref = RepoRef.from_key(repo_id)
    sha = check_sha(revision(sha))
    if visibility not in VISIBILITIES:
        raise ValueError("invalid manifest visibility")
    normalized, tree_digest, byte_count = normalize_entries(entries, complete=bool(complete))
    item_count = len(normalized)
    manifest_id = manifest_id_for(
        repo_id=repo_id,
        sha=sha,
        adapter_version=adapter_version,
        complete=bool(complete),
        reason=reason,
        tree_digest=tree_digest,
        byte_count=byte_count,
        item_count=item_count,
    )
    observed_at = observed_at or utc_iso()
    existing = conn.execute(
        "SELECT * FROM manifests WHERE manifest_id=?", (manifest_id,)
    ).fetchone()
    if existing is not None:
        stored = _load_items(conn, manifest_id)
        if stored != normalized:
            raise ValueError("immutable manifest conflict")
        return _row_to_manifest(existing, stored)
    with conn:
        conn.execute(
            "INSERT INTO manifests(manifest_id,repo_id,provider,host,sha,adapter_version,"
            "observed_at,visibility,complete,reason,tree_digest,byte_count,item_count) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                manifest_id,
                repo_id,
                ref.provider,
                host,
                sha,
                adapter_version,
                observed_at,
                visibility,
                int(bool(complete)),
                reason,
                tree_digest,
                byte_count,
                item_count,
            ),
        )
        conn.executemany(
            "INSERT INTO manifest_items(manifest_id,path,kind,size,git_oid,lfs_sha256,"
            "provider_digest,digest_algorithm,identity_quality) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            [
                (
                    manifest_id,
                    e.path,
                    e.kind,
                    e.size,
                    e.git_oid,
                    e.lfs_sha256,
                    e.provider_digest,
                    e.digest_algorithm,
                    e.identity_quality or "unknown",
                )
                for e in normalized
            ],
        )
    row = conn.execute(
        "SELECT * FROM manifests WHERE manifest_id=?", (manifest_id,)
    ).fetchone()
    return _row_to_manifest(row, normalized)


def _load_items(conn: sqlite3.Connection, manifest_id: str) -> tuple[ManifestEntry, ...]:
    rows = conn.execute(
        "SELECT path,kind,size,git_oid,lfs_sha256,provider_digest,digest_algorithm,"
        "identity_quality FROM manifest_items WHERE manifest_id=?",
        (manifest_id,),
    ).fetchall()
    entries = [
        ManifestEntry(
            path=r[0],
            kind=r[1],
            size=r[2],
            git_oid=r[3],
            lfs_sha256=r[4],
            provider_digest=r[5],
            digest_algorithm=r[6],
            identity_quality=r[7],
        )
        for r in rows
    ]
    entries.sort(key=lambda e: e.path.encode("utf-8"))
    return tuple(entries)


def _row_to_manifest(row: sqlite3.Row | tuple, entries: tuple[ManifestEntry, ...]) -> Manifest:
    keys = (
        "manifest_id",
        "repo_id",
        "provider",
        "host",
        "sha",
        "adapter_version",
        "observed_at",
        "visibility",
        "complete",
        "reason",
        "tree_digest",
        "byte_count",
        "item_count",
    )
    if isinstance(row, sqlite3.Row):
        data = {k: row[k] for k in keys}
    else:
        data = dict(zip(keys, row))
    data["complete"] = bool(data["complete"])
    return Manifest(entries=entries, **data)


def get_manifest(conn: sqlite3.Connection, manifest_id: str) -> Manifest | None:
    init_schema(conn)
    row = conn.execute(
        "SELECT * FROM manifests WHERE manifest_id=?", (manifest_id,)
    ).fetchone()
    if row is None:
        return None
    return _row_to_manifest(row, _load_items(conn, manifest_id))


def latest_complete(
    conn: sqlite3.Connection, repo_id: str, *, limit: int = 2
) -> list[Manifest]:
    init_schema(conn)
    rows = conn.execute(
        "SELECT * FROM manifests WHERE repo_id=? AND complete=1 "
        "ORDER BY observed_at DESC, rowid DESC LIMIT ?",
        (repo_id, int(limit)),
    ).fetchall()
    return [_row_to_manifest(row, _load_items(conn, row["manifest_id"])) for row in rows]


def latest_any(conn: sqlite3.Connection, repo_id: str) -> Manifest | None:
    init_schema(conn)
    row = conn.execute(
        "SELECT * FROM manifests WHERE repo_id=? "
        "ORDER BY observed_at DESC, rowid DESC LIMIT 1",
        (repo_id,),
    ).fetchone()
    if row is None:
        return None
    return _row_to_manifest(row, _load_items(conn, row["manifest_id"]))


def store_result(
    conn: sqlite3.Connection,
    result: ManifestResult,
    *,
    adapter_version: str,
    observed_at: str | None = None,
) -> Manifest:
    return store_manifest(
        conn,
        repo_id=result.repo.canonical_key,
        sha=result.sha,
        adapter_version=adapter_version,
        observed_at=observed_at or result.fetched_at,
        visibility=result.visibility,
        complete=result.complete and result.error_class is None,
        reason=result.reason or result.error_class,
        entries=result.entries,
    )


def fetch_manifest(
    adapter: Any,
    key: str | RepoRef,
    full_sha: str,
    budget: Budget,
) -> ManifestResult:
    """Collect a manifest across bounded adapter pages."""
    ref = key if isinstance(key, RepoRef) else RepoRef.from_key(key)
    sha = check_sha(full_sha)
    entries: list[ManifestEntry] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    complete = True
    reason: str | None = None
    error_class: str | None = None
    retry_after: float | None = None
    visibility = "unknown"
    provider_time = None
    validator = None
    bytes_fetched = 0
    fetched_at = utc_iso()
    pages_fetched = 0
    while True:
        try:
            page = adapter.manifest(ref, sha, cursor, budget)
        except ProviderError as exc:
            complete = False
            reason = exc.reason
            error_class = exc.error_class
            retry_after = exc.retry_after
            break
        pages_fetched += 1
        entries.extend(page.entries)
        bytes_fetched += page.bytes_fetched
        if page.visibility and page.visibility != "unknown":
            visibility = page.visibility
        if page.provider_time:
            provider_time = page.provider_time
        if page.validator:
            validator = page.validator
        fetched_at = page.fetched_at
        if page.error_class:
            complete = False
            reason = page.reason
            error_class = page.error_class
            retry_after = page.retry_after
            break
        if not page.complete:
            complete = False
            reason = page.reason or "incomplete page"
            break
        if not page.next_cursor:
            break
        if page.next_cursor in seen_cursors or page.next_cursor == cursor:
            complete = False
            reason = "looping pagination cursor"
            error_class = "invalid"
            break
        seen_cursors.add(page.next_cursor)
        if pages_fetched >= budget.max_pages or budget.pages >= budget.max_pages:
            complete = False
            reason = "page_budget_exhausted"
            error_class = BUDGET_EXCEEDED
            break
        cursor = page.next_cursor
    return ManifestResult(
        repo=ref,
        sha=sha,
        entries=entries,
        fetched_at=fetched_at,
        provider_time=provider_time,
        visibility=visibility,
        complete=complete,
        reason=reason,
        validator=validator,
        error_class=error_class,
        retry_after=retry_after,
        bytes_fetched=bytes_fetched,
    )
