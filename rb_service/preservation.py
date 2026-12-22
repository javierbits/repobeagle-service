"""Private historical preservation: inventory, MySQL import, reconcile and restore.

This module preserves all prior RepoBeagle work in a private MySQL schema that
is separate from the public catalog projection. It never uses the public API
account, never prunes sources to fit the free tier, never imports credentials
or signing keys, and fails closed on any missing source, broken reference,
digest mismatch, missing record, unverified restore or capacity shortfall.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from .sources import identity
from .sqlcompat import Connection, DBError, apply_migrations, connect_mysql, connect_sqlite

PRIVATE_MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations" / "mysql_private"
INVENTORY_SCHEMA = "historical-preservation-inventory"
INVENTORY_SCHEMA_VERSION = 1
CAPACITY_SCHEMA = "historical-capacity"
CAPACITY_SCHEMA_VERSION = 1
FREEZE_SCHEMA = "historical-writer-freeze"
FREEZE_SCHEMA_VERSION = 1
GIB = 1024**3
MYSQL_FREE_DATA_LOGS_GB = 50.0
DEFAULT_LOG_OVERHEAD_RATIO = 0.35
CHUNK_SIZE = 256 * 1024
MAX_FACT_AGE = timedelta(hours=24)
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

CAPACITY_TOP_KEYS = {
    "schema",
    "schema_version",
    "observed_at",
    "mysql",
    "staging",
    "off_host_backup",
}
CAPACITY_MYSQL_KEYS = {"data_logs_capacity_gb", "used_gb", "log_overhead_ratio"}
CAPACITY_STAGING_KEYS = {"free_gb"}
CAPACITY_OFFHOST_KEYS = {
    "free_gb",
    "independent",
    "off_host",
    "encrypted",
    "restore_tested",
}
FREEZE_KEYS = {
    "schema",
    "schema_version",
    "frozen",
    "frozen_at",
    "legacy_writer_stopped",
    "service_writer_stopped",
    "writer_id",
}
CREDENTIAL_SEGMENTS = {
    ".env",
    ".ssh",
    ".gnupg",
    ".aws",
    "secrets",
    "credentials",
    "keys",
    "private-keys",
    "signing",
    "signers",
    "tokens",
}
CREDENTIAL_NAMES = {
    ".env",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials.json",
    "secrets.json",
    "token",
    "token.json",
    "signing-key",
    "signing_key",
    "private.key",
}
CREDENTIAL_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".kdbx",
    ".token",
    ".secret",
    ".credential",
    ".credentials",
    ".gpg",
)
ARTIFACT_DIRS = {"results", "reports", "evidence", "vault", "manifests", "history", "site", "raw"}
ARTIFACT_NAMES = {
    "manifest.json",
    "pipeline.json",
    "import.json",
    "snapshot",
    "spec.json",
    "modes.json",
    "curated.commit",
    "observations.sqlite3",
    "state.sqlite3",
    "publisher.sqlite3",
    "archive.sqlite3",
}


class PreservationError(ValueError):
    """Fail-closed preservation error with optional structured blockers."""

    def __init__(self, message: str, blockers: list[dict[str, Any]] | None = None):
        self.blockers = blockers or [{"kind": "preservation_error", "message": message}]
        super().__init__(message)


def _utcnow() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not ISO_TS_RE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest_obj(value: Any) -> str:
    return _digest_bytes(_canonical(value))


def _digest_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def _issue(kind: str, message: str, **fields: Any) -> dict[str, Any]:
    item = {"kind": kind, "message": message, "blocking": True}
    item.update(fields)
    return item


def _safe_rel(rel: Any) -> str:
    if (
        not isinstance(rel, str)
        or not rel
        or rel.startswith("/")
        or "\\" in rel
        or "\x00" in rel
        or any(part in ("", ".", "..") for part in rel.split("/"))
    ):
        raise PreservationError("unsafe relative source path")
    return rel


def _credential_reason(rel: str) -> str | None:
    parts = [part.casefold() for part in rel.split("/")]
    if not parts:
        return None
    basename = parts[-1]
    if any(part in CREDENTIAL_SEGMENTS for part in parts[:-1]):
        return "credential_directory"
    if basename in CREDENTIAL_NAMES:
        return "credential_file"
    if basename.startswith(".env."):
        return "credential_file"
    if basename.startswith("signing-key") or basename.startswith("signing_key"):
        return "signing_key"
    if basename.endswith(CREDENTIAL_SUFFIXES):
        return "credential_suffix"
    return None


def _clean_label(label: str) -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", label).strip("-")
    return text[:64] or "root"


def _source_id(root_label: str, rel: str, sha: str) -> str:
    base = f"{root_label}:{rel}:{sha}"
    if len(base) <= 255:
        return base
    path_hash = hashlib.sha256(f"{root_label}\0{rel}".encode()).hexdigest()[:32]
    return f"{root_label}:{sha[:16]}:{path_hash}"


def _key(prefix: str, *parts: Any) -> str:
    text = prefix + ":" + ":".join(str(part) for part in parts)
    if len(text) <= 255:
        return text
    return prefix + ":" + _digest_obj(list(parts))


def _record_digest(record: dict[str, Any]) -> str:
    return _digest_obj({key: value for key, value in record.items() if key != "record_digest"})


def _record(record: dict[str, Any]) -> dict[str, Any]:
    out = dict(record)
    out["record_digest"] = _record_digest(out)
    return out


def _record_excluding(record: dict[str, Any], *fields: str) -> dict[str, Any]:
    out = dict(record)
    excluded = set(fields)
    out["record_digest"] = _digest_obj(
        {key: value for key, value in out.items() if key != "record_digest" and key not in excluded}
    )
    return out


def _history_key() -> str:
    key = os.environ.get("RB_HISTORY_SIGNING_KEY")
    if not key:
        raise PreservationError("RB_HISTORY_SIGNING_KEY is required for a signed inventory")
    return key


def _write_signed_inventory(out_dir: str | Path, doc: dict[str, Any]) -> dict[str, Any]:
    key = _history_key()
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    data = _canonical(doc)
    digest = _digest_bytes(data)
    signature = hmac.new(key.encode(), data, hashlib.sha256).hexdigest()
    inventory_path = target / "inventory.json"
    sig_path = target / "inventory.sig"
    with tempfile.NamedTemporaryFile(dir=target, delete=False) as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(handle.name, 0o600)
    os.replace(handle.name, inventory_path)
    sig_path.write_text(signature + "\n", encoding="utf-8")
    os.chmod(sig_path, 0o600)
    return {
        "inventory": str(inventory_path),
        "signature": str(sig_path),
        "inventory_digest": digest,
    }


def load_signed_inventory(
    path: str | Path, *, key: str | None = None, require_signature: bool = True
) -> tuple[dict[str, Any], bytes, str]:
    source = Path(path)
    if source.is_dir():
        inventory_path = source / "inventory.json"
        sig_path = source / "inventory.sig"
    else:
        inventory_path = source
        sig_path = (
            source.with_name("inventory.sig")
            if source.name == "inventory.json"
            else source.with_suffix(".sig")
        )
    if not inventory_path.is_file():
        raise PreservationError("missing historical inventory")
    data = inventory_path.read_bytes()
    if sig_path.is_file():
        signing_key = key or os.environ.get("RB_HISTORY_SIGNING_KEY")
        if not signing_key:
            raise PreservationError("signed inventory requires RB_HISTORY_SIGNING_KEY")
        expected = hmac.new(signing_key.encode(), data, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig_path.read_text(encoding="utf-8").strip(), expected):
            raise PreservationError("inventory signature mismatch")
    elif require_signature:
        raise PreservationError("missing inventory signature")
    try:
        doc = json.loads(data)
    except ValueError as exc:
        raise PreservationError("invalid historical inventory JSON") from exc
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != INVENTORY_SCHEMA
        or doc.get("schema_version") != INVENTORY_SCHEMA_VERSION
        or isinstance(doc.get("schema_version"), bool)
    ):
        raise PreservationError("unrecognized historical inventory schema")
    return doc, data, _digest_bytes(data)


def _require_object(value: Any, path: str, keys: set[str], issues: list[dict[str, Any]]):
    if not isinstance(value, dict):
        issues.append(_issue("invalid_capacity", f"{path} must be an object", path=path))
        return None
    for key in sorted(keys - set(value)):
        issues.append(_issue("invalid_capacity", f"{path}.{key} is required", path=f"{path}.{key}"))
    for key in sorted(set(value) - keys):
        issues.append(
            _issue("invalid_capacity", f"{path}.{key} is not recognized", path=f"{path}.{key}")
        )
    return value


def _number(
    value: Any, path: str, issues: list[dict[str, Any]], *, minimum: float = 0.0
) -> float | None:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
    ):
        issues.append(_issue("invalid_capacity", f"{path} must be a finite number", path=path))
        return None
    if float(value) < minimum:
        issues.append(_issue("invalid_capacity", f"{path} must be >= {minimum:g}", path=path))
        return None
    return float(value)


def _boolean(
    value: Any, path: str, issues: list[dict[str, Any]], *, required: bool | None = None
) -> bool | None:
    if not isinstance(value, bool):
        issues.append(_issue("invalid_capacity", f"{path} must be a boolean", path=path))
        return None
    if required is not None and value is not required:
        issues.append(
            _issue("invalid_capacity", f"{path} must be {str(required).lower()}", path=path)
        )
        return None
    return value


def validate_capacity(
    doc: Any, *, unique_bytes: int, restore_bytes: int, now: str | None = None
) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    summary: dict[str, Any] = {
        "ok": False,
        "unique_blob_bytes": unique_bytes,
        "restore_bytes": restore_bytes,
    }
    if not isinstance(doc, dict):
        issues.append(_issue("invalid_capacity", "capacity document must be an object"))
        return {"summary": summary, "issues": issues}
    _require_object(doc, "$", CAPACITY_TOP_KEYS, issues)
    if doc.get("schema") != CAPACITY_SCHEMA:
        issues.append(_issue("invalid_capacity", "capacity schema mismatch", path="$.schema"))
    if doc.get("schema_version") != CAPACITY_SCHEMA_VERSION or isinstance(
        doc.get("schema_version"), bool
    ):
        issues.append(_issue("invalid_capacity", "capacity schema_version must be 1"))
    observed = _parse_ts(doc.get("observed_at"))
    reference = _parse_ts(now or _utcnow())
    if observed is None:
        issues.append(_issue("invalid_capacity", "capacity observed_at must be UTC ISO-8601"))
    elif reference is not None:
        if observed > reference + timedelta(minutes=5):
            issues.append(_issue("invalid_capacity", "capacity observed_at is in the future"))
        if reference - observed > MAX_FACT_AGE:
            issues.append(_issue("invalid_capacity", "capacity facts are older than 24 hours"))
    mysql = _require_object(doc.get("mysql"), "$.mysql", CAPACITY_MYSQL_KEYS, issues)
    staging = _require_object(doc.get("staging"), "$.staging", CAPACITY_STAGING_KEYS, issues)
    offhost = _require_object(
        doc.get("off_host_backup"), "$.off_host_backup", CAPACITY_OFFHOST_KEYS, issues
    )
    capacity_gb = used_gb = ratio = None
    if mysql is not None:
        capacity_gb = _number(
            mysql.get("data_logs_capacity_gb"), "$.mysql.data_logs_capacity_gb", issues
        )
        used_gb = _number(mysql.get("used_gb"), "$.mysql.used_gb", issues)
        ratio = _number(mysql.get("log_overhead_ratio"), "$.mysql.log_overhead_ratio", issues)
        if capacity_gb is not None and capacity_gb > MYSQL_FREE_DATA_LOGS_GB:
            issues.append(
                _issue(
                    "capacity_limit",
                    f"MySQL.Free data and logs cannot exceed {MYSQL_FREE_DATA_LOGS_GB:g} GiB",
                )
            )
        if used_gb is not None and capacity_gb is not None and used_gb > capacity_gb:
            issues.append(_issue("capacity_shortfall", "MySQL used_gb exceeds capacity"))
        if ratio is not None and ratio > 2.0:
            issues.append(_issue("invalid_capacity", "log_overhead_ratio must be <= 2"))
    staging_free = None
    if staging is not None:
        staging_free = _number(staging.get("free_gb"), "$.staging.free_gb", issues)
    offhost_free = None
    if offhost is not None:
        offhost_free = _number(offhost.get("free_gb"), "$.off_host_backup.free_gb", issues)
        for name in ("independent", "off_host", "encrypted", "restore_tested"):
            _boolean(offhost.get(name), f"$.off_host_backup.{name}", issues, required=True)
    required_db_bytes = math.ceil(unique_bytes * (1 + (ratio or 0))) if unique_bytes else 0
    required_staging_bytes = restore_bytes
    required_backup_bytes = restore_bytes
    if capacity_gb is not None and used_gb is not None:
        available_db_bytes = max(0.0, (capacity_gb - used_gb) * GIB)
        summary["mysql_required_gb"] = required_db_bytes / GIB
        summary["mysql_available_gb"] = available_db_bytes / GIB
        if required_db_bytes > available_db_bytes:
            issues.append(
                _issue(
                    "capacity_shortfall",
                    "private MySQL capacity including logs is insufficient; do not prune sources",
                    required_bytes=required_db_bytes,
                    available_bytes=int(available_db_bytes),
                )
            )
    if staging_free is not None:
        summary["staging_required_gb"] = required_staging_bytes / GIB
        summary["staging_free_gb"] = staging_free
        if required_staging_bytes > staging_free * GIB:
            issues.append(
                _issue(
                    "capacity_shortfall",
                    "staging restore capacity is insufficient",
                    required_bytes=required_staging_bytes,
                    available_bytes=int(staging_free * GIB),
                )
            )
    if offhost_free is not None:
        summary["off_host_required_gb"] = required_backup_bytes / GIB
        summary["off_host_free_gb"] = offhost_free
        if required_backup_bytes > offhost_free * GIB:
            issues.append(
                _issue(
                    "capacity_shortfall",
                    "independent off-host backup capacity is insufficient",
                    required_bytes=required_backup_bytes,
                    available_bytes=int(offhost_free * GIB),
                )
            )
    summary["ok"] = not issues
    return {"summary": summary, "issues": issues}


def validate_freeze(
    doc: Any, *, inventory_created_at: str, now: str | None = None
) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    if doc is None:
        return {
            "ok": False,
            "issues": [
                _issue("writer_freeze_missing", "final writer freeze attestation is required")
            ],
        }
    if not isinstance(doc, dict):
        return {
            "ok": False,
            "issues": [_issue("writer_freeze_invalid", "writer freeze must be an object")],
        }
    for key in sorted(FREEZE_KEYS - set(doc)):
        issues.append(_issue("writer_freeze_invalid", f"freeze.{key} is required"))
    for key in sorted(set(doc) - FREEZE_KEYS):
        issues.append(_issue("writer_freeze_invalid", f"freeze.{key} is not recognized"))
    if doc.get("schema") != FREEZE_SCHEMA or doc.get("schema_version") != FREEZE_SCHEMA_VERSION:
        issues.append(_issue("writer_freeze_invalid", "freeze schema mismatch"))
    for key in ("frozen", "legacy_writer_stopped", "service_writer_stopped"):
        if doc.get(key) is not True:
            issues.append(_issue("writer_freeze_invalid", f"freeze.{key} must be true"))
    if not isinstance(doc.get("writer_id"), str) or not doc.get("writer_id", "").strip():
        issues.append(_issue("writer_freeze_invalid", "freeze.writer_id must be non-empty"))
    frozen_at = _parse_ts(doc.get("frozen_at"))
    created_at = _parse_ts(inventory_created_at)
    reference = _parse_ts(now or _utcnow())
    if frozen_at is None:
        issues.append(_issue("writer_freeze_invalid", "freeze.frozen_at must be UTC ISO-8601"))
    elif reference is not None and frozen_at > reference + timedelta(minutes=5):
        issues.append(_issue("writer_freeze_invalid", "freeze.frozen_at is in the future"))
    if frozen_at is not None and created_at is not None and created_at < frozen_at:
        issues.append(
            _issue(
                "writer_freeze_stale",
                "final inventory was taken before the writer freeze; catch up under freeze",
            )
        )
    return {"ok": not issues, "issues": issues}


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _git(repo: Path, args: list[str], *, text: bool = False) -> bytes | str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        env=_git_env(),
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()[:300]
        raise PreservationError(f"legacy CLI git command failed: {detail or args[0]}")
    if text:
        return proc.stdout.decode("utf-8", "replace")
    return proc.stdout


def _verify_pinned_commit(repo: Path, commit: str) -> str:
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise PreservationError("legacy CLI pinned commit must be a full 40 or 64 character SHA")
    if not repo.is_dir():
        raise PreservationError("legacy CLI repository path is missing")
    resolved = str(
        _git(repo, ["rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}"], text=True)
    ).strip()
    if resolved != commit:
        raise PreservationError("legacy CLI pinned commit does not resolve to the full commit")
    return resolved


def _git_repo_head(repo: Path) -> str | None:
    try:
        value = str(_git(repo, ["rev-parse", "HEAD"], text=True)).strip()
    except PreservationError:
        return None
    return value if COMMIT_RE.fullmatch(value) else None


def _parse_commit_object(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8", "replace")
    except Exception:
        text = raw.decode("utf-8", "replace")
    header, _, message = text.partition("\n\n")
    info: dict[str, Any] = {
        "tree_sha": None,
        "parent_shas": [],
        "author_name": None,
        "author_email": None,
        "authored_at": None,
        "committer_name": None,
        "committer_email": None,
        "committed_at": None,
        "message": message,
    }
    for line in header.splitlines():
        if line.startswith("tree "):
            info["tree_sha"] = line[5:].strip()
        elif line.startswith("parent "):
            info["parent_shas"].append(line[7:].strip())
        elif line.startswith("author "):
            value = line[7:].strip()
            match = re.match(r"^(.*?)\\s+<([^>]*)>\\s+(.*)$", value)
            if match:
                info["author_name"], info["author_email"], info["authored_at"] = match.groups()
            else:
                info["author_name"] = value
        elif line.startswith("committer "):
            value = line[10:].strip()
            match = re.match(r"^(.*?)\\s+<([^>]*)>\\s+(.*)$", value)
            if match:
                info["committer_name"], info["committer_email"], info["committed_at"] = (
                    match.groups()
                )
            else:
                info["committer_name"] = value
    return info


def _git_tree_entries(repo: Path, commit: str) -> list[dict[str, Any]]:
    raw = _git(repo, ["ls-tree", "-r", "-z", commit])
    assert isinstance(raw, bytes)
    entries: list[dict[str, Any]] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, sep, path_raw = record.partition(b"\t")
        if not sep:
            raise PreservationError("malformed legacy git tree entry")
        parts = meta.decode("ascii", "replace").split()
        if len(parts) != 3:
            raise PreservationError("malformed legacy git tree entry")
        mode, kind, object_sha = parts
        try:
            rel = path_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PreservationError("legacy git path is not valid UTF-8") from exc
        entries.append({"mode": mode, "type": kind, "git_blob_sha": object_sha, "path": rel})
    return entries


def _sqlite_ro(path: Path) -> sqlite3.Connection:
    # immutable=1 prevents SQLite from creating -shm/-wal sidecars in a sealed
    # backup or source tree; backup snapshots are already consistent main files.
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _sqlite_tables(conn: sqlite3.Connection) -> dict[str, int]:
    names = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
    ]
    return {
        name: int(conn.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0]) for name in names
    }


def _new_ctx() -> dict[str, Any]:
    return {
        "roots": [],
        "root_paths": {},
        "discovery_roots": [],
        "sources": [],
        "source_by_id": {},
        "source_by_rel": {},
        "source_by_resolved": {},
        "sqlite_candidates": [],
        "exclusions": [],
        "exclusion_by_id": {},
        "blob_sizes": {},
        "attempts": {},
        "assessments": {},
        "specs": {},
        "withdrawals": {},
        "manifests": {},
        "signatures": {},
        "archive_verified": {},
        "sqlite_snapshots": {},
        "legacy_commits": {},
        "legacy_entries": {},
        "issues": [],
        "covered_paths": {},
        "covered_git": {},
        "legacy": None,
        "backup": None,
        "capacity": None,
        "writer_freeze": None,
    }


def _add_issue(ctx: dict[str, Any], kind: str, message: str, **fields: Any) -> None:
    ctx["issues"].append(_issue(kind, message, **fields))


def _add_exclusion(
    ctx: dict[str, Any],
    *,
    root_label: str,
    rel: str,
    reason: str,
    source_id: str | None = None,
    commit_sha: str | None = None,
    size: int | None = None,
) -> None:
    key = _key("excluded", root_label, rel, commit_sha or "", reason)
    record = {
        "exclusion_key": key,
        "source_id": source_id,
        "root_label": root_label,
        "relative_path": rel,
        "commit_sha": commit_sha,
        "reason": reason,
        "size": size,
    }
    record["record_digest"] = _record_digest(record)
    if key in ctx["exclusion_by_id"]:
        return
    ctx["exclusion_by_id"][key] = record
    ctx["exclusions"].append(record)


def _classify_backup_kind(rel: str) -> str:
    if rel.endswith(".sqlite3"):
        return "service_sqlite"
    if rel.startswith("vault/"):
        return "vault_file"
    if rel.startswith("site/"):
        return "site_file"
    if rel.startswith("raw/"):
        return "raw_report"
    if rel.startswith("tools/"):
        return "tool_file"
    return "service_file"


def _classify_extra_kind(rel: str) -> str:
    if rel.endswith(".sqlite3"):
        return "extra_sqlite"
    if rel.endswith(".sigstore.json"):
        return "extra_signature"
    if rel.startswith("results/") or rel.startswith("reports/") or rel.startswith("evidence/"):
        return "extra_report"
    return "extra_file"


def _add_source(
    ctx: dict[str, Any],
    *,
    root_label: str,
    kind: str,
    rel: str,
    path: Path,
    metadata: dict[str, Any] | None = None,
) -> str | None:
    try:
        rel = _safe_rel(rel)
    except PreservationError:
        _add_issue(ctx, "unsafe_path", "unsafe source path", root=root_label, path=rel)
        return None
    reason = _credential_reason(rel)
    if reason:
        _add_exclusion(ctx, root_label=root_label, rel=rel, reason=reason)
        return None
    if path.is_symlink() or not path.is_file():
        _add_issue(ctx, "missing_source", "source is not a regular file", root=root_label, path=rel)
        return None
    try:
        digest, size = _digest_file(path)
    except OSError as exc:
        _add_issue(
            ctx,
            "missing_source",
            f"unable to read source: {type(exc).__name__}",
            root=root_label,
            path=rel,
        )
        return None
    source_id = _source_id(root_label, rel, digest)
    source = {
        "source_id": source_id,
        "kind": kind,
        "root_label": root_label,
        "relative_path": rel,
        "source_commit": None,
        "source_ref": None,
        "size": size,
        "sha256": digest,
        "blob_digest": digest,
        "metadata": metadata or {},
    }
    if source_id not in ctx["source_by_id"]:
        ctx["source_by_id"][source_id] = source
        ctx["sources"].append(source)
        ctx["blob_sizes"][digest] = size
    ctx["source_by_rel"][(root_label, rel)] = source_id
    ctx["source_by_resolved"][str(path.resolve())] = source_id
    ctx["covered_paths"][str(path.resolve())] = source_id
    return source_id


def _scan_tree(
    ctx: dict[str, Any],
    *,
    root_label: str,
    root_path: Path,
    backup: bool = False,
    extra: bool = False,
) -> None:
    root_path = root_path.resolve()
    if root_path.is_symlink() or not root_path.is_dir():
        _add_issue(
            ctx, "missing_source", "source root is missing", root=root_label, path=str(root_path)
        )
        return
    if root_label not in ctx["root_paths"]:
        ctx["root_paths"][root_label] = root_path
        ctx["roots"].append({"label": root_label, "path": str(root_path)})
    for path in sorted(root_path.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(root_path).as_posix()
        if path.is_symlink():
            _add_issue(
                ctx, "symlink_source", "symlink source is not allowed", root=root_label, path=rel
            )
            continue
        if not path.is_file():
            continue
        if backup:
            kind = _classify_backup_kind(rel)
        elif extra:
            kind = _classify_extra_kind(rel)
        else:
            kind = "observer_sqlite" if rel.endswith(".sqlite3") else "observer_file"
        source_id = _add_source(
            ctx, root_label=root_label, kind=kind, rel=rel, path=path, metadata={"root_kind": kind}
        )
        if source_id and rel.endswith(".sqlite3"):
            ctx["sqlite_candidates"].append(
                {
                    "source_id": source_id,
                    "root_label": root_label,
                    "relative_path": rel,
                    "path": path,
                    "root_path": root_path,
                }
            )


def _sqlite_role(rel: str, tables: set[str]) -> str:
    name = Path(rel).name
    if name == "state.sqlite3" or {"scans", "meta"} <= tables:
        return "state"
    if name == "publisher.sqlite3" or {"evidence", "catalog"} <= tables:
        return "publisher"
    if name == "archive.sqlite3" or {"verified", "verification_cache"} <= tables:
        return "archive"
    if name == "observations.sqlite3" or "passes" in tables:
        return "observer"
    return "sqlite"


def _resolve_source_path(
    ctx: dict[str, Any], root_path: Path, candidates: Iterable[Path]
) -> dict[str, Any] | None:
    for candidate in candidates:
        if candidate.is_symlink():
            _add_issue(ctx, "symlink_source", "symlink source is not allowed", path=str(candidate))
            return None
        if candidate.is_file():
            try:
                digest, size = _digest_file(candidate)
            except OSError:
                return None
            return {
                "path": candidate,
                "source_id": ctx["source_by_resolved"].get(str(candidate.resolve())),
                "sha256": digest,
                "size": size,
            }
    return None


def _resolve_raw(ctx: dict[str, Any], root_path: Path, report_path: Any) -> dict[str, Any] | None:
    if not isinstance(report_path, str) or not report_path:
        return None
    try:
        rel = _safe_rel(report_path)
    except PreservationError:
        _add_issue(ctx, "unsafe_path", "unsafe report_path", path=str(report_path))
        return None
    return _resolve_source_path(
        ctx,
        root_path,
        [root_path / "raw" / rel, root_path / rel],
    )


def _resolve_publisher_file(
    ctx: dict[str, Any], root_path: Path, rel: Any, *, quarantined: bool
) -> dict[str, Any] | None:
    if not isinstance(rel, str) or not rel:
        return None
    try:
        rel = _safe_rel(rel)
    except PreservationError:
        _add_issue(ctx, "unsafe_path", "unsafe publisher evidence path", path=str(rel))
        return None
    if quarantined:
        candidates = [
            root_path / "vault" / "quarantine" / rel,
            root_path / "quarantine" / rel,
        ]
    else:
        candidates = [
            root_path / "site" / rel,
            root_path / rel,
        ]
    return _resolve_source_path(ctx, root_path, candidates)


def _row_value(row: sqlite3.Row, key: str, default: Any = None) -> Any:
    return row[key] if key in row.keys() else default


def _json_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return {"bytes": len(value)}
    if isinstance(value, (dict, list, str, int, float, bool)) or value is None:
        return value
    return str(value)


def _extract_state(
    ctx: dict[str, Any], conn: sqlite3.Connection, source_id: str, root_path: Path, rel: str
) -> None:
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    catalog_id = "no-catalog"
    if "meta" in tables:
        row = conn.execute("SELECT value FROM meta WHERE key='catalog_id'").fetchone()
        if row is not None and row[0]:
            catalog_id = str(row[0])
    if "scans" in tables:
        for row in conn.execute("SELECT * FROM scans ORDER BY id").fetchall():
            original_id = _row_value(row, "id")
            attempt_key = _key("state-attempt", catalog_id, original_id)
            report_path = _row_value(row, "report_path")
            report_source_id = None
            file_info = None
            if report_path:
                file_info = _resolve_raw(ctx, root_path, report_path)
                if file_info is None:
                    _add_issue(
                        ctx,
                        "broken_reference",
                        "scan attempt references a missing raw report",
                        source_id=source_id,
                        path=str(report_path),
                    )
                else:
                    report_source_id = file_info["source_id"]
                    expected = _row_value(row, "report_digest") or _row_value(row, "raw_digest")
                    if expected and expected != file_info["sha256"]:
                        _add_issue(
                            ctx,
                            "digest_mismatch",
                            "scan attempt report digest does not match raw bytes",
                            source_id=source_id,
                            path=str(report_path),
                        )
            elif _row_value(row, "report_digest"):
                _add_issue(
                    ctx,
                    "broken_reference",
                    "scan attempt has a report digest but no report_path",
                    source_id=source_id,
                )
            repo = _row_value(row, "repo")
            sha = _row_value(row, "sha")
            host = None
            if isinstance(repo, str):
                try:
                    host = identity(repo)[0]
                except ValueError:
                    host = None
            record = {
                "attempt_key": attempt_key,
                "source_id": source_id,
                "source_kind": "service_state",
                "repo": repo,
                "host": host,
                "revision": sha,
                "spec_id": _row_value(row, "spec"),
                "action": _row_value(row, "action"),
                "outcome": _row_value(row, "outcome"),
                "verdict": _row_value(row, "verdict"),
                "status": _row_value(row, "status"),
                "exit_code": _row_value(row, "exit_code"),
                "scanned_at": _row_value(row, "scanned_at"),
                "started_at": _row_value(row, "started_at"),
                "ended_at": _row_value(row, "ended_at"),
                "original_attempt_id": original_id,
                "report_path": report_path,
                "report_source_id": report_source_id,
                "report_digest": _row_value(row, "report_digest")
                or (file_info["sha256"] if file_info else None),
                "raw_digest": _row_value(row, "raw_digest"),
                "complete": _row_value(row, "complete"),
                "tools_ok": _row_value(row, "tools_ok"),
                "missing_json": _row_value(row, "missing_checks"),
                "counts_json": _row_value(row, "counts_json"),
                "tool_inventory_json": _row_value(row, "tool_inventory"),
                "spec_json": _row_value(row, "spec_json"),
                "worker": _row_value(row, "worker"),
                "lease_generation": _row_value(row, "lease_generation"),
                "bytes": _row_value(row, "bytes"),
                "metadata_json": json.dumps(
                    {key: _json_value(row[key]) for key in row.keys()}, sort_keys=True
                ),
            }
            record = _record_excluding(record, "source_id", "report_source_id")
            existing = ctx["attempts"].get(attempt_key)
            if existing is not None and existing["record_digest"] != record["record_digest"]:
                _add_issue(
                    ctx,
                    "conflict",
                    "conflicting historical attempt records for the same attempt key",
                    source_id=source_id,
                    key=attempt_key,
                )
            else:
                ctx["attempts"][attempt_key] = record
    if "queue" in tables:
        for row in conn.execute("SELECT * FROM queue ORDER BY repo, sha, spec").fetchall():
            failure = _row_value(row, "failure")
            attempt_count = _row_value(row, "attempts", 0) or 0
            if not failure and not attempt_count:
                continue
            repo = _row_value(row, "repo")
            sha = _row_value(row, "sha")
            spec_id = _row_value(row, "spec")
            queue_key = _key("state-queue", catalog_id, repo, sha, spec_id)
            host = None
            if isinstance(repo, str):
                try:
                    host = identity(repo)[0]
                except ValueError:
                    host = None
            record = _record_excluding(
                {
                    "attempt_key": queue_key,
                    "source_id": source_id,
                    "source_kind": "service_queue_failure" if failure else "service_queue_attempts",
                    "repo": repo,
                    "host": host,
                    "revision": sha,
                    "spec_id": spec_id,
                    "action": None,
                    "outcome": None,
                    "verdict": None,
                    "status": "failed" if failure else "retried",
                    "exit_code": None,
                    "scanned_at": _row_value(row, "available_at") or _row_value(row, "enqueued_at"),
                    "started_at": _row_value(row, "claimed_at"),
                    "ended_at": _row_value(row, "available_at"),
                    "original_attempt_id": attempt_count,
                    "report_path": None,
                    "report_source_id": None,
                    "report_digest": None,
                    "raw_digest": None,
                    "complete": 0,
                    "tools_ok": 0,
                    "missing_json": None,
                    "counts_json": None,
                    "tool_inventory_json": None,
                    "spec_json": None,
                    "worker": None,
                    "lease_generation": _row_value(row, "lease_generation"),
                    "bytes": None,
                    "metadata_json": json.dumps(
                        {key: _json_value(row[key]) for key in row.keys()}, sort_keys=True
                    ),
                },
                "source_id",
                "report_source_id",
            )
            existing = ctx["attempts"].get(queue_key)
            if existing is not None and existing["record_digest"] != record["record_digest"]:
                _add_issue(
                    ctx,
                    "conflict",
                    "conflicting historical queue attempt records",
                    source_id=source_id,
                    key=queue_key,
                )
            else:
                ctx["attempts"][queue_key] = record
    if "scan_specs" in tables:
        for row in conn.execute("SELECT * FROM scan_specs").fetchall():
            spec_id = _row_value(row, "spec_id")
            if not spec_id:
                continue
            record = _record_excluding(
                {
                    "spec_id": spec_id,
                    "canonical_json": _row_value(row, "canonical_json"),
                    "action": _row_value(row, "action"),
                    "tool_provenance": _row_value(row, "tool_provenance"),
                    "schema_version": _row_value(row, "schema_version"),
                    "approval": _row_value(row, "approval"),
                    "created_at": _row_value(row, "created_at"),
                    "source_id": source_id,
                },
                "source_id",
            )
            existing = ctx["specs"].get(spec_id)
            if existing is not None and existing["record_digest"] != record["record_digest"]:
                _add_issue(ctx, "conflict", "conflicting historical spec records", key=spec_id)
            else:
                ctx["specs"][spec_id] = record
    if "approvals" in tables:
        for row in conn.execute("SELECT * FROM approvals ORDER BY id").fetchall():
            decision = _row_value(row, "decision")
            reason = _row_value(row, "reason")
            text = f"{decision} {reason}".casefold()
            if "withdraw" not in text and "visibility" not in text:
                continue
            key = _key(
                "state-withdrawal",
                _row_value(row, "repo_id"),
                _row_value(row, "sha"),
                decision,
                reason,
                _row_value(row, "reviewed_at"),
                _row_value(row, "id"),
            )
            record = _record_excluding(
                {
                    "withdrawal_key": key,
                    "source_id": source_id,
                    "repo": _row_value(row, "repo_id"),
                    "revision": _row_value(row, "sha"),
                    "withdrawn_at": _row_value(row, "reviewed_at"),
                    "reason": reason,
                    "kind": "state-approval-revocation",
                    "metadata_json": json.dumps(
                        {k: _json_value(row[k]) for k in row.keys()}, sort_keys=True
                    ),
                },
                "source_id",
            )
            ctx["withdrawals"][key] = record
    if "meta" in tables:
        for row in conn.execute(
            "SELECT key,value FROM meta WHERE key LIKE 'withdrawal:%' ORDER BY key"
        ).fetchall():
            marker = str(row["key"] or "")
            parts = marker.split(":", 2)
            repo = parts[1] if len(parts) > 1 else None
            sha = parts[2] if len(parts) > 2 else None
            key = _key("state-withdrawal-marker", marker, row["value"])
            record = _record_excluding(
                {
                    "withdrawal_key": key,
                    "source_id": source_id,
                    "repo": repo,
                    "revision": sha,
                    "withdrawn_at": None,
                    "reason": "withdrawal_marker",
                    "kind": "state-withdrawal-marker",
                    "metadata_json": json.dumps(
                        {"key": marker, "value": _json_value(row["value"])}, sort_keys=True
                    ),
                },
                "source_id",
            )
            ctx["withdrawals"][key] = record


def _extract_publisher(
    ctx: dict[str, Any], conn: sqlite3.Connection, source_id: str, root_path: Path, rel: str
) -> None:
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "evidence" in tables:
        for row in conn.execute("SELECT * FROM evidence ORDER BY id").fetchall():
            repo = _row_value(row, "repo")
            sha = _row_value(row, "sha")
            report = _row_value(row, "report")
            bundle = _row_value(row, "bundle")
            path = _row_value(row, "path")
            quarantined = bool(_row_value(row, "quarantined", 0))
            public_digest = _row_value(row, "public_digest")
            file_info = _resolve_publisher_file(ctx, root_path, path, quarantined=quarantined)
            if file_info is None:
                _add_issue(
                    ctx,
                    "broken_reference",
                    "publisher evidence file is missing",
                    source_id=source_id,
                    path=str(path),
                )
            else:
                expected = (
                    public_digest
                    if isinstance(path, str) and path.startswith("evidence/") and public_digest
                    else report
                )
                if expected and expected != file_info["sha256"]:
                    _add_issue(
                        ctx,
                        "digest_mismatch",
                        "publisher evidence file digest mismatch",
                        source_id=source_id,
                        path=str(path),
                    )
            bundle_path = (
                path[:-5] + ".sigstore.json"
                if isinstance(path, str) and path.endswith(".json")
                else None
            )
            bundle_info = (
                _resolve_publisher_file(ctx, root_path, bundle_path, quarantined=quarantined)
                if bundle_path
                else None
            )
            if bundle_info is None:
                _add_issue(
                    ctx,
                    "broken_reference",
                    "publisher signature bundle is missing",
                    source_id=source_id,
                    path=str(bundle_path),
                )
            elif bundle and bundle != bundle_info["sha256"]:
                _add_issue(
                    ctx,
                    "digest_mismatch",
                    "publisher signature bundle digest mismatch",
                    source_id=source_id,
                    path=str(bundle_path),
                )
            host = None
            if isinstance(repo, str):
                try:
                    host = identity(repo)[0]
                except ValueError:
                    host = None
            assessment_key = _key("publisher-evidence", repo, report, path)
            record = _record_excluding(
                {
                    "assessment_key": assessment_key,
                    "source_id": source_id,
                    "source_kind": "publisher_evidence",
                    "repo": repo,
                    "host": host,
                    "revision": sha,
                    "report_digest": report,
                    "bundle_digest": bundle,
                    "public_digest": public_digest,
                    "path": path,
                    "bundle_path": bundle_path,
                    "scanned": _row_value(row, "scanned"),
                    "risk": _row_value(row, "risk"),
                    "action": _row_value(row, "action"),
                    "outcome": _row_value(row, "outcome"),
                    "complete": _row_value(row, "complete"),
                    "missing_json": _row_value(row, "missing"),
                    "expiry": _row_value(row, "expiry"),
                    "attempt_id": _row_value(row, "attempt_id"),
                    "quarantined": 1 if quarantined else 0,
                    "metadata_json": json.dumps(
                        {key: _json_value(row[key]) for key in row.keys()}, sort_keys=True
                    ),
                },
                "source_id",
            )
            existing = ctx["assessments"].get(assessment_key)
            if existing is not None and existing["record_digest"] != record["record_digest"]:
                _add_issue(
                    ctx, "conflict", "conflicting publisher evidence records", key=assessment_key
                )
            else:
                ctx["assessments"][assessment_key] = record
            signature_key = _key("publisher-signature", repo, report, bundle, path)
            signature = _record_excluding(
                {
                    "signature_key": signature_key,
                    "source_id": source_id,
                    "repo": repo,
                    "revision": sha,
                    "report_digest": report,
                    "bundle_digest": bundle,
                    "path": path,
                    "bundle_path": bundle_path,
                    "signer": None,
                    "issuer": None,
                    "trust_digest": None,
                    "verified_at": _row_value(row, "scanned"),
                    "metadata_json": json.dumps({"kind": "publisher_evidence"}, sort_keys=True),
                },
                "source_id",
            )
            ctx["signatures"][signature_key] = signature
    if "catalog" in tables:
        for row in conn.execute("SELECT * FROM catalog ORDER BY repo").fetchall():
            if not (
                _row_value(row, "withdrawn", 0)
                or _row_value(row, "visibility_withdrawn", 0)
                or _row_value(row, "renamed_withdrawn", 0)
            ):
                continue
            repo = _row_value(row, "repo")
            key = _key(
                "publisher-withdrawal",
                repo,
                _row_value(row, "withdrawn_reason"),
                _row_value(row, "observed_at"),
                _row_value(row, "visibility_withdrawn"),
                _row_value(row, "renamed_withdrawn"),
            )
            record = _record_excluding(
                {
                    "withdrawal_key": key,
                    "source_id": source_id,
                    "repo": repo,
                    "revision": _row_value(row, "head"),
                    "withdrawn_at": _row_value(row, "observed_at"),
                    "reason": _row_value(row, "withdrawn_reason"),
                    "kind": "publisher-catalog-withdrawal",
                    "metadata_json": json.dumps(
                        {k: _json_value(row[k]) for k in row.keys()}, sort_keys=True
                    ),
                },
                "source_id",
            )
            ctx["withdrawals"][key] = record


def _extract_archive(
    ctx: dict[str, Any], conn: sqlite3.Connection, source_id: str, root_path: Path, rel: str
) -> None:
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "verified" not in tables:
        return
    for row in conn.execute("SELECT * FROM verified ORDER BY path").fetchall():
        path = _row_value(row, "path")
        report = _row_value(row, "report")
        bundle = _row_value(row, "bundle")
        trust = _row_value(row, "trust")
        for digest, label in ((report, "report"), (bundle, "bundle")):
            if not digest:
                continue
            obj = root_path / "vault" / "objects" / str(digest)
            if obj.is_symlink() or not obj.is_file():
                _add_issue(
                    ctx,
                    "broken_reference",
                    f"archive verified {label} object is missing",
                    source_id=source_id,
                    path=str(path),
                    digest=digest,
                )
                continue
            try:
                actual, _ = _digest_file(obj)
            except OSError:
                actual = None
            if actual != digest:
                _add_issue(
                    ctx,
                    "digest_mismatch",
                    f"archive verified {label} object digest mismatch",
                    source_id=source_id,
                    path=str(path),
                    digest=digest,
                )
        key = _key("archive-verified", source_id, path, report, bundle, trust)
        record = _record_excluding(
            {
                "archive_key": key,
                "source_id": source_id,
                "path": path,
                "repo": _row_value(row, "repo"),
                "revision": _row_value(row, "sha"),
                "report_digest": report,
                "bundle_digest": bundle,
                "trust_digest": trust,
                "verified_at": _row_value(row, "verified_at"),
            },
            "source_id",
        )
        ctx["archive_verified"][key] = record


def _process_sqlite_candidates(ctx: dict[str, Any]) -> None:
    for candidate in ctx["sqlite_candidates"]:
        path: Path = candidate["path"]
        source_id = candidate["source_id"]
        rel = candidate["relative_path"]
        root_path: Path = candidate["root_path"]
        try:
            conn = _sqlite_ro(path)
        except sqlite3.Error as exc:
            _add_issue(
                ctx,
                "invalid_sqlite",
                f"unable to open SQLite snapshot: {type(exc).__name__}",
                source_id=source_id,
            )
            continue
        try:
            integrity = [row[0] for row in conn.execute("PRAGMA integrity_check").fetchall()]
            integrity_ok = integrity == ["ok"]
            tables = _sqlite_tables(conn)
            role = _sqlite_role(rel, set(tables))
            source = ctx["source_by_id"].get(source_id, {})
            snapshot = _record(
                {
                    "source_id": source_id,
                    "role": role,
                    "relative_path": rel,
                    "sha256": source.get("sha256"),
                    "size": source.get("size"),
                    "integrity": "ok" if integrity_ok else "failed",
                    "tables_json": json.dumps(tables, sort_keys=True),
                }
            )
            ctx["sqlite_snapshots"][source_id] = snapshot
            if not integrity_ok:
                _add_issue(
                    ctx,
                    "invalid_sqlite",
                    "SQLite snapshot integrity check failed",
                    source_id=source_id,
                )
                continue
            if role == "state":
                _extract_state(ctx, conn, source_id, root_path, rel)
            elif role == "publisher":
                _extract_publisher(ctx, conn, source_id, root_path, rel)
            elif role == "archive":
                _extract_archive(ctx, conn, source_id, root_path, rel)
        except sqlite3.Error as exc:
            _add_issue(
                ctx,
                "invalid_sqlite",
                f"SQLite extraction failed: {type(exc).__name__}",
                source_id=source_id,
            )
        finally:
            conn.close()


def _check_vault_object(
    ctx: dict[str, Any], root_path: Path, digest: Any, *, label: str, path: str
) -> None:
    if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        _add_issue(ctx, "broken_reference", f"invalid {label} digest in manifest", path=path)
        return
    obj = root_path / "vault" / "objects" / digest
    if obj.is_symlink() or not obj.is_file():
        _add_issue(
            ctx,
            "broken_reference",
            f"vault object for {label} is missing",
            path=path,
            digest=digest,
        )
        return
    try:
        actual, _ = _digest_file(obj)
    except OSError:
        actual = None
    if actual != digest:
        _add_issue(
            ctx,
            "digest_mismatch",
            f"vault object for {label} digest mismatch",
            path=path,
            digest=digest,
        )


def _extract_manifests(ctx: dict[str, Any]) -> None:
    for source in ctx["sources"]:
        rel = source["relative_path"]
        root_label = source["root_label"]
        root_path = ctx["root_paths"].get(root_label)
        if root_path is None:
            continue
        path = root_path / rel
        if rel.startswith("vault/imports/") and rel.endswith(".json"):
            try:
                doc = json.loads(path.read_bytes())
            except (OSError, ValueError):
                _add_issue(
                    ctx, "invalid_manifest", "vault import manifest is not valid JSON", path=rel
                )
                continue
            if not isinstance(doc, dict):
                _add_issue(
                    ctx, "invalid_manifest", "vault import manifest must be an object", path=rel
                )
                continue
            manifest_digest = source["sha256"]
            manifest_key = _key("vault-import", source["source_id"])
            record = _record_excluding(
                {
                    "manifest_key": manifest_key,
                    "manifest_digest": manifest_digest,
                    "kind": "vault-import",
                    "source_id": source["source_id"],
                    "path": rel,
                    "signer": doc.get("signer"),
                    "issuer": doc.get("issuer"),
                    "trust_digest": doc.get("trust"),
                    "verifier_version": doc.get("verifier_version"),
                    "accounting_json": json.dumps(doc.get("accounting") or {}, sort_keys=True),
                },
                "source_id",
            )
            ctx["manifests"][manifest_key] = record
            reports = doc.get("reports")
            if isinstance(reports, dict):
                for report_rel, entry in sorted(reports.items()):
                    if not isinstance(entry, dict) or entry.get("error"):
                        continue
                    report_digest = entry.get("report")
                    bundle_digest = entry.get("bundle")
                    _check_vault_object(
                        ctx,
                        root_path,
                        report_digest,
                        label="report",
                        path=f"{rel}:{report_rel}",
                    )
                    _check_vault_object(
                        ctx,
                        root_path,
                        bundle_digest,
                        label="bundle",
                        path=f"{rel}:{report_rel}",
                    )
                    signature_key = _key("vault-import-signature", manifest_digest, report_rel)
                    signature = _record_excluding(
                        {
                            "signature_key": signature_key,
                            "source_id": source["source_id"],
                            "repo": entry.get("repo"),
                            "revision": entry.get("sha"),
                            "report_digest": report_digest,
                            "bundle_digest": bundle_digest,
                            "path": report_rel,
                            "bundle_path": str(report_rel)[:-5] + ".sigstore.json"
                            if str(report_rel).endswith(".json")
                            else None,
                            "signer": doc.get("signer"),
                            "issuer": doc.get("issuer"),
                            "trust_digest": doc.get("trust"),
                            "verified_at": None,
                            "metadata_json": json.dumps(
                                {"manifest_digest": manifest_digest, "kind": "vault-import"},
                                sort_keys=True,
                            ),
                        },
                        "source_id",
                    )
                    ctx["signatures"][signature_key] = signature
            excluded = doc.get("excluded_assets")
            if isinstance(excluded, dict):
                for asset in ("og.png", "CNAME"):
                    if asset in excluded:
                        _check_vault_object(
                            ctx,
                            root_path,
                            excluded[asset],
                            label=asset,
                            path=f"{rel}:{asset}",
                        )
        elif rel in ("site/manifest.json", "site/v1/manifest.json"):
            try:
                doc = json.loads(path.read_bytes())
            except (OSError, ValueError):
                doc = {}
            kind = "site-manifest"
            manifest_key = _key("site-manifest", source["source_id"])
            record = _record_excluding(
                {
                    "manifest_key": manifest_key,
                    "manifest_digest": source["sha256"],
                    "kind": kind,
                    "source_id": source["source_id"],
                    "path": rel,
                    "signer": None,
                    "issuer": None,
                    "trust_digest": None,
                    "verifier_version": None,
                    "accounting_json": json.dumps(
                        {"counts": doc.get("counts") if isinstance(doc, dict) else None},
                        sort_keys=True,
                    ),
                },
                "source_id",
            )
            ctx["manifests"][manifest_key] = record


def _process_legacy(ctx: dict[str, Any], repo: Path | None, commit: str | None) -> None:
    if repo is None or commit is None:
        _add_issue(
            ctx,
            "legacy_cli_missing",
            "legacy CLI index history must be pinned to a full commit",
        )
        return
    repo = repo.resolve()
    try:
        pinned = _verify_pinned_commit(repo, commit)
    except PreservationError as exc:
        _add_issue(ctx, "legacy_cli_invalid", str(exc), path=str(repo), commit=commit)
        return
    repo_head = _git_repo_head(repo)
    repo_id = "legacy-cli"
    try:
        raw_commits = str(_git(repo, ["rev-list", "--reverse", pinned], text=True)).splitlines()
    except PreservationError as exc:
        _add_issue(ctx, "legacy_cli_invalid", str(exc), path=str(repo))
        return
    raw_commits = [item.strip() for item in raw_commits if item.strip()]
    if pinned not in raw_commits:
        _add_issue(
            ctx, "legacy_cli_invalid", "pinned commit is not in legacy history", commit=pinned
        )
        return
    blob_cache: dict[str, tuple[str, int]] = {}
    pinned_tree: list[dict[str, Any]] = []
    for commit_sha in raw_commits:
        try:
            raw_commit = _git(repo, ["cat-file", "commit", commit_sha])
            assert isinstance(raw_commit, bytes)
            info = _parse_commit_object(raw_commit)
            entries = _git_tree_entries(repo, commit_sha)
        except PreservationError as exc:
            _add_issue(ctx, "legacy_cli_invalid", str(exc), commit=commit_sha)
            continue
        raw_digest = _digest_bytes(raw_commit)
        ctx["blob_sizes"][raw_digest] = len(raw_commit)
        commit_key = f"{repo_id}:{commit_sha}"
        paths_in_commit: set[str] = set()
        commit_entries: list[dict[str, Any]] = []
        for entry in entries:
            rel = entry["path"]
            try:
                rel = _safe_rel(rel)
            except PreservationError:
                _add_issue(
                    ctx,
                    "unsafe_path",
                    "unsafe path in legacy git history",
                    commit=commit_sha,
                    path=entry["path"],
                )
                continue
            reason = _credential_reason(rel)
            if reason:
                _add_exclusion(
                    ctx,
                    root_label="legacy-cli",
                    rel=rel,
                    reason=reason,
                    commit_sha=commit_sha,
                )
                continue
            paths_in_commit.add(rel)
            if entry["type"] != "blob":
                _add_issue(
                    ctx,
                    "unsupported_legacy_entry",
                    "legacy git tree entry is not a blob",
                    commit=commit_sha,
                    path=rel,
                    mode=entry["mode"],
                )
                continue
            object_sha = entry["git_blob_sha"]
            if object_sha not in blob_cache:
                try:
                    raw_blob = _git(repo, ["cat-file", "blob", object_sha])
                    assert isinstance(raw_blob, bytes)
                except PreservationError as exc:
                    _add_issue(
                        ctx,
                        "broken_reference",
                        str(exc),
                        commit=commit_sha,
                        path=rel,
                    )
                    continue
                blob_cache[object_sha] = (_digest_bytes(raw_blob), len(raw_blob))
            blob_digest, size = blob_cache[object_sha]
            ctx["blob_sizes"][blob_digest] = size
            entry_key = _key("legacy-entry", repo_id, commit_sha, rel)
            record = _record(
                {
                    "entry_key": entry_key,
                    "repo_id": repo_id,
                    "commit_sha": commit_sha,
                    "path_hash": hashlib.sha256(rel.encode()).hexdigest(),
                    "path": rel,
                    "mode": entry["mode"],
                    "git_blob_sha": object_sha,
                    "blob_digest": blob_digest,
                    "size": size,
                }
            )
            ctx["legacy_entries"][entry_key] = record
            commit_entries.append(record)
            if commit_sha == pinned:
                pinned_tree.append({"path": rel, "sha256": blob_digest, "size": size})
        for rel in sorted(paths_in_commit):
            if (
                rel.startswith("results/")
                and rel.endswith(".json")
                and not rel.endswith(".sigstore.json")
            ):
                companion = rel[:-5] + ".sigstore.json"
                if companion not in paths_in_commit:
                    _add_issue(
                        ctx,
                        "broken_reference",
                        "legacy report is missing its signature bundle",
                        commit=commit_sha,
                        path=rel,
                        expected=companion,
                    )
            if rel.endswith(".sigstore.json"):
                report_rel = rel.removesuffix(".sigstore.json") + ".json"
                if report_rel not in paths_in_commit:
                    _add_issue(
                        ctx,
                        "broken_reference",
                        "legacy signature bundle is missing its report",
                        commit=commit_sha,
                        path=rel,
                        expected=report_rel,
                    )
                bundle_entry = next((e for e in commit_entries if e["path"] == rel), None)
                report_entry = next((e for e in commit_entries if e["path"] == report_rel), None)
                if bundle_entry is not None:
                    signature_key = _key("legacy-cli-signature", commit_sha, rel)
                    ctx["signatures"][signature_key] = _record(
                        {
                            "signature_key": signature_key,
                            "source_id": f"legacy-cli:{commit_sha}:{rel}",
                            "repo": None,
                            "revision": None,
                            "report_digest": report_entry["blob_digest"] if report_entry else None,
                            "bundle_digest": bundle_entry["blob_digest"],
                            "path": report_rel,
                            "bundle_path": rel,
                            "signer": None,
                            "issuer": None,
                            "trust_digest": None,
                            "verified_at": None,
                            "metadata_json": json.dumps({"commit": commit_sha}, sort_keys=True),
                        }
                    )
        commit_record = _record(
            {
                "commit_key": commit_key,
                "repo_id": repo_id,
                "commit_sha": commit_sha,
                "parent_shas": json.dumps(info["parent_shas"]),
                "tree_sha": info["tree_sha"],
                "author_name": info["author_name"],
                "author_email": info["author_email"],
                "authored_at": info["authored_at"],
                "committer_name": info["committer_name"],
                "committer_email": info["committer_email"],
                "committed_at": info["committed_at"],
                "message": info["message"],
                "raw_digest": raw_digest,
                "raw_size": len(raw_commit),
                "entry_count": len(commit_entries),
                "total_bytes": sum(item["size"] for item in commit_entries),
            }
        )
        ctx["legacy_commits"][commit_key] = commit_record
    ctx["legacy"] = {
        "repo_id": repo_id,
        "repo_path": str(repo),
        "pinned_commit": pinned,
        "repo_head": repo_head,
        "commits": sorted(ctx["legacy_commits"].values(), key=lambda item: item["commit_sha"]),
        "entries": sorted(
            ctx["legacy_entries"].values(),
            key=lambda item: (item["commit_sha"], item["path"]),
        ),
        "pinned_tree": sorted(pinned_tree, key=lambda item: item["path"]),
    }


def _is_artifact(rel: str) -> bool:
    parts = [part.casefold() for part in rel.split("/")]
    basename = parts[-1]
    if basename.endswith((".sqlite3", ".sigstore.json")):
        return True
    if basename in ARTIFACT_NAMES:
        return True
    if any(part in ARTIFACT_DIRS for part in parts[:-1]):
        return True
    return False


def _discover_outside(
    *,
    discovery_roots: list[Path],
    covered_paths: dict[str, str],
    covered_git: dict[str, str],
    legacy_repo_path: str | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    issues: list[dict[str, Any]] = []
    summary: dict[str, Any] = {
        "roots": [str(path) for path in discovery_roots],
        "discovered": 0,
        "covered": 0,
        "uncovered": 0,
    }
    legacy_root = Path(legacy_repo_path).resolve() if legacy_repo_path else None
    for root in discovery_roots:
        root_path = root.resolve()
        if root_path.is_symlink() or not root_path.is_dir():
            issues.append(
                _issue("missing_discovery_root", "discovery root is missing", path=str(root))
            )
            continue
        for path in sorted(root_path.rglob("*")):
            if path.is_dir():
                continue
            if ".git" in path.relative_to(root_path).parts:
                continue
            rel = path.relative_to(root_path).as_posix()
            if path.is_symlink():
                issues.append(_issue("symlink_source", "symlink in discovery root", path=str(path)))
                continue
            if not path.is_file() or _credential_reason(rel):
                continue
            if not _is_artifact(rel):
                continue
            summary["discovered"] += 1
            try:
                digest, size = _digest_file(path)
            except OSError:
                issues.append(
                    _issue("missing_source", "unable to read discovered source", path=str(path))
                )
                continue
            resolved = str(path.resolve())
            covered = resolved in covered_paths
            if not covered and legacy_root is not None:
                try:
                    legacy_rel = path.resolve().relative_to(legacy_root).as_posix()
                except ValueError:
                    legacy_rel = None
                if legacy_rel is not None and covered_git.get(legacy_rel) == digest:
                    covered = True
            if covered:
                summary["covered"] += 1
            else:
                summary["uncovered"] += 1
                issues.append(
                    _issue(
                        "uncovered_source",
                        "artifact outside the signed backup inventory is not covered",
                        path=str(path),
                        relative_path=rel,
                        size=size,
                        sha256=digest,
                    )
                )
    return summary, issues


def _covered_git(
    doc: dict[str, Any] | None = None, legacy: dict[str, Any] | None = None
) -> dict[str, str]:
    legacy_doc = legacy if legacy is not None else (doc or {}).get("legacy_cli") or {}
    pinned = legacy_doc.get("pinned_commit")
    out: dict[str, str] = {}
    for entry in legacy_doc.get("entries") or []:
        if entry.get("commit_sha") == pinned:
            out[entry["path"]] = entry["blob_digest"]
    return out


def build_inventory(
    *,
    service_backup: Path,
    capacity: dict[str, Any] | None,
    legacy_repo: Path | None,
    legacy_commit: str | None,
    observer_dir: Path | None = None,
    extra_roots: list[Path | tuple[str, Path]] | None = None,
    discovery_roots: list[Path] | None = None,
    freeze: dict[str, Any] | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Read all sources read-only and build a signed-ready preservation inventory."""
    created_at = now or _utcnow()
    ctx = _new_ctx()
    backup_path = service_backup.resolve()
    backup_inventory = None
    backup_digest = None
    backup_verified = False
    try:
        from ops import restore as service_restore

        backup_inventory, backup_digest = service_restore.verify_inventory_with_digest(
            backup_path, require_signature=True
        )
        backup_verified = True
    except Exception as exc:
        _add_issue(ctx, "backup_unverified", f"signed service backup verification failed: {exc}")
    ctx["backup"] = {
        "path": str(backup_path),
        "verified": backup_verified,
        "signed": (backup_path / "inventory.sig").is_file(),
        "inventory_digest": backup_digest,
        "files": len((backup_inventory or {}).get("files", [])),
        "databases": sorted(((backup_inventory or {}).get("databases") or {}).keys()),
    }
    if backup_path.is_dir():
        _scan_tree(ctx, root_label="service-backup", root_path=backup_path, backup=True)
    else:
        _add_issue(ctx, "missing_source", "signed service backup is missing", path=str(backup_path))
    if observer_dir is not None:
        _scan_tree(ctx, root_label="observer", root_path=observer_dir)
    labels: set[str] = {"service-backup", "observer", "legacy-cli"}
    for index, item in enumerate(extra_roots or []):
        if isinstance(item, tuple):
            raw_label, path = item
            label = _clean_label(raw_label)
        else:
            path = item
            label = _clean_label(f"extra-{index}-{Path(item).name}")
        if label in labels:
            _add_issue(ctx, "duplicate_root_label", "duplicate source root label", label=label)
            continue
        labels.add(label)
        _scan_tree(ctx, root_label=label, root_path=Path(path), extra=True)
    _process_sqlite_candidates(ctx)
    _extract_manifests(ctx)
    _process_legacy(ctx, legacy_repo, legacy_commit)
    discovery = list(discovery_roots or [])
    covered_git = _covered_git(legacy=ctx["legacy"])
    discovery_summary, discovery_issues = _discover_outside(
        discovery_roots=discovery,
        covered_paths=ctx["covered_paths"],
        covered_git=covered_git,
        legacy_repo_path=(ctx["legacy"] or {}).get("repo_path"),
    )
    ctx["discovery"] = discovery_summary
    ctx["issues"].extend(discovery_issues)
    unique_bytes = sum(ctx["blob_sizes"].values())
    restore_bytes = (
        sum(source["size"] for source in ctx["sources"])
        + sum(entry["size"] for entry in ctx["legacy_entries"].values())
        + sum(commit["raw_size"] for commit in ctx["legacy_commits"].values())
    )
    capacity_result = validate_capacity(
        capacity, unique_bytes=unique_bytes, restore_bytes=restore_bytes, now=created_at
    )
    ctx["issues"].extend(capacity_result["issues"])
    ctx["capacity"] = {
        "input": capacity,
        "summary": capacity_result["summary"],
    }
    freeze_result = (
        validate_freeze(freeze, inventory_created_at=created_at, now=created_at)
        if freeze is not None
        else {"ok": True, "issues": []}
    )
    if freeze is not None:
        ctx["issues"].extend(freeze_result["issues"])
    sources = sorted(ctx["sources"], key=lambda item: item["source_id"])
    exclusions = sorted(ctx["exclusions"], key=lambda item: item["exclusion_key"])
    attempts = sorted(ctx["attempts"].values(), key=lambda item: item["attempt_key"])
    assessments = sorted(ctx["assessments"].values(), key=lambda item: item["assessment_key"])
    specs = sorted(ctx["specs"].values(), key=lambda item: item["spec_id"])
    withdrawals = sorted(ctx["withdrawals"].values(), key=lambda item: item["withdrawal_key"])
    manifests = sorted(ctx["manifests"].values(), key=lambda item: item["manifest_key"])
    signatures = sorted(ctx["signatures"].values(), key=lambda item: item["signature_key"])
    archive_verified = sorted(
        ctx["archive_verified"].values(), key=lambda item: item["archive_key"]
    )
    snapshots = sorted(ctx["sqlite_snapshots"].values(), key=lambda item: item["source_id"])
    blobs = [{"digest": digest, "size": size} for digest, size in sorted(ctx["blob_sizes"].items())]
    legacy = ctx["legacy"] or {}
    counts = {
        "sources": len(sources),
        "exclusions": len(exclusions),
        "blobs": len(blobs),
        "unique_bytes": unique_bytes,
        "restore_bytes": restore_bytes,
        "attempts": len(attempts),
        "assessments": len(assessments),
        "specs": len(specs),
        "withdrawals": len(withdrawals),
        "manifests": len(manifests),
        "signatures": len(signatures),
        "archive_verified": len(archive_verified),
        "sqlite_snapshots": len(snapshots),
        "legacy_commits": len(ctx["legacy_commits"]),
        "legacy_entries": len(ctx["legacy_entries"]),
        "reports_outside_backup": sum(
            1 for source in sources if source["kind"] in ("extra_report", "extra_file")
        ),
    }
    digest_input = {
        "sources": [
            [
                source["source_id"],
                source["kind"],
                source["root_label"],
                source["relative_path"],
                source["size"],
                source["sha256"],
                source["blob_digest"],
            ]
            for source in sources
        ],
        "blobs": [[item["digest"], item["size"]] for item in blobs],
        "attempts": [[item["attempt_key"], item["record_digest"]] for item in attempts],
        "assessments": [[item["assessment_key"], item["record_digest"]] for item in assessments],
        "specs": [[item["spec_id"], item["record_digest"]] for item in specs],
        "withdrawals": [[item["withdrawal_key"], item["record_digest"]] for item in withdrawals],
        "manifests": [[item["manifest_key"], item["record_digest"]] for item in manifests],
        "signatures": [[item["signature_key"], item["record_digest"]] for item in signatures],
        "archive_verified": [
            [item["archive_key"], item["record_digest"]] for item in archive_verified
        ],
        "sqlite_snapshots": [[item["source_id"], item["record_digest"]] for item in snapshots],
        "legacy_commits": [
            [item["repo_id"], item["commit_sha"], item["record_digest"]]
            for item in legacy.get("commits", [])
        ],
        "legacy_entries": [
            [
                item["repo_id"],
                item["commit_sha"],
                item["path"],
                item["blob_digest"],
                item["record_digest"],
            ]
            for item in legacy.get("entries", [])
        ],
        "exclusions": [
            [item["exclusion_key"], item["relative_path"], item["commit_sha"], item["reason"]]
            for item in exclusions
        ],
        "legacy_pinned": legacy.get("pinned_commit"),
        "legacy_repo_head": legacy.get("repo_head"),
    }
    blocking = sorted(
        ctx["issues"],
        key=lambda item: (item["kind"], item.get("path", ""), item.get("message", "")),
    )
    return {
        "schema": INVENTORY_SCHEMA,
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "created_at": created_at,
        "ok": not blocking,
        "roots": sorted(ctx["roots"], key=lambda item: item["label"]),
        "discovery_roots": [str(path) for path in discovery],
        "backup": ctx["backup"],
        "capacity": ctx["capacity"],
        "writer_freeze": freeze,
        "writer_freeze_valid": freeze_result["ok"] if freeze is not None else False,
        "sources": sources,
        "exclusions": exclusions,
        "blobs": blobs,
        "sqlite_snapshots": snapshots,
        "attempts": attempts,
        "assessments": assessments,
        "specs": specs,
        "withdrawals": withdrawals,
        "manifests": manifests,
        "signatures": signatures,
        "archive_verified": archive_verified,
        "legacy_cli": legacy,
        "discovery": discovery_summary,
        "blocking_issues": blocking,
        "counts": counts,
        "source_set_digest": _digest_obj(digest_input),
    }


def verify_inventory_sources(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Verify every source still matches the signed inventory and discovery is complete."""
    blockers: list[dict[str, Any]] = []
    root_paths = {item["label"]: Path(item["path"]) for item in doc.get("roots", [])}
    expected_by_root: dict[str, set[str]] = {}
    for source in doc.get("sources", []):
        label = source["root_label"]
        rel = source["relative_path"]
        expected_by_root.setdefault(label, set()).add(rel)
        root = root_paths.get(label)
        if root is None:
            blockers.append(_issue("missing_source", "source root is missing", root=label))
            continue
        try:
            rel = _safe_rel(rel)
        except PreservationError:
            blockers.append(_issue("unsafe_path", "unsafe source path", root=label, path=rel))
            continue
        path = root / rel
        if path.is_symlink() or not path.is_file():
            blockers.append(
                _issue("missing_source", "source file is missing", root=label, path=rel)
            )
            continue
        try:
            digest, size = _digest_file(path)
        except OSError:
            blockers.append(
                _issue("missing_source", "source file is unreadable", root=label, path=rel)
            )
            continue
        if size != source["size"] or digest != source["sha256"]:
            blockers.append(
                _issue(
                    "digest_mismatch",
                    "source file changed after inventory",
                    root=label,
                    path=rel,
                    expected=source["sha256"],
                    actual=digest,
                )
            )
    for label, root in root_paths.items():
        if label == "legacy-cli":
            continue
        if not root.is_dir():
            blockers.append(_issue("missing_source", "source root is missing", root=label))
            continue
        current: set[str] = set()
        for path in sorted(root.rglob("*")):
            if path.is_dir() or path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if _credential_reason(rel):
                continue
            current.add(rel)
        expected = expected_by_root.get(label, set())
        for rel in sorted(current - expected):
            blockers.append(
                _issue(
                    "new_source_after_inventory",
                    "new source file appeared after inventory; catch up under freeze",
                    root=label,
                    path=rel,
                )
            )
        for rel in sorted(expected - current):
            blockers.append(
                _issue("missing_source", "inventoried source is missing", root=label, path=rel)
            )
    legacy = doc.get("legacy_cli") or {}
    if legacy:
        repo = Path(legacy.get("repo_path", ""))
        pinned = legacy.get("pinned_commit")
        try:
            _verify_pinned_commit(repo, pinned)
            head = _git_repo_head(repo)
            if legacy.get("repo_head") and head != legacy.get("repo_head"):
                blockers.append(
                    _issue(
                        "legacy_repo_changed",
                        "legacy CLI repository HEAD moved after inventory; catch up under freeze",
                        expected=legacy.get("repo_head"),
                        actual=head,
                    )
                )
        except PreservationError as exc:
            blockers.append(_issue("legacy_cli_invalid", str(exc), path=str(repo)))
        blob_cache: dict[str, tuple[str, int]] = {}
        for commit in legacy.get("commits", []):
            try:
                raw = _git(repo, ["cat-file", "commit", commit["commit_sha"]])
                assert isinstance(raw, bytes)
            except PreservationError as exc:
                blockers.append(_issue("missing_source", str(exc), commit=commit.get("commit_sha")))
                continue
            digest, size = _digest_bytes(raw), len(raw)
            if digest != commit.get("raw_digest") or size != commit.get("raw_size"):
                blockers.append(
                    _issue(
                        "digest_mismatch",
                        "legacy commit object changed after inventory",
                        commit=commit.get("commit_sha"),
                    )
                )
        for entry in legacy.get("entries", []):
            object_sha = entry.get("git_blob_sha")
            if not object_sha:
                continue
            if object_sha not in blob_cache:
                try:
                    raw = _git(repo, ["cat-file", "blob", object_sha])
                    assert isinstance(raw, bytes)
                except PreservationError as exc:
                    blockers.append(
                        _issue(
                            "broken_reference",
                            str(exc),
                            commit=entry.get("commit_sha"),
                            path=entry.get("path"),
                        )
                    )
                    continue
                blob_cache[object_sha] = (_digest_bytes(raw), len(raw))
            digest, size = blob_cache[object_sha]
            if digest != entry.get("blob_digest") or size != entry.get("size"):
                blockers.append(
                    _issue(
                        "digest_mismatch",
                        "legacy blob changed after inventory",
                        commit=entry.get("commit_sha"),
                        path=entry.get("path"),
                    )
                )
    covered_paths: dict[str, str] = {}
    for source in doc.get("sources", []):
        root = root_paths.get(source["root_label"])
        if root is not None:
            try:
                covered_paths[str((root / source["relative_path"]).resolve())] = source["source_id"]
            except OSError:
                pass
    discovery_roots = [Path(path) for path in doc.get("discovery_roots", [])]
    if discovery_roots:
        _, issues = _discover_outside(
            discovery_roots=discovery_roots,
            covered_paths=covered_paths,
            covered_git=_covered_git(doc=doc),
            legacy_repo_path=legacy.get("repo_path"),
        )
        blockers.extend(issues)
    return blockers


def _blob_meta(conn: Connection, digest: str) -> dict[str, Any] | None:
    return conn.execute(
        "SELECT digest,size,chunk_size,chunk_count FROM history_blobs WHERE digest=%s",
        (digest,),
    ).fetchone()


def _verify_blob(
    conn: Connection, digest: str, *, expected_size: int | None = None, target: Path | None = None
) -> tuple[bool, str | None]:
    meta = _blob_meta(conn, digest)
    if meta is None:
        return False, "missing blob"
    if expected_size is not None and int(meta["size"]) != int(expected_size):
        return False, "blob size mismatch"
    rows = conn.execute(
        "SELECT chunk_index,size,sha256,data FROM history_blob_chunks "
        "WHERE digest=%s ORDER BY chunk_index",
        (digest,),
    ).fetchall()
    if len(rows) != int(meta["chunk_count"]):
        return False, "blob chunk count mismatch"
    hasher = hashlib.sha256()
    total = 0
    if target is not None:
        target.parent.mkdir(parents=True, exist_ok=True)
        handle = target.open("wb")
    else:
        handle = None
    try:
        for index, row in enumerate(rows):
            if int(row["chunk_index"]) != index:
                return False, "blob chunk index mismatch"
            data = row["data"]
            if not isinstance(data, (bytes, bytearray)):
                return False, "blob chunk data is not bytes"
            data = bytes(data)
            if len(data) != int(row["size"]):
                return False, "blob chunk size mismatch"
            if _digest_bytes(data) != row["sha256"]:
                return False, "blob chunk digest mismatch"
            hasher.update(data)
            total += len(data)
            if handle is not None:
                handle.write(data)
    finally:
        if handle is not None:
            handle.close()
    if total != int(meta["size"]):
        return False, "blob total size mismatch"
    if hasher.hexdigest() != digest:
        return False, "blob digest mismatch"
    return True, None


def _store_blob_file(
    conn: Connection, path: Path, digest: str, size: int, *, verify_existing: bool = True
) -> bool:
    if _blob_meta(conn, digest) is not None:
        if not verify_existing:
            return False
        ok, error = _verify_blob(conn, digest, expected_size=size)
        if not ok:
            raise PreservationError(f"existing blob is corrupt: {error}")
        return False
    chunk_count = math.ceil(size / CHUNK_SIZE) if size else 0
    hasher = hashlib.sha256()
    total = 0
    try:
        with conn.transaction():
            conn.execute(
                "INSERT INTO history_blobs(digest,size,chunk_size,chunk_count,created_at) "
                "VALUES(%s,%s,%s,%s,%s)",
                (digest, size, CHUNK_SIZE, chunk_count, _utcnow()),
            )
            with path.open("rb") as handle:
                index = 0
                while True:
                    data = handle.read(CHUNK_SIZE)
                    if not data:
                        break
                    hasher.update(data)
                    total += len(data)
                    conn.execute(
                        "INSERT INTO history_blob_chunks(digest,chunk_index,size,sha256,data) "
                        "VALUES(%s,%s,%s,%s,%s)",
                        (digest, index, len(data), _digest_bytes(data), data),
                    )
                    index += 1
            if total != size or hasher.hexdigest() != digest:
                raise PreservationError("source file changed while storing blob")
    except Exception:
        if _blob_meta(conn, digest) is not None:
            ok, _ = _verify_blob(conn, digest, expected_size=size)
            if not ok:
                with conn.transaction():
                    conn.execute("DELETE FROM history_blob_chunks WHERE digest=%s", (digest,))
                    conn.execute("DELETE FROM history_blobs WHERE digest=%s", (digest,))
        raise
    return True


def _store_blob_bytes(
    conn: Connection,
    data: bytes,
    digest: str | None = None,
    size: int | None = None,
    *,
    verify_existing: bool = True,
) -> bool:
    digest = digest or _digest_bytes(data)
    size = len(data) if size is None else size
    if len(data) != size or _digest_bytes(data) != digest:
        raise PreservationError("blob bytes do not match expected digest or size")
    if _blob_meta(conn, digest) is not None:
        if not verify_existing:
            return False
        ok, error = _verify_blob(conn, digest, expected_size=size)
        if not ok:
            raise PreservationError(f"existing blob is corrupt: {error}")
        return False
    chunk_count = math.ceil(size / CHUNK_SIZE) if size else 0
    try:
        with conn.transaction():
            conn.execute(
                "INSERT INTO history_blobs(digest,size,chunk_size,chunk_count,created_at) "
                "VALUES(%s,%s,%s,%s,%s)",
                (digest, size, CHUNK_SIZE, chunk_count, _utcnow()),
            )
            for index, offset in enumerate(range(0, len(data), CHUNK_SIZE)):
                chunk = data[offset : offset + CHUNK_SIZE]
                conn.execute(
                    "INSERT INTO history_blob_chunks(digest,chunk_index,size,sha256,data) "
                    "VALUES(%s,%s,%s,%s,%s)",
                    (digest, index, len(chunk), _digest_bytes(chunk), chunk),
                )
    except Exception:
        if _blob_meta(conn, digest) is not None:
            ok, _ = _verify_blob(conn, digest, expected_size=size)
            if not ok:
                with conn.transaction():
                    conn.execute("DELETE FROM history_blob_chunks WHERE digest=%s", (digest,))
                    conn.execute("DELETE FROM history_blobs WHERE digest=%s", (digest,))
        raise
    return True


def _insert_if_absent(
    conn: Connection,
    table: str,
    key_cols: list[str],
    row: dict[str, Any],
    compare_cols: list[str] | None = None,
    *,
    refresh_existing: bool = False,
) -> bool:
    where = " AND ".join(f"{column}=%s" for column in key_cols)
    existing = conn.execute(
        f"SELECT * FROM {table} WHERE {where}",
        tuple(row[column] for column in key_cols),
    ).fetchone()
    if existing is not None:
        for column in compare_cols or []:
            if existing.get(column) != row.get(column):
                if refresh_existing:
                    update_cols = [name for name in row if name not in key_cols]
                    assignments = ", ".join(f"{name}=%s" for name in update_cols)
                    conn.execute(
                        f"UPDATE {table} SET {assignments} WHERE {where}",
                        tuple(row[name] for name in update_cols)
                        + tuple(row[name] for name in key_cols),
                    )
                    return False
                raise PreservationError(
                    f"conflicting existing historical record in {table}: {column}"
                )
        return False
    columns = list(row.keys())
    conn.execute(
        f"INSERT INTO {table} ({','.join(columns)}) VALUES ({','.join(['%s'] * len(columns))})",
        tuple(row[column] for column in columns),
    )
    return True


def _json_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _private_schema_exists(conn: Connection) -> bool:
    if conn.dialect == "sqlite":
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='history_sources'"
        ).fetchone()
        return row is not None
    row = conn.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema=DATABASE() AND table_name='history_sources'"
    ).fetchone()
    return row is not None


def ensure_private_schema(conn: Connection) -> list[int]:
    return apply_migrations(conn, PRIVATE_MIGRATIONS_DIR)


def _inventory_capacity_ok(doc: dict[str, Any], now: str | None) -> list[dict[str, Any]]:
    capacity = (doc.get("capacity") or {}).get("input")
    result = validate_capacity(
        capacity,
        unique_bytes=int(doc.get("counts", {}).get("unique_bytes", 0)),
        restore_bytes=int(doc.get("counts", {}).get("restore_bytes", 0)),
        now=now or doc.get("created_at"),
    )
    return result["issues"]


def _verify_backup_from_inventory(doc: dict[str, Any]) -> list[dict[str, Any]]:
    backup = doc.get("backup") or {}
    if not backup.get("verified") or not backup.get("signed"):
        return [_issue("backup_unverified", "inventory does not record a verified signed backup")]
    path = Path(str(backup.get("path", "")))
    try:
        from ops import restore as service_restore

        _, digest = service_restore.verify_inventory_with_digest(path, require_signature=True)
    except Exception as exc:
        return [_issue("backup_unverified", f"signed service backup verification failed: {exc}")]
    if digest != backup.get("inventory_digest"):
        return [_issue("backup_unverified", "service backup inventory digest changed")]
    return []


def import_inventory(
    conn: Connection,
    inventory_path: str | Path,
    *,
    now: str | None = None,
    refresh_existing: bool = False,
    verify_existing_blobs: bool = True,
) -> dict[str, Any]:
    """Import a signed inventory idempotently into the private MySQL schema."""
    ensure_private_schema(conn)
    doc, _, inventory_digest = load_signed_inventory(inventory_path)
    blockers = list(doc.get("blocking_issues") or [])
    if not doc.get("ok") or blockers:
        raise PreservationError("inventory has blocking issues", blockers=blockers)
    blockers.extend(_verify_backup_from_inventory(doc))
    blockers.extend(_inventory_capacity_ok(doc, now))
    blockers.extend(verify_inventory_sources(doc))
    if blockers:
        raise PreservationError("inventory verification failed", blockers=blockers)
    root_paths = {item["label"]: Path(item["path"]) for item in doc.get("roots", [])}
    new_counts = {
        "sources": 0,
        "blobs": 0,
        "sqlite_snapshots": 0,
        "attempts": 0,
        "assessments": 0,
        "specs": 0,
        "withdrawals": 0,
        "manifests": 0,
        "signatures": 0,
        "archive_verified": 0,
        "exclusions": 0,
        "legacy_commits": 0,
        "legacy_entries": 0,
    }
    for source in doc.get("sources", []):
        root = root_paths.get(source["root_label"])
        if root is None:
            raise PreservationError("source root missing during import")
        path = root / _safe_rel(source["relative_path"])
        if _store_blob_file(
            conn,
            path,
            source["sha256"],
            int(source["size"]),
            verify_existing=verify_existing_blobs,
        ):
            new_counts["blobs"] += 1
    legacy = doc.get("legacy_cli") or {}
    legacy_repo = Path(legacy["repo_path"]) if legacy.get("repo_path") else None
    if legacy_repo is not None:
        _verify_pinned_commit(legacy_repo, legacy.get("pinned_commit"))
        blob_cache: dict[str, tuple[bytes, str, int]] = {}
        for commit in legacy.get("commits", []):
            raw = _git(legacy_repo, ["cat-file", "commit", commit["commit_sha"]])
            assert isinstance(raw, bytes)
            if _digest_bytes(raw) != commit["raw_digest"] or len(raw) != commit["raw_size"]:
                raise PreservationError("legacy commit object changed during import")
            if _store_blob_bytes(
                conn,
                raw,
                commit["raw_digest"],
                commit["raw_size"],
                verify_existing=verify_existing_blobs,
            ):
                new_counts["blobs"] += 1
        for entry in legacy.get("entries", []):
            object_sha = entry["git_blob_sha"]
            if object_sha not in blob_cache:
                raw = _git(legacy_repo, ["cat-file", "blob", object_sha])
                assert isinstance(raw, bytes)
                blob_cache[object_sha] = (raw, _digest_bytes(raw), len(raw))
            raw, digest, size = blob_cache[object_sha]
            if digest != entry["blob_digest"] or size != entry["size"]:
                raise PreservationError("legacy blob changed during import")
            if _store_blob_bytes(conn, raw, digest, size, verify_existing=verify_existing_blobs):
                new_counts["blobs"] += 1
    imported_at = now or _utcnow()
    with conn.transaction():
        for source in doc.get("sources", []):
            row = {
                "source_id": source["source_id"],
                "kind": source["kind"],
                "root_label": source["root_label"],
                "relative_path": source["relative_path"],
                "source_commit": source.get("source_commit"),
                "source_ref": source.get("source_ref"),
                "size": source["size"],
                "sha256": source["sha256"],
                "blob_digest": source.get("blob_digest"),
                "metadata_json": _json_text(source.get("metadata") or {}),
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_sources",
                ["source_id"],
                row,
                ["kind", "root_label", "relative_path", "size", "sha256", "blob_digest"],
            ):
                new_counts["sources"] += 1
        for snapshot in doc.get("sqlite_snapshots", []):
            row = {
                "source_id": snapshot["source_id"],
                "role": snapshot["role"],
                "relative_path": snapshot["relative_path"],
                "sha256": snapshot["sha256"],
                "size": snapshot["size"],
                "integrity": snapshot["integrity"],
                "tables_json": _json_text(snapshot.get("tables_json")),
                "record_digest": snapshot["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_sqlite_snapshots",
                ["source_id"],
                row,
                ["role", "relative_path", "sha256", "size", "integrity", "record_digest"],
            ):
                new_counts["sqlite_snapshots"] += 1
        for attempt in doc.get("attempts", []):
            row = {
                "attempt_key": attempt["attempt_key"],
                "source_id": attempt["source_id"],
                "source_kind": attempt["source_kind"],
                "repo": attempt.get("repo"),
                "host": attempt.get("host"),
                "revision": attempt.get("revision"),
                "spec_id": attempt.get("spec_id"),
                "action": attempt.get("action"),
                "outcome": attempt.get("outcome"),
                "verdict": attempt.get("verdict"),
                "status": attempt.get("status"),
                "exit_code": attempt.get("exit_code"),
                "scanned_at": attempt.get("scanned_at"),
                "started_at": attempt.get("started_at"),
                "ended_at": attempt.get("ended_at"),
                "original_attempt_id": attempt.get("original_attempt_id"),
                "report_path": attempt.get("report_path"),
                "report_source_id": attempt.get("report_source_id"),
                "report_digest": attempt.get("report_digest"),
                "raw_digest": attempt.get("raw_digest"),
                "complete": attempt.get("complete"),
                "tools_ok": attempt.get("tools_ok"),
                "missing_json": _json_text(attempt.get("missing_json")),
                "counts_json": _json_text(attempt.get("counts_json")),
                "tool_inventory_json": _json_text(attempt.get("tool_inventory_json")),
                "spec_json": _json_text(attempt.get("spec_json")),
                "worker": attempt.get("worker"),
                "lease_generation": attempt.get("lease_generation"),
                "bytes": attempt.get("bytes"),
                "metadata_json": _json_text(attempt.get("metadata_json")),
                "record_digest": attempt["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_attempts",
                ["attempt_key"],
                row,
                [
                    "source_id",
                    "repo",
                    "revision",
                    "report_path",
                    "report_digest",
                    "record_digest",
                ],
                refresh_existing=refresh_existing,
            ):
                new_counts["attempts"] += 1
        for item in doc.get("assessments", []):
            row = {
                "assessment_key": item["assessment_key"],
                "source_id": item["source_id"],
                "source_kind": item["source_kind"],
                "repo": item.get("repo"),
                "host": item.get("host"),
                "revision": item.get("revision"),
                "report_digest": item.get("report_digest"),
                "bundle_digest": item.get("bundle_digest"),
                "public_digest": item.get("public_digest"),
                "path": item.get("path"),
                "bundle_path": item.get("bundle_path"),
                "scanned": item.get("scanned"),
                "risk": item.get("risk"),
                "action": item.get("action"),
                "outcome": item.get("outcome"),
                "complete": item.get("complete"),
                "missing_json": _json_text(item.get("missing_json")),
                "expiry": item.get("expiry"),
                "attempt_id": item.get("attempt_id"),
                "quarantined": item.get("quarantined", 0),
                "record_digest": item["record_digest"],
                "metadata_json": _json_text(item.get("metadata_json")),
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_assessments",
                ["assessment_key"],
                row,
                ["source_id", "repo", "revision", "report_digest", "path", "record_digest"],
                refresh_existing=refresh_existing,
            ):
                new_counts["assessments"] += 1
        for item in doc.get("specs", []):
            row = {
                "spec_id": item["spec_id"],
                "canonical_json": _json_text(item.get("canonical_json")),
                "action": item.get("action"),
                "tool_provenance": _json_text(item.get("tool_provenance")),
                "schema_version": item.get("schema_version"),
                "approval": item.get("approval"),
                "created_at": item.get("created_at"),
                "source_id": item.get("source_id"),
                "record_digest": item["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn, "history_specs", ["spec_id"], row, ["canonical_json", "record_digest"]
            ):
                new_counts["specs"] += 1
        for item in doc.get("withdrawals", []):
            row = {
                "withdrawal_key": item["withdrawal_key"],
                "source_id": item["source_id"],
                "repo": item.get("repo"),
                "revision": item.get("revision"),
                "withdrawn_at": item.get("withdrawn_at"),
                "reason": item.get("reason"),
                "kind": item["kind"],
                "metadata_json": _json_text(item.get("metadata_json")),
                "record_digest": item["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_withdrawals",
                ["withdrawal_key"],
                row,
                ["repo", "revision", "reason", "kind", "record_digest"],
                refresh_existing=refresh_existing,
            ):
                new_counts["withdrawals"] += 1
        for item in doc.get("manifests", []):
            row = {
                "manifest_key": item["manifest_key"],
                "manifest_digest": item["manifest_digest"],
                "kind": item["kind"],
                "source_id": item["source_id"],
                "path": item.get("path"),
                "signer": item.get("signer"),
                "issuer": item.get("issuer"),
                "trust_digest": item.get("trust_digest"),
                "verifier_version": item.get("verifier_version"),
                "accounting_json": _json_text(item.get("accounting_json")),
                "record_digest": item["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_manifests",
                ["manifest_key"],
                row,
                ["manifest_digest", "kind", "path", "record_digest"],
            ):
                new_counts["manifests"] += 1
        for item in doc.get("signatures", []):
            row = {
                "signature_key": item["signature_key"],
                "source_id": item["source_id"],
                "repo": item.get("repo"),
                "revision": item.get("revision"),
                "report_digest": item.get("report_digest"),
                "bundle_digest": item.get("bundle_digest"),
                "path": item.get("path"),
                "bundle_path": item.get("bundle_path"),
                "signer": item.get("signer"),
                "issuer": item.get("issuer"),
                "trust_digest": item.get("trust_digest"),
                "verified_at": item.get("verified_at"),
                "metadata_json": _json_text(item.get("metadata_json")),
                "record_digest": item["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_signatures",
                ["signature_key"],
                row,
                ["report_digest", "bundle_digest", "path", "bundle_path", "record_digest"],
                refresh_existing=refresh_existing,
            ):
                new_counts["signatures"] += 1
        for item in doc.get("archive_verified", []):
            row = {
                "archive_key": item["archive_key"],
                "source_id": item["source_id"],
                "path": item["path"],
                "repo": item.get("repo"),
                "revision": item.get("revision"),
                "report_digest": item.get("report_digest"),
                "bundle_digest": item.get("bundle_digest"),
                "trust_digest": item.get("trust_digest"),
                "verified_at": item.get("verified_at"),
                "record_digest": item["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_archive_verified",
                ["archive_key"],
                row,
                ["path", "report_digest", "bundle_digest", "record_digest"],
                refresh_existing=refresh_existing,
            ):
                new_counts["archive_verified"] += 1
        for item in doc.get("exclusions", []):
            row = {
                "exclusion_key": item["exclusion_key"],
                "source_id": item.get("source_id"),
                "root_label": item.get("root_label"),
                "relative_path": item.get("relative_path"),
                "commit_sha": item.get("commit_sha"),
                "reason": item["reason"],
                "size": item.get("size"),
                "metadata_json": _json_text(item.get("metadata_json")),
                "recorded_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_exclusions",
                ["exclusion_key"],
                row,
                ["relative_path", "commit_sha", "reason"],
            ):
                new_counts["exclusions"] += 1
        for item in legacy.get("commits", []):
            row = {
                "repo_id": item["repo_id"],
                "commit_sha": item["commit_sha"],
                "parent_shas": item.get("parent_shas"),
                "tree_sha": item.get("tree_sha"),
                "author_name": item.get("author_name"),
                "author_email": item.get("author_email"),
                "authored_at": item.get("authored_at"),
                "committer_name": item.get("committer_name"),
                "committer_email": item.get("committer_email"),
                "committed_at": item.get("committed_at"),
                "message": item.get("message"),
                "raw_digest": item.get("raw_digest"),
                "raw_size": item.get("raw_size"),
                "entry_count": item.get("entry_count", 0),
                "total_bytes": item.get("total_bytes", 0),
                "record_digest": item["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_legacy_commits",
                ["repo_id", "commit_sha"],
                row,
                ["tree_sha", "raw_digest", "record_digest"],
            ):
                new_counts["legacy_commits"] += 1
        for item in legacy.get("entries", []):
            row = {
                "repo_id": item["repo_id"],
                "commit_sha": item["commit_sha"],
                "path_hash": item["path_hash"],
                "path": item["path"],
                "mode": item.get("mode"),
                "git_blob_sha": item.get("git_blob_sha"),
                "blob_digest": item.get("blob_digest"),
                "size": item.get("size", 0),
                "record_digest": item["record_digest"],
                "imported_at": imported_at,
            }
            if _insert_if_absent(
                conn,
                "history_legacy_entries",
                ["repo_id", "commit_sha", "path_hash"],
                row,
                ["path", "git_blob_sha", "blob_digest", "size", "record_digest"],
            ):
                new_counts["legacy_entries"] += 1
        run_id = f"import:{inventory_digest}"
        counts_json = json.dumps(doc.get("counts", {}), sort_keys=True)
        capacity_json = json.dumps((doc.get("capacity") or {}).get("summary", {}), sort_keys=True)
        freeze_json = json.dumps(doc.get("writer_freeze"), sort_keys=True)
        existing_run = conn.execute(
            "SELECT run_id FROM history_import_runs WHERE run_id=%s", (run_id,)
        ).fetchone()
        if existing_run is None:
            conn.execute(
                "INSERT INTO history_import_runs(run_id,manifest_digest,source_set_digest,"
                "created_at,completed_at,status,counts_json,capacity_json,freeze_json,error_text) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    run_id,
                    inventory_digest,
                    doc["source_set_digest"],
                    doc["created_at"],
                    imported_at,
                    "complete",
                    counts_json,
                    capacity_json,
                    freeze_json,
                    None,
                ),
            )
        else:
            conn.execute(
                "UPDATE history_import_runs SET completed_at=%s,status='complete',"
                "counts_json=%s,capacity_json=%s,freeze_json=%s,error_text=NULL WHERE run_id=%s",
                (imported_at, counts_json, capacity_json, freeze_json, run_id),
            )
    reused = not any(new_counts.values())
    return {
        "ok": True,
        "reused": reused,
        "run_id": f"import:{inventory_digest}",
        "inventory_digest": inventory_digest,
        "source_set_digest": doc["source_set_digest"],
        "new": new_counts,
        "counts": doc.get("counts", {}),
        "capacity": (doc.get("capacity") or {}).get("summary", {}),
    }


def _check_present(
    conn: Connection,
    table: str,
    key_cols: list[str],
    row: dict[str, Any],
    compare_cols: list[str],
    blockers: list[dict[str, Any]],
    label: str,
) -> bool:
    where = " AND ".join(f"{column}=%s" for column in key_cols)
    existing = conn.execute(
        f"SELECT * FROM {table} WHERE {where}",
        tuple(row[column] for column in key_cols),
    ).fetchone()
    if existing is None:
        blockers.append(
            _issue(
                "missing_record",
                f"{label} is missing from the private database",
                table=table,
                key={column: row[column] for column in key_cols},
            )
        )
        return False
    for column in compare_cols:
        if existing.get(column) != row.get(column):
            blockers.append(
                _issue(
                    "record_mismatch",
                    f"{label} differs from the inventory",
                    table=table,
                    column=column,
                    key={key: row[key] for key in key_cols},
                )
            )
            return False
    return True


def _table_count(conn: Connection, table: str) -> int:
    return int(conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"])


def reconcile_database(
    conn: Connection, doc: dict[str, Any], *, verify_source_files: bool = True
) -> dict[str, Any]:
    """Reconcile inventory counts, identities, paths and hashes against DB readback."""
    blockers: list[dict[str, Any]] = []
    if not _private_schema_exists(conn):
        blockers.append(_issue("missing_schema", "private historical schema is not migrated"))
        return {"ok": False, "blockers": blockers, "verified_blobs": 0, "counts": {}}
    if verify_source_files:
        blockers.extend(verify_inventory_sources(doc))
    expected: dict[str, int] = {
        "history_sources": len(doc.get("sources", [])),
        "history_sqlite_snapshots": len(doc.get("sqlite_snapshots", [])),
        "history_attempts": len(doc.get("attempts", [])),
        "history_assessments": len(doc.get("assessments", [])),
        "history_specs": len(doc.get("specs", [])),
        "history_withdrawals": len(doc.get("withdrawals", [])),
        "history_manifests": len(doc.get("manifests", [])),
        "history_signatures": len(doc.get("signatures", [])),
        "history_archive_verified": len(doc.get("archive_verified", [])),
        "history_exclusions": len(doc.get("exclusions", [])),
        "history_legacy_commits": len((doc.get("legacy_cli") or {}).get("commits", [])),
        "history_legacy_entries": len((doc.get("legacy_cli") or {}).get("entries", [])),
    }
    present: dict[str, int] = {table: 0 for table in expected}
    for item in doc.get("sources", []):
        row = {
            "source_id": item["source_id"],
            "kind": item["kind"],
            "root_label": item["root_label"],
            "relative_path": item["relative_path"],
            "size": item["size"],
            "sha256": item["sha256"],
            "blob_digest": item.get("blob_digest"),
        }
        if _check_present(
            conn,
            "history_sources",
            ["source_id"],
            row,
            ["kind", "root_label", "relative_path", "size", "sha256", "blob_digest"],
            blockers,
            "historical source",
        ):
            present["history_sources"] += 1
    for item in doc.get("sqlite_snapshots", []):
        row = {
            "source_id": item["source_id"],
            "role": item["role"],
            "relative_path": item["relative_path"],
            "sha256": item["sha256"],
            "size": item["size"],
            "integrity": item["integrity"],
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_sqlite_snapshots",
            ["source_id"],
            row,
            ["role", "relative_path", "sha256", "size", "integrity", "record_digest"],
            blockers,
            "SQLite snapshot",
        ):
            present["history_sqlite_snapshots"] += 1
    for item in doc.get("attempts", []):
        row = {
            "attempt_key": item["attempt_key"],
            "source_id": item["source_id"],
            "repo": item.get("repo"),
            "revision": item.get("revision"),
            "report_path": item.get("report_path"),
            "report_digest": item.get("report_digest"),
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_attempts",
            ["attempt_key"],
            row,
            ["source_id", "repo", "revision", "report_path", "report_digest", "record_digest"],
            blockers,
            "historical attempt",
        ):
            present["history_attempts"] += 1
    for item in doc.get("assessments", []):
        row = {
            "assessment_key": item["assessment_key"],
            "source_id": item["source_id"],
            "repo": item.get("repo"),
            "revision": item.get("revision"),
            "report_digest": item.get("report_digest"),
            "path": item.get("path"),
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_assessments",
            ["assessment_key"],
            row,
            ["source_id", "repo", "revision", "report_digest", "path", "record_digest"],
            blockers,
            "historical assessment",
        ):
            present["history_assessments"] += 1
    for item in doc.get("specs", []):
        row = {"spec_id": item["spec_id"], "record_digest": item["record_digest"]}
        if _check_present(
            conn,
            "history_specs",
            ["spec_id"],
            row,
            ["record_digest"],
            blockers,
            "historical spec",
        ):
            present["history_specs"] += 1
    for item in doc.get("withdrawals", []):
        row = {
            "withdrawal_key": item["withdrawal_key"],
            "repo": item.get("repo"),
            "revision": item.get("revision"),
            "reason": item.get("reason"),
            "kind": item["kind"],
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_withdrawals",
            ["withdrawal_key"],
            row,
            ["repo", "revision", "reason", "kind", "record_digest"],
            blockers,
            "historical withdrawal",
        ):
            present["history_withdrawals"] += 1
    for item in doc.get("manifests", []):
        row = {
            "manifest_key": item["manifest_key"],
            "manifest_digest": item["manifest_digest"],
            "kind": item["kind"],
            "path": item.get("path"),
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_manifests",
            ["manifest_key"],
            row,
            ["manifest_digest", "kind", "path", "record_digest"],
            blockers,
            "historical manifest",
        ):
            present["history_manifests"] += 1
    for item in doc.get("signatures", []):
        row = {
            "signature_key": item["signature_key"],
            "report_digest": item.get("report_digest"),
            "bundle_digest": item.get("bundle_digest"),
            "path": item.get("path"),
            "bundle_path": item.get("bundle_path"),
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_signatures",
            ["signature_key"],
            row,
            ["report_digest", "bundle_digest", "path", "bundle_path", "record_digest"],
            blockers,
            "historical signature",
        ):
            present["history_signatures"] += 1
    for item in doc.get("archive_verified", []):
        row = {
            "archive_key": item["archive_key"],
            "path": item["path"],
            "report_digest": item.get("report_digest"),
            "bundle_digest": item.get("bundle_digest"),
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_archive_verified",
            ["archive_key"],
            row,
            ["path", "report_digest", "bundle_digest", "record_digest"],
            blockers,
            "historical archive verification",
        ):
            present["history_archive_verified"] += 1
    for item in doc.get("exclusions", []):
        row = {
            "exclusion_key": item["exclusion_key"],
            "relative_path": item.get("relative_path"),
            "commit_sha": item.get("commit_sha"),
            "reason": item["reason"],
        }
        if _check_present(
            conn,
            "history_exclusions",
            ["exclusion_key"],
            row,
            ["relative_path", "commit_sha", "reason"],
            blockers,
            "historical exclusion",
        ):
            present["history_exclusions"] += 1
    legacy = doc.get("legacy_cli") or {}
    for item in legacy.get("commits", []):
        row = {
            "repo_id": item["repo_id"],
            "commit_sha": item["commit_sha"],
            "tree_sha": item.get("tree_sha"),
            "raw_digest": item.get("raw_digest"),
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_legacy_commits",
            ["repo_id", "commit_sha"],
            row,
            ["tree_sha", "raw_digest", "record_digest"],
            blockers,
            "legacy CLI commit",
        ):
            present["history_legacy_commits"] += 1
    for item in legacy.get("entries", []):
        row = {
            "repo_id": item["repo_id"],
            "commit_sha": item["commit_sha"],
            "path_hash": item["path_hash"],
            "path": item["path"],
            "git_blob_sha": item.get("git_blob_sha"),
            "blob_digest": item.get("blob_digest"),
            "size": item.get("size", 0),
            "record_digest": item["record_digest"],
        }
        if _check_present(
            conn,
            "history_legacy_entries",
            ["repo_id", "commit_sha", "path_hash"],
            row,
            ["path", "git_blob_sha", "blob_digest", "size", "record_digest"],
            blockers,
            "legacy CLI entry",
        ):
            present["history_legacy_entries"] += 1
    source_ids = {item["source_id"] for item in doc.get("sources", [])}
    for attempt in doc.get("attempts", []):
        report_source = attempt.get("report_source_id")
        if report_source and report_source not in source_ids:
            blockers.append(
                _issue(
                    "broken_reference",
                    "historical attempt references a missing report source",
                    attempt_key=attempt["attempt_key"],
                    source_id=report_source,
                )
            )
    verified_blobs = 0
    for blob in doc.get("blobs", []):
        ok, error = _verify_blob(conn, blob["digest"], expected_size=int(blob["size"]))
        if not ok:
            blockers.append(
                _issue(
                    "missing_record" if error == "missing blob" else "digest_mismatch",
                    f"blob readback failed: {error}",
                    digest=blob["digest"],
                )
            )
        else:
            verified_blobs += 1
    counts_expected = doc.get("counts") or {}
    for key, value in counts_expected.items():
        if key in present and present[key] != value:
            blockers.append(
                _issue(
                    "counts_mismatch",
                    "database readback count does not match inventory",
                    field=key,
                    expected=value,
                    actual=present[key],
                )
            )
    extra: dict[str, int] = {}
    for table, expected_count in expected.items():
        total = _table_count(conn, table)
        extra[table] = max(0, total - expected_count)
    return {
        "ok": not blockers,
        "blockers": blockers,
        "verified_blobs": verified_blobs,
        "counts": present,
        "expected_counts": expected,
        "extra_db_counts": extra,
    }


def _dedupe_blockers(blockers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for blocker in blockers:
        key = json.dumps(blocker, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(blocker)
    return out


def _write_blob_to_path(
    conn: Connection, digest: str, target: Path, expected_size: int | None = None
) -> int:
    target.parent.mkdir(parents=True, exist_ok=True)
    ok, error = _verify_blob(conn, digest, expected_size=expected_size, target=target)
    if not ok:
        if target.exists():
            target.unlink()
        raise PreservationError(f"restore blob readback failed: {error}")
    return target.stat().st_size


def restore_archive(
    conn: Connection,
    inventory_path: str | Path,
    dest: str | Path,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Restore every preserved byte from private DB readback into a fresh location."""
    doc, inventory_bytes, inventory_digest = load_signed_inventory(inventory_path)
    if not doc.get("ok"):
        raise PreservationError(
            "inventory has blocking issues", blockers=doc.get("blocking_issues")
        )
    reconciliation = reconcile_database(conn, doc, verify_source_files=False)
    if not reconciliation["ok"]:
        raise PreservationError(
            "private database readback failed", blockers=reconciliation["blockers"]
        )
    destination = Path(dest).resolve()
    if destination.exists() and any(destination.iterdir()):
        raise PreservationError("restore destination must be new or empty")
    destination.mkdir(parents=True, exist_ok=True)
    restore_bytes = int(doc.get("counts", {}).get("restore_bytes", 0))
    if shutil.disk_usage(destination).free < restore_bytes:
        raise PreservationError("restore destination capacity is insufficient")
    restored_at = now or _utcnow()
    manifest_files: list[dict[str, Any]] = []

    def add_entry(
        relative: str, digest: str, size: int, kind: str, source_id: str | None = None
    ) -> None:
        manifest_files.append(
            {
                "path": relative,
                "sha256": digest,
                "size": size,
                "kind": kind,
                "source_id": source_id,
            }
        )

    for blob in doc.get("blobs", []):
        digest = blob["digest"]
        size = int(blob["size"])
        relative = f"objects/{digest}"
        _write_blob_to_path(conn, digest, destination / relative, size)
        add_entry(relative, digest, size, "object", digest)
    for source in doc.get("sources", []):
        root_label = source["root_label"]
        rel = _safe_rel(source["relative_path"])
        if root_label == "service-backup":
            base = destination / "service-backup"
        elif root_label == "observer":
            base = destination / "observer"
        else:
            base = destination / "extra" / root_label
        target = base / rel
        if target.exists():
            existing_digest, _ = _digest_file(target)
            if existing_digest != source["sha256"]:
                target = destination / "versions" / source["sha256"] / root_label / rel
        _write_blob_to_path(conn, source["blob_digest"], target, int(source["size"]))
        add_entry(
            target.relative_to(destination).as_posix(),
            source["sha256"],
            int(source["size"]),
            "source",
            source["source_id"],
        )
    legacy = doc.get("legacy_cli") or {}
    commit_metadata = []
    for commit in legacy.get("commits", []):
        raw_target = destination / "legacy-cli" / "commit-objects" / f"{commit['commit_sha']}.raw"
        _write_blob_to_path(conn, commit["raw_digest"], raw_target, int(commit["raw_size"]))
        add_entry(
            raw_target.relative_to(destination).as_posix(),
            commit["raw_digest"],
            int(commit["raw_size"]),
            "legacy_commit",
            commit["commit_sha"],
        )
        commit_metadata.append(
            {key: value for key, value in commit.items() if key != "record_digest"}
        )
    for entry in legacy.get("entries", []):
        target = (
            destination / "legacy-cli" / "commits" / entry["commit_sha"] / _safe_rel(entry["path"])
        )
        _write_blob_to_path(conn, entry["blob_digest"], target, int(entry["size"]))
        add_entry(
            target.relative_to(destination).as_posix(),
            entry["blob_digest"],
            int(entry["size"]),
            "legacy_entry",
            entry["entry_key"],
        )
    if legacy:
        metadata_path = destination / "legacy-cli" / "commits.json"
        metadata_bytes = _canonical(
            {
                "repo_id": legacy.get("repo_id"),
                "pinned_commit": legacy.get("pinned_commit"),
                "repo_head": legacy.get("repo_head"),
                "commits": commit_metadata,
            }
        )
        metadata_path.parent.mkdir(parents=True, exist_ok=True)
        metadata_path.write_bytes(metadata_bytes)
        add_entry(
            metadata_path.relative_to(destination).as_posix(),
            _digest_bytes(metadata_bytes),
            len(metadata_bytes),
            "legacy_metadata",
            legacy.get("pinned_commit"),
        )
    inventory_copy = destination / "preservation-inventory.json"
    inventory_copy.write_bytes(inventory_bytes)
    add_entry(
        inventory_copy.relative_to(destination).as_posix(),
        inventory_digest,
        len(inventory_bytes),
        "inventory",
        None,
    )
    source_inventory = Path(inventory_path)
    sig_path = (
        source_inventory / "inventory.sig"
        if source_inventory.is_dir()
        else source_inventory.with_name("inventory.sig")
    )
    if sig_path.is_file():
        sig_bytes = sig_path.read_bytes()
        sig_copy = destination / "preservation-inventory.sig"
        sig_copy.write_bytes(sig_bytes)
        add_entry(
            sig_copy.relative_to(destination).as_posix(),
            _digest_bytes(sig_bytes),
            len(sig_bytes),
            "inventory_signature",
            None,
        )
    manifest_files.sort(key=lambda item: item["path"])
    manifest = {
        "schema": "historical-restore-manifest",
        "schema_version": 1,
        "restored_at": restored_at,
        "inventory_digest": inventory_digest,
        "source_set_digest": doc["source_set_digest"],
        "files": manifest_files,
        "counts": doc.get("counts", {}),
    }
    manifest_bytes = _canonical(manifest)
    manifest_digest = _digest_bytes(manifest_bytes)
    manifest_path = destination / "restore-manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    verified_files = 0
    verified_bytes = 0
    for entry in manifest_files:
        rel = _safe_rel(entry["path"])
        target = destination / rel
        if target.is_symlink() or not target.is_file():
            raise PreservationError(f"restored file missing: {rel}")
        digest, size = _digest_file(target)
        if digest != entry["sha256"] or size != entry["size"]:
            raise PreservationError(f"restored file digest mismatch: {rel}")
        verified_files += 1
        verified_bytes += size
    destination_hash = _digest_bytes(str(destination).encode())
    restore_id = (
        "restore:"
        + _digest_bytes(
            f"{inventory_digest}:{doc['source_set_digest']}:{destination_hash}:{restored_at}".encode()
        )[:32]
    )
    details = {
        "manifest_digest": manifest_digest,
        "files": verified_files,
        "bytes": verified_bytes,
        "blobs": len(doc.get("blobs", [])),
        "legacy_commits": len(legacy.get("commits", [])),
        "legacy_entries": len(legacy.get("entries", [])),
        "inventory_digest": inventory_digest,
        "source_set_digest": doc["source_set_digest"],
    }
    with conn.transaction():
        conn.execute(
            "INSERT INTO history_restores(restore_id,inventory_digest,source_set_digest,"
            "restored_at,status,files_verified,bytes_verified,destination_hash,details_json) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                restore_id,
                inventory_digest,
                doc["source_set_digest"],
                restored_at,
                "verified",
                verified_files,
                verified_bytes,
                destination_hash,
                json.dumps(details, sort_keys=True),
            ),
        )
    return {
        "ok": True,
        "verified": True,
        "restore_id": restore_id,
        "destination": str(destination),
        "destination_hash": destination_hash,
        "inventory_digest": inventory_digest,
        "source_set_digest": doc["source_set_digest"],
        "manifest_digest": manifest_digest,
        "files_verified": verified_files,
        "bytes_verified": verified_bytes,
        "blobs": len(doc.get("blobs", [])),
        "legacy_commits": len(legacy.get("commits", [])),
        "legacy_entries": len(legacy.get("entries", [])),
    }


def _verify_restore_directory(
    restore_dir: Path, doc: dict[str, Any], details: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    blockers: list[dict[str, Any]] = []
    root = restore_dir.resolve()
    manifest_path = root / "restore-manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return [
            _issue("unverified_restore", "restore manifest is missing", path=str(manifest_path))
        ]
    manifest_bytes = manifest_path.read_bytes()
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError:
        return [_issue("unverified_restore", "restore manifest is not valid JSON")]
    if not isinstance(manifest, dict) or manifest.get("schema") != "historical-restore-manifest":
        return [_issue("unverified_restore", "restore manifest schema mismatch")]
    if details is not None and manifest.get("inventory_digest") != details.get("inventory_digest"):
        blockers.append(_issue("unverified_restore", "restore manifest inventory digest mismatch"))
    if manifest.get("source_set_digest") != doc.get("source_set_digest"):
        blockers.append(_issue("unverified_restore", "restore manifest source set mismatch"))
    if (
        details is not None
        and details.get("manifest_digest")
        and details["manifest_digest"] != _digest_bytes(manifest_bytes)
    ):
        blockers.append(_issue("unverified_restore", "restore manifest digest mismatch"))
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        blockers.append(_issue("unverified_restore", "restore manifest has no files"))
        return blockers
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            blockers.append(_issue("unverified_restore", "malformed restore manifest entry"))
            continue
        try:
            rel = _safe_rel(entry["path"])
        except PreservationError:
            blockers.append(
                _issue(
                    "unverified_restore",
                    "unsafe restore manifest path",
                    path=str(entry.get("path")),
                )
            )
            continue
        target = root / rel
        if target.is_symlink() or not target.is_file():
            blockers.append(_issue("unverified_restore", "restored file is missing", path=rel))
            continue
        digest, size = _digest_file(target)
        if digest != entry.get("sha256") or size != entry.get("size"):
            blockers.append(_issue("unverified_restore", "restored file digest mismatch", path=rel))
    return blockers


def cutover_check(
    conn: Connection,
    inventory_path: str | Path,
    *,
    restore_dir: str | Path | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Evaluate every mandatory historical-preservation cutover gate."""
    doc, _, inventory_digest = load_signed_inventory(inventory_path)
    blockers: list[dict[str, Any]] = list(doc.get("blocking_issues") or [])
    if not doc.get("ok"):
        blockers.append(_issue("inventory_invalid", "signed inventory is not ok"))
    blockers.extend(_verify_backup_from_inventory(doc))
    blockers.extend(_inventory_capacity_ok(doc, now))
    blockers.extend(
        validate_freeze(
            doc.get("writer_freeze"),
            inventory_created_at=doc.get("created_at", ""),
            now=now or doc.get("created_at"),
        )["issues"]
    )
    blockers.extend(verify_inventory_sources(doc))
    reconciliation = reconcile_database(conn, doc, verify_source_files=False)
    blockers.extend(reconciliation["blockers"])
    restore_row = None
    if _private_schema_exists(conn):
        restore_row = conn.execute(
            "SELECT * FROM history_restores WHERE inventory_digest=%s AND source_set_digest=%s "
            "AND status='verified' ORDER BY restored_at DESC, restore_id DESC LIMIT 1",
            (inventory_digest, doc.get("source_set_digest")),
        ).fetchone()
    if restore_row is None:
        blockers.append(
            _issue(
                "unverified_restore",
                "no verified byte-for-byte restore exists for this inventory",
            )
        )
    else:
        details: dict[str, Any] = {}
        try:
            parsed = json.loads(restore_row.get("details_json") or "{}")
            if isinstance(parsed, dict):
                details = parsed
        except ValueError:
            details = {}
        if int(restore_row.get("files_verified", 0)) <= 0:
            blockers.append(_issue("unverified_restore", "restore verified zero files"))
        if details.get("inventory_digest") and details["inventory_digest"] != inventory_digest:
            blockers.append(
                _issue("unverified_restore", "restore details inventory digest mismatch")
            )
        if restore_dir is not None:
            blockers.extend(_verify_restore_directory(Path(restore_dir), doc, details))
    blockers = _dedupe_blockers(blockers)
    return {
        "ok": not blockers,
        "ready": not blockers,
        "blockers": blockers,
        "inventory_digest": inventory_digest,
        "source_set_digest": doc.get("source_set_digest"),
        "counts": doc.get("counts", {}),
        "capacity": (doc.get("capacity") or {}).get("summary", {}),
        "restore": {
            "restore_id": restore_row.get("restore_id") if restore_row else None,
            "restored_at": restore_row.get("restored_at") if restore_row else None,
            "files_verified": restore_row.get("files_verified") if restore_row else None,
            "bytes_verified": restore_row.get("bytes_verified") if restore_row else None,
        },
    }


def connect_private_db(
    private_db: str | Path | None = None,
    *,
    dsn_env: str = "RB_ORACLE_HISTORY_MYSQL_DSN",
    allow_insecure: bool = False,
) -> Connection:
    if private_db is not None:
        return connect_sqlite(private_db)
    dsn = os.environ.get(dsn_env)
    if not dsn:
        raise PreservationError(f"{dsn_env} is required for the private MySQL schema")
    try:
        return connect_mysql(dsn, allow_insecure=allow_insecure)
    except DBError as exc:
        raise PreservationError(str(exc)) from exc
