"""Signed generation manifests, approval bindings and atomic publication."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from . import disclosure
from .db import State, parse_ts, utcnow
from .origin import LocalOrigin, digest as sha256_hex
from .providers.base import RepoRef
from .sources import identity, revision

MANIFEST_SCHEMA = "release-manifest"
MANIFEST_SCHEMA_VERSION = 1
POINTER_SCHEMA = "release-pointer"
POINTER_SCHEMA_VERSION = 1


class ReleaseError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def _canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: str) -> float:
    try:
        return parse_ts(value).timestamp()
    except (ValueError, TypeError) as exc:
        raise ReleaseError("invalid_timestamp") from exc


class CosignSigner:
    """Separate local/CI cosign signer and verifier with pinned key identity."""

    def __init__(
        self,
        key_path: str | Path,
        public_key_path: str | Path,
        *,
        identity: str | None = None,
    ):
        self.key_path = Path(key_path)
        self.public_key_path = Path(public_key_path)
        if not self.key_path.is_file() or not self.public_key_path.is_file():
            raise ValueError("missing signing key pair")
        self.public_digest = hashlib.sha256(self.public_key_path.read_bytes()).hexdigest()
        self.identity = identity or f"key:{self.public_digest[:16]}"
        self._env = {**os.environ, "COSIGN_PASSWORD": os.environ.get("COSIGN_PASSWORD", "")}

    def sign(self, data: bytes) -> bytes:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "payload.json"
            bundle = Path(td) / "bundle.json"
            target.write_bytes(data)
            proc = subprocess.run(
                [
                    "cosign",
                    "sign-blob",
                    "--yes",
                    "--key",
                    str(self.key_path),
                    "--use-signing-config=false",
                    "--tlog-upload=false",
                    "--bundle",
                    str(bundle),
                    str(target),
                ],
                check=False,
                capture_output=True,
                timeout=60,
                env=self._env,
            )
            if proc.returncode != 0 or not bundle.is_file():
                raise ReleaseError("signing_failed")
            return bundle.read_bytes()

    def verify(self, data: bytes, bundle: bytes) -> bool:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "payload.json"
            bundle_path = Path(td) / "bundle.json"
            target.write_bytes(data)
            bundle_path.write_bytes(bundle)
            proc = subprocess.run(
                [
                    "cosign",
                    "verify-blob",
                    "--key",
                    str(self.public_key_path),
                    "--insecure-ignore-tlog=true",
                    "--bundle",
                    str(bundle_path),
                    str(target),
                ],
                check=False,
                capture_output=True,
                timeout=60,
                env=self._env,
            )
            return proc.returncode == 0


class CosignVerifier:
    """Pinned-key cosign verifier for release manifests and public objects."""

    def __init__(self, public_key_path: str | Path):
        self.public_key_path = Path(public_key_path)
        if not self.public_key_path.is_file():
            raise ValueError("missing release public key")
        self.public_digest = hashlib.sha256(self.public_key_path.read_bytes()).hexdigest()
        self.identity = f"key:{self.public_digest[:16]}"
        self._env = {**os.environ, "COSIGN_PASSWORD": os.environ.get("COSIGN_PASSWORD", "")}

    def verify(self, data: bytes, bundle: bytes) -> bool:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "payload.json"
            bundle_path = Path(td) / "bundle.json"
            target.write_bytes(data)
            bundle_path.write_bytes(bundle)
            proc = subprocess.run(
                [
                    "cosign",
                    "verify-blob",
                    "--key",
                    str(self.public_key_path),
                    "--insecure-ignore-tlog=true",
                    "--bundle",
                    str(bundle_path),
                    str(target),
                ],
                check=False,
                capture_output=True,
                timeout=60,
                env=self._env,
            )
            return proc.returncode == 0


@dataclass(frozen=True)
class ReleaseReceipt:
    release_id: str
    generation: int
    manifest_digest: str
    parent_digest: str | None
    pointer_digest: str
    objects: tuple[dict[str, Any], ...]
    issued_at: str
    expires_at: str
    authority: str
    status: str = "published"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "release-receipt",
            "schema_version": 1,
            "release_id": self.release_id,
            "generation": self.generation,
            "manifest_digest": self.manifest_digest,
            "parent_digest": self.parent_digest,
            "pointer_digest": self.pointer_digest,
            "objects": list(self.objects),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "authority": self.authority,
            "status": self.status,
        }


def build_manifest(
    *,
    generation: int,
    parent_digest: str | None,
    issued_at: str,
    expires_at: str,
    freshness_policy: dict[str, Any],
    snapshot_id: str,
    ui_version: str,
    authority: str,
    writer_fencing_token: str,
    objects: list[dict[str, Any]],
    shards: list[dict[str, Any]] | None = None,
    withdrawals: list[dict[str, Any]] | None = None,
    recovery: dict[str, Any] | None = None,
) -> bytes:
    doc = {
        "schema": MANIFEST_SCHEMA,
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "generation": int(generation),
        "parent_digest": parent_digest,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "freshness_policy": freshness_policy,
        "snapshot_id": snapshot_id,
        "ui_version": ui_version,
        "authority": authority,
        "writer_fencing_token": writer_fencing_token,
        "objects": sorted(objects, key=lambda o: (o.get("path", ""), o.get("digest", ""))),
        "shards": sorted(shards or [], key=lambda s: s.get("path", "")),
        "withdrawals": sorted(withdrawals or [], key=lambda w: (w.get("repo", ""), w.get("sha", ""))),
    }
    if recovery is not None:
        doc["recovery"] = recovery
    return _canonical(doc)


def verify_manifest(
    manifest_bytes: bytes,
    bundle: bytes,
    verifier: Any,
    *,
    expected_authority: str,
    expected_fencing_token: str,
    previous_manifest: bytes | None = None,
    previous_digest: str | None = None,
    now: float | None = None,
    recovery: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify signature, structure, freshness, monotonic generation and fencing."""
    if not verifier.verify(manifest_bytes, bundle):
        raise ReleaseError("invalid_signature")
    try:
        doc = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReleaseError("invalid_manifest") from exc
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != MANIFEST_SCHEMA
        or doc.get("schema_version") != MANIFEST_SCHEMA_VERSION
    ):
        raise ReleaseError("invalid_manifest")
    if doc.get("authority") != expected_authority:
        raise ReleaseError("authority_mismatch")
    token = doc.get("writer_fencing_token")
    if not isinstance(token, str) or token != expected_fencing_token:
        raise ReleaseError("fencing_token_mismatch")
    generation = doc.get("generation")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise ReleaseError("invalid_generation")
    parent_digest = doc.get("parent_digest")
    if parent_digest is not None and not (
        isinstance(parent_digest, str) and len(parent_digest) == 64
    ):
        raise ReleaseError("invalid_parent_digest")
    issued = _epoch(doc.get("issued_at"))
    expires = _epoch(doc.get("expires_at"))
    if expires <= issued:
        raise ReleaseError("invalid_freshness")
    now = now if now is not None else datetime.now(UTC).timestamp()
    if now >= expires:
        raise ReleaseError("expired")
    if issued > now + 300:
        raise ReleaseError("issued_in_future")
    policy = doc.get("freshness_policy")
    if not isinstance(policy, dict):
        raise ReleaseError("invalid_freshness")
    max_age = policy.get("max_age_seconds")
    if max_age is not None:
        if not isinstance(max_age, int) or max_age <= 0:
            raise ReleaseError("invalid_freshness")
        if now - issued > max_age:
            raise ReleaseError("expired")
    for key in ("snapshot_id", "ui_version"):
        if not isinstance(doc.get(key), str) or not doc[key]:
            raise ReleaseError("invalid_manifest")
    objects = doc.get("objects")
    if not isinstance(objects, list):
        raise ReleaseError("invalid_manifest")
    for obj in objects:
        if not isinstance(obj, dict):
            raise ReleaseError("invalid_manifest")
        for field in ("path", "digest", "bundle_path", "bundle_digest"):
            if not isinstance(obj.get(field), str) or not obj[field]:
                raise ReleaseError("invalid_manifest")
        if len(obj["digest"]) != 64 or len(obj["bundle_digest"]) != 64:
            raise ReleaseError("invalid_manifest")
    shards = doc.get("shards")
    if not isinstance(shards, list):
        raise ReleaseError("invalid_manifest")
    for shard in shards:
        if (
            not isinstance(shard, dict)
            or not isinstance(shard.get("path"), str)
            or not isinstance(shard.get("digest"), str)
            or len(shard["digest"]) != 64
        ):
            raise ReleaseError("invalid_manifest")
    withdrawals = doc.get("withdrawals")
    if not isinstance(withdrawals, list):
        raise ReleaseError("invalid_manifest")

    if previous_manifest is not None:
        try:
            previous = json.loads(previous_manifest.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ReleaseError("invalid_previous_manifest") from exc
        if not isinstance(previous, dict):
            raise ReleaseError("invalid_previous_manifest")
        previous_generation = previous.get("generation")
        if type(previous_generation) is not int or previous_generation < 1:
            raise ReleaseError("invalid_previous_manifest")
        prev_digest = sha256_hex(previous_manifest)
        if previous_digest is not None and previous_digest != prev_digest:
            raise ReleaseError("previous_digest_mismatch")
        if generation <= previous_generation:
            raise ReleaseError("rollback_or_freeze_rejected")
        if generation != previous_generation + 1 or parent_digest != prev_digest:
            allowed = False
            if recovery is not None:
                allowed = bool(
                    recovery.get("authorized") is True
                    and isinstance(recovery.get("references_digest"), str)
                    and len(recovery["references_digest"]) == 64
                    and recovery.get("references_digest") == parent_digest
                    and doc.get("recovery") == recovery
                    and generation == previous_generation + 1
                )
            if not allowed:
                raise ReleaseError("rollback_or_freeze_rejected")
    return {**doc, "manifest_digest": sha256_hex(manifest_bytes)}


def _object_path(repo: str, sha: str, public_digest: str) -> str:
    ref = RepoRef.from_key(repo)
    return (
        f"evidence/{ref.provider}/{ref.host}/{ref.owner}/{ref.name}/"
        f"{sha}/{public_digest}.json"
    )


def _bundle_path(path: str) -> str:
    return path[:-5] + ".sigstore.json"


def _manifest_paths(digest: str) -> tuple[str, str]:
    return f"manifests/{digest}.json", f"manifests/{digest}.sigstore.json"


def _store_manifest(origin: Any, signer: Any, verifier: Any, manifest_bytes: bytes) -> tuple[str, str, str, bytes]:
    digest = sha256_hex(manifest_bytes)
    path, bundle_path = _manifest_paths(digest)
    if origin.exists(path):
        existing = origin.get(path)
        if existing != manifest_bytes:
            raise ReleaseError("destination_object_mismatch")
        if origin.exists(bundle_path):
            bundle = origin.get(bundle_path)
            if not verifier.verify(existing, bundle):
                raise ReleaseError("destination_signature_invalid")
        else:
            bundle = signer.sign(manifest_bytes)
            if not signer.verify(manifest_bytes, bundle):
                raise ReleaseError("signer_verification_failed")
            origin.put(bundle_path, bundle)
    else:
        bundle = signer.sign(manifest_bytes)
        if not signer.verify(manifest_bytes, bundle):
            raise ReleaseError("signer_verification_failed")
        origin.put(path, manifest_bytes)
        origin.put(bundle_path, bundle)
    return digest, path, bundle_path, bundle


def _pointer_bytes(
    *,
    generation: int,
    manifest_digest: str,
    manifest_path: str,
    bundle_digest: str,
    bundle_path: str,
    issued_at: str,
    expires_at: str,
    authority: str,
) -> bytes:
    return _canonical(
        {
            "schema": POINTER_SCHEMA,
            "schema_version": POINTER_SCHEMA_VERSION,
            "generation": generation,
            "manifest_path": manifest_path,
            "manifest_digest": manifest_digest,
            "bundle_path": bundle_path,
            "bundle_digest": bundle_digest,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "authority": authority,
        }
    )


def _load_pointer(origin: Any, verifier: Any, *, authority: str) -> tuple[dict[str, Any] | None, bytes | None, bytes | None, str | None]:
    pointer_raw = origin.pointer()
    if pointer_raw is None:
        return None, None, None, None
    pointer_digest = sha256_hex(pointer_raw)
    pointer = json.loads(pointer_raw.decode("utf-8"))
    manifest_bytes = origin.get(pointer["manifest_path"])
    bundle_bytes = origin.get(pointer["bundle_path"])
    if sha256_hex(manifest_bytes) != pointer["manifest_digest"]:
        raise ReleaseError("pointer_manifest_mismatch")
    if sha256_hex(bundle_bytes) != pointer["bundle_digest"]:
        raise ReleaseError("pointer_bundle_mismatch")
    previous_manifest = verify_manifest(
        manifest_bytes,
        bundle_bytes,
        verifier,
        expected_authority=authority,
        expected_fencing_token=json.loads(manifest_bytes.decode("utf-8")).get(
            "writer_fencing_token", ""
        ),
        now=_epoch(json.loads(manifest_bytes.decode("utf-8"))["expires_at"]) - 1,
    )
    return pointer, manifest_bytes, bundle_bytes, pointer_digest


def _normalize_generation(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return int(text)
    return None


def _approval_matches(
    state: State,
    entry: dict[str, Any],
    raw_digest: str,
    public_digest: str,
) -> dict[str, Any]:
    repo = entry["repo"]
    sha = entry["sha"]
    required = ("action", "scope", "coverage", "spec_hash", "release_policy")
    for field in required:
        if entry.get(field) in (None, ""):
            raise ReleaseError("missing_approval_binding")
    if entry.get("head_generation") is None or entry.get("attempt_id") is None:
        raise ReleaseError("missing_approval_binding")
    attempt_id = entry.get("attempt_id")
    if not isinstance(attempt_id, int) or isinstance(attempt_id, bool):
        raise ReleaseError("missing_approval_binding")
    head_generation = _normalize_generation(entry.get("head_generation"))
    if head_generation is None:
        raise ReleaseError("missing_approval_binding")
    approval = state.valid_approval(
        repo,
        sha,
        raw_digest,
        public_digest,
        attempt_id=attempt_id,
        action=entry["action"],
        spec_hash=entry["spec_hash"],
        release_policy=entry["release_policy"],
        head_generation=head_generation,
        scope=entry["scope"],
        coverage=entry["coverage"],
    )
    if approval is None:
        raise ReleaseError("missing_or_stale_approval")
    if approval.get("decision") != "approved":
        raise ReleaseError("approval_not_approved")
    for field in required:
        if approval.get(field) != entry[field]:
            raise ReleaseError("approval_binding_mismatch")
    if approval.get("head_generation") != head_generation:
        raise ReleaseError("approval_binding_mismatch")
    if approval.get("raw_digest") != raw_digest:
        raise ReleaseError("approval_raw_digest_mismatch")
    if approval.get("disclosure_digest") != public_digest:
        raise ReleaseError("approval_disclosure_digest_mismatch")
    return approval


def _carried_object_valid(
    state: State,
    obj: dict[str, Any],
    *,
    origin: Any = None,
    previous_doc: dict[str, Any] | None = None,
    previous_manifest_digest: str | None = None,
    withdrawal_cache: dict[tuple[str, str], tuple[str | None, bool]] | None = None,
) -> bool:
    repo = obj.get("repo")
    sha = obj.get("sha")
    action = obj.get("action")
    if not isinstance(repo, str) or not isinstance(sha, str):
        return False
    current = state.repository(repo)
    if (
        current is None
        or current["canonical_key"] != repo
        or current["visibility"] != "public"
        or current["latest_observed_sha"] != sha
    ):
        return False
    attempt_id = obj.get("attempt_id")
    if not isinstance(attempt_id, int) or isinstance(attempt_id, bool):
        return False
    approval = state.valid_approval(
        repo,
        sha,
        obj.get("report_digest") or "",
        obj.get("disclosure_digest"),
        attempt_id=attempt_id,
        action=action,
        spec_hash=obj.get("spec_hash"),
        release_policy=obj.get("release_policy"),
        head_generation=obj.get("head_generation"),
    )
    if approval is None:
        return False
    marker_raw = state.get_meta(f"withdrawal:{repo}:{sha}")
    withdrawal_context = (
        origin is not None
        and isinstance(previous_doc, dict)
        and isinstance(previous_manifest_digest, str)
    )
    latest_withdrawal = None
    lineage_complete = True
    if withdrawal_context:
        withdrawals_list = previous_doc.get("withdrawals", [])
        if not isinstance(withdrawals_list, list):
            lineage_complete = False
        elif any(
            isinstance(item, dict)
            and item.get("repo") == repo
            and item.get("sha") == sha
            for item in withdrawals_list
        ):
            cache_key = (repo, sha)
            if withdrawal_cache is not None and cache_key in withdrawal_cache:
                latest_withdrawal, lineage_complete = withdrawal_cache[cache_key]
            else:
                latest_withdrawal, lineage_complete = (
                    _find_latest_withdrawal_manifest_status(
                        origin, previous_doc, previous_manifest_digest, repo, sha
                    )
                )
                if withdrawal_cache is not None:
                    withdrawal_cache[cache_key] = (
                        latest_withdrawal,
                        lineage_complete,
                    )
    if marker_raw:
        try:
            marker = json.loads(marker_raw)
        except (TypeError, ValueError):
            return False
        if (
            not isinstance(marker, dict)
            or not isinstance(marker.get("prepared_at"), str)
            or not isinstance(marker.get("settled_at"), str)
        ):
            return False
        if withdrawal_context and (
            not lineage_complete
            or not isinstance(marker.get("manifest_digest"), str)
            or not isinstance(latest_withdrawal, str)
            or marker["manifest_digest"] != latest_withdrawal
        ):
            return False
        reviewed_at = approval.get("reviewed_at")
        try:
            if (
                not reviewed_at
                or parse_ts(reviewed_at) <= parse_ts(marker["prepared_at"])
                or parse_ts(reviewed_at) <= parse_ts(marker["settled_at"])
            ):
                return False
        except (ValueError, TypeError):
            return False
    elif withdrawal_context and (
        latest_withdrawal is not None or not lineage_complete
    ):
        return False
    return True


def _object_origin_valid(origin: Any, verifier: Any, obj: dict[str, Any]) -> bool:
    path = obj.get("path")
    digest = obj.get("digest")
    bundle_path = obj.get("bundle_path")
    bundle_digest = obj.get("bundle_digest")
    if not all(isinstance(v, str) and v for v in (path, digest, bundle_path, bundle_digest)):
        return False
    try:
        if not origin.exists(path) or not origin.exists(bundle_path):
            return False
        data = origin.get(path)
        bundle = origin.get(bundle_path)
    except Exception:
        return False
    if sha256_hex(data) != digest or sha256_hex(bundle) != bundle_digest:
        return False
    try:
        return bool(verifier.verify(data, bundle))
    except Exception:
        return False


def _previous_pointer_digest(
    origin: Any, current_manifest: dict[str, Any]
) -> tuple[str | None, bool]:
    """Reconstruct the pointer digest that preceded the current manifest."""
    parent = current_manifest.get("parent_digest")
    if parent is None:
        return None, True
    if not isinstance(parent, str):
        return None, False
    manifest_path, bundle_path = _manifest_paths(parent)
    if not origin.exists(manifest_path) or not origin.exists(bundle_path):
        return None, False
    manifest_bytes = origin.get(manifest_path)
    if sha256_hex(manifest_bytes) != parent:
        return None, False
    try:
        previous = json.loads(manifest_bytes.decode("utf-8"))
        bundle_bytes = origin.get(bundle_path)
        pointer_raw = _pointer_bytes(
            generation=int(previous["generation"]),
            manifest_digest=parent,
            manifest_path=manifest_path,
            bundle_digest=sha256_hex(bundle_bytes),
            bundle_path=bundle_path,
            issued_at=previous["issued_at"],
            expires_at=previous["expires_at"],
            authority=previous["authority"],
        )
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        return None, False
    return sha256_hex(pointer_raw), True


def _private_repo_keys(state: State) -> set[str]:
    rows = state.conn.execute(
        "SELECT r.canonical_key, a.alias_key FROM repositories r "
        "LEFT JOIN repository_aliases a ON a.repo_id = r.id "
        "WHERE r.visibility != 'public'"
    ).fetchall()
    keys: set[str] = set()
    for row in rows:
        if row[0]:
            keys.add(row[0])
        if row[1]:
            keys.add(row[1])
    return keys


def _pointer_digest_for_manifest(
    origin: Any, manifest_doc: dict[str, Any], manifest_digest: str
) -> str | None:
    manifest_path, bundle_path = _manifest_paths(manifest_digest)
    if not origin.exists(bundle_path):
        return None
    try:
        bundle_bytes = origin.get(bundle_path)
        pointer_raw = _pointer_bytes(
            generation=int(manifest_doc["generation"]),
            manifest_digest=manifest_digest,
            manifest_path=manifest_path,
            bundle_digest=sha256_hex(bundle_bytes),
            bundle_path=bundle_path,
            issued_at=manifest_doc["issued_at"],
            expires_at=manifest_doc["expires_at"],
            authority=manifest_doc["authority"],
        )
    except (KeyError, TypeError, ValueError):
        return None
    return sha256_hex(pointer_raw)


def _find_ancestor_withdrawal(
    origin: Any,
    start_manifest: dict[str, Any],
    start_digest: str,
    expected_previous_digest: str | None,
    repo: str,
    sha: str,
    reason: str,
) -> tuple[dict[str, Any], str, dict[str, Any]] | None:
    manifest_doc = start_manifest
    manifest_digest = start_digest
    seen: set[str] = set()
    while manifest_digest not in seen:
        seen.add(manifest_digest)
        withdrawals = manifest_doc.get("withdrawals", [])
        if isinstance(withdrawals, list):
            for item in withdrawals:
                if (
                    isinstance(item, dict)
                    and item.get("repo") == repo
                    and item.get("sha") == sha
                    and item.get("reason") == reason
                    and item.get("reference_digest")
                    == manifest_doc.get("parent_digest")
                ):
                    previous_pointer_digest, known = _previous_pointer_digest(
                        origin, manifest_doc
                    )
                    if known and previous_pointer_digest == expected_previous_digest:
                        return manifest_doc, manifest_digest, item
        parent = manifest_doc.get("parent_digest")
        if not isinstance(parent, str):
            break
        parent_path, _ = _manifest_paths(parent)
        if not origin.exists(parent_path):
            break
        parent_bytes = origin.get(parent_path)
        if sha256_hex(parent_bytes) != parent:
            break
        try:
            manifest_doc = json.loads(parent_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            break
        manifest_digest = parent
    return None


def _find_latest_withdrawal_manifest_status(
    origin: Any,
    start_manifest: dict[str, Any],
    start_digest: str,
    repo: str,
    sha: str,
) -> tuple[str | None, bool]:
    manifest_doc = start_manifest
    manifest_digest = start_digest
    seen: set[str] = set()
    while manifest_digest not in seen:
        seen.add(manifest_digest)
        withdrawals = manifest_doc.get("withdrawals", [])
        if not isinstance(withdrawals, list):
            return None, False
        for item in withdrawals:
            if (
                isinstance(item, dict)
                and item.get("repo") == repo
                and item.get("sha") == sha
                and item.get("reference_digest")
                == manifest_doc.get("parent_digest")
            ):
                return manifest_digest, True
        parent = manifest_doc.get("parent_digest")
        if parent is None:
            return None, True
        if not isinstance(parent, str):
            return None, False
        parent_path, _ = _manifest_paths(parent)
        if not origin.exists(parent_path):
            return None, False
        try:
            parent_bytes = origin.get(parent_path)
        except Exception:
            return None, False
        if sha256_hex(parent_bytes) != parent:
            return None, False
        try:
            loaded = json.loads(parent_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None, False
        if not isinstance(loaded, dict):
            return None, False
        manifest_doc = loaded
        manifest_digest = parent
    return None, False


def _find_latest_withdrawal_manifest(
    origin: Any,
    start_manifest: dict[str, Any],
    start_digest: str,
    repo: str,
    sha: str,
) -> str | None:
    digest_value, _ = _find_latest_withdrawal_manifest_status(
        origin, start_manifest, start_digest, repo, sha
    )
    return digest_value


def _emit_withdrawal_receipt(
    state: State,
    origin: Any,
    manifest_doc: dict[str, Any],
    manifest_digest: str,
    withdrawal: dict[str, Any],
    pointer_digest: str,
    repo: str,
    sha: str,
    reason: str,
) -> dict[str, Any]:
    marker_key = f"withdrawal:{repo}:{sha}"
    marker_raw = state.get_meta(marker_key)
    try:
        existing_marker = json.loads(marker_raw) if marker_raw else None
    except (TypeError, ValueError):
        existing_marker = None
    marker_manifest = (
        existing_marker.get("manifest_digest")
        if isinstance(existing_marker, dict)
        else None
    )
    different_owner = (
        isinstance(existing_marker, dict)
        and isinstance(marker_manifest, str)
        and marker_manifest != manifest_digest
    )
    already_settled = (
        isinstance(existing_marker, dict)
        and isinstance(existing_marker.get("settled_at"), str)
        and marker_manifest == manifest_digest
    )
    if not already_settled and not different_owner:
        prepared_at = (
            existing_marker.get("prepared_at")
            if isinstance(existing_marker, dict)
            and isinstance(existing_marker.get("prepared_at"), str)
            else withdrawal.get("withdrawn_at") or utcnow()
        )
        new_marker = {
            "prepared_at": prepared_at,
            "settled_at": utcnow(),
            "reason": reason,
            "manifest_digest": manifest_digest,
        }
        state.complete_withdrawal(
            repo,
            sha,
            reason,
            marker_key,
            marker_raw,
            json.dumps(new_marker, sort_keys=True),
        )
    receipt = ReleaseReceipt(
        release_id=manifest_digest,
        generation=int(manifest_doc["generation"]),
        manifest_digest=manifest_digest,
        parent_digest=manifest_doc.get("parent_digest"),
        pointer_digest=pointer_digest,
        objects=tuple(manifest_doc.get("objects", [])),
        issued_at=manifest_doc["issued_at"],
        expires_at=manifest_doc["expires_at"],
        authority=manifest_doc["authority"],
    ).to_dict()
    receipt["withdrawal"] = dict(withdrawal)
    receipt_path = (
        f"releases/{int(manifest_doc['generation'])}/{manifest_digest}.json"
    )
    receipt_data = _canonical(receipt)
    if origin.exists(receipt_path):
        if origin.get(receipt_path) != receipt_data:
            raise ReleaseError("receipt_conflict")
    else:
        origin.put(receipt_path, receipt_data)
    state.record_event(
        "withdrawal_published",
        {
            "repo": repo,
            "sha": sha,
            "reason": reason,
            "manifest_digest": manifest_digest,
        },
        idempotency_key=f"withdrawal:{manifest_digest}",
    )
    return receipt


def _shard_item_removed(
    item: Any,
    removed_repos: set[str],
    removed_refs: set[tuple[str, str]],
) -> bool:
    if not isinstance(item, dict):
        return False
    repo = item.get("repo")
    if repo in removed_repos:
        return True
    if not isinstance(repo, str):
        return False
    shas = [item.get(k) for k in ("sha", "head", "observed_sha")]
    observed = item.get("observed")
    if isinstance(observed, dict):
        shas.append(observed.get("sha"))
    return any(
        isinstance(sha, str) and (repo, sha) in removed_refs for sha in shas
    )


def _sanitize_shards(
    origin: Any,
    shards: list[dict[str, Any]] | None,
    removed_repos: set[str],
    removed_refs: set[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Verify shards and remove references to withdrawn/revoked repositories."""
    removed_refs = removed_refs or set()
    out: list[dict[str, Any]] = []
    for shard in shards or []:
        if not isinstance(shard, dict):
            continue
        path = shard.get("path")
        digest = shard.get("digest")
        if not isinstance(path, str) or not isinstance(digest, str):
            continue
        if not origin.exists(path):
            continue
        data = origin.get(path)
        if sha256_hex(data) != digest:
            continue
        changed = False
        try:
            doc = json.loads(data)
        except (UnicodeDecodeError, ValueError):
            doc = None
        if isinstance(doc, list):
            filtered = []
            for item in doc:
                if _shard_item_removed(item, removed_repos, removed_refs):
                    changed = True
                    continue
                filtered.append(item)
            if changed:
                if not filtered:
                    continue
                new_data = json.dumps(
                    filtered, sort_keys=True, separators=(",", ":")
                ).encode()
                new_digest = sha256_hex(new_data)
                parent = path.rsplit("/", 1)[0] if "/" in path else ""
                new_path = (
                    f"{parent}/{new_digest}.json" if parent else f"{new_digest}.json"
                )
                origin.put(new_path, new_data)
                if origin.get(new_path) != new_data:
                    raise ReleaseError("shard_store_failed")
                out.append({"path": new_path, "digest": new_digest})
                continue
        elif removed_repos or removed_refs:
            drop = any(
                isinstance(repo, str) and repo.encode("utf-8") in data
                for repo in removed_repos
            )
            if not drop:
                drop = any(
                    repo.encode("utf-8") in data and sha.encode("utf-8") in data
                    for repo, sha in removed_refs
                )
            if drop:
                continue
        out.append({"path": path, "digest": digest})
    return out


def publish_release(
    state: State,
    origin: Any,
    signer: Any,
    verifier: Any,
    *,
    authority: str,
    fencing_token: str,
    entries: list[dict[str, Any]],
    expected_previous_digest: str | None = None,
    now: float | None = None,
    expires_at: str | None = None,
    freshness_policy: dict[str, Any] | None = None,
    snapshot_id: str = "local",
    ui_version: str = "1",
    shards: list[dict[str, Any]] | None = None,
    recovery: dict[str, Any] | None = None,
    before_pointer: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Upload verified immutable objects, sign a generation, then CAS the pointer."""
    now = now if now is not None else datetime.now(UTC).timestamp()
    issued_at = _iso(now)
    expires_at = expires_at or _iso(now + 3600)
    freshness_policy = freshness_policy or {"max_age_seconds": 3600}
    if not authority or not fencing_token:
        raise ReleaseError("missing_authority_or_fencing_token")
    pointer, previous_bytes, _, current_pointer_digest = _load_pointer(
        origin, verifier, authority=authority
    )
    if current_pointer_digest != expected_previous_digest:
        if pointer is not None and previous_bytes is not None:
            try:
                current_manifest = json.loads(previous_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                current_manifest = None
            if isinstance(current_manifest, dict):
                previous_pointer_digest, known = _previous_pointer_digest(
                    origin, current_manifest
                )
            else:
                previous_pointer_digest, known = None, False
            if known and previous_pointer_digest == expected_previous_digest:
                current_withdrawals = current_manifest.get("withdrawals", [])
                if isinstance(current_withdrawals, list) and any(
                    isinstance(item, dict)
                    and item.get("reference_digest")
                    == current_manifest.get("parent_digest")
                    for item in current_withdrawals
                ):
                    raise ReleaseError("stale_pointer")
                current_objects = {
                    (o.get("repo"), o.get("sha"), o.get("action")): o
                    for o in current_manifest.get("objects", [])
                    if isinstance(o, dict)
                }
                matches = True
                for entry in entries:
                    try:
                        check = disclosure.disclosure_check(entry["raw_bytes"])
                        public_bytes = entry.get("public_bytes") or check["public_bytes"]
                        verify = disclosure.verify_disclosure(
                            entry["raw_bytes"], public_bytes
                        )
                    except Exception:
                        matches = False
                        break
                    obj = current_objects.get(
                        (entry["repo"], entry["sha"], entry.get("action"))
                    )
                    if (
                        not verify["ok"]
                        or obj is None
                        or obj.get("digest") != verify["public_digest"]
                        or obj.get("report_digest") != check["raw_digest"]
                        or obj.get("disclosure_digest") != verify["public_digest"]
                        or obj.get("action") != entry.get("action")
                        or obj.get("spec_hash") != entry.get("spec_hash")
                        or obj.get("release_policy") != entry.get("release_policy")
                        or (
                            entry.get("raw_digest")
                            and entry["raw_digest"] != check["raw_digest"]
                        )
                        or (
                            entry.get("disclosure_digest")
                            and entry["disclosure_digest"] != verify["public_digest"]
                        )
                    ):
                        matches = False
                        break
                    if entry.get("head_generation") is None:
                        entry_generation = None
                    else:
                        entry_generation = _normalize_generation(
                            entry.get("head_generation")
                        )
                        if entry_generation is None:
                            matches = False
                            break
                    entry_attempt = entry.get("attempt_id")
                    if entry_attempt is not None and (
                        not isinstance(entry_attempt, int)
                        or isinstance(entry_attempt, bool)
                    ):
                        matches = False
                        break
                    if obj.get("head_generation") != entry_generation:
                        matches = False
                        break
                    if entry_attempt is not None and obj.get("attempt_id") != entry_attempt:
                        matches = False
                        break
                    try:
                        _approval_matches(
                            state, entry, check["raw_digest"], verify["public_digest"]
                        )
                    except Exception:
                        matches = False
                        break
                if matches:
                    parent_manifest_digest = current_manifest.get("parent_digest")
                    if parent_manifest_digest:
                        previous_manifest_path, _ = _manifest_paths(
                            parent_manifest_digest
                        )
                        previous_manifest = None
                        if origin.exists(previous_manifest_path):
                            try:
                                previous_manifest_bytes = origin.get(
                                    previous_manifest_path
                                )
                                if (
                                    sha256_hex(previous_manifest_bytes)
                                    == parent_manifest_digest
                                ):
                                    loaded = json.loads(
                                        previous_manifest_bytes.decode("utf-8")
                                    )
                                    if isinstance(loaded, dict):
                                        previous_manifest = loaded
                            except Exception:
                                previous_manifest = None
                        if not isinstance(previous_manifest, dict):
                            matches = False
                        else:
                            previous_by_key = {
                                (o.get("repo"), o.get("sha"), o.get("action")): o
                                for o in previous_manifest.get("objects", [])
                                if isinstance(o, dict)
                            }
                            entry_keys = {
                                (e["repo"], e["sha"], e.get("action"))
                                for e in entries
                            }
                            if not entry_keys <= set(current_objects):
                                matches = False
                            if not set(current_objects) <= (
                                set(previous_by_key) | entry_keys
                            ):
                                matches = False
                            if matches:
                                for key, obj in current_objects.items():
                                    if key in entry_keys:
                                        continue
                                    previous_obj = previous_by_key.get(key)
                                    if not isinstance(previous_obj, dict):
                                        matches = False
                                        break
                                    for field in (
                                        "digest",
                                        "report_digest",
                                        "disclosure_digest",
                                        "path",
                                        "bundle_path",
                                        "bundle_digest",
                                        "head_generation",
                                        "attempt_id",
                                        "spec_hash",
                                        "release_policy",
                                    ):
                                        if obj.get(field) != previous_obj.get(
                                            field
                                        ):
                                            matches = False
                                            break
                                    if not matches:
                                        break
                    else:
                        expected_keys = {
                            (e["repo"], e["sha"], e.get("action")) for e in entries
                        }
                        if set(current_objects) != expected_keys:
                            matches = False
                if matches:
                    manifest_digest = pointer["manifest_digest"]
                    receipt = ReleaseReceipt(
                        release_id=manifest_digest,
                        generation=int(current_manifest["generation"]),
                        manifest_digest=manifest_digest,
                        parent_digest=current_manifest.get("parent_digest"),
                        pointer_digest=current_pointer_digest,
                        objects=tuple(current_manifest.get("objects", [])),
                        issued_at=current_manifest["issued_at"],
                        expires_at=current_manifest["expires_at"],
                        authority=current_manifest["authority"],
                    ).to_dict()
                    receipt_path = (
                        f"releases/{int(current_manifest['generation'])}/"
                        f"{manifest_digest}.json"
                    )
                    receipt_data = _canonical(receipt)
                    if origin.exists(receipt_path):
                        if origin.get(receipt_path) != receipt_data:
                            raise ReleaseError("receipt_conflict")
                    else:
                        origin.put(receipt_path, receipt_data)
                    state.record_event(
                        "publication_completed",
                        {
                            "generation": int(current_manifest["generation"]),
                            "manifest_digest": manifest_digest,
                            "pointer_digest": current_pointer_digest,
                            "objects": len(current_manifest.get("objects", [])),
                        },
                        idempotency_key=f"release:{manifest_digest}",
                    )
                    return receipt
        raise ReleaseError("stale_pointer")
    previous_doc = json.loads(previous_bytes.decode("utf-8")) if previous_bytes else None
    generation = (previous_doc["generation"] + 1) if previous_doc else 1
    parent_digest = sha256_hex(previous_bytes) if previous_bytes else None
    if recovery is not None and previous_doc is None:
        raise ReleaseError("recovery_without_previous")
    withdrawal_cache: dict[tuple[str, str], tuple[str | None, bool]] = {}
    objects: dict[tuple[str, str, str], dict[str, Any]] = {}
    previous_withdrawals: list[dict[str, Any]] = []
    removed_repos: set[str] = _private_repo_keys(state)
    removed_refs: set[tuple[str, str]] = set()
    if previous_doc:
        for obj in previous_doc.get("objects", []):
            if (
                not isinstance(obj, dict)
                or not _object_origin_valid(origin, verifier, obj)
                or not _carried_object_valid(
                    state,
                    obj,
                    origin=origin,
                    previous_doc=previous_doc,
                    previous_manifest_digest=parent_digest,
                    withdrawal_cache=withdrawal_cache,
                )
            ):
                if (
                    isinstance(obj, dict)
                    and isinstance(obj.get("repo"), str)
                    and isinstance(obj.get("sha"), str)
                ):
                    removed_refs.add((obj["repo"], obj["sha"]))
                continue
            repo = obj.get("repo")
            sha = obj.get("sha")
            action = obj.get("action")
            objects[(repo, sha, action or "")] = dict(obj)
        previous_withdrawals = [
            dict(item)
            for item in previous_doc.get("withdrawals", [])
            if isinstance(item, dict)
        ]
        for item in previous_withdrawals:
            if isinstance(item.get("repo"), str) and isinstance(item.get("sha"), str):
                removed_refs.add((item["repo"], item["sha"]))
    new_objects: list[dict[str, Any]] = []
    for entry in entries:
        repo = entry["repo"]
        sha = entry["sha"]
        identity(repo)
        revision(sha)
        action = entry.get("action")
        raw_bytes = entry["raw_bytes"]
        try:
            check = disclosure.disclosure_check(raw_bytes)
            public_bytes = entry.get("public_bytes") or check["public_bytes"]
            verify = disclosure.verify_disclosure(raw_bytes, public_bytes)
        except ValueError as exc:
            raise ReleaseError("disclosure_projection_mismatch") from exc
        if not verify["ok"]:
            raise ReleaseError("disclosure_projection_mismatch")
        raw_digest = check["raw_digest"]
        public_digest = verify["public_digest"]
        if entry.get("raw_digest") and entry["raw_digest"] != raw_digest:
            raise ReleaseError("raw_digest_mismatch")
        if entry.get("disclosure_digest") and entry["disclosure_digest"] != public_digest:
            raise ReleaseError("disclosure_digest_mismatch")
        approval = _approval_matches(state, entry, raw_digest, public_digest)
        has_withdrawal = any(
            withdrawal.get("repo") == repo and withdrawal.get("sha") == sha
            for withdrawal in previous_withdrawals
        )
        latest_withdrawal_digest = None
        if has_withdrawal and previous_doc is not None and parent_digest:
            latest_withdrawal_digest = _find_latest_withdrawal_manifest(
                origin, previous_doc, parent_digest, repo, sha
            )
        marker_raw = state.get_meta(f"withdrawal:{repo}:{sha}")
        marker = None
        blocked_at: list[str] = []
        if has_withdrawal or marker_raw:
            if not marker_raw:
                raise ReleaseError("withdrawn_requires_fresh_approval")
            try:
                marker = json.loads(marker_raw)
            except (TypeError, ValueError):
                marker = None
            if (
                not isinstance(marker, dict)
                or not isinstance(marker.get("prepared_at"), str)
                or not isinstance(marker.get("settled_at"), str)
            ):
                raise ReleaseError("withdrawn_requires_fresh_approval")
            if has_withdrawal and (
                not isinstance(marker.get("manifest_digest"), str)
                or not isinstance(latest_withdrawal_digest, str)
                or marker["manifest_digest"] != latest_withdrawal_digest
            ):
                raise ReleaseError("withdrawn_requires_fresh_approval")
            blocked_at.extend([marker["prepared_at"], marker["settled_at"]])
        if blocked_at:
            reviewed_at = approval.get("reviewed_at")
            try:
                reviewed = parse_ts(reviewed_at) if reviewed_at else None
                fresh = reviewed is not None and all(
                    reviewed > parse_ts(value) for value in blocked_at
                )
            except (ValueError, TypeError):
                fresh = False
            if not fresh:
                raise ReleaseError("withdrawn_requires_fresh_approval")
        try:
            public_doc = json.loads(public_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ReleaseError("disclosure_projection_mismatch") from exc
        if not isinstance(public_doc, dict):
            raise ReleaseError("disclosure_projection_mismatch")
        if (
            public_doc.get("repository") != repo
            or (public_doc.get("observed") or {}).get("sha") != sha
        ):
            raise ReleaseError("report_identity_mismatch")
        if action is not None and public_doc.get("action") != action:
            raise ReleaseError("report_action_mismatch")
        coverage = (
            public_doc.get("coverage")
            if isinstance(public_doc.get("coverage"), dict)
            else {}
        )
        if public_doc.get("outcome") == "ALLOW" and not coverage.get(
            "public_allow_eligible"
        ):
            raise ReleaseError("incomplete_favorable_authorization")
        path = _object_path(repo, sha, public_digest)
        bundle_path = _bundle_path(path)
        if origin.exists(path):
            existing_public = origin.get(path)
            if existing_public != public_bytes:
                raise ReleaseError("destination_object_mismatch")
            if origin.exists(bundle_path):
                bundle = origin.get(bundle_path)
                if not verifier.verify(existing_public, bundle):
                    raise ReleaseError("destination_signature_invalid")
            else:
                bundle = signer.sign(public_bytes)
                if not signer.verify(public_bytes, bundle):
                    raise ReleaseError("signer_verification_failed")
                origin.put(bundle_path, bundle)
                if not verifier.verify(origin.get(path), origin.get(bundle_path)):
                    raise ReleaseError("destination_signature_invalid")
        else:
            bundle = signer.sign(public_bytes)
            if not signer.verify(public_bytes, bundle):
                raise ReleaseError("signer_verification_failed")
            origin.put(path, public_bytes)
            origin.put(bundle_path, bundle)
            if origin.get(path) != public_bytes:
                raise ReleaseError("destination_object_mismatch")
            if not verifier.verify(origin.get(path), origin.get(bundle_path)):
                raise ReleaseError("destination_signature_invalid")
        record = {
            "repo": repo,
            "sha": sha,
            "action": action,
            "path": path,
            "digest": public_digest,
            "size": len(public_bytes),
            "report_digest": raw_digest,
            "disclosure_digest": public_digest,
            "bundle_path": bundle_path,
            "bundle_digest": sha256_hex(bundle),
            "derivative": public_digest != raw_digest,
            "head_generation": approval.get("head_generation"),
            "attempt_id": approval.get("attempt_id"),
            "spec_hash": entry.get("spec_hash"),
            "release_policy": entry.get("release_policy"),
        }
        objects[(repo, sha, action or "")] = record
        new_objects.append(record)
    for shard in shards or []:
        if not origin.exists(shard["path"]):
            raise ReleaseError("missing_shard")
        if sha256_hex(origin.get(shard["path"])) != shard["digest"]:
            raise ReleaseError("shard_digest_mismatch")
    current_shards = _sanitize_shards(
        origin, shards or [], removed_repos, removed_refs
    )
    object_list = sorted(objects.values(), key=lambda o: (o["path"], o["digest"]))
    manifest_bytes = build_manifest(
        generation=generation,
        parent_digest=parent_digest,
        issued_at=issued_at,
        expires_at=expires_at,
        freshness_policy=freshness_policy,
        snapshot_id=snapshot_id,
        ui_version=ui_version,
        authority=authority,
        writer_fencing_token=fencing_token,
        objects=object_list,
        shards=current_shards,
        withdrawals=previous_withdrawals,
        recovery=recovery,
    )
    manifest_digest, manifest_path, manifest_bundle_path, manifest_bundle = _store_manifest(
        origin, signer, verifier, manifest_bytes
    )
    verify_manifest(
        origin.get(manifest_path),
        origin.get(manifest_bundle_path),
        verifier,
        expected_authority=authority,
        expected_fencing_token=fencing_token,
        previous_manifest=previous_bytes,
        previous_digest=parent_digest,
        now=now,
        recovery=recovery,
    )
    if before_pointer is not None:
        before_pointer()
    manifest_objects = list(object_list)
    manifest_shards = list(current_shards)
    submitted_ids = {id(record) for record in new_objects}
    # Recheck every approval and the current head immediately before selection.
    for _attempt in range(4):
        for entry, record in zip(entries, new_objects):
            current = state.repository(entry["repo"])
            if (
                current is None
                or current["canonical_key"] != entry["repo"]
                or current["visibility"] != "public"
                or current["latest_observed_sha"] != entry["sha"]
            ):
                raise ReleaseError("head_changed_before_pointer")
            if not _object_origin_valid(origin, verifier, record):
                raise ReleaseError("destination_object_mismatch")
            _approval_matches(
                state, entry, record["report_digest"], record["disclosure_digest"]
            )
        final_objects = []
        for obj in object_list:
            if not _object_origin_valid(origin, verifier, obj):
                if id(obj) in submitted_ids:
                    raise ReleaseError("destination_object_mismatch")
                continue
            if _carried_object_valid(
                state,
                obj,
                origin=origin,
                previous_doc=previous_doc,
                previous_manifest_digest=parent_digest,
                withdrawal_cache=withdrawal_cache,
            ):
                final_objects.append(obj)
            elif id(obj) in submitted_ids:
                raise ReleaseError("missing_or_stale_approval")
        new_removed = set(removed_repos) | _private_repo_keys(state)
        new_refs = set(removed_refs)
        for obj in object_list:
            if obj not in final_objects and isinstance(obj.get("repo"), str):
                if isinstance(obj.get("sha"), str):
                    new_refs.add((obj["repo"], obj["sha"]))
                else:
                    new_removed.add(obj["repo"])
        final_shards = _sanitize_shards(
            origin, current_shards, new_removed, new_refs
        )
        post_removed = set(new_removed) | _private_repo_keys(state)
        post_refs = set(new_refs)
        post_objects = []
        for obj in object_list:
            if not _object_origin_valid(origin, verifier, obj):
                if id(obj) in submitted_ids:
                    raise ReleaseError("destination_object_mismatch")
                continue
            if _carried_object_valid(
                state,
                obj,
                origin=origin,
                previous_doc=previous_doc,
                previous_manifest_digest=parent_digest,
                withdrawal_cache=withdrawal_cache,
            ):
                post_objects.append(obj)
            elif id(obj) in submitted_ids:
                raise ReleaseError("missing_or_stale_approval")
        for obj in object_list:
            if obj not in post_objects and isinstance(obj.get("repo"), str):
                if isinstance(obj.get("sha"), str):
                    post_refs.add((obj["repo"], obj["sha"]))
                else:
                    post_removed.add(obj["repo"])
        if (
            post_objects != final_objects
            or post_removed != new_removed
            or post_refs != new_refs
        ):
            object_list = post_objects
            current_shards = final_shards
            removed_repos = post_removed
            removed_refs = post_refs
            continue
        # Complete all origin verification before the final state/approval pass.
        submitted_ids = {id(record) for record in new_objects}
        origin_checked = []
        for obj in object_list:
            if _object_origin_valid(origin, verifier, obj):
                origin_checked.append(obj)
            elif id(obj) in submitted_ids:
                raise ReleaseError("destination_object_mismatch")
        state_checked = []
        for obj in origin_checked:
            if _carried_object_valid(
                state,
                obj,
                origin=origin,
                previous_doc=previous_doc,
                previous_manifest_digest=parent_digest,
                withdrawal_cache=withdrawal_cache,
            ):
                state_checked.append(obj)
            elif id(obj) in submitted_ids:
                raise ReleaseError("missing_or_stale_approval")
        if state_checked != object_list:
            new_removed_final = set(removed_repos) | _private_repo_keys(state)
            new_refs_final = set(removed_refs)
            for obj in object_list:
                if obj not in state_checked and isinstance(obj.get("repo"), str):
                    if isinstance(obj.get("sha"), str):
                        new_refs_final.add((obj["repo"], obj["sha"]))
                    else:
                        new_removed_final.add(obj["repo"])
            object_list = state_checked
            current_shards = final_shards
            removed_repos = new_removed_final
            removed_refs = new_refs_final
            continue
        for entry, record in zip(entries, new_objects):
            current = state.repository(entry["repo"])
            if (
                current is None
                or current["canonical_key"] != entry["repo"]
                or current["visibility"] != "public"
                or current["latest_observed_sha"] != entry["sha"]
            ):
                raise ReleaseError("head_changed_before_pointer")
            _approval_matches(
                state, entry, record["report_digest"], record["disclosure_digest"]
            )
        if final_objects == manifest_objects and final_shards == manifest_shards:
            break
        object_list = final_objects
        current_shards = final_shards
        removed_repos = new_removed
        removed_refs = new_refs
        manifest_bytes = build_manifest(
            generation=generation,
            parent_digest=parent_digest,
            issued_at=issued_at,
            expires_at=expires_at,
            freshness_policy=freshness_policy,
            snapshot_id=snapshot_id,
            ui_version=ui_version,
            authority=authority,
            writer_fencing_token=fencing_token,
            objects=object_list,
            shards=current_shards,
            withdrawals=previous_withdrawals,
            recovery=recovery,
        )
        manifest_digest, manifest_path, manifest_bundle_path, manifest_bundle = _store_manifest(
            origin, signer, verifier, manifest_bytes
        )
        verify_manifest(
            origin.get(manifest_path),
            origin.get(manifest_bundle_path),
            verifier,
            expected_authority=authority,
            expected_fencing_token=fencing_token,
            previous_manifest=previous_bytes,
            previous_digest=parent_digest,
            now=now,
            recovery=recovery,
        )
        manifest_objects = list(object_list)
        manifest_shards = list(current_shards)
    else:
        raise ReleaseError("approval_changed_during_signing")
    pointer_raw = _pointer_bytes(
        generation=generation,
        manifest_digest=manifest_digest,
        manifest_path=manifest_path,
        bundle_digest=sha256_hex(manifest_bundle),
        bundle_path=manifest_bundle_path,
        issued_at=issued_at,
        expires_at=expires_at,
        authority=authority,
    )
    if not origin.atomic_pointer(pointer_raw, expected_previous_digest):
        raise ReleaseError("pointer_cas_failed")
    receipt = ReleaseReceipt(
        release_id=manifest_digest,
        generation=generation,
        manifest_digest=manifest_digest,
        parent_digest=parent_digest,
        pointer_digest=sha256_hex(pointer_raw),
        objects=tuple(object_list),
        issued_at=issued_at,
        expires_at=expires_at,
        authority=authority,
    ).to_dict()
    origin.put(
        f"releases/{generation}/{manifest_digest}.json",
        _canonical(receipt),
    )
    state.record_event(
        "publication_completed",
        {
            "generation": generation,
            "manifest_digest": manifest_digest,
            "pointer_digest": receipt["pointer_digest"],
            "objects": len(object_list),
        },
        idempotency_key=f"release:{manifest_digest}",
    )
    return receipt


def publish_withdrawal(
    state: State,
    origin: Any,
    signer: Any,
    verifier: Any,
    *,
    repo: str,
    sha: str,
    reason: str,
    authority: str,
    fencing_token: str,
    expected_previous_digest: str | None = None,
    now: float | None = None,
    expires_at: str | None = None,
    freshness_policy: dict[str, Any] | None = None,
    snapshot_id: str = "local",
    ui_version: str = "1",
) -> dict[str, Any]:
    """Publish a signed withdrawal record and remove revoked material from current."""
    identity(repo)
    revision(sha)
    if not reason:
        raise ReleaseError("missing_withdrawal_reason")
    now = now if now is not None else datetime.now(UTC).timestamp()
    issued_at = _iso(now)
    expires_at = expires_at or _iso(now + 3600)
    freshness_policy = freshness_policy or {"max_age_seconds": 3600}
    pointer, previous_bytes, _, current_pointer_digest = _load_pointer(
        origin, verifier, authority=authority
    )
    if previous_bytes is None:
        raise ReleaseError("no_previous_release")
    if current_pointer_digest != expected_previous_digest:
        if pointer is not None and previous_bytes is not None:
            try:
                current_manifest = json.loads(previous_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                current_manifest = None
            if isinstance(current_manifest, dict):
                previous_pointer_digest, known = _previous_pointer_digest(
                    origin, current_manifest
                )
            else:
                previous_pointer_digest, known = None, False
            if known and previous_pointer_digest == expected_previous_digest:
                withdrawals_list = current_manifest.get("withdrawals", [])
                candidate_withdrawal = None
                if isinstance(withdrawals_list, list):
                    for item in withdrawals_list:
                        if (
                            isinstance(item, dict)
                            and item.get("repo") == repo
                            and item.get("sha") == sha
                            and item.get("reason") == reason
                            and item.get("reference_digest")
                            == current_manifest.get("parent_digest")
                        ):
                            candidate_withdrawal = item
                            break
                if isinstance(candidate_withdrawal, dict):
                    return _emit_withdrawal_receipt(
                        state,
                        origin,
                        current_manifest,
                        pointer["manifest_digest"],
                        candidate_withdrawal,
                        current_pointer_digest,
                        repo,
                        sha,
                        reason,
                    )
            if isinstance(current_manifest, dict) and isinstance(
                pointer.get("manifest_digest"), str
            ):
                found = _find_ancestor_withdrawal(
                    origin,
                    current_manifest,
                    pointer["manifest_digest"],
                    expected_previous_digest,
                    repo,
                    sha,
                    reason,
                )
                if found is not None:
                    found_manifest, found_digest, found_withdrawal = found
                    found_pointer_digest = _pointer_digest_for_manifest(
                        origin, found_manifest, found_digest
                    )
                    if found_pointer_digest is None:
                        raise ReleaseError("stale_pointer")
                    return _emit_withdrawal_receipt(
                        state,
                        origin,
                        found_manifest,
                        found_digest,
                        found_withdrawal,
                        found_pointer_digest,
                        repo,
                        sha,
                        reason,
                    )
        raise ReleaseError("stale_pointer")
    previous_doc = json.loads(previous_bytes.decode("utf-8"))
    generation = previous_doc["generation"] + 1
    parent_digest = sha256_hex(previous_bytes)
    withdrawal_cache: dict[tuple[str, str], tuple[str | None, bool]] = {}
    objects = []
    removed_repos: set[str] = _private_repo_keys(state)
    removed_refs: set[tuple[str, str]] = {(repo, sha)}
    for obj in previous_doc.get("objects", []):
        if not isinstance(obj, dict):
            continue
        if obj.get("repo") == repo and obj.get("sha") == sha:
            continue
        if not _object_origin_valid(origin, verifier, obj) or not _carried_object_valid(
            state,
            obj,
            origin=origin,
            previous_doc=previous_doc,
            previous_manifest_digest=parent_digest,
            withdrawal_cache=withdrawal_cache,
        ):
            if isinstance(obj.get("repo"), str):
                if isinstance(obj.get("sha"), str):
                    removed_refs.add((obj["repo"], obj["sha"]))
                else:
                    removed_repos.add(obj["repo"])
            continue
        objects.append(obj)
    shards = _sanitize_shards(
        origin,
        previous_doc.get("shards", []),
        removed_repos,
        removed_refs,
    )
    withdrawals = list(previous_doc.get("withdrawals", []))
    withdrawal = {
        "repo": repo,
        "sha": sha,
        "reason": reason,
        "withdrawn_at": issued_at,
        "reference_digest": parent_digest,
    }
    withdrawals.append(withdrawal)
    manifest_bytes = build_manifest(
        generation=generation,
        parent_digest=parent_digest,
        issued_at=issued_at,
        expires_at=expires_at,
        freshness_policy=freshness_policy,
        snapshot_id=snapshot_id,
        ui_version=ui_version,
        authority=authority,
        writer_fencing_token=fencing_token,
        objects=objects,
        shards=shards,
        withdrawals=withdrawals,
    )
    manifest_digest, manifest_path, manifest_bundle_path, manifest_bundle = _store_manifest(
        origin, signer, verifier, manifest_bytes
    )
    verify_manifest(
        origin.get(manifest_path),
        origin.get(manifest_bundle_path),
        verifier,
        expected_authority=authority,
        expected_fencing_token=fencing_token,
        previous_manifest=previous_bytes,
        previous_digest=parent_digest,
        now=now,
    )
    manifest_objects = list(objects)
    manifest_shards = list(shards)
    for _attempt in range(4):
        final_objects = [
            obj
            for obj in objects
            if _object_origin_valid(origin, verifier, obj)
            and _carried_object_valid(
                state,
                obj,
                origin=origin,
                previous_doc=previous_doc,
                previous_manifest_digest=parent_digest,
                withdrawal_cache=withdrawal_cache,
            )
        ]
        new_removed = set(removed_repos) | _private_repo_keys(state)
        new_refs = set(removed_refs)
        for obj in objects:
            if obj not in final_objects and isinstance(obj.get("repo"), str):
                if isinstance(obj.get("sha"), str):
                    new_refs.add((obj["repo"], obj["sha"]))
                else:
                    new_removed.add(obj["repo"])
        final_shards = _sanitize_shards(
            origin, shards, new_removed, new_refs
        )
        post_removed = set(new_removed) | _private_repo_keys(state)
        post_refs = set(new_refs)
        post_objects = [
            obj
            for obj in objects
            if _object_origin_valid(origin, verifier, obj)
            and _carried_object_valid(
                state,
                obj,
                origin=origin,
                previous_doc=previous_doc,
                previous_manifest_digest=parent_digest,
                withdrawal_cache=withdrawal_cache,
            )
        ]
        for obj in objects:
            if obj not in post_objects and isinstance(obj.get("repo"), str):
                if isinstance(obj.get("sha"), str):
                    post_refs.add((obj["repo"], obj["sha"]))
                else:
                    post_removed.add(obj["repo"])
        if (
            post_objects != final_objects
            or post_removed != new_removed
            or post_refs != new_refs
        ):
            objects = post_objects
            shards = final_shards
            removed_repos = post_removed
            removed_refs = post_refs
            continue
        origin_checked = [
            obj for obj in objects if _object_origin_valid(origin, verifier, obj)
        ]
        state_checked = [
            obj
            for obj in origin_checked
            if _carried_object_valid(
                state,
                obj,
                origin=origin,
                previous_doc=previous_doc,
                previous_manifest_digest=parent_digest,
                withdrawal_cache=withdrawal_cache,
            )
        ]
        if state_checked != objects:
            new_removed_final = set(removed_repos) | _private_repo_keys(state)
            new_refs_final = set(removed_refs)
            for obj in objects:
                if obj not in state_checked and isinstance(obj.get("repo"), str):
                    if isinstance(obj.get("sha"), str):
                        new_refs_final.add((obj["repo"], obj["sha"]))
                    else:
                        new_removed_final.add(obj["repo"])
            objects = state_checked
            shards = final_shards
            removed_repos = new_removed_final
            removed_refs = new_refs_final
            continue
        if final_objects == manifest_objects and final_shards == manifest_shards:
            break
        objects = final_objects
        shards = final_shards
        removed_repos = new_removed
        removed_refs = new_refs
        manifest_bytes = build_manifest(
            generation=generation,
            parent_digest=parent_digest,
            issued_at=issued_at,
            expires_at=expires_at,
            freshness_policy=freshness_policy,
            snapshot_id=snapshot_id,
            ui_version=ui_version,
            authority=authority,
            writer_fencing_token=fencing_token,
            objects=objects,
            shards=shards,
            withdrawals=withdrawals,
        )
        manifest_digest, manifest_path, manifest_bundle_path, manifest_bundle = _store_manifest(
            origin, signer, verifier, manifest_bytes
        )
        verify_manifest(
            origin.get(manifest_path),
            origin.get(manifest_bundle_path),
            verifier,
            expected_authority=authority,
            expected_fencing_token=fencing_token,
            previous_manifest=previous_bytes,
            previous_digest=parent_digest,
            now=now,
        )
        manifest_objects = list(objects)
        manifest_shards = list(shards)
    else:
        raise ReleaseError("approval_changed_during_signing")
    pointer_raw = _pointer_bytes(
        generation=generation,
        manifest_digest=manifest_digest,
        manifest_path=manifest_path,
        bundle_digest=sha256_hex(manifest_bundle),
        bundle_path=manifest_bundle_path,
        issued_at=issued_at,
        expires_at=expires_at,
        authority=authority,
    )
    prepared_at = utcnow()
    marker_key = f"withdrawal:{repo}:{sha}"
    previous_marker_raw = state.get_meta(marker_key)
    if previous_marker_raw:
        try:
            previous_marker = json.loads(previous_marker_raw)
        except (TypeError, ValueError):
            previous_marker = None
        if (
            not isinstance(previous_marker, dict)
            or (
                not isinstance(previous_marker.get("settled_at"), str)
                and previous_marker.get("cas_indeterminate") is not True
            )
        ):
            raise ReleaseError("pointer_cas_failed")
    prepared_marker_raw = json.dumps(
        {
            "prepared_at": prepared_at,
            "reason": reason,
            "manifest_digest": manifest_digest,
        },
        sort_keys=True,
    )
    if not state.compare_and_set_meta(
        marker_key, previous_marker_raw, prepared_marker_raw
    ):
        raise ReleaseError("pointer_cas_failed")
    our_pointer_digest = sha256_hex(pointer_raw)
    try:
        cas_ok = origin.atomic_pointer(pointer_raw, expected_previous_digest)
    except Exception:
        current_pointer_digest = None
        pointer_read = False
        for _read_attempt in range(3):
            try:
                current_pointer_raw = origin.pointer()
                current_pointer_digest = (
                    sha256_hex(current_pointer_raw)
                    if current_pointer_raw is not None
                    else None
                )
                pointer_read = True
                break
            except Exception:
                current_pointer_digest = None
        if not pointer_read:
            current_pointer_raw = None
            try:
                current_pointer_raw = origin.get("manifest.json")
            except Exception:
                root = getattr(origin, "root", None)
                if root is not None:
                    try:
                        current_pointer_raw = (Path(root) / "manifest.json").read_bytes()
                    except OSError:
                        current_pointer_raw = None
            current_pointer_digest = (
                sha256_hex(current_pointer_raw)
                if current_pointer_raw is not None
                else None
            )
        if current_pointer_digest == our_pointer_digest:
            cas_ok = True
        elif current_pointer_digest == expected_previous_digest:
            state.compare_and_set_meta(
                marker_key, prepared_marker_raw, previous_marker_raw
            )
            raise
        else:
            try:
                prepared_doc = json.loads(prepared_marker_raw)
            except (TypeError, ValueError):
                prepared_doc = None
            if isinstance(prepared_doc, dict):
                prepared_doc["cas_indeterminate"] = True
                state.compare_and_set_meta(
                    marker_key,
                    prepared_marker_raw,
                    json.dumps(prepared_doc, sort_keys=True),
                )
            raise
    if not cas_ok:
        state.compare_and_set_meta(
            marker_key, prepared_marker_raw, previous_marker_raw
        )
        raise ReleaseError("pointer_cas_failed")
    settled_marker_raw = json.dumps(
        {
            "prepared_at": prepared_at,
            "settled_at": utcnow(),
            "reason": reason,
            "manifest_digest": manifest_digest,
        },
        sort_keys=True,
    )
    state.complete_withdrawal(
        repo,
        sha,
        reason,
        marker_key,
        prepared_marker_raw,
        settled_marker_raw,
    )
    receipt = ReleaseReceipt(
        release_id=manifest_digest,
        generation=generation,
        manifest_digest=manifest_digest,
        parent_digest=parent_digest,
        pointer_digest=sha256_hex(pointer_raw),
        objects=tuple(objects),
        issued_at=issued_at,
        expires_at=expires_at,
        authority=authority,
    ).to_dict()
    receipt["withdrawal"] = withdrawal
    origin.put(f"releases/{generation}/{manifest_digest}.json", _canonical(receipt))
    state.record_event(
        "withdrawal_published",
        {"repo": repo, "sha": sha, "reason": reason, "manifest_digest": manifest_digest},
        idempotency_key=f"withdrawal:{manifest_digest}",
    )
    return receipt
