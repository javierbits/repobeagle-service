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
    if now > expires:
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
        previous_generation = previous.get("generation")
        if not isinstance(previous_generation, int):
            raise ReleaseError("invalid_previous_manifest")
        prev_digest = previous_digest or sha256_hex(previous_manifest)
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


def _load_pointer(origin: Any, verifier: Any, *, authority: str) -> tuple[dict[str, Any] | None, bytes | None, bytes | None]:
    pointer_raw = origin.pointer()
    if pointer_raw is None:
        return None, None, None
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
    return pointer, manifest_bytes, bundle_bytes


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
    approval = state.valid_approval(
        repo,
        sha,
        raw_digest,
        public_digest,
        attempt_id=entry.get("attempt_id"),
        action=entry["action"],
        spec_hash=entry["spec_hash"],
        release_policy=entry["release_policy"],
        head_generation=int(entry["head_generation"]),
        scope=entry["scope"],
        coverage=entry["coverage"],
    )
    if approval is None:
        raise ReleaseError("missing_or_stale_approval")
    if approval.get("decision") != "approved":
        raise ReleaseError("approval_not_approved")
    for field in (*required, "head_generation"):
        expected = int(entry[field]) if field == "head_generation" else entry[field]
        if approval.get(field) != expected:
            raise ReleaseError("approval_binding_mismatch")
    if approval.get("raw_digest") != raw_digest:
        raise ReleaseError("approval_raw_digest_mismatch")
    if approval.get("disclosure_digest") != public_digest:
        raise ReleaseError("approval_disclosure_digest_mismatch")
    return approval


def _carried_object_valid(state: State, obj: dict[str, Any]) -> bool:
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
    return (
        state.valid_approval(
            repo,
            sha,
            obj.get("report_digest") or "",
            obj.get("disclosure_digest"),
            action=action,
            spec_hash=obj.get("spec_hash"),
            release_policy=obj.get("release_policy"),
            head_generation=obj.get("head_generation"),
        )
        is not None
    )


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
    pointer, previous_bytes, _ = _load_pointer(origin, verifier, authority=authority)
    if origin.pointer_digest() != expected_previous_digest:
        raise ReleaseError("stale_pointer")
    previous_doc = json.loads(previous_bytes.decode("utf-8")) if previous_bytes else None
    generation = (previous_doc["generation"] + 1) if previous_doc else 1
    parent_digest = sha256_hex(previous_bytes) if previous_bytes else None
    if recovery is not None and previous_doc is None:
        raise ReleaseError("recovery_without_previous")
    objects: dict[tuple[str, str, str], dict[str, Any]] = {}
    previous_withdrawals: list[dict[str, Any]] = []
    if previous_doc:
        for obj in previous_doc.get("objects", []):
            if not isinstance(obj, dict) or not _carried_object_valid(state, obj):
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
        shards=shards or [],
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
            _approval_matches(
                state, entry, record["report_digest"], record["disclosure_digest"]
            )
        final_objects = [obj for obj in object_list if _carried_object_valid(state, obj)]
        if len(final_objects) == len(object_list):
            break
        object_list = final_objects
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
            shards=shards or [],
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
    pointer, previous_bytes, _ = _load_pointer(origin, verifier, authority=authority)
    if previous_bytes is None:
        raise ReleaseError("no_previous_release")
    if origin.pointer_digest() != expected_previous_digest:
        raise ReleaseError("stale_pointer")
    previous_doc = json.loads(previous_bytes.decode("utf-8"))
    generation = previous_doc["generation"] + 1
    parent_digest = sha256_hex(previous_bytes)
    objects = [
        obj
        for obj in previous_doc.get("objects", [])
        if isinstance(obj, dict)
        and not (obj.get("repo") == repo and obj.get("sha") == sha)
        and _carried_object_valid(state, obj)
    ]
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
        shards=previous_doc.get("shards", []),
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
    for _attempt in range(4):
        final_objects = [obj for obj in objects if _carried_object_valid(state, obj)]
        if len(final_objects) == len(objects):
            break
        objects = final_objects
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
            shards=previous_doc.get("shards", []),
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
    state.revoke_approvals(repo, sha, f"withdrawn:{reason}")
    state.invalidate_assessments(repo, f"withdrawn:{reason}")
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
