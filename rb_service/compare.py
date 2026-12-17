"""Deterministic manifest comparison and bounded dry-run comparison pass."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Iterable

from . import manifests
from .manifests import Manifest, ManifestEntry
from .providers import RepoRef, adapter_for
from .providers.base import (
    BUDGET_EXCEEDED,
    Budget,
    HttpTransport,
    RATE_LIMITED,
    VISIBILITY_PUBLIC,
)

COMPARE_SCHEMA = "manifest-compare"
COMPARE_SCHEMA_VERSION = 1
DRY_RUN_BATCH = 10
DRY_RUN_MAX_PAGES = 3
DRY_RUN_MAX_RESPONSE = 2 * 1024 * 1024
DRY_RUN_MAX_TOTAL = 10 * 1024 * 1024
DRY_RUN_DEADLINE = 60.0

CODE_EXTENSIONS = {
    ".py", ".pyc", ".pyo", ".pyw", ".so", ".dll", ".dylib", ".a", ".o",
    ".obj", ".exe", ".com", ".bat", ".cmd", ".ps1", ".sh", ".bash", ".zsh",
    ".fish", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".cu", ".cuh",
    ".cpp", ".cc", ".cxx", ".c", ".h", ".hh", ".hpp", ".rs", ".go", ".rb",
    ".pl", ".pm", ".php", ".lua", ".r", ".jl", ".scala", ".kt", ".java",
    ".class", ".jar", ".war", ".wasm", ".pt", ".pth", ".pkl", ".pickle",
    ".joblib", ".dill", ".ckpt", ".ipynb", ".zip", ".tar", ".tgz", ".tbz2",
    ".txz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".egg", ".iso",
    ".img",
}
CODE_NAMES = {
    "setup.cfg", "pyproject.toml", "tox.ini", "environment.yml",
    "environment.yaml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lockb", "makefile", "gnumakefile", "cmakelists.txt", "dockerfile",
    "containerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml",
    "compose.yaml", "build.sh", "install.sh", "setup.py", "constraints.txt",
}
WEIGHT_EXTENSIONS = {
    ".gguf", ".safetensors", ".onnx", ".h5", ".hdf5", ".pb", ".tflite",
    ".mlmodel", ".msgpack", ".npz", ".npy", ".bin", ".weights", ".model",
    ".pdparams", ".pdmodel", ".pdiparams", ".tensor", ".tfweights",
    ".caffemodel", ".ncnn", ".rknn", ".engine", ".trt",
}
DOC_NAMES = (
    "readme", "changelog", "changes", "license", "licence", "copying",
    "notice", "contributing", "authors", "security", "code_of_conduct",
    "history", "news",
)
DOC_EXTENSIONS = {".md", ".markdown", ".rst", ".adoc"}


def path_family(path: str, kind: str = "file") -> str:
    """Classify a path into weight, code/loader, docs or metadata."""
    if kind in ("symlink", "submodule"):
        return "code_or_loader"
    lower = path.casefold()
    base = lower.rsplit("/", 1)[-1]
    if base.endswith(".index.json") or base.endswith(".safetensors.index.json"):
        return "weight"
    if base.startswith("requirements") and base.endswith(".txt"):
        return "code_or_loader"
    if base.startswith("conda") and base.endswith((".yml", ".yaml")):
        return "code_or_loader"
    if lower.startswith(".github/workflows/"):
        return "code_or_loader"
    for suffix in sorted(CODE_EXTENSIONS, key=len, reverse=True):
        if base.endswith(suffix):
            return "code_or_loader"
    if base in CODE_NAMES or base.startswith("dockerfile") or base.startswith(
        "requirements"
    ):
        return "code_or_loader"
    for suffix in WEIGHT_EXTENSIONS:
        if base.endswith(suffix):
            return "weight"
    if lower.startswith(("docs/", "doc/")):
        return "docs"
    if any(base == name or base.startswith(name + ".") or base.startswith(name + "-")
           for name in DOC_NAMES):
        return "docs"
    for suffix in DOC_EXTENSIONS:
        if base.endswith(suffix):
            return "docs"
    if base.endswith(".txt"):
        return "docs"
    return "metadata"


def identity_key(entry: ManifestEntry) -> tuple[str, str] | None:
    if entry.lfs_sha256:
        return ("sha256", entry.lfs_sha256)
    if entry.digest_algorithm and entry.provider_digest:
        return (entry.digest_algorithm, entry.provider_digest)
    if entry.git_oid:
        return ("git", entry.git_oid)
    return None


def _identity_dict(entry: ManifestEntry) -> dict[str, Any]:
    key = identity_key(entry)
    return {
        "algorithm": key[0] if key else None,
        "digest": key[1] if key else None,
        "identity_quality": entry.identity_quality,
        "size": entry.size,
        "kind": entry.kind,
    }


def _entry_dict(entry: ManifestEntry, family: str) -> dict[str, Any]:
    return {
        "path": entry.path,
        "family": family,
        "kind": entry.kind,
        "size": entry.size,
        "git_oid": entry.git_oid,
        "lfs_sha256": entry.lfs_sha256,
        "provider_digest": entry.provider_digest,
        "digest_algorithm": entry.digest_algorithm,
        "identity_quality": entry.identity_quality,
    }


def _manifest_header(m: Manifest | None) -> dict[str, Any] | None:
    if m is None:
        return None
    return {
        "manifest_id": m.manifest_id,
        "sha": m.sha,
        "tree_digest": m.tree_digest,
        "complete": m.complete,
        "reason": m.reason,
        "visibility": m.visibility,
        "item_count": m.item_count,
        "byte_count": m.byte_count,
        "adapter_version": m.adapter_version,
    }


def _non_public(visibility: str, reason: str | None) -> bool:
    if visibility in ("private", "gated", "disabled"):
        return True
    return reason in (
        "inaccessible", "gated", "private", "disabled", "not_found", "withdrawn",
    )


def compare_manifests(
    old: Manifest | None, new: Manifest, *, force_push: bool | None = None
) -> dict[str, Any]:
    """Compare two manifests for one stable repository."""
    if old is not None and old.repo_id != new.repo_id:
        raise ValueError("cannot compare manifests from different repositories")
    ref = RepoRef.from_key(new.repo_id)
    flags: set[str] = set()
    reasons: set[str] = set()
    changes: dict[str, list[dict[str, Any]]] = {
        "added": [],
        "removed": [],
        "renamed": [],
        "changed": [],
    }
    unchanged = 0
    classification: str
    reuse_scope = "none"
    requires_scan = False
    hold_publication = False

    # Surface gaps first: an incomplete current tree cannot prove removals.
    if new.visibility != VISIBILITY_PUBLIC and new.visibility != "unknown":
        classification = "unavailable"
        flags.add("incomplete")
        reasons.add(new.reason or new.visibility)
        hold_publication = True
    elif not new.complete:
        classification = "unavailable" if _non_public(new.visibility, new.reason) else "unknown"
        flags.add("incomplete")
        reasons.add(new.reason or "incomplete")
        hold_publication = True
    elif old is not None and not old.complete:
        classification = "unknown"
        flags.add("incomplete")
        reasons.add("previous manifest incomplete")
        hold_publication = True
    elif old is None:
        classification = "baseline"
        flags.add("baseline")
        requires_scan = True
    else:
        old_items = {e.path: e for e in old.entries}
        new_items = {e.path: e for e in new.entries}
        old_paths = sorted(old_items, key=lambda p: p.encode("utf-8"))
        new_paths = sorted(new_items, key=lambda p: p.encode("utf-8"))
        added: list[ManifestEntry] = []
        removed: list[ManifestEntry] = []
        changed: list[tuple[ManifestEntry, ManifestEntry, bool]] = []
        i = j = 0
        while i < len(old_paths) or j < len(new_paths):
            if j >= len(new_paths) or (
                i < len(old_paths)
                and old_paths[i].encode("utf-8") < new_paths[j].encode("utf-8")
            ):
                removed.append(old_items[old_paths[i]])
                i += 1
            elif i >= len(old_paths) or (
                new_paths[j].encode("utf-8") < old_paths[i].encode("utf-8")
            ):
                added.append(new_items[new_paths[j]])
                j += 1
            else:
                a = old_items[old_paths[i]]
                b = new_items[new_paths[j]]
                i += 1
                j += 1
                ka, kb = identity_key(a), identity_key(b)
                if ka is None or kb is None:
                    flags.add("unknown_identity")
                    changed.append((a, b, True))
                    continue
                if a.kind != b.kind:
                    changed.append((a, b, False))
                    continue
                if ka[0] != kb[0]:
                    flags.add("identity_mismatch")
                    changed.append((a, b, True))
                    continue
                if ka[1] != kb[1]:
                    changed.append((a, b, False))
                    continue
                if (
                    a.size is not None
                    and b.size is not None
                    and a.size != b.size
                ):
                    flags.add("size_mismatch")
                    flags.add("identity_mismatch")
                    changed.append((a, b, True))
                    continue
                unchanged += 1

        # Rename detection is limited to unambiguous one-to-one identity pairs.
        added_by_key: dict[tuple[str, str], list[ManifestEntry]] = {}
        removed_by_key: dict[tuple[str, str], list[ManifestEntry]] = {}
        for e in added:
            key = identity_key(e)
            if key:
                added_by_key.setdefault(key, []).append(e)
        for e in removed:
            key = identity_key(e)
            if key:
                removed_by_key.setdefault(key, []).append(e)
        renamed_old: set[str] = set()
        renamed_new: set[str] = set()
        renamed: list[tuple[ManifestEntry, ManifestEntry]] = []
        for key, adds in added_by_key.items():
            rems = removed_by_key.get(key, [])
            if len(adds) == 1 and len(rems) == 1 and adds[0].kind == rems[0].kind:
                renamed.append((rems[0], adds[0]))
                renamed_old.add(rems[0].path)
                renamed_new.add(adds[0].path)
        for key, adds in added_by_key.items():
            if len(adds) > 1 or len(removed_by_key.get(key, [])) > 1:
                flags.add("ambiguous_rename")
        added = [e for e in added if e.path not in renamed_new]
        removed = [e for e in removed if e.path not in renamed_old]

        weight_added = weight_removed = weight_replaced = weight_renamed = False
        shard_changed = False
        for e in added:
            family = path_family(e.path, e.kind)
            changes["added"].append(_entry_dict(e, family))
            if identity_key(e) is None:
                flags.add("unknown_identity")
            if family == "weight":
                flags.add("weight_added")
                weight_added = True
                shard_changed = True
            elif family == "code_or_loader":
                flags.add("code_or_loader_changed")
            elif family == "metadata":
                flags.add("metadata_changed")
            else:
                flags.add("docs_changed")
        for e in removed:
            family = path_family(e.path, e.kind)
            changes["removed"].append(_entry_dict(e, family))
            if identity_key(e) is None:
                flags.add("unknown_identity")
            if family == "weight":
                flags.add("weight_removed")
                weight_removed = True
                shard_changed = True
            elif family == "code_or_loader":
                flags.add("code_or_loader_changed")
            elif family == "metadata":
                flags.add("metadata_changed")
            else:
                flags.add("docs_changed")
        for old_e, new_e in renamed:
            old_family = path_family(old_e.path, old_e.kind)
            new_family = path_family(new_e.path, new_e.kind)
            changes["renamed"].append(
                {
                    "from": old_e.path,
                    "to": new_e.path,
                    "from_family": old_family,
                    "to_family": new_family,
                    "identity": _identity_dict(new_e),
                }
            )
            families = {old_family, new_family}
            if "weight" in families:
                flags.add("weight_renamed")
                weight_renamed = True
                shard_changed = True
            if "code_or_loader" in families:
                flags.add("code_or_loader_changed")
            if "metadata" in families:
                flags.add("metadata_changed")
            if families == {"docs"}:
                flags.add("docs_changed")
        for old_e, new_e, ambiguous in changed:
            old_family = path_family(old_e.path, old_e.kind)
            new_family = path_family(new_e.path, new_e.kind)
            families = {old_family, new_family}
            changes["changed"].append(
                {
                    "path": new_e.path,
                    "family": new_family,
                    "old_family": old_family,
                    "ambiguous": ambiguous,
                    "old": _identity_dict(old_e),
                    "new": _identity_dict(new_e),
                }
            )
            if "weight" in families:
                flags.add("weight_replaced")
                weight_replaced = True
                if new_e.path.casefold().endswith(".index.json"):
                    shard_changed = True
            if "code_or_loader" in families:
                flags.add("code_or_loader_changed")
            if "metadata" in families:
                flags.add("metadata_changed")
            if "docs" in families:
                flags.add("docs_changed")
        if shard_changed:
            flags.add("shard_membership_changed")

        if old.sha != new.sha:
            flags.add("revision_changed")
        if force_push:
            flags.add("force_push")
        if flags & {"identity_mismatch", "unknown_identity"}:
            classification = "unknown"
            reasons.add(
                "identity_mismatch"
                if "identity_mismatch" in flags
                else "unknown_identity"
            )
            hold_publication = True
        elif "code_or_loader_changed" in flags:
            classification = "code_or_loader_change"
            requires_scan = True
        elif flags & {
            "weight_added",
            "weight_removed",
            "weight_replaced",
            "weight_renamed",
            "shard_membership_changed",
        }:
            classification = "weight_change"
            requires_scan = True
        elif "metadata_changed" in flags:
            classification = "metadata_change"
            requires_scan = True
        elif "docs_changed" in flags:
            classification = "docs_only"
            # Documentation can carry prompt injection or risky commands; a
            # fresh revision-bound scan is still required.
            requires_scan = True
        else:
            classification = "content_equivalent"
            reuse_scope = "content_only"
            if old.sha == new.sha:
                reasons.add("same_revision")
            else:
                reasons.add("same_content_identities")

    if classification in ("unknown", "unavailable"):
        hold_publication = True
    policy = {
        "requires_scan": requires_scan,
        "requires_new_revision_binding": classification != "unavailable",
        "reuse_scope": reuse_scope,
        "hold_publication": hold_publication,
        "never_copy_previous_verdict": True,
    }
    return {
        "schema": COMPARE_SCHEMA,
        "schema_version": COMPARE_SCHEMA_VERSION,
        "repo": ref.to_dict(),
        "from": _manifest_header(old),
        "to": _manifest_header(new),
        "classification": classification,
        "flags": sorted(flags),
        "reason_codes": sorted(reasons),
        "counts": {
            "added": len(changes["added"]),
            "removed": len(changes["removed"]),
            "renamed": len(changes["renamed"]),
            "changed": len(changes["changed"]),
            "unchanged": unchanged,
        },
        "changes": changes,
        "policy": policy,
    }


def compare_stored(conn: sqlite3.Connection, repo_id: str) -> dict[str, Any] | None:
    """Compare the latest complete manifests stored for a repository."""
    latest_any = manifests.latest_any(conn, repo_id)
    if latest_any is None:
        return None
    complete = manifests.latest_complete(conn, repo_id, limit=2)
    if latest_any.complete:
        old = (
            complete[1]
            if len(complete) >= 2 and complete[0].manifest_id == latest_any.manifest_id
            else complete[0]
            if complete and complete[0].manifest_id != latest_any.manifest_id
            else None
        )
        return compare_manifests(old, latest_any)
    old = complete[0] if complete else None
    return compare_manifests(old, latest_any)


def _markdown(doc: dict[str, Any]) -> str:
    if "results" in doc:
        lines = [
            "# Manifest comparison dry run",
            "",
            "Zero scan jobs enqueued. No weight bodies fetched.",
            "",
            "| Repository | Classification | Error | Bytes | Latency ms |",
            "| --- | --- | --- | ---: | ---: |",
        ]
        for r in doc["results"]:
            lines.append(
                f"| {r['repo']} | {r.get('classification') or r.get('status')} | "
                f"{r.get('error_class') or ''} | {r.get('bytes_fetched', 0)} | "
                f"{r.get('latency_ms', 0)} |"
            )
        lines.extend(["", "## Aggregate", ""])
        for key in (
            "candidates",
            "processed",
            "deferred",
            "bytes_fetched",
            "jobs_enqueued",
            "latency_ms",
        ):
            lines.append(f"- {key}: {doc.get(key)}")
        lines.append(f"- classifications: {json.dumps(doc['classifications'], sort_keys=True)}")
        lines.append(f"- errors: {json.dumps(doc['errors'], sort_keys=True)}")
        return "\n".join(lines) + "\n"
    return (
        f"# Manifest comparison\n\n"
        f"- Repository: {doc['repo']['canonical_key']}\n"
        f"- Classification: **{doc['classification']}**\n"
        f"- Flags: {', '.join(doc['flags']) or 'none'}\n"
        f"- Counts: {json.dumps(doc['counts'], sort_keys=True)}\n"
        f"- Policy: {json.dumps(doc['policy'], sort_keys=True)}\n"
    )


def dry_run(
    candidates: Iterable[str],
    db_path: str | Path,
    *,
    transport: HttpTransport | None = None,
    adapters: dict[str, Any] | None = None,
    batch_limit: int = DRY_RUN_BATCH,
    clock=time.monotonic,
) -> dict[str, Any]:
    """Bounded manifest comparison pass.  Never touches the scan queue."""
    keys: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        text = str(raw).split("#", 1)[0].strip()
        if not text:
            continue
        ref = RepoRef.from_key(text)
        if ref.canonical_key in seen:
            continue
        seen.add(ref.canonical_key)
        keys.append(ref.canonical_key)
    selected = keys[: max(0, int(batch_limit))]
    deferred = keys[len(selected):]
    conn = sqlite3.connect(str(db_path))
    try:
        manifests.init_schema(conn)
        started = clock()
        pass_budget = Budget(
            max_pages=10_000,
            max_response_bytes=DRY_RUN_MAX_RESPONSE,
            max_total_bytes=DRY_RUN_MAX_TOTAL,
            deadline_seconds=DRY_RUN_DEADLINE,
            max_requests=10_000,
            started=started,
            clock=clock,
        )
        results: list[dict[str, Any]] = []
        classifications: dict[str, int] = {}
        errors: dict[str, int] = {}
        cooldowns: dict[str, float] = {}
        for key in selected:
            ref = RepoRef.from_key(key)
            remaining = pass_budget.remaining_seconds()
            remaining_bytes = pass_budget.max_total_bytes - pass_budget.bytes_used
            if remaining <= 0 or remaining_bytes <= 0:
                deferred.append(key)
                continue
            if cooldowns.get(ref.provider, 0) > clock():
                results.append(
                    {
                        "repo": key,
                        "status": "deferred",
                        "error_class": "provider_cooldown",
                        "bytes_fetched": 0,
                        "latency_ms": 0,
                    }
                )
                errors["provider_cooldown"] = errors.get("provider_cooldown", 0) + 1
                continue
            adapter = (adapters or {}).get(ref.provider) or adapter_for(ref, transport)
            budget = Budget(
                max_pages=DRY_RUN_MAX_PAGES,
                max_response_bytes=DRY_RUN_MAX_RESPONSE,
                max_total_bytes=max(0, remaining_bytes),
                deadline_seconds=remaining,
                max_requests=16,
                started=started,
                clock=clock,
            )
            candidate_started = clock()
            entry: dict[str, Any] = {
                "repo": key,
                "bytes_fetched": 0,
                "latency_ms": 0,
            }
            try:
                head = adapter.resolve_head(ref, budget)
                if head.error_class or not head.sha:
                    error_class = head.error_class or "invalid"
                    entry.update(
                        status="error",
                        error_class=error_class,
                        visibility=head.visibility,
                    )
                    errors[error_class] = errors.get(error_class, 0) + 1
                    if head.error_class == RATE_LIMITED:
                        cooldowns[ref.provider] = (
                            head.retry_after or clock() + 60.0
                        )
                else:
                    prior = manifests.latest_complete(conn, key, limit=1)
                    result = manifests.fetch_manifest(adapter, ref, head.sha, budget)
                    stored = manifests.store_result(
                        conn,
                        result,
                        adapter_version=adapter.adapter_version,
                    )
                    old = prior[0] if prior else None
                    doc = compare_manifests(old, stored)
                    entry.update(
                        status="ok",
                        classification=doc["classification"],
                        manifest_id=stored.manifest_id,
                        complete=stored.complete,
                        changes=doc["counts"],
                        flags=doc["flags"],
                        policy=doc["policy"],
                    )
                    classifications[doc["classification"]] = (
                        classifications.get(doc["classification"], 0) + 1
                    )
                    if result.error_class:
                        errors[result.error_class] = errors.get(result.error_class, 0) + 1
            except Exception as exc:  # noqa: BLE001 - isolate one candidate
                error_class = getattr(exc, "error_class", None) or type(exc).__name__
                entry.update(status="error", error_class=error_class)
                errors[error_class] = errors.get(error_class, 0) + 1
            finally:
                entry["bytes_fetched"] = budget.bytes_used
                pass_budget.bytes_used += budget.bytes_used
                entry["latency_ms"] = round((clock() - candidate_started) * 1000, 2)
                results.append(entry)
        elapsed = clock() - started
        return {
            "schema": "manifest-dry-run",
            "schema_version": 1,
            "candidates": len(keys),
            "processed": len(results),
            "deferred": len(deferred),
            "deferred_repos": deferred[:100],
            "bytes_fetched": pass_budget.bytes_used,
            "latency_ms": round(elapsed * 1000, 2),
            "jobs_enqueued": 0,
            "classifications": classifications,
            "errors": errors,
            "results": results,
        }
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--repo", help="compare the two latest complete manifests")
    parser.add_argument(
        "--candidates",
        type=Path,
        help="bounded dry-run over a candidate list (never enqueues jobs)",
    )
    parser.add_argument("--limit", type=int, default=DRY_RUN_BATCH)
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args(argv)
    if bool(args.repo) == bool(args.candidates):
        parser.error("pass exactly one of --repo or --candidates")
    if args.repo:
        conn = sqlite3.connect(str(args.db))
        try:
            doc = compare_stored(conn, RepoRef.from_key(args.repo).canonical_key)
        finally:
            conn.close()
        if doc is None:
            print("no manifest found for repository", file=sys.stderr)
            return 1
    else:
        lines = args.candidates.read_text(encoding="utf-8").splitlines()
        doc = dry_run(lines, args.db, batch_limit=args.limit)
    if args.format == "markdown":
        print(_markdown(doc), end="")
    else:
        print(json.dumps(doc, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
