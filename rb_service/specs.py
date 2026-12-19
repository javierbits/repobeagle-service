"""Scan specification fingerprints (v1 preserved, v2 canonical) and label checks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

V1_FIELDS = (
    "image",
    "ruleset",
    "toolchain",
    "profile",
    "policy",
    "selection",
    "platform",
    "args",
)
V2_REQUIRED = (
    "image",
    "ruleset",
    "profile",
    "policy",
    "selection",
    "platform",
    "args",
)


def canonical_json(doc: Any) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def fingerprint_v1(doc: dict[str, Any]) -> str:
    """Original full-document fingerprint.  Never reinterpret old fingerprints."""
    for key in V1_FIELDS:
        if key not in doc:
            raise ValueError(f"missing scan specification field {key}")
    return hashlib.sha256(canonical_json(doc).encode("utf-8")).hexdigest()


def infer_action(doc: dict[str, Any]) -> str | None:
    action = doc.get("action")
    if isinstance(action, str) and action:
        return action
    args = doc.get("args")
    if isinstance(args, list) and "--action" in args:
        index = args.index("--action")
        if index + 1 < len(args) and isinstance(args[index + 1], str):
            return args[index + 1]
    return None


def v2_canonical_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Build the versioned canonical document for spec fingerprint v2."""
    for key in V2_REQUIRED:
        if key not in doc:
            raise ValueError(f"missing scan specification field {key}")
    if not isinstance(doc["args"], list) or not all(isinstance(arg, str) for arg in doc["args"]):
        raise ValueError("scan specification args must be a list of strings")
    image = doc["image"]
    if not isinstance(image, str) or not image:
        raise ValueError("invalid scan image")
    network_policy = doc.get("network_policy") or doc.get("egress_policy")
    canonical: dict[str, Any] = {
        "domain": "repobeagle-scan-spec",
        "schema_version": 2,
        "image": image,
        "image_manifest": doc.get("image_manifest"),
        "platform": doc.get("platform"),
        "platform_digest": doc.get("platform_digest"),
        "scanner_build": doc.get("scanner_build", doc.get("toolchain")),
        "tool_versions": doc.get("tool_versions") or {},
        "ruleset": doc.get("ruleset"),
        "policy": doc.get("policy"),
        "selection": doc.get("selection"),
        "selected_files": doc.get("selected_files") or [],
        "byte_scope": doc.get("byte_scope") or {},
        "action": infer_action(doc),
        "profile": doc.get("profile"),
        "args": list(doc["args"]),
        "coverage": doc.get("coverage") or {},
        "intelligence": doc.get("intelligence") or {},
        "trust": doc.get("trust") or {},
        "network_policy": network_policy
        if network_policy is not None
        else {
            "mode": doc.get("network"),
            "proxy_required": bool(doc.get("proxy")),
        },
    }
    if network_policy is None:
        # Ephemeral proxy names are only excluded when an independently bound
        # effective policy is supplied.  Otherwise the raw proxy participates.
        canonical["proxy"] = doc.get("proxy")
    return canonical


def fingerprint_v2(doc: dict[str, Any]) -> str:
    canonical = v2_canonical_document(doc)
    payload = b"repobeagle-scan-spec:v2\n" + canonical_json(canonical).encode("utf-8")
    return "v2:" + hashlib.sha256(payload).hexdigest()


def fingerprint(doc: dict[str, Any]) -> str:
    """Compatibility helper: v1 unless the document explicitly opts into v2."""
    if doc.get("schema_version") == 2:
        return fingerprint_v2(doc)
    return fingerprint_v1(doc)


def spec_id(path: str | Path | None, *, version: int | None = None) -> str:
    if not path:
        return "legacy"
    doc = json.loads(Path(path).read_bytes())
    if version == 2:
        return fingerprint_v2(doc)
    if version == 1:
        return fingerprint_v1(doc)
    return fingerprint(doc)


def spec_schema_version(spec: str) -> int:
    return 2 if isinstance(spec, str) and spec.startswith("v2:") else 1


def validate_operator_labels(
    spec: dict[str, Any], meta: dict[str, Any], observed: dict[str, Any]
) -> None:
    """Validate claimed operator labels against what actually ran.

    Missing evidence is refused rather than trusting a label.
    """
    if not isinstance(observed, dict) or not observed:
        raise ValueError("missing observed toolchain evidence")
    for key in ("image", "platform", "scanner_version", "tools"):
        if key not in observed or observed[key] in (None, ""):
            raise ValueError(f"missing observed evidence: {key}")
    scanner_expected = spec.get("scanner_version")
    if scanner_expected in (None, ""):
        scanner_expected = spec.get("toolchain")
    checks = (
        ("image", spec.get("image"), observed.get("image")),
        ("platform", spec.get("platform"), observed.get("platform")),
        ("scanner_version", scanner_expected, observed.get("scanner_version")),
        ("ruleset", spec.get("ruleset"), meta.get("ruleset") or observed.get("ruleset")),
        ("profile", spec.get("profile"), meta.get("profile") or observed.get("profile")),
    )
    for label, expected, actual in checks:
        if expected in (None, ""):
            continue
        if actual != expected:
            raise ValueError(f"operator label mismatch: {label}")
    expected_args = spec.get("args")
    if expected_args is not None:
        actual_args = observed.get("args")
        if actual_args is None:
            raise ValueError("missing observed evidence: args")
        if list(actual_args) != list(expected_args):
            raise ValueError("operator label mismatch: args")
    expected_action = infer_action(spec)
    actual_action = meta.get("action") or observed.get("action")
    if expected_action and actual_action != expected_action:
        raise ValueError("operator label mismatch: action")
    expected_tools = spec.get("tool_versions")
    if isinstance(expected_tools, dict) and expected_tools:
        observed_tools = observed.get("tools")
        if not isinstance(observed_tools, dict):
            raise ValueError("missing observed evidence: tools")
        for name, version in expected_tools.items():
            entry = observed_tools.get(name)
            if entry is None:
                raise ValueError(f"missing observed tool: {name}")
            if isinstance(entry, dict):
                actual_version = entry.get("version")
                if version is not None and actual_version != version:
                    raise ValueError(f"tool version mismatch: {name}")
                if entry.get("ok") is not True:
                    raise ValueError(f"tool not successful: {name}")
            elif entry != version:
                raise ValueError(f"tool version mismatch: {name}")
