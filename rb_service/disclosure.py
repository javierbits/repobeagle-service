"""Versioned public allowlist projection, sensitive-field scan and provenance."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .sources import HOSTS, identity, revision, source
from .worker import coverage_summary

DISCLOSURE_SCHEMA_VERSION = 1
PUBLIC_SCHEMA = "public-assessment"
MAX_TEXT = 2000
MAX_FINDINGS = 500

FORBIDDEN_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "cookie",
    "session",
    "credential",
    "credentials",
}
CREDENTIAL_KEY = (
    r"(?:[A-Za-z0-9]+[_.-])*"
    r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|authorization)(?:[_-][A-Za-z0-9]+)*"
)
SECRET_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}", re.IGNORECASE),
    re.compile(
        r'(?i)(?P<q>["\']?)(?<![A-Za-z0-9_])(?P<key>'
        + CREDENTIAL_KEY
        + r')(?P=q)\s*:\s*(?:"[^"]*"|\'[^\']*\')'
    ),
    re.compile(r'(?i)(?<![A-Za-z0-9_])["\']?authorization["\']?\s*[:=]\s*[^\n,;}]+'),
    re.compile(
        r'(?i)(?P<q>["\']?)(?<![A-Za-z0-9_])(?P<key>'
        + CREDENTIAL_KEY
        + r')(?P=q)\s*[:=]\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;}\]]+)'
    ),
]
ABSOLUTE_PATH = re.compile(
    r"(?:file://[^\r\n]+|"
    r"(?<![A-Za-z0-9/<>&])/+(?:[^/\r\n]+/+)*[^/\r\n]+|"
    r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?:[^\\/\r\n\"<>|?*]+[\\/])*[^\r\n\"<>|?*]*|"
    r"\\\\[^\\\r\n\"<>|?*]+(?:\\[^\r\n\"<>|?*]+)+)",
    re.IGNORECASE,
)
HTTP_URL = re.compile(
    r"(?i)\bhttps?://(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)"
    r"(?::[0-9]+)?(?:[/?#][^\s\"'<>]*)?"
)
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SAFE_METADATA_VALUE = re.compile(r"[A-Za-z0-9_.:+-]{1,200}")
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PATHISH_PATTERN = re.compile(
    r"""[\\]|(?:^|[\s=:\[(\"'`])/{1,2}[^\s\"'`]+|"""
    r"""(?:^|[\s=(\"'`])(?:file|path|https?|ftp):|"""
    r"""(?:^|[\s=(\"'`])~/""",
    re.IGNORECASE,
)
ALLOWED_FINDING_FIELDS = (
    "rule",
    "id",
    "tool",
    "severity",
    "title",
    "file",
    "line",
    "message",
    "meaning",
    "snippet",
    "evidence",
    "remediation",
    "owner",
    "confidence",
    "category",
    "implications",
)
WEIGHT_METADATA_KEYS = {
    "architecture",
    "architectures",
    "model_type",
    "format",
    "quantization",
    "quantization_config",
    "vocab_size",
    "hidden_size",
    "intermediate_size",
    "num_layers",
    "num_hidden_layers",
    "num_attention_heads",
    "max_position_embeddings",
    "torch_dtype",
    "dtype",
    "parameters",
    "parameter_count",
    "context_length",
    "sliding_window",
}
LIMITATIONS = [
    "Static analysis can flag malicious code, sketchy serialization, hidden instructions and inconsistent metadata.",
    "It cannot establish that learned weights are free of poisoning.",
    "Downloading a file and loading or executing it are distinct risks; this evidence is scoped to the listed action.",
    "A scan is evidence, not proof of safety.",
]


def _canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse(raw: bytes | str | dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    if isinstance(raw, dict):
        return raw, _canonical(raw)
    data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid report JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError("report must be an object")
    return doc, data


def _walk(value: Any, path: str, issues: list[dict[str, str]]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            key_path = f"{path}.{key_text}" if path else key_text
            if key_text.casefold() in FORBIDDEN_KEYS:
                issues.append({"path": key_path, "kind": "sensitive_field"})
            _walk(item, key_path, issues)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk(item, f"{path}[{index}]", issues)
    elif isinstance(value, str):
        for pattern in SECRET_PATTERNS:
            if pattern.search(value):
                issues.append({"path": path, "kind": "secret_pattern"})
                break
    elif isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "ignore")
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                issues.append({"path": path, "kind": "secret_pattern"})
                break


def sensitive_field_scan(raw: bytes | str | dict[str, Any]) -> list[dict[str, str]]:
    """Return issue locations without echoing secret values."""
    doc, _ = _parse(raw)
    issues: list[dict[str, str]] = []
    _walk(doc, "$", issues)
    # De-duplicate stable locations/kinds.
    unique = {(i["path"], i["kind"]): i for i in issues}
    return [unique[k] for k in sorted(unique)]


def canonical(value: Any) -> bytes:
    return _canonical(value)


def sanitize_public_document(value: Any) -> Any:
    """Apply current text policy to a previously projected public document."""
    if isinstance(value, dict):
        return {key: sanitize_public_document(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_public_document(item) for item in value]
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return None


def sanitize_text(value: Any, *, max_length: int = MAX_TEXT) -> str | None:
    if value is None:
        return None
    if not isinstance(value, (str, int, float, bool)):
        return None
    text = CONTROL.sub(" ", str(value))
    urls: list[str] = []

    def protect_url(match: re.Match[str]) -> str:
        token = f"\ue000url{len(urls)}\ue001"
        urls.append(match.group(0))
        return token

    text = HTTP_URL.sub(protect_url, text)
    text = ABSOLUTE_PATH.sub("<path>", text)
    for index, url in enumerate(urls):
        text = text.replace(f"\ue000url{index}\ue001", url)
    text = EMAIL_PATTERN.sub("<email>", text)
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("<redacted>", text)
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text


def coverage_token(value: Any) -> str | None:
    """Allow only simple, non-secret check/tool identifiers in projected coverage."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", text):
        return None
    if EMAIL_PATTERN.search(text) or any(pattern.search(text) for pattern in SECRET_PATTERNS):
        return None
    return text


def _sanitize_finding(finding: Any) -> dict[str, Any]:
    if not isinstance(finding, dict):
        return {}
    out: dict[str, Any] = {}
    for key in ALLOWED_FINDING_FIELDS:
        if key not in finding:
            continue
        value = finding[key]
        if key == "line":
            if isinstance(value, bool):
                continue
            try:
                line = int(value)
            except (TypeError, ValueError):
                continue
            if 0 <= line <= 2**31:
                out["line"] = line
        else:
            text = sanitize_text(value)
            if text is not None:
                out[key] = text
    return out


def weight_summary(doc: dict[str, Any]) -> dict[str, Any]:
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    weight = meta.get("weight") if isinstance(meta.get("weight"), dict) else {}

    def scalar(value: Any) -> str | None:
        if not isinstance(value, (str, int, float, bool)):
            return None
        text = sanitize_text(value)
        if text is None:
            return None
        if (
            EMAIL_PATTERN.search(text)
            or "\\" in text
            or "~" in text
            or ("/" in text and not re.fullmatch(r"\d+/\d+", text))
            or re.search(r"(?<![A-Za-z0-9_])(?:file|path|https?|ftp):", text, re.I)
            or re.search(r"(?<![A-Za-z0-9_])[A-Za-z]:", text)
        ):
            return None
        return text

    def safe_metadata_scalar(value: Any) -> str | None:
        if isinstance(value, bool):
            return sanitize_text(value)
        if isinstance(value, (int, float)):
            return sanitize_text(value)
        if isinstance(value, str) and SAFE_METADATA_VALUE.fullmatch(value.strip()):
            return sanitize_text(value.strip())
        return None

    def metadata(value: Any) -> str | None:
        if isinstance(value, str):
            text = value.strip()
            if text.startswith(("{", "[")):
                try:
                    parsed = json.loads(text)
                except ValueError:
                    return None
                return metadata(parsed)
            out: dict[str, str] = {}
            for part in re.split(r"[\s,;]+", text):
                if not part:
                    continue
                key, sep, item = part.partition("=")
                if not sep or key not in WEIGHT_METADATA_KEYS:
                    continue
                clean = safe_metadata_scalar(item)
                if clean is not None:
                    out[key] = clean
            return (
                ", ".join(f"{key}={value}" for key, value in sorted(out.items())) if out else None
            )
        if isinstance(value, dict):
            out = {}
            for key in sorted(value):
                if key not in WEIGHT_METADATA_KEYS:
                    continue
                clean = safe_metadata_scalar(value[key])
                if clean is not None:
                    out[str(key)] = clean
            return json.dumps(out, sort_keys=True, separators=(",", ":")) if out else None
        return None

    def pick(*keys: str, allow_metadata: bool = False) -> str | None:
        for source in (weight, meta):
            for key in keys:
                if key not in source:
                    continue
                value = source[key]
                text = metadata(value) if allow_metadata else scalar(value)
                if text is not None:
                    return text
        return None

    return {
        "format": pick("format", "model_format", "file_format"),
        "size": pick("size", "total_size"),
        "bytes_inspected": pick("bytes_inspected", "inspected_bytes"),
        "parsed_metadata": pick("parsed_metadata", "metadata", allow_metadata=True),
        "shard_completeness": pick("shard_completeness", "shards", "shard_complete"),
        "loader_risk": pick("loader_risk", "loader"),
        "template_risk": pick("template_risk", "template"),
        "unsupported": pick("unsupported", "unsupported_portions"),
    }


def project_report(
    raw: bytes | str | dict[str, Any], *, raw_bytes: bytes | None = None
) -> dict[str, Any]:
    """Project a raw report to the versioned public allowlist."""
    doc, parsed_bytes = _parse(raw)
    raw_bytes = raw_bytes if raw_bytes is not None else parsed_bytes
    meta = doc.get("meta")
    if not isinstance(meta, dict):
        raise ValueError("missing report metadata")
    target = meta.get("target")
    if not isinstance(target, str):
        raise ValueError("missing report target")
    repo = source(target)
    host, owner, name = identity(repo)
    commit = meta.get("commit")
    if not isinstance(commit, str):
        raise ValueError("missing report commit")
    revision(commit)
    for revision_field in ("scanned_sha", "ref", "resolved_revision"):
        value = meta.get(revision_field)
        if value is not None and value != commit:
            raise ValueError("conflicting report revision")
    artifact = meta.get("artifact_digest")
    if artifact is not None and artifact != "git-sha1:" + commit:
        raise ValueError("conflicting report artifact")
    decision = doc.get("decision") if isinstance(doc.get("decision"), dict) else {}
    actions = {
        value
        for value in (doc.get("action"), decision.get("action"), meta.get("action"))
        if isinstance(value, str) and value
    }
    if len(actions) > 1:
        raise ValueError("conflicting report action")
    outcomes = {
        value
        for value in (decision.get("outcome"), meta.get("outcome"))
        if isinstance(value, str) and value
    }
    if len(outcomes) > 1:
        raise ValueError("conflicting report outcome")
    safety = meta.get("safety") if isinstance(meta.get("safety"), dict) else {}
    safety_identity = safety.get("identity") if isinstance(safety.get("identity"), dict) else {}
    if safety_identity.get("commit") not in (None, commit) or safety_identity.get("target") not in (
        None,
        target,
    ):
        raise ValueError("conflicting safety identity")
    safety_request = safety.get("request") if isinstance(safety.get("request"), dict) else {}
    if actions and safety_request.get("action") not in (None, next(iter(actions))):
        raise ValueError("conflicting report action")
    safety_decisions = safety.get("decisions") if isinstance(safety.get("decisions"), dict) else {}
    expected_subject = "git-sha1:" + commit
    outer_missing = decision.get("missing_checks")
    if "missing_checks" in decision and not isinstance(outer_missing, list):
        raise ValueError("unsafe coverage metadata")
    merged_missing = list(outer_missing) if isinstance(outer_missing, list) else []
    outer_required = decision.get("required_checks")
    if "required_checks" in decision and not isinstance(outer_required, list):
        raise ValueError("unsafe coverage metadata")
    merged_required = list(outer_required) if isinstance(outer_required, list) else []
    meta_required = meta.get("required_checks")
    if isinstance(meta_required, list):
        for item in meta_required:
            if isinstance(item, str) and coverage_token(item) is None:
                raise ValueError("unsafe coverage metadata")
    meta_tools = meta.get("tools")
    if isinstance(meta_tools, dict):
        for tool_name in meta_tools:
            if not isinstance(tool_name, str) or coverage_token(tool_name) is None:
                raise ValueError("unsafe coverage metadata")
    safety_required_present = False
    selected_action = next(iter(actions)) if len(actions) == 1 else None
    for decision_action, safety_decision in safety_decisions.items():
        if not isinstance(safety_decision, dict):
            continue
        if selected_action is not None and decision_action != selected_action:
            continue
        if safety_decision.get("action") not in (None, decision_action):
            raise ValueError("conflicting safety decision")
        if outcomes and safety_decision.get("outcome") not in (
            None,
            next(iter(outcomes)),
        ):
            raise ValueError("conflicting safety decision")
        if safety_decision.get("subject_digest") not in (None, expected_subject):
            raise ValueError("conflicting safety decision")
        if "missing_checks" in safety_decision:
            safety_missing = safety_decision.get("missing_checks")
            if not isinstance(safety_missing, list) or not all(
                isinstance(item, str) for item in safety_missing
            ):
                raise ValueError("conflicting safety decision")
            if isinstance(outer_missing, list) and safety_missing != outer_missing:
                raise ValueError("conflicting safety decision")
            if outcomes and next(iter(outcomes)) == "ALLOW" and safety_missing:
                raise ValueError("conflicting safety decision")
            merged_missing.extend(safety_missing)
        if "required_checks" in safety_decision:
            safety_required = safety_decision.get("required_checks")
            if not isinstance(safety_required, list) or not all(
                isinstance(item, str) for item in safety_required
            ):
                raise ValueError("conflicting safety decision")
            safety_required_present = True
            merged_required.extend(safety_required)
        risk_value = safety_decision.get("risk")
        if risk_value is not None and risk_value != (doc.get("risk") or doc.get("verdict")):
            raise ValueError("conflicting safety decision")
    clean_missing: list[str] = []
    for item in merged_missing:
        clean = coverage_token(item)
        if clean is None:
            raise ValueError("unsafe coverage metadata")
        clean_missing.append(clean)
    clean_required: list[str] = []
    for item in merged_required:
        clean = coverage_token(item)
        if clean is None:
            raise ValueError("unsafe coverage metadata")
        clean_required.append(clean)
    if (
        safety_required_present
        and outer_required is not None
        and not isinstance(outer_required, list)
    ):
        raise ValueError("conflicting safety decision")
    effective_decision = dict(decision)
    if merged_missing or safety_required_present:
        effective_decision["missing_checks"] = sorted(set(clean_missing))
    if safety_required_present or isinstance(outer_required, list):
        effective_decision["required_checks"] = sorted(set(clean_required))
    coverage = coverage_summary(meta, effective_decision)
    findings = doc.get("findings")
    public_findings = []
    if isinstance(findings, list):
        for item in findings[:MAX_FINDINGS]:
            clean = _sanitize_finding(item)
            if clean:
                public_findings.append(clean)
    counts = {}
    if isinstance(doc.get("counts"), dict):
        for key, value in sorted(doc["counts"].items()):
            if isinstance(value, bool) or not isinstance(value, int):
                continue
            if isinstance(key, str) and re.fullmatch(r"[a-z_]{1,32}", key):
                counts[key] = value
    action = next(iter(actions)) if actions else None
    outcome = next(iter(outcomes)) if outcomes else None
    risk = doc.get("risk") or doc.get("verdict")
    return {
        "schema": PUBLIC_SCHEMA,
        "schema_version": 1,
        "provenance": {
            "derivative_of_raw_digest": _digest(raw_bytes),
            "disclosure_schema_version": DISCLOSURE_SCHEMA_VERSION,
            "redacted": True,
            "source": "repobeagle-service",
        },
        "provider": HOSTS[host],
        "host": host,
        "repository": repo,
        "observed": {
            "sha": meta.get("commit"),
            "at": meta.get("scanned_at"),
        },
        "action": sanitize_text(action),
        "outcome": sanitize_text(outcome),
        "risk": sanitize_text(risk),
        "verdict": sanitize_text(doc.get("verdict")),
        "counts": counts,
        "findings": public_findings,
        "coverage": {
            "tool_states": coverage["tool_states"],
            "missing_tools": coverage["missing_tools"],
            "missing_checks": coverage["missing_checks"],
            "required_checks": coverage["required_checks"],
            "required_missing": coverage["required_missing"],
            "report_complete": coverage["report_complete"],
            "public_allow_eligible": coverage["public_allow_eligible"],
        },
        "spec": {
            "ruleset": sanitize_text(meta.get("ruleset")),
            "ruleset_version": sanitize_text(meta.get("ruleset_version")),
            "profile": sanitize_text(meta.get("profile")),
            "scanner_version": sanitize_text(
                doc.get("version") or meta.get("scanner_version") or meta.get("version")
            ),
            "schema_version": sanitize_text(doc.get("schema_version")),
        },
        "weight": weight_summary(doc),
        "limitations": LIMITATIONS,
    }


def disclosure_check(raw: bytes | str | dict[str, Any]) -> dict[str, Any]:
    """Scan raw bytes, build the exact public derivative and its digest."""
    doc, raw_bytes = _parse(raw)
    issues = sensitive_field_scan(doc)
    public_doc = project_report(doc, raw_bytes=raw_bytes)
    public_bytes = _canonical(public_doc)
    public_issues = sensitive_field_scan(public_doc)
    return {
        "schema_version": DISCLOSURE_SCHEMA_VERSION,
        "raw_digest": _digest(raw_bytes),
        "public_digest": _digest(public_bytes),
        "public_bytes": public_bytes,
        "public_document": public_doc,
        "issues": issues,
        "public_issues": public_issues,
        "ok": not issues and not public_issues,
        "redacted": bool(issues) or public_bytes != raw_bytes,
    }


def verify_disclosure(raw: bytes | str | dict[str, Any], public_bytes: bytes) -> dict[str, Any]:
    """Verify exact public bytes match the deterministic projection."""
    expected = disclosure_check(raw)
    matches = public_bytes == expected["public_bytes"]
    public_issues = sensitive_field_scan(public_bytes)
    return {
        "ok": matches and not public_issues,
        "matches_projection": matches,
        "public_issues": public_issues,
        "raw_digest": expected["raw_digest"],
        "public_digest": _digest(public_bytes),
    }
