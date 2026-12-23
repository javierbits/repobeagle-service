"""Run RepoBeagle scans pinned to an exact public revision and persist reports."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import specs
from .archive import store
from .sources import revision, target

MAX_REPORT_BYTES = 32 * 1024 * 1024
TOOL_STATES = (
    "applicable",
    "successful",
    "failed",
    "disabled",
    "unavailable",
    "budget_limited",
    "not_applicable",
)
SUCCESS_STATES = {"successful", "not_applicable"}


class ScanError(RuntimeError):
    pass


def repobeagle_command() -> list[str]:
    raw = os.environ.get("RB_SERVICE_REPOBEAGLE") or "repobeagle"
    return shlex.split(raw)


def _safe(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("_") or "unknown"


def report_relpath(repo: str, sha: str, report_digest: str) -> str:
    owner, name = repo.split("/", 1)
    return f"results/{owner}/{name}/{sha}/{_safe(report_digest)}.json"


OUTCOMES = ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT")


def _dependency_eligible(meta: dict[str, Any] | None) -> int | None:
    if not isinstance(meta, dict):
        return None
    for container in (meta.get("safety"), meta):
        if not isinstance(container, dict):
            continue
        coverage = container.get("coverage")
        if not isinstance(coverage, dict):
            continue
        dimensions = coverage.get("dimensions") or coverage
        if not isinstance(dimensions, dict):
            continue
        dependency = dimensions.get("dependency")
        if isinstance(dependency, dict) and "eligible" in dependency:
            try:
                return int(dependency.get("eligible") or 0)
            except (TypeError, ValueError):
                return None
    return None


def _check_not_applicable(meta: dict[str, Any] | None, name: str | None) -> bool:
    if not isinstance(meta, dict) or not name:
        return False
    checks = meta.get("checks")
    if not isinstance(checks, dict):
        return False
    check = checks.get(name)
    return isinstance(check, dict) and check.get("status") == "not_applicable"


def tool_state(result: Any, meta: dict[str, Any] | None = None, name: str | None = None) -> str:
    """Normalize a tool result to an explicit coverage state."""
    if not isinstance(result, dict):
        return "failed"
    explicit = result.get("state")
    if isinstance(explicit, str) and explicit in TOOL_STATES:
        return explicit
    status = str(result.get("status") or "").casefold()
    if result.get("applicable") is False:
        return "not_applicable"
    if status in ("not_applicable", "not-applicable", "not applicable", "na"):
        return "not_applicable"
    if status in ("disabled", "skipped_disabled") or result.get("disabled") is True:
        return "disabled"
    if (
        status in ("unavailable", "missing", "not_installed")
        or result.get("unavailable") is True
        or result.get("available") is False
    ):
        return "unavailable"
    if (
        status in ("budget_limited", "budget-limited")
        or result.get("budget_limited") is True
        or result.get("budget_exceeded") is True
    ):
        return "budget_limited"
    if status in ("failed", "error") or result.get("error"):
        return "failed"
    if status in ("skipped",) or result.get("skipped") is True:
        # A skipped tool is not automatically clean; require explicit CLI
        # check evidence that it was not applicable.
        if _check_not_applicable(meta, name):
            return "not_applicable"
        return "unavailable"
    if result.get("ok") is True:
        return "successful"
    if result.get("ok") is False:
        if name == "osv-scanner" and _dependency_eligible(meta) == 0:
            return "not_applicable"
        return "failed"
    if name == "osv-scanner" and _dependency_eligible(meta) == 0:
        return "not_applicable"
    return "failed"


def tool_states(meta: dict[str, Any]) -> dict[str, str]:
    tools = meta.get("tools")
    if not isinstance(tools, dict) or not tools:
        return {}
    return {
        str(name): tool_state(result, meta=meta, name=str(name))
        for name, result in sorted(tools.items())
    }


def tool_gaps(meta):
    tools = meta.get("tools")
    if not isinstance(tools, dict) or not tools:
        return ["tool inventory"]
    return sorted(name for name, state in tool_states(meta).items() if state not in SUCCESS_STATES)


def coverage_summary(
    meta: dict[str, Any], decision: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Keep report completeness, required coverage, risk and outcome separate."""
    states = tool_states(meta)
    gaps = tool_gaps(meta)
    missing_checks = (
        list(decision.get("missing_checks") or []) if isinstance(decision, dict) else []
    )

    def required_list(container, key):
        if not isinstance(container, dict) or key not in container:
            return [], False
        value = container[key]
        if isinstance(value, list) and all(isinstance(item, str) and item for item in value):
            return list(value), False
        return [], True

    meta_required, meta_bad = required_list(meta, "required_checks")
    decision_required, decision_bad = required_list(
        decision if isinstance(decision, dict) else {}, "required_checks"
    )
    required = sorted(set(meta_required) | set(decision_required))
    malformed_required = meta_bad or decision_bad
    required_missing = sorted(
        {item for item in (missing_checks + gaps) if (not required and item) or item in required}
        | {str(req) for req in required if states.get(str(req)) not in SUCCESS_STATES}
        | ({"required_checks_malformed"} if malformed_required else set())
    )
    counts = {state: 0 for state in TOOL_STATES}
    for state in states.values():
        counts[state] = counts.get(state, 0) + 1
    return {
        "tool_states": states,
        "tool_state_counts": counts,
        "missing_tools": gaps,
        "missing_checks": missing_checks,
        "required_checks": list(required),
        "required_missing": required_missing,
        "report_complete": meta.get("complete") is True,
        "public_allow_eligible": (
            meta.get("complete") is True
            and not gaps
            and not missing_checks
            and not required_missing
        ),
    }


def validate(report, repo, sha, code, action=None):
    if not isinstance(report, dict) or not isinstance(report.get("meta"), dict):
        raise ScanError("missing report metadata")
    meta = report["meta"]
    if meta.get("target") != target(repo) or meta.get("commit") != sha:
        raise ScanError("pinned source or revision mismatch")
    if any(meta.get(k, sha) != sha for k in ("ref", "resolved_revision")):
        raise ScanError("pinned source or revision mismatch")
    scanned_sha = meta.get("scanned_sha")
    if scanned_sha is not None and scanned_sha != sha:
        raise ScanError("pinned source or revision mismatch")
    if report.get("verdict") not in ("GREEN", "YELLOW", "RED"):
        raise ScanError("invalid risk color")
    if not action:
        if code not in (0, 1, 2) or (report.get("decision") or {}).get("enforcement") == "enforced":
            raise ScanError("unexpected consumer or failure result")
        return None
    d = report.get("decision")
    safety = meta.get("safety") or {}
    subject = "git-sha1:" + sha
    if not (
        isinstance(d, dict)
        and isinstance(safety, dict)
        and all(isinstance(safety.get(k), dict) for k in ("request", "identity", "decisions"))
        and report.get("schema") == "report"
        and report.get("schema_version") == 2
        and d.get("schema") == "decision"
        and d.get("schema_version") == 1
        and d.get("enforcement") == "enforced"
        and report.get("action") == action == d.get("action")
        and d.get("risk") == report.get("risk") == report["verdict"]
        and 0 <= code < len(OUTCOMES)
        and d.get("outcome") == OUTCOMES[code]
        and d.get("subject_digest") == meta.get("artifact_digest") == subject
        and safety.get("enforcement") == "enforced"
        and (safety.get("request") or {}).get("report_mode") == "consumer"
        and (safety.get("request") or {}).get("action") == action
        and (safety.get("identity") or {}).get("subject_digest") == subject
        and safety["identity"].get("commit") == sha
        and safety["identity"].get("target") == target(repo)
        and (safety.get("decisions") or {}).get(action) == d
        and isinstance(d.get("missing_checks"), list)
        and (code != 0 or not d["missing_checks"])
    ):
        raise ScanError("inconsistent consumer decision")
    for label, container in (("metadata", meta), ("decision", d)):
        if "required_checks" in container:
            source = container["required_checks"]
            if not (
                isinstance(source, list) and all(isinstance(item, str) and item for item in source)
            ):
                raise ScanError(f"invalid {label} required checks")
    if code == 0 and OUTCOMES[code] == "ALLOW":
        coverage = coverage_summary(meta, d)
        if (
            meta.get("complete") is not True
            or coverage["missing_tools"]
            or coverage["missing_checks"]
            or coverage["required_missing"]
        ):
            raise ScanError("incomplete tool coverage cannot authorize ALLOW")
    if OUTCOMES[code] == "INSUFFICIENT" and not d["missing_checks"]:
        raise ScanError("INSUFFICIENT requires explicit missing checks")
    return d


def classify_failure(exc: BaseException) -> tuple[str, bool]:
    """Return (retry_class, retryable) distinct from valid scanner outcomes."""
    if isinstance(exc, subprocess.TimeoutExpired):
        return "timeout", True
    text = str(exc).casefold()
    if isinstance(exc, ValueError) and ("oversized" in text or "worker failed" in text):
        return "containment", False
    if isinstance(exc, ScanError):
        if "timed out" in text or "timeout" in text:
            return "timeout", True
        if "oversized" in text or "worker failed" in text or "containment" in text:
            return "containment", False
        if any(
            token in text
            for token in (
                "mismatch",
                "inconsistent",
                "unreadable",
                "malformed",
                "missing report",
                "operator label",
                "missing observed",
                "specification",
                "invalid",
                "pinned source",
            )
        ):
            return "validation", False
        return "scanner", True
    if isinstance(exc, (OSError, ConnectionError, TimeoutError)):
        return "infrastructure", True
    return "scanner", True


def _read_report_limited(path: Path) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ScanError(f"unreadable report: {exc}") from exc
    if size > MAX_REPORT_BYTES:
        raise ScanError("oversized report")
    with path.open("rb") as handle:
        raw = handle.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ScanError("oversized report")
    return raw


def run_scan(
    repo: str,
    sha: str,
    *,
    out_dir: str | Path,
    profile: str = "balanced",
    extra_args: list[str] | tuple[str, ...] = (),
    timeout: int = 1800,
    command: list[str] | None = None,
    env: dict[str, str] | None = None,
    spec=None,
) -> dict[str, Any]:
    """Check a pinned scan and write immutable bytes to private storage."""
    revision(sha)
    identity = target(repo)
    extra_args = list(extra_args)
    action = None
    exit_code = None
    if "--consumer" in extra_args:
        if "--action" not in extra_args:
            raise ScanError("consumer mode requires explicit --action")
        action = extra_args[extra_args.index("--action") + 1]
    if spec:
        from .isolation import isolated, relay_for

        with relay_for(spec):
            code, raw = isolated(repo, sha, spec, timeout)
        if len(raw) > MAX_REPORT_BYTES:
            raise ScanError("oversized report")
        try:
            report = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ScanError(f"malformed report: {exc}") from exc
        action = spec["args"][2]
        if (
            report.get("meta", {}).get("profile") != spec["profile"]
            or report.get("meta", {}).get("ruleset") != spec["ruleset"]
        ):
            raise ScanError("worker specification mismatch")
        meta_for_labels = report.get("meta") if isinstance(report.get("meta"), dict) else {}
        observed = {
            "image": spec["image"],
            "platform": spec.get("platform"),
            "scanner_version": str(
                report.get("version") or meta_for_labels.get("scanner_version") or ""
            ),
            "tools": meta_for_labels.get("tools") or {},
            "args": spec["args"],
            "action": action,
            "ruleset": meta_for_labels.get("ruleset"),
            "profile": meta_for_labels.get("profile"),
        }
        try:
            specs.validate_operator_labels(spec, meta_for_labels, observed)
        except ValueError as exc:
            raise ScanError(f"operator label validation failed: {exc}") from exc
        code = code
        exit_code = code
    else:
        cmd = list(command or repobeagle_command())
        with tempfile.TemporaryDirectory(prefix="rb-service-") as td:
            report_tmp = Path(td) / "report.json"
            argv = cmd + [
                "scan",
                identity,
                "--ref",
                sha,
                "--json",
                str(report_tmp),
                "--no-color",
            ]
            if profile and profile != "balanced":
                argv.append(f"--{profile}")
            argv.extend(str(x) for x in extra_args)
            try:
                proc = subprocess.run(
                    argv,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=max(30, int(timeout)),
                    env=env,
                )
            except subprocess.TimeoutExpired as ex:
                raise ScanError(f"scan timed out after {timeout}s for {repo}@{sha[:12]}") from ex
            if proc.returncode not in (0, 1, 2, 3) or not report_tmp.is_file():
                tail = (proc.stderr or proc.stdout or "").strip()[-400:]
                raise ScanError(
                    f"scan failed for {repo}@{sha[:12]} (exit {proc.returncode}): {tail}"
                )
            try:
                raw = _read_report_limited(report_tmp)
                report = json.loads(raw)
            except (OSError, ValueError) as ex:
                raise ScanError(f"unreadable report for {repo}@{sha[:12]}: {ex}") from ex
        code = proc.returncode
        exit_code = proc.returncode
    decision = validate(report, repo, sha, code, action)
    meta = report["meta"]
    verdict = report["verdict"]
    fingerprint = hashlib.sha256(raw).hexdigest()
    rel = report_relpath(repo, sha, fingerprint)
    store(Path(out_dir) / rel, raw)
    coverage = coverage_summary(meta, decision)
    gaps = coverage["missing_tools"]
    tools_ok = not gaps
    complete = meta.get("complete") is True and bool(tools_ok) and not coverage["required_missing"]
    meta = dict(meta)
    meta["report_digest"] = fingerprint
    meta["outcome"] = decision["outcome"] if decision else None
    meta["action"] = action
    meta["scanner_version"] = str(report.get("version") or "unknown")
    meta["tool_states"] = coverage["tool_states"]
    missing_checks = list(decision.get("missing_checks") or []) if decision else []
    for name in coverage["required_missing"]:
        if name not in missing_checks:
            missing_checks.append(name)
    missing_checks.extend("tool: " + name for name in gaps)
    meta["missing_checks"] = missing_checks
    return {
        "repo": repo,
        "sha": sha,
        "report": report,
        "meta": meta,
        "verdict": verdict,
        "counts": report.get("counts") or {},
        "complete": complete,
        "tools_ok": tools_ok,
        "coverage": coverage,
        "missing_checks": missing_checks,
        "report_path": rel,
        "scanned_at": str(meta.get("scanned_at") or ""),
        "exit_code": exit_code,
        "raw_bytes": len(raw),
    }
