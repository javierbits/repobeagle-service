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

from .archive import store
from .sources import revision, target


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


def tool_gaps(meta):
    tools = meta.get("tools")
    if not isinstance(tools, dict) or not tools:
        return ["tool inventory"]
    return sorted(
        name
        for name, result in tools.items()
        if not isinstance(result, dict) or result.get("ok") is not True
    )


def validate(report, repo, sha, code, action=None):
    if not isinstance(report, dict) or not isinstance(report.get("meta"), dict):
        raise ScanError("missing report metadata")
    meta = report["meta"]
    if (
        meta.get("target") != target(repo)
        or meta.get("commit") != sha
        or any(
            meta.get(k, sha) != sha for k in ("ref", "resolved_revision", "scanned_sha")
        )
    ):
        raise ScanError("pinned source or revision mismatch")
    if report.get("verdict") not in ("GREEN", "YELLOW", "RED"):
        raise ScanError("invalid risk color")
    if not action:
        if (
            code not in (0, 1, 2)
            or (report.get("decision") or {}).get("enforcement") == "enforced"
        ):
            raise ScanError("unexpected consumer or failure result")
        return None
    d = report.get("decision")
    safety = meta.get("safety") or {}
    subject = "git-sha1:" + sha
    if not (
        isinstance(d, dict)
        and isinstance(safety, dict)
        and all(
            isinstance(safety.get(k), dict)
            for k in ("request", "identity", "decisions")
        )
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
    return d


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
    if "--consumer" in extra_args:
        if "--action" not in extra_args:
            raise ScanError("consumer mode requires explicit --action")
        action = extra_args[extra_args.index("--action") + 1]
    if spec:
        from .isolation import isolated

        code, raw = isolated(repo, sha, spec, timeout)
        report = json.loads(raw)
        action = spec["args"][2]
        if (
            report["meta"]["profile"] != spec["profile"]
            or report["meta"]["ruleset"] != spec["ruleset"]
        ):
            raise ScanError("worker specification mismatch")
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
                raise ScanError(
                    f"scan timed out after {timeout}s for {repo}@{sha[:12]}"
                ) from ex
            if proc.returncode not in (0, 1, 2, 3) or not report_tmp.is_file():
                tail = (proc.stderr or proc.stdout or "").strip()[-400:]
                raise ScanError(
                    f"scan failed for {repo}@{sha[:12]} (exit {proc.returncode}): {tail}"
                )
            try:
                raw = report_tmp.read_bytes()
                report = json.loads(raw)
            except (OSError, ValueError) as ex:
                raise ScanError(
                    f"unreadable report for {repo}@{sha[:12]}: {ex}"
                ) from ex

        code = proc.returncode
    decision = validate(report, repo, sha, code, action)
    meta = report["meta"]
    verdict = report["verdict"]
    fingerprint = hashlib.sha256(raw).hexdigest()
    rel = report_relpath(repo, sha, fingerprint)
    store(Path(out_dir) / rel, raw)

    tools_ok = not tool_gaps(meta)
    complete = meta.get("complete") is True and bool(tools_ok)
    meta = dict(meta)
    meta["report_digest"] = fingerprint
    meta["outcome"] = decision["outcome"] if decision else None
    meta["action"] = action
    meta["scanner_version"] = str(report.get("version") or "unknown")
    return {
        "repo": repo,
        "sha": sha,
        "report": report,
        "meta": meta,
        "verdict": verdict,
        "counts": report.get("counts") or {},
        "complete": complete,
        "tools_ok": tools_ok,
        "report_path": rel,
        "scanned_at": str(meta.get("scanned_at") or ""),
    }
