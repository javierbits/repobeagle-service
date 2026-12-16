"""Run RepoBeagle scans pinned to an exact Hugging Face commit and persist reports."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any


class ScanError(RuntimeError):
    pass


def repobeagle_command() -> list[str]:
    raw = os.environ.get("RB_SERVICE_REPOBEAGLE") or "repobeagle"
    return shlex.split(raw)


def _safe(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("_") or "unknown"


def report_relpath(repo: str, sha: str, ruleset_version: str) -> str:
    owner, name = repo.split("/", 1)
    return f"results/{owner}/{name}/{sha}/{_safe(ruleset_version)}.json"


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
) -> dict[str, Any]:
    """Scan `https://huggingface.co/<repo>@<sha>`, verify the commit, write the report."""
    cmd = list(command or repobeagle_command())
    with tempfile.TemporaryDirectory(prefix="rb-service-") as td:
        report_tmp = Path(td) / "report.json"
        argv = cmd + [
            "scan",
            f"https://huggingface.co/{repo}",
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
                capture_output=True,
                text=True,
                timeout=max(30, int(timeout)),
                env=env,
            )
        except subprocess.TimeoutExpired as ex:
            raise ScanError(f"scan timed out after {timeout}s for {repo}@{sha[:12]}") from ex
        if proc.returncode not in (0, 1, 2) or not report_tmp.is_file():
            tail = (proc.stderr or proc.stdout or "").strip()[-400:]
            raise ScanError(f"scan failed for {repo}@{sha[:12]} (exit {proc.returncode}): {tail}")
        try:
            report = json.loads(report_tmp.read_text(encoding="utf-8"))
        except (OSError, ValueError) as ex:
            raise ScanError(f"unreadable report for {repo}@{sha[:12]}: {ex}") from ex

    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    got = str(meta.get("commit") or meta.get("scanned_sha") or "").strip().lower()
    if got != sha.lower():
        raise ScanError(
            f"pinned revision mismatch for {repo}: expected {sha[:12]}, scanned {got[:12] or 'unknown'}"
        )
    verdict = str(report.get("verdict") or "")
    if verdict not in ("GREEN", "YELLOW", "RED"):
        raise ScanError(f"report for {repo}@{sha[:12]} has no verdict")

    ruleset_version = str(meta.get("ruleset_version") or "unknown")
    rel = report_relpath(repo, sha, ruleset_version)
    dest = Path(out_dir) / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".json.part")
    tmp.write_text(json.dumps(report, indent=2), encoding="utf-8")
    os.replace(tmp, dest)

    tools = meta.get("tools") if isinstance(meta.get("tools"), dict) else {}
    tools_ok = all(bool(t.get("ok", False)) for t in tools.values()) if tools else False
    complete = bool(meta.get("complete")) and bool(tools_ok)
    meta = dict(meta)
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
