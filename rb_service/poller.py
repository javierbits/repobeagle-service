"""Discover updated Hugging Face repos and process the scan queue."""

from __future__ import annotations

import concurrent.futures
import sys
import time
from datetime import timedelta
from typing import Any

from . import hub
from .db import State, parse_ts, utcnow
from .worker import ScanError, repobeagle_command, run_scan


def poll_once(
    state: State,
    *,
    token: str | None = None,
    max_pages: int | None = 2,
    limit: int = 1000,
    overlap_minutes: int = 5,
    bootstrap: bool = False,
    log=None,
) -> dict[str, Any]:
    """List models newest-first and enqueue every repo whose HEAD commit has no scan."""
    log = log or (lambda msg: print(msg, file=sys.stderr))
    watermark = state.get_meta("last_modified_watermark")
    stop_before: str | None = None
    if watermark and not bootstrap:
        try:
            stop_before = (parse_ts(watermark) - timedelta(minutes=overlap_minutes)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except ValueError:
            stop_before = None

    seen = queued = 0
    newest: str | None = None
    pages = 0
    stop_ts = parse_ts(stop_before) if stop_before else None
    url: str | None = None
    while True:
        items, next_url = hub.list_models_page(url, limit=limit, token=token)
        pages += 1
        if not items:
            break
        reached_old = False
        for item in items:
            repo = str(item.get("id") or "")
            sha = str(item.get("sha") or "").strip().lower()
            modified = str(item.get("lastModified") or "")
            if not repo or "/" not in repo or not sha:
                continue
            if stop_ts and modified:
                try:
                    if parse_ts(modified) <= stop_ts:
                        reached_old = True
                        break
                except ValueError:
                    pass
            seen += 1
            if modified and (newest is None or parse_ts(modified) > parse_ts(newest)):
                newest = modified
            state.upsert_repo(repo, sha, modified)
            if not state.has_scan(repo, sha):
                if state.enqueue(repo, sha):
                    queued += 1
        if reached_old or not next_url or (max_pages and pages >= max_pages):
            break
        url = next_url

    if newest:
        state.set_meta("last_modified_watermark", newest)
    state.set_meta("last_poll_at", utcnow())
    summary = {
        "pages": pages,
        "seen": seen,
        "queued": queued,
        "queue": state.queue_size(),
        "newest": newest,
    }
    log(
        f"poll: {summary['seen']} repo(s) across {summary['pages']} page(s), "
        f"{summary['queued']} queued, {summary['queue']} pending"
    )
    return summary


def enqueue_repo(state: State, repo: str, token: str | None = None) -> dict[str, Any]:
    info = hub.get_model(repo, token=token)
    sha = str(info["sha"]).strip().lower()
    state.upsert_repo(repo, sha, info.get("lastModified"))
    added = state.enqueue(repo, sha)
    return {"repo": repo, "sha": sha, "queued": added}


def process_queue(
    state: State,
    *,
    out_dir: str,
    workers: int = 4,
    limit: int | None = None,
    profile: str = "balanced",
    extra_args: list[str] | tuple[str, ...] = (),
    timeout: int = 1800,
    max_attempts: int = 5,
    log=None,
) -> dict[str, Any]:
    """Claim queue rows, scan them in parallel, and record verified results."""
    log = log or (lambda msg: print(msg, file=sys.stderr))
    batch_size = max(1, int(limit or workers * 2))
    rows = state.claim(batch_size)
    if not rows:
        return {"scanned": 0, "failed": 0, "claimed": 0}

    def work(row: dict[str, Any]) -> dict[str, Any]:
        try:
            res = run_scan(
                row["repo"],
                row["sha"],
                out_dir=out_dir,
                profile=profile,
                extra_args=extra_args,
                timeout=timeout,
                command=repobeagle_command(),
            )
            return {"row": row, "result": res}
        except Exception as ex:  # one failed scan must not kill the batch
            return {"row": row, "error": f"{type(ex).__name__}: {ex}"}

    scanned = failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(work, row) for row in rows]
        for fut in concurrent.futures.as_completed(futures):
            item = fut.result()
            row = item["row"]
            repo, sha = row["repo"], row["sha"]
            if "error" in item:
                failed += 1
                attempts = int(row.get("attempts") or 0) + 1
                backoff = min(3600, 60 * (2 ** min(attempts, 6)))
                state.retry(repo, sha, int(row.get("attempts") or 0), backoff)
                log(
                    f"scan failed {repo}@{sha[:12]} (attempt {attempts}, "
                    f"retry in {backoff}s): {item['error']}"
                )
                continue
            res = item["result"]
            state.record_scan(
                repo=repo,
                sha=sha,
                scanned_at=res["scanned_at"] or utcnow(),
                meta=res["meta"],
                verdict=res["verdict"],
                counts=res["counts"],
                complete=res["complete"],
                tools_ok=res["tools_ok"],
                report_path=res["report_path"],
            )
            state.finish(repo, sha)
            scanned += 1
            log(
                f"scanned {repo}@{sha[:12]}: {res['verdict']} "
                f"(complete={res['complete']}, tools_ok={res['tools_ok']})"
            )
    return {"scanned": scanned, "failed": failed, "claimed": len(rows)}
