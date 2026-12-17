"""Discover updated Hugging Face repos and process the scan queue."""

from __future__ import annotations

import concurrent.futures
import json
import sys
from datetime import timedelta
from typing import Any

from . import hub
from .db import State, parse_ts, utcnow
from .sources import identity, revision
from .worker import repobeagle_command, run_scan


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
    cursor = json.loads(state.get_meta("hub_cursor") or "{}")
    watermark = state.get_meta("last_modified_watermark")
    if cursor.get("spec", state.spec) != state.spec:
        cursor = {}
    if bootstrap:
        cursor = {"full": True}
    full = bool(cursor.get("full"))
    stop_ts = (
        (parse_ts(watermark) - timedelta(minutes=max(overlap_minutes, 0)))
        if watermark and not full
        else None
    )
    newest = cursor.get("newest") or watermark
    url = cursor.get("next")
    seen = queued = pages = 0
    while True:
        try:
            items, next_url = hub.list_models_page(url, limit=limit, token=token)
        except hub.HubError as exc:
            if url and str(exc).startswith(("HTTP 400", "404", "HTTP 410")):
                state.set_meta("hub_cursor", json.dumps({"full": full}))
            raise
        pages += 1
        reached_old = False
        for item in items:
            repo = str(item.get("id") or "")
            sha = str(item.get("sha") or "").lower()
            modified = item.get("lastModified")
            try:
                if identity(repo)[0] != "huggingface.co":
                    continue
                revision(sha)
                ts = parse_ts(modified)
            except ValueError:
                continue
            if stop_ts and ts < stop_ts:
                reached_old = True
                break
            if item.get("private") or item.get("gated") or item.get("disabled"):
                state.set_meta("unavailable:" + repo, utcnow())
                continue
            state.set_meta("unavailable:" + repo, "")
            seen += 1
            if not newest or ts > parse_ts(newest):
                newest = modified
            state.upsert_repo(repo, sha, modified)
            if not state.has_scan(repo, sha) and state.enqueue(repo, sha):
                queued += 1
        # The checkpoint follows durable writes. A crash can replay a page safely.
        if reached_old or not next_url:
            if newest:
                state.set_meta("last_modified_watermark", newest)
            state.set_meta("hub_cursor", "{}")
            break
        if next_url == url:
            raise hub.HubError("repeated pagination cursor")
        state.set_meta(
            "hub_cursor",
            json.dumps(
                {"full": full, "newest": newest, "next": next_url, "spec": state.spec}
            ),
        )
        if max_pages and pages >= max_pages:
            break
        url = next_url
    state.set_meta("last_poll_at", utcnow())
    state.set_meta("last_poll:" + state.spec, utcnow())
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
    if identity(repo)[0] != "huggingface.co":
        raise ValueError("use curated reconciliation for non-Hub providers")
    info = hub.get_model(repo, token=token)
    if info.get("gated") or info.get("private") or info.get("disabled"):
        raise ValueError("public models only")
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
    spec=None,
    log=None,
) -> dict[str, Any]:
    """Claim queue rows, scan them in parallel, and record verified results."""
    log = log or (lambda msg: print(msg, file=sys.stderr))
    from .scheduler import fingerprint

    if state.spec != (fingerprint(spec) if spec else "legacy"):
        raise ValueError("scan configuration changed, restart the worker")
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
                spec=spec,
            )
            return {"row": row, "result": res}
        except Exception as ex:  # noqa: BLE001 - isolate failure to a single queued job
            return {"row": row, "error": type(ex).__name__}

    scanned = failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(work, row) for row in rows]

        def completed():
            waiting = dict(zip(futures, rows))
            while waiting:
                done, _ = concurrent.futures.wait(
                    waiting, timeout=30, return_when=concurrent.futures.FIRST_COMPLETED
                )
                state.heartbeat([r["lease"] for r in waiting.values()])
                for future in done:
                    waiting.pop(future)
                    yield future

        for fut in completed():
            item = fut.result()
            row = item["row"]
            repo, sha = row["repo"], row["sha"]
            if "error" in item:
                failed += 1
                attempts = int(row.get("attempts") or 0) + 1
                state.retry(row, max_attempts, item["error"])
                log(
                    f"scan failed {repo}@{sha[:12]} (attempt {attempts}, "
                    f"max {max_attempts}): {item['error']}"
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
                lease=row["lease"],
            )
            scanned += 1
            log(
                f"scanned {repo}@{sha[:12]}: {res['verdict']} "
                f"(complete={res['complete']}, tools_ok={res['tools_ok']})"
            )
    return {"scanned": scanned, "failed": failed, "claimed": len(rows)}
