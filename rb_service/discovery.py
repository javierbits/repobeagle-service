"""Recent-model discovery path: durable checkpoints, candidates not jobs."""

from __future__ import annotations

import hashlib
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from .db import State, parse_ts
from .providers.base import (
    BUDGET_EXCEEDED,
    Budget,
    INVALID,
    NOT_FOUND,
    RATE_LIMITED,
    WITHDRAWN,
)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    try:
        return parse_ts(str(value)).timestamp()
    except ValueError:
        return None


def _row_identity(repo: str, sha: str, modified_at: str | None, created_at: str | None) -> str:
    raw = f"{repo}\x00{sha}\x00{modified_at}\x00{created_at}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _event_key(
    provider: str,
    repo: str,
    sha: str,
    modified_at: str | None,
    sweep_id: str,
    cursor_digest: str,
    row_identity: str,
) -> str:
    raw = (
        f"{provider}\x00{repo}\x00{sha}\x00{modified_at}\x00"
        f"{sweep_id}\x00{cursor_digest}\x00{row_identity}"
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_sweep(
    state: State,
    adapter: Any,
    provider: str,
    *,
    stream: str = "recent",
    now: float | None = None,
    budget: Budget | None = None,
    max_pages: int = 3,
    limit: int = 500,
    overlap_seconds: int = 300,
    initial_window_seconds: int = 0,
    sweep_id: str | None = None,
) -> dict[str, Any]:
    """Advance one bounded sweep and persist candidates; never enqueue scans."""
    if adapter.provider != provider:
        raise ValueError("adapter/provider mismatch")
    now = now if now is not None else time.time()
    now_iso = _iso(now)
    budget = budget or Budget(max_pages=max_pages)
    checkpoint = state.get_discovery_checkpoint(provider, stream)
    complete_watermark = checkpoint["complete_watermark"] if checkpoint else None
    expected_cursor = checkpoint["cursor"] if checkpoint else None
    expected_sweep = checkpoint["sweep_id"] if checkpoint else None
    resumed = bool(
        checkpoint
        and checkpoint["sweep_id"]
        and (
            checkpoint["status"] == "in_progress"
            or (
                checkpoint["status"] == "incomplete"
                and checkpoint["cursor"] is not None
                and checkpoint["reason"] != "cursor_reset"
            )
        )
    )
    if resumed:
        sweep_id = checkpoint["sweep_id"]
        sweep_started = checkpoint["sweep_started"]
        cursor = checkpoint["cursor"]
        reset = False
    else:
        sweep_id = sweep_id or uuid.uuid4().hex[:16]
        sweep_started = now_iso
        cursor = None
        reset = bool(
            checkpoint
            and checkpoint["status"] == "incomplete"
            and checkpoint["cursor"] is None
            and checkpoint["reason"] == "cursor_reset"
        )
        saved = state.save_discovery_checkpoint(
            provider,
            stream,
            cursor=None,
            complete_watermark=complete_watermark,
            sweep_id=sweep_id,
            sweep_started=sweep_started,
            status="in_progress",
            reason=None,
            expected_cursor=expected_cursor,
            expected_sweep_id=expected_sweep,
            check_expected=True,
            now=now_iso,
        )
        if not saved:
            return {
                "provider": provider,
                "stream": stream,
                "status": "conflict",
                "reason": "concurrent_checkpoint_update",
                "complete_watermark": complete_watermark,
                "cursor": expected_cursor,
            }
    catalog = stream == "catalog"
    watermark_epoch = _epoch(complete_watermark)
    if catalog:
        stop_before = None
    elif watermark_epoch is not None:
        stop_before = watermark_epoch - max(0, int(overlap_seconds))
    elif initial_window_seconds > 0:
        stop_before = now - max(0, int(initial_window_seconds))
    else:
        stop_before = None
    pages = rows_seen = candidates = duplicates = skipped = future = 0
    last_modified: float | None = (
        _epoch(checkpoint.get("last_modified")) if resumed and checkpoint else None
    )
    stopped_reason: str | None = None

    def boundary() -> str | None:
        return _iso(last_modified) if last_modified is not None else None

    while pages < max_pages:
        try:
            budget.check()
            page = adapter.list_changes(cursor, budget, limit=limit)
        except Exception as exc:  # noqa: BLE001 - provider boundary
            error_class = getattr(exc, "error_class", None) or type(exc).__name__
            if error_class == BUDGET_EXCEEDED or isinstance(exc, TimeoutError):
                state.save_discovery_checkpoint(
                    provider,
                    stream,
                    cursor=cursor,
                    complete_watermark=complete_watermark,
                    sweep_id=sweep_id,
                    sweep_started=sweep_started,
                    status="incomplete",
                    reason=error_class,
                    expected_cursor=cursor,
                    expected_sweep_id=sweep_id,
                    check_expected=True,
                    now=now_iso,
                    last_modified=boundary(),
                )
                return {
                    "provider": provider,
                    "stream": stream,
                    "sweep_id": sweep_id,
                    "status": "incomplete",
                    "reason": error_class,
                    "pages": pages,
                    "rows": rows_seen,
                    "candidates": candidates,
                    "duplicates": duplicates,
                    "skipped": skipped,
                    "future": future,
                    "complete_watermark": complete_watermark,
                    "cursor": cursor,
                    "reset": reset,
                }
            raise
        pages += 1
        if page.error_class:
            expired = bool(
                cursor
                and page.error_class in (INVALID, NOT_FOUND, WITHDRAWN)
                and page.error_class != RATE_LIMITED
            )
            if expired:
                state.save_discovery_checkpoint(
                    provider,
                    stream,
                    cursor=None,
                    complete_watermark=complete_watermark,
                    sweep_id=None,
                    sweep_started=None,
                    status="incomplete",
                    reason="cursor_reset",
                    expected_cursor=cursor,
                    expected_sweep_id=sweep_id,
                    check_expected=True,
                    now=now_iso,
                    last_modified=None,
                )
                return {
                    "provider": provider,
                    "stream": stream,
                    "sweep_id": sweep_id,
                    "status": "incomplete",
                    "reason": "cursor_reset",
                    "pages": pages,
                    "rows": rows_seen,
                    "candidates": candidates,
                    "duplicates": duplicates,
                    "skipped": skipped,
                    "future": future,
                    "complete_watermark": complete_watermark,
                    "cursor": None,
                    "reset": True,
                }
            state.save_discovery_checkpoint(
                provider,
                stream,
                cursor=cursor,
                complete_watermark=complete_watermark,
                sweep_id=sweep_id,
                sweep_started=sweep_started,
                status="incomplete",
                reason=page.error_class,
                expected_cursor=cursor,
                expected_sweep_id=sweep_id,
                check_expected=True,
                now=now_iso,
                last_modified=boundary(),
            )
            return {
                "provider": provider,
                "stream": stream,
                "sweep_id": sweep_id,
                "status": "incomplete",
                "reason": page.error_class,
                "pages": pages,
                "rows": rows_seen,
                "candidates": candidates,
                "duplicates": duplicates,
                "skipped": skipped,
                "future": future,
                "complete_watermark": complete_watermark,
                "cursor": cursor,
                "reset": reset,
            }
        skipped += page.skipped
        cursor_digest = hashlib.sha256((cursor or "initial").encode("utf-8")).hexdigest()[:16]
        page_rows: list[dict[str, Any]] = []
        aborted: str | None = None
        done = not page.next_cursor
        for record in page.records:
            rows_seen += 1
            modified = record.modified_at
            modified_epoch = _epoch(modified)
            created_epoch = _epoch(record.created_at)
            if modified is None or modified_epoch is None:
                aborted = "missing_timestamp"
                break
            if last_modified is not None and modified_epoch > last_modified:
                aborted = "disorder"
                break
            last_modified = modified_epoch
            if stop_before is not None and modified_epoch < stop_before:
                done = True
                break
            is_future = bool(
                modified_epoch > now or (created_epoch is not None and created_epoch > now)
            )
            if is_future:
                future += 1
            repo_key = record.repo.canonical_key
            row_identity = _row_identity(repo_key, record.sha, modified, record.created_at)
            if catalog:
                # Full-catalog sightings are deduplicated across sweeps: an
                # unchanged repo/sha is ignored, while a changed revision
                # creates a fresh candidate row.
                row_sweep_id = "catalog"
                event_key = hashlib.sha256(
                    f"{provider}\x00{repo_key}\x00{record.sha}\x00{modified}\x00{record.created_at}".encode(
                        "utf-8"
                    )
                ).hexdigest()
                source = "catalog"
                row_cursor_digest = None
            else:
                row_sweep_id = sweep_id
                event_key = _event_key(
                    provider,
                    repo_key,
                    record.sha,
                    modified,
                    sweep_id,
                    cursor_digest,
                    row_identity,
                )
                source = "recent"
                row_cursor_digest = cursor_digest
            page_rows.append(
                {
                    "provider": provider,
                    "host": record.repo.host,
                    "repo": repo_key,
                    "sha": record.sha,
                    "modified_at": modified,
                    "created_at": record.created_at,
                    "visibility": record.visibility,
                    "future": is_future,
                    "first_observed": now_iso,
                    "sweep_id": row_sweep_id,
                    "cursor_digest": row_cursor_digest,
                    "row_identity": row_identity,
                    "event_key": event_key,
                    "state": "future_diagnostic" if is_future else "candidate",
                    "source": source,
                }
            )
        if aborted:
            state.save_discovery_checkpoint(
                provider,
                stream,
                cursor=None,
                complete_watermark=complete_watermark,
                sweep_id=None,
                sweep_started=None,
                status="incomplete",
                reason=aborted,
                expected_cursor=cursor,
                expected_sweep_id=sweep_id,
                check_expected=True,
                now=now_iso,
                last_modified=None,
            )
            return {
                "provider": provider,
                "stream": stream,
                "sweep_id": sweep_id,
                "status": "incomplete",
                "reason": aborted,
                "pages": pages,
                "rows": rows_seen,
                "candidates": candidates,
                "duplicates": duplicates,
                "skipped": skipped,
                "future": future,
                "complete_watermark": complete_watermark,
                "cursor": None,
                "reset": reset,
            }
        if done:
            # Verified descending stream ended or was exhausted.  The watermark
            # is the local sweep start, never a provider future timestamp.
            new_watermark = sweep_started
            saved = state.record_discovery_page(
                provider,
                stream,
                page_rows,
                cursor=None,
                complete_watermark=new_watermark,
                sweep_id=None,
                sweep_started=None,
                status="completed",
                reason=None,
                expected_cursor=cursor,
                expected_sweep_id=sweep_id,
                check_expected=True,
                now=now_iso,
                last_modified=None,
            )
            if not saved["saved"]:
                return {
                    "provider": provider,
                    "stream": stream,
                    "sweep_id": sweep_id,
                    "status": "conflict",
                    "reason": "concurrent_checkpoint_update",
                    "pages": pages,
                    "rows": rows_seen,
                    "candidates": candidates,
                    "duplicates": duplicates,
                    "complete_watermark": complete_watermark,
                    "cursor": cursor,
                }
            inserted = int(saved["inserted"])
            candidates += int(saved["inserted_candidates"])
            duplicates += len(page_rows) - inserted
            return {
                "provider": provider,
                "stream": stream,
                "sweep_id": sweep_id,
                "status": "completed",
                "reason": None,
                "pages": pages,
                "rows": rows_seen,
                "candidates": candidates,
                "duplicates": duplicates,
                "skipped": skipped,
                "future": future,
                "complete_watermark": new_watermark,
                "cursor": None,
                "reset": reset,
            }
        # Persist page and next cursor atomically.  Never advance watermark on
        # a partial sweep.
        saved = state.record_discovery_page(
            provider,
            stream,
            page_rows,
            cursor=page.next_cursor,
            complete_watermark=complete_watermark,
            sweep_id=sweep_id,
            sweep_started=sweep_started,
            status="in_progress",
            reason=None,
            expected_cursor=cursor,
            expected_sweep_id=sweep_id,
            check_expected=True,
            now=now_iso,
            last_modified=boundary(),
        )
        if not saved["saved"]:
            return {
                "provider": provider,
                "stream": stream,
                "sweep_id": sweep_id,
                "status": "conflict",
                "reason": "concurrent_checkpoint_update",
                "pages": pages,
                "rows": rows_seen,
                "candidates": candidates,
                "duplicates": duplicates,
                "complete_watermark": complete_watermark,
                "cursor": cursor,
            }
        inserted = int(saved["inserted"])
        candidates += int(saved["inserted_candidates"])
        duplicates += len(page_rows) - inserted
        cursor = page.next_cursor
        if pages >= max_pages:
            stopped_reason = "page_cap"
            break
    return {
        "provider": provider,
        "stream": stream,
        "sweep_id": sweep_id,
        "status": "incomplete",
        "reason": stopped_reason or "page_cap",
        "pages": pages,
        "rows": rows_seen,
        "candidates": candidates,
        "duplicates": duplicates,
        "skipped": skipped,
        "future": future,
        "complete_watermark": complete_watermark,
        "cursor": cursor,
        "reset": reset,
    }


def enqueue_recent(
    state: State,
    *,
    spec: str,
    action: str | None,
    now: float | None = None,
    limit: int = 200,
    max_queue_jobs: int = 100,
) -> dict[str, Any]:
    """Enqueue new public recent-feed revisions directly; no admission layer."""
    now = now if now is not None else time.time()
    now_iso = _iso(now)
    if not action:
        return {"processed": 0, "enqueued": 0, "skipped": 0, "reason": "missing_action"}
    pending_jobs = int(
        state.conn.execute("SELECT COUNT(*) FROM queue WHERE failure IS NULL").fetchone()[0]
    )
    rows = state.list_recent_candidates(limit=limit)
    counts = {
        "processed": 0,
        "enqueued": 0,
        "skipped": 0,
        "reused": 0,
        "non_public": 0,
        "stale": 0,
        "queue_full": 0,
    }
    for row in rows:
        if pending_jobs >= max(1, int(max_queue_jobs)):
            counts["queue_full"] += 1
            break
        repo = str(row["repo"])
        sha = str(row["sha"])
        visibility = str(row.get("visibility") or "unknown")
        modified_at = row.get("modified_at")
        candidate_id = int(row["id"])
        if state.has_newer_recent_candidate(repo, modified_at, candidate_id):
            counts["stale"] += 1
            state.mark_candidate_state(candidate_id, "processed")
            continue
        state.record_observation(
            repo,
            sha,
            last_modified=row.get("modified_at"),
            visibility=visibility,
            source="discovery",
            observed_at=now_iso,
        )
        counts["processed"] += 1
        if visibility != "public":
            counts["non_public"] += 1
            state.mark_candidate_state(candidate_id, "processed")
            state.supersede_older_recent(repo, modified_at, candidate_id)
            continue
        if state.has_eligible_scan(repo, sha, require_complete=True) or not state.should_enqueue(
            repo, sha
        ):
            counts["reused"] += 1
            state.mark_candidate_state(candidate_id, "processed")
            state.supersede_older_recent(repo, modified_at, candidate_id)
            continue
        inserted = state.enqueue(
            repo,
            sha,
            priority=50,
            reason="hf_recent",
            spec=spec,
        )
        if inserted:
            counts["enqueued"] += 1
            pending_jobs += 1
        else:
            counts["skipped"] += 1
        state.mark_candidate_state(candidate_id, "processed")
        state.supersede_older_recent(repo, modified_at, candidate_id)
    counts["remaining"] = max(0, len(rows) - counts["processed"])
    return counts


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=argparse.FileType("rb"))
    parser.parse_args()
    raise SystemExit(
        "run discovery through rb_service.roles or import rb_service.discovery.run_sweep"
    )
