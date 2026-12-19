"""Promote current completed service scans into signed public evidence."""

from __future__ import annotations

import stat
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .db import State
from .publish import Publisher


def _expiry(days: int, now: float | None) -> str:
    moment = datetime.fromtimestamp(now if now is not None else time.time(), UTC)
    return (moment + timedelta(days=max(1, int(days)))).strftime("%Y-%m-%dT%H:%M:%SZ")


def promote_current(
    state: State,
    publisher: Publisher,
    raw_dir: str | Path,
    key: str | Path,
    pub: str | Path,
    *,
    expiry_days: int = 30,
    limit: int = 100,
    now: float | None = None,
) -> dict[str, Any]:
    """Sign and select the latest eligible scan for each current public head.

    Eligibility is deliberately identical to ``Publisher.approve``: exact
    current public HEAD, latest completed attempt for that revision/action,
    no sensitive fields, and complete coverage for ALLOW.  Rejected attempts
    remain in the private scan database for inspection and are retried only
    after a newer scan supersedes them.
    """
    key_path, pub_path, raw_path = Path(key), Path(pub), Path(raw_dir)
    if not key_path.is_file() or not pub_path.is_file():
        raise ValueError("missing evidence signing key pair")
    mode = key_path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError("evidence signing key permissions are too broad")
    if not raw_path.is_dir():
        raise ValueError("missing raw scan directory")

    released = {int(row[0]) for row in publisher.db.execute("SELECT attempt FROM releases")}
    rows = state.conn.execute(
        """SELECT s.id,s.repo,s.sha,s.action,s.report_digest
           FROM scans s JOIN repositories r ON r.canonical_key=s.repo
           WHERE s.spec=? AND COALESCE(s.status,'completed')='completed'
             AND s.report_digest IS NOT NULL AND s.action IS NOT NULL AND s.action!=''
             AND r.latest_observed_sha=s.sha AND r.visibility='public'
             AND s.id=(
               SELECT MAX(s2.id) FROM scans s2
               WHERE s2.repo=s.repo AND s2.sha=s.sha AND s2.action=s.action
                 AND s2.spec=s.spec AND COALESCE(s2.status,'completed')='completed'
             )
           ORDER BY s.id ASC""",
        (state.spec,),
    ).fetchall()
    expiry = _expiry(expiry_days, now)
    promoted: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for row in rows:
        attempt = int(row["id"])
        if attempt in released:
            continue
        if len(promoted) >= max(0, int(limit)):
            break
        try:
            publisher.approve(
                state,
                attempt,
                row["report_digest"],
                raw_path,
                key_path,
                pub_path,
                expiry=expiry,
            )
        except (ValueError, FileNotFoundError) as exc:
            failed.append({"attempt": attempt, "repo": row["repo"], "reason": str(exc)})
            continue
        promoted.append({"attempt": attempt, "repo": row["repo"], "sha": row["sha"]})
        repository = state.repository(row["repo"])
        if repository and repository.get("latest_observed_sha") == row["sha"]:
            state.select_assessment(
                row["repo"],
                action=row["action"],
                policy_family="builtin",
                attempt_id=attempt,
                spec=state.spec,
                head_generation=int(repository.get("head_generation") or 0),
                expiry=expiry,
                state="verified",
            )
    return {
        "promoted": len(promoted),
        "attempts": promoted,
        "failed": failed[:20],
        "failed_count": len(failed),
        "candidates": len(rows),
        "expiry": expiry,
    }
