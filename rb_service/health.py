"""Read-only pilot health signals. Emit JSON and fail on stale or failed work."""

import argparse
import json
import sqlite3
from pathlib import Path

from .db import parse_ts, utcnow
from .scheduler import spec_id


def measure(db, spec, max_age, now=None):
    now = now or utcnow()

    def age(when):
        return (
            max(0, int((parse_ts(now) - parse_ts(when)).total_seconds()))
            if when
            else None
        )

    def scalar(sql, *args):
        return db.execute(sql, args).fetchone()[0]

    def metadata(key):
        return scalar("SELECT max(value) FROM meta WHERE key=?", key)

    queued, failed, expired, oldest = db.execute(
        """
        SELECT count(*) FILTER(WHERE failure IS NULL),
            count(*) FILTER(WHERE failure IS NOT NULL),
            count(*) FILTER(WHERE lease IS NOT NULL AND expires<=?),
            min(enqueued_at) FILTER(WHERE failure IS NULL)
        FROM queue WHERE spec=?""",
        (now, spec),
    ).fetchone()
    latest = scalar("SELECT max(scanned_at) FROM scans WHERE spec=?", spec)
    reconcile = metadata("last_reconcile:" + spec)
    poll = metadata("last_poll:" + spec)
    checks = [t for t in (reconcile, poll) if t]
    seconds = age(max(checks)) if checks else None
    waiting = age(oldest)
    reasons = []
    if seconds is None or seconds > max_age:
        reasons.append("discovery_stale")
    if waiting is not None and waiting > max_age:
        reasons.append("queue_stale")
    if failed:
        reasons.append("failed_jobs")
    if expired:
        reasons.append("expired_leases")
    return {
        "ok": not reasons,
        "reasons": reasons,
        "spec": spec,
        "queued": queued,
        "failed": failed,
        "expired_leases": expired,
        "oldest_queue_seconds": waiting,
        "last_scan": latest,
        "last_reconcile": reconcile,
        "last_poll": poll,
        "discovery_age_seconds": seconds,
        "unavailable": scalar(
            "SELECT count(*) FROM meta WHERE key LIKE 'unavailable:%' AND value!=''"
        ),
        "partial_attempts": scalar(
            "SELECT count(*) FROM scans WHERE spec=? AND complete=0", spec
        ),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", required=True, type=Path)
    p.add_argument("--spec", required=True)
    p.add_argument(
        "--max-age",
        required=True,
        type=int,
        help="Allowed discovery and queue age in seconds",
    )
    a = p.parse_args()
    db = sqlite3.connect(a.db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        result = measure(db, spec_id(a.spec), a.max_age)
        print(json.dumps(result, sort_keys=True))
    finally:
        db.close()
    raise SystemExit(0 if result["ok"] else 1)
