"""Per-pass operational metrics in a bounded private sidecar database."""

from __future__ import annotations

import argparse
import json
import math
import re
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .db import parse_ts

SCHEMA = """
CREATE TABLE IF NOT EXISTS pass_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT NOT NULL,
    provider TEXT,
    action TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    wall_seconds REAL,
    cpu_seconds REAL,
    memory_peak_bytes INTEGER,
    payload_bytes INTEGER,
    tool_gaps TEXT,
    failure_class TEXT,
    config_digest TEXT,
    storage_delta_bytes INTEGER,
    jobs_completed INTEGER DEFAULT 0,
    jobs_failed INTEGER DEFAULT 0,
    wait_seconds REAL,
    publication_lag_seconds REAL,
    review_age_seconds REAL,
    missing_checks INTEGER DEFAULT 0,
    catalog_rewrites INTEGER DEFAULT 0,
    rate_limits INTEGER DEFAULT 0,
    signing_failures INTEGER DEFAULT 0,
    transfer_bytes INTEGER DEFAULT 0,
    transfer_cost REAL DEFAULT 0,
    notes TEXT
);
CREATE INDEX IF NOT EXISTS idx_metrics_time ON pass_metrics(started_at, id);
CREATE INDEX IF NOT EXISTS idx_metrics_role ON pass_metrics(role, provider, action, started_at);
"""

LABEL = re.compile(r"^[A-Za-z0-9_.:@/-]{1,64}$")
NUMERIC_FIELDS = (
    "wall_seconds",
    "cpu_seconds",
    "memory_peak_bytes",
    "payload_bytes",
    "storage_delta_bytes",
    "jobs_completed",
    "jobs_failed",
    "wait_seconds",
    "publication_lag_seconds",
    "review_age_seconds",
    "missing_checks",
    "catalog_rewrites",
    "rate_limits",
    "signing_failures",
    "transfer_bytes",
    "transfer_cost",
)


def init_schema(conn: sqlite3.Connection) -> None:
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()


def _label(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    if not LABEL.fullmatch(text):
        raise ValueError("invalid metric label")
    return text


def record_pass(conn: sqlite3.Connection, record: dict[str, Any]) -> int:
    init_schema(conn)
    role = _label(record.get("role"))
    if not role:
        raise ValueError("metric role is required")
    started = record.get("started_at") or datetime.now(UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    parse_ts(started)
    provider = _label(record.get("provider"))
    action = _label(record.get("action"))
    failure = _label(record.get("failure_class"))
    config_digest = _label(record.get("config_digest"))
    values = []
    for field in NUMERIC_FIELDS:
        value = record.get(field)
        if value is None:
            values.append(None)
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"metric {field} must be numeric")
        if not math.isfinite(float(value)) or float(value) < 0:
            raise ValueError(f"metric {field} must be finite and non-negative")
        values.append(value)
    tool_gaps = record.get("tool_gaps") or []
    if not isinstance(tool_gaps, list):
        raise ValueError("tool_gaps must be a list")
    notes = record.get("notes")
    if notes is not None and not isinstance(notes, (dict, list, str)):
        raise ValueError("invalid notes")
    cur = conn.execute(
        "INSERT INTO pass_metrics(role,provider,action,started_at,ended_at,"
        + ",".join(NUMERIC_FIELDS)
        + ",tool_gaps,failure_class,config_digest,notes) "
        "VALUES(?,?,?,?,?,"
        + ",".join("?" for _ in NUMERIC_FIELDS)
        + ",?,?,?,?)",
        (
            role,
            provider,
            action,
            started,
            record.get("ended_at"),
            *values,
            json.dumps([_label(g) or "unknown" for g in tool_gaps]),
            failure,
            config_digest,
            json.dumps(notes, sort_keys=True) if notes is not None else None,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def prune(conn: sqlite3.Connection, retention_days: int, now: str | None = None) -> int:
    init_schema(conn)
    if retention_days <= 0:
        raise ValueError("retention_days must be positive")
    now_epoch = parse_ts(now).timestamp() if now else time.time()
    cutoff = datetime.fromtimestamp(
        now_epoch - retention_days * 86400, UTC
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = conn.execute("DELETE FROM pass_metrics WHERE started_at < ?", (cutoff,))
    conn.commit()
    return int(cur.rowcount)


def _nearest_rank(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile / 100.0 * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


def _stats(rows: list[sqlite3.Row], window_seconds: float) -> dict[str, Any]:
    def nums(field: str) -> list[float]:
        return [float(r[field]) for r in rows if r[field] is not None]

    def total(field: str) -> float:
        return sum(float(r[field] or 0) for r in rows)

    waits = nums("wait_seconds")
    lags = nums("publication_lag_seconds")
    review = nums("review_age_seconds")
    completed = int(total("jobs_completed"))
    hours = max(window_seconds / 3600.0, 1e-9)
    return {
        "passes": len(rows),
        "window_seconds": round(window_seconds, 3),
        "wall_seconds": {
            "median": _nearest_rank(nums("wall_seconds"), 50),
            "p95": _nearest_rank(nums("wall_seconds"), 95),
            "max": max(nums("wall_seconds")) if nums("wall_seconds") else None,
        },
        "cpu_seconds_total": total("cpu_seconds"),
        "memory_peak_bytes_max": max(nums("memory_peak_bytes"), default=0) or None,
        "payload_bytes_total": int(total("payload_bytes")),
        "jobs_completed": completed,
        "jobs_failed": int(total("jobs_failed")),
        "throughput_jobs_per_hour": round(completed / hours, 3),
        "wait_seconds": {
            "median": _nearest_rank(waits, 50),
            "p95": _nearest_rank(waits, 95),
            "max": max(waits) if waits else None,
        },
        "publication_lag_seconds": {
            "median": _nearest_rank(lags, 50),
            "p95": _nearest_rank(lags, 95),
            "max": max(lags) if lags else None,
        },
        "review_age_seconds": {
            "median": _nearest_rank(review, 50),
            "p95": _nearest_rank(review, 95),
            "max": max(review) if review else None,
        },
        "missing_checks_total": int(total("missing_checks")),
        "catalog_rewrites_total": int(total("catalog_rewrites")),
        "rate_limits_total": int(total("rate_limits")),
        "signing_failures_total": int(total("signing_failures")),
        "transfer_bytes_total": int(total("transfer_bytes")),
        "transfer_cost_total": round(total("transfer_cost"), 6),
        "storage_delta_bytes_total": int(total("storage_delta_bytes")),
        "failure_classes": sorted(
            {r["failure_class"] for r in rows if r["failure_class"]}
        ),
        "tool_gaps": sorted(
            {
                gap
                for r in rows
                for gap in (json.loads(r["tool_gaps"] or "[]") if r["tool_gaps"] else [])
            }
        ),
    }


def aggregate(
    conn: sqlite3.Connection,
    *,
    since: str | None = None,
    until: str | None = None,
) -> dict[str, Any]:
    init_schema(conn)
    clauses = []
    args: list[Any] = []
    if since:
        clauses.append("started_at>=?")
        args.append(since)
    if until:
        clauses.append("started_at<=?")
        args.append(until)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        f"SELECT * FROM pass_metrics{where} ORDER BY started_at, id", args
    ).fetchall()
    if rows:
        start = parse_ts(since or rows[0]["started_at"]).timestamp()
        end = parse_ts(until or rows[-1]["ended_at"] or rows[-1]["started_at"]).timestamp()
        window = max(1.0, end - start)
    else:
        window = 0.0
    overall = _stats(rows, window)
    by_role: dict[str, Any] = {}
    by_provider: dict[str, Any] = {}
    by_action: dict[str, Any] = {}
    for key, bucket in (
        ("role", by_role),
        ("provider", by_provider),
        ("action", by_action),
    ):
        for value in sorted({str(r[key]) for r in rows if r[key]}):
            subset = [r for r in rows if r[key] == value]
            bucket[value] = _stats(subset, window)
    return {
        "schema": "metrics-aggregate",
        "schema_version": 1,
        "since": since,
        "until": until,
        "overall": overall,
        "by_role": by_role,
        "by_provider": by_provider,
        "by_action": by_action,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--since")
    parser.add_argument("--until")
    parser.add_argument("--prune-days", type=int)
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args(argv)
    conn = sqlite3.connect(str(args.db))
    conn.row_factory = sqlite3.Row
    try:
        if args.prune_days:
            pruned = prune(conn, args.prune_days, now=args.until)
            print(json.dumps({"pruned": pruned}))
            return 0
        result = aggregate(conn, since=args.since, until=args.until)
    finally:
        conn.close()
    if args.format == "markdown":
        o = result["overall"]
        print("# Metrics\n")
        print(
            f"- Passes: {o['passes']} · completed jobs: {o['jobs_completed']} · failed: {o['jobs_failed']}"
        )
        print(
            f"- Throughput: {o['throughput_jobs_per_hour']} jobs/hour · wait p50/p95: "
            f"{o['wait_seconds']['median']}/{o['wait_seconds']['p95']} s"
        )
        print(
            f"- Publication lag p50/p95: {o['publication_lag_seconds']['median']}/"
            f"{o['publication_lag_seconds']['p95']} s · review age p50/p95: "
            f"{o['review_age_seconds']['median']}/{o['review_age_seconds']['p95']} s"
        )
        print(
            f"- Missing checks: {o['missing_checks_total']} · catalog rewrites: {o['catalog_rewrites_total']} "
            f"· rate limits: {o['rate_limits_total']} · signing failures: {o['signing_failures_total']}"
        )
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
