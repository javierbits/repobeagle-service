"""Read-only sizing report for the finite Hugging Face observation sample.

Never mutates the input database, never initialises missing tables and never
connects to the scan queue.  All output is derived from the observer's
``progress``, ``models`` and ``passes`` tables.
"""

from __future__ import annotations

import argparse
import json
import math
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import observe

REPORT_SCHEMA = "observation-report"
REPORT_SCHEMA_VERSION = 1
DEFAULT_CADENCE = 600  # seconds; observe.sh schedules every ten minutes
DEFAULT_TOLERANCE = 120  # seconds of timer jitter/skew before a hole is reported


def parse_time(value: Any) -> int:
    """Accept Unix seconds or an ISO-8601 timestamp with an explicit timezone."""
    if isinstance(value, bool):
        raise ValueError("invalid timestamp")
    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError("invalid timestamp")
        return int(value)
    text = str(value).strip()
    if text.lstrip("-").isdigit():
        return int(text)
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError("timezone missing")
    return int(dt.timestamp())


def iso(ts: int | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(int(ts), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def hour_key(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), UTC).strftime("%Y-%m-%dT%H:00Z")


def nearest_rank(values: list[int | float], percentile: float) -> int | float | None:
    """Sorted nearest-rank percentile: rank = ceil(p/100 * N), 1-based."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile / 100.0 * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


def distribution(values: list[int | float]) -> dict[str, Any]:
    if not values:
        return {"count": 0, "median": None, "p95": None, "max": None, "mean": None}
    return {
        "count": len(values),
        "median": nearest_rank(values, 50),
        "p95": nearest_rank(values, 95),
        "max": max(values),
        "mean": round(sum(values) / len(values), 3),
    }


def open_readonly(path: str | Path) -> sqlite3.Connection:
    """Open an existing SQLite database without creating or migrating anything."""
    resolved = Path(path).resolve()
    if not resolved.is_file():
        raise FileNotFoundError(str(resolved))
    conn = sqlite3.connect(resolved.as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def _int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def _parse_events(starts: list[Any], stops: list[Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for kind, values in (("start", starts), ("stop", stops)):
        for value in values or []:
            events.append({"at": parse_time(value), "event": kind})
    events.sort(key=lambda e: (e["at"], e["event"]))
    return events


def _explain_gap(
    gap: dict[str, Any], events: list[dict[str, Any]]
) -> dict[str, Any]:
    """Attach journal start/stop events that overlap a detected gap."""
    overlapping = [
        {"at": iso(e["at"]), "event": e["event"]}
        for e in events
        if gap["from"] <= e["at"] <= gap["to"]
    ]
    result = dict(gap)
    if overlapping:
        # A stop inside the hole, or a start after it began, explains an outage.
        result["explained_by"] = overlapping
        result["unexplained"] = False
    else:
        result["explained_by"] = []
        result["unexplained"] = True
    return result


def build_report(
    db: sqlite3.Connection,
    *,
    now: int | None = None,
    cadence: int = DEFAULT_CADENCE,
    tolerance: int | None = None,
    journal_starts: list[Any] | None = None,
    journal_stops: list[Any] | None = None,
) -> dict[str, Any]:
    """Build the report from an already-open read-only connection."""
    if cadence <= 0:
        raise ValueError("cadence must be positive")
    now = int(now if now is not None else datetime.now(UTC).timestamp())
    tolerance = DEFAULT_TOLERANCE if tolerance is None else int(tolerance)
    if tolerance < 0:
        raise ValueError("tolerance must not be negative")
    warnings: list[str] = []
    events = _parse_events(journal_starts or [], journal_stops or [])

    tables = {
        row[0]
        for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    missing = [t for t in ("progress", "models", "passes") if t not in tables]
    if missing:
        raise ValueError("missing observation tables: " + ", ".join(missing))

    # One short consistent read transaction; no writes are possible on this
    # connection (mode=ro and PRAGMA query_only).
    db.execute("BEGIN")
    try:
        progress = db.execute(
            "SELECT started, watermark, sweep, next_url FROM progress WHERE id=1"
        ).fetchone()
        pass_rows = db.execute(
            "SELECT rowid AS row_id, at, pages, rows_seen, first_seen, changes, "
            "skipped, future, error, lag FROM passes ORDER BY at, rowid"
        ).fetchall()
        model_totals = db.execute(
            "SELECT count(*) AS models, "
            "min(created) AS min_created, max(created) AS max_created, "
            "min(first_seen) AS min_first_seen, max(first_seen) AS max_first_seen "
            "FROM models"
        ).fetchone()
        sql_totals_row = db.execute(
            "SELECT count(*), coalesce(sum(pages),0), coalesce(sum(rows_seen),0), "
            "coalesce(sum(first_seen),0), coalesce(sum(changes),0), "
            "coalesce(sum(skipped),0), coalesce(sum(future),0), "
            "count(error) FROM passes"
        ).fetchone()
        started = _int(progress["started"]) if progress is not None else None
        ends = started + observe.WEEK if started is not None else None
        watermark = _int(progress["watermark"]) if progress is not None else None
        covered_end = (
            min(now, ends) if started is not None and ends is not None else now
        )
        if started is not None:
            created_in_window = int(
                db.execute(
                    "SELECT count(*) FROM models WHERE created >= ? AND created <= ?",
                    (started, covered_end),
                ).fetchone()[0]
            )
            first_observed_in_window = int(
                db.execute(
                    "SELECT count(*) FROM models WHERE first_seen >= ? AND first_seen <= ?",
                    (started, covered_end),
                ).fetchone()[0]
            )
            created_since_start = int(
                db.execute(
                    "SELECT count(*) FROM models WHERE created>=?", (started,)
                ).fetchone()[0]
            )
        else:
            created_in_window = first_observed_in_window = created_since_start = 0
    finally:
        db.rollback()

    if progress is None or started is None:
        warnings.append("progress row missing or malformed; collection bounds unknown")

    elapsed = (
        max(0, covered_end - started)
        if started is not None and covered_end is not None
        else 0
    )
    expected_passes = (elapsed // cadence + 1) if started is not None else 0

    passes: list[dict[str, Any]] = []
    malformed_passes = 0
    for row in pass_rows:
        at = _int(row["at"])
        if at is None:
            malformed_passes += 1
            continue
        passes.append(
            {
                "row_id": row["row_id"],
                "at": at,
                "pages": _int(row["pages"]) or 0,
                "rows_seen": _int(row["rows_seen"]) or 0,
                "first_seen": _int(row["first_seen"]) or 0,
                "changes": _int(row["changes"]) or 0,
                "skipped": _int(row["skipped"]) or 0,
                "future": _int(row["future"]) or 0,
                "error": None if row["error"] in (None, "") else str(row["error"]),
                "lag": _int(row["lag"]),
            }
        )
    if malformed_passes:
        warnings.append(
            f"{malformed_passes} malformed pass row(s) without a valid timestamp excluded from timing analysis"
        )
    if started is not None:
        outside = [p for p in passes if p["at"] < started or p["at"] > ends]
        if outside:
            warnings.append(f"{len(outside)} pass row(s) outside the collection window")

    in_window = [
        p
        for p in passes
        if started is not None and started <= p["at"] <= covered_end
    ]
    timestamps = sorted(p["at"] for p in in_window)
    duplicate_timestamps = len(timestamps) - len(set(timestamps))

    def success(p: dict[str, Any]) -> bool:
        return p["error"] is None

    rate_limited = sum(1 for p in passes if p["error"] == "rate_limited")
    failures = sum(1 for p in passes if p["error"] is not None)
    other_failures = failures - rate_limited

    # -- status ---------------------------------------------------------
    collection_completed = bool(ends is not None and now >= ends)
    in_window_successful = [p for p in in_window if p["error"] is None]
    last_successful_in_window = (
        max(p["at"] for p in in_window_successful)
        if in_window_successful
        else None
    )
    if started is None or not passes:
        sample_status = "empty"
    elif not collection_completed:
        sample_status = "in_progress"
    else:
        covered = (
            last_successful_in_window is not None
            and last_successful_in_window >= ends - (cadence + tolerance)
        )
        sample_status = "completed" if covered else "incomplete"

    # -- hourly UTC bins, including empty hours -------------------------
    bins: dict[str, dict[str, Any]] = {}
    if started is not None:
        cursor_hour = started - (started % 3600)
        last_hour = covered_end - (covered_end % 3600)
        while cursor_hour <= last_hour:
            key = hour_key(cursor_hour)
            partial = (cursor_hour < started) or (cursor_hour + 3600 > covered_end)
            bins[key] = {
                "hour": key,
                "start": cursor_hour,
                "end": cursor_hour + 3600,
                "partial": partial,
                "complete_interval": not partial,
                "passes": 0,
                "successful": 0,
                "rate_limits": 0,
                "other_failures": 0,
                "pages": 0,
                "rows_seen": 0,
                "first_seen": 0,
                "changes": 0,
                "skipped": 0,
                "future": 0,
            }
            cursor_hour += 3600
    for p in passes:
        key = hour_key(p["at"])
        bucket = bins.get(key)
        if bucket is None:
            # Outside the collection window: keep totals only.
            continue
        bucket["passes"] += 1
        if success(p):
            bucket["successful"] += 1
        elif p["error"] == "rate_limited":
            bucket["rate_limits"] += 1
        else:
            bucket["other_failures"] += 1
        for field in ("pages", "rows_seen", "first_seen", "changes", "skipped", "future"):
            bucket[field] += p[field]

    hours = [bins[k] for k in sorted(bins)]
    complete_hours = [h for h in hours if h["complete_interval"]]
    hourly_summary = {
        metric: distribution([h[metric] for h in complete_hours])
        for metric in (
            "passes",
            "successful",
            "rate_limits",
            "other_failures",
            "pages",
            "rows_seen",
            "first_seen",
            "changes",
            "skipped",
            "future",
        )
    }
    empty_hours = [h["hour"] for h in hours if h["passes"] == 0]

    # -- holes ----------------------------------------------------------
    gaps: list[dict[str, Any]] = []
    if started is not None and timestamps:
        # Leading hole: timer should have fired at or near `started`.
        first = timestamps[0]
        if first - started > cadence + tolerance:
            gaps.append(
                _explain_gap(
                    {
                        "from": started,
                        "to": first,
                        "seconds": first - started,
                        "missed_intervals": max(0, (first - started) // cadence - 1),
                        "kind": "leading",
                    },
                    events,
                )
            )
        for a, b in zip(timestamps, timestamps[1:]):
            if b - a > cadence + tolerance:
                gaps.append(
                    _explain_gap(
                        {
                            "from": a,
                            "to": b,
                            "seconds": b - a,
                            "missed_intervals": max(0, (b - a) // cadence - 1),
                            "kind": "between_passes",
                        },
                        events,
                    )
                )
        last = timestamps[-1]
        horizon = covered_end
        if horizon - last > cadence + tolerance:
            gaps.append(
                _explain_gap(
                    {
                        "from": last,
                        "to": horizon,
                        "seconds": horizon - last,
                        "missed_intervals": max(0, (horizon - last) // cadence - 1),
                        "kind": "trailing",
                    },
                    events,
                )
            )
    elif started is not None and now > started + cadence + tolerance:
        # No passes at all inside the window.
        horizon = covered_end
        if horizon - started > cadence + tolerance:
            gaps.append(
                _explain_gap(
                    {
                        "from": started,
                        "to": horizon,
                        "seconds": horizon - started,
                        "missed_intervals": max(0, (horizon - started) // cadence),
                        "kind": "no_passes",
                    },
                    events,
                )
            )

    # -- creation / observation counts ----------------------------------
    # (computed inside the single read transaction above)
    # -- staleness ------------------------------------------------------
    successful_passes = in_window_successful
    last_successful_pass = last_successful_in_window
    completed_sweeps = [
        p["at"]
        for p in successful_passes
        if watermark is not None and p["at"] >= watermark
    ]
    last_completed_sweep = max(completed_sweeps) if completed_sweeps else None
    # The checkpoint is the local start time of the last completed sweep.  Use
    # the later of that timestamp and the pass that completed it.
    reference = last_completed_sweep
    staleness = max(0, now - reference) if reference is not None else None
    last_pass_row = in_window[-1] if in_window else (passes[-1] if passes else None)

    # -- totals and observe --stats equivalence -------------------------
    sql_totals = {
        "passes": int(sql_totals_row[0]),
        "pages": int(sql_totals_row[1]),
        "rows_seen": int(sql_totals_row[2]),
        "first_seen": int(sql_totals_row[3]),
        "changes": int(sql_totals_row[4]),
        "skipped": int(sql_totals_row[5]),
        "future_rows": int(sql_totals_row[6]),
        "failures": int(sql_totals_row[7]),
    }
    stats_equivalent = {
        "passes": sql_totals["passes"],
        "pages": sql_totals["pages"],
        "rows_seen": sql_totals["rows_seen"],
        "first_seen": sql_totals["first_seen"],
        "changes": sql_totals["changes"],
        "skipped": sql_totals["skipped"],
        "future_rows": sql_totals["future_rows"],
        "failures": sql_totals["failures"],
        "started": started,
        "ends": ends,
        "watermark": watermark,
        "created_since_start": (
            created_since_start if started is not None else None
        ),
        "last_pass": last_pass_row["at"] if last_pass_row else None,
        "last_error": last_pass_row["error"] if last_pass_row else None,
        "lag_seconds": last_pass_row["lag"] if last_pass_row else None,
    }
    differences: list[str] = []
    if malformed_passes:
        differences.append(
            "observe --stats counts malformed pass rows in SQL aggregates; the report excludes them from timing analysis only"
        )
    if rate_limited + other_failures != failures:
        differences.append("failure breakdown does not sum to total failures")
    differences.append(
        "observe --stats reports the stored lag at the last pass; source_staleness_seconds is measured against the host clock"
    )
    differences.append(
        "the latest-only models store cannot reconstruct intermediate SHAs, per-file events or changes between checks"
    )

    model_counts = {
        "total_models": int(model_totals["models"]),
        "created_in_window": created_in_window,
        "first_observed_in_window": first_observed_in_window,
        "observed_revision_changes": sql_totals["changes"],
        "created_since_start": stats_equivalent["created_since_start"],
        "min_created": iso(_int(model_totals["min_created"])),
        "max_created": iso(_int(model_totals["max_created"])),
        "min_first_seen": iso(_int(model_totals["min_first_seen"])),
        "max_first_seen": iso(_int(model_totals["max_first_seen"])),
    }

    report = {
        "schema": REPORT_SCHEMA,
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": iso(now),
        "host_clock_utc": iso(now),
        "schema_tables": sorted(tables),
        "collection": {
            "started": iso(started),
            "started_ts": started,
            "ends": iso(ends),
            "ends_ts": ends,
            "watermark": iso(watermark),
            "watermark_ts": watermark,
            "elapsed_covered_seconds": elapsed,
            "collection_completed": collection_completed,
            "sample_status": sample_status,
            "completed_finite_study": sample_status == "completed",
            "seconds_since_planned_end": max(0, now - ends) if ends is not None else None,
        },
        "passes": {
            "cadence_seconds": cadence,
            "gap_tolerance_seconds": tolerance,
            "expected": expected_passes,
            "actual_total": len(passes),
            "actual_in_window": len(in_window),
            "missing": max(0, expected_passes - len(in_window)),
            "successful": sum(1 for p in passes if success(p)),
            "rate_limits": rate_limited,
            "other_failures": other_failures,
            "failures": failures,
            "malformed_rows": malformed_passes,
            "duplicate_timestamps": duplicate_timestamps,
            "first_pass": iso(timestamps[0]) if timestamps else None,
            "last_pass": iso(timestamps[-1]) if timestamps else None,
        },
        "gaps": gaps,
        "empty_hours": empty_hours,
        "hours": hours,
        "hourly_summary_complete_intervals": hourly_summary,
        "percentile_method": "sorted nearest rank: rank = ceil(p/100 * N), 1-based",
        "totals": sql_totals,
        "stats_equivalent": stats_equivalent,
        "reconciliation": {
            "differences": differences,
            "notes": [
                "first_seen counts distinct models seen for the first time, including pre-existing models",
                "created_in_window filters models.created to the covered window",
                "observed_revision_changes counts observed SHA transitions, not file or weight uploads",
            ],
        },
        "model_counts": model_counts,
        "staleness": {
            "now": iso(now),
            "last_pass_at": iso(last_pass_row["at"]) if last_pass_row else None,
            "last_successful_pass_at": iso(last_successful_pass),
            "last_successful_completed_sweep_at": iso(last_completed_sweep),
            "watermark_age_seconds": (
                max(0, now - watermark) if watermark is not None else None
            ),
            "source_staleness_seconds": staleness,
            "last_recorded_lag_seconds": (
                last_pass_row["lag"] if last_pass_row else None
            ),
            "sample_ended": bool(ends is not None and now >= ends),
        },
        "journal_events": [
            {"at": iso(e["at"]), "event": e["event"]} for e in events
        ],
        "limitations": [
            "latest-only model store cannot reconstruct every intermediate SHA or per-file event",
            "revision changes do not prove weight uploads or file changes",
            "no inference about model safety or content coverage follows from listing activity",
            "a completed finite study may still contain holes before its planned end",
        ],
        "warnings": warnings,
    }
    return report


def report_from_path(
    path: str | Path,
    *,
    now: int | None = None,
    cadence: int = DEFAULT_CADENCE,
    tolerance: int | None = None,
    journal_starts: list[Any] | None = None,
    journal_stops: list[Any] | None = None,
) -> dict[str, Any]:
    conn = open_readonly(path)
    try:
        return build_report(
            conn,
            now=now,
            cadence=cadence,
            tolerance=tolerance,
            journal_starts=journal_starts,
            journal_stops=journal_stops,
        )
    finally:
        conn.close()


def to_markdown(report: dict[str, Any]) -> str:
    c = report["collection"]
    p = report["passes"]
    lines = [
        "# RepoBeagle observation sizing report",
        "",
        f"Generated (UTC): {report['generated_at']} · schema v{report['schema_version']}",
        "",
        "## Sample",
        "",
        f"- Status: **{c['sample_status']}**"
        + (" (completed finite study)" if c["completed_finite_study"] else ""),
        f"- Collection bounds: {c['started'] or 'unknown'} → {c['ends'] or 'unknown'}",
        f"- Watermark: {c['watermark'] or 'unknown'}",
        f"- Elapsed covered time: {c['elapsed_covered_seconds']} s",
        f"- Expected passes: {p['expected']} · actual in window: {p['actual_in_window']} "
        f"· missing: {p['missing']}",
        f"- Successful: {p['successful']} · rate limited: {p['rate_limits']} "
        f"· other failures: {p['other_failures']}",
        "",
        "## Hourly activity (complete intervals)",
        "",
        "| Metric | Median | p95 | Max |",
        "| --- | ---: | ---: | ---: |",
    ]
    labels = {
        "passes": "passes",
        "successful": "successful passes",
        "rate_limits": "rate limits",
        "other_failures": "other failures",
        "pages": "pages",
        "rows_seen": "rows seen",
        "first_seen": "first sightings",
        "changes": "observed SHA changes",
        "skipped": "skipped rows",
        "future": "future sightings",
    }
    for metric, label in labels.items():
        d = report["hourly_summary_complete_intervals"][metric]
        fmt = lambda v: "unknown" if v is None else str(v)
        lines.append(
            f"| {label} | {fmt(d['median'])} | {fmt(d['p95'])} | {fmt(d['max'])} |"
        )
    lines.extend(
        [
            "",
            f"Percentile method: {report['percentile_method']}.",
            "",
            "## Holes and empty hours",
            "",
        ]
    )
    if report["gaps"]:
        for gap in report["gaps"]:
            lines.append(
                f"- {gap['from']} → {gap['to']} ({gap['seconds']} s, "
                f"{gap['missed_intervals']} missed interval(s), {gap['kind']}, "
                f"{'unexplained' if gap['unexplained'] else 'explained by journal'})"
            )
    else:
        lines.append("- No gaps beyond tolerance.")
    lines.append(
        "- Empty hours: "
        + (", ".join(report["empty_hours"]) if report["empty_hours"] else "none")
    )
    lines.extend(["", "## Counts and staleness", ""])
    m = report["model_counts"]
    s = report["staleness"]
    lines.extend(
        [
            f"- Models in store: {m['total_models']} · created in window: "
            f"{m['created_in_window']} · first observed in window: "
            f"{m['first_observed_in_window']}",
            f"- Observed revision changes: {m['observed_revision_changes']}",
            f"- Source staleness: {s['source_staleness_seconds']} s "
            f"(last successful completed sweep: "
            f"{s['last_successful_completed_sweep_at'] or 'unknown'})",
            f"- Last recorded lag: {s['last_recorded_lag_seconds']} s",
            "",
            "## Limitations",
            "",
        ]
    )
    lines.extend(f"- {item}" for item in report["limitations"])
    if report["warnings"]:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {item}" for item in report["warnings"])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    parser.add_argument(
        "--now", help="fixed UTC clock (Unix seconds or ISO-8601 with timezone)"
    )
    parser.add_argument("--cadence", type=int, default=DEFAULT_CADENCE)
    parser.add_argument("--tolerance", type=int, default=DEFAULT_TOLERANCE)
    parser.add_argument(
        "--journal-start",
        action="append",
        default=[],
        help="user journal start timestamp (repeatable)",
    )
    parser.add_argument(
        "--journal-stop",
        action="append",
        default=[],
        help="user journal stop timestamp (repeatable)",
    )
    args = parser.parse_args(argv)
    try:
        report = report_from_path(
            args.db,
            now=parse_time(args.now) if args.now else None,
            cadence=args.cadence,
            tolerance=args.tolerance,
            journal_starts=args.journal_start,
            journal_stops=args.journal_stop,
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"observation_report: {exc}", file=sys.stderr)
        return 2
    if args.format == "markdown":
        print(to_markdown(report), end="")
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
