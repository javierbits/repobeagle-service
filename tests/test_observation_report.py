import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from rb_service import observation_report as report
from rb_service.observe import SCHEMA, WEEK, summary

START = 1800000000  # 2027-01-15T08:00:00Z
CADENCE = 600


def utc(ts):
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_db(path, *, started=START, passes=(), models=(), watermark=None):
    Path(path).unlink(missing_ok=True)
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    if started is not None:
        db.execute(
            "INSERT INTO progress VALUES(1,?,?,NULL,NULL)",
            (started, watermark if watermark is not None else started),
        )
    for row in passes:
        db.execute("INSERT INTO passes VALUES(?,?,?,?,?,?,?,?,?)", row)
    for row in models:
        db.execute("INSERT INTO models VALUES(?,?,?,?,?)", row)
    db.commit()
    db.close()


def pass_row(at, *, pages=1, rows=10, first=1, changes=0, skipped=0, future=0, error=None, lag=0):
    return (at, pages, rows, first, changes, skipped, future, error, lag)


class ObservationReportTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.db = self.root / "observations.sqlite3"

    def load(self, **kwargs):
        return report.report_from_path(self.db, **kwargs)

    def test_deterministic_fixed_clock_and_never_mutates(self):
        make_db(
            self.db,
            passes=[
                pass_row(START, first=2, rows=20),
                pass_row(START + CADENCE, first=1, changes=3, rows=12),
            ],
            models=[
                ("owner/a", "a" * 40, START, START - 100, START),
                ("owner/b", "b" * 40, START + 10, START + 5, START + CADENCE),
            ],
        )
        before = hashlib.sha256(self.db.read_bytes()).hexdigest()
        os.chmod(self.db, 0o444)
        first = self.load(now=START + 2 * CADENCE)
        second = self.load(now=START + 2 * CADENCE)
        self.assertEqual(first, second)
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).hexdigest(), before)
        self.assertEqual(first["generated_at"], utc(START + 2 * CADENCE))
        self.assertEqual(first["collection"]["sample_status"], "in_progress")
        self.assertEqual(first["passes"]["actual_in_window"], 2)
        self.assertEqual(first["passes"]["expected"], 3)
        self.assertEqual(first["passes"]["missing"], 1)

    def test_zero_successful_passes_and_empty_state(self):
        make_db(self.db, passes=[])
        out = self.load(now=START + 3 * CADENCE)
        self.assertEqual(out["collection"]["sample_status"], "empty")
        self.assertEqual(out["passes"]["actual_total"], 0)
        self.assertIsNone(out["hourly_summary_complete_intervals"]["passes"]["median"])
        self.assertIsNone(out["staleness"]["source_staleness_seconds"])
        self.assertTrue(out["gaps"])
        self.assertEqual(out["gaps"][0]["kind"], "no_passes")
        self.assertTrue(out["gaps"][0]["unexplained"])
        # All-failed sample still reports unknowns for complete intervals.
        make_db(
            self.db,
            passes=[
                pass_row(START, error="rate_limited", rows=0, first=0),
                pass_row(START + CADENCE, error="HubError", rows=0, first=0),
            ],
        )
        failed = self.load(now=START + CADENCE)
        self.assertEqual(failed["passes"]["successful"], 0)
        self.assertEqual(failed["passes"]["rate_limits"], 1)
        self.assertEqual(failed["passes"]["other_failures"], 1)
        self.assertEqual(failed["staleness"]["last_successful_pass_at"], None)

    def test_missing_progress_row_and_malformed_state(self):
        make_db(self.db, started=None, passes=[pass_row(START, rows=5)])
        out = self.load(now=START + 100)
        self.assertEqual(out["collection"]["sample_status"], "empty")
        self.assertTrue(out["warnings"])
        self.assertEqual(out["totals"]["rows_seen"], 5)

        make_db(
            self.db,
            started=START,
            passes=[
                (None, 1, 2, 0, 0, 0, 0, None, 0),
                pass_row(START, rows=-5, first=-1),
                pass_row(START, rows=7),
            ],
        )
        malformed = self.load(now=START + CADENCE)
        self.assertEqual(malformed["passes"]["malformed_rows"], 1)
        self.assertEqual(malformed["passes"]["duplicate_timestamps"], 1)
        self.assertEqual(malformed["passes"]["actual_total"], 2)
        self.assertTrue(any("malformed" in w for w in malformed["warnings"]))

    def test_hourly_bins_partial_edges_and_nearest_rank(self):
        # Start at 08:10, run through 11:10: 08 and 11 are partial, 09 and 10 complete.
        start = START + 600
        rows = []
        for hour in range(3):
            base = start - 600 + hour * 3600
            for i in range(6):
                at = base + i * CADENCE
                if at < start:
                    continue
                rows.append(
                    pass_row(
                        at,
                        pages=1,
                        rows=10 * (hour + 1),
                        first=hour + 1,
                        changes=hour,
                    )
                )
        # Add an explicit empty complete hour at 12:00.
        make_db(self.db, started=start, passes=rows, watermark=start)
        out = self.load(now=start + 4 * 3600 + 600)
        hours = {h["hour"]: h for h in out["hours"]}
        self.assertTrue(hours["2027-01-15T08:00Z"]["partial"])
        self.assertFalse(hours["2027-01-15T09:00Z"]["partial"])
        self.assertTrue(hours["2027-01-15T09:00Z"]["complete_interval"])
        self.assertTrue(hours["2027-01-15T12:00Z"]["partial"])
        self.assertIn("2027-01-15T12:00Z", out["empty_hours"])
        complete = [h for h in out["hours"] if h["complete_interval"]]
        self.assertEqual(len(complete), 3)
        summary = out["hourly_summary_complete_intervals"]["passes"]
        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["max"], 6)
        # nearest rank for [6, 6]: rank ceil(0.5*2)=1 -> 6
        self.assertEqual(summary["median"], 6)
        self.assertEqual(summary["p95"], 6)

    def test_gaps_journal_explanation_and_completed_study(self):
        # Pass at start, then outage until +3h, then pass; stop/start journal events.
        outage_end = START + 3 * 3600
        make_db(
            self.db,
            passes=[
                pass_row(START),
                pass_row(outage_end),
                pass_row(outage_end + CADENCE),
            ],
        )
        out = self.load(
            now=outage_end + 2 * CADENCE,
            journal_stops=[utc(START + 900)],
            journal_starts=[utc(outage_end - 60)],
        )
        between = [g for g in out["gaps"] if g["kind"] == "between_passes"]
        self.assertEqual(len(between), 1)
        self.assertFalse(between[0]["unexplained"])
        self.assertEqual(len(between[0]["explained_by"]), 2)

        # Unexplained gap is flagged, and missing hour is reported.
        plain = self.load(now=outage_end + 2 * CADENCE)
        self.assertTrue([g for g in plain["gaps"] if g["kind"] == "between_passes"][0]["unexplained"])
        self.assertIn("2027-01-15T09:00Z", plain["empty_hours"])

        # Completed finite study does not report a trailing hole after its end.
        completed_rows = [
            pass_row(START + i * CADENCE) for i in range(0, WEEK // CADENCE + 1)
        ]
        make_db(self.db, started=START, passes=completed_rows, watermark=START + WEEK)
        done = self.load(now=START + WEEK + 86400)
        self.assertEqual(done["collection"]["sample_status"], "completed")
        self.assertTrue(done["collection"]["completed_finite_study"])
        self.assertEqual(done["gaps"], [])
        self.assertFalse(done["staleness"]["sample_ended"] is False)

    def test_partial_pagination_and_duplicate_passes(self):
        make_db(
            self.db,
            passes=[
                pass_row(START, pages=3, rows=1500, first=500, error=None),
                pass_row(START + 30, pages=1, rows=200, first=10, error="rate_limited"),
                pass_row(START + 30, pages=1, rows=200, first=10, error="rate_limited"),
                pass_row(START + CADENCE, pages=2, rows=400, first=5, changes=9),
            ],
            watermark=START,
        )
        out = self.load(now=START + CADENCE)
        self.assertEqual(out["totals"]["passes"], 4)
        self.assertEqual(out["totals"]["pages"], 7)
        self.assertEqual(out["passes"]["duplicate_timestamps"], 1)
        self.assertEqual(out["passes"]["rate_limits"], 2)
        self.assertEqual(out["passes"]["successful"], 2)
        self.assertEqual(out["model_counts"]["observed_revision_changes"], 9)

    def test_creation_counts_and_stats_equivalence(self):
        make_db(
            self.db,
            passes=[
                pass_row(START, first=2, rows=20, changes=0),
                pass_row(START + CADENCE, first=1, rows=10, changes=4),
            ],
            models=[
                ("owner/a", "a" * 40, START, START - 50, START),
                ("owner/b", "b" * 40, START + 20, START + CADENCE - 1, START + CADENCE),
                ("owner/c", "c" * 40, START + 1000, START - 10, START - 10),
            ],
            watermark=START + CADENCE,
        )
        out = self.load(now=START + CADENCE)
        # created >= start and <= covered_end
        self.assertEqual(out["model_counts"]["created_in_window"], 1)
        self.assertEqual(out["model_counts"]["first_observed_in_window"], 2)
        self.assertEqual(out["model_counts"]["created_since_start"], 1)
        self.assertEqual(out["model_counts"]["observed_revision_changes"], 4)

        raw = sqlite3.connect(self.db)
        try:
            stats = summary(raw)
        finally:
            raw.close()
        eq = out["stats_equivalent"]
        for key in (
            "passes",
            "pages",
            "rows_seen",
            "first_seen",
            "changes",
            "skipped",
            "future_rows",
            "failures",
            "started",
            "ends",
            "watermark",
            "created_since_start",
            "last_pass",
            "last_error",
            "lag_seconds",
        ):
            self.assertEqual(eq[key], stats[key], key)

    def test_staleness_uses_completed_sweep_not_last_lag(self):
        make_db(
            self.db,
            passes=[
                pass_row(START, lag=0),
                pass_row(START + CADENCE, lag=5),
                pass_row(START + 2 * CADENCE, error="rate_limited", lag=1200),
            ],
            watermark=START + CADENCE,
        )
        out = self.load(now=START + 4 * CADENCE)
        self.assertEqual(out["staleness"]["last_successful_completed_sweep_at"], utc(START + CADENCE))
        self.assertEqual(out["staleness"]["source_staleness_seconds"], 3 * CADENCE)
        self.assertEqual(out["staleness"]["last_recorded_lag_seconds"], 1200)

    def test_markdown_and_cli_fixed_clock(self):
        make_db(
            self.db,
            passes=[pass_row(START), pass_row(START + CADENCE)],
            watermark=START + CADENCE,
        )
        md = report.to_markdown(self.load(now=START + 2 * CADENCE))
        self.assertIn("RepoBeagle observation sizing report", md)
        self.assertIn("| Metric | Median | p95 | Max |", md)
        self.assertIn("in_progress", md)
        from rb_service.observation_report import main
        import contextlib, io

        with contextlib.redirect_stdout(io.StringIO()):
                rc = main(
                [
                    "--db",
                    str(self.db),
                    "--now",
                    str(START + 2 * CADENCE),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)

    def test_missing_database_is_not_created(self):
        missing = self.root / "missing.sqlite3"
        with self.assertRaises(FileNotFoundError):
            report.report_from_path(missing, now=START)
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
