import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from rb_service import poller
from rb_service.db import State

A = "a" * 40
B = "b" * 40
C = "c" * 40
D = "d" * 40
E = "e" * 40


def scan_result(repo, sha):
    return {
        "repo": repo,
        "sha": sha,
        "report": {},
        "meta": {
            "report_digest": "d" * 64,
            "action": "load",
            "outcome": "ALLOW",
            "scanner_version": "v1",
            "tools": {"agent": {"ok": True}},
            "ruleset": "r",
            "profile": "balanced",
        },
        "verdict": "GREEN",
        "counts": {},
        "complete": True,
        "tools_ok": True,
        "coverage": {},
        "missing_checks": [],
        "report_path": "results/x.json",
        "scanned_at": "2026-12-22T10:00:00Z",
        "exit_code": 0,
        "raw_bytes": 10,
    }


def parse_ts(value):
    return datetime.fromisoformat(value).astimezone(UTC)


class WorkerSchedulingTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)

    def enqueue(self, count):
        shas = [A, B, C, D, E]
        for i in range(count):
            self.state.enqueue(f"owner/model-{i}", shas[i])

    def test_single_worker_never_holds_more_than_one_lease_and_refills(self):
        self.enqueue(4)
        observed = []

        def fake_scan(repo, sha, **kwargs):
            count = self.state.conn.execute(
                "SELECT COUNT(*) FROM queue WHERE lease IS NOT NULL"
            ).fetchone()[0]
            observed.append(count)
            return scan_result(repo, sha)

        with mock.patch.object(poller, "run_scan", side_effect=fake_scan):
            summary = poller.process_queue(
                self.state,
                out_dir=self.root / "out",
                workers=1,
                limit=3,
                timeout=180,
                log=lambda _: None,
            )
        self.assertEqual(summary["claimed"], 3)
        self.assertEqual(summary["scanned"], 3)
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(summary["lost_leases"], 0)
        self.assertEqual(observed, [1, 1, 1])
        self.assertEqual(self.state.queue_size(), 1)

    def test_two_workers_hold_at_most_two_leases_and_run_concurrently(self):
        self.enqueue(5)
        lock = threading.Lock()
        active = 0
        max_active = 0
        max_leases = 0
        release = threading.Event()

        def fake_scan(repo, sha, **kwargs):
            nonlocal active, max_active, max_leases
            with lock:
                active += 1
                max_active = max(max_active, active)
                leases = self.state.conn.execute(
                    "SELECT COUNT(*) FROM queue WHERE lease IS NOT NULL"
                ).fetchone()[0]
                max_leases = max(max_leases, leases)
            if active >= 2:
                release.set()
            release.wait(timeout=2)
            time.sleep(0.01)
            with lock:
                active -= 1
            return scan_result(repo, sha)

        with mock.patch.object(poller, "run_scan", side_effect=fake_scan):
            summary = poller.process_queue(
                self.state,
                out_dir=self.root / "out",
                workers=2,
                limit=5,
                timeout=180,
                log=lambda _: None,
            )
        self.assertEqual(summary["claimed"], 5)
        self.assertEqual(summary["scanned"], 5)
        self.assertEqual(max_active, 2)
        self.assertLessEqual(max_leases, 2)

    def test_claim_lease_outlives_job_timeout(self):
        self.enqueue(1)
        observed = {}

        def fake_scan(repo, sha, **kwargs):
            row = self.state.conn.execute(
                "SELECT claimed_at, expires FROM queue WHERE lease IS NOT NULL"
            ).fetchone()
            observed["ttl"] = (
                parse_ts(row["expires"]) - parse_ts(row["claimed_at"])
            ).total_seconds()
            return scan_result(repo, sha)

        with mock.patch.object(poller, "run_scan", side_effect=fake_scan):
            summary = poller.process_queue(
                self.state,
                out_dir=self.root / "out",
                workers=1,
                limit=1,
                timeout=600,
                log=lambda _: None,
            )
        self.assertEqual(summary["scanned"], 1)
        self.assertGreaterEqual(observed["ttl"], 720)
        self.assertEqual(self.state.queue_size(), 0)

    def test_recorded_started_at_is_execution_start_not_claim_time(self):
        self.enqueue(1)
        original_claim = self.state.claim

        def old_claim(*args, **kwargs):
            rows = original_claim(*args, **kwargs)
            for row in rows:
                row["claimed_at"] = "2020-01-01T00:00:00Z"
            return rows

        with (
            mock.patch.object(self.state, "claim", side_effect=old_claim),
            mock.patch.object(
                poller,
                "run_scan",
                side_effect=lambda repo, sha, **kwargs: scan_result(repo, sha),
            ),
        ):
            summary = poller.process_queue(
                self.state,
                out_dir=self.root / "out",
                workers=1,
                limit=1,
                timeout=180,
                log=lambda _: None,
            )
        self.assertEqual(summary["scanned"], 1)
        row = self.state.conn.execute("SELECT started_at, ended_at FROM scans").fetchone()
        self.assertNotEqual(row["started_at"], "2020-01-01T00:00:00Z")
        self.assertGreater(parse_ts(row["started_at"]), parse_ts("2020-01-01T00:00:00Z"))
        self.assertGreaterEqual(parse_ts(row["ended_at"]), parse_ts(row["started_at"]))


if __name__ == "__main__":
    unittest.main()
