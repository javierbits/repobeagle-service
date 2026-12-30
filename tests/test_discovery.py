import tempfile
import unittest
from pathlib import Path

from rb_service import discovery
from rb_service.db import State
from rb_service.providers.base import (
    Budget,
    ChangePage,
    ChangeRecord,
    RepoRef,
    utc_iso,
)

A = "a" * 40
B = "b" * 40
C = "c" * 40
NOW = 1800000000.0


def record(repo="owner/model", sha=A, modified=NOW, created=NOW - 86400, visibility="public"):
    return ChangeRecord(
        repo=RepoRef.from_key(repo),
        sha=sha,
        modified_at=utc_iso(modified) if isinstance(modified, (int, float)) else modified,
        created_at=utc_iso(created) if isinstance(created, (int, float)) else created,
        visibility=visibility,
    )


class FakeAdapter:
    provider = "huggingface"
    adapter_version = "fake-v1"

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def list_changes(self, cursor, budget, *, limit=500):
        self.calls.append(cursor)
        page = self.pages.get(cursor)
        if callable(page):
            page = page(cursor, budget)
        if isinstance(page, Exception):
            raise page
        return page


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.state = State(Path(self.td.name) / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_full_sweep_emits_candidates_not_jobs_and_watermark_is_local_start(self):
        pages = {
            None: ChangePage(
                records=[record(sha=A, modified=NOW - 10)],
                next_cursor="page2",
            ),
            "page2": ChangePage(
                records=[
                    record("owner/other", sha=B, modified=NOW - 10),  # equal timestamp across pages
                    record("owner/third", sha=C, modified=NOW - 20),
                ],
                next_cursor=None,
            ),
        }
        adapter = FakeAdapter(pages)
        result = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW, max_pages=5)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["candidates"], 3)
        self.assertEqual(result["duplicates"], 0)
        self.assertEqual(result["complete_watermark"], utc_iso(NOW))
        checkpoint = self.state.get_discovery_checkpoint("huggingface", "recent")
        self.assertEqual(checkpoint["status"], "completed")
        self.assertIsNone(checkpoint["cursor"])
        self.assertEqual(self.state.queue_size(), 0)
        self.assertEqual(len(self.state.list_discovery_candidates()), 3)
        # Second sweep starts fresh; same SHAs are new sightings with new sweep id.
        result2 = discovery.run_sweep(
            self.state, adapter, "huggingface", now=NOW + 600, max_pages=5
        )
        self.assertEqual(result2["status"], "completed")
        self.assertEqual(len(self.state.list_discovery_candidates(limit=100)), 6)

    def test_catalog_sweep_resumes_dedupes_and_detects_new_revisions(self):
        pages = {
            None: ChangePage(
                records=[record(sha=A, modified=NOW - 10)],
                next_cursor="page2",
            ),
            "page2": ChangePage(
                records=[record("owner/other", sha=B, modified=NOW - 20)],
                next_cursor=None,
            ),
        }
        adapter = FakeAdapter(pages)
        partial = discovery.run_sweep(
            self.state, adapter, "huggingface", stream="catalog", now=NOW, max_pages=1
        )
        self.assertEqual(partial["status"], "incomplete")
        self.assertEqual(partial["cursor"], "page2")
        self.assertEqual(partial["candidates"], 1)
        resumed = discovery.run_sweep(
            self.state, adapter, "huggingface", stream="catalog", now=NOW + 30, max_pages=3
        )
        self.assertEqual(resumed["status"], "completed")
        self.assertEqual(resumed["candidates"], 1)
        self.assertEqual(adapter.calls[-1], "page2")
        rows = self.state.list_discovery_candidates(limit=10)
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["source"] for row in rows}, {"catalog"})
        # A fresh full sweep ignores unchanged repo/SHA pairs.
        repeat = discovery.run_sweep(
            self.state, adapter, "huggingface", stream="catalog", now=NOW + 600, max_pages=5
        )
        self.assertEqual(repeat["status"], "completed")
        self.assertEqual(repeat["candidates"], 0)
        self.assertEqual(repeat["duplicates"], 2)
        self.assertEqual(len(self.state.list_discovery_candidates(limit=10)), 2)
        # A changed revision creates one new candidate.
        pages[None] = ChangePage(
            records=[record(sha=A, modified=NOW + 700)],
            next_cursor="page2",
        )
        pages["page2"] = ChangePage(
            records=[record("owner/other", sha=C, modified=NOW + 690)],
            next_cursor=None,
        )
        changed = discovery.run_sweep(
            self.state, adapter, "huggingface", stream="catalog", now=NOW + 700, max_pages=5
        )
        self.assertEqual(changed["status"], "completed")
        self.assertEqual(changed["candidates"], 2)
        self.assertEqual(len(self.state.list_discovery_candidates(limit=10)), 4)

    def test_initial_recent_window_stops_before_full_catalog_backfill(self):
        pages = {
            None: ChangePage(
                records=[
                    record("owner/fresh", sha=A, modified=NOW - 10),
                    record("owner/old", sha=B, modified=NOW - 100000),
                ],
                next_cursor="page2",
            ),
            "page2": ChangePage(
                records=[record("owner/never", sha=C, modified=NOW - 200000)], next_cursor=None
            ),
        }
        adapter = FakeAdapter(pages)
        result = discovery.run_sweep(
            self.state,
            adapter,
            "huggingface",
            now=NOW,
            max_pages=5,
            initial_window_seconds=86400,
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["candidates"], 1)
        self.assertEqual(adapter.calls, [None])
        self.assertEqual(
            [row["repo"] for row in self.state.list_discovery_candidates(limit=10)],
            ["owner/fresh"],
        )

    def test_page_cap_resume_and_replay_idempotence(self):
        pages = {
            None: ChangePage(records=[record(sha=A, modified=NOW - 10)], next_cursor="page2"),
            "page2": ChangePage(
                records=[record("owner/other", sha=B, modified=NOW - 20)], next_cursor=None
            ),
        }
        adapter = FakeAdapter(pages)
        partial = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW, max_pages=1)
        self.assertEqual(partial["status"], "incomplete")
        self.assertEqual(partial["reason"], "page_cap")
        self.assertEqual(partial["cursor"], "page2")
        checkpoint = self.state.get_discovery_checkpoint("huggingface", "recent")
        self.assertEqual(checkpoint["status"], "in_progress")
        self.assertEqual(checkpoint["cursor"], "page2")
        self.assertIsNone(checkpoint["complete_watermark"])
        self.assertEqual(len(self.state.list_discovery_candidates()), 1)
        # Resume uses the persisted cursor and completes.
        resumed = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW + 30, max_pages=3)
        self.assertEqual(resumed["status"], "completed")
        self.assertEqual(resumed["candidates"], 1)
        self.assertEqual(adapter.calls[-1], "page2")
        self.assertEqual(resumed["complete_watermark"], checkpoint["sweep_started"])
        self.assertEqual(len(self.state.list_discovery_candidates()), 2)

        # Replaying an identical page with the same sweep/cursor is idempotent.
        row = {
            "provider": "huggingface",
            "host": "huggingface.co",
            "repo": "owner/model",
            "sha": A,
            "modified_at": utc_iso(NOW - 10),
            "created_at": utc_iso(NOW - 86400),
            "visibility": "public",
            "future": False,
            "first_observed": utc_iso(NOW),
            "sweep_id": "replay-sweep",
            "cursor_digest": "cursor-1",
            "row_identity": "row-1",
            "event_key": "event-1",
        }
        first = self.state.record_discovery_page(
            "huggingface",
            "recent",
            [row],
            cursor="p2",
            complete_watermark=None,
            sweep_id="replay-sweep",
            sweep_started=utc_iso(NOW),
            status="in_progress",
            reason=None,
            expected_cursor=None,
            expected_sweep_id=None,
            check_expected=False,
            now=utc_iso(NOW),
        )
        self.assertTrue(first["saved"])
        replay = self.state.record_discovery_page(
            "huggingface",
            "recent",
            [row],
            cursor="p2",
            complete_watermark=None,
            sweep_id="replay-sweep",
            sweep_started=utc_iso(NOW),
            status="in_progress",
            reason=None,
            expected_cursor="p2",
            expected_sweep_id="replay-sweep",
            check_expected=True,
            now=utc_iso(NOW),
        )
        self.assertTrue(replay["saved"])
        self.assertEqual(replay["inserted"], 0)

    def test_future_timestamps_are_diagnostic_and_do_not_advance_watermark(self):
        pages = {None: ChangePage(records=[record(sha=A, modified=NOW + 86400)], next_cursor=None)}
        result = discovery.run_sweep(self.state, FakeAdapter(pages), "huggingface", now=NOW)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["future"], 1)
        self.assertEqual(result["candidates"], 0)
        self.assertEqual(result["complete_watermark"], utc_iso(NOW))
        rows = self.state.conn.execute("SELECT future,state FROM discovery_candidates").fetchall()
        self.assertEqual([(r["future"], r["state"]) for r in rows], [(1, "future_diagnostic")])
        self.assertEqual(self.state.list_discovery_candidates(), [])

    def test_missing_timestamp_disorder_and_unordered_page_keep_incomplete(self):
        missing = FakeAdapter(
            {None: ChangePage(records=[record(sha=A, modified=None)], next_cursor=None)}
        )
        result = discovery.run_sweep(self.state, missing, "huggingface", now=NOW)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["reason"], "missing_timestamp")
        checkpoint = self.state.get_discovery_checkpoint("huggingface", "recent")
        self.assertIsNone(checkpoint["complete_watermark"])
        self.assertEqual(checkpoint["status"], "incomplete")

        disorder = FakeAdapter(
            {
                None: ChangePage(
                    records=[
                        record(sha=A, modified=NOW - 100),
                        record("owner/other", sha=B, modified=NOW - 50),
                    ],
                    next_cursor=None,
                )
            }
        )
        result = discovery.run_sweep(self.state, disorder, "huggingface", now=NOW + 10)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["reason"], "disorder")
        checkpoint = self.state.get_discovery_checkpoint("huggingface", "recent")
        self.assertIsNone(checkpoint["complete_watermark"])

    def test_rate_limit_preserves_checkpoint_and_resumes(self):
        calls = {"n": 0}

        def handler(cursor, budget):
            calls["n"] += 1
            if calls["n"] == 1:
                return ChangePage(records=[record(sha=A, modified=NOW - 10)], next_cursor="page2")
            if calls["n"] == 2:
                return ChangePage(complete=False, reason="rate limited", error_class="rate_limited")
            return ChangePage(
                records=[record("owner/other", sha=B, modified=NOW - 20)], next_cursor=None
            )

        adapter = FakeAdapter({None: handler, "page2": handler})
        first = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW, max_pages=5)
        self.assertEqual(first["status"], "incomplete")
        self.assertEqual(first["reason"], "rate_limited")
        checkpoint = self.state.get_discovery_checkpoint("huggingface", "recent")
        self.assertEqual(checkpoint["cursor"], "page2")
        self.assertEqual(checkpoint["status"], "incomplete")
        self.assertEqual(checkpoint["reason"], "rate_limited")
        self.assertIsNone(checkpoint["complete_watermark"])
        resumed = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW + 60, max_pages=5)
        self.assertEqual(resumed["status"], "completed")
        self.assertEqual(resumed["complete_watermark"], checkpoint["sweep_started"])

    def test_expired_cursor_resets_to_last_complete_checkpoint(self):
        # Establish a complete watermark first.
        adapter = FakeAdapter(
            {
                None: ChangePage(records=[record(sha=A, modified=NOW - 100)], next_cursor="page2"),
                "page2": ChangePage(
                    records=[record("owner/other", sha=B, modified=NOW - 200)], next_cursor=None
                ),
            }
        )
        done = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW)
        self.assertEqual(done["status"], "completed")
        # Start a sweep that stops at page cap with cursor "page2", then expire it.
        adapter.pages["page2"] = ChangePage(
            complete=False, reason="not found", error_class="not_found"
        )
        capped = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW + 600, max_pages=1)
        self.assertEqual(capped["reason"], "page_cap")
        expired = discovery.run_sweep(
            self.state, adapter, "huggingface", now=NOW + 900, max_pages=1
        )
        self.assertEqual(expired["status"], "incomplete")
        # Cursor was at page2 when the next page failed; reset to complete checkpoint.
        self.assertTrue(expired["reset"])
        self.assertEqual(expired["reason"], "cursor_reset")
        self.assertIsNone(expired["cursor"])
        checkpoint = self.state.get_discovery_checkpoint("huggingface", "recent")
        self.assertIsNone(checkpoint["cursor"])
        self.assertEqual(checkpoint["complete_watermark"], utc_iso(NOW))
        self.assertEqual(checkpoint["status"], "incomplete")
        # Next sweep replays from the beginning idempotently and completes.
        adapter.pages["page2"] = ChangePage(
            records=[record("owner/other", sha=B, modified=NOW - 200)], next_cursor=None
        )
        replayed = discovery.run_sweep(self.state, adapter, "huggingface", now=NOW + 1200)
        self.assertEqual(replayed["status"], "completed")
        self.assertTrue(replayed["reset"])

    def test_timeout_and_concurrent_checkpoint_conflict(self):
        timed = discovery.run_sweep(
            self.state,
            FakeAdapter({None: ChangePage(records=[record()], next_cursor=None)}),
            "huggingface",
            now=NOW,
            budget=Budget(deadline_seconds=0.0, started=0.0, clock=lambda: 1.0),
        )
        self.assertEqual(timed["status"], "incomplete")
        self.assertEqual(timed["reason"], "budget_exceeded")
        # Conditional update rejects a second writer with stale expectations.
        ok = self.state.save_discovery_checkpoint(
            "github",
            "recent",
            cursor="p2",
            complete_watermark=None,
            sweep_id="s1",
            sweep_started=utc_iso(NOW),
            status="in_progress",
            reason=None,
            expected_cursor=None,
            expected_sweep_id=None,
            check_expected=True,
            now=utc_iso(NOW),
        )
        self.assertTrue(ok)
        stale = self.state.save_discovery_checkpoint(
            "github",
            "recent",
            cursor="p3",
            complete_watermark=None,
            sweep_id="s1",
            sweep_started=utc_iso(NOW),
            status="in_progress",
            reason=None,
            expected_cursor=None,
            expected_sweep_id=None,
            check_expected=True,
            now=utc_iso(NOW),
        )
        self.assertFalse(stale)

    def test_enqueue_recent_skips_private_and_records_visibility(self):
        pages = {
            None: ChangePage(
                records=[record(sha=A, modified=NOW - 10, visibility="private")],
                next_cursor=None,
            )
        }
        result = discovery.run_sweep(self.state, FakeAdapter(pages), "huggingface", now=NOW)
        self.assertEqual(result["candidates"], 1)
        enqueued = discovery.enqueue_recent(self.state, spec="legacy", action="download", now=NOW)
        self.assertEqual(enqueued["enqueued"], 0)
        self.assertEqual(enqueued["non_public"], 1)
        self.assertEqual(self.state.queue_size(), 0)
        repo = self.state.repository("owner/model")
        self.assertEqual(repo["visibility"], "private")

    def test_enqueue_recent_enqueues_public_once_and_respects_queue_cap(self):
        pages = {
            None: ChangePage(
                records=[
                    record("owner/one", sha=A, modified=NOW - 10),
                    record("owner/two", sha=B, modified=NOW - 20),
                ],
                next_cursor=None,
            )
        }
        discovery.run_sweep(self.state, FakeAdapter(pages), "huggingface", now=NOW)
        first = discovery.enqueue_recent(
            self.state, spec="legacy", action="download", now=NOW, max_queue_jobs=1
        )
        self.assertEqual(first["enqueued"], 1)
        self.assertEqual(first["queue_full"], 1)
        self.assertEqual(self.state.queue_size(), 1)
        second = discovery.enqueue_recent(
            self.state, spec="legacy", action="download", now=NOW, max_queue_jobs=10
        )
        self.assertEqual(second["enqueued"], 1)
        self.assertEqual(self.state.queue_size(), 2)
        third = discovery.enqueue_recent(
            self.state, spec="legacy", action="download", now=NOW, max_queue_jobs=10
        )
        self.assertEqual(third["enqueued"], 0)
        self.assertEqual(self.state.queue_size(), 2)

    def test_enqueue_recent_keeps_newest_revision_and_supersedes_older(self):
        pages = {
            None: ChangePage(
                records=[
                    record("owner/model", sha=B, modified=NOW - 10),
                    record("owner/model", sha=A, modified=NOW - 100),
                ],
                next_cursor=None,
            )
        }
        discovery.run_sweep(self.state, FakeAdapter(pages), "huggingface", now=NOW)
        result = discovery.enqueue_recent(
            self.state, spec="legacy", action="download", now=NOW, max_queue_jobs=10
        )
        self.assertEqual(result["enqueued"], 1)
        self.assertEqual(result["stale"], 1)
        row = self.state.conn.execute("SELECT sha FROM queue").fetchone()
        self.assertEqual(row["sha"], B)
        repo = self.state.repository("owner/model")
        self.assertEqual(repo["latest_observed_sha"], B)
        remaining = self.state.list_recent_candidates()
        self.assertEqual(remaining, [])


if __name__ == "__main__":
    unittest.main()
