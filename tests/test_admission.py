import tempfile
import unittest
from pathlib import Path

from rb_service import admission
from rb_service.admission import AdmissionConfig, AdmissionView, decide, simulate
from rb_service.db import State

REPO = "owner/model"
A = "a" * 40
B = "b" * 40
NOW = 1800000000.0


def event(repo=REPO, sha=A, **fields):
    base = {
        "repo": repo,
        "sha": sha,
        "spec": "legacy",
        "action": "download",
        "visibility": "public",
        "observed_at": admission._iso(NOW),
        "estimated_bytes": 1000,
    }
    base.update(fields)
    return base


class QueueAgingTests(unittest.TestCase):
    def test_aged_low_priority_beats_new_high_priority(self):
        with tempfile.TemporaryDirectory() as td:
            state = State(Path(td) / "state.sqlite3")
            try:
                state.enqueue("old/model", A, priority=10)
                state.conn.execute(
                    "UPDATE queue SET enqueued_at=? WHERE repo=?",
                    ("2026-12-23T00:00:00Z", "old/model"),
                )
                state.enqueue("new/model", B, priority=50)
                state.enqueue("medium/model", "c" * 40, priority=40)
                state.conn.execute(
                    "UPDATE queue SET enqueued_at=? WHERE repo=?",
                    ("2026-12-23T01:00:00Z", "medium/model"),
                )
                row = state.claim(1, now="2026-12-23T10:00:00Z")[0]
                self.assertEqual(row["repo"], "old/model")
            finally:
                state.close()


class DecisionTests(unittest.TestCase):
    def test_priority_bands_aging_and_popularity(self):
        cfg = AdmissionConfig()
        self.assertEqual(
            decide(event(incident=True), AdmissionView(), cfg, now=NOW)["priority"], 100
        )
        trusted = decide(
            event(previously_trusted=True, change_class="code_or_loader_change"),
            AdmissionView(),
            cfg,
            now=NOW,
        )
        self.assertEqual(trusted["priority"], 100)
        watched = decide(event(watched=True), AdmissionView(), cfg, now=NOW)
        self.assertEqual(watched["priority"], 80)
        curated = decide(event(curated=True), AdmissionView(), cfg, now=NOW)
        self.assertEqual(curated["priority"], 50)
        untracked = decide(event(), AdmissionView(), cfg, now=NOW)
        self.assertEqual(untracked["priority"], 10)
        self.assertFalse(untracked["trust_granted"])
        self.assertEqual(untracked["priority_detail"]["trust_granted"], False)
        # Aging raises priority after waiting; popularity affects urgency only.
        aged = decide(
            event(watched=True, observed_at=admission._iso(NOW - 7200)),
            AdmissionView(),
            cfg,
            now=NOW,
        )
        self.assertEqual(aged["priority"], 82)
        popular = decide(event(curated=True, stars=1_000_000), AdmissionView(), cfg, now=NOW)
        self.assertEqual(popular["priority"], 55)
        self.assertFalse(popular["trust_granted"])

    def test_hold_reuse_merge_repair_and_eligibility(self):
        cfg = AdmissionConfig()
        view = AdmissionView()
        for bad in (
            event(deleted=True),
            event(visibility="private"),
            event(spec=""),
            event(action=None),
        ):
            self.assertEqual(decide(bad, view, cfg, now=NOW)["decision"], "hold")
        future = decide(event(eligible_at=admission._iso(NOW + 600)), view, cfg, now=NOW)
        self.assertEqual((future["decision"], future["reason"]), ("defer", "not_yet_eligible"))
        self.assertEqual(future["earliest_eligible"], admission._iso(NOW + 600))

        reuse_view = AdmissionView(valid_evidence={(REPO, A, "legacy")})
        reused = decide(event(), reuse_view, cfg, now=NOW)
        self.assertEqual(
            (reused["decision"], reused["reason"]), ("reuse", "valid_current_evidence")
        )

        merge_view = AdmissionView(active_work={(REPO, A, "legacy")})
        merged = decide(event(), merge_view, cfg, now=NOW)
        self.assertEqual((merged["decision"], merged["reason"]), ("merge", "same_work_active"))

        partial_view = AdmissionView(partial_attempts={(REPO, A, "legacy"): 1})
        repair = decide(event(), partial_view, cfg, now=NOW)
        self.assertEqual(repair["decision"], "repair")
        self.assertGreaterEqual(repair["priority"], cfg.repair_priority)
        exhausted_view = AdmissionView(partial_attempts={(REPO, A, "legacy"): 2})
        exhausted = decide(event(), exhausted_view, cfg, now=NOW)
        self.assertEqual(exhausted["decision"], "defer")
        self.assertEqual(exhausted["reason"], "partial_repair_exhausted")
        not_repairable = decide(
            event(repairable=False),
            AdmissionView(partial_attempts={(REPO, A, "legacy"): 1}),
            cfg,
            now=NOW,
        )
        self.assertEqual(not_repairable["decision"], "defer")
        pending = decide(event(previous_head=B), AdmissionView(), cfg, now=NOW)
        self.assertTrue(pending["assessment_pending"])

    def test_capacity_circuits_and_reserved_regressions(self):
        cfg = AdmissionConfig(
            max_queue_jobs=4,
            max_queue_bytes=10_000,
            max_per_publisher=2,
            max_provider_share=0.5,
            reserve_priority=80,
            reserve_slots=2,
            reserve_bytes=2_000,
            curated_reserve_slots=0,
        )
        full = AdmissionView(pending_jobs=4, pending_bytes=5_000)
        deferred = decide(event(), full, cfg, now=NOW)
        self.assertEqual((deferred["decision"], deferred["reason"]), ("defer", "queue_job_cap"))
        bytes_full = AdmissionView(pending_jobs=1, pending_bytes=9_500)
        self.assertEqual(
            decide(event(estimated_bytes=1000), bytes_full, cfg, now=NOW)["reason"],
            "queue_byte_cap",
        )
        burst = AdmissionView(pending_jobs=1, by_publisher={"owner": 2})
        self.assertEqual(decide(event(), burst, cfg, now=NOW)["reason"], "publisher_burst_cap")
        fair = AdmissionView(pending_jobs=1, by_provider={"huggingface": 2})
        self.assertEqual(decide(event(), fair, cfg, now=NOW)["reason"], "provider_fair_share")
        # A watched regression bypasses normal caps using the reserved slots.
        reserved = decide(
            event(watched=True),
            AdmissionView(pending_jobs=4, pending_bytes=10_000, by_publisher={"owner": 9}),
            cfg,
            now=NOW,
        )
        self.assertEqual(reserved["decision"], "enqueue")
        # Hard caps still apply even to high priority work.
        hard = decide(
            event(watched=True),
            AdmissionView(pending_jobs=6),
            cfg,
            now=NOW,
        )
        self.assertEqual(hard["reason"], "hard_queue_job_cap")
        # Other circuits.
        self.assertEqual(
            decide(event(), AdmissionView(storage_hold=True), cfg, now=NOW)["reason"],
            "storage_hold",
        )
        self.assertEqual(
            decide(
                event(), AdmissionView(provider_cooldown={"huggingface": NOW + 100}), cfg, now=NOW
            )["reason"],
            "provider_cooldown",
        )
        self.assertEqual(
            decide(
                event(), AdmissionView(provider_budget_remaining={"huggingface": 0}), cfg, now=NOW
            )["reason"],
            "provider_budget_exhausted",
        )


class AdmissionStateTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.state = State(Path(self.td.name) / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_admit_persists_decision_enqueues_once_and_repair(self):
        decision = admission.admit(self.state, event(), now=NOW)
        self.assertEqual(decision["decision"], "enqueue")
        self.assertTrue(decision["persisted"])
        self.assertTrue(decision["enqueued"])
        self.assertEqual(self.state.queue_size(), 1)
        self.assertEqual(len(self.state.admission_decisions()), 1)
        self.assertEqual(
            self.state.conn.execute(
                "SELECT count(*) FROM events_outbox WHERE kind='job_enqueued'"
            ).fetchone()[0],
            1,
        )
        # Replaying the same event key does not duplicate the queue row or decision.
        again = admission.admit(self.state, event(event_key="same-key"), now=NOW)
        self.assertTrue(again["persisted"])
        self.assertFalse(again["enqueued"])
        replay = admission.admit(self.state, event(event_key="same-key"), now=NOW)
        self.assertFalse(replay["enqueued"])
        self.assertEqual(self.state.queue_size(), 1)
        self.assertEqual(len(self.state.admission_decisions()), 2)

        # Dry-run does not persist or enqueue.
        dry = admission.admit(self.state, event(repo="other/model", sha=B), now=NOW, dry_run=True)
        self.assertFalse(dry["persisted"])
        self.assertEqual(self.state.queue_size(), 1)

        # Bounded partial repair enqueues a distinct spec/work item.
        self.state.record_scan(
            repo="partial/model",
            sha=A,
            scanned_at="2026-12-17T00:00:00Z",
            meta={"ruleset": "r", "ruleset_version": "1", "profile": "balanced"},
            verdict="YELLOW",
            counts={},
            complete=False,
            tools_ok=False,
            report_path="results/x.json",
        )
        repaired = admission.admit(
            self.state,
            event(repo="partial/model", sha=A, spec="legacy"),
            now=NOW,
        )
        self.assertEqual(repaired["decision"], "repair")
        self.assertTrue(repaired["enqueued"])

    def test_view_reflects_queue_evidence_and_partials(self):
        self.state.enqueue(REPO, A, priority=5, estimated_cost=123)
        view = admission.build_view(self.state, NOW)
        self.assertEqual(view.pending_jobs, 1)
        self.assertEqual(view.pending_bytes, 123)
        self.assertEqual(view.by_provider["huggingface"], 1)
        self.assertEqual(view.by_publisher["owner"], 1)
        self.assertIn((REPO, A, "legacy"), view.active_work)
        self.state.record_observation(REPO, A, observed_at="2026-12-17T00:00:00Z")
        attempt = self.state.record_scan(
            repo=REPO,
            sha=A,
            scanned_at="2026-12-17T00:00:00Z",
            meta={"ruleset": "r", "ruleset_version": "1", "profile": "balanced"},
            verdict="GREEN",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/a.json",
            action="load",
            outcome="ALLOW",
        )
        self.assertTrue(
            self.state.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=attempt,
                spec="legacy",
                head_generation=1,
            )
        )
        view2 = admission.build_view(self.state, NOW)
        self.assertIn((REPO, A, "legacy"), view2.valid_evidence)
        self.state.set_meta("storage_hold", "1")
        self.assertTrue(admission.build_view(self.state, NOW).storage_hold)


class SimulationTests(unittest.TestCase):
    def test_basic_replay_waits_backlog_and_catchup(self):
        events = [
            event(sha=f"{i:040x}", observed_at=admission._iso(NOW + i * 60), estimated_bytes=1000)
            for i in range(10)
        ]
        result = simulate(
            events,
            AdmissionConfig(max_queue_jobs=50, max_per_publisher=50),
            capacity_per_hour=6.0,
            start=NOW,
            end=NOW + 3600,
            cost_per_gb=10.0,
        )
        self.assertEqual(result["arrivals"], 10)
        self.assertEqual(result["admitted"], 10)
        self.assertEqual(result["completed"], 10)
        self.assertEqual(result["unique_jobs"], 10)
        self.assertEqual(result["peak_backlog"], 10)
        self.assertEqual(result["estimated_download_bytes"], 10_000)
        self.assertGreater(result["wait_seconds"]["p95"], 0)
        self.assertGreater(result["estimated_cost"], 0)
        # Arrival rate 10/hour exceeds 6/hour capacity -> no catch-up projection.
        self.assertIsNone(result["projected_catchup_seconds"])
        self.assertGreater(result["starved"], 0) if result["wait_seconds"]["max"] > 3600 else None

    def test_hot_publisher_and_spike_fairness(self):
        cfg = AdmissionConfig(max_queue_jobs=20, max_per_publisher=2, max_provider_share=0.5)
        events = [
            event(repo="hot/model", sha=f"{i:040x}", observed_at=admission._iso(NOW))
            for i in range(50)
        ]
        events += [
            event(
                repo=f"c{i}/m{i}",
                sha=f"{i:040x}",
                curated=True,
                observed_at=admission._iso(NOW + 1),
            )
            for i in range(5)
        ]
        result = simulate(events, cfg, capacity_per_hour=12.0, start=NOW, end=NOW + 3600)
        self.assertGreater(result["deferred"]["publisher_burst_cap"], 0)
        # Deferred events are reconsidered as capacity frees within the window.
        self.assertEqual(result["admitted"], 12)
        self.assertEqual(result["completed_in_window"], 12)
        self.assertEqual(result["provider_stats"]["huggingface"]["admitted"], 12)
        self.assertLess(result["peak_backlog"], 20)

        # High-priority regressions use reserved slots while untracked work defers.
        cfg2 = AdmissionConfig(
            max_queue_jobs=2,
            reserve_slots=2,
            reserve_priority=80,
            max_per_publisher=10,
            max_provider_share=1.0,
            curated_reserve_slots=0,
        )
        spike = [
            event(repo="spike/model", sha=f"{i:040x}", observed_at=admission._iso(NOW))
            for i in range(4)
        ]
        spike.append(
            event(repo="regression/model", sha=B, watched=True, observed_at=admission._iso(NOW))
        )
        result2 = simulate(spike, cfg2, capacity_per_hour=6.0, start=NOW, end=NOW + 3600)
        self.assertGreater(result2["decisions"].get("defer", 0), 0)
        self.assertEqual(result2["admitted"], 5)
        self.assertEqual(result2["admitted_watched"], 1)
        self.assertLessEqual(result2["peak_backlog"], 4)

    def test_unique_jobs_and_load_events(self):
        events = [
            event(sha=A, observed_at=admission._iso(NOW)),
            event(sha=A, observed_at=admission._iso(NOW + 10)),
            event(sha=B, observed_at=admission._iso(NOW + 20)),
        ]
        result = simulate(events, AdmissionConfig(), capacity_per_hour=6.0, start=NOW)
        self.assertEqual(result["arrivals"], 3)
        self.assertEqual(result["unique_jobs"], 2)
        self.assertIn("deferred", result)
        # JSONL loading
        path = Path(tempfile.mkdtemp()) / "events.jsonl"
        try:
            path.write_text("\n".join(admission.json.dumps(e) for e in events[:2]))
            self.assertEqual(len(admission.load_events(path)), 2)
        finally:
            path.unlink()


if __name__ == "__main__":
    unittest.main()
