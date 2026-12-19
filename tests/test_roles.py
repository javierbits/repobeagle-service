import hashlib
import hmac
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from rb_service import admission, manual, modes, roles, webhook
from rb_service.db import State
from rb_service.providers.base import ChangePage, ChangeRecord, RepoRef, utc_iso

A = "a" * 40
B = "b" * 40
NOW = 1800000000.0
TS = "2026-12-17T10:00:00Z"


class ModeTests(unittest.TestCase):
    def test_defaults_disable_outward_actions_and_validate_file(self):
        default = modes.load_modes()
        self.assertTrue(default["observe_only"])
        self.assertTrue(default["admission_dry_run"])
        for flag in modes.OUTWARD_FLAGS:
            self.assertFalse(default[flag])
        self.assertEqual(modes.mode_digest(default), modes.mode_digest(dict(default)))
        # observe_only overrides any outward flag even if explicitly enabled.
        effective = modes.effective_modes(
            {"observe_only": True, "scan_enabled": True, "publish_enabled": True}
        )
        self.assertFalse(effective["scan_enabled"])
        self.assertFalse(effective["publish_enabled"])
        enabled = modes.effective_modes(
            {
                "observe_only": False,
                "admission_dry_run": False,
                "admission_enabled": True,
                "scan_enabled": True,
            }
        )
        self.assertTrue(modes.role_enabled("worker", enabled))
        self.assertFalse(modes.role_enabled("staging", enabled))
        self.assertTrue(modes.role_enabled("health", default))
        self.assertTrue(modes.role_enabled("discovery", default))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "modes.json"
            path.write_text(json.dumps({"unknown": True}))
            with self.assertRaises(ValueError):
                modes.load_modes(path)
            path.write_text(json.dumps({"scan_enabled": "yes"}))
            with self.assertRaises(ValueError):
                modes.load_modes(path)
            path.write_text(json.dumps({"observe_only": False, "scan_enabled": True}))
            loaded = modes.load_modes(path)
            self.assertTrue(loaded["scan_enabled"])
            self.assertFalse(loaded["publish_enabled"])


class RoleTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)

    def seed_candidate(self):
        row = {
            "provider": "huggingface",
            "host": "huggingface.co",
            "repo": "owner/model",
            "sha": A,
            "modified_at": utc_iso(NOW - 10),
            "created_at": utc_iso(NOW - 100),
            "visibility": "public",
            "future": False,
            "first_observed": utc_iso(NOW),
            "sweep_id": "s1",
            "cursor_digest": "c1",
            "row_identity": "r1",
            "event_key": "e1",
        }
        self.state.record_discovery_page(
            "huggingface",
            "recent",
            [row],
            cursor=None,
            complete_watermark=None,
            sweep_id="s1",
            sweep_started=utc_iso(NOW),
            status="completed",
            reason=None,
            check_expected=False,
            now=utc_iso(NOW),
        )

    def test_admission_role_defaults_to_dry_run_then_applies_when_enabled(self):
        self.seed_candidate()
        resolver = lambda repo: {"sha": A, "visibility": "public"}
        dry = roles.role_admission(self.state, action="load", resolver=resolver, now=NOW)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["processed"], 1)
        self.assertEqual(dry["enqueued"], 0)
        self.assertEqual(dry["decisions"], {"enqueue": 1})
        self.assertEqual(self.state.queue_size(), 0)
        self.assertEqual(self.state.admission_decisions(), [])

        enabled = modes.effective_modes(
            {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}
        )
        applied = roles.role_admission(
            self.state, action="load", resolver=resolver, modes=enabled, now=NOW
        )
        self.assertFalse(applied["dry_run"])
        self.assertEqual(applied["enqueued"], 1)
        self.assertEqual(self.state.queue_size(), 1)
        self.assertEqual(len(self.state.admission_decisions()), 1)
        self.assertEqual(self.state.list_discovery_candidates(), [])

    def test_admission_skips_resolver_when_queue_capacity_is_full(self):
        self.seed_candidate()
        self.state.enqueue("owner/other", B, reason="test")
        called = []

        def resolver(repo):
            called.append(repo)
            return {"sha": A, "visibility": "public"}

        enabled = modes.effective_modes(
            {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}
        )
        result = roles.role_admission(
            self.state,
            action="load",
            resolver=resolver,
            modes=enabled,
            now=NOW,
            config=admission.AdmissionConfig(
                max_queue_jobs=1,
                curated_reserve_slots=0,
                max_provider_share=1.0,
            ),
        )
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["decisions"], {"defer": 1})
        self.assertEqual(called, [])
        deferred = self.state.list_discovery_candidates(state="deferred")
        self.assertEqual(len(deferred), 1)
        self.assertIsNotNone(deferred[0]["deferred_until"])

    def test_worker_and_staging_roles_are_gated(self):
        default = modes.load_modes()
        called = []
        skipped = roles.role_worker(
            self.state,
            modes=default,
            out_dir=self.root / "raw",
            process_fn=lambda *a, **k: called.append(k) or {"scanned": 1},
        )
        self.assertEqual(skipped, {"skipped": "scan_disabled"})
        self.assertEqual(called, [])
        enabled = modes.effective_modes({"observe_only": False, "scan_enabled": True})
        spec = {
            "image": "scanner@sha256:" + "a" * 64,
            "network": "rb-restricted-test",
            "proxy": "http://rb-pilot-relay:3128",
            "profile": "balanced",
            "platform": "linux/arm64",
            "ruleset": "v1",
            "toolchain": "v1",
            "policy": "builtin",
            "selection": "repository",
            "args": ["--consumer", "--action", "load"],
        }
        ran = roles.role_worker(
            self.state,
            modes=enabled,
            out_dir=self.root / "raw",
            spec=spec,
            process_fn=lambda *a, **k: called.append(k) or {"scanned": 1},
        )
        self.assertEqual(ran, {"scanned": 1})
        self.assertEqual(len(called), 1)

        self.assertEqual(
            roles.role_staging(
                self.state, modes=default, vault=self.root / "vault", out=self.root / "site"
            ),
            {"skipped": "publish_disabled"},
        )
        publish = modes.effective_modes({"observe_only": False, "publish_enabled": True})
        staged = roles.role_staging(
            self.state, modes=publish, vault=self.root / "vault", out=self.root / "site"
        )
        self.assertIn("rendered", staged)
        self.assertFalse(staged["signed"])
        self.assertFalse(staged["promoted"])
        self.assertTrue((self.root / "site" / "manifest.json").is_file())

    def test_discovery_role_bootstraps_curated_lists_from_data_dir(self):
        tools = self.root / "tools"
        tools.mkdir()
        (tools / "index-repos.txt").write_text("owner/repo\n")
        (tools / "index-huggingface.txt").write_text("")
        (tools / "index-modelscope.txt").write_text("")
        (self.root / "curated.commit").write_text("abc1234\n")

        class Adapter:
            provider = "huggingface"
            adapter_version = "fake-v1"

            def list_changes(self, cursor, budget, *, limit=500):
                return ChangePage(records=[], next_cursor=None)

        first = roles.run_role(
            "discovery",
            self.root,
            adapter=Adapter(),
            now=NOW,
            curated_lookup=lambda repo: A,
        )
        self.assertEqual(first["curated_import"]["source_commit"], "abc1234")
        self.assertEqual(first["curated_import"]["added"], ["owner@github.com/repo"])
        second = roles.run_role(
            "discovery",
            self.root,
            adapter=Adapter(),
            now=NOW + 10,
            curated_lookup=lambda repo: A,
        )
        self.assertEqual(second["curated_import"]["skipped"], "unchanged")
        # A transient Git/provider failure must not abort the recent sweep.
        tools2 = self.root / "tools2"
        tools2.mkdir()
        (tools2 / "index-repos.txt").write_text("owner/other\n")
        (tools2 / "index-huggingface.txt").write_text("")
        (tools2 / "index-modelscope.txt").write_text("")
        failed = roles.role_discovery(
            self.state,
            adapter=Adapter(),
            now=NOW + 20,
            curated_folder=tools2,
            curated_commit="def5678",
            curated_lookup=lambda repo: (_ for _ in ()).throw(
                subprocess.TimeoutExpired(["git"], 1)
            ),
        )
        self.assertEqual(failed["curated_reconcile"]["transient"], 1)
        self.assertEqual(failed["recent"]["status"], "completed")

    def test_worker_requires_spec_and_discovery_unit_bootstraps(self):
        repo = Path(__file__).resolve().parent.parent
        discovery = (repo / "ops" / "repobeagle-discovery.service").read_text()
        self.assertIn("--curated-folder", discovery)
        modes_path = self.root / "modes.json"
        modes_path.write_text(
            json.dumps(
                {
                    "observe_only": False,
                    "scan_enabled": True,
                    "admission_dry_run": True,
                    "admission_enabled": False,
                    "publish_enabled": False,
                    "webhook_enabled": False,
                    "notify_enabled": False,
                }
            )
        )
        with self.assertRaisesRegex(ValueError, "requires spec.json"):
            roles.run_role("worker", self.root, mode_file=modes_path)
        with self.assertRaisesRegex(ValueError, "isolated scan specification"):
            roles.role_worker(
                self.state,
                modes=modes.effective_modes({"observe_only": False, "scan_enabled": True}),
                out_dir=self.root / "raw",
            )
        with self.assertRaisesRegex(ValueError, "worker specification missing image"):
            roles.role_worker(
                self.state,
                modes=modes.effective_modes({"observe_only": False, "scan_enabled": True}),
                out_dir=self.root / "raw",
                spec={},
            )
        with self.assertRaisesRegex(ValueError, "isolated scan specification"):
            roles.role_worker(
                self.state,
                modes=modes.effective_modes({"observe_only": False, "scan_enabled": True}),
                out_dir=self.root / "raw",
                process_fn=lambda *a, **k: {"scanned": 1},
            )
        called = []
        with self.assertRaisesRegex(ValueError, "schema_version"):
            roles.role_worker(
                self.state,
                modes=modes.effective_modes({"observe_only": False, "scan_enabled": True}),
                out_dir=self.root / "raw",
                spec={
                    "image": "scanner@sha256:" + "a" * 64,
                    "network": "rb-restricted-test",
                    "proxy": "http://rb-pilot-relay:3128",
                    "profile": "balanced",
                    "platform": "linux/arm64",
                    "ruleset": "v1",
                    "policy": "builtin",
                    "selection": "repository",
                    "args": ["--consumer", "--action", "load"],
                    "schema_version": 3,
                },
                process_fn=lambda *a, **k: called.append(k) or {"scanned": 1},
            )
        self.assertEqual(called, [])

    def test_discovery_role_emits_candidates_and_health_reads(self):
        class Adapter:
            provider = "huggingface"
            adapter_version = "fake-v1"

            def list_changes(self, cursor, budget, *, limit=500):
                return ChangePage(
                    records=[
                        ChangeRecord(
                            repo=RepoRef.from_key("owner/model"),
                            sha=A,
                            modified_at=utc_iso(NOW - 10),
                            created_at=utc_iso(NOW - 100),
                            visibility="public",
                        )
                    ],
                    next_cursor=None,
                )

        result = roles.role_discovery(self.state, adapter=Adapter(), now=NOW, catalog_pages=1)
        self.assertEqual(result["recent"]["status"], "completed")
        self.assertEqual(result["catalog"]["status"], "completed")
        self.assertEqual(
            {row["source"] for row in self.state.list_discovery_candidates(limit=10)},
            {"recent", "catalog"},
        )
        self.assertEqual(self.state.queue_size(), 0)
        health = roles.role_health(self.state, spec="legacy", max_age=1500, now=utc_iso(NOW))
        self.assertIn("ok", health)
        self.assertNotIn("discovery_stale", health["reasons"])
        self.assertEqual(health["components"]["discovery"]["age_seconds"], 0)


class WebhookAndManualTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.state = State(Path(self.td.name) / "state.sqlite3")
        self.addCleanup(self.state.close)
        self.receiver = webhook.WebhookReceiver(
            self.state, secrets=["current-secret", "previous-secret"]
        )

    def sign(self, raw, secret="current-secret"):
        digest = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        return {"X-Hub-Signature-256": f"sha256={digest}", "X-HF-Event": "repo.update"}

    def test_signature_validation_dedupe_and_hint_only(self):
        payload = {
            "event": "repo.update",
            "repo": {"name": "owner/model", "url": "https://evil.example/x"},
            "sha": B,
            "command": "rm -rf /",
        }
        raw = json.dumps(payload).encode()
        headers = self.sign(raw)
        headers["X-HF-Delivery"] = "delivery-1"
        status, body = self.receiver.receive(headers, raw, now=TS)
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "recorded")
        self.assertEqual(body["repo_hint"], "owner/model")
        self.assertEqual(self.state.queue_size(), 0)
        self.assertEqual(
            self.state.conn.execute("SELECT count(*) FROM webhook_inbox").fetchone()[0], 1
        )
        # Duplicate delivery is acknowledged without a second durable row.
        status2, body2 = self.receiver.receive(headers, raw, now=TS)
        self.assertEqual((status2, body2["status"]), (200, "duplicate"))
        self.assertEqual(
            self.state.conn.execute("SELECT count(*) FROM webhook_inbox").fetchone()[0], 1
        )
        # Secret rotation accepts the previous secret too.
        rotated = self.sign(raw, "previous-secret")
        rotated["X-HF-Delivery"] = "delivery-2"
        self.assertEqual(self.receiver.receive(rotated, raw)[0], 200)

    def test_invalid_requests_and_oversize(self):
        raw = b'{"event":"repo.update","repo":"owner/model"}'
        self.assertEqual(
            self.receiver.receive(
                {"X-Hub-Signature-256": "sha256=" + "0" * 64, "X-HF-Event": "repo.update"}, raw
            )[0],
            401,
        )
        self.assertEqual(self.receiver.receive({"X-Hub-Signature-256": "md5=abc"}, raw)[0], 401)
        headers = self.sign(raw)
        headers["X-HF-Event"] = "unknown.event"
        self.assertEqual(self.receiver.receive(headers, raw)[0], 400)
        bad_json = b"not json"
        self.assertEqual(self.receiver.receive(self.sign(bad_json), bad_json)[0], 400)
        small = webhook.WebhookReceiver(self.state, secrets=["current-secret"], max_body_bytes=10)
        self.assertEqual(small.receive(small and self.sign(b"x" * 100), b"x" * 100)[0], 413)
        # Non-canonical hint is ignored, never treated as a URL or command.
        evil = json.dumps({"event": "repo.update", "repo": "https://evil.example/a/b"}).encode()
        status, body = self.receiver.receive(self.sign(evil), evil)
        self.assertEqual(status, 200)
        self.assertIsNone(body["repo_hint"])

    def test_spec_change_migrates_queue_and_resets_old_failures(self):
        self.state.enqueue("owner/model", A, spec="old-spec")
        self.state.enqueue("owner/other", B, spec="old-spec")
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE queue SET attempts=5,failure='ScanError',retry_class='scanner',"
                "lease='dead',expires='2000-01-01T00:00:00Z' WHERE repo='owner/model'"
            )
        self.state.enqueue("owner/model", A, spec="new-spec")
        result = manual.apply_spec_change(
            self.state,
            old_spec="old-spec",
            new_spec="new-spec",
            reason="scanner upgrade",
            now=TS,
        )
        self.assertEqual(result["queue_migrated"], 1)
        rows = self.state.conn.execute(
            "SELECT repo,spec,attempts,failure,lease,enqueued_at FROM queue ORDER BY repo"
        ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["repo"] for row in rows], ["owner/model", "owner/other"])
        self.assertEqual({row["spec"] for row in rows}, {"new-spec"})
        self.assertEqual(rows[1]["attempts"], 0)
        self.assertIsNone(rows[1]["failure"])
        self.assertIsNone(rows[1]["lease"])
        self.assertEqual(rows[1]["enqueued_at"], TS)

    def test_manual_requests_and_policy_change_invalidate_and_enqueue(self):
        self.state.record_observation("owner/model", A, observed_at=TS)
        self.state.register_spec(
            {
                "schema_version": 2,
                "image": "i",
                "ruleset": "r",
                "profile": "balanced",
                "policy": "p",
                "selection": "repository",
                "platform": "linux/arm64",
                "args": ["--consumer", "--action", "download"],
                "toolchain": "v1",
            }
        )
        attempt = self.state.record_scan(
            repo="owner/model",
            sha=A,
            scanned_at=TS,
            meta={"ruleset": "r", "ruleset_version": "1", "profile": "balanced"},
            verdict="GREEN",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/a.json",
            action="download",
            outcome="REVIEW",
        )
        self.state.select_assessment(
            "owner/model",
            action="download",
            policy_family="builtin",
            attempt_id=attempt,
            spec=self.state.spec,
            head_generation=1,
        )
        request = manual.record_request(
            self.state,
            request_id="req-1",
            operator="operator",
            reason="manual check",
            repo="owner/model",
            action="download",
            spec="new-spec",
            now=TS,
        )
        self.assertEqual(request["request_id"], "req-1")
        with self.assertRaises(ValueError):
            manual.record_request(
                self.state,
                request_id="req-1",
                operator="operator",
                reason="duplicate",
                repo="owner/model",
            )
        result = manual.apply_policy_change(
            self.state,
            old_spec=self.state.spec,
            new_spec="new-spec",
            reason="ruleset update",
            action="download",
            now=TS,
        )
        self.assertEqual(result["assessments_marked"], 1)
        self.assertEqual(result["jobs_enqueued"], 1)
        assessment = self.state.current_assessment("owner/model", "download", "builtin")
        self.assertEqual(assessment["state"], "stale")
        # Previous evidence remains referenced.
        self.assertEqual(assessment["chosen_evidence_id"], attempt)
        self.assertIn("policy_changed", assessment["reason"])
        queued = self.state.conn.execute(
            "SELECT spec,priority,reason FROM queue WHERE repo='owner/model' AND sha=?",
            (A,),
        ).fetchone()
        self.assertEqual(queued["spec"], "new-spec")
        self.assertIn("policy_change", queued["reason"])
        # Running the same policy change again does not duplicate queue work.
        again = manual.apply_policy_change(
            self.state,
            old_spec="old-spec",
            new_spec="new-spec",
            reason="ruleset update",
            action="download",
            now=TS,
        )
        self.assertEqual(again["jobs_enqueued"], 0)


if __name__ == "__main__":
    unittest.main()
