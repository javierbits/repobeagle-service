import hashlib
import http.client
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from ops import backup as backup_mod
from ops import gc as gc_mod
from ops import restore as restore_mod
from rb_service import alerts, cost, deploy, health, metrics, modes, pilot, publish
from rb_service.db import State
from rb_service.observe import SCHEMA as OBSERVE_SCHEMA
from rb_service.publish import Publisher
from rb_service.sources import target, legacy

REPO = "owner/model"
A = "a" * 40
B = "b" * 40
NOW = "2026-12-17T12:00:00Z"
NOW_EPOCH = 1797508800.0  # 2026-12-17T12:00:00Z


def raw_report(repo=REPO, sha=A):
    return json.dumps(
        {
            "schema": "report",
            "schema_version": 2,
            "verdict": "YELLOW",
            "risk": "YELLOW",
            "action": "download",
            "decision": {"outcome": "REVIEW", "action": "download", "missing_checks": []},
            "findings": [
                {"rule": "r", "severity": "medium", "title": "t", "file": "f.py", "line": 1}
            ],
            "meta": {
                "target": target(repo),
                "commit": sha,
                "scanned_at": "2026-12-17T10:00:00Z",
                "complete": True,
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "tools": {"agent": {"ok": True}},
            },
        }
    ).encode()


class HealthTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_components_fresh_stale_queue_and_no_work(self):
        self.state.set_meta("last_poll:legacy", NOW)
        self.state.record_observation(REPO, A, observed_at=NOW)
        self.state.enqueue(REPO, A)
        result = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            goal_queue_age=900,
            disk_reserve_gib=0,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["components"]["queue"]["ready"], 1)
        self.assertFalse(result["components"]["discovery"]["no_work"])
        # Empty queue is no_work, not stale.
        self.state.conn.execute("DELETE FROM queue")
        self.state.conn.commit()
        result2 = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            disk_reserve_gib=0,
        )
        self.assertTrue(result2["components"]["queue"]["no_work"])
        self.assertTrue(result2["components"]["queue"]["ok"])
        # Oldest ready work exceeds goal.
        with self.state.conn:
            self.state.conn.execute(
                "INSERT INTO queue(repo,sha,enqueued_at,spec) VALUES(?,?,?,?)",
                (REPO, A, "2026-12-17T10:00:00Z", "legacy"),
            )
        old = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            goal_queue_age=900,
            disk_reserve_gib=0,
        )
        self.assertIn("oldest_ready_exceeded", old["reasons"])
        # Delayed and leased work is not counted as oldest ready.
        with self.state.conn:
            self.state.conn.execute("UPDATE queue SET available_at='2099-01-01T00:00:00Z'")
        delayed = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            goal_queue_age=900,
            disk_reserve_gib=0,
        )
        self.assertNotIn("oldest_ready_exceeded", delayed["reasons"])
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE queue SET available_at=NULL, lease='x', expires='2099-01-01T00:00:00Z'"
            )
        leased = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            goal_queue_age=900,
            disk_reserve_gib=0,
        )
        self.assertNotIn("oldest_ready_exceeded", leased["reasons"])
        # Failed jobs and expired leases.
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE queue SET failure='boom',lease='x',expires='2026-12-17T10:00:00Z'"
            )
        bad = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            disk_reserve_gib=0,
        )
        self.assertIn("failed_jobs", bad["reasons"])
        # Deterministic containment failures stay visible without alerting as retries.
        with self.state.conn:
            self.state.conn.execute("UPDATE queue SET retry_class='containment'")
        contained = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            disk_reserve_gib=0,
        )
        self.assertNotIn("failed_jobs", contained["reasons"])
        self.assertEqual(contained["components"]["queue"]["containment_failed"], 1)
        # Discovery stale.
        self.state.set_meta("last_poll:legacy", "2020-01-01T00:00:00Z")
        stale = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            max_age=1500,
            disk_reserve_gib=0,
        )
        self.assertIn("discovery_stale", stale["reasons"])
        # Storage hold and image unavailable.
        hold = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            disk_reserve_gib=10**9,
            image="img@sha256:" + "a" * 64,
            image_inspector=lambda image: False,
        )
        self.assertIn("storage_hold", hold["reasons"])
        self.assertIn("image_unavailable", hold["reasons"])

    def test_signed_generation_observer_and_alert_state(self):
        origin = self.root / "origin"
        (origin / "manifests").mkdir(parents=True)
        bundle_bytes = b"bundle"

        def write_signed(expires):
            manifest_bytes = json.dumps(
                {
                    "schema": "release-manifest",
                    "expires_at": expires,
                    "authority": "test-authority",
                }
            ).encode()
            (origin / "manifests" / "abc.json").write_bytes(manifest_bytes)
            (origin / "manifests" / "abc.sigstore.json").write_bytes(bundle_bytes)
            pointer = {
                "schema": "release-pointer",
                "manifest_path": "manifests/abc.json",
                "manifest_digest": hashlib.sha256(manifest_bytes).hexdigest(),
                "bundle_path": "manifests/abc.sigstore.json",
                "bundle_digest": hashlib.sha256(bundle_bytes).hexdigest(),
                "expires_at": expires,
                "authority": "test-authority",
            }
            (origin / "manifest.json").write_text(json.dumps(pointer))
            return lambda data, bundle: data == manifest_bytes and bundle == bundle_bytes

        verifier = write_signed("2026-12-17T13:00:00Z")
        self.state.set_meta("last_poll:legacy", NOW)
        self.state.record_observation(REPO, A, observed_at=NOW)
        ok = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            disk_reserve_gib=0,
            require_signed=True,
            verifier=verifier,
            expected_authority="test-authority",
        )
        self.assertTrue(ok["components"]["signed_generation"]["ok"])
        # Wrong verifier fails.
        bad_verifier = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            disk_reserve_gib=0,
            require_signed=True,
            verifier=lambda data, bundle: False,
            expected_authority="test-authority",
        )
        self.assertIn("signature_invalid", bad_verifier["reasons"])
        # Expired generation fails.
        verifier = write_signed("2026-12-17T11:00:00Z")
        expired = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            disk_reserve_gib=0,
            require_signed=True,
            verifier=verifier,
            expected_authority="test-authority",
        )
        self.assertIn("signed_generation_expired", expired["reasons"])
        # Unsigned catalog manifest fails when signed is required.
        import shutil

        shutil.rmtree(origin)
        site = self.root / "site" / "v1"
        site.mkdir(parents=True)
        manifest = {
            "schema": "catalog-manifest",
            "freshness": {
                "as_of": NOW,
                "expires_at": "2026-12-17T13:00:00Z",
                "signed_manifest": None,
            },
        }
        (site / "manifest.json").write_text(json.dumps(manifest))
        unsigned = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            disk_reserve_gib=0,
            require_signed=True,
        )
        self.assertIn("unsigned_generation", unsigned["reasons"])
        # Observer transitions to completed only with successful coverage near end.
        obs = self.root / "observations.sqlite3"
        conn = sqlite3.connect(obs)
        conn.executescript(OBSERVE_SCHEMA)
        started = int(NOW_EPOCH) - 8 * 86400
        ends = started + 7 * 86400
        conn.execute("INSERT INTO progress VALUES(1,?,?,NULL,NULL)", (started, started))
        conn.execute("INSERT INTO passes VALUES(?,1,1,0,0,0,0,NULL,0)", (started,))
        conn.execute("INSERT INTO passes VALUES(?,1,1,0,0,0,0,NULL,0)", (ends - 60,))
        conn.commit()
        conn.close()
        done = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            observer_db=obs,
            now=NOW,
            disk_reserve_gib=0,
        )
        self.assertEqual(done["components"]["observer"]["status"], "completed")
        self.assertTrue(done["components"]["observer"]["ok"])
        # Alert delivery failure is surfaced.
        alert_fail = health.components(
            self.state.conn,
            "legacy",
            root=self.root,
            now=NOW,
            disk_reserve_gib=0,
            alert_state={"ok": False, "reason": "delivery_failed"},
        )
        self.assertIn("delivery_failed", alert_fail["reasons"])

    def test_pilot_livez_and_readyz_over_http(self):
        self.state.set_meta("last_poll:legacy", NOW)
        self.state.record_observation(REPO, A, observed_at=NOW)
        (self.root / "spec.json").write_text(
            json.dumps(
                {
                    "image": "img@sha256:" + "a" * 64,
                    "ruleset": "r",
                    "toolchain": "v1",
                    "profile": "balanced",
                    "policy": "builtin",
                    "selection": "repository",
                    "platform": "linux/arm64",
                    "args": ["--consumer", "--action", "download"],
                }
            )
        )
        # Build a minimal site manifest so readiness can evaluate.
        site = self.root / "site" / "v1"
        site.mkdir(parents=True)
        (site / "manifest.json").write_text(
            json.dumps({"freshness": {"as_of": NOW, "expires_at": None}})
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), pilot.Handler)
        server.root = self.root
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        port = server.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/livez", headers={"Host": "127.0.0.1:8787"})
        response = conn.getresponse()
        body = json.loads(response.read())
        self.assertEqual(response.status, 200)
        self.assertTrue(body["live"])
        conn.request("GET", "/readyz", headers={"Host": "127.0.0.1:8787"})
        response = conn.getresponse()
        body = json.loads(response.read())
        self.assertIn(response.status, (200, 503))
        self.assertIn("components", body)
        # Host restriction remains enforced.
        conn.request("GET", "/livez", headers={"Host": "evil.example"})
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()


class AlertTests(unittest.TestCase):
    def test_rules_evaluate_and_security_failures_block_promotion(self):
        status = {
            "updated": "2026-12-17T10:00:00Z",
            "discovery_gap_seconds": 2000,
            "provider_failure_count": 2,
            "oldest_queue_seconds": 2000,
            "failed_jobs": 1,
            "missing_tools": ["osv"],
            "storage_hold": True,
            "backup": {"ok": False, "reason": "failed"},
            "expired_evidence": True,
            "verifier": {"ok": False, "reason": "bad_signature"},
            "signing": {"ok": False, "reason": "key_missing"},
        }
        found = alerts.evaluate_alerts(status, now=NOW_EPOCH + 5000)
        rules = {a["rule"] for a in found}
        self.assertTrue(
            {
                "heartbeat_missing",
                "discovery_gap",
                "provider_outage",
                "oldest_ready_exceeded",
                "retries_exhausted",
                "missing_mandatory_tool",
                "disk_below_reserve",
                "backup_failed",
                "evidence_expired",
                "verifier_failure",
                "signing_failure",
            }
            <= rules
        )
        blocking = {a["rule"] for a in found if a["stop_promotion"]}
        self.assertEqual(blocking, {"verifier_failure", "signing_failure"})

    def test_dedupe_quiet_period_recovery_fake_sink_and_disabled(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        manager = alerts.AlertManager(root / "alerts.sqlite3", state_path=root / "alerts.json")
        self.addCleanup(manager.close)
        sent = []
        sink = lambda alert, event: sent.append((alert["rule"], event)) or True
        status = {
            "updated": "2026-12-17T10:00:00Z",
            "verifier": {"ok": False, "reason": "bad"},
        }
        found = alerts.evaluate_alerts(status, now=NOW_EPOCH)
        first = manager.process(found, now=NOW_EPOCH, sink=sink)
        self.assertTrue(first["promote_blocked"])
        self.assertEqual(sent, [("heartbeat_missing", "fired"), ("verifier_failure", "fired")])
        # Same alerts within quiet period are deduplicated.
        sent.clear()
        manager.process(found, now=NOW_EPOCH + 10, sink=sink)
        self.assertEqual(sent, [])
        # Reminder after quiet period.
        manager.process(found, now=NOW_EPOCH + 4000, sink=sink)
        self.assertEqual({e for _, e in sent}, {"reminder"})
        # Recovery is delivered once.
        sent.clear()
        manager.process([], now=NOW_EPOCH + 4010, sink=sink)
        self.assertEqual({e for _, e in sent}, {"resolved"})
        state = json.loads((root / "alerts.json").read_bytes())
        self.assertTrue(state["ok"])
        self.assertEqual(state["active_alerts"], 0)
        # Disabled sink records state without sending.
        sent.clear()
        summary = manager.process(found, now=NOW_EPOCH + 5000, sink=None)
        self.assertFalse(summary["sink_enabled"])
        self.assertEqual(sent, [])
        # Sink failure is recorded and health state becomes not ok.
        manager.process([], now=NOW_EPOCH + 5001, sink=sink)
        failing = lambda alert, event: (_ for _ in ()).throw(RuntimeError("down"))
        manager.process(found, now=NOW_EPOCH + 6000, sink=failing)
        state = json.loads((root / "alerts.json").read_bytes())
        self.assertFalse(state["ok"])
        self.assertEqual(state["last_failure"], "delivery_failed")


class MetricsTests(unittest.TestCase):
    def test_record_aggregate_percentiles_and_prune(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        for i in range(5):
            metrics.record_pass(
                conn,
                {
                    "role": "worker",
                    "provider": "huggingface",
                    "action": "download",
                    "started_at": f"2026-12-17T10:0{i}:00Z",
                    "ended_at": f"2026-12-17T10:0{i}:30Z",
                    "wall_seconds": 10 + i,
                    "cpu_seconds": 2,
                    "memory_peak_bytes": 1024,
                    "payload_bytes": 1000,
                    "jobs_completed": 2,
                    "wait_seconds": float(i * 10),
                    "publication_lag_seconds": float(i * 5),
                    "review_age_seconds": 30.0,
                    "missing_checks": 1,
                    "catalog_rewrites": 3,
                    "rate_limits": 1,
                    "signing_failures": 0,
                    "transfer_bytes": 500,
                    "transfer_cost": 0.01,
                    "tool_gaps": ["osv"],
                    "failure_class": "transient" if i == 0 else None,
                },
            )
        result = metrics.aggregate(conn)
        overall = result["overall"]
        self.assertEqual(overall["passes"], 5)
        self.assertEqual(overall["jobs_completed"], 10)
        self.assertEqual(overall["wait_seconds"]["median"], 20.0)
        self.assertEqual(overall["wait_seconds"]["p95"], 40.0)
        self.assertEqual(overall["missing_checks_total"], 5)
        self.assertEqual(overall["tool_gaps"], ["osv"])
        self.assertEqual(overall["failure_classes"], ["transient"])
        self.assertIn("huggingface", result["by_provider"])
        self.assertIn("download", result["by_action"])
        # Invalid labels/numbers rejected.
        with self.assertRaises(ValueError):
            metrics.record_pass(conn, {"role": "bad role with spaces"})
        with self.assertRaises(ValueError):
            metrics.record_pass(conn, {"role": "worker", "wall_seconds": -1})
        # Prune old records.
        pruned = metrics.prune(conn, 1, now="2026-12-20T00:00:00Z")
        self.assertEqual(pruned, 5)


class DeployTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.src = self.root / "src"
        (self.src / "rb_service").mkdir(parents=True)
        (self.src / "ops" / "tools").mkdir(parents=True)
        (self.src / "rb_service" / "x.py").write_text("VALUE = 1\n")
        (self.src / "ops" / "spec.json").write_text('{"image":"i"}\n')
        (self.src / "ops" / "run.sh").write_text("#!/bin/bash\n")
        (self.src / "ops" / "unit.service").write_text("[Service]\n")
        (self.src / "ops" / "tools" / "index-repos.txt").write_text("a/b\n")

    def test_stage_verify_switch_rollback_and_refusals(self):
        data = self.root / "data"
        data.mkdir()
        (data / "spec.json").write_text('{"image":"i"}\n')
        rel1 = data / "releases" / "r1"
        manifest = deploy.stage_release(
            self.src,
            rel1,
            commit="abc1234",
            created_at="2026-12-17T00:00:00Z",
            allow_unverified=True,
        )
        self.assertEqual(manifest["commit"], "abc1234")
        self.assertEqual(deploy.verify_release(rel1)["commit"], "abc1234")
        deploy.check_spec(rel1, data / "spec.json")
        # Spec mismatch refused.
        (data / "spec.json").write_text('{"image":"other"}\n')
        with self.assertRaisesRegex(ValueError, "spec mismatch"):
            deploy.check_spec(rel1, data / "spec.json")
        (data / "spec.json").write_text('{"image":"i"}\n')
        # Tampered, missing and unknown files refused.
        (rel1 / "rb_service" / "x.py").write_text("VALUE = 2\n")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            deploy.verify_release(rel1)
        (rel1 / "rb_service" / "x.py").write_text("VALUE = 1\n")
        (rel1 / "unknown.txt").write_text("x")
        with self.assertRaisesRegex(ValueError, "unknown file"):
            deploy.verify_release(rel1)
        (rel1 / "unknown.txt").unlink()
        (rel1 / "ops" / "run.sh").unlink()
        with self.assertRaisesRegex(ValueError, "missing file"):
            deploy.verify_release(rel1)
        # Re-stage clean release and switch/rollback.
        import shutil

        shutil.rmtree(rel1)
        deploy.stage_release(
            self.src,
            rel1,
            commit="abc1234",
            created_at="2026-12-17T00:00:00Z",
            allow_unverified=True,
        )
        rel2 = data / "releases" / "r2"
        deploy.stage_release(self.src, rel2, commit="def5678", allow_unverified=True)
        (data / "app").mkdir()  # legacy app copy blocks unmanaged switch
        with self.assertRaisesRegex(ValueError, "legacy app"):
            deploy.switch_release(data, "r2")
        (data / "app").rmdir()
        deploy.switch_release(data, "r2")
        self.assertTrue((data / "current").is_symlink())
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        deploy.rollback_release(data, "r1")
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))

    def test_switch_and_rollback_bind_manifest_and_directory_identity(self):
        data = self.root / "bound-data"
        data.mkdir()
        (data / "spec.json").write_text('{"image":"i"}\n')
        rel1 = data / "releases" / "r1"
        rel2 = data / "releases" / "r2"
        deploy.stage_release(self.src, rel1, commit="a" * 40, allow_unverified=True)
        deploy.stage_release(self.src, rel2, commit="b" * 40, allow_unverified=True)
        digest1 = hashlib.sha256((rel1 / "release.json").read_bytes()).hexdigest()
        digest2 = hashlib.sha256((rel2 / "release.json").read_bytes()).hexdigest()
        fd1 = os.open(rel1, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd1)
        fd2 = os.open(rel2, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd2)
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            deploy.switch_release(
                data,
                "r1",
                expected_manifest_digest="0" * 64,
                expected_fd=fd1,
            )
        self.assertFalse((data / "current").exists())
        original = data / "releases" / "r1-original"
        rel1.rename(original)
        rel2.rename(rel1)
        try:
            with self.assertRaisesRegex(ValueError, "changed during validation"):
                deploy.switch_release(
                    data,
                    "r1",
                    expected_manifest_digest=digest1,
                    expected_fd=fd1,
                )
            self.assertFalse((data / "current").exists())
        finally:
            rel1.rename(rel2)
            original.rename(rel1)
        deploy.switch_release(
            data,
            "r1",
            expected_manifest_digest=digest1,
            expected_fd=fd1,
        )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        deploy.rollback_release(
            data,
            "r2",
            expected_manifest_digest=digest2,
            expected_fd=fd2,
        )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            deploy.rollback_release(
                data,
                "r1",
                expected_manifest_digest=digest2,
                expected_fd=fd1,
            )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))

    def test_activation_binding_detects_manifest_and_directory_changes(self):
        data = self.root / "activation-data"
        data.mkdir()
        (data / "spec.json").write_text('{"image":"i"}\n')
        releases = data / "releases"
        releases.mkdir()
        rel1 = releases / "r1"
        rel2 = releases / "r2"
        rel3 = releases / "r3"
        rel4 = releases / "r4"
        for path, commit in ((rel1, "a"), (rel2, "b"), (rel3, "c"), (rel4, "d")):
            deploy.stage_release(self.src, path, commit=commit * 40, allow_unverified=True)
        deploy.switch_release(data, "r1")
        digest1 = hashlib.sha256((rel1 / "release.json").read_bytes()).hexdigest()
        digest2 = hashlib.sha256((rel2 / "release.json").read_bytes()).hexdigest()
        fd1 = os.open(rel1, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd1)
        fd2 = os.open(rel2, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd2)
        original_replace = os.replace
        original_manifest2 = (rel2 / "release.json").read_bytes()
        original_manifest1 = (rel1 / "release.json").read_bytes()

        def patch_once(action):
            state = {"done": False}

            def replace(src, dst):
                if Path(dst) == data / "current" and not state["done"]:
                    state["done"] = True
                    action()
                return original_replace(src, dst)

            return replace

        def swap_r2():
            rel2.rename(releases / "r2-orig")
            rel3.rename(rel2)

        with mock.patch("rb_service.deploy.os.replace", side_effect=patch_once(swap_r2)):
            with self.assertRaisesRegex(ValueError, "activation changed"):
                deploy.switch_release(
                    data,
                    "r2",
                    expected_manifest_digest=digest2,
                    expected_fd=fd2,
                )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        rel2.rename(rel3)
        (releases / "r2-orig").rename(rel2)

        def tamper_r2():
            doc = json.loads(original_manifest2)
            doc["commit"] = "f" * 40
            (rel2 / "release.json").write_bytes(
                json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
            )

        with mock.patch("rb_service.deploy.os.replace", side_effect=patch_once(tamper_r2)):
            with self.assertRaisesRegex(ValueError, "activation changed"):
                deploy.switch_release(
                    data,
                    "r2",
                    expected_manifest_digest=digest2,
                    expected_fd=fd2,
                )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        (rel2 / "release.json").write_bytes(original_manifest2)
        deploy.switch_release(
            data,
            "r2",
            expected_manifest_digest=digest2,
            expected_fd=fd2,
        )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))

        def tamper_r1():
            doc = json.loads(original_manifest1)
            doc["commit"] = "e" * 40
            (rel1 / "release.json").write_bytes(
                json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
            )

        with mock.patch("rb_service.deploy.os.replace", side_effect=patch_once(tamper_r1)):
            with self.assertRaisesRegex(ValueError, "activation changed"):
                deploy.rollback_release(
                    data,
                    "r1",
                    expected_manifest_digest=digest1,
                    expected_fd=fd1,
                )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        (rel1 / "release.json").write_bytes(original_manifest1)

        def swap_r1():
            rel1.rename(releases / "r1-orig")
            rel4.rename(rel1)

        with mock.patch("rb_service.deploy.os.replace", side_effect=patch_once(swap_r1)):
            with self.assertRaisesRegex(ValueError, "activation changed"):
                deploy.rollback_release(
                    data,
                    "r1",
                    expected_manifest_digest=digest1,
                    expected_fd=fd1,
                )
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))

    def test_role_units_modes_and_scripts(self):
        repo = Path(__file__).resolve().parent.parent
        modes_example = json.loads((repo / "ops" / "modes.example.json").read_bytes())
        for flag in modes.OUTWARD_FLAGS:
            self.assertFalse(modes_example[flag])
        self.assertTrue(modes_example["observe_only"])
        for role in ("discovery", "admission", "scan", "staging", "deploy", "health"):
            service = (repo / "ops" / f"repobeagle-{role}.service").read_text()
            timer = (repo / "ops" / f"repobeagle-{role}.timer").read_text()
            self.assertIn("WorkingDirectory=%h/.local/share/repobeagle-service/current", service)
            self.assertIn("RB_SERVICE_MODE_FILE=", service)
            self.assertIn("NoNewPrivileges=true", service)
            self.assertIn("MemoryMax=", service)
            self.assertIn("UMask=0077", service)
            self.assertIn("rb_service.roles", service)
            self.assertIn("[Timer]", timer)
        import subprocess

        self.assertEqual(
            subprocess.run(["bash", "-n", str(repo / "ops" / "upgrade.sh")]).returncode, 0
        )
        upgrade = (repo / "ops" / "upgrade.sh").read_text()
        self.assertIn("rb_service.deploy", upgrade)
        self.assertIn("rb_service.migrate", upgrade)
        self.assertIn("flock -n 9", upgrade)
        for needle in (
            "--require-signature",
            "--observer-dir",
            "repobeagle-pilot.timer",
            "install-units",
            "read_upgrade_record",
            "--restore-backup",
        ):
            self.assertIn(needle, upgrade)

    def test_upgrade_and_rollback_script_restores_schema_and_modes(self):
        import shutil
        import subprocess

        repo = Path(__file__).resolve().parent.parent
        work = self.root / "upgrade-script"
        checkout = work / "checkout"
        shutil.copytree(repo / "rb_service", checkout / "rb_service")
        shutil.copytree(repo / "ops", checkout / "ops")
        subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.com"], cwd=checkout, check=True
        )
        subprocess.run(["git", "config", "user.name", "Test Operator"], cwd=checkout, check=True)
        subprocess.run(["git", "add", "."], cwd=checkout, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "fixture release"], cwd=checkout, check=True)
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=checkout, text=True
        ).strip()
        home = work / "home"
        data = home / ".local/share/repobeagle-service"
        data.mkdir(parents=True)
        backups = work / "backups"
        backups.mkdir()
        fakebin = work / "bin"
        fakebin.mkdir()
        systemctl_log = work / "systemctl.log"
        fail_stop = work / "fail-stop"
        fail_enable = work / "fail-enable"
        scan_active = work / "scan-active"
        systemctl = fakebin / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            f'echo "$@" >> {systemctl_log}\n'
            'if [ "$1" = --user ]; then shift; fi\n'
            "cmd=$1; unit=$2\n"
            f'if [ "$cmd" = stop ] && [ -f {fail_stop} ]; then exit 1; fi\n'
            f'if [ "$cmd" = enable ] && [ -f {fail_enable} ]; then exit 1; fi\n'
            'case "$cmd" in\n'
            "  is-active)\n"
            f'    if [ "$unit" = repobeagle-pilot.timer ] || {{ [ "$unit" = repobeagle-scan.timer ] && [ -f {scan_active} ]; }}; then echo active; else echo inactive; fi\n'
            "    ;;\n"
            "  is-enabled)\n"
            f'    if [ "$unit" = repobeagle-pilot.timer ] || {{ [ "$unit" = repobeagle-scan.timer ] && [ -f {scan_active} ]; }}; then echo enabled; else echo disabled; fi\n'
            "    ;;\n"
            "esac\n"
            "exit 0\n"
        )
        systemctl.chmod(0o755)
        # Legacy schema v0 database migrates to current on upgrade.
        db = data / "state.sqlite3"
        conn = sqlite3.connect(db)
        conn.executescript(
            """CREATE TABLE repos(repo,last_seen_sha,last_modified,first_seen,updated_at);
            CREATE TABLE scans(id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,counts_json,complete,tools_ok,report_path,scanned_sha);
            CREATE TABLE queue(repo,sha,enqueued_at,attempts,available_at);"""
        )
        conn.execute("INSERT INTO queue VALUES(?,?,?,0,NULL)", (REPO, A, NOW))
        conn.commit()
        conn.close()
        (data / "spec.json").write_bytes((checkout / "ops" / "spec.json").read_bytes())
        (data / "modes.json").write_text('{"observe_only":true}\n')
        previous = data / "releases" / "r1"
        deploy.stage_release(
            checkout,
            previous,
            commit=commit,
            allow_unverified=True,
        )
        deploy.switch_release(data, "r1")
        env = dict(os.environ)
        env["HOME"] = str(home)
        env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
        env["RB_BACKUP_SIGNING_KEY"] = "upgrade-test-key"
        script = checkout / "ops" / "upgrade.sh"
        # Missing signing key fails before migration/switch.
        no_key = dict(env)
        no_key.pop("RB_BACKUP_SIGNING_KEY", None)
        failed = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r2-fail",
            ],
            cwd=checkout,
            env=no_key,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        conn = sqlite3.connect(db)
        try:
            from rb_service.db import schema_version

            self.assertEqual(schema_version(conn), 0)
        finally:
            conn.close()
        # Failure after stopping services restores the previous pilot timer state.
        failed_backup = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(data),
                "--commit",
                commit,
                "--release-id",
                "r2-backup-fail",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(failed_backup.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        self.assertIn("start repobeagle-pilot.timer", systemctl_log.read_text())
        conn = sqlite3.connect(db)
        try:
            from rb_service.db import schema_version

            self.assertEqual(schema_version(conn), 0)
        finally:
            conn.close()
        # Failure while stopping timers restores the captured timer state.
        fail_stop.write_text("1")
        systemctl_log.write_text("")
        stop_failed = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r2-stop-fail",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(stop_failed.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        self.assertIn("start repobeagle-pilot.timer", systemctl_log.read_text())
        self.assertIn("recovery incomplete", stop_failed.stderr)
        fail_stop.unlink()
        scan_active.write_text("1")
        upgraded = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r2",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(upgraded.returncode, 0, upgraded.stderr + upgraded.stdout)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        record = deploy.read_upgrade_record(data, "r2")
        self.assertEqual(record["previous_release"], "r1")
        self.assertEqual((record["schema_before"], record["schema_after"]), (0, 4))
        self.assertTrue(Path(record["backup"]).is_dir())
        self.assertRegex(record["backup_inventory_digest"], r"^[0-9a-f]{64}$")
        units = home / ".config/systemd/user/repobeagle-discovery.service"
        self.assertIn("%h/.local/share/repobeagle-service", units.read_text())
        self.assertTrue((data / "tools/index-repos.txt").is_file())
        self.assertTrue((data / "curated.commit").is_file())
        self.assertIn("enable --now repobeagle-scan.timer", systemctl_log.read_text())
        scan_active.unlink()
        # Another valid signed backup with a different source commit must be rejected.
        alt_dest = work / "alt-backups"
        alt_dest.mkdir()
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "upgrade-test-key"}):
            alt = backup_mod.backup(data, alt_dest, source_commit="other", reserve_gib=0)
        deploy.record_upgrade(
            data,
            "r2",
            {
                **record,
                "backup": alt["backup"],
                "backup_inventory_digest": alt["inventory_digest"],
            },
        )
        wrong_backup = subprocess.run(
            ["bash", str(script), "rollback", "--data-dir", str(data), "--release-id", "r1"],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(wrong_backup.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        deploy.record_upgrade(data, "r2", record)
        # Corrupt target release must fail preflight before live state changes.
        spec_path = previous / "ops" / "spec.json"
        original_spec = spec_path.read_bytes()
        spec_path.write_bytes(b"{}\n")
        corrupt_release = subprocess.run(
            ["bash", str(script), "rollback", "--data-dir", str(data), "--release-id", "r1"],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(corrupt_release.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        conn = sqlite3.connect(db)
        try:
            from rb_service.db import schema_version

            self.assertEqual(schema_version(conn), 4)
        finally:
            conn.close()
        self.assertEqual((data / "modes.json").read_text(), '{"observe_only":true}\n')
        spec_path.write_bytes(original_spec)
        # Failure during timer startup after rollback switch compensates.
        fail_enable.write_text("1")
        start_failed = subprocess.run(
            ["bash", str(script), "rollback", "--data-dir", str(data), "--release-id", "r1"],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(start_failed.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        conn = sqlite3.connect(db)
        try:
            from rb_service.db import schema_version

            self.assertEqual(schema_version(conn), 4)
        finally:
            conn.close()
        self.assertEqual((data / "modes.json").read_text(), '{"observe_only":true}\n')
        fail_enable.unlink()
        rolled = subprocess.run(
            [
                "bash",
                str(script),
                "rollback",
                "--data-dir",
                str(data),
                "--release-id",
                "r1",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(rolled.returncode, 0, rolled.stderr + rolled.stdout)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        conn = sqlite3.connect(db)
        try:
            from rb_service.db import schema_version

            self.assertEqual(schema_version(conn), 0)
        finally:
            conn.close()
        self.assertEqual((data / "modes.json").read_text(), '{"observe_only":true}\n')
        log = systemctl_log.read_text()
        self.assertIn("disable --now repobeagle-pilot.timer", log)

    def test_upgrade_modes_compensation_quiescence_and_release_root(self):
        import shutil
        import subprocess

        repo = Path(__file__).resolve().parent.parent
        work = self.root / "upgrade-modes"
        checkout = work / "checkout"
        shutil.copytree(repo / "rb_service", checkout / "rb_service")
        shutil.copytree(repo / "ops", checkout / "ops")
        subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.com"], cwd=checkout, check=True
        )
        subprocess.run(["git", "config", "user.name", "Test Operator"], cwd=checkout, check=True)
        subprocess.run(["git", "add", "."], cwd=checkout, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "fixture release"], cwd=checkout, check=True)
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=checkout, text=True
        ).strip()
        home = work / "home"
        data = home / ".local/share/repobeagle-service"
        data.mkdir(parents=True)
        backups = work / "backups"
        backups.mkdir()
        fakebin = work / "bin"
        fakebin.mkdir()
        systemctl_log = work / "systemctl.log"
        fail_enable = work / "fail-enable"
        bad_active = work / "bad-active"
        systemctl = fakebin / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            f'echo "$@" >> {systemctl_log}\n'
            'if [ "$1" = --user ]; then shift; fi\n'
            "cmd=$1; unit=$2\n"
            f'if [ "$cmd" = enable ] && [ -f {fail_enable} ]; then exit 1; fi\n'
            'case "$cmd" in\n'
            "  show)\n"
            '    case "$unit" in repobeagle-pilot.timer|repobeagle-pilot.service) echo loaded;; *) echo not-found;; esac\n'
            "    exit 0;;\n"
            "  stop)\n"
            '    case "$unit" in repobeagle-pilot.timer|repobeagle-pilot.service) exit 0;; *) echo "Unit $unit not loaded." >&2; exit 5;; esac;;\n'
            "  is-active)\n"
            f'    if [ -f {bad_active} ]; then case "$unit" in *.service) cat {bad_active}; exit 0;; esac; fi\n'
            '    if [ "$unit" = repobeagle-pilot.timer ]; then echo active; else echo inactive; fi\n'
            "    ;;\n"
            "  is-enabled)\n"
            '    case "$unit" in repobeagle-pilot.timer) echo enabled;; repobeagle-pilot.service) echo static;; *) echo not-found;; esac\n'
            "    ;;\n"
            "esac\n"
            "exit 0\n"
        )
        systemctl.chmod(0o755)
        db = data / "state.sqlite3"
        conn = sqlite3.connect(db)
        conn.executescript(
            """CREATE TABLE repos(repo,last_seen_sha,last_modified,first_seen,updated_at);
            CREATE TABLE scans(id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,counts_json,complete,tools_ok,report_path,scanned_sha);
            CREATE TABLE queue(repo,sha,enqueued_at,attempts,available_at);"""
        )
        conn.execute("INSERT INTO queue VALUES(?,?,?,0,NULL)", (REPO, A, NOW))
        conn.commit()
        conn.close()
        (data / "spec.json").write_bytes((checkout / "ops" / "spec.json").read_bytes())
        (data / "tools").mkdir()
        (data / "tools" / "index-repos.txt").write_text("custom\n")
        env = dict(os.environ)
        env["HOME"] = str(home)
        env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
        env["RB_BACKUP_SIGNING_KEY"] = "upgrade-test-key"
        script = checkout / "ops" / "upgrade.sh"
        external = work / "external-releases"
        external.mkdir()
        sentinel = external / ".r1.tmp"
        sentinel.write_text("keep")
        os.symlink(external, data / "releases")
        symlink_failed = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r1",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(symlink_failed.returncode, 0)
        self.assertIn("releases root must not be a symlink", symlink_failed.stderr)
        self.assertEqual(sentinel.read_text(), "keep")
        self.assertFalse((external / "r1").exists())
        os.unlink(data / "releases")
        previous = data / "releases" / "r1"
        deploy.stage_release(checkout, previous, commit=commit, allow_unverified=True)
        deploy.switch_release(data, "r1")
        fail_switch = work / "fail-switch"
        real_python = shutil.which("python3")
        wrapper = fakebin / "python3"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" = "-m" ] && [ "$2" = "rb_service.deploy" ] && [ "$3" = "switch" ] && [ -f "{fail_switch}" ]; then exit 1; fi\n'
            f'exec "{real_python}" "$@"\n'
        )
        wrapper.chmod(0o755)
        outside_target = work / "outside-target"
        os.symlink(outside_target, data / "curated.commit")
        symlink_curated = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r-symlink",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(symlink_curated.returncode, 0)
        self.assertIn("curated.commit must not be a symlink", symlink_curated.stderr)
        self.assertFalse(outside_target.exists())
        os.unlink(data / "curated.commit")
        outside_list = work / "outside-list.txt"
        outside_list.write_text("keep\n")
        os.symlink(outside_list, data / "tools" / "index-huggingface.txt")
        symlink_tool = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r-symlink-tool",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(symlink_tool.returncode, 0)
        self.assertIn("unsafe destination", symlink_tool.stderr)
        self.assertEqual(outside_list.read_text(), "keep\n")
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        (data / "tools" / "index-huggingface.txt").unlink()
        fail_switch.write_text("1")
        failed_switch = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r-clean-fail",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(failed_switch.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        self.assertFalse((data / "modes.json").exists())
        self.assertFalse((data / "curated.commit").exists())
        self.assertFalse((data / "tools" / "index-huggingface.txt").exists())
        self.assertFalse((data / "tools" / "index-modelscope.txt").exists())
        self.assertEqual((data / "tools" / "index-repos.txt").read_text(), "custom\n")
        (data / "curated.commit").write_text("")
        (data / "curated.commit").chmod(0o4640)
        os.utime(
            data / "curated.commit",
            ns=(1600000000000000000, 1700000000000000000),
        )
        marker_before = (data / "curated.commit").stat()
        fail_switch.write_text("1")
        empty_marker_failed = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r-empty-marker",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(empty_marker_failed.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        self.assertTrue((data / "curated.commit").is_file())
        marker_after = (data / "curated.commit").stat()
        self.assertEqual(marker_after.st_mode & 0o7777, 0o4640)
        self.assertEqual(marker_after.st_mode & 0o7777, marker_before.st_mode & 0o7777)
        self.assertEqual(marker_after.st_uid, marker_before.st_uid)
        self.assertEqual(marker_after.st_gid, marker_before.st_gid)
        self.assertEqual(marker_after.st_atime_ns, marker_before.st_atime_ns)
        self.assertEqual(marker_after.st_mtime_ns, marker_before.st_mtime_ns)
        self.assertEqual((data / "curated.commit").read_bytes(), b"")
        fail_switch.unlink()
        upgraded = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r2",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(upgraded.returncode, 0, upgraded.stderr + upgraded.stdout)
        self.assertTrue((data / "modes.json").is_file())
        self.assertEqual((data / "tools" / "index-repos.txt").read_text(), "custom\n")
        self.assertTrue((data / "tools" / "index-huggingface.txt").is_file())
        self.assertTrue((data / "tools" / "index-modelscope.txt").is_file())
        # A failed rollback restores the modes file created by the upgrade.
        fail_enable.write_text("1")
        failed_rollback = subprocess.run(
            ["bash", str(script), "rollback", "--data-dir", str(data), "--release-id", "r1"],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(failed_rollback.returncode, 0)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r2"))
        self.assertTrue((data / "modes.json").is_file())
        conn = sqlite3.connect(db)
        try:
            from rb_service.db import schema_version

            self.assertEqual(schema_version(conn), 4)
        finally:
            conn.close()
        fail_enable.unlink()
        rolled = subprocess.run(
            ["bash", str(script), "rollback", "--data-dir", str(data), "--release-id", "r1"],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(rolled.returncode, 0, rolled.stderr + rolled.stdout)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        self.assertFalse((data / "modes.json").exists())
        # A later failed rollback skips compensation when quiescence is not
        # positively confirmed.
        upgraded3 = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r3",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(upgraded3.returncode, 0, upgraded3.stderr + upgraded3.stdout)
        self.assertTrue((data / "modes.json").is_file())
        fail_enable.write_text("1")
        bad_active.write_text("activating")
        log_before = systemctl_log.read_text()
        unconfirmed = subprocess.run(
            ["bash", str(script), "rollback", "--data-dir", str(data), "--release-id", "r1"],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(unconfirmed.returncode, 0)
        self.assertIn("could not confirm writer quiescence", unconfirmed.stderr)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r1"))
        self.assertFalse((data / "modes.json").exists())
        new_log = systemctl_log.read_text()[len(log_before) :]
        self.assertNotIn("start repobeagle-pilot.timer", new_log)
        # When compensation cannot confirm quiescence, runtime files created by
        # the failed upgrade are preserved rather than removed.
        (data / "curated.commit").unlink(missing_ok=True)
        (data / "tools" / "index-huggingface.txt").unlink(missing_ok=True)
        (data / "tools" / "index-modelscope.txt").unlink(missing_ok=True)
        unquiesced = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r-preserve",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(unquiesced.returncode, 0)
        self.assertIn("could not confirm writer quiescence", unquiesced.stderr)
        self.assertEqual(os.readlink(data / "current"), os.path.join("releases", "r-preserve"))
        self.assertTrue((data / "modes.json").is_file())
        self.assertTrue((data / "curated.commit").is_file())
        self.assertTrue((data / "tools" / "index-huggingface.txt").is_file())
        self.assertTrue((data / "tools" / "index-modelscope.txt").is_file())
        fresh = work / "first-data"
        fresh.mkdir()
        (fresh / "spec.json").write_bytes((checkout / "ops" / "spec.json").read_bytes())
        State(fresh / "state.sqlite3").close()
        fresh_backups = work / "first-backups"
        fresh_backups.mkdir()
        first_failed = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(fresh),
                "--backup-dir",
                str(fresh_backups),
                "--commit",
                commit,
                "--release-id",
                "r-first",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(first_failed.returncode, 0)
        self.assertIn("recovery incomplete", first_failed.stderr)
        self.assertEqual(os.readlink(fresh / "current"), os.path.join("releases", "r-first"))
        self.assertTrue((fresh / "modes.json").is_file())
        self.assertTrue((fresh / "curated.commit").is_file())
        self.assertTrue((fresh / "tools" / "index-huggingface.txt").is_file())

    def test_install_script_copies_providers_and_missing_curated_lists(self):
        import subprocess

        repo = Path(__file__).resolve().parent.parent
        work = self.root / "install-script"
        home = work / "home"
        data = home / ".local/share/repobeagle-service"
        (data / "site").mkdir(parents=True)
        (data / "site" / "manifest.json").write_text("{}")
        (data / "vault").mkdir()
        (data / "vault" / "publisher.sqlite3").write_text("db")
        (data / "tools").mkdir()
        (data / "tools" / "index-repos.txt").write_text("keep\n")
        fakebin = work / "bin"
        fakebin.mkdir()
        for name in ("docker", "systemctl"):
            script = fakebin / name
            script.write_text("#!/bin/sh\nexit 0\n")
            script.chmod(0o755)
        env = dict(os.environ)
        env["HOME"] = str(home)
        env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
        external = work / "external"
        external.mkdir()
        (data / "app").symlink_to(external)
        app_symlink = subprocess.run(
            ["bash", str(repo / "ops" / "install.sh")],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(app_symlink.returncode, 0)
        self.assertIn("app must not be a symlink", app_symlink.stderr)
        self.assertEqual(list(external.iterdir()), [])
        (data / "app").unlink()
        (data / "curated.commit").symlink_to(data / "tools" / "index-repos.txt")
        curated_symlink = subprocess.run(
            ["bash", str(repo / "ops" / "install.sh")],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(curated_symlink.returncode, 0)
        self.assertIn("curated.commit must not be a symlink", curated_symlink.stderr)
        self.assertEqual((data / "tools" / "index-repos.txt").read_text(), "keep\n")
        (data / "curated.commit").unlink()
        result = subprocess.run(
            ["bash", str(repo / "ops" / "install.sh")],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue((data / "app" / "rb_service" / "providers" / "huggingface.py").is_file())
        self.assertEqual((data / "tools" / "index-repos.txt").read_text(), "keep\n")
        self.assertTrue((data / "tools" / "index-huggingface.txt").is_file())
        self.assertTrue((data / "tools" / "index-modelscope.txt").is_file())

    def test_upgrade_release_root_replacement_during_staging_is_safe(self):
        import shutil
        import subprocess

        repo = Path(__file__).resolve().parent.parent
        work = self.root / "upgrade-root-race"
        checkout = work / "checkout"
        shutil.copytree(repo / "rb_service", checkout / "rb_service")
        shutil.copytree(repo / "ops", checkout / "ops")
        subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.com"], cwd=checkout, check=True
        )
        subprocess.run(["git", "config", "user.name", "Test Operator"], cwd=checkout, check=True)
        subprocess.run(["git", "add", "."], cwd=checkout, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "fixture release"], cwd=checkout, check=True)
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=checkout, text=True
        ).strip()
        home = work / "home"
        data = home / ".local/share/repobeagle-service"
        data.mkdir(parents=True)
        backups = work / "backups"
        backups.mkdir()
        external = work / "external"
        external.mkdir()
        sentinel = external / "sentinel"
        sentinel.write_text("keep")
        (data / "spec.json").write_bytes((checkout / "ops" / "spec.json").read_bytes())
        sqlite3.connect(data / "state.sqlite3").close()
        (data / "releases").mkdir()
        fakebin = work / "bin"
        fakebin.mkdir()
        systemctl = fakebin / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = --user ]; then shift; fi\n'
            'case "$1" in is-active) echo inactive;; is-enabled) echo disabled;; esac\n'
            "exit 0\n"
        )
        systemctl.chmod(0o755)
        swap_flag = work / "swap"
        fail_flag = work / "fail"
        verify_flag = work / "verify-swap"
        switch_flag = work / "switch-swap"
        real_python = shutil.which("python3")
        wrapper = fakebin / "python3"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" = "-m" ] && [ "$2" = "rb_service.deploy" ] && [ "$3" = "stage" ] && [ -f "{swap_flag}" ]; then\n'
            f'  rm -f "{swap_flag}"\n'
            f'  mv "{data}/releases" "{data}/orig"\n'
            f'  ln -s "{external}" "{data}/releases"\n'
            f'  if [ -f "{fail_flag}" ]; then exit 1; fi\n'
            "fi\n"
            f'if [ "$1" = "-m" ] && [ "$2" = "rb_service.deploy" ] && [ "$3" = "verify" ] && [ -f "{verify_flag}" ]; then\n'
            f'  rm -f "{verify_flag}"\n'
            f'  "{real_python}" "$@" || exit $?\n'
            f'  mv "{data}/releases/r1" "{data}/releases-real"\n'
            f'  ln -s "{external}/r1" "{data}/releases/r1"\n'
            "  exit 0\n"
            "fi\n"
            f'if [ "$1" = "-m" ] && [ "$2" = "rb_service.deploy" ] && [ "$3" = "switch" ] && [ -f "{switch_flag}" ]; then\n'
            f'  rm -f "{switch_flag}"\n'
            f'  mv "{data}/releases/r1" "{data}/releases/r1-original"\n'
            f'  mv "{data}/releases/r-replace" "{data}/releases/r1"\n'
            "fi\n"
            f'exec "{real_python}" "$@"\n'
        )
        wrapper.chmod(0o755)
        env = dict(os.environ)
        env["HOME"] = str(home)
        env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
        env["RB_BACKUP_SIGNING_KEY"] = "upgrade-test-key"
        script = checkout / "ops" / "upgrade.sh"
        for failing in (True, False):
            if (data / "releases").is_symlink():
                (data / "releases").unlink()
            if (data / "orig").exists():
                shutil.rmtree(data / "orig")
            if (data / "releases").exists():
                shutil.rmtree(data / "releases")
            (data / "releases").mkdir()
            swap_flag.write_text("1")
            if failing:
                fail_flag.write_text("1")
            elif fail_flag.exists():
                fail_flag.unlink()
            result = subprocess.run(
                [
                    "bash",
                    str(script),
                    "upgrade",
                    "--data-dir",
                    str(data),
                    "--backup-dir",
                    str(backups),
                    "--commit",
                    commit,
                    "--release-id",
                    "r1",
                ],
                cwd=checkout,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            if not failing:
                self.assertIn("releases root changed during validation", result.stderr)
            self.assertEqual(sentinel.read_text(), "keep")
            self.assertFalse((external / "r1").exists())
            self.assertFalse((external / ".r1.tmp").exists())
            self.assertEqual(list(data.glob(".release-stage-*")), [])
        if (data / "releases").is_symlink():
            (data / "releases").unlink()
        if (data / "orig").exists():
            shutil.rmtree(data / "orig")
        if (data / "releases-real").exists():
            shutil.rmtree(data / "releases-real")
        if (data / "releases").exists():
            shutil.rmtree(data / "releases")
        (data / "releases").mkdir()
        verify_flag.write_text("1")
        verify_result = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r1",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(verify_result.returncode, 0)
        self.assertIn("release directory changed during validation", verify_result.stderr)
        self.assertFalse((external / "r1").exists())
        self.assertEqual(sentinel.read_text(), "keep")
        for name in ("releases", "releases-real", "r1-original"):
            target = data / name
            if target.is_symlink():
                target.unlink()
            elif target.exists():
                shutil.rmtree(target)
        (data / "releases").mkdir()
        for suffix in ("", "-wal", "-shm"):
            (data / f"state.sqlite3{suffix}").unlink(missing_ok=True)
        State(data / "state.sqlite3").close()
        deploy.stage_release(
            checkout,
            data / "releases" / "r-replace",
            commit="b" * 40,
            allow_unverified=True,
        )
        switch_flag.write_text("1")
        switch_result = subprocess.run(
            [
                "bash",
                str(script),
                "upgrade",
                "--data-dir",
                str(data),
                "--backup-dir",
                str(backups),
                "--commit",
                commit,
                "--release-id",
                "r1",
            ],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(switch_result.returncode, 0)
        self.assertIn("release directory changed during validation", switch_result.stderr)
        self.assertFalse((data / "current").exists())
        self.assertFalse((data / "current").is_symlink())

    def test_install_units_transaction_and_symlink_validation(self):
        ops = self.src / "ops"
        (ops / "repobeagle-a.service").write_text("A=%h/.local/share/repobeagle-service\n")
        (ops / "repobeagle-b.timer").write_text("B=%h/.local/share/repobeagle-service\n")
        units = self.root / "unit-txn"
        units.mkdir()
        (units / "repobeagle-old.service").write_text("OLD\n")
        (units / "repobeagle-a.service").write_text("PREVIOUS\n")
        backup = self.root / "units-backup.json"
        calls = []
        real_replace = os.replace

        def flaky_replace(src, dst):
            calls.append(dst)
            if len(calls) == 2:
                raise OSError("unit install failed")
            return real_replace(src, dst)

        with mock.patch("rb_service.deploy.os.replace", side_effect=flaky_replace):
            with self.assertRaisesRegex(OSError, "unit install failed"):
                deploy.install_units(ops, units, self.root / "custom", backup_file=backup)
        self.assertEqual((units / "repobeagle-a.service").read_text(), "PREVIOUS\n")
        self.assertEqual((units / "repobeagle-old.service").read_text(), "OLD\n")
        self.assertFalse((units / "repobeagle-b.timer").exists())
        installed = deploy.install_units(ops, units, self.root / "custom", backup_file=backup)
        self.assertEqual(installed, ["repobeagle-a.service", "repobeagle-b.timer"])
        self.assertFalse((units / "repobeagle-old.service").exists())
        deploy.restore_units(backup, units)
        self.assertEqual((units / "repobeagle-a.service").read_text(), "PREVIOUS\n")
        self.assertEqual((units / "repobeagle-old.service").read_text(), "OLD\n")
        self.assertFalse((units / "repobeagle-b.timer").exists())
        # Failed unit restore keeps the complete pre-restore set.
        (units / "repobeagle-b.timer").write_text("CURRENT-B\n")
        calls.clear()
        with mock.patch("rb_service.deploy.os.replace", side_effect=flaky_replace):
            with self.assertRaisesRegex(OSError, "unit install failed"):
                deploy.restore_units(backup, units)
        self.assertEqual((units / "repobeagle-a.service").read_text(), "PREVIOUS\n")
        self.assertEqual((units / "repobeagle-b.timer").read_text(), "CURRENT-B\n")
        self.assertEqual((units / "repobeagle-old.service").read_text(), "OLD\n")
        data = self.root / "symlink-data"
        (data / "releases" / "r1").mkdir(parents=True)
        os.symlink("/etc", data / "current")
        with self.assertRaisesRegex(ValueError, "managed release symlink"):
            deploy.current_release_id(data)
        os.unlink(data / "current")
        os.symlink("releases/r1", data / "current")
        self.assertEqual(deploy.current_release_id(data), "r1")
        os.symlink(data / "releases" / "r1", data / "releases" / "r-link")
        with self.assertRaisesRegex(ValueError, "symlink"):
            deploy.switch_release(data, "r-link")
        os.unlink(data / "current")
        os.symlink("releases/r-link", data / "current")
        with self.assertRaisesRegex(ValueError, "not managed"):
            deploy.current_release_id(data)

    def test_install_units_and_upgrade_records(self):
        ops = self.src / "ops"
        (ops / "repobeagle-test.service").write_text(
            "WorkingDirectory=%h/.local/share/repobeagle-service/current\n"
        )
        data = self.root / "custom-data"
        data.mkdir()
        units = self.root / "units"
        installed = deploy.install_units(ops, units, data)
        self.assertEqual(installed, ["repobeagle-test.service"])
        text = (units / "repobeagle-test.service").read_text()
        self.assertIn(str(data.resolve()), text)
        self.assertNotIn("%h/.local/share/repobeagle-service", text)
        record = {
            "schema": "service-upgrade",
            "schema_version": 1,
            "release_id": "r2",
            "previous_release": "r1",
            "backup": "/private/backup",
            "backup_signed": True,
            "schema_before": 1,
            "schema_after": 2,
            "modes_before": True,
        }
        deploy.record_upgrade(data, "r2", record)
        self.assertEqual(deploy.read_upgrade_record(data, "r2"), record)
        with self.assertRaisesRegex(ValueError, "missing upgrade record"):
            deploy.read_upgrade_record(data, "missing")
        with self.assertRaisesRegex(ValueError, "invalid release id"):
            deploy.record_upgrade(data, "../bad", record)
        self.assertIsNone(deploy.current_release_id(data))

    def test_release_units_keep_observer_timer_and_resolve_release_code(self):
        repo = Path(__file__).resolve().parent.parent
        units = deploy.render_units(repo / "ops", Path.home() / ".local/share/repobeagle-service")
        self.assertIn("repobeagle-observe.timer", units)
        self.assertIn("OnCalendar=2026-12-24 *:00/10:00 UTC", units["repobeagle-observe.timer"])
        local = units["repobeagle-local.service"]
        self.assertIn("WorkingDirectory=%h/.local/share/repobeagle-service", local)
        self.assertIn(
            "PYTHONPATH=%h/.local/share/repobeagle-service/current:"
            "%h/.local/share/repobeagle-service/app",
            local,
        )
        self.assertNotIn("Environment=PYTHONPATH", local)


class BackupRestoreGcCostTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.state = State(self.data / "state.sqlite3")
        self.addCleanup(self.state.close)
        self.state.record_observation(REPO, A, observed_at="2026-12-17T10:00:00Z")
        self.state.enqueue(REPO, A)
        raw = raw_report()
        raw_digest = hashlib.sha256(raw).hexdigest()
        self.raw_path = self.data / "raw" / "results" / "owner" / "model" / A / "r.json"
        self.raw_path.parent.mkdir(parents=True)
        self.raw_path.write_bytes(raw)
        self.state.record_scan(
            repo=REPO,
            sha=A,
            scanned_at="2026-12-17T10:00:00Z",
            meta={
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "report_digest": raw_digest,
            },
            verdict="YELLOW",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/owner/model/" + A + "/r.json",
        )
        (self.data / "spec.json").write_text(json.dumps({"image": "i"}))
        # Publisher DB + site.
        self.site = self.data / "site"
        self.pub = Publisher(self.data / "vault" / "publisher.sqlite3", self.site)
        self.pub.observe(REPO, A)
        path = f"evidence/huggingface.co/owner/model/{A}/{raw_digest}.json"
        self.pub._add(REPO, A, raw, b"sig", path, alias=legacy(REPO))
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (raw_digest,)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute("UPDATE catalog SET chosen=?,dirty=1 WHERE repo=?", (rid, REPO))
        self.pub.render()
        self.pub.db.close()
        # Observer DB.
        self.observer = self.root / "observer"
        self.observer.mkdir()
        conn = sqlite3.connect(self.observer / "observations.sqlite3")
        conn.executescript(OBSERVE_SCHEMA)
        conn.execute(
            "INSERT INTO progress VALUES(1,?,?,NULL,NULL)", (int(NOW_EPOCH), int(NOW_EPOCH))
        )
        conn.execute("INSERT INTO passes VALUES(?,1,1,0,0,0,0,NULL,0)", (int(NOW_EPOCH),))
        conn.commit()
        conn.close()

    def test_backup_restore_rehearsal_corruption_and_lock(self):
        dest = self.root / "backups"
        dest.mkdir()
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": ""}):
            with self.assertRaisesRegex(ValueError, "signed backup requires"):
                backup_mod.backup(
                    self.data,
                    dest,
                    observer_dir=self.observer,
                    reserve_gib=0,
                    require_signature=True,
                )
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "test-key"}):
            result = backup_mod.backup(
                self.data,
                dest,
                observer_dir=self.observer,
                source_commit="abc1234",
                now="2026-12-17T12:00:00Z",
                reserve_gib=0,
                require_signature=True,
            )
        self.assertTrue(result["observer_included"])
        self.assertTrue(result["signed"])
        backup_dir = Path(result["backup"])
        restored = self.root / "restored"
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "test-key"}):
            report = restore_mod.rehearse(backup_dir, restored)
        self.assertTrue(report["ok"])
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "test-key"}):
            inventory = restore_mod.verify_inventory(backup_dir)
            self.assertEqual(inventory["schema"], "service-backup")
            target = self.root / "runtime-restore"
            target.mkdir()
            (target / "state.sqlite3").write_bytes(b"broken")
            restored_data = restore_mod.restore_runtime_data(backup_dir, target)
            self.assertIn("state.sqlite3", restored_data["restored"])
            self.assertEqual(restore_mod._check_db(target / "state.sqlite3", None)["scans"], 1)
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": ""}):
            with self.assertRaisesRegex(ValueError, "requires RB_BACKUP_SIGNING_KEY"):
                restore_mod.verify_inventory(backup_dir)
        self.assertEqual(report["rerender"]["files_written"], 0)
        self.assertEqual(report["synthetic"]["repos_rendered"], 1)
        self.assertEqual(report["queue"]["queued"], 1)
        self.assertEqual(report["databases"]["state.sqlite3"]["scans"], 1)
        # Corrupted file and missing file fail verification.
        corrupt = self.root / "corrupt"
        import shutil

        shutil.copytree(backup_dir, corrupt)
        (corrupt / "spec.json").write_text("{}")
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "test-key"}):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                restore_mod.rehearse(corrupt, self.root / "restore2")
        missing = self.root / "missing"
        shutil.copytree(backup_dir, missing)
        (missing / "spec.json").unlink()
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "test-key"}):
            with self.assertRaisesRegex(ValueError, "inventory mismatch"):
                restore_mod.rehearse(missing, self.root / "restore3")
        # Wrong signing key fails.
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "wrong"}):
            with self.assertRaisesRegex(ValueError, "signature mismatch"):
                restore_mod.rehearse(backup_dir, self.root / "restore4")
        # Writer lock blocks backup.
        import fcntl

        lock = (self.data / "writer.lock").open("a+")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with self.assertRaisesRegex(RuntimeError, "writer is busy"):
                backup_mod.backup(self.data, dest, observer_dir=self.observer, reserve_gib=0)
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()

    def test_runtime_restore_rolls_back_partial_failure(self):
        dest = self.root / "txn-backups"
        dest.mkdir()
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "test-key"}):
            backup = backup_mod.backup(self.data, dest, reserve_gib=0)
            backup_dir = Path(backup["backup"])
            target = self.root / "txn-target"
            for rel in ("state.sqlite3", "vault/publisher.sqlite3"):
                source = sqlite3.connect(
                    (self.data / rel).resolve().as_uri() + "?mode=ro", uri=True
                )
                destination = target / rel
                destination.parent.mkdir(parents=True, exist_ok=True)
                copy = sqlite3.connect(destination)
                try:
                    source.backup(copy)
                finally:
                    copy.close()
                    source.close()
            conn = sqlite3.connect(target / "state.sqlite3")
            conn.execute("INSERT OR REPLACE INTO meta VALUES('marker','target')")
            conn.commit()
            conn.close()
            result = restore_mod.restore_runtime_data(
                backup_dir,
                target,
                restore_modes=False,
                keep_rollback=True,
            )
            self.assertTrue(Path(result["rollback_dir"]).is_dir())
            conn = sqlite3.connect(target / "state.sqlite3")
            try:
                self.assertIsNone(
                    conn.execute("SELECT value FROM meta WHERE key='marker'").fetchone()
                )
            finally:
                conn.close()
            restore_mod.restore_previous(result["rollback_dir"], target)
            restore_mod.discard_rollback(result["rollback_dir"])
            conn = sqlite3.connect(target / "state.sqlite3")
            try:
                self.assertEqual(
                    conn.execute("SELECT value FROM meta WHERE key='marker'").fetchone()[0],
                    "target",
                )
            finally:
                conn.close()
            calls = []
            real_copy = restore_mod._atomic_copy

            def flaky(source, destination):
                calls.append(destination)
                if len(calls) == 2:
                    raise OSError("disk full")
                return real_copy(source, destination)

            with mock.patch.object(restore_mod, "_atomic_copy", side_effect=flaky):
                with self.assertRaisesRegex(OSError, "disk full"):
                    restore_mod.restore_runtime_data(backup_dir, target, restore_modes=False)
            conn = sqlite3.connect(target / "state.sqlite3")
            try:
                self.assertEqual(
                    conn.execute("SELECT value FROM meta WHERE key='marker'").fetchone()[0],
                    "target",
                )
            finally:
                conn.close()
            self.assertFalse(list(target.glob(".restore-stage-*")))
            self.assertFalse(list(target.glob(".restore-rollback-*")))
            with self.assertRaisesRegex(ValueError, "table set mismatch"):
                restore_mod._check_db(
                    target / "state.sqlite3",
                    {"meta": 1, "missing_table": 0},
                )
            with self.assertRaisesRegex(ValueError, "inventory digest mismatch"):
                restore_mod.restore_runtime_data(
                    backup_dir,
                    target,
                    restore_modes=False,
                    expected_inventory_digest="0" * 64,
                )
            kept = restore_mod.restore_runtime_data(
                backup_dir, target, restore_modes=False, keep_rollback=True
            )
            conn = sqlite3.connect(target / "state.sqlite3")
            conn.execute("INSERT OR REPLACE INTO meta VALUES('marker','live')")
            conn.commit()
            conn.close()
            (Path(kept["rollback_dir"]) / "state.sqlite3").unlink()
            with self.assertRaisesRegex(ValueError, "missing or corrupted"):
                restore_mod.restore_previous(kept["rollback_dir"], target)
            conn = sqlite3.connect(target / "state.sqlite3")
            try:
                self.assertEqual(
                    conn.execute("SELECT value FROM meta WHERE key='marker'").fetchone()[0],
                    "live",
                )
            finally:
                conn.close()
            restore_mod.discard_rollback(kept["rollback_dir"])
            kept2 = restore_mod.restore_runtime_data(
                backup_dir, target, restore_modes=False, keep_rollback=True
            )
            conn = sqlite3.connect(target / "state.sqlite3")
            conn.execute("INSERT OR REPLACE INTO meta VALUES('marker','live2')")
            conn.commit()
            conn.close()
            manifest_path = Path(kept2["rollback_dir"]) / "manifest.json"
            manifest = json.loads(manifest_path.read_bytes())
            manifest["files"] = [item for item in manifest["files"] if item != "state.sqlite3"]
            manifest_path.write_text(json.dumps(manifest, sort_keys=True))
            with self.assertRaisesRegex(ValueError, "digest inventory"):
                restore_mod.restore_previous(kept2["rollback_dir"], target)
            conn = sqlite3.connect(target / "state.sqlite3")
            try:
                self.assertEqual(
                    conn.execute("SELECT value FROM meta WHERE key='marker'").fetchone()[0],
                    "live2",
                )
            finally:
                conn.close()
            restore_mod.discard_rollback(kept2["rollback_dir"])
            # Signed inventory with empty database metadata must fail closed.
            import hmac

            broken = self.root / "broken-db-meta"
            shutil.copytree(backup_dir, broken)
            doc = json.loads((broken / "inventory.json").read_bytes())
            doc["databases"]["state.sqlite3"] = {}
            raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
            (broken / "inventory.json").write_bytes(raw)
            (broken / "inventory.sig").write_text(
                hmac.new(b"test-key", raw, hashlib.sha256).hexdigest() + "\n"
            )
            with self.assertRaisesRegex(ValueError, "invalid database inventory"):
                restore_mod.verify_inventory(broken)
            # A database file present in files must be declared in databases.
            undeclared = self.root / "undeclared-db"
            shutil.copytree(backup_dir, undeclared)
            archive = undeclared / "vault" / "archive.sqlite3"
            archive.parent.mkdir(parents=True, exist_ok=True)
            archive.write_bytes(b"archive-bytes")
            doc = json.loads((undeclared / "inventory.json").read_bytes())
            doc["files"].append(
                {
                    "path": "vault/archive.sqlite3",
                    "size": len(b"archive-bytes"),
                    "sha256": hashlib.sha256(b"archive-bytes").hexdigest(),
                }
            )
            raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
            (undeclared / "inventory.json").write_bytes(raw)
            (undeclared / "inventory.sig").write_text(
                hmac.new(b"test-key", raw, hashlib.sha256).hexdigest() + "\n"
            )
            with self.assertRaisesRegex(
                ValueError, "database file missing from database inventory"
            ):
                restore_mod.verify_inventory(undeclared)
            with self.assertRaisesRegex(
                ValueError, "database file missing from database inventory"
            ):
                restore_mod.restore_runtime_data(
                    undeclared,
                    target,
                    restore_modes=False,
                    expected_inventory_digest=hashlib.sha256(raw).hexdigest(),
                )
            # A pre-existing WAL with no base database survives compensation.
            side_target = self.root / "txn-sidecar"
            side_target.mkdir()
            (side_target / "state.sqlite3-wal").write_bytes(b"prior-wal")
            side_restore = restore_mod.restore_runtime_data(
                backup_dir,
                side_target,
                restore_modes=False,
                keep_rollback=True,
            )
            self.assertTrue((side_target / "state.sqlite3").is_file())
            restore_mod.restore_previous(side_restore["rollback_dir"], side_target)
            self.assertFalse((side_target / "state.sqlite3").exists())
            self.assertEqual((side_target / "state.sqlite3-wal").read_bytes(), b"prior-wal")
            restore_mod.discard_rollback(side_restore["rollback_dir"])

    def test_gc_dry_run_backup_gate_grace_and_holds(self):
        old = self.site / "evidence" / "old.json"
        new = self.site / "evidence" / "new.json"
        hold = self.site / "evidence" / "held.json"
        old.parent.mkdir(parents=True, exist_ok=True)
        for p in (old, new, hold):
            p.write_bytes(b"{}")
        old_time = 1797500000.0 - 10 * 86400
        for p in (old, hold):
            os.utime(p, (old_time, old_time))
        os.utime(new, (1797500000.0, 1797500000.0))
        report = gc_mod.collect(
            self.site,
            pub_db=self.data / "vault" / "publisher.sqlite3",
            now=1797500000.0,
            holds=["evidence/held.json"],
        )
        paths = {c["path"] for c in report["candidates"]}
        self.assertIn("evidence/old.json", paths)
        self.assertNotIn("evidence/new.json", paths)
        self.assertNotIn("evidence/held.json", paths)
        self.assertTrue(old.exists())
        with self.assertRaisesRegex(ValueError, "verified backup"):
            gc_mod.collect(
                self.site,
                pub_db=self.data / "vault" / "publisher.sqlite3",
                apply=True,
                backup_verified=False,
                now=1797500000.0,
            )
        applied = gc_mod.collect(
            self.site,
            pub_db=self.data / "vault" / "publisher.sqlite3",
            apply=True,
            backup_verified=True,
            now=1797500000.0,
            holds=["evidence/held.json"],
        )
        self.assertEqual(applied["deleted"], ["evidence/old.json"])
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())
        self.assertTrue(hold.exists())

    def test_cost_estimate_and_quota(self):
        usage = cost.Usage(
            retained_history_gb=100,
            replicas=2,
            backups_gb=50,
            logs_gb=10,
            put_requests=1_000_000,
            get_requests=5_000_000,
            list_requests=100_000,
            api_requests=100_000,
            egress_gb=500,
            cpu_hours=100,
            burst_egress_gb=50,
            abuse_margin=0.1,
        )
        estimate = cost.estimate_monthly_cost(usage)
        self.assertGreater(estimate["monthly_total"], 0)
        breakdown = estimate["breakdown"]
        self.assertAlmostEqual(sum(breakdown.values()), estimate["monthly_total"], places=4)
        quota = cost.Quota(
            max_storage_gb=150, max_egress_gb=400, max_cpu_hours=50, max_monthly_cost=1
        )
        with self.assertRaises(cost.QuotaExceeded) as ctx:
            cost.enforce_quota(usage, quota)
        self.assertEqual(ctx.exception.reason, "storage_quota")
        for reason, q in (
            ("egress_quota", cost.Quota(max_egress_gb=400)),
            ("cpu_quota", cost.Quota(max_cpu_hours=50)),
            ("cost_quota", cost.Quota(max_monthly_cost=1)),
        ):
            with self.assertRaises(cost.QuotaExceeded) as ctx:
                cost.enforce_quota(usage, q)
            self.assertEqual(ctx.exception.reason, reason)


if __name__ == "__main__":
    unittest.main()
