import contextlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from rb_service import isolation, poller, specs, worker
from rb_service.db import State
from rb_service.sources import target
from rb_service.worker import (
    OUTCOMES,
    ScanError,
    classify_failure,
    coverage_summary,
    run_scan,
    tool_gaps,
    tool_state,
    tool_states,
    validate,
)

REPO = "owner/model"
A = "a" * 40
B = "b" * 40
TS = "2026-12-17T10:00:00Z"


def consumer_report(
    code=0, action="download", sha=A, *, version="v1", tools=None, missing=None, verdict="GREEN"
):
    subject = "git-sha1:" + sha
    decision = {
        "schema": "decision",
        "schema_version": 1,
        "risk": verdict,
        "action": action,
        "enforcement": "enforced",
        "subject_digest": subject,
        "outcome": OUTCOMES[code],
        "missing_checks": list(
            missing if missing is not None else (["digest"] if code == 3 else [])
        ),
    }
    meta = {
        "commit": sha,
        "ref": sha,
        "target": target(REPO),
        "artifact_digest": subject,
        "scanned_at": TS,
        "complete": True,
        "pii_redacted": True,
        "ruleset": "r",
        "ruleset_version": "1.0.0",
        "profile": "balanced",
        "tools": tools if tools is not None else {"agent": {"ok": True}},
        "safety": {
            "identity": {"subject_digest": subject, "commit": sha, "target": target(REPO)},
            "request": {"action": action, "report_mode": "consumer"},
            "enforcement": "enforced",
            "decisions": {action: decision},
        },
    }
    return {
        "schema": "report",
        "schema_version": 2,
        "version": version,
        "verdict": verdict,
        "risk": verdict,
        "action": action,
        "decision": decision,
        "meta": meta,
    }


class ToolStateTests(unittest.TestCase):
    def test_explicit_states_and_skipped_not_clean(self):
        cases = {
            "successful": {"ok": True, "status": "completed"},
            "failed": {"ok": False},
            "disabled": {"disabled": True},
            "unavailable": {"available": False},
            "budget_limited": {"budget_limited": True},
            "not_applicable": {"ok": True, "status": "skipped", "applicable": False},
        }
        for expected, result in cases.items():
            self.assertEqual(tool_state(result), expected, result)
        # Skipped without an explicit not_applicable state is a gap.
        self.assertEqual(tool_state({"ok": True, "status": "skipped"}), "unavailable")
        self.assertEqual(tool_state({"state": "not_applicable"}), "not_applicable")
        self.assertEqual(tool_state("garbage"), "failed")
        meta = {
            "tools": {
                "a": {"ok": True, "status": "completed"},
                "b": {"ok": True, "status": "skipped"},
                "c": {"ok": True, "status": "skipped", "applicable": False},
            }
        }
        self.assertEqual(tool_gaps(meta), ["b"])
        self.assertEqual(
            tool_states(meta), {"a": "successful", "b": "unavailable", "c": "not_applicable"}
        )
        self.assertEqual(tool_gaps({}), ["tool inventory"])

    def test_cli_not_applicable_and_dependency_coverage_are_respected(self):
        meta = {
            "complete": True,
            "tools": {
                "semgrep": {"ok": True, "status": "completed"},
                "guarddog": {"ok": True, "status": "skipped"},
                "bandit": {"ok": True, "status": "skipped"},
                "osv-scanner": {"ok": False},
            },
            "checks": {
                "guarddog": {"status": "not_applicable"},
                "bandit": {"status": "not_applicable"},
            },
            "safety": {"coverage": {"dependency": {"eligible": 0}}},
        }
        self.assertEqual(
            tool_states(meta),
            {
                "bandit": "not_applicable",
                "guarddog": "not_applicable",
                "osv-scanner": "not_applicable",
                "semgrep": "successful",
            },
        )
        self.assertEqual(tool_gaps(meta), [])
        report = consumer_report(0, tools=meta["tools"])
        report["meta"].update(
            {
                "checks": meta["checks"],
                "safety": {
                    **report["meta"]["safety"],
                    "coverage": meta["safety"]["coverage"],
                },
            }
        )
        self.assertEqual(validate(report, REPO, A, 0, "download")["outcome"], "ALLOW")
        # Dependency manifests make OSV applicable and a failed scan a gap.
        dependent = {
            **meta,
            "safety": {"coverage": {"dependency": {"eligible": 2}}},
        }
        self.assertEqual(tool_gaps(dependent), ["osv-scanner"])
        dependent_report = consumer_report(0, tools=dependent["tools"])
        dependent_report["meta"].update(
            {
                "checks": dependent["checks"],
                "safety": {
                    **dependent_report["meta"]["safety"],
                    "coverage": dependent["safety"]["coverage"],
                },
            }
        )
        with self.assertRaisesRegex(ScanError, "incomplete tool coverage"):
            validate(dependent_report, REPO, A, 0, "download")

    def test_coverage_separates_completeness_risk_and_outcome(self):
        meta = {
            "complete": True,
            "required_checks": ["digest", "osv"],
            "tools": {"agent": {"ok": True}, "osv": {"ok": False}},
        }
        decision = {"outcome": "REVIEW", "missing_checks": ["digest"]}
        coverage = coverage_summary(meta, decision)
        self.assertTrue(coverage["report_complete"])
        self.assertEqual(coverage["missing_tools"], ["osv"])
        self.assertEqual(coverage["missing_checks"], ["digest"])
        self.assertEqual(coverage["required_missing"], ["digest", "osv"])
        self.assertFalse(coverage["public_allow_eligible"])
        # A fully covered BLOCK keeps outcome separate from coverage.
        meta2 = {"complete": True, "tools": {"agent": {"ok": True}}}
        decision2 = {"outcome": "BLOCK", "missing_checks": []}
        cov2 = coverage_summary(meta2, decision2)
        self.assertTrue(cov2["public_allow_eligible"])
        self.assertEqual(decision2["outcome"], "BLOCK")
        # A fresh partial REVIEW is representable independently.
        meta3 = {"complete": False, "tools": {"agent": {"ok": True}}}
        cov3 = coverage_summary(meta3, {"outcome": "REVIEW", "missing_checks": []})
        self.assertFalse(cov3["public_allow_eligible"])
        self.assertFalse(cov3["report_complete"])

    def test_validate_never_allows_incomplete_tools(self):
        ok = validate(consumer_report(0), REPO, A, 0, "download")
        self.assertEqual(ok["outcome"], "ALLOW")
        gap = consumer_report(0, tools={"agent": {"ok": True}, "osv": {"ok": False}})
        with self.assertRaisesRegex(ScanError, "incomplete tool coverage"):
            validate(gap, REPO, A, 0, "download")
        missing_required = consumer_report(0, tools={"agent": {"ok": True}})
        missing_required["meta"]["required_checks"] = ["osv"]
        with self.assertRaisesRegex(ScanError, "incomplete tool coverage"):
            validate(missing_required, REPO, A, 0, "download")
        decision_required = consumer_report(0, tools={"agent": {"ok": True}})
        decision_required["meta"]["required_checks"] = []
        decision_required["decision"]["required_checks"] = ["osv"]
        with self.assertRaisesRegex(ScanError, "incomplete tool coverage"):
            validate(decision_required, REPO, A, 0, "download")
        malformed = consumer_report(0, tools={"agent": {"ok": True}})
        malformed["meta"]["required_checks"] = "digest"
        with self.assertRaisesRegex(ScanError, "invalid metadata required checks"):
            validate(malformed, REPO, A, 0, "download")
        null_required = consumer_report(0, tools={"agent": {"ok": True}})
        null_required["meta"]["required_checks"] = None
        with self.assertRaisesRegex(ScanError, "invalid metadata required checks"):
            validate(null_required, REPO, A, 0, "download")
        null_cov = coverage_summary(
            {"complete": True, "required_checks": None, "tools": {"agent": {"ok": True}}},
            {"outcome": "ALLOW", "missing_checks": []},
        )
        self.assertFalse(null_cov["public_allow_eligible"])
        self.assertIn("required_checks_malformed", null_cov["required_missing"])
        coverage = coverage_summary(
            {"complete": True, "required_checks": "digest", "tools": {"agent": {"ok": True}}},
            {"outcome": "ALLOW", "missing_checks": []},
        )
        self.assertFalse(coverage["public_allow_eligible"])
        self.assertIn("required_checks_malformed", coverage["required_missing"])
        # Partial BLOCK remains a valid consumer outcome.
        block = consumer_report(2, verdict="RED", missing=["digest"])
        self.assertEqual(validate(block, REPO, A, 2, "download")["outcome"], "BLOCK")
        with self.assertRaises(ScanError):
            validate(consumer_report(3, missing=[]), REPO, A, 3, "download")

    def test_validate_accepts_missing_scanned_sha_and_rejects_mismatch(self):
        report = consumer_report(0)
        self.assertNotIn("scanned_sha", report["meta"])
        self.assertEqual(validate(report, REPO, A, 0, "download")["outcome"], "ALLOW")
        report["meta"]["scanned_sha"] = None
        self.assertEqual(validate(report, REPO, A, 0, "download")["outcome"], "ALLOW")
        report["meta"]["scanned_sha"] = B
        with self.assertRaisesRegex(ScanError, "pinned source or revision mismatch"):
            validate(report, REPO, A, 0, "download")

    def test_classify_failure(self):
        self.assertEqual(
            classify_failure(ScanError("inconsistent consumer decision")),
            ("validation", False),
        )
        self.assertEqual(classify_failure(ScanError("oversized report")), ("containment", False))
        self.assertEqual(classify_failure(ScanError("scan timed out after 5s")), ("timeout", True))
        self.assertEqual(classify_failure(subprocess.TimeoutExpired(["x"], 1)), ("timeout", True))
        self.assertEqual(classify_failure(OSError("network")), ("infrastructure", True))


class ScanRunTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)

    def test_report_size_cap(self):
        script = self.root / "big.py"
        script.write_text(
            "import sys\n"
            "out = sys.argv[sys.argv.index('--json')+1]\n"
            "open(out,'w').write('{\"x\":\"' + 'a'*200 + '\"}')\n"
            "sys.exit(0)\n"
        )
        with mock.patch.object(worker, "MAX_REPORT_BYTES", 64):
            with self.assertRaisesRegex(ScanError, "oversized report"):
                run_scan(
                    REPO,
                    A,
                    out_dir=self.root / "out",
                    command=[sys.executable, str(script)],
                )

    def test_operator_label_validation_refuses_missing_or_mismatched_evidence(self):
        spec = {
            "image": "scanner@sha256:" + "a" * 64,
            "platform": "linux/arm64",
            "toolchain": "v1",
            "ruleset": "r",
            "profile": "balanced",
            "args": ["--consumer", "--action", "download"],
            "tool_versions": {"semgrep": "1.2.3"},
        }
        doc = consumer_report(
            3,
            version="v1",
            tools={"semgrep": {"ok": True, "version": "1.2.3"}, "osv": {"ok": False}},
        )
        raw = json.dumps(doc).encode()
        with (
            mock.patch("rb_service.isolation.isolated", return_value=(3, raw)),
            mock.patch(
                "rb_service.isolation.relay_for",
                lambda spec: contextlib.nullcontext(),
            ),
        ):
            res = run_scan(REPO, A, out_dir=self.root / "out", spec=spec, extra_args=[])
            self.assertEqual(res["meta"]["outcome"], "INSUFFICIENT")
            self.assertEqual(res["exit_code"], 3)
        # Wrong scanner version is refused.
        bad = consumer_report(
            3,
            version="other",
            tools={"semgrep": {"ok": True, "version": "1.2.3"}},
        )
        with (
            mock.patch("rb_service.isolation.isolated", return_value=(3, json.dumps(bad).encode())),
            mock.patch(
                "rb_service.isolation.relay_for",
                lambda spec: contextlib.nullcontext(),
            ),
        ):
            with self.assertRaisesRegex(ScanError, "operator label"):
                run_scan(REPO, A, out_dir=self.root / "out", spec=spec)
        # Missing tool version evidence is refused.
        missing = consumer_report(3, version="v1", tools={"semgrep": {"ok": True}})
        with (
            mock.patch(
                "rb_service.isolation.isolated", return_value=(3, json.dumps(missing).encode())
            ),
            mock.patch(
                "rb_service.isolation.relay_for",
                lambda spec: contextlib.nullcontext(),
            ),
        ):
            with self.assertRaisesRegex(ScanError, "operator label"):
                run_scan(REPO, A, out_dir=self.root / "out", spec=spec)

    def test_offline_advisory_and_trust_metadata_in_spec(self):
        doc = {
            "schema_version": 2,
            "image": "scanner@sha256:" + "a" * 64,
            "toolchain": "v1",
            "ruleset": "r",
            "profile": "balanced",
            "policy": "builtin",
            "selection": "repository",
            "platform": "linux/arm64",
            "args": ["--consumer", "--action", "download"],
            "network_policy": {"egress": ["huggingface.co"]},
            "intelligence": {
                "osv_snapshot": {"digest": "1" * 64, "expires_at": "2026-12-31T00:00:00Z"},
            },
            "trust": {
                "source": "github-api",
                "observed_sha": A,
                "expires_at": "2026-12-31T00:00:00Z",
            },
        }
        base = specs.fingerprint(doc)
        changed = specs.fingerprint({**doc, "intelligence": {"osv_snapshot": {"digest": "2" * 64}}})
        self.assertNotEqual(base, changed)
        trust_changed = specs.fingerprint(
            {**doc, "trust": {"source": "github-api", "observed_sha": B}}
        )
        self.assertNotEqual(base, trust_changed)


class LeaseAndQueueTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)

    def result(self, **overrides):
        base = {
            "repo": REPO,
            "sha": A,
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
            "scanned_at": TS,
            "exit_code": 0,
            "raw_bytes": 10,
        }
        base.update(overrides)
        return base

    def test_heartbeat_requires_lease_and_generation(self):
        self.state.enqueue(REPO, A)
        row = self.state.claim(1)[0]
        self.assertEqual(row["lease_generation"], 1)
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE queue SET expires='2030-01-01T00:00:00Z' WHERE lease=?",
                (row["lease"],),
            )
        self.state.heartbeat([{"lease": row["lease"], "lease_generation": 0}])
        expires = self.state.conn.execute(
            "SELECT expires FROM queue WHERE lease=?", (row["lease"],)
        ).fetchone()[0]
        self.assertEqual(expires, "2030-01-01T00:00:00Z")
        self.state.heartbeat([{"lease": row["lease"], "lease_generation": 1}])
        expires2 = self.state.conn.execute(
            "SELECT expires FROM queue WHERE lease=?", (row["lease"],)
        ).fetchone()[0]
        self.assertNotEqual(expires2, "2030-01-01T00:00:00Z")
        # Finishing with a stale generation is rejected.
        with self.assertRaises(RuntimeError):
            self.state.finish(REPO, A, row["lease"], generation=0)
        self.state.finish(REPO, A, row["lease"], generation=1)
        self.assertEqual(self.state.queue_size(), 0)

    def test_two_controllers_expired_lease_and_late_completion(self):
        self.state.enqueue(REPO, A)
        first = self.state.claim(1)[0]
        # Expire the lease and let a second controller claim it.
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE queue SET expires='2000-01-01T00:00:00Z' WHERE lease=?",
                (first["lease"],),
            )
        second_state = State(self.root / "state.sqlite3")
        self.addCleanup(second_state.close)
        second = second_state.claim(1)[0]
        self.assertEqual(second["lease_generation"], 2)
        self.assertNotEqual(second["lease"], first["lease"])
        with self.assertRaises(RuntimeError):
            self.state.finish(REPO, A, first["lease"], generation=first["lease_generation"])
        second_state.finish(REPO, A, second["lease"], generation=second["lease_generation"])
        self.assertEqual(self.state.queue_size(), 0)

    def test_invalid_worker_spec_is_rejected_before_claim(self):
        self.state.enqueue(REPO, A)
        bad = {
            "schema_version": 3,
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
        with mock.patch.object(self.state, "claim", wraps=self.state.claim) as claim:
            with self.assertRaisesRegex(ValueError, "schema_version"):
                poller.process_queue(
                    self.state,
                    out_dir=self.root / "out",
                    spec=bad,
                    log=lambda _: None,
                )
            claim.assert_not_called()
        self.assertEqual(self.state.queue_size(), 1)

    def test_process_queue_late_result_audits_without_moving_pointer(self):
        self.state.enqueue(REPO, A)
        other = State(self.root / "state.sqlite3")
        self.addCleanup(other.close)

        def steal(*args, **kwargs):
            # Simulate lease expiry and a second controller claiming the job.
            with self.state.conn:
                self.state.conn.execute("UPDATE queue SET expires='2000-01-01T00:00:00Z'")
            stolen = other.claim(1)
            self.assertEqual(len(stolen), 1)
            return self.result()

        with mock.patch.object(poller, "run_scan", side_effect=steal):
            summary = poller.process_queue(
                self.state, out_dir=self.root / "out", workers=1, log=lambda _: None
            )
        self.assertEqual(summary["lost_leases"], 1)
        self.assertEqual(summary["scanned"], 0)
        # The job is still owned by the second controller.
        self.assertEqual(self.state.queue_size(), 1)
        # An audit attempt exists, but the serving latest scan ignores it.
        rows = self.state.history(REPO)
        self.assertEqual([r["status"] for r in rows], ["lease_lost"])
        self.assertIsNone(self.state.latest_scan(REPO))
        self.assertIsNone(self.state.eligible_attempt(REPO, A))

    def test_process_queue_retry_classification_and_bounded_repair(self):
        self.state.enqueue(REPO, A)
        with mock.patch.object(
            poller, "run_scan", side_effect=ScanError("inconsistent consumer decision")
        ):
            summary = poller.process_queue(
                self.state, out_dir=self.root / "out", workers=1, log=lambda _: None
            )
        self.assertEqual(summary["failed"], 1)
        row = self.state.conn.execute(
            "SELECT attempts,failure,retry_class FROM queue WHERE repo=? AND sha=?",
            (REPO, A),
        ).fetchone()
        self.assertEqual(row["attempts"], 1)
        self.assertIsNotNone(row["failure"])  # deterministic validation is not retried
        self.assertEqual(row["retry_class"], "validation")

        # Infrastructure failure is retryable with a classified reason.
        self.state.enqueue("other/model", B)
        with mock.patch.object(poller, "run_scan", side_effect=OSError("network down")):
            summary2 = poller.process_queue(
                self.state, out_dir=self.root / "out", workers=1, log=lambda _: None
            )
        self.assertEqual(summary2["failed"], 1)
        row2 = self.state.conn.execute(
            "SELECT attempts,failure,retry_class,available_at FROM queue WHERE repo='other/model' AND sha=?",
            (B,),
        ).fetchone()
        self.assertEqual(row2["attempts"], 1)
        self.assertIsNone(row2["failure"])
        self.assertEqual(row2["retry_class"], "infrastructure")
        self.assertIsNotNone(row2["available_at"])

        # Bounded repair: one partial attempt allows a retry, two stop.
        self.state.record_scan(
            repo="partial/model",
            sha=A,
            scanned_at=TS,
            meta={"ruleset": "r", "ruleset_version": "1", "profile": "balanced"},
            verdict="YELLOW",
            counts={},
            complete=False,
            tools_ok=False,
            report_path="results/p1.json",
        )
        self.assertTrue(self.state.should_enqueue("partial/model", A))
        self.state.record_scan(
            repo="partial/model",
            sha=A,
            scanned_at=TS,
            meta={"ruleset": "r", "ruleset_version": "1", "profile": "balanced"},
            verdict="YELLOW",
            counts={},
            complete=False,
            tools_ok=False,
            report_path="results/p2.json",
        )
        self.assertFalse(self.state.should_enqueue("partial/model", A))
        self.assertFalse(self.state.has_eligible_scan("partial/model", A))


class IsolationTests(unittest.TestCase):
    def test_hf_token_file_is_passed_via_env_file_and_removed(self):
        token_file = Path(tempfile.mkdtemp()) / "token"
        token_file.write_text("hf_test_token_value\n", encoding="utf-8")
        token_file.chmod(0o600)
        self.addCleanup(lambda: token_file.unlink(missing_ok=True))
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
            "args": ["--consumer", "--action", "download"],
        }
        seen = {}

        def fake_bounded(cmd, **kwargs):
            index = cmd.index("--env-file")
            env_path = Path(cmd[index + 1])
            seen["cmd"] = cmd
            seen["path"] = env_path
            seen["mode"] = stat.S_IMODE(env_path.stat().st_mode)
            seen["content"] = env_path.read_text(encoding="utf-8")
            return 0, b"{}"

        with (
            mock.patch.dict(os.environ, {"RB_HF_TOKEN_FILE": str(token_file)}),
            mock.patch.object(isolation, "_inspect_environment"),
            mock.patch.object(isolation, "bounded_run", side_effect=fake_bounded),
        ):
            rc, out = isolation.isolated(REPO, A, spec, 30)
        self.assertEqual((rc, out), (0, b"{}"))
        self.assertEqual(seen["mode"], 0o600)
        self.assertIn("HF_TOKEN=hf_test_token_value", seen["content"])
        self.assertIn("HUGGING_FACE_HUB_TOKEN=hf_test_token_value", seen["content"])
        self.assertNotIn("hf_test_token_value", " ".join(seen["cmd"]))
        self.assertFalse(seen["path"].exists())

    def test_bounded_run_reads_cap_and_times_out(self):
        rc, out = isolation.bounded_run([sys.executable, "-c", "print('ok')"], timeout=5)
        self.assertEqual((rc, out), (0, b"ok\n"))
        with self.assertRaisesRegex(ValueError, "oversized"):
            isolation.bounded_run(
                [sys.executable, "-c", "import sys; sys.stdout.write('x'*10000)"],
                timeout=5,
                max_bytes=100,
            )
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            isolation.bounded_run(
                [sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.2
            )
        self.assertLess(time.monotonic() - started, 5.0)

    def test_scan_script_syntax_and_managed_relay(self):
        root = Path(__file__).resolve().parent.parent
        script = root / "ops" / "scan.sh"
        self.assertEqual(subprocess.run(["bash", "-n", str(script)]).returncode, 0)
        text = script.read_text()
        self.assertIn("rb_service", text)
        self.assertNotIn("rb-pilot-relay", text)
        self.assertTrue(callable(isolation.relay_for))
        spec = {
            "image": "scanner@sha256:" + "a" * 64,
            "network": "rb-restricted-test",
            "proxy": "http://rb-pilot-relay:3128",
            "profile": "balanced",
            "platform": "linux/arm64",
            "args": ["--consumer", "--action", "load"],
        }
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "image"]:
                return subprocess.CompletedProcess(cmd, 0, b"linux/arm64")
            if cmd[:2] == ["docker", "network"] and cmd[2] == "inspect":
                return subprocess.CompletedProcess(cmd, 0, b"true isolated")
            if cmd[:2] == ["docker", "run"]:
                return subprocess.CompletedProcess(cmd, 0, b"container-id\n", "")
            if cmd[:2] == ["docker", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0, b"172.18.0.2\n", "")
            return subprocess.CompletedProcess(cmd, 0, b"", "")

        with mock.patch("subprocess.run", side_effect=fake_run):
            relay = isolation.start_relay(spec)
            isolation.stop_relay(relay)
        self.assertTrue(relay["name"].startswith("rb-pilot-relay-"))
        self.assertIn("--network-alias", calls[2])
        self.assertIn("rb-pilot-relay", calls[2])
        self.assertNotIn("--rm", calls[2])
        self.assertTrue(any(cmd[:2] == ["docker", "stop"] for cmd in calls))
        self.assertTrue(any(cmd[:2] == ["docker", "rm"] for cmd in calls))

    def test_worker_spec_requires_supported_port_and_consistent_action(self):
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
            "args": ["--consumer", "--action", "download"],
        }
        self.assertEqual(isolation.validate_spec(spec), spec)
        v2_spec = dict(spec, schema_version=2)
        self.assertEqual(isolation.validate_spec(v2_spec), v2_spec)
        for bad_version in (3, "2", True):
            with self.assertRaisesRegex(ValueError, "schema_version"):
                isolation.validate_spec(dict(spec, schema_version=bad_version))
        with self.assertRaisesRegex(ValueError, "supported relay port"):
            isolation.validate_spec(dict(spec, proxy="http://rb-pilot-relay:99999"))
        with self.assertRaisesRegex(ValueError, "action must match"):
            isolation.validate_spec(dict(spec, action="execute"))
        self.assertEqual(
            isolation.validate_spec(dict(spec, action="download")), dict(spec, action="download")
        )
        with self.assertRaisesRegex(ValueError, "missing policy"):
            isolation.validate_spec({k: v for k, v in spec.items() if k != "policy"})

    def test_gateway_mode_and_relay_failures_fail_closed(self):
        spec = {
            "image": "scanner@sha256:" + "a" * 64,
            "network": "rb-restricted-test",
            "proxy": "http://rb-pilot-relay:3128",
            "profile": "balanced",
            "platform": "linux/arm64",
            "args": ["--consumer", "--action", "load"],
        }
        with mock.patch(
            "subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0, b"linux/arm64"),
                subprocess.CompletedProcess([], 0, b"true"),
            ],
        ):
            with self.assertRaisesRegex(ValueError, "isolated gateway"):
                isolation.start_relay(spec)
        calls = []

        def failing_run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "image"]:
                return subprocess.CompletedProcess(cmd, 0, b"linux/arm64")
            if cmd[:2] == ["docker", "network"] and cmd[2] == "inspect":
                return subprocess.CompletedProcess(cmd, 0, b"true isolated")
            if cmd[:2] == ["docker", "run"]:
                raise subprocess.CalledProcessError(1, cmd)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch("subprocess.run", side_effect=failing_run):
            with self.assertRaises(subprocess.CalledProcessError):
                isolation.start_relay(spec)
        self.assertTrue(any(cmd[:2] == ["docker", "rm"] for cmd in calls))
        calls.clear()

        def unready_run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "image"]:
                return subprocess.CompletedProcess(cmd, 0, b"linux/arm64")
            if cmd[:2] == ["docker", "network"] and cmd[2] == "inspect":
                return subprocess.CompletedProcess(cmd, 0, b"true isolated")
            if cmd[:2] == ["docker", "run"]:
                return subprocess.CompletedProcess(cmd, 0, b"container-id\n", "")
            if cmd[:2] == ["docker", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0, b"172.18.0.2\n", "")
            if cmd[:2] == ["docker", "exec"] and cmd[-1] == "3128":
                return subprocess.CompletedProcess(cmd, 1, b"", b"")
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch("subprocess.run", side_effect=unready_run):
            with self.assertRaisesRegex(ValueError, "did not become ready"):
                isolation.start_relay(spec)
        self.assertTrue(any(cmd[:2] == ["docker", "stop"] for cmd in calls))
        self.assertTrue(any(cmd[:2] == ["docker", "rm"] for cmd in calls))

    def test_relay_cleanup_forces_removal_and_surfaces_failures(self):
        calls = []

        def timeout_stop(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "stop"]:
                raise subprocess.TimeoutExpired(cmd, 10)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch("subprocess.run", side_effect=timeout_stop):
            isolation.stop_relay({"name": "relay-name", "id": "container-id"})
        self.assertTrue(any(cmd[:2] == ["docker", "rm"] for cmd in calls))
        calls.clear()

        def failed_remove(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "stop"]:
                return subprocess.CompletedProcess(cmd, 0, b"", b"")
            return subprocess.CompletedProcess(cmd, 1, b"", b"failed")

        with mock.patch("subprocess.run", side_effect=failed_remove):
            with self.assertRaisesRegex(RuntimeError, "relay cleanup failed"):
                isolation.stop_relay({"name": "relay-name", "id": "container-id"})
        self.assertTrue(any(cmd[:2] == ["docker", "rm"] for cmd in calls))
        calls.clear()

        def already_removed(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "stop"]:
                return subprocess.CompletedProcess(cmd, 0, b"", b"")
            if cmd[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(cmd, 1, b"", b"No such container")
            if cmd[:2] == ["docker", "inspect"]:
                return subprocess.CompletedProcess(
                    cmd, 1, b"", b"Error: No such object: relay-name"
                )
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch("subprocess.run", side_effect=already_removed):
            isolation.stop_relay({"name": "relay-name", "id": "container-id"})
        self.assertTrue(any(cmd[:2] == ["docker", "inspect"] for cmd in calls))
        calls.clear()

        def timeout_and_remove_failure(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "stop"]:
                raise subprocess.TimeoutExpired(cmd, 10)
            if cmd[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(cmd, 1, b"", b"failed")
            if cmd[:2] == ["docker", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0, b"still-present\n", b"")
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch("subprocess.run", side_effect=timeout_and_remove_failure):
            with self.assertRaisesRegex(RuntimeError, "stop=.*remove="):
                isolation.stop_relay({"name": "relay-name", "id": "container-id"})
        calls.clear()

        def startup_cleanup_failure(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "image"]:
                return subprocess.CompletedProcess(cmd, 0, b"linux/arm64")
            if cmd[:2] == ["docker", "network"] and cmd[2] == "inspect":
                return subprocess.CompletedProcess(cmd, 0, b"true isolated")
            if cmd[:2] == ["docker", "run"]:
                raise subprocess.CalledProcessError(1, cmd)
            if cmd[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(cmd, 1, b"", b"failed")
            if cmd[:2] == ["docker", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0, b"still-present\n", b"")
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        spec = {
            "image": "scanner@sha256:" + "a" * 64,
            "network": "rb-restricted-test",
            "proxy": "http://rb-pilot-relay:3128",
            "profile": "balanced",
            "platform": "linux/arm64",
            "args": ["--consumer", "--action", "load"],
        }
        with mock.patch("subprocess.run", side_effect=startup_cleanup_failure):
            with self.assertRaisesRegex(RuntimeError, "relay startup failed.*cleanup failed"):
                isolation.start_relay(spec)
        for diagnostic in (
            b"dial unix /var/run/docker.sock: connect: no such file or directory",
            b'context "default" not found',
        ):

            def infrastructure_failure(cmd, **kwargs):
                if cmd[:2] in (
                    ["docker", "stop"],
                    ["docker", "rm"],
                    ["docker", "inspect"],
                ):
                    return subprocess.CompletedProcess(cmd, 1, b"", diagnostic)
                return subprocess.CompletedProcess(cmd, 0, b"", b"")

            with mock.patch("subprocess.run", side_effect=infrastructure_failure):
                with self.assertRaisesRegex(RuntimeError, "relay cleanup failed"):
                    isolation.stop_relay({"name": "relay-name", "id": "container-id"})
        for code, stdout, stderr in (
            (0, b"", b""),
            (1, b"", b"Error: No such object: other"),
            (1, b"", b'context "no such object" not found'),
            (
                1,
                b"",
                b"Error: No such container: relay-name\nCannot connect to the Docker daemon",
            ),
            (1, b"abc123", b"Error: No such object: relay-name"),
            (1, b"socket failure", b"Error: No such object: relay-name"),
            (1, b"", b"Error: No such object: RELAY-NAME"),
        ):
            with mock.patch(
                "subprocess.run",
                side_effect=[
                    subprocess.CompletedProcess([], 1, b"", b"failed"),
                    subprocess.CompletedProcess([], 1, b"", b"failed"),
                    subprocess.CompletedProcess([], code, stdout, stderr),
                ],
            ):
                with self.assertRaisesRegex(RuntimeError, "relay cleanup failed"):
                    isolation.stop_relay({"name": "relay-name", "id": "container-id"})

    def test_scan_cleanup_runs_when_scanner_raises(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        spec = {
            "image": "scanner@sha256:" + "a" * 64,
            "network": "rb-restricted-test",
            "proxy": "http://rb-pilot-relay:3128",
            "profile": "balanced",
            "platform": "linux/arm64",
            "args": ["--consumer", "--action", "load"],
        }
        events = []

        @contextlib.contextmanager
        def fake_relay(spec_value):
            events.append(("enter", spec_value["image"]))
            try:
                yield {"name": "relay"}
            finally:
                events.append(("exit", spec_value["image"]))

        with (
            mock.patch("rb_service.isolation.relay_for", fake_relay),
            mock.patch("rb_service.isolation.isolated", side_effect=RuntimeError("scanner failed")),
        ):
            with self.assertRaisesRegex(RuntimeError, "scanner failed"):
                run_scan(REPO, A, out_dir=root / "out", spec=spec)
        self.assertEqual(
            events,
            [
                ("enter", spec["image"]),
                ("exit", spec["image"]),
            ],
        )


if __name__ == "__main__":
    unittest.main()
