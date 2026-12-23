import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ops import backup as backup_mod
from ops import restore as restore_mod
from rb_service import archive, deploy, disclosure, migrate, observation_report, publish, roles
from rb_service.db import State
from rb_service.observe import SCHEMA as OBSERVE_SCHEMA, WEEK
from rb_service.providers.base import ChangePage, ChangeRecord, RepoRef, utc_iso
from rb_service.publish import Publisher
from rb_service.sources import identity, legacy, target

REPO = "owner/model"
REPO2 = "owner/other"
REPO3 = "owner/pending"
REPO4 = "owner/unavail"
A = "a" * 40
B = "b" * 40
TS = "2026-12-17T10:00:00Z"
TS2 = "2026-12-17T11:00:00Z"
NOW = 1800000000.0


def raw_doc(repo=REPO, sha=A, *, complete=True, verdict="YELLOW", outcome="REVIEW"):
    decision = {
        "schema": "decision",
        "schema_version": 1,
        "risk": verdict,
        "action": "load",
        "outcome": outcome,
        "missing_checks": [],
    }
    return {
        "schema": "report",
        "schema_version": 2,
        "verdict": verdict,
        "risk": verdict,
        "action": "load",
        "decision": decision,
        "counts": {"medium": 1},
        "findings": [
            {
                "rule": "r1",
                "severity": "medium",
                "title": "Suspicious loader",
                "file": "model.py",
                "line": 1,
            }
        ],
        "meta": {
            "target": target(repo),
            "commit": sha,
            "scanned_at": TS,
            "complete": complete,
            "pii_redacted": True,
            "tools": {"agent": {"ok": True}},
            "action": "load",
            "outcome": outcome,
        },
    }


def make_scan(state, repo=REPO, sha=A, *, action="load", complete=True, outcome="ALLOW"):
    state.record_observation(repo, sha, observed_at=TS)
    return state.record_scan(
        repo=repo,
        sha=sha,
        scanned_at=TS,
        meta={
            "ruleset": "r",
            "ruleset_version": "1",
            "profile": "balanced",
            "report_digest": "d" * 64,
            "action": action,
            "outcome": outcome,
        },
        verdict="GREEN",
        counts={},
        complete=complete,
        tools_ok=complete,
        report_path="results/x.json",
        action=action,
        outcome=outcome,
    )


class ApprovalAndSelectionHardeningTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.state = State(Path(self.td.name) / "state.sqlite3")
        self.addCleanup(self.state.close)

    def approve(self, attempt, *, disclosure="c" * 64):
        b = self.state.attempt_bindings(attempt)
        return self.state.record_approval(
            attempt_id=attempt,
            repo=b["repo"],
            sha=b["sha"],
            raw_digest=b["raw_digest"],
            disclosure_digest=disclosure,
            reviewer="operator",
            policy_revision="p1",
            decision="approved",
            action=b["action"],
            scope=b["scope"],
            coverage=b["coverage"],
            head_generation=b["head_generation"],
            spec_hash=b["spec_hash"],
            release_policy="release-1",
        )

    def test_approval_requires_all_bindings_and_revokes_on_visibility_and_head(self):
        attempt = make_scan(self.state)
        b = self.state.attempt_bindings(attempt)
        with self.assertRaises(ValueError):
            self.state.record_approval(
                attempt_id=attempt,
                repo=REPO,
                sha=A,
                raw_digest=b["raw_digest"],
                disclosure_digest="c" * 64,
                reviewer="operator",
                policy_revision="p1",
                decision="approved",
                release_policy="release-1",
            )
        approval_id = self.approve(attempt)
        self.assertEqual(
            self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64)["id"],
            approval_id,
        )
        # Exact filter mismatch returns no approval.
        self.assertIsNone(
            self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64, action="download")
        )
        self.state.set_visibility(REPO, "private", observed_at=TS2)
        self.assertIsNone(self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64))
        revoked = self.state.conn.execute(
            "SELECT decision,reason FROM approvals WHERE id>? ORDER BY id DESC LIMIT 1",
            (approval_id,),
        ).fetchone()
        self.assertEqual(revoked["decision"], "revoked")
        self.assertIn("visibility", revoked["reason"])

        # Head change also persists revocation for the prior revision.
        attempt2 = make_scan(self.state, repo=REPO2, sha=A)
        self.approve(attempt2)
        self.state.record_observation(REPO2, B, observed_at=TS2)
        revoked2 = self.state.conn.execute(
            "SELECT decision,reason FROM approvals WHERE repo_id=(SELECT id FROM repositories WHERE canonical_key=?) "
            "ORDER BY id DESC LIMIT 1",
            (REPO2,),
        ).fetchone()
        self.assertEqual(revoked2["decision"], "revoked")
        self.assertEqual(revoked2["reason"], "head_changed")

    def test_select_assessment_requires_action_spec_generation_and_complete_allow(self):
        partial = make_scan(self.state, action="download", complete=False, outcome="ALLOW")
        self.assertFalse(
            self.state.select_assessment(
                REPO,
                action="download",
                policy_family="builtin",
                attempt_id=partial,
                spec="legacy",
                head_generation=1,
            )
        )
        attempt = make_scan(self.state, action="download", complete=True, outcome="ALLOW")
        self.assertFalse(
            self.state.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=attempt,
                spec="legacy",
                head_generation=1,
            )
        )
        self.assertFalse(
            self.state.select_assessment(
                REPO,
                action="download",
                policy_family="builtin",
                attempt_id=attempt,
                spec="other",
                head_generation=1,
            )
        )
        self.assertTrue(
            self.state.select_assessment(
                REPO,
                action="download",
                policy_family="builtin",
                attempt_id=attempt,
                spec="legacy",
                head_generation=1,
            )
        )
        self.state.record_observation(REPO, B, observed_at=TS2)
        self.assertFalse(
            self.state.select_assessment(
                REPO,
                action="download",
                policy_family="builtin",
                attempt_id=attempt,
                spec="legacy",
                head_generation=2,
            )
        )

    def test_superseding_attempt_invalidates_prior_approval(self):
        attempt = make_scan(self.state, action="load", complete=True, outcome="ALLOW")
        self.approve(attempt)
        b = self.state.attempt_bindings(attempt)
        self.assertIsNotNone(self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64))
        newer = make_scan(self.state, action="load", complete=True, outcome="BLOCK")
        self.assertGreater(newer, attempt)
        self.assertIsNone(self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64))
        self.assertFalse(
            self.state.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=attempt,
                spec="legacy",
                head_generation=1,
            )
        )
        with self.assertRaisesRegex(ValueError, "superseded"):
            self.state.record_approval(
                attempt_id=attempt,
                repo=REPO,
                sha=A,
                raw_digest=b["raw_digest"],
                disclosure_digest="c" * 64,
                reviewer="operator",
                policy_revision="p1",
                decision="approved",
                action=b["action"],
                scope=b["scope"],
                coverage=b["coverage"],
                head_generation=b["head_generation"],
                spec_hash=b["spec_hash"],
                release_policy="release-1",
            )

    def test_new_active_spec_and_block_invalidate_old_approval(self):
        attempt = make_scan(self.state, action="load", complete=True, outcome="ALLOW")
        b = self.state.attempt_bindings(attempt)
        self.approve(attempt)
        self.assertIsNotNone(self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64))
        self.state.spec = "new-spec"
        self.assertFalse(
            self.state.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=attempt,
                spec="legacy",
                head_generation=1,
            )
        )
        with self.assertRaisesRegex(ValueError, "not active"):
            self.state.record_approval(
                attempt_id=attempt,
                repo=REPO,
                sha=A,
                raw_digest=b["raw_digest"],
                disclosure_digest="c" * 64,
                reviewer="operator",
                policy_revision="p1",
                decision="approved",
                action=b["action"],
                scope=b["scope"],
                coverage=b["coverage"],
                head_generation=b["head_generation"],
                spec_hash=b["spec_hash"],
                release_policy="release-1",
            )
        newer = make_scan(self.state, action="load", complete=True, outcome="BLOCK")
        self.assertIsNone(self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64))
        self.assertFalse(
            self.state.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=attempt,
                spec="new-spec",
                head_generation=1,
            )
        )
        self.assertTrue(
            self.state.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=newer,
                spec="new-spec",
                head_generation=1,
            )
        )

    def test_expected_absent_fence_without_generation(self):
        self.state.set_visibility(REPO, "private", observed_at=TS)
        result = self.state.record_observation(REPO, A, observed_at=TS2, expected_absent=True)
        self.assertFalse(result["applied"])
        self.assertEqual(self.state.repository(REPO)["visibility"], "private")

    def test_visibility_only_observation_fence(self):
        self.state.record_observation(REPO, A, observed_at=TS)
        ok = self.state.record_observation(REPO, A, observed_at=TS2, expected_visibility="public")
        self.assertTrue(ok["applied"])
        bad = self.state.record_observation(REPO, A, observed_at=TS2, expected_visibility="private")
        self.assertFalse(bad["applied"])


class DiscoveryBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.state = State(Path(self.td.name) / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_restart_persists_ordering_boundary_and_rejects_newer_page(self):
        class Adapter:
            provider = "huggingface"
            adapter_version = "fake"

            def __init__(self):
                self.pages = {
                    None: ChangePage(
                        records=[
                            ChangeRecord(
                                repo=RepoRef.from_key(REPO),
                                sha=A,
                                modified_at=utc_iso(NOW - 10),
                                created_at=utc_iso(NOW - 100),
                                visibility="public",
                            )
                        ],
                        next_cursor="page2",
                    )
                }
                self.calls = []

            def list_changes(self, cursor, budget, *, limit=500):
                self.calls.append(cursor)
                return self.pages[cursor]

        adapter = Adapter()
        partial = roles.discovery.run_sweep(
            self.state, adapter, "huggingface", now=NOW, max_pages=1
        )
        self.assertEqual(partial["status"], "incomplete")
        checkpoint = self.state.get_discovery_checkpoint("huggingface", "recent")
        self.assertEqual(checkpoint["last_modified"], utc_iso(NOW - 10))
        # A newer record after restart violates the persisted descending order.
        adapter.pages["page2"] = ChangePage(
            records=[
                ChangeRecord(
                    repo=RepoRef.from_key(REPO2),
                    sha=B,
                    modified_at=utc_iso(NOW - 5),
                    created_at=utc_iso(NOW - 50),
                    visibility="public",
                )
            ],
            next_cursor=None,
        )
        resumed = roles.discovery.run_sweep(
            self.state, adapter, "huggingface", now=NOW + 30, max_pages=3
        )
        self.assertEqual(resumed["status"], "incomplete")
        self.assertEqual(resumed["reason"], "disorder")
        self.assertIsNone(resumed["cursor"])


class ObservationCompletionTests(unittest.TestCase):
    def test_completion_requires_successful_in_window_coverage(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        path = Path(td.name) / "obs.sqlite3"

        def make(passes):
            Path(path).unlink(missing_ok=True)
            conn = sqlite3.connect(path)
            conn.executescript(OBSERVE_SCHEMA)
            conn.execute("INSERT INTO progress VALUES(1,?,?,NULL,NULL)", (NOW, NOW))
            for at, error in passes:
                conn.execute("INSERT INTO passes VALUES(?,1,1,0,0,0,0,?,0)", (at, error))
            conn.commit()
            conn.close()

        ends = int(NOW + WEEK)
        # A future/out-of-window successful pass and a failed pass near the end
        # do not establish completed coverage.
        make([(int(NOW), None), (ends - 10, "rate_limited"), (ends + 100, None)])
        out = observation_report.report_from_path(path, now=ends + 3600)
        self.assertTrue(out["collection"]["collection_completed"])
        self.assertEqual(out["collection"]["sample_status"], "incomplete")
        self.assertFalse(out["collection"]["completed_finite_study"])
        make([(int(NOW), None), (ends - 10, None)])
        done = observation_report.report_from_path(path, now=ends + 3600)
        self.assertEqual(done["collection"]["sample_status"], "completed")


class ArchiveVerifierCacheTests(unittest.TestCase):
    def test_unknown_verifier_identity_disables_cache_reuse(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root_dir = Path(td.name)
        snapshot = root_dir / "snapshot"
        snapshot.mkdir()
        root = root_dir / "trust"
        root.write_bytes(b"root")
        doc = raw_doc()
        doc["meta"].update(
            scanned_sha=A,
            scanned_repo=legacy(REPO),
            index={"mode": "huggingface"},
        )
        rel = f"results/{legacy(REPO)}@{A}.json"
        (snapshot / rel).parent.mkdir(parents=True)
        (snapshot / rel).write_bytes(json.dumps(doc).encode())
        (snapshot / (rel[:-5] + ".sigstore.json")).write_bytes(b"bundle")
        vault = root_dir / "vault"
        with (
            mock.patch.object(archive, "verify") as verify,
            mock.patch.object(archive, "verifier_version", return_value=None),
        ):
            first = archive.ingest(snapshot, vault, root, jobs=1)
            second = archive.ingest(snapshot, vault, root, jobs=1)
            self.assertEqual(verify.call_count, 2)
            manifest = json.loads((vault / "imports" / (first["manifest"] + ".json")).read_bytes())
            self.assertIsNone(manifest["verifier_version"])
            self.assertEqual(first["quarantined"], 0)
            self.assertEqual(first, second)


class BackupPolicyTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.data = self.root / "data"
        self.data.mkdir()
        state = State(self.data / "state.sqlite3")
        state.close()
        (self.data / "spec.json").write_text('{"image": null}\n')
        self.dest = self.root / "backups"
        self.dest.mkdir()

    def test_removed_signature_missing_database_and_empty_backup_rejected(self):
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "key"}):
            result = backup_mod.backup(self.data, self.dest, reserve_gib=0, now=TS)
        backup_dir = Path(result["backup"])
        unsigned = self.root / "unsigned"
        shutil.copytree(backup_dir, unsigned)
        (unsigned / "inventory.sig").unlink()
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "key"}):
            with self.assertRaisesRegex(ValueError, "missing inventory signature"):
                restore_mod.rehearse(unsigned, self.root / "out1")
        # Removing the required state database while re-signing the inventory
        # must still fail the profile requirement.
        missing = self.root / "missing-db"
        shutil.copytree(backup_dir, missing)
        (missing / "state.sqlite3").unlink()
        inventory = json.loads((missing / "inventory.json").read_bytes())
        inventory["files"] = [f for f in inventory["files"] if f["path"] != "state.sqlite3"]
        data = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
        (missing / "inventory.json").write_bytes(data)
        sig = __import__("hmac").new(b"key", data, hashlib.sha256).hexdigest()
        (missing / "inventory.sig").write_text(sig + "\n")
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "key"}):
            with self.assertRaisesRegex(ValueError, "missing required database"):
                restore_mod.rehearse(missing, self.root / "out2")
        # Empty inventory.
        empty = self.root / "empty"
        empty.mkdir()
        data = json.dumps({"schema": "service-backup", "files": [], "databases": {}}).encode()
        (empty / "inventory.json").write_bytes(data)
        (empty / "inventory.sig").write_text(
            __import__("hmac").new(b"key", data, hashlib.sha256).hexdigest() + "\n"
        )
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "key"}):
            with self.assertRaisesRegex(ValueError, "empty backup inventory"):
                restore_mod.rehearse(empty, self.root / "out3")
        # Backup itself refuses a data directory without state.
        bare = self.root / "bare"
        bare.mkdir()
        with self.assertRaisesRegex(ValueError, "missing required database"):
            backup_mod.backup(bare, self.dest, reserve_gib=0)


class DeployProvenanceTests(unittest.TestCase):
    def test_git_commit_and_clean_tree_required(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name) / "src"
        (root / "rb_service").mkdir(parents=True)
        (root / "ops" / "tools").mkdir(parents=True)
        (root / "migrations" / "mysql").mkdir(parents=True)
        (root / "migrations" / "mysql" / "0001.sql").write_text("SELECT 1;\n")
        (root / "rb_service" / "x.py").write_text("VALUE = 1\n")
        (root / "rb_service" / "providers").mkdir()
        (root / "rb_service" / "providers" / "__init__.py").write_text("VALUE = 1\n")
        (root / "ops" / "spec.json").write_text('{"image":"i"}\n')
        (root / "ops" / "run.sh").write_text("#!/bin/bash\n")
        (root / "ops" / "unit.service").write_text("[Service]\n")
        (root / "ops" / "tools" / "index-repos.txt").write_text("a/b\n")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "fixture"],
            cwd=root,
            check=True,
        )
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
        ).stdout.strip()
        dest = Path(td.name) / "release"
        manifest = deploy.stage_release(root, dest, commit=head)
        self.assertEqual(manifest["commit"], head)
        self.assertIn("rb_service/providers/__init__.py", manifest["files"])
        self.assertIn("migrations/mysql/0001.sql", manifest["files"])
        upgrade = (Path(__file__).resolve().parent.parent / "ops" / "upgrade.sh").read_text()
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", upgrade)
        with self.assertRaisesRegex(ValueError, "commit does not match"):
            deploy.stage_release(root, Path(td.name) / "release2", commit="0" * 40)
        (root / "rb_service" / "x.py").unlink()
        with self.assertRaisesRegex(ValueError, "missing from checkout|uncommitted"):
            deploy.stage_release(root, Path(td.name) / "release-deleted", commit=head)
        (root / "rb_service" / "x.py").write_text("VALUE = 2\n")
        with self.assertRaisesRegex(ValueError, "uncommitted"):
            deploy.stage_release(root, Path(td.name) / "release3", commit=head)


class HealthRoleTests(unittest.TestCase):
    def test_scheduled_role_records_heartbeat_metrics_and_alerts(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        state = State(root / "state.sqlite3")
        self.addCleanup(state.close)
        state.set_meta("last_poll:legacy", "2026-12-17T12:00:00Z")
        state.record_observation(REPO, A, observed_at="2026-12-17T12:00:00Z")
        status = roles.role_health(
            state,
            spec="legacy",
            max_age=1500,
            now="2026-12-17T12:00:00Z",
            root=root,
            disk_reserve_gib=0,
            metrics_db=root / "metrics.sqlite3",
            alert_db=root / "alerts.sqlite3",
            alert_state=root / "alerts.json",
        )
        self.assertTrue(status["ok"], status["reasons"])
        heartbeat = json.loads((root / "heartbeat.json").read_bytes())
        self.assertTrue(heartbeat["ok"])
        self.assertIn("components", heartbeat)
        conn = sqlite3.connect(root / "metrics.sqlite3")
        try:
            self.assertEqual(conn.execute("SELECT count(*) FROM pass_metrics").fetchone()[0], 1)
        finally:
            conn.close()
        self.assertTrue((root / "alerts.json").is_file())
        # Stale discovery is reflected in the heartbeat, metrics and alert state.
        state.set_meta("last_poll:legacy", "2020-01-01T00:00:00Z")
        stale = roles.role_health(
            state,
            spec="legacy",
            max_age=1500,
            now="2026-12-17T12:00:00Z",
            root=root,
            disk_reserve_gib=0,
            metrics_db=root / "metrics.sqlite3",
            alert_db=root / "alerts.sqlite3",
            alert_state=root / "alerts.json",
        )
        self.assertFalse(stale["ok"])
        self.assertIn("discovery_stale", stale["reasons"])
        heartbeat = json.loads((root / "heartbeat.json").read_bytes())
        self.assertFalse(heartbeat["ok"])
        self.assertGreaterEqual(stale["active_alerts"], 1)
        conn = sqlite3.connect(root / "alerts.sqlite3")
        try:
            active = conn.execute("SELECT count(*) FROM alert_state WHERE active=1").fetchone()[0]
            self.assertGreaterEqual(active, 1)
        finally:
            conn.close()
        conn = sqlite3.connect(root / "metrics.sqlite3")
        try:
            self.assertEqual(conn.execute("SELECT count(*) FROM pass_metrics").fetchone()[0], 2)
        finally:
            conn.close()


class MigrationLockTests(unittest.TestCase):
    def test_active_writer_blocks_migration(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        path = Path(td.name) / "state.sqlite3"
        state = State(path)
        try:
            with self.assertRaisesRegex(RuntimeError, "active service writers"):
                migrate.migrate(path, True)
        finally:
            state.close()
        self.assertTrue(migrate.migrate(path, True)["current"])


class PublicProjectionAndSearchTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.out = self.root / "site"
        self.pub = Publisher(self.root / "publisher.sqlite3", self.out)
        self.addCleanup(self.pub.db.close)

    def add(self, repo, sha, doc, *, complete=True):
        raw = json.dumps(doc).encode()
        self.pub.observe(repo, sha)
        path = f"evidence/{'/'.join(identity(repo))}/{sha}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(repo, sha, raw, b"sig", path, alias=legacy(repo))
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, repo),
            )
        return raw

    def test_private_nonallowlisted_field_absent_from_public_tree(self):
        doc = raw_doc()
        doc["private_note"] = "do not publish this note"
        doc["meta"]["private_note"] = "do not publish this note"
        doc["meta"]["metadata"] = {"private_note": "INTERNAL_CANARY"}
        doc["meta"]["weight"] = {
            "format": "gguf",
            "parsed_metadata": {
                "architecture": "qwen",
                "private_note": "INTERNAL_CANARY",
            },
        }
        self.add(REPO, A, doc)
        self.pub.render()
        for path in self.out.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(b"do not publish this note", data, str(path))
                self.assertNotIn(b"private_note", data, str(path))
                self.assertNotIn(b"INTERNAL_CANARY", data, str(path))

    def test_search_summaries_and_counts_use_view_status_and_incremental_deltas(self):
        self.add(REPO, A, raw_doc(REPO, A, complete=True))
        self.add(REPO2, A, raw_doc(REPO2, A, complete=False))
        self.pub.observe(REPO3, A)
        self.pub.observe(REPO4, A, unavailable=True)
        self.pub.render()
        index = json.loads((self.out / "v1/search/index.json").read_bytes())
        counts = index["counts"]
        self.assertEqual(counts["repos"], 4)
        self.assertEqual(counts["verified_current"], 2)
        self.assertEqual(counts["partial"], 1)
        self.assertEqual(counts["pending"], 1)
        self.assertEqual(counts["unavailable"], 1)
        entries = {}
        for paths in index["prefix_map"].values():
            for shard in paths:
                for entry in json.loads((self.out / shard).read_bytes()):
                    entries[entry["repo"]] = entry
        self.assertEqual(entries[REPO]["status"], "verified_current")
        self.assertEqual(entries[REPO2]["status"], "verified_current")
        self.assertEqual(entries[REPO3]["status"], "pending")
        self.assertEqual(entries[REPO4]["status"], "unavailable")
        # Incremental render updates counts without dropping unrelated statuses.
        self.add(REPO3, A, raw_doc(REPO3, A, complete=True))
        self.pub.render()
        index2 = json.loads((self.out / "v1/search/index.json").read_bytes())
        self.assertEqual(index2["counts"]["verified_current"], 3)
        self.assertEqual(index2["counts"]["pending"], 0)
        self.assertEqual(index2["counts"]["partial"], 1)
        self.assertEqual(index2["counts"]["repos"], 4)

    def test_weight_metadata_does_not_forward_arbitrary_strings_or_lists(self):
        for value in (
            '{"private_note":"INTERNAL_CANARY"}',
            ["INTERNAL_CANARY"],
            "architecture=qwen private_note=INTERNAL_CANARY",
            'architecture=["INTERNAL_CANARY"]',
            '{"architecture":"{\\"private_note\\":\\"INTERNAL_CANARY\\"}"}',
            {"architecture": "someone@example.com"},
            {"architecture": "/srv/private/INTERNAL_CANARY"},
            "architecture=someone@example.com",
            "architecture=/srv/private/INTERNAL_CANARY",
        ):
            doc = raw_doc()
            doc["meta"]["weight"] = {
                "format": "gguf",
                "parsed_metadata": value,
            }
            check = disclosure.disclosure_check(json.dumps(doc).encode())
            self.assertNotIn(b"INTERNAL_CANARY", check["public_bytes"])
            self.assertNotIn(b"someone@example.com", check["public_bytes"])
            self.assertNotIn(b"/srv/private", check["public_bytes"])
        doc = raw_doc()
        doc["meta"]["weight"] = {
            "format": "/srv/private/a",
            "loader_risk": "owner@example.org",
        }
        check = disclosure.disclosure_check(json.dumps(doc).encode())
        self.assertNotIn(b"/srv/private/a", check["public_bytes"])
        self.assertNotIn(b"owner@example.org", check["public_bytes"])
        for value in (
            "file=/secret.bin",
            'file="/srv/private/a.bin"',
            'file="C:\\Users\\jane\\loader.py"',
            "file=/tmp/confidential/model.bin",
            "file=//server/share/key",
            "file=file:///srv/key",
            "path:/secret.bin",
            "[/private/key]",
            "[~/private/key]",
            "<//server/key>",
            "failed,/srv/key",
            "file:private.key",
            "path:secret.bin",
            "GGUF,file:secret",
            "[path:secret]",
            "GGUF,C:secret.bin",
            "[C:private.key]",
        ):
            doc = raw_doc()
            doc["meta"]["weight"] = {"format": value}
            check = disclosure.disclosure_check(json.dumps(doc).encode())
            self.assertNotIn(b"private.key", check["public_bytes"])
            self.assertNotIn(b"secret.bin", check["public_bytes"])
            self.assertNotIn(b"/secret.bin", check["public_bytes"])
            self.assertNotIn(b"/srv/private", check["public_bytes"])
            self.assertNotIn(b"Users", check["public_bytes"])
            self.assertNotIn(b"/tmp/confidential", check["public_bytes"])
            self.assertNotIn(b"//server", check["public_bytes"])
            self.assertNotIn(b"file:///srv", check["public_bytes"])
            self.assertNotIn(b"/secret.bin", check["public_bytes"])
            self.assertNotIn(b"/private/key", check["public_bytes"])
            self.assertNotIn(b"//server", check["public_bytes"])
            self.assertNotIn(b"failed,/srv", check["public_bytes"])
        doc = raw_doc()
        doc["meta"]["weight"] = {
            "format": "gguf",
            "parsed_metadata": "architecture=qwen, private_note=INTERNAL_CANARY",
        }
        check = disclosure.disclosure_check(json.dumps(doc).encode())
        self.assertIn(b"architecture=qwen", check["public_bytes"])
        self.assertNotIn(b"INTERNAL_CANARY", check["public_bytes"])

    def test_publisher_sync_projects_private_visibility_and_clears_it(self):
        state = State(self.root / "state.sqlite3")
        self.addCleanup(state.close)
        state.record_observation(REPO, A, observed_at=TS)
        synced = self.pub.sync(state)
        self.assertEqual(synced, 1)
        row = self.pub.db.execute(
            "SELECT withdrawn,unavailable FROM catalog WHERE repo=?", (REPO,)
        ).fetchone()
        self.assertEqual((row["withdrawn"], row["unavailable"]), (0, 0))
        state.set_visibility(REPO, "private", observed_at=TS2)
        self.pub.sync(state)
        row = self.pub.db.execute(
            "SELECT withdrawn,withdrawn_reason,head,observed_at FROM catalog WHERE repo=?",
            (REPO,),
        ).fetchone()
        self.assertEqual(row["withdrawn"], 1)
        self.assertEqual(row["withdrawn_reason"], "withdrawn")
        self.assertIsNone(row["head"])
        self.assertIsNone(row["observed_at"])
        # Public observation of the same SHA alone clears a visibility withdrawal.
        state.record_observation(REPO, A, observed_at=TS2)
        self.pub.sync(state)
        row = self.pub.db.execute(
            "SELECT withdrawn,withdrawn_reason FROM catalog WHERE repo=?", (REPO,)
        ).fetchone()
        self.assertEqual((row["withdrawn"], row["withdrawn_reason"]), (0, None))
        # A manual withdrawal (even with a visibility-looking reason) survives.
        self.pub.withdraw(REPO, "visibility:manual")
        state.set_visibility(REPO, "private", observed_at=TS2)
        self.pub.sync(state)
        row = self.pub.db.execute(
            "SELECT withdrawn,withdrawn_reason FROM catalog WHERE repo=?", (REPO,)
        ).fetchone()
        self.assertEqual((row["withdrawn"], row["withdrawn_reason"]), (1, "visibility:manual"))
        state.set_visibility(REPO, "public", observed_at=TS2)
        self.pub.sync(state)
        row = self.pub.db.execute(
            "SELECT withdrawn,withdrawn_reason FROM catalog WHERE repo=?", (REPO,)
        ).fetchone()
        self.assertEqual((row["withdrawn"], row["withdrawn_reason"]), (1, "visibility:manual"))

    def test_publisher_approval_checks_live_state_and_expiry(self):
        state = State(self.root / "state.sqlite3")
        self.addCleanup(state.close)
        attempt = make_scan(state, repo=REPO, sha=A, action="load", complete=True, outcome="ALLOW")
        b = state.attempt_bindings(attempt)
        state.record_approval(
            attempt_id=attempt,
            repo=REPO,
            sha=A,
            raw_digest=b["raw_digest"],
            disclosure_digest="c" * 64,
            reviewer="operator",
            policy_revision="p1",
            decision="approved",
            action=b["action"],
            scope=b["scope"],
            coverage=b["coverage"],
            head_generation=b["head_generation"],
            spec_hash=b["spec_hash"],
            release_policy="release-1",
        )
        self.pub.sync(state)
        state.set_visibility(REPO, "private", observed_at=TS2)
        with self.assertRaisesRegex(ValueError, "outdated or unavailable"):
            self.pub.approve(
                state,
                attempt,
                b["raw_digest"],
                self.root,
                key=self.root / "missing.key",
                pub=self.root / "missing.pub",
            )
        state.set_visibility(REPO, "public", observed_at=TS2)
        with self.assertRaisesRegex(ValueError, "expiry must be in the future"):
            self.pub.approve(
                state,
                attempt,
                b["raw_digest"],
                self.root,
                key=self.root / "missing.key",
                pub=self.root / "missing.pub",
                expiry=0,
            )

    def test_expired_evidence_is_stale_in_read_model(self):
        doc = raw_doc()
        raw = json.dumps(doc).encode()
        self.pub.observe(REPO, A)
        path = f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(REPO, A, raw, b"sig", path, expiry=0)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "stale")
        self.assertEqual(view["status_reason"], "assessment_expired")

    def test_publisher_sync_does_not_promote_older_spec_evidence(self):
        state1 = State(self.root / "s1.sqlite3", "S1")
        self.addCleanup(state1.close)
        state2 = State(self.root / "s1.sqlite3", "S2")
        self.addCleanup(state2.close)
        state1.record_observation(REPO, A, observed_at=TS)
        attempt1 = make_scan(
            state1, repo=REPO, sha=A, action="load", complete=True, outcome="ALLOW"
        )
        raw = json.dumps(raw_doc()).encode()
        self.pub.observe(REPO, A)
        path = f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(REPO, A, raw, b"sig", path)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        state2.record_scan(
            repo=REPO,
            sha=A,
            scanned_at=TS2,
            meta={
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "report_digest": "e" * 64,
                "action": "load",
                "outcome": "BLOCK",
            },
            verdict="RED",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/block.json",
            action="load",
            outcome="BLOCK",
        )
        self.pub.sync(state1)
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "pending")

    def test_publisher_assessment_marks_required_check_missing(self):
        doc = raw_doc()
        doc["meta"]["required_checks"] = ["osv"]
        raw = self.add(REPO, A, doc)
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        assessment = view["assessments"][0]
        self.assertFalse(assessment["coverage"]["public_allow_eligible"])
        self.assertIn("osv", assessment["coverage"]["missing_checks"])
        evidence = self.pub.db.execute(
            "SELECT complete,missing FROM evidence WHERE report=?",
            (hashlib.sha256(raw).hexdigest(),),
        ).fetchone()
        self.assertEqual(evidence["complete"], 0)
        self.assertIn("osv", json.loads(evidence["missing"]))

    def test_expiry_advances_with_evaluation_time_and_renders_stale(self):
        doc = raw_doc()
        raw = self.add(REPO, A, doc)
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE evidence SET expiry=? WHERE report=?",
                ("2030-01-01T00:00:00Z", hashlib.sha256(raw).hexdigest()),
            )
        self.pub.render(now=1800000000.0)
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "verified_current")
        changed = self.pub.render(now=2000000000.0)
        self.assertEqual(changed, 1)
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "stale")
        self.assertEqual(self.pub.render(now=2000000000.0), 0)
        self.assertEqual(self.pub.last_stats["files_written"], 0)

    def test_same_digest_reapproval_updates_path_bundle_and_expiry(self):
        raw = json.dumps(raw_doc()).encode()
        digest = hashlib.sha256(raw).hexdigest()
        self.pub.observe(REPO, A)
        path1 = f"evidence/{'/'.join(identity(REPO))}/{A}/{digest}.json"
        self.pub._add(REPO, A, raw, b"bundle1", path1, attempt_id=1)
        path2 = f"evidence/{'/'.join(identity(REPO))}/{A}/v2-{digest}.json"
        self.pub._add(REPO, A, raw, b"bundle2", path2, expiry="2030-01-01T00:00:00Z", attempt_id=2)
        row = self.pub.db.execute(
            "SELECT path,bundle,expiry,attempt_id FROM evidence WHERE report=?",
            (digest,),
        ).fetchone()
        self.assertEqual(row["path"], path2)
        self.assertEqual(row["bundle"], hashlib.sha256(b"bundle2").hexdigest())
        self.assertEqual(row["expiry"], "2030-01-01T00:00:00Z")
        self.assertEqual(row["attempt_id"], 2)

    def test_private_provider_alias_does_not_leak_membership(self):
        state = State(self.root / "alias.sqlite3", "legacy")
        self.addCleanup(state.close)
        state.record_observation(
            "owner/private-one",
            A,
            visibility="private",
            observed_at=TS,
            provider_id="stable-1",
        )
        state.record_observation(
            "owner/private-two",
            A,
            visibility="private",
            observed_at=TS2,
            provider_id="stable-1",
        )
        self.pub.sync(state)
        self.pub.render()
        rows = self.pub.db.execute(
            "SELECT repo FROM catalog WHERE repo LIKE 'owner/private-%'"
        ).fetchall()
        self.assertEqual(rows, [])
        for name in ("owner/private-one", "owner/private-two"):
            self.assertFalse((self.out / f"repo/{'/'.join(identity(name))}.html").exists())
            self.assertFalse(
                (self.out / f"v1/repos/{'/'.join(identity(name))}/latest.json").exists()
            )

    def test_generation_change_between_syncs_clears_selection(self):
        state = State(self.root / "gen.sqlite3", "legacy")
        self.addCleanup(state.close)
        state.record_observation(REPO, A, observed_at=TS)
        self.pub.sync(state)
        raw = json.dumps(raw_doc()).encode()
        self.pub.observe(REPO, A)
        path = f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(REPO, A, raw, b"sig", path)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        state.record_observation(REPO, B, observed_at=TS2)
        state.record_observation(REPO, A, observed_at=TS2)
        self.assertGreater(self.pub.sync(state), 0)
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "pending")
        # Private -> public between syncs also clears revoked selection.
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        state.set_visibility(REPO, "private", observed_at=TS2)
        state.set_visibility(REPO, "public", observed_at=TS2)
        self.pub.sync(state)
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "pending")

    def test_first_private_observation_does_not_enter_public_catalog(self):
        state = State(self.root / "private.sqlite3")
        self.addCleanup(state.close)
        state.record_observation(REPO, A, visibility="private", observed_at=TS)
        self.pub.sync(state)
        self.pub.render()
        row = self.pub.db.execute("SELECT * FROM catalog WHERE repo=?", (REPO,)).fetchone()
        self.assertIsNone(row)
        self.assertFalse((self.out / f"repo/{'/'.join(identity(REPO))}.html").exists())
        self.assertFalse((self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").exists())

    def test_newer_attempt_same_digest_clears_selection(self):
        state = State(self.root / "same.sqlite3", "legacy")
        self.addCleanup(state.close)
        state.record_observation(REPO, A, observed_at=TS)
        attempt1 = make_scan(
            state, repo=REPO, sha=A, action="load", complete=True, outcome="REVIEW"
        )
        raw = json.dumps(raw_doc()).encode()
        self.pub.observe(REPO, A)
        path = f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(REPO, A, raw, b"sig", path, attempt_id=attempt1)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        state.record_scan(
            repo=REPO,
            sha=A,
            scanned_at=TS2,
            meta={
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "report_digest": hashlib.sha256(raw).hexdigest(),
                "action": "load",
                "outcome": "REVIEW",
            },
            verdict="YELLOW",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/same.json",
            action="load",
            outcome="REVIEW",
        )
        self.pub.sync(state)
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "pending")

    def test_rename_reversal_restores_public_catalog_entry(self):
        state = State(self.root / "reverse.sqlite3", "legacy")
        self.addCleanup(state.close)
        state.record_observation(REPO, A, observed_at=TS)
        self.pub.sync(state)
        self.pub.render()
        for target in ("newowner/newmodel", "thirdowner/thirdmodel", REPO):
            state.rename_repository(
                state.repository(REPO)["canonical_key"]
                if target == REPO
                else ("newowner/newmodel" if target == "thirdowner/thirdmodel" else REPO),
                target,
            )
            self.pub.sync(state)
            self.pub.render()
        row = self.pub.db.execute(
            "SELECT withdrawn,withdrawn_reason,head FROM catalog WHERE repo=?",
            (REPO,),
        ).fetchone()
        self.assertEqual(row["withdrawn"], 0)
        self.assertIsNone(row["withdrawn_reason"])
        self.assertEqual(row["head"], A)

    def test_upgrade_nullable_state_generation_clears_selected_evidence(self):
        state = State(self.root / "upgrade.sqlite3", "legacy")
        self.addCleanup(state.close)
        state.record_observation(REPO, A, observed_at=TS)
        self.pub.sync(state)
        raw = json.dumps(raw_doc()).encode()
        self.pub.observe(REPO, A)
        path = f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(REPO, A, raw, b"sig", path)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,state_generation=NULL,state_visibility=NULL,"
                "dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        self.assertGreater(self.pub.sync(state), 0)
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "pending")
        # Legacy selection is also cleared when sync processes another repo.
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,state_generation=NULL,state_visibility=NULL,"
                "dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        state.record_observation(REPO2, B, observed_at=TS2)
        self.assertGreater(self.pub.sync(state), 0)
        self.assertIsNone(
            self.pub.db.execute("SELECT chosen FROM catalog WHERE repo=?", (REPO,)).fetchone()[
                "chosen"
            ]
        )
        # Also when the next sync has no change-stream rows at all.
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,state_generation=NULL,state_visibility=NULL,"
                "dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        self.assertGreater(self.pub.sync(state), 0)
        self.pub.render()
        view = json.loads(
            (self.out / f"v1/repos/{'/'.join(identity(REPO))}/latest.json").read_bytes()
        )
        self.assertEqual(view["status"], "pending")

    def test_rename_then_private_retires_old_catalog_entry(self):
        state = State(self.root / "rename.sqlite3", "legacy")
        self.addCleanup(state.close)
        state.record_observation(REPO, A, observed_at=TS)
        raw = json.dumps(raw_doc()).encode()
        self.pub.observe(REPO, A)
        path = f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(REPO, A, raw, b"sig", path)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        self.pub.sync(state)
        state.rename_repository(REPO, "newowner/newmodel")
        self.pub.sync(state)
        state.rename_repository(REPO, "thirdowner/thirdmodel")
        self.pub.sync(state)
        state.set_visibility(REPO, "private", observed_at=TS2)
        self.pub.sync(state)
        self.pub.render()
        old = self.pub.db.execute(
            "SELECT withdrawn,withdrawn_reason,head,chosen FROM catalog WHERE repo=?",
            (REPO,),
        ).fetchone()
        self.assertEqual(old["withdrawn"], 1)
        self.assertEqual(old["withdrawn_reason"], "renamed")
        self.assertIsNone(old["head"])
        self.assertIsNone(old["chosen"])
        for name in ("newowner/newmodel", "thirdowner/thirdmodel"):
            new_row = self.pub.db.execute(
                "SELECT withdrawn FROM catalog WHERE repo=?",
                (name,),
            ).fetchone()
            if new_row is not None:
                self.assertEqual(new_row["withdrawn"], 1)

    def test_index_does_not_fetch_all_shards_on_empty_query(self):
        self.add(REPO, A, raw_doc())
        self.pub.render()
        index = (self.out / "index.html").read_text()
        self.assertIn("read('v1/index.json')", index)
        self.assertNotIn("loadShards(Object.keys(index.shards))", index)
        self.assertNotIn("index.prefix_map", index)


class RoleAdmissionAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.state = State(Path(self.td.name) / "state.sqlite3")
        self.addCleanup(self.state.close)

    def seed_recent(self):
        row = {
            "provider": "huggingface",
            "host": "huggingface.co",
            "repo": REPO,
            "sha": A,
            "modified_at": TS,
            "created_at": TS,
            "visibility": "public",
            "future": False,
            "first_observed": TS,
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
            sweep_started=TS,
            status="completed",
            reason=None,
            check_expected=False,
            now=TS,
        )

    def test_recent_candidates_require_authoritative_head_and_curated_are_trusted(self):
        self.seed_recent()
        dry = roles.role_admission(self.state, action="load", now=NOW)
        self.assertEqual(dry["decisions"], {"hold": 1})
        self.assertEqual(self.state.queue_size(), 0)
        # Curated candidates were resolved by curated reconciliation.
        self.state.add_candidate(
            provider="huggingface",
            host="huggingface.co",
            repo=REPO2,
            sha=B,
            source="curated",
            observed_at=TS,
            sweep_id="curated:reconcile",
        )
        applied = roles.role_admission(
            self.state,
            action="load",
            resolver=lambda repo: {"sha": B, "visibility": "public"},
            modes={"observe_only": False, "admission_enabled": True, "admission_dry_run": False},
            now=NOW,
        )
        self.assertEqual(applied["enqueued"], 2)
        rows = self.state.conn.execute(
            "SELECT repo,sha FROM queue WHERE failure IS NULL ORDER BY repo"
        ).fetchall()
        self.assertEqual([(r["repo"], r["sha"]) for r in rows], [(REPO, B), (REPO2, B)])

    def test_nonlegacy_spec_enqueues_claimable_work(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        spec = "v2:" + "f" * 64
        state = State(Path(td.name) / "state.sqlite3", spec)
        self.addCleanup(state.close)
        row = {
            "provider": "huggingface",
            "host": "huggingface.co",
            "repo": REPO,
            "sha": A,
            "modified_at": TS,
            "created_at": TS,
            "visibility": "public",
            "future": False,
            "first_observed": TS,
            "sweep_id": "s1",
            "cursor_digest": "c1",
            "row_identity": "r1",
            "event_key": "e1",
        }
        state.record_discovery_page(
            "huggingface",
            "recent",
            [row],
            cursor=None,
            complete_watermark=None,
            sweep_id="s1",
            sweep_started=TS,
            status="completed",
            reason=None,
            check_expected=False,
            now=TS,
        )
        result = roles.role_admission(
            state,
            action="load",
            resolver=lambda repo: {"sha": A, "visibility": "public"},
            modes={"observe_only": False, "admission_enabled": True, "admission_dry_run": False},
            now=NOW,
        )
        self.assertEqual(result["enqueued"], 1)
        claimed = state.claim(1)
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0]["repo"], REPO)
        self.assertEqual(claimed[0]["spec"], spec)

    def test_deferred_candidate_is_reconsidered_after_hold_clears(self):
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}
        self.state.set_meta("storage_hold", "1")
        first = roles.role_admission(
            self.state,
            action="load",
            resolver=lambda repo: {"sha": A, "visibility": "public"},
            modes=modes,
            now=NOW,
        )
        self.assertEqual(first["decisions"], {"defer": 1})
        self.assertEqual(self.state.queue_size(), 0)
        deferred = self.state.list_discovery_candidates(state="deferred")
        self.assertEqual(len(deferred), 1)
        self.assertIsNotNone(deferred[0]["deferred_until"])
        self.state.set_meta("storage_hold", "0")
        second = roles.role_admission(
            self.state,
            action="load",
            resolver=lambda repo: {"sha": A, "visibility": "public"},
            modes=modes,
            now=NOW + 1000,
        )
        self.assertEqual(second["enqueued"], 1)
        self.assertEqual(self.state.queue_size(), 1)
        self.assertEqual(self.state.list_discovery_candidates(state="deferred"), [])

    def test_authoritative_resolution_advances_provenance_and_revokes_prior(self):
        self.state.record_observation(REPO, A, observed_at=TS)
        attempt_a = make_scan(
            self.state, repo=REPO, sha=A, action="load", complete=True, outcome="ALLOW"
        )
        b = self.state.attempt_bindings(attempt_a)
        self.state.record_approval(
            attempt_id=attempt_a,
            repo=REPO,
            sha=A,
            raw_digest=b["raw_digest"],
            disclosure_digest="c" * 64,
            reviewer="operator",
            policy_revision="p1",
            decision="approved",
            action=b["action"],
            scope=b["scope"],
            coverage=b["coverage"],
            head_generation=b["head_generation"],
            spec_hash=b["spec_hash"],
            release_policy="release-1",
        )
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}
        result = roles.role_admission(
            self.state,
            action="load",
            resolver=lambda repo: {"sha": B, "visibility": "public"},
            modes=modes,
            now=NOW,
        )
        self.assertEqual(result["enqueued"], 1)
        repo = self.state.repository(REPO)
        self.assertEqual(repo["latest_observed_sha"], B)
        self.assertEqual(repo["head_generation"], 2)
        revoked = self.state.conn.execute(
            "SELECT decision,reason FROM approvals WHERE sha=? ORDER BY id DESC LIMIT 1",
            (A,),
        ).fetchone()
        self.assertEqual((revoked["decision"], revoked["reason"]), ("revoked", "head_changed"))
        claimed = self.state.claim(1)
        self.assertEqual(claimed[0]["sha"], B)
        self.assertEqual(claimed[0]["request_generation"], 2)
        attempt_b = make_scan(
            self.state, repo=REPO, sha=B, action="load", complete=True, outcome="ALLOW"
        )
        bindings_b = self.state.attempt_bindings(attempt_b)
        approval_b = self.state.record_approval(
            attempt_id=attempt_b,
            repo=REPO,
            sha=B,
            raw_digest=bindings_b["raw_digest"],
            disclosure_digest="c" * 64,
            reviewer="operator",
            policy_revision="p1",
            decision="approved",
            action=bindings_b["action"],
            scope=bindings_b["scope"],
            coverage=bindings_b["coverage"],
            head_generation=bindings_b["head_generation"],
            spec_hash=bindings_b["spec_hash"],
            release_policy="release-1",
        )
        self.assertGreater(approval_b, 0)

    def test_transient_resolver_failure_defers_candidate_for_retry(self):
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}
        first = roles.role_admission(
            self.state,
            action="load",
            resolver=lambda repo: {"error": "lookup_failed"},
            modes=modes,
            now=NOW,
        )
        self.assertEqual(first["decisions"], {"hold": 1})
        self.assertEqual(self.state.queue_size(), 0)
        deferred = self.state.list_discovery_candidates(state="deferred")
        self.assertEqual(len(deferred), 1)
        second = roles.role_admission(
            self.state,
            action="load",
            resolver=lambda repo: {"sha": A, "visibility": "public"},
            modes=modes,
            now=NOW + 1000,
        )
        self.assertEqual(second["enqueued"], 1)
        self.assertEqual(self.state.queue_size(), 1)

    def test_private_resolution_revokes_prior_approval(self):
        self.state.record_observation(REPO, A, observed_at=TS)
        attempt = make_scan(
            self.state, repo=REPO, sha=A, action="load", complete=True, outcome="ALLOW"
        )
        b = self.state.attempt_bindings(attempt)
        self.state.record_approval(
            attempt_id=attempt,
            repo=REPO,
            sha=A,
            raw_digest=b["raw_digest"],
            disclosure_digest="c" * 64,
            reviewer="operator",
            policy_revision="p1",
            decision="approved",
            action=b["action"],
            scope=b["scope"],
            coverage=b["coverage"],
            head_generation=b["head_generation"],
            spec_hash=b["spec_hash"],
            release_policy="release-1",
        )
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}
        result = roles.role_admission(
            self.state,
            action="load",
            resolver=lambda repo: {"error": "private"},
            modes=modes,
            now=NOW,
        )
        self.assertEqual(result["decisions"], {"hold": 1})
        self.assertEqual(self.state.repository(REPO)["visibility"], "private")
        self.assertIsNone(self.state.valid_approval(REPO, A, b["raw_digest"], "c" * 64))
        revoked = self.state.conn.execute(
            "SELECT decision,reason FROM approvals WHERE sha=? ORDER BY id DESC LIMIT 1",
            (A,),
        ).fetchone()
        self.assertEqual(revoked["decision"], "revoked")
        self.assertIn("visibility", revoked["reason"])

    def test_delayed_resolver_cannot_overwrite_newer_head(self):
        self.state.record_observation(REPO, A, observed_at=TS)
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}

        def delayed(repo):
            self.state.record_observation(REPO, B, observed_at=TS2)
            return {"sha": A, "visibility": "public"}

        result = roles.role_admission(
            self.state,
            action="load",
            resolver=delayed,
            modes=modes,
            now=NOW,
        )
        self.assertEqual(result["decisions"], {"hold": 1})
        self.assertEqual(self.state.queue_size(), 0)
        repo = self.state.repository(REPO)
        self.assertEqual(repo["latest_observed_sha"], B)
        self.assertEqual(repo["head_generation"], 2)
        deferred = self.state.list_discovery_candidates(state="deferred")
        self.assertEqual(len(deferred), 1)

    def test_delayed_resolver_conflict_without_existing_repository(self):
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}

        def delayed(repo):
            self.state.record_observation(REPO, B, observed_at=TS)
            return {"sha": A, "visibility": "public"}

        result = roles.role_admission(
            self.state, action="load", resolver=delayed, modes=modes, now=NOW
        )
        self.assertEqual(result["decisions"], {"hold": 1})
        self.assertEqual(self.state.queue_size(), 0)
        self.assertEqual(self.state.repository(REPO)["latest_observed_sha"], B)

    def test_delayed_resolver_cannot_undo_visibility_change(self):
        self.state.record_observation(REPO, A, observed_at=TS)
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}

        def delayed(repo):
            self.state.set_visibility(REPO, "private", observed_at=TS2)
            return {"sha": A, "visibility": "public"}

        result = roles.role_admission(
            self.state, action="load", resolver=delayed, modes=modes, now=NOW
        )
        self.assertEqual(result["decisions"], {"hold": 1})
        self.assertEqual(self.state.queue_size(), 0)
        self.assertEqual(self.state.repository(REPO)["visibility"], "private")

    def test_delayed_public_resolution_cannot_override_concurrent_private_row(self):
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}

        def delayed(repo):
            self.state.set_visibility(REPO, "private", observed_at=TS)
            return {"sha": A, "visibility": "public"}

        result = roles.role_admission(
            self.state, action="load", resolver=delayed, modes=modes, now=NOW
        )
        self.assertEqual(result["decisions"], {"hold": 1})
        self.assertEqual(self.state.queue_size(), 0)
        self.assertEqual(self.state.repository(REPO)["visibility"], "private")

    def test_delayed_private_error_cannot_withdraw_newer_public_head(self):
        self.state.record_observation(REPO, A, observed_at=TS)
        self.seed_recent()
        modes = {"observe_only": False, "admission_enabled": True, "admission_dry_run": False}

        def delayed(repo):
            self.state.record_observation(REPO, B, observed_at=TS2)
            return {"error": "private"}

        result = roles.role_admission(
            self.state, action="load", resolver=delayed, modes=modes, now=NOW
        )
        self.assertEqual(result["decisions"], {"hold": 1})
        self.assertEqual(self.state.queue_size(), 0)
        repo = self.state.repository(REPO)
        self.assertEqual(repo["latest_observed_sha"], B)
        self.assertEqual(repo["visibility"], "public")


class WriterFenceTests(unittest.TestCase):
    def test_upgrade_backup_lock_and_role_fence(self):
        import fcntl

        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        data = root / "data"
        data.mkdir()
        state = State(data / "state.sqlite3")
        state.close()
        (data / "note.txt").write_text("fixture\n")
        dest = root / "backups"
        dest.mkdir()
        # Upgrade holds writer.lock exclusively and passes --lock-held to backup.
        lock = (data / "writer.lock").open("a+")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with self.assertRaisesRegex(RuntimeError, "writer is busy"):
                backup_mod.backup(data, dest, reserve_gib=0)
            result = backup_mod.backup(data, dest, reserve_gib=0, lock_held=True)
            self.assertTrue(Path(result["backup"]).is_dir())
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()
        # Shared role locks permit a read-only backup; exclusive maintenance still blocks it.
        lock = (data / "writer.lock").open("a+")
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
        try:
            result = backup_mod.backup(data, dest, reserve_gib=0)
            self.assertTrue(Path(result["backup"]).is_dir())
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()
        # Exclusive maintenance lock blocks roles.
        lock = (data / "writer.lock").open("a+")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with self.assertRaisesRegex(RuntimeError, "writer lock is held"):
                roles.run_role("health", data, now=TS, disk_reserve_gib=0)
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()
        repo_root = Path(__file__).resolve().parent.parent
        for role in ("discovery", "admission", "scan", "staging", "health"):
            service = (repo_root / "ops" / f"repobeagle-{role}.service").read_text()
            self.assertIn("flock -s %h/.local/share/repobeagle-service/writer.lock", service)
        upgrade = (repo_root / "ops" / "upgrade.sh").read_text()
        self.assertIn("--lock-held", upgrade)


if __name__ == "__main__":
    unittest.main()
