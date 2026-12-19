import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rb_service import db, migrate, specs
from rb_service.db import State, repository_id, schema_version
from rb_service.sources import target

A = "a" * 40
B = "b" * 40
REPO = "owner/model"
TS = "2026-12-17T10:00:00Z"
TS2 = "2026-12-17T11:00:00Z"


def scan_doc(code=0, action="load", sha=A):
    subject = "git-sha1:" + sha
    decision = {
        "schema": "decision",
        "schema_version": 1,
        "risk": "GREEN",
        "action": action,
        "enforcement": "enforced",
        "subject_digest": subject,
        "outcome": ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT")[code],
        "missing_checks": ["digest"] if code == 3 else [],
    }
    meta = {
        "commit": sha,
        "ref": sha,
        "target": target(REPO),
        "artifact_digest": subject,
        "scanned_at": TS,
        "complete": True,
        "pii_redacted": True,
        "tools": {"agent": {"ok": True}},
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
        "verdict": "GREEN",
        "risk": "GREEN",
        "action": action,
        "decision": decision,
        "meta": meta,
    }


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.db = State(self.root / "state.sqlite3")
        self.addCleanup(self.db.close)

    def scan(self, *, sha=A, complete=True, action="load", spec=None):
        return self.db.record_scan(
            repo=REPO,
            sha=sha,
            scanned_at=TS,
            meta={
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "scanned_sha": sha,
                "action": action,
                "outcome": "ALLOW",
                "report_digest": "d" * 64,
            },
            verdict="GREEN",
            counts={},
            complete=complete,
            tools_ok=complete,
            report_path=f"results/x/{sha}.json",
            action=action,
            outcome="ALLOW",
        )

    def test_fresh_schema_foreign_keys_and_version(self):
        self.assertEqual(schema_version(self.db.conn), db.LATEST_SCHEMA_VERSION)
        self.assertEqual(self.db.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.conn:
                self.db.conn.execute(
                    "INSERT INTO repository_aliases VALUES('bad','missing','x',?)", (TS,)
                )
        # Newer database versions are refused.
        self.db.set_meta("schema_version", "99")
        self.db.close()
        with self.assertRaises(RuntimeError):
            State(self.root / "state.sqlite3")

    def test_a_b_a_transitions_revisions_and_outbox(self):
        r1 = self.db.record_observation(REPO, A, observed_at=TS)
        self.assertTrue(r1["transitioned"])
        self.assertEqual(r1["head_generation"], 1)
        r2 = self.db.record_observation(REPO, B, observed_at=TS2)
        self.assertTrue(r2["transitioned"])
        self.assertEqual(r2["head_generation"], 2)
        r3 = self.db.record_observation(REPO, A, observed_at="2026-12-17T12:00:00Z")
        self.assertTrue(r3["transitioned"])
        self.assertEqual(r3["head_generation"], 3)
        same = self.db.record_observation(REPO, A, observed_at="2026-12-17T12:05:00Z")
        self.assertFalse(same["transitioned"])
        self.assertEqual(same["head_generation"], 3)

        rid = repository_id(REPO)
        events = self.db.conn.execute(
            "SELECT from_sha,to_sha,source FROM head_events WHERE repo_id=? ORDER BY id",
            (rid,),
        ).fetchall()
        self.assertEqual([(e[0], e[1]) for e in events], [(None, A), (A, B), (B, A)])
        revisions = {
            r["sha"]: dict(r)
            for r in self.db.conn.execute("SELECT * FROM revisions WHERE repo_id=?", (rid,))
        }
        self.assertEqual(revisions[A]["first_observed"], TS)
        self.assertEqual(revisions[A]["last_observed"], "2026-12-17T12:05:00Z")
        self.assertEqual(revisions[B]["last_observed"], TS2)
        outbox = self.db.pending_outbox("consumer")
        self.assertEqual([o["kind"] for o in outbox], ["head_observed"] * 3)
        self.assertEqual([json.loads(o["payload"])["to_sha"] for o in outbox], [A, B, A])
        self.assertEqual(len({o["idempotency_key"] for o in outbox}), 3)

    def test_delayed_observation_cannot_overwrite_newer_head(self):
        self.db.record_observation(REPO, A, observed_at=TS)
        r2 = self.db.record_observation(REPO, B, observed_at=TS2)
        stale = self.db.record_observation(
            REPO, A, observed_at="2026-12-17T12:00:00Z", expected_generation=1
        )
        self.assertFalse(stale["applied"])
        self.assertEqual(stale["head_generation"], r2["head_generation"])
        row = self.db.repository(REPO)
        self.assertEqual(row["latest_observed_sha"], B)
        self.assertEqual(row["head_generation"], 2)
        events = self.db.conn.execute("SELECT count(*) FROM head_events").fetchone()[0]
        self.assertEqual(events, 2)

    def test_observation_transaction_rolls_back_on_failure(self):
        self.db.record_observation(REPO, A, observed_at=TS)
        before_outbox = self.db.conn.execute("SELECT count(*) FROM events_outbox").fetchone()[0]
        with self.db.conn:
            self.db.conn.execute(
                "CREATE TRIGGER fail_head BEFORE INSERT ON head_events "
                "BEGIN SELECT RAISE(ABORT, 'boom'); END"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.record_observation(REPO, B, observed_at=TS2)
        row = self.db.repository(REPO)
        self.assertEqual(row["latest_observed_sha"], A)
        self.assertEqual(row["head_generation"], 1)
        legacy = self.db.conn.execute(
            "SELECT last_seen_sha FROM repos WHERE repo=?", (REPO,)
        ).fetchone()
        self.assertEqual(legacy[0], A)
        after_outbox = self.db.conn.execute("SELECT count(*) FROM events_outbox").fetchone()[0]
        self.assertEqual(before_outbox, after_outbox)

    def test_late_completion_and_invalidation(self):
        self.db.record_observation(REPO, A, observed_at=TS)
        attempt_a = self.scan(sha=A)
        self.assertTrue(
            self.db.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=attempt_a,
                spec="legacy",
                head_generation=1,
            )
        )
        self.assertEqual(self.db.current_assessment(REPO, "load", "builtin")["state"], "verified")
        # New HEAD invalidates the current display and records durable intent.
        self.db.record_observation(REPO, B, observed_at=TS2)
        assessment = self.db.current_assessment(REPO, "load", "builtin")
        self.assertEqual(assessment["state"], "pending")
        self.assertEqual(assessment["reason"], "head_changed")
        # A late completion for the old HEAD cannot restore the serving pointer.
        late = self.scan(sha=A)
        self.assertFalse(
            self.db.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=late,
                spec="legacy",
                head_generation=1,
            )
        )
        self.assertEqual(
            self.db.current_assessment(REPO, "load", "builtin")["chosen_evidence_id"],
            attempt_a,
        )
        kinds = [o["kind"] for o in self.db.pending_outbox("c")]
        self.assertIn("assessment_invalidated", kinds)
        self.assertIn("assessment_selected", kinds)

    def test_visibility_withdrawal_invalidates_and_holds(self):
        self.db.record_observation(REPO, A, observed_at=TS)
        attempt = self.scan()
        self.assertTrue(
            self.db.select_assessment(
                REPO,
                action="load",
                policy_family="builtin",
                attempt_id=attempt,
                spec="legacy",
                head_generation=1,
            )
        )
        self.db.set_visibility(REPO, "private", observed_at=TS2)
        row = self.db.repository(REPO)
        self.assertEqual(row["visibility"], "private")
        self.assertEqual(self.db.current_assessment(REPO, "load", "builtin")["state"], "withdrawn")
        self.assertIsNone(self.db.valid_approval(REPO, A, "d" * 64))

    def test_specs_v1_v2_and_actions_at_fixed_sha(self):
        base = {
            "image": "scan@sha256:" + "a" * 64,
            "toolchain": "v1",
            "policy": "builtin",
            "selection": "repository",
            "network": "rb-restricted-test",
            "proxy": "http://proxy-a:3128",
            "platform": "linux/arm64",
            "profile": "balanced",
            "ruleset": "v1",
            "args": ["--consumer", "--action", "load"],
        }
        # v1 fingerprint is unchanged from the original canonical JSON hash.
        expected_v1 = hashlib.sha256(
            json.dumps(base, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        self.assertEqual(specs.fingerprint_v1(base), expected_v1)
        self.assertEqual(specs.fingerprint(base), expected_v1)
        self.assertFalse(expected_v1.startswith("v2:"))
        # v2 is domain/version prefixed, deterministic and includes action.
        doc = dict(base, schema_version=2)
        fid = specs.fingerprint(doc)
        self.assertTrue(fid.startswith("v2:"))
        self.assertEqual(fid, specs.fingerprint(dict(reversed(list(doc.items())))))
        # Ephemeral proxy names are excluded only when effective policy is bound.
        bound = dict(doc, network_policy={"egress": ["huggingface.co", "github.com"]})
        bound2 = dict(bound, proxy="http://proxy-b:3128")
        self.assertEqual(specs.fingerprint(bound), specs.fingerprint(bound2))
        unbound2 = dict(doc, proxy="http://proxy-b:3128")
        self.assertNotEqual(specs.fingerprint(doc), specs.fingerprint(unbound2))
        execute = dict(doc, args=["--consumer", "--action", "execute"])
        self.assertNotEqual(fid, specs.fingerprint(execute))

        load_spec = self.db.register_spec(doc)
        execute_spec = self.db.register_spec(execute)
        self.assertEqual(load_spec, fid)
        row = self.db.conn.execute(
            "SELECT schema_version,action FROM scan_specs WHERE spec_id=?", (load_spec,)
        ).fetchone()
        self.assertEqual((row["schema_version"], row["action"]), (2, "load"))

        # Two actions at one SHA and a spec change at fixed SHA are distinct rows.
        s1 = State(self.root / "state.sqlite3", load_spec)
        s2 = State(self.root / "state.sqlite3", execute_spec)
        self.addCleanup(s1.close)
        self.addCleanup(s2.close)
        s1.upsert_repo(REPO, A, None)
        self.assertTrue(s1.enqueue(REPO, A))
        self.assertTrue(s2.enqueue(REPO, A))
        self.assertEqual(s1.queue_size(), 2)
        s3 = State(self.root / "state.sqlite3", "v2:" + "f" * 64)
        self.addCleanup(s3.close)
        self.assertTrue(s3.enqueue(REPO, A))
        self.assertEqual(s1.queue_size(), 3)

    def test_operator_label_validation(self):
        spec = {
            "image": "scan@sha256:" + "a" * 64,
            "platform": "linux/arm64",
            "toolchain": "1b2b556",
            "ruleset": "92559dde022f",
            "profile": "balanced",
            "args": ["--consumer", "--action", "download"],
            "tool_versions": {"semgrep": "1.0"},
        }
        meta = {"ruleset": "92559dde022f", "profile": "balanced", "action": "download"}
        observed = {
            "image": "scan@sha256:" + "a" * 64,
            "platform": "linux/arm64",
            "scanner_version": "1b2b556",
            "tools": {"semgrep": {"version": "1.0", "ok": True}},
            "args": ["--consumer", "--action", "download"],
        }
        specs.validate_operator_labels(spec, meta, observed)
        for key, value in (
            ("image", "other@sha256:" + "b" * 64),
            ("platform", "linux/amd64"),
            ("scanner_version", "other"),
            ("tools", {"semgrep": {"version": "2.0", "ok": True}}),
            ("tools", {"semgrep": {"version": "1.0", "ok": False}}),
            ("args", ["--consumer", "--action", "load"]),
        ):
            bad = dict(observed)
            bad[key] = value
            with self.assertRaises(ValueError):
                specs.validate_operator_labels(spec, meta, bad)
        for missing in ("image", "platform", "scanner_version", "tools"):
            bad = dict(observed)
            bad.pop(missing)
            with self.assertRaises(ValueError):
                specs.validate_operator_labels(spec, meta, bad)
        with self.assertRaises(ValueError):
            specs.validate_operator_labels(spec, meta, {})
        versioned = dict(spec, scanner_version="1.205.1")
        observed_versioned = dict(observed, scanner_version="1.205.1")
        specs.validate_operator_labels(versioned, meta, observed_versioned)
        with self.assertRaisesRegex(ValueError, "scanner_version"):
            specs.validate_operator_labels(
                versioned, meta, dict(observed_versioned, scanner_version="other")
            )

    def test_approval_bindings(self):
        self.db.record_observation(REPO, A, observed_at=TS)
        attempt = self.scan()
        bindings = self.db.attempt_bindings(attempt)
        approval_id = self.db.record_approval(
            attempt_id=attempt,
            repo=REPO,
            sha=A,
            raw_digest=bindings["raw_digest"],
            disclosure_digest="c" * 64,
            reviewer="operator",
            policy_revision="policy-1",
            decision="approved",
            action=bindings["action"],
            scope=bindings["scope"],
            coverage=bindings["coverage"],
            head_generation=1,
            spec_hash=bindings["spec_hash"],
            release_policy="release-1",
        )
        self.assertGreater(approval_id, 0)
        valid = self.db.valid_approval(REPO, A, bindings["raw_digest"], "c" * 64)
        self.assertEqual(valid["id"], approval_id)
        self.assertIsNone(self.db.valid_approval(REPO, A, bindings["raw_digest"], "x" * 64))
        self.db.record_observation(REPO, B, observed_at=TS2)
        self.assertIsNone(self.db.valid_approval(REPO, A, bindings["raw_digest"], "c" * 64))
        with self.assertRaises(ValueError):
            self.db.record_approval(
                attempt_id=99999,
                repo=REPO,
                sha=A,
                raw_digest=bindings["raw_digest"],
                disclosure_digest="c" * 64,
                reviewer="operator",
                policy_revision="policy-1",
                decision="approved",
            )

    def test_eligibility_distinguishes_partial_attempts_and_retry_class(self):
        partial = self.scan(complete=False)
        self.assertTrue(self.db.has_scan(REPO, A))
        self.assertFalse(self.db.has_eligible_scan(REPO, A))
        self.assertIsNone(self.db.eligible_attempt(REPO, A))
        complete = self.scan(complete=True)
        self.assertTrue(self.db.has_eligible_scan(REPO, A))
        self.assertEqual(self.db.eligible_attempt(REPO, A)["id"], complete)

        self.db.enqueue(REPO, A)
        row = self.db.claim(1)[0]
        self.assertEqual(row["lease_generation"], 1)
        self.db.retry(row, 5, "Timeout", retry_class="transient")
        retried = self.db.conn.execute(
            "SELECT attempts,retry_class,failure,available_at FROM queue WHERE repo=? AND sha=? AND spec='legacy'",
            (REPO, A),
        ).fetchone()
        self.assertEqual(retried["attempts"], 1)
        self.assertEqual(retried["retry_class"], "transient")
        self.assertIsNone(retried["failure"])
        self.assertIsNotNone(retried["available_at"])

    def test_rename_and_cross_provider_identity(self):
        github_repo = "owner@github.com/model"
        self.db.record_observation(REPO, A, observed_at=TS)
        self.db.record_observation(github_repo, A, observed_at=TS)
        hf_id = self.db.resolve_repository_id(REPO)
        gh_id = self.db.resolve_repository_id(github_repo)
        self.assertNotEqual(hf_id, gh_id)
        self.assertEqual(self.db.conn.execute("SELECT count(*) FROM repositories").fetchone()[0], 2)
        # Explicit rename keeps the immutable ID and old alias.
        self.db.rename_repository(REPO, "newowner/newmodel", provider_id="stable-1")
        self.assertEqual(self.db.resolve_repository_id(REPO), hf_id)
        self.assertEqual(self.db.resolve_repository_id("newowner/newmodel"), hf_id)
        self.assertEqual(self.db.repository("newowner/newmodel")["provider_id"], "stable-1")
        with self.assertRaises(ValueError):
            self.db.rename_repository("newowner/newmodel", "x@github.com/y")
        with self.assertRaises(ValueError):
            self.db.rename_repository("newowner/newmodel", github_repo)

    def test_consumer_checkpoint_and_restored_sequence_regression(self):
        self.db.record_observation(REPO, A, observed_at=TS)
        self.db.record_observation(REPO, B, observed_at=TS2)
        events = self.db.pending_outbox("consumer")
        self.assertEqual(len(events), 2)
        self.db.advance_consumer("consumer", events[-1]["seq"])
        self.assertEqual(self.db.pending_outbox("consumer"), [])
        # Simulate a restore whose outbox sequence is lower than the checkpoint.
        with self.db.conn:
            self.db.conn.execute("DELETE FROM events_outbox")
            self.db.conn.execute("DELETE FROM sqlite_sequence WHERE name='events_outbox'")
        self.db.record_observation("other/model", A, observed_at=TS)
        replayed = self.db.pending_outbox("consumer")
        self.assertEqual(len(replayed), 1)
        self.assertEqual(replayed[0]["seq"], 1)
        checkpoint = self.db.conn.execute(
            "SELECT last_seq FROM consumer_checkpoints WHERE consumer='consumer'"
        ).fetchone()[0]
        self.assertEqual(checkpoint, 0)


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)

    def v1_db(self, path):
        conn = sqlite3.connect(path)
        conn.executescript(db.SCHEMA)
        conn.execute("INSERT INTO repos VALUES(?,?,?,?,?)", (REPO, A, TS, TS, TS))
        conn.execute(
            "INSERT INTO scans(repo,sha,scanned_at,verdict,spec,report_digest) VALUES(?,?,?,?,?,?)",
            (REPO, A, TS, "GREEN", "legacy", "d" * 64),
        )
        conn.execute(
            "INSERT INTO queue(repo,sha,enqueued_at,spec) VALUES(?,?,?,?)",
            (REPO, B, TS, "legacy"),
        )
        conn.commit()
        conn.close()

    def test_v1_upgrade_backup_and_backfill(self):
        path = self.root / "pilot.sqlite3"
        self.v1_db(path)
        pre = migrate.migrate(path)
        self.assertEqual(pre["queue"], 1)
        self.assertEqual(pre["schema_version"], 1)
        result = migrate.migrate(path, True)
        self.assertEqual(result["schema_version"], db.LATEST_SCHEMA_VERSION)
        self.assertTrue(Path(result["backup"]).is_file())
        self.assertEqual(Path(result["backup"]).stat().st_mode & 0o777, 0o600)
        self.assertTrue(migrate.migrate(path, True)["current"])
        state = State(path)
        self.addCleanup(state.close)
        self.assertEqual(state.resolve_repository_id(REPO), repository_id(REPO))
        self.assertEqual(state.conn.execute("SELECT count(*) FROM repositories").fetchone()[0], 1)
        self.assertEqual(state.conn.execute("SELECT count(*) FROM revisions").fetchone()[0], 2)
        self.assertEqual(state.conn.execute("SELECT count(*) FROM head_events").fetchone()[0], 1)
        self.assertEqual(state.conn.execute("SELECT count(*) FROM scan_specs").fetchone()[0], 1)
        self.assertEqual(state.conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        # The backup remains a valid pre-migration database.
        backup = sqlite3.connect(result["backup"])
        self.assertEqual(backup.execute("SELECT count(*) FROM queue").fetchone()[0], 1)
        backup.close()

    def test_legacy_upgrade_and_rollback_on_failure(self):
        path = self.root / "legacy.sqlite3"
        conn = sqlite3.connect(path)
        conn.executescript(
            """CREATE TABLE repos(repo,last_seen_sha,last_modified,first_seen,updated_at);
            CREATE TABLE scans(id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,counts_json,complete,tools_ok,report_path,scanned_sha);
            CREATE TABLE queue(repo,sha,enqueued_at,attempts,available_at);"""
        )
        conn.execute("INSERT INTO repos VALUES(?,?,?,?,?)", (REPO, A, None, TS, TS))
        conn.execute("INSERT INTO queue VALUES(?,?,?,0,NULL)", (REPO, A, TS))
        conn.commit()
        conn.close()
        # Injected failure restores the original bytes and leaves backup.
        with mock.patch.object(migrate, "_backfill_v2", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                migrate.migrate(path, True)
        original = sqlite3.connect(path)
        columns = {r[1] for r in original.execute("PRAGMA table_info(scans)")}
        self.assertNotIn("spec", columns)
        self.assertEqual(original.execute("SELECT count(*) FROM queue").fetchone()[0], 1)
        original.close()
        # Retry succeeds (new backup name because previous backup exists).
        backup_files = list(self.root.glob("legacy.sqlite3.pre-migration-v*"))
        self.assertEqual(len(backup_files), 1)
        backup_files[0].unlink()
        result = migrate.migrate(path, True)
        self.assertEqual(result["schema_version"], db.LATEST_SCHEMA_VERSION)
        state = State(path)
        self.addCleanup(state.close)
        self.assertEqual(state.claim(1)[0]["repo"], REPO)

    def test_newer_schema_is_refused(self):
        path = self.root / "newer.sqlite3"
        conn = sqlite3.connect(path)
        conn.executescript("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);")
        conn.execute("INSERT INTO meta VALUES('schema_version','99')")
        conn.commit()
        conn.close()
        with self.assertRaises(RuntimeError):
            migrate.migrate(path)


if __name__ == "__main__":
    unittest.main()
