import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from rb_service import archive, disclosure, origin, release
from rb_service.db import State
from rb_service.origin import LocalOrigin
from rb_service.release import (
    CosignSigner,
    ReleaseError,
    build_manifest,
    publish_release,
    publish_withdrawal,
    verify_manifest,
)
from rb_service.sources import target

REPO = "owner/model"
REPO2 = "owner/other"
A = "a" * 40
B = "b" * 40
TS = "2026-12-17T10:00:00Z"
NOW = 1797501900.0  # 2026-12-17T10:05:00Z
AUTHORITY = "repobeagle-release-test"
TOKEN = "writer-token-1"


def raw_report(*, repo=REPO, sha=A, findings=None, action="load"):
    return {
        "schema": "report",
        "schema_version": 2,
        "version": "9.9.9",
        "verdict": "YELLOW",
        "risk": "YELLOW",
        "action": action,
        "counts": {"critical": 0, "high": 0, "medium": 1, "low": 0},
        "findings": findings
        if findings is not None
        else [
            {
                "rule": "secret-rule",
                "severity": "medium",
                "title": "test",
                "file": "model.py",
                "line": 3,
                "message": "found something",
            }
        ],
        "meta": {
            "target": target(repo),
            "commit": sha,
            "scanned_at": TS,
            "complete": True,
            "ruleset": "r",
            "ruleset_version": "1.0.0",
            "profile": "balanced",
            "pii_redacted": True,
            "tools": {"agent": {"ok": True}},
            "action": action,
            "outcome": "REVIEW",
        },
        "decision": {
            "schema": "decision",
            "schema_version": 1,
            "action": action,
            "outcome": "REVIEW",
            "missing_checks": [],
        },
    }


class DisclosureTests(unittest.TestCase):
    def test_projection_allowlist_redaction_and_provenance(self):
        raw = raw_report(
            findings=[
                {
                    "rule": "r",
                    "severity": "high",
                    "title": "token leak",
                    "file": "/home/alice/secret.py",
                    "line": 7,
                    "message": "token ghp_" + "a" * 24,
                    "unexpected": "drop me",
                }
            ]
        )
        raw["meta"]["token"] = "hf_" + "b" * 24
        raw_bytes = json.dumps(raw).encode()
        issues = disclosure.sensitive_field_scan(raw_bytes)
        kinds = {i["kind"] for i in issues}
        self.assertIn("sensitive_field", kinds)
        self.assertIn("secret_pattern", kinds)
        self.assertTrue(all("ghp_" not in json.dumps(i) and "hf_" not in json.dumps(i) for i in issues))
        check = disclosure.disclosure_check(raw_bytes)
        self.assertFalse(check["ok"])
        public = json.loads(check["public_bytes"])
        self.assertEqual(public["schema"], "public-assessment")
        self.assertEqual(public["schema_version"], 1)
        self.assertEqual(public["provenance"]["derivative_of_raw_digest"], hashlib.sha256(raw_bytes).hexdigest())
        self.assertTrue(public["provenance"]["redacted"])
        self.assertEqual(public["provider"], "huggingface")
        self.assertEqual(public["repository"], REPO)
        text = check["public_bytes"].decode()
        self.assertNotIn("ghp_", text)
        self.assertNotIn("hf_", text)
        self.assertNotIn("/home/alice", text)
        self.assertNotIn("drop me", text)
        self.assertNotIn('"token"', text)
        self.assertEqual(public["findings"][0]["file"], "<path>")
        self.assertIn("cannot establish", " ".join(public["limitations"]))
        self.assertEqual(check["public_issues"], [])
        verified = disclosure.verify_disclosure(raw_bytes, check["public_bytes"])
        self.assertTrue(verified["ok"])
        tampered = check["public_bytes"].replace(b"medium", b"high", 1)
        self.assertFalse(disclosure.verify_disclosure(raw_bytes, tampered)["ok"])
        # Clean raw report has no issues.
        clean = json.dumps(raw_report()).encode()
        self.assertEqual(disclosure.sensitive_field_scan(clean), [])
        self.assertTrue(disclosure.disclosure_check(clean)["ok"])


class OriginTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)

    def test_immutable_put_cas_pointer_listing_and_rollback(self):
        origin = LocalOrigin(self.root)
        digest = origin.put("objects/a.json", b"one")
        self.assertEqual(origin.put("objects/a.json", b"one"), digest)
        with self.assertRaises(ValueError):
            origin.put("objects/a.json", b"two")
        self.assertEqual(origin.get("objects/a.json"), b"one")
        self.assertEqual(origin.metadata("objects/a.json")["size"], 3)
        with self.assertRaises(ValueError):
            origin.put("../escape", b"x")
        self.assertIsNone(origin.pointer())
        self.assertTrue(origin.atomic_pointer(b"gen1", None))
        self.assertFalse(origin.atomic_pointer(b"gen2", None))
        self.assertTrue(origin.atomic_pointer(b"gen2", hashlib.sha256(b"gen1").hexdigest()))
        self.assertEqual(origin.pointer(), b"gen2")
        listing = origin.audit_listing()
        self.assertEqual({r["path"] for r in listing}, {"objects/a.json", "manifest.json"})
        m1, b1 = b"manifest-one", b"bundle-one"
        origin.put("manifests/m1.json", m1)
        origin.put("manifests/m1.sigstore.json", b1)
        p1 = json.dumps({
            "schema": "release-pointer",
            "manifest_path": "manifests/m1.json",
            "manifest_digest": hashlib.sha256(m1).hexdigest(),
            "bundle_path": "manifests/m1.sigstore.json",
            "bundle_digest": hashlib.sha256(b1).hexdigest(),
        }).encode()
        m2, b2 = b"manifest-two", b"bundle-two"
        origin.put("manifests/m2.json", m2)
        origin.put("manifests/m2.sigstore.json", b2)
        p2 = json.dumps({
            "schema": "release-pointer",
            "manifest_path": "manifests/m2.json",
            "manifest_digest": hashlib.sha256(m2).hexdigest(),
            "bundle_path": "manifests/m2.sigstore.json",
            "bundle_digest": hashlib.sha256(b2).hexdigest(),
        }).encode()
        self.assertTrue(origin.atomic_pointer(p2, origin.pointer_digest()))
        origin.rollback(p1)
        self.assertEqual(origin.pointer(), p1)
        with self.assertRaises(ValueError):
            origin.rollback(b"gen1")


@unittest.skipUnless(shutil.which("cosign"), "requires local cosign")
class ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keydir = tempfile.TemporaryDirectory()
        env = {**os.environ, "COSIGN_PASSWORD": ""}
        subprocess.run(
            ["cosign", "generate-key-pair"],
            cwd=cls.keydir.name,
            check=True,
            capture_output=True,
            env=env,
        )
        cls.key = Path(cls.keydir.name) / "cosign.key"
        cls.pub = Path(cls.keydir.name) / "cosign.pub"
        # Second key pair for wrong-identity checks.
        cls.keydir2 = tempfile.TemporaryDirectory()
        subprocess.run(
            ["cosign", "generate-key-pair"],
            cwd=cls.keydir2.name,
            check=True,
            capture_output=True,
            env=env,
        )
        cls.wrong_pub = Path(cls.keydir2.name) / "cosign.pub"

    @classmethod
    def tearDownClass(cls):
        cls.keydir.cleanup()
        cls.keydir2.cleanup()

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)
        self.origin = LocalOrigin(self.root / "origin")
        self.signer = CosignSigner(self.key, self.pub)
        self.verifier = self.signer

    def approve_entry(self, *, repo=REPO, sha=A, raw_bytes=None, action="load", head_generation=1):
        raw_bytes = raw_bytes or json.dumps(raw_report(repo=repo, sha=sha, action=action)).encode()
        check = disclosure.disclosure_check(raw_bytes)
        self.state.record_observation(repo, sha, observed_at=TS)
        attempt = self.state.record_scan(
            repo=repo,
            sha=sha,
            scanned_at=TS,
            meta={
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "scanned_sha": sha,
                "report_digest": check["raw_digest"],
                "action": action,
                "outcome": "REVIEW",
            },
            verdict="YELLOW",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/x.json",
        )
        bindings = self.state.attempt_bindings(attempt)
        self.state.record_approval(
            attempt_id=attempt,
            repo=repo,
            sha=sha,
            raw_digest=bindings["raw_digest"],
            disclosure_digest=check["public_digest"],
            reviewer="reviewer",
            policy_revision="policy-1",
            decision="approved",
            action=bindings["action"],
            scope=bindings["scope"],
            coverage=bindings["coverage"],
            head_generation=head_generation,
            spec_hash=bindings["spec_hash"],
            release_policy="release-1",
        )
        return {
            "attempt_id": attempt,
            "repo": repo,
            "sha": sha,
            "action": action,
            "head_generation": head_generation,
            "scope": bindings["scope"],
            "coverage": bindings["coverage"],
            "spec_hash": bindings["spec_hash"],
            "release_policy": "release-1",
            "raw_bytes": raw_bytes,
            "disclosure_digest": check["public_digest"],
            "raw_digest": check["raw_digest"],
            "reviewer": "reviewer",
            "policy_revision": "policy-1",
        }

    def publish(self, entries, **kwargs):
        return publish_release(
            self.state,
            self.origin,
            self.signer,
            self.verifier,
            authority=AUTHORITY,
            fencing_token=TOKEN,
            entries=entries,
            now=NOW,
            **kwargs,
        )

    def test_publish_verify_incremental_and_seeded_secret_derivative(self):
        raw = raw_report(
            findings=[
                {
                    "rule": "r",
                    "severity": "high",
                    "message": "token ghp_" + "a" * 24,
                }
            ]
        )
        entry = self.approve_entry(raw_bytes=json.dumps(raw).encode())
        receipt = self.publish([entry])
        self.assertEqual(receipt["generation"], 1)
        self.assertEqual(receipt["parent_digest"], None)
        self.assertEqual(receipt["status"], "published")
        pointer = json.loads(self.origin.pointer())
        self.assertEqual(pointer["manifest_digest"], receipt["manifest_digest"])
        manifest_bytes = self.origin.get(pointer["manifest_path"])
        bundle = self.origin.get(pointer["bundle_path"])
        verified = verify_manifest(
            manifest_bytes,
            bundle,
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(verified["generation"], 1)
        self.assertEqual(len(verified["objects"]), 1)
        obj = verified["objects"][0]
        self.assertTrue(obj["derivative"])
        self.assertEqual(obj["report_digest"], entry["raw_digest"])
        public_bytes = self.origin.get(obj["path"])
        self.assertNotIn(b"ghp_", public_bytes)
        self.assertTrue(
            self.verifier.verify(public_bytes, self.origin.get(obj["bundle_path"]))
        )
        # A second repo increments generation and carries the previous object.
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        receipt2 = self.publish(
            [entry2], expected_previous_digest=self.origin.pointer_digest()
        )
        self.assertEqual(receipt2["generation"], 2)
        self.assertEqual(receipt2["parent_digest"], receipt["manifest_digest"])
        pointer2 = json.loads(self.origin.pointer())
        manifest2 = verify_manifest(
            self.origin.get(pointer2["manifest_path"]),
            self.origin.get(pointer2["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            previous_manifest=manifest_bytes,
            previous_digest=receipt["manifest_digest"],
            now=NOW,
        )
        self.assertEqual(len(manifest2["objects"]), 2)
        # Audit receipt stored.
        self.assertTrue(
            self.origin.exists(f"releases/2/{receipt2['manifest_digest']}.json")
        )

    def test_manifest_verification_tamper_identity_expiry_rollback_and_recovery(self):
        manifest = build_manifest(
            generation=1,
            parent_digest=None,
            issued_at="2026-12-17T10:00:00Z",
            expires_at="2026-12-17T11:00:00Z",
            freshness_policy={"max_age_seconds": 3600},
            snapshot_id="s1",
            ui_version="1",
            authority=AUTHORITY,
            writer_fencing_token=TOKEN,
            objects=[
                {
                    "path": "evidence/x.json",
                    "digest": "1" * 64,
                    "bundle_path": "evidence/x.sigstore.json",
                    "bundle_digest": "2" * 64,
                }
            ],
        )
        bundle = self.signer.sign(manifest)
        doc = verify_manifest(
            manifest,
            bundle,
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(doc["manifest_digest"], hashlib.sha256(manifest).hexdigest())
        # Tamper, wrong verifier, wrong authority/token, expired, substituted bundle.
        with self.assertRaises(ReleaseError) as ctx:
            verify_manifest(
                manifest + b" ",
                bundle,
                self.verifier,
                expected_authority=AUTHORITY,
                expected_fencing_token=TOKEN,
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "invalid_signature")
        wrong = CosignSigner(self.key, self.wrong_pub)
        with self.assertRaises(ReleaseError) as ctx:
            verify_manifest(
                manifest,
                bundle,
                wrong,
                expected_authority=AUTHORITY,
                expected_fencing_token=TOKEN,
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "invalid_signature")
        with self.assertRaises(ReleaseError) as ctx:
            verify_manifest(
                manifest,
                bundle,
                self.verifier,
                expected_authority="other-authority",
                expected_fencing_token=TOKEN,
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "authority_mismatch")
        with self.assertRaises(ReleaseError) as ctx:
            verify_manifest(
                manifest,
                bundle,
                self.verifier,
                expected_authority=AUTHORITY,
                expected_fencing_token="wrong-token",
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "fencing_token_mismatch")
        with self.assertRaises(ReleaseError) as ctx:
            verify_manifest(
                manifest,
                bundle,
                self.verifier,
                expected_authority=AUTHORITY,
                expected_fencing_token=TOKEN,
                now=NOW + 7200,
            )
        self.assertEqual(ctx.exception.code, "expired")
        # Rollback / freeze rejected; recovery must move forward referencing old content.
        next_manifest = build_manifest(
            generation=2,
            parent_digest=hashlib.sha256(manifest).hexdigest(),
            issued_at="2026-12-17T10:05:00Z",
            expires_at="2026-12-17T11:05:00Z",
            freshness_policy={"max_age_seconds": 3600},
            snapshot_id="s2",
            ui_version="1",
            authority=AUTHORITY,
            writer_fencing_token=TOKEN,
            objects=[],
        )
        next_bundle = self.signer.sign(next_manifest)
        verify_manifest(
            next_manifest,
            next_bundle,
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            previous_manifest=manifest,
            previous_digest=hashlib.sha256(manifest).hexdigest(),
            now=NOW,
        )
        # A supplied digest cannot substitute for hashing the actual parent.
        with self.assertRaisesRegex(ReleaseError, "previous_digest_mismatch"):
            verify_manifest(
                next_manifest, next_bundle, self.verifier,
                expected_authority=AUTHORITY, expected_fencing_token=TOKEN,
                previous_manifest=manifest + b" ",
                previous_digest=hashlib.sha256(manifest).hexdigest(),
                now=NOW,
            )
        with self.assertRaisesRegex(ReleaseError, "expired"):
            verify_manifest(
                manifest, bundle, self.verifier,
                expected_authority=AUTHORITY, expected_fencing_token=TOKEN,
                now=release._epoch("2026-12-17T11:00:00Z"),
            )
        freeze = build_manifest(
            generation=1,
            parent_digest=None,
            issued_at="2026-12-17T10:05:00Z",
            expires_at="2026-12-17T11:05:00Z",
            freshness_policy={"max_age_seconds": 3600},
            snapshot_id="s2",
            ui_version="1",
            authority=AUTHORITY,
            writer_fencing_token=TOKEN,
            objects=[],
        )
        freeze_bundle = self.signer.sign(freeze)
        with self.assertRaises(ReleaseError) as ctx:
            verify_manifest(
                freeze,
                freeze_bundle,
                self.verifier,
                expected_authority=AUTHORITY,
                expected_fencing_token=TOKEN,
                previous_manifest=next_manifest,
                previous_digest=hashlib.sha256(next_manifest).hexdigest(),
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "rollback_or_freeze_rejected")
        recovery = {
            "authorized": True,
            "references_digest": hashlib.sha256(manifest).hexdigest(),
            "reason": "restore verified content",
        }
        recovered = build_manifest(
            generation=3,
            parent_digest=recovery["references_digest"],
            issued_at="2026-12-17T10:06:00Z",
            expires_at="2026-12-17T11:06:00Z",
            freshness_policy={"max_age_seconds": 3600},
            snapshot_id="s3",
            ui_version="1",
            authority=AUTHORITY,
            writer_fencing_token=TOKEN,
            objects=[],
            recovery=recovery,
        )
        recovered_bundle = self.signer.sign(recovered)
        with self.assertRaises(ReleaseError):
            verify_manifest(
                recovered,
                recovered_bundle,
                self.verifier,
                expected_authority=AUTHORITY,
                expected_fencing_token=TOKEN,
                previous_manifest=next_manifest,
                previous_digest=hashlib.sha256(next_manifest).hexdigest(),
                now=NOW,
            )
        verify_manifest(
            recovered,
            recovered_bundle,
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            previous_manifest=next_manifest,
            previous_digest=hashlib.sha256(next_manifest).hexdigest(),
            now=NOW,
            recovery=recovery,
        )

    def test_changed_head_during_approval_blocks_pointer(self):
        entry = self.approve_entry()
        receipt = self.publish([entry])
        previous_pointer = self.origin.pointer()
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        entry2["head_generation"] = 1

        def change_head():
            self.state.record_observation(REPO2, "c" * 40, observed_at="2026-12-17T12:00:00Z")

        with self.assertRaises(ReleaseError) as ctx:
            self.publish(
                [entry2],
                expected_previous_digest=self.origin.pointer_digest(),
                before_pointer=change_head,
            )
        self.assertEqual(ctx.exception.code, "head_changed_before_pointer")
        self.assertEqual(self.origin.pointer(), previous_pointer)
        pointer = json.loads(self.origin.pointer())
        self.assertEqual(pointer["generation"], 1)

    def test_interrupted_upload_and_failed_pointer_leave_previous_intact(self):
        class FailingPut(LocalOrigin):
            fail_on = 2

            def __init__(self, root):
                super().__init__(root)
                self.calls = 0

            def put(self, path, data):
                self.calls += 1
                if self.calls == self.fail_on:
                    raise OSError("disk full")
                return super().put(path, data)

        entry = self.approve_entry()
        failing = FailingPut(self.root / "origin-fail")
        with self.assertRaises(OSError):
            publish_release(
                self.state, failing, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
            )
        self.assertIsNone(failing.pointer())
        # Retry on the same origin is idempotent and succeeds.
        receipt = publish_release(
            self.state, failing, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        self.assertEqual(receipt["generation"], 1)

        class FailingPointer(LocalOrigin):
            def atomic_pointer(self, data, expected_previous_digest):
                return False

        failing_pointer = FailingPointer(self.root / "origin-pointer")
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, failing_pointer, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
            )
        self.assertEqual(ctx.exception.code, "pointer_cas_failed")
        self.assertIsNone(failing_pointer.pointer())

    def test_withdrawal_publishes_signed_record_and_removes_current_object(self):
        entry = self.approve_entry()
        receipt = self.publish([entry])
        self.state.select_assessment(
            REPO,
            action="load",
            policy_family="builtin",
            attempt_id=entry["attempt_id"],
            spec="legacy",
            head_generation=1,
        )
        withdrawn = publish_withdrawal(
            self.state,
            self.origin,
            self.signer,
            self.verifier,
            repo=REPO,
            sha=A,
            reason="publisher request",
            authority=AUTHORITY,
            fencing_token=TOKEN,
            expected_previous_digest=self.origin.pointer_digest(),
            now=NOW,
        )
        self.assertEqual(withdrawn["generation"], 2)
        self.assertEqual(withdrawn["objects"], [])
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(manifest["objects"], [])
        self.assertEqual(manifest["withdrawals"][0]["reason"], "publisher request")
        self.assertEqual(
            manifest["withdrawals"][0]["reference_digest"], receipt["manifest_digest"]
        )
        assessment = self.state.current_assessment(REPO, "load", "builtin")
        self.assertEqual(assessment["state"], "withdrawn")
        self.assertIn("withdrawn", assessment["reason"])

    def test_withdrawal_history_survives_later_release(self):
        entry = self.approve_entry()
        self.publish([entry])
        withdrawal = publish_withdrawal(
            self.state,
            self.origin,
            self.signer,
            self.verifier,
            repo=REPO,
            sha=A,
            reason="publisher request",
            authority=AUTHORITY,
            fencing_token=TOKEN,
            expected_previous_digest=self.origin.pointer_digest(),
            now=NOW,
        )
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        receipt = self.publish(
            [entry2], expected_previous_digest=self.origin.pointer_digest()
        )
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(receipt["generation"], 3)
        self.assertEqual(len(manifest["withdrawals"]), 1)
        self.assertEqual(manifest["withdrawals"][0]["repo"], REPO)
        self.assertEqual(manifest["withdrawals"][0]["sha"], A)

    def test_revoked_previous_object_is_not_carried_forward(self):
        entry = self.approve_entry()
        self.publish([entry])
        self.state.set_visibility(REPO, "private", observed_at="2026-12-17T11:00:00Z")
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        receipt = self.publish(
            [entry2], expected_previous_digest=self.origin.pointer_digest()
        )
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        self.assertEqual([o["repo"] for o in manifest["objects"]], [REPO2])

    def test_release_identity_coverage_and_bundle_reuse(self):
        bad_identity = raw_report(repo=REPO2, sha=B)
        entry = self.approve_entry(raw_bytes=json.dumps(bad_identity).encode())
        with self.assertRaises(ReleaseError) as ctx:
            self.publish([entry])
        self.assertEqual(ctx.exception.code, "report_identity_mismatch")
        self.assertIsNone(self.origin.pointer())
        bad_allow = raw_report()
        bad_allow["decision"]["outcome"] = "ALLOW"
        bad_allow["meta"]["outcome"] = "ALLOW"
        bad_allow["meta"]["required_checks"] = None
        entry = self.approve_entry(raw_bytes=json.dumps(bad_allow).encode())
        with self.assertRaises(ReleaseError) as ctx:
            self.publish([entry])
        self.assertEqual(ctx.exception.code, "incomplete_favorable_authorization")
        # Same bytes reapproved with a new attempt reuse the immutable bundle.
        raw = json.dumps(raw_report()).encode()
        entry1 = self.approve_entry(raw_bytes=raw)
        first = self.publish([entry1])
        entry2 = self.approve_entry(raw_bytes=raw)
        second = self.publish(
            [entry2], expected_previous_digest=self.origin.pointer_digest()
        )
        self.assertEqual(second["generation"], first["generation"] + 1)
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(len(manifest["objects"]), 1)

    def test_conflicting_report_identity_action_is_rejected(self):
        raw = raw_report()
        raw["action"] = "load"
        raw["decision"]["action"] = "download"
        raw["decision"]["outcome"] = "ALLOW"
        raw["meta"]["outcome"] = "ALLOW"
        raw["meta"]["commit"] = A
        raw["meta"]["scanned_sha"] = B
        raw_bytes = json.dumps(raw).encode()
        with self.assertRaisesRegex(ValueError, "conflicting report"):
            disclosure.disclosure_check(raw_bytes)
        # Build an approval directly so publish_release itself sees the conflict.
        digest = hashlib.sha256(raw_bytes).hexdigest()
        self.state.record_observation(REPO, A, observed_at=TS)
        attempt = self.state.record_scan(
            repo=REPO,
            sha=A,
            scanned_at=TS,
            meta={
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "scanned_sha": A,
                "report_digest": digest,
                "action": "load",
                "outcome": "ALLOW",
            },
            verdict="GREEN",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/x.json",
            action="load",
            outcome="ALLOW",
        )
        bindings = self.state.attempt_bindings(attempt)
        self.state.record_approval(
            attempt_id=attempt,
            repo=REPO,
            sha=A,
            raw_digest=bindings["raw_digest"],
            disclosure_digest="c" * 64,
            reviewer="reviewer",
            policy_revision="policy-1",
            decision="approved",
            action=bindings["action"],
            scope=bindings["scope"],
            coverage=bindings["coverage"],
            head_generation=1,
            spec_hash=bindings["spec_hash"],
            release_policy="release-1",
        )
        entry = {
            "attempt_id": attempt,
            "repo": REPO,
            "sha": A,
            "action": "load",
            "head_generation": 1,
            "scope": bindings["scope"],
            "coverage": bindings["coverage"],
            "spec_hash": bindings["spec_hash"],
            "release_policy": "release-1",
            "raw_bytes": raw_bytes,
            "raw_digest": digest,
            "disclosure_digest": "c" * 64,
        }
        with self.assertRaises(ReleaseError) as ctx:
            self.publish([entry])
        self.assertEqual(ctx.exception.code, "disclosure_projection_mismatch")
        self.assertIsNone(self.origin.pointer())

    def test_rename_during_signing_blocks_old_identity(self):
        entry = self.approve_entry()
        with self.assertRaises(ReleaseError) as ctx:
            self.publish(
                [entry],
                before_pointer=lambda: self.state.rename_repository(
                    REPO, "newowner/newmodel"
                ),
            )
        self.assertEqual(ctx.exception.code, "head_changed_before_pointer")
        self.assertIsNone(self.origin.pointer())

    def test_revocation_during_manifest_signing_drops_object(self):
        entry_a = self.approve_entry()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        self.publish([entry_a])
        self.publish([entry_b], expected_previous_digest=self.origin.pointer_digest())
        state = self.state
        inner = self.signer

        class RevokingSigner:
            def sign(self, data):
                bundle = inner.sign(data)
                state.set_visibility(REPO2, "private", observed_at="2026-12-17T11:00:00Z")
                return bundle

            def verify(self, data, bundle):
                return inner.verify(data, bundle)

        withdrawn = publish_withdrawal(
            state,
            self.origin,
            RevokingSigner(),
            self.verifier,
            repo=REPO,
            sha=A,
            reason="withdraw A",
            authority=AUTHORITY,
            fencing_token=TOKEN,
            expected_previous_digest=self.origin.pointer_digest(),
            now=NOW,
        )
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(withdrawn["objects"], [])
        self.assertEqual(manifest["objects"], [])

    def test_identical_release_retry_reuses_manifest_bundle(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-retry")
        real_atomic = origin.atomic_pointer
        calls = {"n": 0}

        def flaky_pointer(data, expected):
            calls["n"] += 1
            if calls["n"] == 1:
                return False
            return real_atomic(data, expected)

        origin.atomic_pointer = flaky_pointer
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
            )
        self.assertEqual(ctx.exception.code, "pointer_cas_failed")
        receipt = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        self.assertEqual(receipt["generation"], 1)
        pointer = json.loads(origin.pointer())
        verify_manifest(
            origin.get(pointer["manifest_path"]),
            origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )

    def test_conflicting_metadata_fields_rejected(self):
        for mutate in (
            lambda d: d["meta"].update(resolved_revision=B),
            lambda d: d["meta"].update(ref=B),
            lambda d: d["meta"].update(artifact_digest="git-sha1:" + B),
            lambda d: d["meta"].update(
                safety={"decisions": {"load": {"action": "load", "outcome": "BLOCK"}}}
            ),
            lambda d: d["meta"].update(
                safety={
                    "decisions": {
                        "load": {
                            "action": "load",
                            "outcome": "ALLOW",
                            "subject_digest": "git-sha1:" + B,
                        }
                    }
                }
            ),
            lambda d: d["meta"].update(
                safety={
                    "decisions": {
                        "load": {
                            "action": "load",
                            "outcome": "ALLOW",
                            "missing_checks": ["osv"],
                        }
                    }
                }
            ),
        ):
            raw = raw_report()
            raw["decision"]["outcome"] = "ALLOW"
            raw["meta"]["outcome"] = "ALLOW"
            mutate(raw)
            with self.assertRaisesRegex(ValueError, "conflicting"):
                disclosure.disclosure_check(json.dumps(raw).encode())

    def test_receipt_failure_retry_recovers(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-receipt")
        real_put = origin.put
        failed = {"n": 0}

        def flaky_put(path, data):
            if path.startswith("releases/") and failed["n"] == 0:
                failed["n"] += 1
                raise OSError("receipt write failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
            )
        self.assertIsNotNone(origin.pointer())
        receipt = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        self.assertEqual(receipt["generation"], 1)
        self.assertTrue(
            origin.exists(f"releases/1/{receipt['manifest_digest']}.json")
        )

    def test_interrupted_withdrawal_cannot_be_resurrected(self):
        entry = self.approve_entry()
        self.publish([entry])
        # Simulate an old approval recorded before the withdrawal.
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE approvals SET reviewed_at=? WHERE decision='approved'",
                ("2026-12-17T10:00:00Z",),
            )
        original_revoke = self.state.revoke_approvals
        with mock.patch.object(
            self.state, "_revoke_approvals_locked", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                publish_withdrawal(
                    self.state,
                    self.origin,
                    self.signer,
                    self.verifier,
                    repo=REPO,
                    sha=A,
                    reason="interrupted",
                    authority=AUTHORITY,
                    fencing_token=TOKEN,
                    expected_previous_digest=self.origin.pointer_digest(),
                    now=NOW,
                )
        self.state.revoke_approvals = original_revoke
        with self.assertRaises(ReleaseError) as ctx:
            self.publish(
                [entry], expected_previous_digest=self.origin.pointer_digest()
            )
        self.assertEqual(ctx.exception.code, "withdrawn_requires_fresh_approval")

    def test_incomplete_carried_objects_and_shards_are_not_selected(self):
        entry = self.approve_entry()
        receipt = self.publish([entry])
        bundle_path = receipt["objects"][0]["bundle_path"]
        (self.origin.root / bundle_path).unlink()
        empty = self.publish(
            [], expected_previous_digest=self.origin.pointer_digest()
        )
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(empty["generation"], 2)
        self.assertEqual(manifest["objects"], [])
        # A withdrawal rebuilds a search shard containing the withdrawn repo.
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        shard = json.dumps(
            [{"repo": REPO, "head": A}, {"repo": REPO2, "head": B}],
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        shard_digest = hashlib.sha256(shard).hexdigest()
        shard_path = f"v1/search/{shard_digest}.json"
        self.origin.put(shard_path, shard)
        self.publish(
            [entry2],
            expected_previous_digest=self.origin.pointer_digest(),
            shards=[{"path": shard_path, "digest": shard_digest}],
        )
        publish_withdrawal(
            self.state,
            self.origin,
            self.signer,
            self.verifier,
            repo=REPO,
            sha=A,
            reason="remove A",
            authority=AUTHORITY,
            fencing_token=TOKEN,
            expected_previous_digest=self.origin.pointer_digest(),
            now=NOW,
        )
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(len(manifest["shards"]), 1)
        self.assertNotEqual(manifest["shards"][0]["digest"], shard_digest)
        new_shard = json.loads(
            self.origin.get(manifest["shards"][0]["path"])
        )
        self.assertNotIn(REPO, [item.get("repo") for item in new_shard])
        self.assertIn(REPO2, [item.get("repo") for item in new_shard])

    def test_revocation_during_and_after_signing_drops_objects(self):
        entry_a = self.approve_entry()
        self.publish([entry_a])
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        receipt = self.publish(
            [entry_b],
            expected_previous_digest=self.origin.pointer_digest(),
            before_pointer=lambda: self.state.set_visibility(
                REPO, "private", observed_at="2026-12-17T11:00:00Z"
            ),
        )
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        self.assertEqual([o["repo"] for o in manifest["objects"]], [REPO2])
        # Withdrawal of B also drops private A from current objects.
        withdrawn = publish_withdrawal(
            self.state,
            self.origin,
            self.signer,
            self.verifier,
            repo=REPO2,
            sha=B,
            reason="withdraw B",
            authority=AUTHORITY,
            fencing_token=TOKEN,
            expected_previous_digest=self.origin.pointer_digest(),
            now=NOW,
        )
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(withdrawn["generation"], 3)
        self.assertEqual(manifest["objects"], [])

    def test_receipt_failure_retry_recovers_after_generation_one(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-receipt-gen2")
        receipt1 = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt write failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry2],
                expected_previous_digest=pointer1, now=NOW,
            )
        self.assertNotEqual(origin.pointer_digest(), pointer1)
        receipt2 = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry2],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt2["generation"], 2)
        self.assertEqual(receipt2["parent_digest"], receipt1["manifest_digest"])
        self.assertTrue(
            origin.exists(f"releases/2/{receipt2['manifest_digest']}.json")
        )

    def test_withdrawal_receipt_failure_retry_recovers(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-withdraw-receipt")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt write failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="withdraw", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        self.assertNotEqual(origin.pointer_digest(), pointer1)
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="withdraw", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        self.assertEqual(receipt["withdrawal"]["repo"], REPO)
        self.assertTrue(
            origin.exists(f"releases/2/{receipt['manifest_digest']}.json")
        )

    def test_pre_cas_approval_cannot_resurrect_withdrawn_object(self):
        entry = self.approve_entry()
        self.publish([entry])
        # Approval recorded during signing, after issued_at but before pointer CAS.
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE approvals SET reviewed_at=? WHERE decision='approved'",
                ("2026-12-17T10:06:00Z",),
            )
        original_revoke = self.state.revoke_approvals
        with mock.patch.object(
            self.state, "_revoke_approvals_locked", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                publish_withdrawal(
                    self.state, self.origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="interrupted",
                    authority=AUTHORITY, fencing_token=TOKEN,
                    expected_previous_digest=self.origin.pointer_digest(),
                    now=NOW,
                )
        self.state.revoke_approvals = original_revoke
        with self.assertRaises(ReleaseError) as ctx:
            self.publish(
                [entry], expected_previous_digest=self.origin.pointer_digest()
            )
        self.assertEqual(ctx.exception.code, "withdrawn_requires_fresh_approval")

    def test_private_shard_cannot_be_restored_and_withdrawal_keeps_new_sha(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-shard-privacy")
        shard = json.dumps(
            [{"repo": REPO, "head": A}], sort_keys=True, separators=(",", ":")
        ).encode()
        shard_digest = hashlib.sha256(shard).hexdigest()
        shard_path = f"v1/search/{shard_digest}.json"
        origin.put(shard_path, shard)
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry],
            shards=[{"path": shard_path, "digest": shard_digest}], now=NOW,
        )
        self.state.set_visibility(REPO, "private", observed_at="2026-12-17T11:00:00Z")
        first = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=origin.pointer_digest(),
            shards=[{"path": shard_path, "digest": shard_digest}], now=NOW,
        )
        self.assertEqual(first["objects"], [])
        second = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=origin.pointer_digest(),
            shards=[{"path": shard_path, "digest": shard_digest}], now=NOW,
        )
        pointer = json.loads(origin.pointer())
        manifest = verify_manifest(
            origin.get(pointer["manifest_path"]),
            origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(second["generation"], 3)
        self.assertEqual(manifest["shards"], [])
        # Withdrawing A must not remove a valid entry for B in the same repo.
        self.state.set_visibility(REPO, "public", observed_at="2026-12-17T11:05:00Z")
        self.state.record_observation(REPO, B, observed_at="2026-12-17T11:10:00Z")
        head_generation = self.state.repository(REPO)["head_generation"]
        entry_b = self.approve_entry(sha=B, head_generation=head_generation)
        shard_ab = json.dumps(
            [{"repo": REPO, "head": A}, {"repo": REPO, "head": B}],
            sort_keys=True, separators=(",", ":"),
        ).encode()
        digest_ab = hashlib.sha256(shard_ab).hexdigest()
        path_ab = f"v1/search/{digest_ab}.json"
        origin.put(path_ab, shard_ab)
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
            expected_previous_digest=origin.pointer_digest(),
            shards=[{"path": path_ab, "digest": digest_ab}], now=NOW,
        )
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove A", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=origin.pointer_digest(),
            now=NOW,
        )
        pointer = json.loads(origin.pointer())
        manifest = verify_manifest(
            origin.get(pointer["manifest_path"]),
            origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual([o["sha"] for o in manifest["objects"]], [B])
        self.assertEqual(len(manifest["shards"]), 1)
        kept = json.loads(origin.get(manifest["shards"][0]["path"]))
        self.assertIn({"repo": REPO, "head": B}, kept)

    def test_receipt_recovery_after_removal_and_withdrawal_ordering(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-recovery-removal")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        self.state.set_visibility(REPO, "private", observed_at="2026-12-17T11:00:00Z")
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[],
                expected_previous_digest=pointer1, now=NOW,
            )
        recovered = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(recovered["generation"], 2)
        self.assertEqual(recovered["objects"], [])
        # Withdrawal recovery finds the requested withdrawal even when sorted.
        self.state.set_visibility(REPO, "public", observed_at="2026-12-17T11:05:00Z")
        self.state.record_observation(REPO, A, observed_at="2026-12-17T11:06:00Z")
        head = self.state.repository(REPO)["head_generation"]
        entry_a = self.approve_entry(sha=A, head_generation=head)
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        origin2 = LocalOrigin(self.root / "origin-withdrawal-order")
        publish_release(
            self.state, origin2, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_a, entry_b], now=NOW,
        )
        publish_withdrawal(
            self.state, origin2, self.signer, self.verifier,
            repo=REPO2, sha=B, reason="remove other", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=origin2.pointer_digest(),
            now=NOW,
        )
        before_a = origin2.pointer_digest()
        real_put2 = origin2.put
        failed2 = {"done": False}

        def flaky_put2(path, data):
            if path.startswith("releases/3/") and not failed2["done"]:
                failed2["done"] = True
                raise OSError("receipt failed")
            return real_put2(path, data)

        origin2.put = flaky_put2
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin2, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove model", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=before_a, now=NOW,
            )
        recovered_w = publish_withdrawal(
            self.state, origin2, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove model", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=before_a, now=NOW,
        )
        self.assertEqual(recovered_w["generation"], 3)
        self.assertEqual(recovered_w["withdrawal"]["repo"], REPO)

    def test_withdrawal_retry_does_not_revoke_fresh_approval(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-fresh-retry")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        # Simulate a settled withdrawal and a fresh approval recorded after it.
        marker = json.loads(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        marker["settled_at"] = "2026-12-17T10:00:00Z"
        self.state.set_meta(
            f"withdrawal:{REPO}:{A}", json.dumps(marker, sort_keys=True)
        )
        fresh = self.approve_entry()
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        approved = self.state.conn.execute(
            "SELECT count(*) FROM approvals WHERE sha=? AND decision='approved'",
            (A,),
        ).fetchone()[0]
        self.assertGreaterEqual(approved, 2)
        self.assertEqual(
            json.loads(self.state.get_meta(f"withdrawal:{REPO}:{A}"))[
                "settled_at"
            ],
            "2026-12-17T10:00:00Z",
        )

    def test_interrupted_withdrawal_marker_blocks_carry_forward(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-marker-carry")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()

        def crash_pointer(data, expected):
            raise RuntimeError("crash before CAS")

        origin.atomic_pointer = crash_pointer
        with self.assertRaises(RuntimeError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="interrupted", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(origin.pointer_digest(), pointer1)
        # Simulate a hard crash after marker preparation (no cleanup handler).
        self.state.set_meta(
            f"withdrawal:{REPO}:{A}",
            json.dumps(
                {
                    "prepared_at": "2099-01-01T00:00:00Z",
                    "reason": "interrupted",
                    "manifest_digest": "e" * 64,
                },
                sort_keys=True,
            ),
        )
        origin.atomic_pointer = LocalOrigin(self.root / "origin-marker-carry").atomic_pointer
        carried = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(carried["objects"], [])

    def test_withdrawal_pointer_failure_has_no_event_and_sha_scoped_invalidation(self):
        entry_a = self.approve_entry()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        origin = LocalOrigin(self.root / "origin-scope")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_a, entry_b], now=NOW,
        )
        self.state.select_assessment(
            REPO, action="load", policy_family="builtin",
            attempt_id=entry_a["attempt_id"], spec="legacy", head_generation=1,
        )
        self.state.select_assessment(
            REPO2, action="load", policy_family="builtin",
            attempt_id=entry_b["attempt_id"], spec="legacy", head_generation=1,
        )
        before_events = self.state.conn.execute(
            "SELECT count(*) FROM events_outbox WHERE kind='withdrawal_published'"
        ).fetchone()[0]

        class FailingPointer(LocalOrigin):
            def atomic_pointer(self, data, expected_previous_digest):
                return False

        failing = FailingPointer(self.root / "origin-scope-fail")
        failing.put = origin.put
        failing.get = origin.get
        failing.exists = origin.exists
        failing.pointer = origin.pointer
        failing.pointer_digest = origin.pointer_digest
        failing.atomic_pointer = lambda data, expected: False
        with self.assertRaises(ReleaseError) as ctx:
            publish_withdrawal(
                self.state, failing, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=origin.pointer_digest(),
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "pointer_cas_failed")
        self.assertEqual(
            self.state.conn.execute(
                "SELECT count(*) FROM events_outbox WHERE kind='withdrawal_published'"
            ).fetchone()[0],
            before_events,
        )
        self.assertIsNone(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=origin.pointer_digest(),
            now=NOW,
        )
        a_row = self.state.current_assessment(REPO, action="load", policy_family="builtin")
        b_row = self.state.current_assessment(REPO2, action="load", policy_family="builtin")
        self.assertEqual(a_row["state"], "withdrawn")
        self.assertNotEqual(b_row["state"], "withdrawn")

    def test_private_shard_race_is_filtered_after_before_pointer(self):
        origin = LocalOrigin(self.root / "origin-shard-race")
        shard = json.dumps(
            [{"repo": REPO, "head": A}], sort_keys=True, separators=(",", ":")
        ).encode()
        digest = hashlib.sha256(shard).hexdigest()
        path = f"v1/search/{digest}.json"
        origin.put(path, shard)
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            shards=[{"path": path, "digest": digest}], now=NOW,
        )
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=origin.pointer_digest(),
            shards=[{"path": path, "digest": digest}],
            before_pointer=lambda: self.state.set_visibility(
                REPO, "private", observed_at="2026-12-17T11:00:00Z"
            ),
            now=NOW,
        )
        pointer = json.loads(origin.pointer())
        manifest = verify_manifest(
            origin.get(pointer["manifest_path"]),
            origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(manifest["shards"], [])

    def test_missing_safety_coverage_is_preserved(self):
        raw = raw_report()
        raw["decision"]["outcome"] = "REVIEW"
        raw["meta"]["outcome"] = "REVIEW"
        raw["decision"].pop("missing_checks", None)
        raw["meta"]["safety"] = {
            "decisions": {
                "load": {
                    "action": "load",
                    "outcome": "REVIEW",
                    "missing_checks": ["osv"],
                }
            }
        }
        check = disclosure.disclosure_check(json.dumps(raw).encode())
        public = json.loads(check["public_bytes"])
        self.assertEqual(public["coverage"]["missing_checks"], ["osv"])
        self.assertFalse(public["coverage"]["public_allow_eligible"])

    def test_withdrawal_manifest_not_recovered_as_normal_release(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-withdraw-recovery-split")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[],
                expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "stale_pointer")
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertIn("withdrawal", receipt)

    def test_withdrawal_event_only_after_receipt(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-withdraw-event")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        count = self.state.conn.execute(
            "SELECT count(*) FROM events_outbox WHERE kind='withdrawal_published'"
        ).fetchone()[0]
        self.assertEqual(count, 0)
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        rows = self.state.conn.execute(
            "SELECT count(*) FROM events_outbox WHERE kind='withdrawal_published'"
        ).fetchone()[0]
        self.assertEqual(rows, 1)
        # An uninterrupted withdrawal emits exactly one event too.
        origin2 = LocalOrigin(self.root / "origin-withdraw-event-2")
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        publish_release(
            self.state, origin2, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry2], now=NOW,
        )
        before = self.state.conn.execute(
            "SELECT count(*) FROM events_outbox WHERE kind='withdrawal_published'"
        ).fetchone()[0]
        publish_withdrawal(
            self.state, origin2, self.signer, self.verifier,
            repo=REPO2, sha=B, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=origin2.pointer_digest(),
            now=NOW,
        )
        after = self.state.conn.execute(
            "SELECT count(*) FROM events_outbox WHERE kind='withdrawal_published'"
        ).fetchone()[0]
        self.assertEqual(after, before + 1)

    def test_failed_withdrawal_cas_preserves_settled_marker(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-marker-preserve")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        key = f"withdrawal:{REPO}:{A}"
        saved_marker = self.state.get_meta(key)
        real_atomic = origin.atomic_pointer
        origin.atomic_pointer = lambda data, expected: False
        with self.assertRaises(ReleaseError) as ctx:
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="second", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=origin.pointer_digest(),
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "pointer_cas_failed")
        origin.atomic_pointer = real_atomic
        self.assertEqual(self.state.get_meta(key), saved_marker)
        self.approve_entry()
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        approved = self.state.conn.execute(
            "SELECT count(*) FROM approvals WHERE sha=? AND decision='approved'",
            (A,),
        ).fetchone()[0]
        self.assertGreaterEqual(approved, 2)

    def test_interrupted_withdrawal_unresolved_marker_blocks_fresh_carry(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-marker-fresh")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        origin.atomic_pointer = lambda data, expected: (_ for _ in ()).throw(
            RuntimeError("crash")
        )
        with self.assertRaises(RuntimeError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="interrupted", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        # Simulate a hard crash leaving the prepared marker behind.
        self.state.set_meta(
            f"withdrawal:{REPO}:{A}",
            json.dumps(
                {
                    "prepared_at": "2098-01-01T00:00:00Z",
                    "reason": "interrupted",
                    "manifest_digest": "e" * 64,
                },
                sort_keys=True,
            ),
        )
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE approvals SET reviewed_at=? WHERE sha=? AND decision='approved'",
                ("2099-01-01T00:00:00Z", A),
            )
        origin.atomic_pointer = LocalOrigin(self.root / "origin-marker-fresh").atomic_pointer
        carried = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(carried["objects"], [])

    def test_private_shard_race_during_final_shard_read(self):
        class FlipOnShardGet(LocalOrigin):
            def __init__(self, root):
                super().__init__(root)
                self.flip = False
                self.shard_gets = 0

            def get(self, path):
                if path.startswith("v1/search/") and self.flip:
                    self.shard_gets += 1
                    if self.shard_gets == 2:
                        self.state.set_visibility(
                            REPO, "private", observed_at="2026-12-17T11:00:00Z"
                        )
                return super().get(path)

        origin = FlipOnShardGet(self.root / "origin-shard-flip")
        origin.state = self.state
        shard = json.dumps(
            [{"repo": REPO, "head": A}], sort_keys=True, separators=(",", ":")
        ).encode()
        digest = hashlib.sha256(shard).hexdigest()
        path = f"v1/search/{digest}.json"
        origin.put(path, shard)
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            shards=[{"path": path, "digest": digest}], now=NOW,
        )
        origin.flip = True
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=origin.pointer_digest(),
            shards=[{"path": path, "digest": digest}], now=NOW,
        )
        pointer = json.loads(origin.pointer())
        manifest = verify_manifest(
            origin.get(pointer["manifest_path"]),
            origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(manifest["shards"], [])
        self.assertEqual(manifest["objects"], [])

    def test_unsafe_or_missing_safety_coverage_is_rejected_or_preserved(self):
        raw = raw_report()
        raw["decision"]["outcome"] = "REVIEW"
        raw["meta"]["outcome"] = "REVIEW"
        raw["decision"].pop("missing_checks", None)
        raw["meta"]["safety"] = {
            "decisions": {
                "load": {
                    "action": "load",
                    "outcome": "REVIEW",
                    "missing_checks": ["/srv/private/key", "owner@example.org"],
                }
            }
        }
        with self.assertRaisesRegex(ValueError, "unsafe coverage metadata"):
            disclosure.disclosure_check(json.dumps(raw).encode())
        raw2 = raw_report()
        raw2["decision"]["outcome"] = "ALLOW"
        raw2["meta"]["outcome"] = "ALLOW"
        raw2["meta"]["safety"] = {
            "decisions": {
                "load": {
                    "action": "load",
                    "outcome": "ALLOW",
                    "required_checks": ["osv"],
                }
            }
        }
        check = disclosure.disclosure_check(json.dumps(raw2).encode())
        public = json.loads(check["public_bytes"])
        self.assertIn("osv", public["coverage"]["required_checks"])
        self.assertIn("osv", public["coverage"]["required_missing"])
        self.assertFalse(public["coverage"]["public_allow_eligible"])

    def test_missing_withdrawal_marker_blocks_resurrection(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-marker-missing")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        with self.state.conn:
            self.state.conn.execute(
                "UPDATE approvals SET reviewed_at=? WHERE decision='approved'",
                ("2026-12-17T10:06:00Z",),
            )
        original_revoke = self.state.revoke_approvals
        with mock.patch.object(
            self.state, "_revoke_approvals_locked", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="interrupted",
                    authority=AUTHORITY, fencing_token=TOKEN,
                    expected_previous_digest=origin.pointer_digest(), now=NOW,
                )
        self.state.revoke_approvals = original_revoke
        self.state.delete_meta(f"withdrawal:{REPO}:{A}")
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry],
                expected_previous_digest=origin.pointer_digest(), now=NOW,
            )
        self.assertEqual(ctx.exception.code, "withdrawn_requires_fresh_approval")

    def test_losing_withdrawal_cas_preserves_concurrent_winner_marker(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-marker-winner")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        key = f"withdrawal:{REPO}:{A}"
        real_cas = self.state.compare_and_set_meta
        interleaved = {"done": False}

        def interleave(k, expected, value):
            if k == key and not interleaved["done"]:
                interleaved["done"] = True
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="winner", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=pointer1,
                    now=NOW + 10,
                )
            return real_cas(k, expected, value)

        self.state.compare_and_set_meta = interleave
        with self.assertRaises(ReleaseError) as ctx:
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="loser", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        self.state.compare_and_set_meta = real_cas
        self.assertEqual(ctx.exception.code, "pointer_cas_failed")
        marker = json.loads(self.state.get_meta(key))
        self.assertIn("settled_at", marker)
        pointer = json.loads(origin.pointer())
        self.assertEqual(marker["manifest_digest"], pointer["manifest_digest"])
        self.assertEqual(pointer["generation"], 2)

    def test_withdrawal_receipt_recovered_after_later_generation(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-withdraw-later")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        origin.put = real_put
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=origin.pointer_digest(), now=NOW,
        )
        pointer = json.loads(origin.pointer())
        self.assertEqual(pointer["generation"], 3)
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        self.assertIn("withdrawal", receipt)
        self.assertTrue(
            origin.exists(f"releases/2/{receipt['manifest_digest']}.json")
        )
        events = self.state.conn.execute(
            "SELECT count(*) FROM events_outbox WHERE kind='withdrawal_published'"
        ).fetchone()[0]
        self.assertEqual(events, 1)

    def test_malformed_and_unsafe_coverage_rejected(self):
        for mutate in (
            lambda d: (
                d["decision"].update(required_checks=None),
                d["meta"].update(
                    safety={
                        "decisions": {
                            "load": {
                                "action": "load",
                                "outcome": "ALLOW",
                                "required_checks": ["agent"],
                            }
                        }
                    }
                ),
            ),
            lambda d: d["decision"].update(missing_checks="osv"),
            lambda d: d["meta"].update(
                required_checks=["/srv/private/key", "owner@example.org"]
            ),
        ):
            raw = raw_report()
            mutate(raw)
            with self.assertRaisesRegex(ValueError, "unsafe coverage metadata"):
                disclosure.disclosure_check(json.dumps(raw).encode())

    def test_stale_marker_does_not_allow_republish_after_latest_withdrawal(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-stale-marker")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="first", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        key = f"withdrawal:{REPO}:{A}"
        saved_first = json.loads(self.state.get_meta(key))
        saved_first["prepared_at"] = "2026-12-17T09:59:00Z"
        saved_first["settled_at"] = "2026-12-17T10:00:00Z"
        self.state.set_meta(key, json.dumps(saved_first, sort_keys=True))
        fresh = self.approve_entry()
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[fresh],
            expected_previous_digest=origin.pointer_digest(), now=NOW,
        )
        original_revoke = self.state.revoke_approvals
        with mock.patch.object(
            self.state, "_revoke_approvals_locked", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="second", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=origin.pointer_digest(),
                    now=NOW,
                )
        self.state.revoke_approvals = original_revoke
        self.state.set_meta(key, json.dumps(saved_first, sort_keys=True))
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[fresh],
                expected_previous_digest=origin.pointer_digest(), now=NOW,
            )
        self.assertEqual(ctx.exception.code, "withdrawn_requires_fresh_approval")

    def test_losing_cas_after_stale_read_preserves_winner_marker(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-cas-stale-read")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_cas = self.state.compare_and_set_meta
        interleaved = {"done": False}
        key = f"withdrawal:{REPO}:{A}"

        def interleave(k, expected, value):
            if k == key and not interleaved["done"]:
                interleaved["done"] = True
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="winner", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=pointer1,
                    now=NOW + 10,
                )
            return real_cas(k, expected, value)

        self.state.compare_and_set_meta = interleave
        with self.assertRaises(ReleaseError) as ctx:
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="loser", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        self.state.compare_and_set_meta = real_cas
        self.assertEqual(ctx.exception.code, "pointer_cas_failed")
        marker = json.loads(self.state.get_meta(key))
        self.assertEqual(marker["reason"], "winner")
        self.assertIn("settled_at", marker)

    def test_older_withdrawal_recovery_preserves_newer_marker(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-older-recovery")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="first", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        origin.put = real_put
        pointer2 = origin.pointer_digest()
        original_revoke = self.state.revoke_approvals
        with mock.patch.object(
            self.state, "_revoke_approvals_locked", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="second", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=pointer2, now=NOW,
                )
        self.state.revoke_approvals = original_revoke
        key = f"withdrawal:{REPO}:{A}"
        second_manifest = json.loads(self.state.get_meta(key))["manifest_digest"]
        first_receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="first", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(first_receipt["generation"], 2)
        marker = json.loads(self.state.get_meta(key))
        self.assertEqual(marker["manifest_digest"], second_manifest)
        self.assertNotIn("settled_at", marker)
        second_receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="second", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer2, now=NOW,
        )
        self.assertEqual(second_receipt["generation"], 3)
        marker = json.loads(self.state.get_meta(key))
        self.assertEqual(marker["manifest_digest"], second_manifest)
        self.assertIn("settled_at", marker)

    def test_malformed_safety_coverage_and_unsafe_tool_names_rejected(self):
        for field in ("required_checks", "missing_checks"):
            raw = raw_report()
            raw["decision"]["outcome"] = "ALLOW"
            raw["meta"]["outcome"] = "ALLOW"
            raw["meta"]["safety"] = {
                "decisions": {
                    "load": {
                        "action": "load",
                        "outcome": "ALLOW",
                        field: None,
                    }
                }
            }
            with self.assertRaisesRegex(ValueError, "conflicting safety decision"):
                disclosure.disclosure_check(json.dumps(raw).encode())
        raw = raw_report()
        raw["meta"]["tools"] = {
            "/srv/private/key": {"ok": True},
            "owner@example.org": {"ok": True},
        }
        with self.assertRaisesRegex(ValueError, "unsafe coverage metadata"):
            disclosure.disclosure_check(json.dumps(raw).encode())

    def test_withdrawal_after_cas_does_not_overwrite_newer_marker(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-withdraw-race")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_atomic = origin.atomic_pointer
        key = f"withdrawal:{REPO}:{A}"
        interleaved = {"done": False}

        def interleave(data, expected):
            result = real_atomic(data, expected)
            if result and not interleaved["done"]:
                interleaved["done"] = True
                newer = {
                    "prepared_at": "2026-12-17T10:06:00Z",
                    "settled_at": "2026-12-17T10:06:00Z",
                    "reason": "second",
                    "manifest_digest": "f" * 64,
                }
                self.state.set_meta(key, json.dumps(newer, sort_keys=True))
            return result

        origin.atomic_pointer = interleave
        first = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="first", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(first["generation"], 2)
        marker = json.loads(self.state.get_meta(key))
        self.assertEqual(marker["manifest_digest"], "f" * 64)
        self.assertEqual(marker["reason"], "second")
        approvals = self.state.conn.execute(
            "SELECT decision FROM approvals WHERE sha=? ORDER BY id", (A,)
        ).fetchall()
        self.assertEqual(approvals[-1]["decision"], "approved")

    def test_recovery_revokes_before_settling_marker(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-revoke-order")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        original_revoke = self.state.revoke_approvals
        with mock.patch.object(
            self.state, "_revoke_approvals_locked", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
                )
        key = f"withdrawal:{REPO}:{A}"
        self.assertNotIn("settled_at", json.loads(self.state.get_meta(key)))
        with mock.patch.object(
            self.state, "_revoke_approvals_locked", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
                )
        self.assertNotIn("settled_at", json.loads(self.state.get_meta(key)))
        self.state.revoke_approvals = original_revoke
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        self.assertIn("settled_at", json.loads(self.state.get_meta(key)))
        approvals = self.state.conn.execute(
            "SELECT decision FROM approvals WHERE sha=? ORDER BY id", (A,)
        ).fetchall()
        self.assertEqual(approvals[-1]["decision"], "revoked")

    def test_withdrawal_lineage_walk_beyond_128_manifests(self):
        from rb_service.release import _find_latest_withdrawal_manifest

        origin = LocalOrigin(self.root / "origin-lineage")
        parent = "0" * 64
        oldest_doc = {
            "generation": 1,
            "parent_digest": parent,
            "withdrawals": [
                {
                    "repo": REPO,
                    "sha": A,
                    "reason": "old",
                    "withdrawn_at": TS,
                    "reference_digest": parent,
                }
            ],
        }
        manifest_bytes = json.dumps(oldest_doc, sort_keys=True).encode()
        digest = hashlib.sha256(manifest_bytes).hexdigest()
        oldest_digest = digest
        path, _ = _manifest_paths(digest) if "_manifest_paths" in globals() else (
            f"manifests/{digest}.json", ""
        )
        origin.put(path, manifest_bytes)
        latest_doc = oldest_doc
        for generation in range(2, 132):
            doc = {"generation": generation, "parent_digest": digest}
            manifest_bytes = json.dumps(doc, sort_keys=True).encode()
            digest = hashlib.sha256(manifest_bytes).hexdigest()
            path = f"manifests/{digest}.json"
            origin.put(path, manifest_bytes)
            latest_doc = doc
        found = _find_latest_withdrawal_manifest(
            origin, latest_doc, digest, REPO, A
        )
        self.assertEqual(found, oldest_digest)

    def test_ordinary_receipt_recovery_survives_later_revocation(self):
        entry_a = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-receipt-revoked-carry")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_a], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                expected_previous_digest=pointer1, now=NOW,
            )
        origin.put = real_put
        self.state.revoke_approvals(REPO, A, "test")
        receipt = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        self.assertTrue(
            origin.exists(f"releases/2/{receipt['manifest_digest']}.json")
        )

    def test_secret_shaped_tool_name_rejected(self):
        for tool_name in (
            "hf_" + "a" * 25,
            "github_pat_" + "A" * 22 + "_" + "B" * 59,
        ):
            raw = raw_report()
            raw["meta"]["tools"] = {tool_name: {"ok": False}}
            with self.assertRaisesRegex(ValueError, "unsafe coverage metadata"):
                disclosure.disclosure_check(json.dumps(raw).encode())

    def test_prepared_marker_blocks_competing_withdrawal(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-marker-lock")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        key = f"withdrawal:{REPO}:{A}"
        other = json.dumps(
            {
                "prepared_at": "2026-12-17T10:06:00Z",
                "reason": "other",
                "manifest_digest": "e" * 64,
            },
            sort_keys=True,
        )
        self.state.set_meta(key, other)
        with self.assertRaises(ReleaseError) as ctx:
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="competing", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "pointer_cas_failed")
        self.assertEqual(origin.pointer_digest(), pointer1)
        self.assertEqual(self.state.get_meta(key), other)

    def test_carried_object_requires_matching_withdrawal_marker_digest(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-carried-digest")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="first", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        key = f"withdrawal:{REPO}:{A}"
        marker = json.loads(self.state.get_meta(key))
        marker["prepared_at"] = "2026-12-17T09:59:00Z"
        marker["settled_at"] = "2026-12-17T10:00:00Z"
        self.state.set_meta(key, json.dumps(marker, sort_keys=True))
        fresh = self.approve_entry()
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[fresh],
            expected_previous_digest=origin.pointer_digest(), now=NOW,
        )
        marker = json.loads(self.state.get_meta(key))
        marker.pop("manifest_digest", None)
        self.state.set_meta(key, json.dumps(marker, sort_keys=True))
        carried = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=origin.pointer_digest(), now=NOW,
        )
        self.assertEqual(carried["objects"], [])

    def test_ordinary_receipt_recovery_rejects_replacement_evidence(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-recovery-replacement")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        self.state.revoke_approvals(REPO, A, "replace")
        changed = raw_report(
            findings=[{"rule": "changed", "severity": "low", "message": "different"}]
        )
        entry2 = self.approve_entry(raw_bytes=json.dumps(changed).encode())
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry2],
            expected_previous_digest=pointer1, now=NOW,
        )
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[],
                expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "stale_pointer")

    def test_receipt_recovery_uses_loaded_pointer_digest(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-pointer-race")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/2/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                expected_previous_digest=pointer1, now=NOW,
            )
        origin.put = real_put
        pointer2 = origin.pointer_digest()
        pointer2_doc = json.loads(origin.pointer())
        manifest2_path = pointer2_doc["manifest_path"]
        real_get = origin.get
        advanced = {"done": False}

        def get_and_advance(path):
            data = real_get(path)
            if path == manifest2_path and not advanced["done"]:
                advanced["done"] = True
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[],
                    expected_previous_digest=pointer2, now=NOW,
                )
            return data

        origin.get = get_and_advance
        receipt = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        self.assertEqual(receipt["pointer_digest"], pointer2)
        self.assertNotEqual(origin.pointer_digest(), pointer2)

    def test_release_and_withdrawal_pointer_race_is_serialized(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-pointer-race-lock")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        release_started = threading.Event()
        allow_release = threading.Event()
        first_replace = {"done": False}
        real_replace = os.replace

        def delayed_replace(src, dst):
            if Path(dst).name == "manifest.json" and not first_replace["done"]:
                first_replace["done"] = True
                release_started.set()
                allow_release.wait(5)
            return real_replace(src, dst)

        results = {}

        def run_release():
            try:
                results["release"] = publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                    expected_previous_digest=pointer1, now=NOW,
                )
            except Exception as exc:
                results["release_error"] = exc

        def run_withdrawal():
            try:
                results["withdrawal"] = publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
                )
            except Exception as exc:
                results["withdrawal_error"] = exc

        with mock.patch("rb_service.origin.os.replace", side_effect=delayed_replace):
            t1 = threading.Thread(target=run_release)
            t1.start()
            self.assertTrue(release_started.wait(5))
            t2 = threading.Thread(target=run_withdrawal)
            t2.start()
            time.sleep(0.3)
            allow_release.set()
            t1.join(10)
            t2.join(10)
        self.assertIn("release", results)
        self.assertEqual(results["release"]["generation"], 2)
        self.assertIsInstance(results.get("withdrawal_error"), ReleaseError)
        pointer = json.loads(origin.pointer())
        manifest = verify_manifest(
            origin.get(pointer["manifest_path"]),
            origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(pointer["generation"], 2)
        self.assertEqual(sorted(o["repo"] for o in manifest["objects"]), [REPO, REPO2])
        self.assertEqual(manifest["withdrawals"], [])

    def test_pre_cas_oserror_allows_withdrawal_retry(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-pre-cas-error")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_atomic = origin.atomic_pointer
        failed = {"done": False}

        def fail_once(data, expected):
            if not failed["done"]:
                failed["done"] = True
                raise OSError("disk error before CAS")
            return real_atomic(data, expected)

        origin.atomic_pointer = fail_once
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        self.assertIsNone(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        marker = json.loads(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        self.assertIn("settled_at", marker)

    def test_carried_object_fails_closed_on_missing_withdrawal_ancestor(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-missing-ancestor")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="first", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        key = f"withdrawal:{REPO}:{A}"
        marker = json.loads(self.state.get_meta(key))
        marker["prepared_at"] = "2026-12-17T09:59:00Z"
        marker["settled_at"] = "2026-12-17T10:00:00Z"
        self.state.set_meta(key, json.dumps(marker, sort_keys=True))
        fresh = self.approve_entry()
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[fresh],
            expected_previous_digest=origin.pointer_digest(), now=NOW,
        )
        self.state.delete_meta(key)
        withdrawal_pointer = None
        # Remove the withdrawal ancestor manifest (generation 2).
        for path in (origin.root / "manifests").glob("*.json"):
            if not path.name.endswith(".sigstore.json"):
                doc = json.loads(path.read_bytes())
                if doc.get("generation") == 2 and doc.get("withdrawals"):
                    withdrawal_pointer = path
                    break
        self.assertIsNotNone(withdrawal_pointer)
        withdrawal_pointer.unlink()
        carried = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[],
            expected_previous_digest=origin.pointer_digest(), now=NOW,
        )
        self.assertEqual(carried["objects"], [])

    def test_ordinary_recovery_rejects_changed_approval_bindings(self):
        raw = json.dumps(raw_report()).encode()
        entry = self.approve_entry(raw_bytes=raw)
        origin = LocalOrigin(self.root / "origin-recovery-bindings")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        self.state.record_observation(REPO, B, observed_at=TS)
        self.state.record_observation(REPO, A, observed_at="2026-12-17T10:01:00Z")
        generation = self.state.repository(REPO)["head_generation"]
        fresh = self.approve_entry(raw_bytes=raw, head_generation=generation)
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[fresh],
            expected_previous_digest=pointer1, now=NOW,
        )
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[],
                expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "stale_pointer")
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry],
                expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "stale_pointer")

    def test_post_cas_exception_completes_withdrawal(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-post-cas-error")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="first", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        key = f"withdrawal:{REPO}:{A}"
        marker = json.loads(self.state.get_meta(key))
        marker["prepared_at"] = "2026-12-17T09:59:00Z"
        marker["settled_at"] = "2026-12-17T10:00:00Z"
        self.state.set_meta(key, json.dumps(marker, sort_keys=True))
        fresh = self.approve_entry()
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[fresh],
            expected_previous_digest=origin.pointer_digest(), now=NOW,
        )
        before_second = origin.pointer_digest()
        real_atomic = origin.atomic_pointer
        failed = {"done": False}

        real_pointer = origin.pointer
        pointer_failures = {"n": 0}

        def bad_pointer():
            if pointer_failures["n"] < 3:
                pointer_failures["n"] += 1
                raise OSError("transient pointer read failure")
            origin.pointer = real_pointer
            return real_pointer()

        def replace_then_raise(data, expected):
            result = real_atomic(data, expected)
            if result and not failed["done"]:
                failed["done"] = True
                origin.pointer = bad_pointer
                raise OSError("unlock failed after replace")
            return result

        origin.atomic_pointer = replace_then_raise
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="second", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=before_second, now=NOW,
        )
        self.assertEqual(receipt["generation"], 4)
        marker = json.loads(self.state.get_meta(key))
        self.assertEqual(marker["manifest_digest"], receipt["manifest_digest"])
        self.assertEqual(marker["reason"], "second")
        self.assertIn("settled_at", marker)
        approvals = self.state.conn.execute(
            "SELECT decision FROM approvals WHERE sha=? ORDER BY id", (A,)
        ).fetchall()
        self.assertEqual(approvals[-1]["decision"], "revoked")
        retry = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="second", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=before_second, now=NOW,
        )
        self.assertEqual(retry["generation"], 4)
        self.assertEqual(json.loads(self.state.get_meta(key))["manifest_digest"], receipt["manifest_digest"])

    def test_ordinary_recovery_fails_closed_when_parent_disappears(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-parent-gone")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        pointer1_doc = json.loads(origin.pointer())
        parent_manifest_path = pointer1_doc["manifest_path"]
        self.state.revoke_approvals(REPO, A, "replace")
        changed = raw_report(
            findings=[{"rule": "changed", "severity": "low", "message": "different"}]
        )
        entry2 = self.approve_entry(raw_bytes=json.dumps(changed).encode())
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry2],
            expected_previous_digest=pointer1, now=NOW,
        )
        real_get = origin.get
        deleted = {"done": False}

        def get_then_delete(path):
            data = real_get(path)
            if path == parent_manifest_path and not deleted["done"]:
                deleted["done"] = True
                (origin.root / parent_manifest_path).unlink()
            return data

        origin.get = get_then_delete
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[],
                expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "stale_pointer")

    def test_private_object_change_during_second_sanitize_rebuilds_manifest(self):
        entry_a = self.approve_entry()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        origin = LocalOrigin(self.root / "origin-private-second-sanitize")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_a, entry_b],
            now=NOW,
        )
        pointer1 = origin.pointer_digest()
        original_sanitize = release._sanitize_shards
        calls = []

        def hook(*args):
            calls.append(1)
            if len(calls) == 2:
                self.state.set_visibility(
                    REPO, "private", observed_at="2026-12-17T11:00:00Z"
                )
            return original_sanitize(*args)

        with mock.patch.object(release, "_sanitize_shards", hook):
            receipt = publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[],
                expected_previous_digest=pointer1, now=NOW,
            )
        pointer = json.loads(origin.pointer())
        manifest = verify_manifest(
            origin.get(pointer["manifest_path"]),
            origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual([o["repo"] for o in receipt["objects"]], [REPO2])
        self.assertEqual([o["repo"] for o in manifest["objects"]], [REPO2])

    def test_identical_retry_normalizes_head_generation_and_rejects_binding_changes(self):
        entry = self.approve_entry()
        entry["head_generation"] = "1"
        origin = LocalOrigin(self.root / "origin-retry-bindings")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        retry = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        self.assertEqual(retry["generation"], 1)
        for field, value in (
            ("attempt_id", 999),
            ("scope", "different"),
            ("coverage", "different"),
            ("raw_digest", "0" * 64),
            ("disclosure_digest", "0" * 64),
        ):
            changed = dict(entry)
            changed[field] = value
            with self.assertRaises(ReleaseError) as ctx:
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[changed],
                    now=NOW,
                )
            self.assertEqual(ctx.exception.code, "stale_pointer")

    def test_pre_cas_error_with_pointer_read_failure_restores_marker(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-read-failure")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_atomic = origin.atomic_pointer
        real_pointer = origin.pointer

        def bad_pointer():
            origin.pointer = real_pointer
            raise OSError("transient pointer read failure")

        def fail_atomic(data, expected):
            origin.pointer = bad_pointer
            raise OSError("pre-cas failure")

        origin.atomic_pointer = fail_atomic
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(origin.pointer_digest(), pointer1)
        self.assertIsNone(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        origin.atomic_pointer = real_atomic
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)

    def test_recovery_rejects_newer_attempt_with_identical_bytes(self):
        raw = json.dumps(raw_report()).encode()
        entry1 = self.approve_entry(raw_bytes=raw)
        origin = LocalOrigin(self.root / "origin-attempt-identity")
        real_put = origin.put
        failed = {"done": False}

        def flaky_put(path, data):
            if path.startswith("releases/1/") and not failed["done"]:
                failed["done"] = True
                raise OSError("receipt failed")
            return real_put(path, data)

        origin.put = flaky_put
        with self.assertRaises(OSError):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry1], now=NOW,
            )
        origin.put = real_put
        entry2 = self.approve_entry(raw_bytes=raw)
        for entry in (entry1, entry2):
            with self.assertRaises(ReleaseError) as ctx:
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
                )
            self.assertEqual(ctx.exception.code, "stale_pointer")

    def test_superseding_approval_during_second_sanitize_rejects_publication(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-supersede-sanitize")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        original_sanitize = release._sanitize_shards
        calls = []

        def hook(*args):
            calls.append(1)
            if len(calls) == 2:
                self.approve_entry(repo=REPO2, sha=B)
            return original_sanitize(*args)

        with mock.patch.object(release, "_sanitize_shards", hook):
            with self.assertRaises(ReleaseError) as ctx:
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                    expected_previous_digest=pointer1, now=NOW,
                )
        self.assertEqual(ctx.exception.code, "missing_or_stale_approval")
        self.assertEqual(origin.pointer_digest(), pointer1)

    def test_carried_object_requires_current_attempt_identity(self):
        raw = json.dumps(raw_report()).encode()
        entry1 = self.approve_entry(raw_bytes=raw)
        origin = LocalOrigin(self.root / "origin-carried-attempt")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry1], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        self.approve_entry(raw_bytes=raw)
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        receipt = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual([o["repo"] for o in receipt["objects"]], [REPO2])

    def test_superseding_approval_during_final_object_verification_rejects(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-supersede-verify")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        original_valid = release._object_origin_valid
        calls = []

        def hook(*args):
            calls.append(1)
            if len(calls) == 4:
                self.approve_entry(repo=REPO2, sha=B)
            return original_valid(*args)

        with mock.patch.object(release, "_object_origin_valid", hook):
            with self.assertRaises(ReleaseError) as ctx:
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                    expected_previous_digest=pointer1, now=NOW,
                )
        self.assertEqual(ctx.exception.code, "missing_or_stale_approval")
        self.assertEqual(origin.pointer_digest(), pointer1)

    def test_post_cas_all_read_failures_preserve_marker_for_recovery(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-all-read-fail")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_atomic = origin.atomic_pointer
        saved_read_bytes = Path.read_bytes
        patched = {"done": False}

        def fail_read(self):
            raise OSError("all pointer reads fail")

        def replace_then_break_reads(data, expected):
            result = real_atomic(data, expected)
            if result and not patched["done"]:
                patched["done"] = True
                Path.read_bytes = fail_read
                raise OSError("indeterminate post-cas failure")
            return result

        origin.atomic_pointer = replace_then_break_reads
        try:
            with self.assertRaises(OSError):
                publish_withdrawal(
                    self.state, origin, self.signer, self.verifier,
                    repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                    fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
                )
        finally:
            Path.read_bytes = saved_read_bytes
        marker = json.loads(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        self.assertTrue(marker.get("cas_indeterminate"))
        self.assertNotIn("settled_at", marker)
        self.assertNotEqual(origin.pointer_digest(), pointer1)
        origin.atomic_pointer = real_atomic
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        marker = json.loads(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        self.assertEqual(marker["manifest_digest"], receipt["manifest_digest"])
        self.assertIn("settled_at", marker)
        approvals = self.state.conn.execute(
            "SELECT decision FROM approvals WHERE sha=? ORDER BY id", (A,)
        ).fetchall()
        self.assertEqual(approvals[-1]["decision"], "revoked")

    def test_legacy_carried_object_without_attempt_id_is_dropped(self):
        raw = json.dumps(raw_report()).encode()
        entry1 = self.approve_entry(raw_bytes=raw)
        origin = LocalOrigin(self.root / "origin-legacy-carry")
        original_build = release.build_manifest

        def legacy_manifest(**kwargs):
            kwargs["objects"] = [
                {k: v for k, v in obj.items() if k != "attempt_id"}
                for obj in kwargs["objects"]
            ]
            return original_build(**kwargs)

        with mock.patch.object(release, "build_manifest", legacy_manifest):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry1], now=NOW,
            )
        pointer1 = origin.pointer_digest()
        self.approve_entry(raw_bytes=raw)
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        receipt = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual([o["repo"] for o in receipt["objects"]], [REPO2])

    def test_cross_object_supersession_during_final_verification_rejects(self):
        entry_a = self.approve_entry()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        origin = LocalOrigin(self.root / "origin-cross-supersede")
        original_valid = release._object_origin_valid
        calls = []

        def hook(*args):
            calls.append(1)
            if len(calls) == 4:
                self.approve_entry()
            return original_valid(*args)

        with mock.patch.object(release, "_object_origin_valid", hook):
            with self.assertRaises(ReleaseError) as ctx:
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN,
                    entries=[entry_a, entry_b], now=NOW,
                )
        self.assertEqual(ctx.exception.code, "missing_or_stale_approval")
        self.assertIsNone(origin.pointer())

    def test_post_cas_superseded_by_release_preserves_marker_for_recovery(self):
        entry = self.approve_entry()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        origin = LocalOrigin(self.root / "origin-post-cas-superseded")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_atomic = origin.atomic_pointer
        failed = {"done": False}

        def replace_then_release_then_raise(data, expected):
            result = real_atomic(data, expected)
            if result and not failed["done"]:
                failed["done"] = True
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                    expected_previous_digest=origin.pointer_digest(), now=NOW,
                )
                raise OSError("post-cas failure after unrelated generation")
            return result

        origin.atomic_pointer = replace_then_release_then_raise
        with self.assertRaises(OSError):
            publish_withdrawal(
                self.state, origin, self.signer, self.verifier,
                repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
                fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
            )
        marker = json.loads(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        self.assertTrue(marker.get("cas_indeterminate"))
        self.assertEqual(json.loads(origin.pointer())["generation"], 3)
        origin.atomic_pointer = real_atomic
        receipt = publish_withdrawal(
            self.state, origin, self.signer, self.verifier,
            repo=REPO, sha=A, reason="remove", authority=AUTHORITY,
            fencing_token=TOKEN, expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual(receipt["generation"], 2)
        marker = json.loads(self.state.get_meta(f"withdrawal:{REPO}:{A}"))
        self.assertEqual(marker["manifest_digest"], receipt["manifest_digest"])
        self.assertIn("settled_at", marker)
        approvals = self.state.conn.execute(
            "SELECT decision FROM approvals WHERE sha=? ORDER BY id", (A,)
        ).fetchall()
        self.assertEqual(approvals[-1]["decision"], "revoked")

    def test_submitted_object_origin_failure_aborts_publication(self):
        entry = self.approve_entry()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        origin = LocalOrigin(self.root / "origin-submitted-origin-failure")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        original_valid = release._object_origin_valid
        active = {"on": False, "calls": 0}

        def before_pointer():
            active["on"] = True

        def hook(*args):
            if active["on"]:
                active["calls"] += 1
                if active["calls"] == 7:
                    return False
            return original_valid(*args)

        with mock.patch.object(release, "_object_origin_valid", hook):
            with self.assertRaises(ReleaseError) as ctx:
                publish_release(
                    self.state, origin, self.signer, self.verifier,
                    authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                    expected_previous_digest=pointer1, before_pointer=before_pointer,
                    now=NOW,
                )
        self.assertEqual(ctx.exception.code, "destination_object_mismatch")
        self.assertEqual(origin.pointer_digest(), pointer1)

    def test_fractional_attempt_id_object_is_not_carried(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-fractional-attempt")
        original_build = release.build_manifest

        def fractional_manifest(**kwargs):
            kwargs["objects"] = [
                dict(obj, attempt_id=obj["attempt_id"] + 0.5)
                for obj in kwargs["objects"]
            ]
            return original_build(**kwargs)

        with mock.patch.object(release, "build_manifest", fractional_manifest):
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
            )
        pointer1 = origin.pointer_digest()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        receipt = publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
            expected_previous_digest=pointer1, now=NOW,
        )
        self.assertEqual([o["repo"] for o in receipt["objects"]], [REPO2])

    def test_submitted_report_read_failure_during_post_filter_aborts(self):
        entry = self.approve_entry()
        entry_b = self.approve_entry(repo=REPO2, sha=B)
        origin = LocalOrigin(self.root / "origin-report-read-failure")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        real_get = origin.get
        reads = []
        active = {"on": False}
        target_suffix = entry_b["disclosure_digest"] + ".json"

        def get_hook(path):
            if active["on"] and path.endswith(target_suffix):
                reads.append(path)
                if len(reads) == 3:
                    raise OSError("transient report read failure")
            return real_get(path)

        def before_pointer():
            active["on"] = True
            origin.get = get_hook

        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry_b],
                expected_previous_digest=pointer1, before_pointer=before_pointer,
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "destination_object_mismatch")
        self.assertEqual(origin.pointer_digest(), pointer1)

    def test_fractional_submitted_attempt_id_rejected(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-fractional-submitted")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        pointer1 = origin.pointer_digest()
        changed = dict(entry)
        changed["attempt_id"] = 1.5
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[changed],
                expected_previous_digest=pointer1, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "missing_approval_binding")
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[changed],
                now=NOW,
            )
        self.assertEqual(ctx.exception.code, "stale_pointer")

    def test_submitted_object_marker_during_final_read_aborts(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-marker-final-read")
        real_get = origin.get
        reads = []
        active = {"on": False}
        target_suffix = entry["disclosure_digest"] + ".json"

        def get_hook(path):
            if active["on"] and path.endswith(target_suffix):
                reads.append(path)
                if len(reads) == 4:
                    self.state.set_meta(
                        f"withdrawal:{REPO}:{A}",
                        json.dumps(
                            {
                                "prepared_at": "2026-12-17T11:00:00Z",
                                "reason": "inserted",
                                "manifest_digest": "c" * 64,
                            },
                            sort_keys=True,
                        ),
                    )
            return real_get(path)

        def before_pointer():
            active["on"] = True
            origin.get = get_hook

        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[entry],
                before_pointer=before_pointer, now=NOW,
            )
        self.assertEqual(ctx.exception.code, "missing_or_stale_approval")
        self.assertIsNone(origin.pointer())

    def test_fractional_submitted_head_generation_rejected(self):
        entry = self.approve_entry()
        origin = LocalOrigin(self.root / "origin-fractional-generation")
        changed = dict(entry)
        changed["head_generation"] = 1.5
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[changed], now=NOW,
            )
        self.assertEqual(ctx.exception.code, "missing_approval_binding")
        publish_release(
            self.state, origin, self.signer, self.verifier,
            authority=AUTHORITY, fencing_token=TOKEN, entries=[entry], now=NOW,
        )
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                self.state, origin, self.signer, self.verifier,
                authority=AUTHORITY, fencing_token=TOKEN, entries=[changed], now=NOW,
            )
        self.assertEqual(ctx.exception.code, "stale_pointer")

    def test_record_approval_rejects_fractional_bindings(self):
        entry = self.approve_entry()
        attempt = entry["attempt_id"]
        bindings = self.state.attempt_bindings(attempt)
        base = dict(
            attempt_id=attempt,
            repo=REPO,
            sha=A,
            raw_digest=bindings["raw_digest"],
            disclosure_digest=entry["disclosure_digest"],
            reviewer="reviewer",
            policy_revision="policy-1",
            decision="approved",
            action=bindings["action"],
            scope=bindings["scope"],
            coverage=bindings["coverage"],
            head_generation=1,
            spec_hash=bindings["spec_hash"],
            release_policy="release-1",
        )
        for field, value in (
            ("attempt_id", attempt + 0.5),
            ("head_generation", 1.5),
        ):
            kwargs = dict(base)
            kwargs[field] = value
            with self.assertRaises(ValueError):
                self.state.record_approval(**kwargs)
        with self.assertRaises(ValueError):
            self.state.attempt_bindings(attempt + 0.5)

    def test_select_assessment_rejects_fractional_bindings(self):
        entry = self.approve_entry()
        for attempt, generation in (
            (entry["attempt_id"] + 0.5, 1),
            (entry["attempt_id"], 1.5),
        ):
            self.assertFalse(
                self.state.select_assessment(
                    REPO,
                    action="load",
                    policy_family="builtin",
                    attempt_id=attempt,
                    spec=self.state.spec,
                    head_generation=generation,
                )
            )
        self.assertIsNone(
            self.state.current_assessment(
                REPO, action="load", policy_family="builtin"
            )
        )

    def test_operator_rollback_restores_verified_previous_pointer(self):
        entry = self.approve_entry()
        first = self.publish([entry])
        pointer1 = self.origin.pointer()
        entry2 = self.approve_entry(repo=REPO2, sha=B)
        second = self.publish(
            [entry2], expected_previous_digest=self.origin.pointer_digest()
        )
        self.assertEqual(second["generation"], 2)
        self.origin.rollback(pointer1)
        self.assertEqual(self.origin.pointer(), pointer1)
        pointer = json.loads(self.origin.pointer())
        manifest = verify_manifest(
            self.origin.get(pointer["manifest_path"]),
            self.origin.get(pointer["bundle_path"]),
            self.verifier,
            expected_authority=AUTHORITY,
            expected_fencing_token=TOKEN,
            now=NOW,
        )
        self.assertEqual(manifest["generation"], 1)
        self.assertEqual(manifest["objects"][0]["digest"], first["objects"][0]["digest"])

    def test_missing_or_stale_approval_rejected(self):
        entry = self.approve_entry()
        self.state.record_observation(REPO, B, observed_at="2026-12-17T11:00:00Z")
        with self.assertRaises(ReleaseError) as ctx:
            self.publish([entry])
        self.assertEqual(ctx.exception.code, "missing_or_stale_approval")
        self.assertIsNone(self.origin.pointer())


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)

    def report(self, repo=REPO, sha=A, mode="huggingface"):
        doc = raw_report(repo=repo, sha=sha)
        legacy_repo = archive.legacy(repo)
        doc["meta"].update(
            scanned_sha=sha,
            scanned_repo=legacy_repo,
            index={"mode": mode},
        )
        return doc

    def write_snapshot(self, folder, files):
        folder.mkdir(parents=True, exist_ok=True)
        for rel, data in files.items():
            path = folder / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def test_verification_cache_bindings_and_reconciliation(self):
        folder = self.root / "snapshot"
        root = self.root / "trust"
        root.write_bytes(b"fixture-root")
        rel = f"results/{REPO}@{A}.json"
        raw = json.dumps(self.report()).encode()
        self.write_snapshot(
            folder, {rel: raw, rel[:-5] + ".sigstore.json": b"bundle", "CNAME": b"example"}
        )
        vault = self.root / "vault"
        with mock.patch.object(archive, "verify") as verify, mock.patch.object(
            archive, "verifier_version", return_value="cosign-test"
        ):
            first = archive.ingest(folder, vault, root, jobs=1)
            self.assertEqual(first["quarantined"], 0)
            manifest = json.loads(
                (vault / "imports" / (first["manifest"] + ".json")).read_bytes()
            )
            self.assertEqual(manifest["accounting"]["unaccounted"], [])
            self.assertEqual(manifest["quarantine"], [])
            self.assertEqual(manifest["verifier_version"], "cosign-test")
            self.assertEqual(manifest["signer"], archive.SIGNER)
            self.assertEqual(manifest["issuer"], archive.ISSUER)
            second = archive.ingest(folder, vault, root, jobs=1)
            self.assertEqual(first, second)
            self.assertEqual(verify.call_count, 1)
            # Trust root change invalidates the cache binding.
            root.write_bytes(b"other-root")
            archive.ingest(folder, vault, root, jobs=1)
            self.assertEqual(verify.call_count, 2)

    def test_quarantine_reasons_case_ambiguity_orphan_binary_and_resume(self):
        folder = self.root / "snapshot"
        root = self.root / "trust"
        root.write_bytes(b"fixture-root")
        rel = f"results/{REPO}@{A}.json"
        raw = json.dumps(self.report()).encode()
        # Case conflict pair on a separate repository.
        other_raw = json.dumps(self.report(repo="owner/other", sha=A)).encode()
        case_a = f"results/owner/other@{A}.json"
        case_b = f"results/Owner/Other@{A}.json"
        # Ambiguous legacy alias: Hugging Face and GitHub share legacy owner/model.
        hf_rel = f"results/owner/model@{A}.json"
        gh_rel = f"results/owner/model@{B}.json"
        gh_report = json.dumps(
            self.report(repo="owner@github.com/model", sha=B, mode="github")
        ).encode()
        orphan = "results/orphan/model.sigstore.json"
        binary = f"results/binary/model@{B}.json"
        self.write_snapshot(
            folder,
            {
                hf_rel: raw,
                hf_rel[:-5] + ".sigstore.json": b"b",
                case_a: other_raw,
                case_a[:-5] + ".sigstore.json": b"b",
                case_b: other_raw,
                case_b[:-5] + ".sigstore.json": b"b",
                gh_rel: gh_report,
                gh_rel[:-5] + ".sigstore.json": b"b",
                orphan: b"orphan",
                binary: b"\x89PNG\r\n\x1a\n" + b"\x00" * 10,
                binary[:-5] + ".sigstore.json": b"b",
            },
        )
        vault = self.root / "vault"
        with mock.patch.object(archive, "verify"), mock.patch.object(
            archive, "verifier_version", return_value="cosign-test"
        ):
            result = archive.ingest(folder, vault, root, jobs=1)
        manifest = json.loads(
            (vault / "imports" / (result["manifest"] + ".json")).read_bytes()
        )
        reasons = {
            q["path"]: q["reasons"] for q in manifest["quarantine"]
        }
        self.assertIn("case_conflict", reasons[case_a])
        self.assertIn("case_conflict", reasons[case_b])
        self.assertIn("ambiguous_identity", reasons[hf_rel])
        self.assertIn("ambiguous_identity", reasons[gh_rel])
        self.assertIn("orphan_bundle", reasons[orphan])
        self.assertIn("unexpected_binary", reasons[binary])
        self.assertEqual(manifest["accounting"]["unaccounted"], [])
        # Interrupted verification does not pollute the cache; retry succeeds.
        folder2 = self.root / "snapshot2"
        rel2 = f"results/{REPO}@{A}.json"
        self.write_snapshot(
            folder2, {rel2: raw, rel2[:-5] + ".sigstore.json": b"bundle"}
        )
        vault2 = self.root / "vault2"
        with mock.patch.object(archive, "verify", side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):
                archive.ingest(folder2, vault2, root, jobs=1)
        with mock.patch.object(archive, "verify") as verify:
            resumed = archive.ingest(folder2, vault2, root, jobs=1)
            self.assertEqual(resumed["quarantined"], 0)
            self.assertEqual(verify.call_count, 1)


if __name__ == "__main__":
    unittest.main()
