"""Synthetic tests for mandatory historical preservation before Oracle cutover."""

import contextlib
import hashlib
import io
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
from ops import oracle_history
from ops import restore as restore_mod
from rb_service import preservation
from rb_service.db import State
from rb_service.observe import SCHEMA as OBSERVE_SCHEMA
from rb_service.publish import Publisher
from rb_service.sources import legacy, target
from rb_service.sqlcompat import connect_sqlite

REPO = "owner/model"
OTHER = "owner/other"
A = "a" * 40
B = "b" * 40
TS = "2026-12-20T12:00:00Z"
NOW = "2026-12-20T13:00:00Z"
LATER = "2026-12-20T14:00:00Z"


def raw_doc(repo=REPO, sha=A, marker="first"):
    return json.dumps(
        {
            "schema": "report",
            "schema_version": 2,
            "version": "9.9.9",
            "verdict": "YELLOW",
            "risk": "YELLOW",
            "action": "download",
            "decision": {
                "schema": "decision",
                "schema_version": 1,
                "risk": "YELLOW",
                "action": "download",
                "outcome": "REVIEW",
                "missing_checks": [],
            },
            "counts": {"medium": 1},
            "findings": [{"rule": "r", "severity": "medium", "title": marker}],
            "meta": {
                "target": target(repo),
                "commit": sha,
                "scanned_at": "2026-12-20T10:00:00Z",
                "complete": True,
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "pii_redacted": True,
                "tools": {"agent": {"ok": True}},
                "action": "download",
                "outcome": "REVIEW",
            },
        },
        sort_keys=True,
    ).encode()


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"},
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
    return proc.stdout.strip()


class HistoryFixture:
    def __init__(self, root: Path, *, broken_raw: bool = False, missing_raw: bool = False):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.data = root / "data"
        self.data.mkdir()
        (self.data / "raw").mkdir()
        (self.data / "site").mkdir()
        (self.data / "tools").mkdir()
        (self.data / "vault" / "objects").mkdir(parents=True)
        (self.data / "vault" / "imports").mkdir(parents=True)
        (self.data / "vault" / "quarantine").mkdir(parents=True)
        (self.data / "vault" / "notes").mkdir(parents=True)
        (self.data / "vault" / "notes" / "extra.txt").write_text("extra vault note\n")
        (self.data / "vault" / "notes" / ".env").write_text("SECRET=backup-excluded\n")
        (self.data / "vault" / "notes" / "signing-key.pem").write_text("PRIVATE\n")
        (self.data / "snapshots").mkdir()
        snapshot = sqlite3.connect(self.data / "snapshots" / "extra-snapshot.sqlite3")
        snapshot.execute("CREATE TABLE note(value TEXT)")
        snapshot.execute("INSERT INTO note VALUES('extra snapshot')")
        snapshot.commit()
        snapshot.close()
        self.observer = root / "observer"
        self.observer.mkdir()
        self.pilot = root / "pilot"
        (self.pilot / "results").mkdir(parents=True)
        self.legacy = root / "legacy"
        self.legacy.mkdir()
        self.backup_dest = root / "backups"
        self.backup_dest.mkdir()
        self.raw_bytes = raw_doc(REPO, A, "first")
        self.raw_digest = hashlib.sha256(self.raw_bytes).hexdigest()
        self.bundle_bytes = b"bundle-first"
        self.bundle_digest = hashlib.sha256(self.bundle_bytes).hexdigest()
        self.raw_path = self.data / "raw" / "results" / "owner" / "model" / A / "r1.json"
        self.raw_path.parent.mkdir(parents=True)
        self.raw_path.write_bytes(self.raw_bytes)
        self._state(broken_raw=broken_raw)
        if missing_raw:
            self.raw_path.unlink()
        self._publisher()
        self._archive_and_manifest()
        self._observer()
        self._pilot()
        self.legacy_commit = self._legacy_repo()
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "backup-key"}):
            made = backup_mod.backup(
                self.data,
                self.backup_dest,
                observer_dir=self.observer,
                source_commit="c" * 40,
                now=TS,
                reserve_gib=0,
                require_signature=True,
            )
        self.backup = Path(made["backup"])
        self.capacity = {
            "schema": "historical-capacity",
            "schema_version": 1,
            "observed_at": TS,
            "mysql": {
                "data_logs_capacity_gb": 50,
                "used_gb": 0,
                "log_overhead_ratio": 0.35,
            },
            "staging": {"free_gb": 1},
            "off_host_backup": {
                "free_gb": 1,
                "independent": True,
                "off_host": True,
                "encrypted": True,
                "restore_tested": True,
            },
        }
        self.freeze = {
            "schema": "historical-writer-freeze",
            "schema_version": 1,
            "frozen": True,
            "frozen_at": TS,
            "legacy_writer_stopped": True,
            "service_writer_stopped": True,
            "writer_id": "operator",
        }

    def _state(self, *, broken_raw: bool):
        state = State(self.data / "state.sqlite3")
        try:
            state.record_observation(REPO, A, observed_at="2026-12-20T10:00:00Z")
            state.register_spec(
                {
                    "image": "scanner@sha256:" + "a" * 64,
                    "platform": "linux/arm64",
                    "toolchain": "v1",
                    "ruleset": "r",
                    "profile": "balanced",
                    "policy": "builtin",
                    "selection": "repository",
                    "args": ["--consumer", "--action", "download"],
                }
            )
            digest = "f" * 64 if broken_raw else self.raw_digest
            meta = {
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "report_digest": digest,
                "action": "download",
                "outcome": "REVIEW",
                "tools": {"agent": {"ok": True}},
            }
            state.record_scan(
                repo=REPO,
                sha=A,
                scanned_at="2026-12-20T10:00:00Z",
                meta=meta,
                verdict="YELLOW",
                counts={"medium": 1},
                complete=True,
                tools_ok=True,
                report_path=f"results/owner/model/{A}/r1.json",
                started_at="2026-12-20T09:59:00Z",
                ended_at="2026-12-20T10:00:00Z",
                worker="worker-1",
                status="completed",
                exit_code=0,
                tool_inventory={"agent": {"ok": True}},
                missing_checks=[],
                bytes=len(self.raw_bytes),
                spec_json=json.dumps({"image": "i"}, sort_keys=True),
                raw_digest=digest,
                action="download",
                outcome="REVIEW",
            )
            # Repeated scan of one revision with identical report bytes.
            state.record_scan(
                repo=REPO,
                sha=A,
                scanned_at="2026-12-20T10:05:00Z",
                meta=meta,
                verdict="YELLOW",
                counts={"medium": 1},
                complete=True,
                tools_ok=True,
                report_path=f"results/owner/model/{A}/r1.json",
                status="completed",
                exit_code=0,
                tool_inventory={"agent": {"ok": True}},
                missing_checks=[],
                bytes=len(self.raw_bytes),
                spec_json=json.dumps({"image": "i"}, sort_keys=True),
                raw_digest=digest,
                action="download",
                outcome="REVIEW",
            )
            # Failed attempt without report bytes must remain queryable.
            state.record_scan(
                repo=REPO,
                sha=B,
                scanned_at="2026-12-20T10:10:00Z",
                meta={"ruleset": "r", "ruleset_version": "1", "profile": "balanced"},
                verdict="RED",
                counts={},
                complete=False,
                tools_ok=False,
                report_path="",
                status="failed",
                exit_code=2,
                missing_checks=["tool: osv"],
                raw_digest=None,
                action="download",
                outcome="INSUFFICIENT",
            )
            state.set_meta("withdrawal:owner/model:A", json.dumps({"reason": "fixture"}))
            state.enqueue(OTHER, B)
            with state.conn:
                state.conn.execute(
                    "UPDATE queue SET attempts=2, failure='timeout', available_at=? "
                    "WHERE repo=? AND sha=?",
                    ("2026-12-20T10:15:00Z", OTHER, B),
                )
        finally:
            state.close()

    def _publisher(self):
        pub_db = self.data / "vault" / "publisher.sqlite3"
        site = self.data / "site"
        pub = Publisher(pub_db, site)
        try:
            pub.observe(REPO, A)
            path = f"evidence/huggingface.co/owner/model/{A}/{self.raw_digest}.json"
            pub._add(
                REPO,
                A,
                self.raw_bytes,
                self.bundle_bytes,
                path,
                alias=legacy(REPO),
                expiry="2027-01-01T00:00:00Z",
            )
            rid = pub.db.execute(
                "SELECT id FROM evidence WHERE report=?", (self.raw_digest,)
            ).fetchone()[0]
            with pub.db:
                pub.db.execute("UPDATE catalog SET chosen=?,dirty=1 WHERE repo=?", (rid, REPO))
            pub.render()
            pub.withdraw(REPO, "publisher request")
            pub.render()
        finally:
            pub.db.close()

    def _archive_and_manifest(self):
        archive_db = self.data / "vault" / "archive.sqlite3"
        conn = sqlite3.connect(archive_db)
        conn.executescript(
            """
            CREATE TABLE verified(path TEXT, repo TEXT, sha TEXT, report TEXT, bundle TEXT,
              trust TEXT, verified_at TEXT DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY(path,report,bundle,trust));
            CREATE TABLE verification_cache(path TEXT, report TEXT, bundle TEXT, trust TEXT,
              signer TEXT, issuer TEXT, verifier_version TEXT,
              verified_at TEXT DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY(path,report,bundle,trust,signer,issuer,verifier_version));
            """
        )
        trust = "d" * 64
        rel = f"results/{legacy(REPO)}@{A}.json"
        conn.execute(
            "INSERT INTO verified(path,repo,sha,report,bundle,trust) VALUES(?,?,?,?,?,?)",
            (rel, REPO, A, self.raw_digest, self.bundle_digest, trust),
        )
        conn.commit()
        conn.close()
        (self.data / "vault" / "objects" / self.raw_digest).write_bytes(self.raw_bytes)
        (self.data / "vault" / "objects" / self.bundle_digest).write_bytes(self.bundle_bytes)
        manifest = {
            "trust": trust,
            "signer": "https://example.invalid/signer",
            "issuer": "https://example.invalid/issuer",
            "verifier_version": "test",
            "reports": {
                rel: {
                    "repo": REPO,
                    "sha": A,
                    "report": self.raw_digest,
                    "bundle": self.bundle_digest,
                }
            },
            "excluded_assets": {},
            "orphans": [],
            "quarantine": [],
            "accounting": {"reports": 1, "verified": 1, "quarantined": 0},
        }
        data = json.dumps(manifest, sort_keys=True, indent=2).encode()
        digest = hashlib.sha256(data).hexdigest()
        (self.data / "vault" / "imports" / f"{digest}.json").write_bytes(data)
        (self.data / "vault" / "objects" / "extra-note.txt").write_bytes(b"vault extra file\n")

    def _observer(self):
        obs = self.observer / "observations.sqlite3"
        conn = sqlite3.connect(obs)
        conn.executescript(OBSERVE_SCHEMA)
        conn.execute("INSERT INTO progress VALUES(1,100,100,NULL,NULL)")
        conn.execute("INSERT INTO passes VALUES(100,1,1,0,0,0,0,NULL,0)")
        conn.commit()
        conn.close()
        extra_observer = sqlite3.connect(self.observer / "extra.sqlite3")
        extra_observer.execute("CREATE TABLE note(value TEXT)")
        extra_observer.execute("INSERT INTO note VALUES('observer extra')")
        extra_observer.commit()
        extra_observer.close()
        (self.observer / "notes.txt").write_text("observer notes\n")

    def _pilot(self):
        report = raw_doc("owner/pilot", A, "pilot")
        (self.pilot / "results" / "owner").mkdir(parents=True, exist_ok=True)
        (self.pilot / "results" / "owner" / "pilot@A.json").write_bytes(report)
        (self.pilot / "results" / "owner" / "pilot@A.sigstore.json").write_bytes(b"pilot-sig")
        (self.pilot / "big.bin").write_bytes(b"Z" * (preservation.CHUNK_SIZE * 2 + 123))
        (self.pilot / ".env").write_text("SECRET=not-imported\n")
        (self.pilot / "signing-key.pem").write_text("-----BEGIN PRIVATE KEY-----\nfixture\n")
        conn = sqlite3.connect(self.pilot / "extra.sqlite3")
        conn.execute("CREATE TABLE note(value TEXT)")
        conn.execute("INSERT INTO note VALUES('pilot')")
        conn.commit()
        conn.close()

    def _legacy_repo(self):
        repo = self.legacy
        git(repo, "init", "-q")
        git(repo, "config", "user.email", "fixture@example.invalid")
        git(repo, "config", "user.name", "Fixture")
        first = raw_doc(REPO, A, "legacy-first")
        (repo / "results" / "owner").mkdir(parents=True)
        (repo / "results" / f"owner/model@{A}.json").write_bytes(first)
        (repo / "results" / f"owner/model@{A}.sigstore.json").write_bytes(b"legacy-sig-a")
        (repo / "repo").mkdir()
        (repo / "repo" / "owner" / "model.html").parent.mkdir(parents=True)
        (repo / "repo" / "owner" / "model.html").write_text("<html>legacy</html>")
        (repo / "og.png").write_bytes(b"\x89PNG\r\n\x1a\nfixture")
        git(repo, "add", ".")
        git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "legacy first")
        git(repo, "rev-parse", "HEAD")
        second = raw_doc(REPO, B, "legacy-second")
        (repo / "results" / f"owner/model@{B}.json").write_bytes(second)
        (repo / "results" / f"owner/model@{B}.sigstore.json").write_bytes(b"legacy-sig-b")
        (repo / ".env").write_text("TOKEN=legacy-not-imported\n")
        git(repo, "add", ".")
        git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "legacy second")
        return git(repo, "rev-parse", "HEAD")

    def inventory(self, **kwargs):
        params = {
            "service_backup": self.backup,
            "capacity": self.capacity,
            "legacy_repo": self.legacy,
            "legacy_commit": self.legacy_commit,
            "observer_dir": self.observer,
            "extra_roots": [("pilot", self.pilot)],
            "discovery_roots": [],
            "freeze": self.freeze,
            "now": NOW,
        }
        params.update(kwargs)
        return preservation.build_inventory(**params)


class HistoricalPreservationTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.env = mock.patch.dict(
            os.environ,
            {
                "RB_BACKUP_SIGNING_KEY": "backup-key",
                "RB_HISTORY_SIGNING_KEY": "history-key",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def make_fixture(self, **kwargs):
        return HistoryFixture(self.root / "fixture", **kwargs)

    def write_inventory(self, doc, name="inventory"):
        out = self.root / name
        result = preservation._write_signed_inventory(out, doc)
        return out, result

    def test_inventory_import_reconcile_restore_and_cutover(self):
        fixture = self.make_fixture()
        doc = fixture.inventory()
        self.assertTrue(doc["ok"], doc["blocking_issues"])
        self.assertEqual(doc["schema"], "historical-preservation-inventory")
        self.assertEqual(doc["legacy_cli"]["pinned_commit"], fixture.legacy_commit)
        self.assertEqual(doc["counts"]["legacy_commits"], 2)
        self.assertGreaterEqual(doc["counts"]["attempts"], 3)
        self.assertGreaterEqual(doc["counts"]["sqlite_snapshots"], 4)
        self.assertGreater(doc["counts"]["assessments"], 0)
        self.assertGreater(doc["counts"]["withdrawals"], 0)
        self.assertGreater(doc["counts"]["manifests"], 0)
        self.assertGreater(doc["counts"]["signatures"], 0)
        self.assertGreater(doc["counts"]["archive_verified"], 0)
        self.assertGreaterEqual(doc["counts"]["reports_outside_backup"], 1)
        self.assertIn("observer", {item["root_label"] for item in doc["sources"]})
        self.assertIn("pilot", {item["root_label"] for item in doc["sources"]})
        self.assertIn("service-backup", {item["root_label"] for item in doc["sources"]})
        excluded = {item["relative_path"] for item in doc["exclusions"]}
        self.assertIn(".env", excluded)
        self.assertIn("signing-key.pem", excluded)
        self.assertFalse(any("signing-key.pem" in s["relative_path"] for s in doc["sources"]))
        self.assertFalse(any(".env" == s["relative_path"] for s in doc["sources"]))
        # Repeated scans of one revision stay distinct; failed attempts are queryable.
        attempts = doc["attempts"]
        self.assertEqual(sum(1 for item in attempts if item["revision"] == A), 2)
        self.assertTrue(any(item["status"] == "failed" for item in attempts))
        self.assertTrue(
            any(
                item["source_kind"] == "service_queue_failure"
                and item["repo"] == OTHER
                and item["status"] == "failed"
                for item in attempts
            )
        )
        self.assertTrue(any(item["report_digest"] == fixture.raw_digest for item in attempts))
        # Legacy history preserves both commits, including the earlier report.
        entries = doc["legacy_cli"]["entries"]
        self.assertEqual(
            {item["commit_sha"] for item in entries},
            set([item["commit_sha"] for item in doc["legacy_cli"]["commits"]]),
        )
        self.assertTrue(any(item["path"] == f"results/owner/model@{A}.json" for item in entries))
        self.assertTrue(any(item["path"] == f"results/owner/model@{B}.json" for item in entries))
        # Signed inventory round trip and tamper detection.
        inv_dir, written = self.write_inventory(doc)
        loaded, _, digest = preservation.load_signed_inventory(inv_dir)
        self.assertEqual(digest, written["inventory_digest"])
        self.assertEqual(loaded["source_set_digest"], doc["source_set_digest"])
        tampered = self.root / "tampered"
        shutil.copytree(inv_dir, tampered)
        (tampered / "inventory.json").write_bytes((tampered / "inventory.json").read_bytes() + b" ")
        with self.assertRaisesRegex(preservation.PreservationError, "signature mismatch"):
            preservation.load_signed_inventory(tampered)
        # Import idempotently into private SQLite (test adapter for MySQL schema).
        conn = connect_sqlite(self.root / "private.sqlite3")
        self.addCleanup(conn.close)
        first = preservation.import_inventory(conn, inv_dir, now=NOW)
        self.assertTrue(first["ok"])
        self.assertFalse(first["reused"])
        second = preservation.import_inventory(conn, inv_dir, now=LATER)
        self.assertTrue(second["reused"])
        self.assertEqual(second["counts"], first["counts"])
        self.assertEqual(
            int(conn.execute("SELECT COUNT(*) AS n FROM history_attempts").fetchone()["n"]),
            doc["counts"]["attempts"],
        )
        self.assertGreaterEqual(
            int(conn.execute("SELECT COUNT(*) AS n FROM history_attempts").fetchone()["n"]), 3
        )
        self.assertEqual(
            int(conn.execute("SELECT COUNT(*) AS n FROM history_sources").fetchone()["n"]),
            doc["counts"]["sources"],
        )
        # Chunked bytes and deduplicated blobs: big pilot file spans three chunks.
        big_digest = hashlib.sha256((fixture.pilot / "big.bin").read_bytes()).hexdigest()
        chunks = conn.execute(
            "SELECT COUNT(*) AS n FROM history_blob_chunks WHERE digest=%s", (big_digest,)
        ).fetchone()["n"]
        self.assertEqual(chunks, 3)
        repeated_blob = conn.execute(
            "SELECT COUNT(*) AS n FROM history_blob_chunks WHERE digest=%s",
            (fixture.raw_digest,),
        ).fetchone()["n"]
        self.assertGreaterEqual(repeated_blob, 1)
        # Public migrations do not create the private tables.
        public_tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'catalog_%'"
            ).fetchall()
        }
        self.assertNotIn("catalog_history", public_tables)
        # Reconcile against DB readback.
        reconciled = preservation.reconcile_database(conn, loaded)
        self.assertTrue(reconciled["ok"], reconciled["blockers"])
        self.assertEqual(reconciled["verified_blobs"], doc["counts"]["blobs"])
        # Restore into a fresh location and verify byte-for-byte.
        restored_dir = self.root / "restored"
        restored = preservation.restore_archive(conn, inv_dir, restored_dir, now=NOW)
        self.assertTrue(restored["ok"])
        self.assertTrue(restored["verified"])
        self.assertGreater(restored["files_verified"], 0)
        self.assertEqual(
            (restored_dir / "service-backup" / "inventory.json").read_bytes(),
            (fixture.backup / "inventory.json").read_bytes(),
        )
        self.assertEqual(
            (restored_dir / "service-backup" / "vault" / "objects" / "extra-note.txt").read_bytes(),
            b"vault extra file\n",
        )
        self.assertEqual(
            (restored_dir / "objects" / big_digest).read_bytes(),
            (fixture.pilot / "big.bin").read_bytes(),
        )
        self.assertFalse((restored_dir / "extra" / "pilot" / ".env").exists())
        self.assertFalse((restored_dir / "extra" / "pilot" / "signing-key.pem").exists())
        self.assertFalse((restored_dir / "service-backup" / "vault" / "notes" / ".env").exists())
        self.assertFalse(
            (restored_dir / "service-backup" / "vault" / "notes" / "signing-key.pem").exists()
        )
        for source in doc["sources"]:
            label = source["root_label"]
            if label == "service-backup":
                target = restored_dir / "service-backup" / source["relative_path"]
            elif label == "observer":
                target = restored_dir / "observer" / source["relative_path"]
            else:
                target = restored_dir / "extra" / label / source["relative_path"]
            self.assertTrue(target.is_file(), target)
            self.assertEqual(
                hashlib.sha256(target.read_bytes()).hexdigest(), source["sha256"], target
            )
            self.assertEqual(target.stat().st_size, source["size"], target)
        for entry in doc["legacy_cli"]["entries"]:
            target = restored_dir / "legacy-cli" / "commits" / entry["commit_sha"] / entry["path"]
            self.assertTrue(target.is_file(), target)
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), entry["blob_digest"])
        self.assertTrue(
            (restored_dir / "legacy-cli" / "commits" / fixture.legacy_commit / "og.png").is_file()
        )
        first_commit = doc["legacy_cli"]["commits"][0]["commit_sha"]
        self.assertTrue(
            (
                restored_dir
                / "legacy-cli"
                / "commits"
                / first_commit
                / f"results/owner/model@{A}.json"
            ).is_file()
        )
        self.assertTrue((restored_dir / "observer" / "notes.txt").is_file())
        # Cutover gates pass only with signed inventory, freeze, capacity and verified restore.
        check = preservation.cutover_check(conn, inv_dir, restore_dir=restored_dir, now=NOW)
        self.assertTrue(check["ready"], check["blockers"])
        self.assertEqual(check["restore"]["restore_id"], restored["restore_id"])

    def test_signed_service_backup_is_required(self):
        fixture = self.make_fixture()
        unsigned = self.root / "unsigned-backup"
        shutil.copytree(fixture.backup, unsigned)
        (unsigned / "inventory.sig").unlink()
        doc = fixture.inventory(service_backup=unsigned)
        self.assertFalse(doc["ok"])
        self.assertTrue(any(item["kind"] == "backup_unverified" for item in doc["blocking_issues"]))
        inv_dir, _ = self.write_inventory(doc, "unsigned-inventory")
        conn = connect_sqlite()
        self.addCleanup(conn.close)
        with self.assertRaises(preservation.PreservationError):
            preservation.import_inventory(conn, inv_dir)

    def test_capacity_shortfall_and_invalid_capacity_block(self):
        fixture = self.make_fixture()
        short = dict(fixture.capacity)
        short["mysql"] = dict(fixture.capacity["mysql"], used_gb=50)
        doc = fixture.inventory(capacity=short)
        self.assertFalse(doc["ok"])
        self.assertTrue(
            any(item["kind"] == "capacity_shortfall" for item in doc["blocking_issues"])
        )
        inv_dir, _ = self.write_inventory(doc, "short")
        conn = connect_sqlite()
        self.addCleanup(conn.close)
        with self.assertRaisesRegex(preservation.PreservationError, "blocking issues"):
            preservation.import_inventory(conn, inv_dir)
        # Boolean-as-number and missing staging are rejected.
        bad = dict(fixture.capacity)
        bad["mysql"] = dict(fixture.capacity["mysql"], used_gb=False)
        doc2 = fixture.inventory(capacity=bad)
        self.assertFalse(doc2["ok"])
        self.assertTrue(any("finite number" in item["message"] for item in doc2["blocking_issues"]))
        # Staging free capacity shortfall.
        no_staging = dict(fixture.capacity, staging={"free_gb": 0})
        doc3 = fixture.inventory(capacity=no_staging)
        self.assertTrue(
            any(item["kind"] == "capacity_shortfall" for item in doc3["blocking_issues"])
        )

    def test_missing_raw_and_digest_mismatch_block_inventory(self):
        fixture = self.make_fixture(broken_raw=True)
        doc = fixture.inventory()
        self.assertFalse(doc["ok"])
        kinds = {item["kind"] for item in doc["blocking_issues"]}
        self.assertIn("digest_mismatch", kinds)
        # Missing raw file referenced by state scans in a separate valid backup.
        missing_fixture = HistoryFixture(self.root / "missing-fixture", missing_raw=True)
        doc2 = missing_fixture.inventory()
        kinds2 = {item["kind"] for item in doc2["blocking_issues"]}
        self.assertIn("broken_reference", kinds2)
        # Signed inventory is written for audit but import refuses.
        inv_dir, _ = self.write_inventory(doc2, "broken")
        conn = connect_sqlite()
        self.addCleanup(conn.close)
        with self.assertRaises(preservation.PreservationError):
            preservation.import_inventory(conn, inv_dir)

    def test_discovery_uncovered_source_and_extra_root_coverage(self):
        fixture = self.make_fixture()
        outside = self.root / "outside"
        (outside / "reports").mkdir(parents=True)
        (outside / "reports" / "new.json").write_text('{"report": true}\n')
        (outside / ".env").write_text("SECRET=ignored\n")
        doc = fixture.inventory(discovery_roots=[outside])
        self.assertFalse(doc["ok"])
        uncovered = [item for item in doc["blocking_issues"] if item["kind"] == "uncovered_source"]
        self.assertEqual(len(uncovered), 1)
        self.assertEqual(uncovered[0]["relative_path"], "reports/new.json")
        self.assertEqual(doc["discovery"]["uncovered"], 1)
        # Including the additional pilot root covers it and excludes credentials.
        covered = fixture.inventory(
            discovery_roots=[outside], extra_roots=[("pilot", fixture.pilot), ("outside", outside)]
        )
        self.assertTrue(covered["ok"], covered["blocking_issues"])
        self.assertEqual(covered["discovery"]["uncovered"], 0)
        self.assertTrue(any(s["root_label"] == "outside" for s in covered["sources"]))
        self.assertFalse(any(s["relative_path"] == ".env" for s in covered["sources"]))

    def test_legacy_cli_requires_full_pinned_commit_and_complete_history(self):
        fixture = self.make_fixture()
        short = fixture.inventory(legacy_commit=fixture.legacy_commit[:12])
        self.assertFalse(short["ok"])
        self.assertTrue(
            any(item["kind"] == "legacy_cli_invalid" for item in short["blocking_issues"])
        )
        missing = fixture.inventory(legacy_repo=None, legacy_commit=None)
        self.assertFalse(missing["ok"])
        self.assertTrue(
            any(item["kind"] == "legacy_cli_missing" for item in missing["blocking_issues"])
        )
        # A missing companion bundle in a legacy commit is a broken reference.
        repo = fixture.legacy
        (repo / "results" / f"owner/model@{B}.sigstore.json").unlink()
        git(repo, "add", "-A")
        git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "remove bundle")
        head = git(repo, "rev-parse", "HEAD")
        broken = fixture.inventory(legacy_commit=head)
        self.assertFalse(broken["ok"])
        self.assertTrue(
            any(item["kind"] == "broken_reference" for item in broken["blocking_issues"])
        )

    def test_reconcile_missing_record_and_cutover_negative_gates(self):
        fixture = self.make_fixture()
        doc = fixture.inventory()
        inv_dir, _ = self.write_inventory(doc)
        conn = connect_sqlite(self.root / "negative.sqlite3")
        self.addCleanup(conn.close)
        preservation.import_inventory(conn, inv_dir, now=NOW)
        # No restore yet: cutover blocks.
        check = preservation.cutover_check(conn, inv_dir, now=NOW)
        self.assertFalse(check["ready"])
        self.assertTrue(any(item["kind"] == "unverified_restore" for item in check["blockers"]))
        # Freeze absent or stale blocks.
        no_freeze = fixture.inventory(freeze=None)
        self.assertTrue(no_freeze["ok"], no_freeze["blocking_issues"])
        no_freeze_dir, _ = self.write_inventory(no_freeze, "no-freeze")
        check2 = preservation.cutover_check(conn, no_freeze_dir, now=NOW)
        self.assertTrue(any(item["kind"] == "writer_freeze_missing" for item in check2["blockers"]))
        stale_freeze = dict(fixture.freeze, frozen_at=LATER)
        stale = fixture.inventory(freeze=stale_freeze)
        self.assertFalse(stale["ok"])
        self.assertTrue(
            any(item["kind"] == "writer_freeze_stale" for item in stale["blocking_issues"])
        )
        # Missing DB record and blob corruption are detected by reconciliation.
        with conn.transaction():
            conn.execute(
                "DELETE FROM history_attempts WHERE attempt_key=%s",
                (doc["attempts"][0]["attempt_key"],),
            )
        rec = preservation.reconcile_database(conn, doc)
        self.assertFalse(rec["ok"])
        self.assertTrue(any(item["kind"] == "missing_record" for item in rec["blockers"]))
        # Source changes after inventory block cutover.
        (fixture.pilot / "big.bin").write_bytes(b"changed")
        blockers = preservation.verify_inventory_sources(doc)
        self.assertTrue(any(item["kind"] == "digest_mismatch" for item in blockers))
        (fixture.pilot / "new.txt").write_text("new")
        blockers = preservation.verify_inventory_sources(doc)
        self.assertTrue(any(item["kind"] == "new_source_after_inventory" for item in blockers))

    def test_restore_from_db_survives_removed_sources_and_detects_tamper(self):
        fixture = self.make_fixture()
        doc = fixture.inventory()
        inv_dir, _ = self.write_inventory(doc)
        conn = connect_sqlite(self.root / "restore.sqlite3")
        self.addCleanup(conn.close)
        preservation.import_inventory(conn, inv_dir, now=NOW)
        # Remove source roots after import; restore must come only from private DB.
        shutil.rmtree(fixture.pilot)
        shutil.rmtree(fixture.backup)
        restored_dir = self.root / "restored-from-db"
        restored = preservation.restore_archive(conn, inv_dir, restored_dir, now=NOW)
        self.assertTrue(restored["verified"])
        self.assertTrue((restored_dir / "service-backup" / "state.sqlite3").is_file())
        # Corrupt restored file and require restore-directory verification to fail.
        target = restored_dir / "observer" / "notes.txt"
        target.write_text("tampered\n")
        check = preservation.cutover_check(conn, inv_dir, restore_dir=restored_dir, now=NOW)
        self.assertFalse(check["ready"])
        self.assertTrue(any(item["kind"] == "unverified_restore" for item in check["blockers"]))
        # Missing source roots also block cutover independently of restore.
        self.assertTrue(
            any(
                item["kind"] == "missing_source"
                for item in preservation.verify_inventory_sources(doc)
            )
        )

    def test_backup_and_inventory_cover_archive_manifest_observer_and_pilot(self):
        fixture = self.make_fixture()
        doc = fixture.inventory()
        self.assertTrue(doc["ok"], doc["blocking_issues"])
        kinds = {item["kind"] for item in doc["sources"]}
        self.assertIn("service_sqlite", kinds)
        self.assertTrue((fixture.backup / "vault" / "notes" / "extra.txt").is_file())
        self.assertTrue((fixture.backup / "snapshots" / "extra-snapshot.sqlite3").is_file())
        self.assertTrue((fixture.backup / "observer" / "extra.sqlite3").is_file())
        self.assertFalse((fixture.backup / "vault" / "notes" / ".env").exists())
        self.assertFalse((fixture.backup / "vault" / "notes" / "signing-key.pem").exists())
        self.assertTrue(
            any(source["relative_path"] == "vault/notes/extra.txt" for source in doc["sources"])
        )
        self.assertTrue(
            any(
                source["relative_path"] == "snapshots/extra-snapshot.sqlite3"
                for source in doc["sources"]
            )
        )
        self.assertIn("vault_file", kinds)
        self.assertIn("site_file", kinds)
        self.assertIn("raw_report", kinds)
        self.assertIn("observer_file", kinds)
        self.assertIn("extra_sqlite", kinds)
        self.assertIn("extra_report", kinds)
        self.assertIn("extra_signature", kinds)
        roles = {item["role"] for item in doc["sqlite_snapshots"]}
        self.assertIn("state", roles)
        self.assertIn("publisher", roles)
        self.assertIn("archive", roles)
        self.assertIn("observer", roles)
        manifest_kinds = {item["kind"] for item in doc["manifests"]}
        self.assertIn("vault-import", manifest_kinds)
        self.assertIn("site-manifest", manifest_kinds)
        self.assertTrue(any(item["kind"] == "vault-import" for item in doc["manifests"]))
        self.assertTrue(
            any(item["kind"] == "publisher-catalog-withdrawal" for item in doc["withdrawals"])
        )
        # Existing restore rehearsal also accepts the additional snapshots and vault files.
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "backup-key"}):
            rehearsal = restore_mod.rehearse(fixture.backup, self.root / "rehearsed")
        self.assertTrue(rehearsal["ok"])
        self.assertIn("snapshots/extra-snapshot.sqlite3", rehearsal["databases"])
        self.assertIn("observer/extra.sqlite3", rehearsal["databases"])
        self.assertEqual(
            (self.root / "rehearsed" / "vault" / "notes" / "extra.txt").read_text(),
            "extra vault note\n",
        )

    def test_cli_end_to_end_inventory_import_reconcile_restore_and_cutover(self):
        fixture = self.make_fixture()
        cap_path = self.root / "capacity.json"
        freeze_path = self.root / "freeze.json"
        cap_path.write_text(json.dumps(fixture.capacity))
        freeze_path.write_text(json.dumps(fixture.freeze))
        inv_dir = self.root / "cli-inventory"
        private_db = self.root / "cli-private.sqlite3"
        restored = self.root / "cli-restored"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = oracle_history.main(
                [
                    "inventory",
                    "--service-backup",
                    str(fixture.backup),
                    "--legacy-repo",
                    str(fixture.legacy),
                    "--legacy-commit",
                    fixture.legacy_commit,
                    "--capacity",
                    str(cap_path),
                    "--observer-dir",
                    str(fixture.observer),
                    "--extra-root",
                    f"pilot={fixture.pilot}",
                    "--freeze-attestation",
                    str(freeze_path),
                    "--out",
                    str(inv_dir),
                    "--now",
                    NOW,
                ]
            )
        self.assertEqual(rc, 0, output.getvalue())
        result = json.loads(output.getvalue())
        self.assertTrue(result["ok"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = oracle_history.main(
                [
                    "import",
                    "--inventory",
                    str(inv_dir),
                    "--private-db",
                    str(private_db),
                    "--now",
                    NOW,
                ]
            )
        self.assertEqual(rc, 0, out.getvalue())
        self.assertTrue(json.loads(out.getvalue())["ok"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = oracle_history.main(
                ["reconcile", "--inventory", str(inv_dir), "--private-db", str(private_db)]
            )
        self.assertEqual(rc, 0, out.getvalue())
        self.assertTrue(json.loads(out.getvalue())["ok"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = oracle_history.main(
                [
                    "restore",
                    "--inventory",
                    str(inv_dir),
                    "--private-db",
                    str(private_db),
                    "--dest",
                    str(restored),
                    "--now",
                    NOW,
                ]
            )
        self.assertEqual(rc, 0, out.getvalue())
        self.assertTrue(json.loads(out.getvalue())["verified"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = oracle_history.main(
                [
                    "cutover-check",
                    "--inventory",
                    str(inv_dir),
                    "--private-db",
                    str(private_db),
                    "--restore-dir",
                    str(restored),
                    "--now",
                    NOW,
                ]
            )
        self.assertEqual(rc, 0, out.getvalue())
        self.assertTrue(json.loads(out.getvalue())["ready"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = oracle_history.main(["verify", "--inventory", str(inv_dir)])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertTrue(json.loads(out.getvalue())["ok"])

    def test_catch_up_under_freeze_and_interrupted_import_retry(self):
        fixture = self.make_fixture()
        doc = fixture.inventory()
        inv_dir, _ = self.write_inventory(doc, "freeze-inventory")
        conn = connect_sqlite(self.root / "catchup.sqlite3")
        self.addCleanup(conn.close)
        real_store = preservation._store_blob_file
        calls = {"n": 0}

        def flaky_store(conn_arg, path, digest, size, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise preservation.PreservationError("simulated interrupted import")
            return real_store(conn_arg, path, digest, size, **kwargs)

        with mock.patch.object(preservation, "_store_blob_file", side_effect=flaky_store):
            with self.assertRaisesRegex(preservation.PreservationError, "simulated"):
                preservation.import_inventory(conn, inv_dir, now=NOW)
        # Retry after interruption completes; no records are duplicated.
        first = preservation.import_inventory(conn, inv_dir, now=NOW)
        self.assertTrue(first["ok"])
        self.assertEqual(
            int(conn.execute("SELECT COUNT(*) AS n FROM history_attempts").fetchone()["n"]),
            doc["counts"]["attempts"],
        )
        restored1 = self.root / "freeze-restore-1"
        preservation.restore_archive(conn, inv_dir, restored1, now=NOW)
        self.assertTrue(
            preservation.cutover_check(conn, inv_dir, restore_dir=restored1, now=NOW)["ready"]
        )
        # New work appears after inventory; old inventory blocks cutover.
        new_report = raw_doc("owner/new", B, "late")
        (fixture.pilot / "reports").mkdir()
        (fixture.pilot / "reports" / "late.json").write_bytes(new_report)
        blockers = preservation.verify_inventory_sources(doc)
        self.assertTrue(any(item["kind"] == "new_source_after_inventory" for item in blockers))
        old_check = preservation.cutover_check(conn, inv_dir, restore_dir=restored1, now=NOW)
        self.assertFalse(old_check["ready"])
        self.assertTrue(
            any(item["kind"] == "new_source_after_inventory" for item in old_check["blockers"])
        )
        # Final catch-up inventory/import/restore under the freeze passes and retains old attempts.
        updated = fixture.inventory(now=LATER)
        self.assertTrue(updated["ok"], updated["blocking_issues"])
        self.assertNotEqual(updated["source_set_digest"], doc["source_set_digest"])
        updated_dir, _ = self.write_inventory(updated, "freeze-inventory-2")
        delta = preservation.import_inventory(conn, updated_dir, now=LATER)
        self.assertTrue(delta["ok"])
        self.assertFalse(delta["reused"])
        self.assertGreaterEqual(delta["counts"]["attempts"], doc["counts"]["attempts"])
        restored2 = self.root / "freeze-restore-2"
        preservation.restore_archive(conn, updated_dir, restored2, now=LATER)
        final = preservation.cutover_check(conn, updated_dir, restore_dir=restored2, now=LATER)
        self.assertTrue(final["ready"], final["blockers"])

    def test_private_schema_isolation_from_public_migrations_and_api(self):
        public_sql = "\n".join(
            path.read_text(encoding="utf-8")
            for path in sorted(
                (Path(__file__).resolve().parent.parent / "migrations" / "mysql").glob("*.sql")
            )
        )
        private_sql = "\n".join(
            path.read_text(encoding="utf-8")
            for path in sorted(
                (Path(__file__).resolve().parent.parent / "migrations" / "mysql_private").glob(
                    "*.sql"
                )
            )
        )
        self.assertIn("history_sources", private_sql)
        self.assertIn("history_blob_chunks", private_sql)
        self.assertNotIn("history_sources", public_sql)
        self.assertNotIn("history_blob_chunks", public_sql)
        api_root = Path(__file__).resolve().parent.parent / "api"
        for path in api_root.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for private_name in (
                "history_sources",
                "history_attempts",
                "history_blob_chunks",
                "history_restores",
                "PRIVATE_MIGRATIONS_DIR",
                "RB_ORACLE_HISTORY",
            ):
                self.assertNotIn(private_name, text, path)
        self.assertEqual(preservation.PRIVATE_MIGRATIONS_DIR.name, "mysql_private")


@unittest.skipUnless(
    os.environ.get("ORACLE_TEST_PRIVATE_MYSQL_DSN"),
    "set ORACLE_TEST_PRIVATE_MYSQL_DSN to a disposable MySQL database",
)
class PrivateMySQLIntegrationTests(unittest.TestCase):
    def test_private_mysql_import_reconcile_restore_and_cutover(self):
        from rb_service.sqlcompat import connect_mysql

        dsn = os.environ["ORACLE_TEST_PRIVATE_MYSQL_DSN"]
        allow_insecure = os.environ.get("ORACLE_TEST_PRIVATE_MYSQL_ALLOW_INSECURE") == "1"
        try:
            conn = connect_mysql(dsn, allow_insecure=allow_insecure)
        except Exception as exc:
            self.skipTest(str(exc))
        self.addCleanup(conn.close)
        tables = [
            "history_restores",
            "history_exclusions",
            "history_legacy_entries",
            "history_legacy_commits",
            "history_archive_verified",
            "history_signatures",
            "history_manifests",
            "history_withdrawals",
            "history_specs",
            "history_assessments",
            "history_attempts",
            "history_sqlite_snapshots",
            "history_sources",
            "history_blob_chunks",
            "history_blobs",
            "history_import_runs",
            "schema_migrations",
        ]
        for table in tables:
            conn.execute(f"DROP TABLE IF EXISTS {table}")
        conn.commit()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with mock.patch.dict(
                os.environ,
                {
                    "RB_BACKUP_SIGNING_KEY": "backup-key",
                    "RB_HISTORY_SIGNING_KEY": "history-key",
                },
            ):
                fixture = HistoryFixture(root / "fixture")
                doc = fixture.inventory()
                inv_dir = root / "inventory"
                preservation._write_signed_inventory(inv_dir, doc)
                imported = preservation.import_inventory(conn, inv_dir, now=NOW)
                self.assertTrue(imported["ok"])
                reconciled = preservation.reconcile_database(conn, doc)
                self.assertTrue(reconciled["ok"], reconciled["blockers"])
                restored = preservation.restore_archive(conn, inv_dir, root / "restored", now=NOW)
                self.assertTrue(restored["verified"])
                checked = preservation.cutover_check(
                    conn, inv_dir, restore_dir=root / "restored", now=NOW
                )
                self.assertTrue(checked["ready"], checked["blockers"])


if __name__ == "__main__":
    unittest.main()
