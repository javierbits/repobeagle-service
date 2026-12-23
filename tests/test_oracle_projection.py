import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ops import backup as backup_mod
from rb_service import catalog_projection as cp
from rb_service.publish import Publisher
from rb_service.sources import identity, legacy, target
from rb_service.sqlcompat import (
    apply_migrations,
    connect_sqlite,
    load_migrations,
    split_sql,
    translate_mysql_ddl_for_sqlite,
)

REPO = "owner/model"
REPO2 = "owner/other"
A = "a" * 40
B = "b" * 40
TS = "2026-12-17T10:00:00Z"


def raw_doc(repo=REPO, sha=A, *, verdict="YELLOW", outcome="REVIEW", action="download"):
    decision = {
        "schema": "decision",
        "schema_version": 1,
        "risk": verdict,
        "action": action,
        "outcome": outcome,
        "missing_checks": [],
    }
    return {
        "schema": "report",
        "schema_version": 2,
        "version": "9.9.9",
        "verdict": verdict,
        "risk": verdict,
        "action": action,
        "decision": decision,
        "counts": {"critical": 0, "medium": 1},
        "findings": [
            {
                "rule": "rule-1",
                "severity": "medium",
                "title": "Suspicious loader",
                "file": "model.py",
                "line": 12,
                "message": "calls exec",
            }
        ],
        "meta": {
            "target": target(repo),
            "commit": sha,
            "scanned_at": TS,
            "complete": True,
            "ruleset": "r1",
            "ruleset_version": "1.0.0",
            "profile": "balanced",
            "pii_redacted": True,
            "tools": {"agent": {"ok": True}},
            "action": action,
            "outcome": outcome,
        },
    }


class ProjectionFixture:
    def __init__(self, root: Path):
        self.root = root
        self.site = root / "site"
        self.publisher_db = root / "publisher.sqlite3"
        self.pub = Publisher(self.publisher_db, self.site)

    def add(
        self,
        repo=REPO,
        sha=A,
        doc=None,
        *,
        path_kind="evidence",
        expiry=None,
        select=True,
    ):
        doc = doc or raw_doc(repo=repo, sha=sha)
        raw = json.dumps(doc, sort_keys=True).encode()
        sig = b"sig-" + sha.encode()
        self.pub.observe(repo, sha)
        if path_kind == "evidence":
            rel = (
                f"evidence/{'/'.join(identity(repo))}/{sha}/{hashlib.sha256(raw).hexdigest()}.json"
            )
        else:
            rel = f"results/{repo}/{sha}.json"
        self.pub._add(repo, sha, raw, sig, rel, alias=legacy(repo), expiry=expiry)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        if select:
            with self.pub.db:
                self.pub.db.execute(
                    "UPDATE catalog SET chosen=?,head=?,unavailable=0,withdrawn=0,"
                    "withdrawn_reason=NULL,dirty=1,generation=generation+1 WHERE repo=?",
                    (rid, sha, repo),
                )
        self.pub.db.commit()
        return rid

    def close(self):
        self.pub.db.close()

    def pipeline(self, doc):
        path = self.site / "v1" / "pipeline.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")


class OracleProjectionTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.fixture = ProjectionFixture(self.root)
        self.addCleanup(self.fixture.close)
        self.conn = connect_sqlite()
        self.addCleanup(self.conn.close)

    def counts(self, table):
        return int(self.conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"])

    def state(self):
        return self.conn.execute("SELECT * FROM catalog_state WHERE id=1").fetchone()

    def repo_row(self, repo=REPO):
        return self.conn.execute(
            "SELECT * FROM catalog_repositories WHERE generation=%s AND repo_key=%s",
            (self.state()["active_generation"], repo),
        ).fetchone()

    def test_migrations_are_versioned_ordered_and_idempotent(self):
        migrations = load_migrations(cp.MIGRATIONS_DIR)
        self.assertEqual([v for v, _, _ in migrations], [1, 2])
        self.assertEqual(apply_migrations(self.conn, cp.MIGRATIONS_DIR), [1, 2])
        self.assertEqual(apply_migrations(self.conn, cp.MIGRATIONS_DIR), [])
        rows = self.conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version"
        ).fetchall()
        self.assertEqual([r["version"] for r in rows], [1, 2])
        self.assertEqual([r["name"] for r in rows], ["catalog", "pipeline_public"])
        tables = {
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        self.assertFalse({"queue", "leases", "signer", "raw"} & tables)
        self.assertIn("catalog_repositories", tables)
        self.assertIn("catalog_assessments", tables)
        # SQL splitter and SQLite DDL translation handle the checked-in files.
        sql = "SELECT ';'; -- comment;\nCREATE TABLE t(a INT);"
        self.assertEqual(len(split_sql(sql)), 2)
        translated = translate_mysql_ddl_for_sqlite(
            "CREATE TABLE t(a INT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        )
        self.assertNotIn("ENGINE=InnoDB", translated)

    def test_old_retired_generations_are_pruned(self):
        self.fixture.add(REPO, A)
        for index in range(8):
            result = cp.project(
                self.fixture.publisher_db,
                self.fixture.site,
                self.conn,
                snapshot_digest=f"{index + 1:064x}",
            )
        self.assertEqual(result["active_generation"], 8)
        self.assertEqual(self.counts("catalog_generations"), 5)
        self.assertEqual(self.counts("catalog_repositories"), 5)
        generations = {
            int(row["generation"])
            for row in self.conn.execute("SELECT generation FROM catalog_generations").fetchall()
        }
        self.assertEqual(generations, {4, 5, 6, 7, 8})
        self.assertEqual(result["pruned_generations"], [3])

    def test_imports_only_verified_public_derivatives_and_allowlists(self):
        self.fixture.add(REPO, A)
        self.fixture.add(REPO, A, raw_doc(REPO, A, verdict="RED", outcome="BLOCK"), select=False)
        self.fixture.add(REPO2, A, path_kind="raw")
        self.fixture.pipeline(
            {
                "schema": "pipeline",
                "schema_version": 1,
                "as_of": TS,
                "counts": {
                    "queued": 2,
                    "in_progress": 1,
                    "failed": 99,
                    "queue_total": 120,
                    "public_repositories": 1,
                },
                "in_progress": [
                    {
                        "repo": REPO,
                        "sha": A,
                        "claimed_at": TS,
                        "expires": "2099-01-01T00:00:00Z",
                        "attempts": 3,
                        "lease": "secret-lease",
                        "priority": 1,
                        "when": TS,
                    }
                ],
                "queued": [],
                "recent": [
                    {
                        "repo": REPO,
                        "sha": A,
                        "verdict": "YELLOW",
                        "outcome": "REVIEW",
                        "action": "download",
                        "complete": True,
                        "scanned_at": TS,
                        "failure": "secret-failure",
                        "when": TS,
                    }
                ],
            }
        )
        # Private source tables must never be copied.
        with self.fixture.pub.db:
            self.fixture.pub.db.execute("CREATE TABLE IF NOT EXISTS queue(lease TEXT, token TEXT)")
            self.fixture.pub.db.execute("INSERT INTO queue VALUES('secret-lease','secret-token')")
        result = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertTrue(result["ok"])
        self.assertFalse(result["reused"])
        self.assertEqual(result["counts"]["repositories"], 2)
        self.assertEqual(result["counts"]["assessments"], 2)
        self.assertEqual(result["skipped"]["non_public_evidence"], 1)
        self.assertEqual(result["active_generation"], result["generation"])
        self.assertEqual(self.state()["cache_epoch"], 1)
        repo = self.repo_row(REPO)
        self.assertEqual(repo["status"], "verified_current")
        self.assertEqual(repo["head_sha"], A)
        self.assertEqual(repo["chosen_revision"], A)
        self.assertEqual(repo["history_total"], 2)
        raw_repo = self.repo_row(REPO2)
        self.assertEqual(raw_repo["status"], "pending")
        self.assertIsNone(raw_repo["chosen_revision"])
        self.assertEqual(raw_repo["history_total"], 0)
        assessment = self.conn.execute(
            "SELECT * FROM catalog_assessments WHERE generation=%s LIMIT 1",
            (self.state()["active_generation"],),
        ).fetchone()
        self.assertTrue(assessment["evidence_path"].startswith("evidence/"))
        public = json.loads(assessment["public_json"])
        self.assertLessEqual(set(public), cp.PUBLIC_TOP_KEYS)
        self.assertEqual(public["schema"], "public-assessment")
        self.assertNotIn("raw", public)
        pipeline_row = self.conn.execute(
            "SELECT * FROM catalog_pipeline WHERE generation=%s",
            (self.state()["active_generation"],),
        ).fetchone()
        pipeline = json.loads(pipeline_row["snapshot_json"])
        self.assertNotIn("failed", pipeline["counts"])
        self.assertNotIn("queue_total", pipeline["counts"])
        self.assertNotIn("expires", pipeline["in_progress"][0])
        self.assertNotIn("lease", pipeline["in_progress"][0])
        self.assertNotIn("attempts", pipeline["in_progress"][0])
        self.assertNotIn("failure", pipeline["recent"][0])
        # No private marker leaked into any projected row.
        for table in ("catalog_repositories", "catalog_assessments", "catalog_pipeline"):
            for row in self.conn.execute(f"SELECT * FROM {table}").fetchall():
                text = json.dumps(row, default=str)
                self.assertNotIn("secret-lease", text)
                self.assertNotIn("secret-token", text)
                self.assertNotIn("secret-failure", text)

    def test_duplicate_import_is_idempotent(self):
        self.fixture.add(REPO, A)
        first = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        second = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertFalse(first["reused"])
        self.assertTrue(second["reused"])
        self.assertEqual(first["generation"], second["generation"])
        self.assertEqual(first["active_generation"], second["active_generation"])
        self.assertEqual(self.counts("catalog_repositories"), 1)
        self.assertEqual(self.counts("catalog_assessments"), 1)
        self.assertEqual(self.counts("catalog_generations"), 1)
        self.assertEqual(self.counts("catalog_imports"), 1)
        self.assertEqual(self.state()["cache_epoch"], 1)

    def test_interrupted_write_keeps_previous_generation_and_retries(self):
        self.fixture.add(REPO, A)
        first = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.fixture.add(REPO2, A)
        original = cp._insert_rows
        calls = {"n": 0}

        def fail_after_repo(conn, generation, source):
            calls["n"] += 1
            if calls["n"] == 1:
                # Write one row, then abort mid-generation.
                conn.execute(
                    "INSERT INTO catalog_repositories(generation,host,repo_key,provider,owner,"
                    "name,head_sha,visibility,availability,status,freshness,page_path,"
                    "latest_path,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        generation,
                        "huggingface.co",
                        "owner/broken",
                        "huggingface",
                        "owner",
                        "broken",
                        None,
                        "public",
                        "available",
                        "never_resolved",
                        "never_resolved",
                        "repo/huggingface.co/owner/broken.html",
                        "v1/repos/huggingface.co/owner/broken/latest.json",
                        TS,
                    ),
                )
                raise RuntimeError("simulated crash")
            return original(conn, generation, source)

        with mock.patch.object(cp, "_insert_rows", side_effect=fail_after_repo):
            with self.assertRaises(cp.ProjectionError):
                cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertEqual(self.state()["active_generation"], first["generation"])
        failed = self.conn.execute(
            "SELECT status FROM catalog_generations WHERE generation!=%s",
            (first["generation"],),
        ).fetchone()
        self.assertEqual(failed["status"], "failed")
        # The partial row was rolled back with the failed staging transaction.
        self.assertEqual(self.counts("catalog_repositories"), 1)
        retry = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertFalse(retry["reused"])
        self.assertEqual(retry["active_generation"], retry["generation"])
        self.assertEqual(retry["counts"]["repositories"], 2)
        self.assertEqual(self.state()["cache_epoch"], 2)

    def test_resume_staging_generation_after_crash_before_failure_record(self):
        self.fixture.add(REPO, A)
        apply_migrations(self.conn, cp.MIGRATIONS_DIR)
        digest = cp._source_digest(cp._load_source(self.fixture.publisher_db, self.fixture.site))
        with self.conn.transaction():
            self.conn.execute(
                "INSERT INTO catalog_generations(generation,status,snapshot_digest,"
                "source_snapshot_digest,created_at,counts_json) VALUES(1,'staging',%s,%s,%s,'{}')",
                (digest, digest, TS),
            )
            self.conn.execute(
                "INSERT INTO catalog_imports(snapshot_digest,generation,status,started_at) "
                "VALUES(%s,1,'staging',%s)",
                (digest, TS),
            )
        result = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertFalse(result["reused"])
        self.assertEqual(result["generation"], 1)
        self.assertEqual(result["active_generation"], 1)
        self.assertEqual(self.counts("catalog_generations"), 1)
        self.assertEqual(self.counts("catalog_repositories"), 1)

    def test_stale_heads_withdrawals_and_cache_invalidation(self):
        self.fixture.add(REPO, A)
        gen1 = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertEqual(self.repo_row()["status"], "verified_current")
        # New observed head without assessment is pending, not stale green.
        self.fixture.pub.observe(REPO, B)
        gen2 = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        row = self.repo_row()
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["status_reason"], "new_head_unassessed")
        self.assertEqual(row["head_sha"], B)
        self.assertIsNone(row["chosen_revision"])
        self.assertEqual(row["history_total"], 1)
        self.assertEqual(gen2["cache_epoch"], gen1["cache_epoch"] + 1)
        # New evidence for B becomes current.
        self.fixture.add(REPO, B)
        cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertEqual(self.repo_row()["status"], "verified_current")
        self.assertEqual(self.repo_row()["chosen_revision"], B)
        # Withdrawal removes current selection and records the withdrawal.
        self.fixture.pub.withdraw(REPO, "publisher request")
        gen4 = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        row = self.repo_row()
        self.assertEqual(row["status"], "withdrawn")
        self.assertEqual(row["availability"], "withdrawn")
        self.assertEqual(row["withdrawn_reason"], "publisher request")
        self.assertIsNone(row["chosen_revision"])
        self.assertEqual(row["history_total"], 2)
        withdrawal = self.conn.execute(
            "SELECT * FROM catalog_withdrawals WHERE generation=%s",
            (gen4["active_generation"],),
        ).fetchone()
        self.assertEqual(withdrawal["reason"], "publisher request")
        self.assertEqual(gen4["cache_epoch"], 4)

    def test_invalid_public_derivatives_fail_closed(self):
        rid = self.fixture.add(REPO, A)
        first = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        row = self.fixture.pub.db.execute(
            "SELECT path, public_digest FROM evidence WHERE id=?", (rid,)
        ).fetchone()
        path = self.fixture.site / row["path"]
        original = path.read_bytes()
        # Digest mismatch.
        path.write_bytes(original + b" ")
        with self.assertRaises(cp.ProjectionError):
            cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertEqual(self.state()["active_generation"], first["generation"])
        # Valid digest but non-allowlisted field.
        doc = json.loads(original)
        doc["raw"] = "secret-raw-bytes"
        tampered = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        path.write_bytes(tampered)
        new_digest = hashlib.sha256(tampered).hexdigest()
        with self.fixture.pub.db:
            self.fixture.pub.db.execute(
                "UPDATE evidence SET public_digest=? WHERE id=?", (new_digest, rid)
            )
        with self.assertRaises(cp.ProjectionError) as ctx:
            cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        self.assertIn("non-allowlisted", str(ctx.exception))
        self.assertEqual(self.state()["active_generation"], first["generation"])

    def test_rebuild_from_verified_snapshot_and_corruption(self):
        self.fixture.add(REPO, A)
        self.fixture.add(REPO2, A)
        self.fixture.pipeline(
            {
                "schema": "pipeline",
                "schema_version": 1,
                "as_of": TS,
                "counts": {"queued": 1},
                "in_progress": [],
                "queued": [],
                "recent": [],
            }
        )
        self.fixture.close()
        data_dir = self.root / "data"
        (data_dir / "vault").mkdir(parents=True)
        shutil.copy2(self.fixture.publisher_db, data_dir / "vault" / "publisher.sqlite3")
        shutil.copytree(self.fixture.site, data_dir / "site")
        state_db = sqlite3.connect(data_dir / "state.sqlite3")
        state_db.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)")
        state_db.commit()
        state_db.close()
        dest = self.root / "backup"
        dest.mkdir()
        with mock.patch.dict(os.environ, {"RB_BACKUP_SIGNING_KEY": "fixture-key"}):
            made = backup_mod.backup(data_dir, dest, now=TS, reserve_gib=0, require_signature=True)
            snapshot = Path(made["backup"])
            verified = cp.verify_snapshot(snapshot, require_signature=True)
            self.assertTrue(verified["signed"])
            fresh = connect_sqlite()
            self.addCleanup(fresh.close)
            result = cp.rebuild_from_snapshot(
                snapshot, fresh, require_signature=True, now=1_795_000_000
            )
            self.assertEqual(result["counts"]["repositories"], 2)
            self.assertEqual(result["snapshot"]["inventory_digest"], result["snapshot_digest"])
            self.assertEqual(
                fresh.execute("SELECT active_generation FROM catalog_state").fetchone()[
                    "active_generation"
                ],
                result["generation"],
            )
            # Corrupt a copied object and require fail-closed verification.
            evidence_file = next((snapshot / "site" / "evidence").rglob("*.json"))
            evidence_file.write_bytes(evidence_file.read_bytes() + b"!")
            with self.assertRaises(cp.ProjectionError):
                cp.verify_snapshot(snapshot, require_signature=True)
            with self.assertRaises(cp.ProjectionError):
                cp.verify_snapshot(snapshot, require_signature=False)

    def test_projected_history_paginates_deterministically(self):
        for index in range(3):
            sha = f"{index + 1:040x}"
            scanned = f"2026-12-1{index + 1}T10:00:00Z"
            doc = raw_doc(REPO, sha)
            doc["meta"]["scanned_at"] = scanned
            self.fixture.add(REPO, sha, doc)
        cp.project(self.fixture.publisher_db, self.fixture.site, self.conn)
        generation = self.state()["active_generation"]
        first = self.conn.execute(
            "SELECT revision FROM catalog_assessments WHERE generation=%s AND repo_key=%s "
            "ORDER BY scanned_at DESC, revision ASC LIMIT %s OFFSET %s",
            (generation, REPO, 2, 0),
        ).fetchall()
        second = self.conn.execute(
            "SELECT revision FROM catalog_assessments WHERE generation=%s AND repo_key=%s "
            "ORDER BY scanned_at DESC, revision ASC LIMIT %s OFFSET %s",
            (generation, REPO, 2, 2),
        ).fetchall()
        self.assertEqual([row["revision"] for row in first], [f"{3:040x}", f"{2:040x}"])
        self.assertEqual([row["revision"] for row in second], [f"{1:040x}"])
        self.assertEqual(len({row["revision"] for row in first + second}), 3)

    def test_snapshot_rejects_unlisted_files_and_symlinks(self):
        root = self.root / "unlisted"
        root.mkdir()
        target = root / "a.txt"
        target.write_text("a", encoding="utf-8")
        digest = hashlib.sha256(b"a").hexdigest()
        (root / "inventory.json").write_text(
            json.dumps(
                {
                    "schema": "service-backup",
                    "schema_version": 1,
                    "files": [{"path": "a.txt", "size": 1, "sha256": digest}],
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(cp.verify_snapshot(root, require_signature=False)["files"], 1)
        (root / "extra.txt").write_text("extra", encoding="utf-8")
        with self.assertRaises(cp.ProjectionError) as ctx:
            cp.verify_snapshot(root, require_signature=False)
        self.assertIn("unlisted snapshot file", str(ctx.exception))
        (root / "extra.txt").unlink()
        (root / "link.txt").symlink_to(target)
        with self.assertRaises(cp.ProjectionError) as ctx:
            cp.verify_snapshot(root, require_signature=False)
        self.assertIn("symlink", str(ctx.exception))

    def test_unsigned_snapshot_rejected_when_signature_required(self):
        root = self.root / "plain"
        root.mkdir()
        (root / "inventory.json").write_text(
            json.dumps({"schema": "service-backup", "schema_version": 1, "files": []}),
            encoding="utf-8",
        )
        with self.assertRaises(cp.ProjectionError) as ctx:
            cp.verify_snapshot(root, require_signature=True)
        self.assertIn("RB_BACKUP_SIGNING_KEY", str(ctx.exception))
        with self.assertRaises(cp.ProjectionError):
            cp.verify_snapshot(root, require_signature=False)


if __name__ == "__main__":
    unittest.main()
