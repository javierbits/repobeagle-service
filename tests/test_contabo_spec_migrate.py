import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from ops.contabo_spec_migrate import SpecMigrationError, migrate_spec
from rb_service.db import State
from rb_service.publish import Publisher
from rb_service.sources import identity, legacy, target
from rb_service.specs import fingerprint

REPO = "owner/model"
A = "a" * 40
TS = "2026-12-22T12:00:00Z"


def spec_doc(platform):
    return {
        "image": "ghcr.io/javierbits/repobeagle@sha256:" + "a" * 64,
        "network": "rb-restricted-contabo",
        "proxy": "http://rb-contabo-relay:3128",
        "platform": platform,
        "selection": "repository",
        "ruleset": "92559dde022f",
        "toolchain": "fe41595ee23898b9355627256d2663d5b79ad161",
        "scanner_version": "1.206.0",
        "policy": "builtin",
        "profile": "balanced",
        "args": ["--consumer", "--action", "download"],
    }


OLD = fingerprint(spec_doc("linux/arm64"))
NEW = fingerprint(spec_doc("linux/amd64"))


def report():
    return {
        "schema": "report",
        "schema_version": 2,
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
        "findings": [],
        "meta": {
            "target": target(REPO),
            "commit": A,
            "scanned_at": TS,
            "complete": True,
            "ruleset": "r1",
            "ruleset_version": "1",
            "profile": "balanced",
            "pii_redacted": True,
            "tools": {"agent": {"ok": True}},
            "action": "download",
            "outcome": "REVIEW",
        },
    }


class SpecMigrationTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state_path = self.root / "state.sqlite3"
        self.publisher_path = self.root / "publisher.sqlite3"
        self.site = self.root / "site"
        self.spec_path = self.root / "spec.json"
        self.spec_path.write_text(json.dumps(spec_doc("linux/amd64")), encoding="utf-8")
        self.state = State(self.state_path, OLD)
        self.addCleanup(self.state.close)
        self.state.upsert_repo(REPO, A, None)
        self.state.enqueue(REPO, A, spec=OLD)
        self.pub = Publisher(self.publisher_path, self.site)
        self.addCleanup(self.pub.db.close)
        raw = json.dumps(report()).encode()
        self.pub.observe(REPO, A)
        self.pub._add(
            REPO,
            A,
            raw,
            b"sig",
            f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json",
            alias=legacy(REPO),
        )
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,head=?,state_generation=0,state_visibility='public',"
                "dirty=1,generation=generation+1 WHERE repo=?",
                (rid, A, REPO),
            )
            self.pub.db.execute(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('spec',?)", (OLD,)
            )
            offset = self.state.conn.execute("SELECT COALESCE(max(id),0) FROM changes").fetchone()[
                0
            ]
            self.pub.db.execute(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('checkpoint',?)",
                (
                    json.dumps(
                        {
                            "id": self.state.get_meta("catalog_id"),
                            "spec": OLD,
                            "offset": offset,
                        }
                    ),
                ),
            )

    def test_migration_preserves_selected_evidence_and_moves_queue(self):
        result = migrate_spec(
            self.state_path,
            self.publisher_path,
            self.site,
            self.spec_path,
            old_spec=OLD,
            now=TS,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["new_spec"], NEW)
        self.assertEqual(result["queue_migrated"], 1)
        self.assertEqual(result["chosen_before"], 1)
        self.assertEqual(result["chosen_after"], 1)
        rows = self.state.conn.execute(
            "SELECT spec FROM queue WHERE repo=? AND sha=?", (REPO, A)
        ).fetchall()
        self.assertEqual([r[0] for r in rows], [NEW])
        settings = dict(self.pub.db.execute("SELECT key,value FROM settings").fetchall())
        self.assertEqual(settings["spec"], NEW)
        self.assertEqual(json.loads(settings["checkpoint"])["spec"], NEW)
        # A no-op sync under the new spec must not clear the retained evidence.
        state = State(self.state_path, NEW)
        try:
            publisher = Publisher(self.publisher_path, self.site)
            try:
                publisher.sync(state)
                chosen = publisher.db.execute(
                    "SELECT chosen FROM catalog WHERE repo=?", (REPO,)
                ).fetchone()[0]
                self.assertIsNotNone(chosen)
            finally:
                publisher.db.close()
        finally:
            state.close()

    def test_invalid_spec_or_mismatched_publisher_rejected(self):
        self.spec_path.write_text("not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            migrate_spec(
                self.state_path,
                self.publisher_path,
                self.site,
                self.spec_path,
                old_spec=OLD,
            )
        self.spec_path.write_text(json.dumps(spec_doc("linux/amd64")), encoding="utf-8")
        with self.pub.db:
            self.pub.db.execute("UPDATE settings SET value=? WHERE key='spec'", ("c" * 64,))
        with self.assertRaises(SpecMigrationError):
            migrate_spec(
                self.state_path,
                self.publisher_path,
                self.site,
                self.spec_path,
                old_spec=OLD,
            )


if __name__ == "__main__":
    unittest.main()
