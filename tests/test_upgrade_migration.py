import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rb_service.db import schema_version
from rb_service.migrate import migrate

REPO = "owner/model"
A = "a" * 40
TS = "2026-12-17T10:00:00Z"


class UpgradeMigrationTests(unittest.TestCase):
    def test_interrupted_migration_restores_pre_migration_backup(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / "interrupt.sqlite"
        conn = sqlite3.connect(path)
        conn.executescript(
            """CREATE TABLE repos(repo,last_seen_sha,last_modified,first_seen,updated_at);
            CREATE TABLE scans(id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,counts_json,complete,tools_ok,report_path,scanned_sha);
            CREATE TABLE queue(repo,sha,enqueued_at,attempts,available_at);"""
        )
        conn.execute("INSERT INTO queue VALUES(?,?,?,0,NULL)", (REPO, A, TS))
        conn.commit()
        conn.close()
        with patch("rb_service.migrate._backfill_v2", side_effect=RuntimeError("interrupted")):
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                migrate(path, True)
        conn = sqlite3.connect(path)
        try:
            self.assertEqual(schema_version(conn), 0)
            self.assertEqual(conn.execute("SELECT count(*) FROM queue").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT count(*) FROM scans").fetchone()[0], 0)
        finally:
            conn.close()
        backup = Path(str(path) + ".pre-migration-v0")
        self.assertTrue(backup.is_file())
        result = migrate(path, True)
        self.assertEqual(result["schema_version"], 4)
        self.assertTrue(Path(result["backup"]).is_file())


if __name__ == "__main__":
    unittest.main()
