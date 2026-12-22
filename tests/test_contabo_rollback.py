import fcntl
import json
import os
import tempfile
import unittest
from pathlib import Path

from ops import contabo_rollback
from ops.contabo_rollback import (
    RollbackError,
    list_generations,
    rollback_projection,
    verify_generation,
)
from rb_service import catalog_projection as cp
from rb_service.sqlcompat import apply_migrations, connect_sqlite

TS = "2026-12-22T12:00:00Z"
HEX_A = "a" * 64
HEX_B = "b" * 64


def counts(**overrides):
    base = {
        "repositories": 0,
        "revisions": 0,
        "assessments": 0,
        "withdrawals": 0,
        "pipeline": 1,
    }
    base.update(overrides)
    return base


class ContaboRollbackTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.db_path = self.root / "catalog.sqlite3"
        self.conn = connect_sqlite(self.db_path)
        self.addCleanup(self.conn.close)
        apply_migrations(self.conn, cp.MIGRATIONS_DIR)
        self.add_generation(2, "active", counts(), HEX_B)
        self.add_generation(1, "retired", counts(), HEX_A)
        self.conn.execute(
            "INSERT INTO catalog_state(id, active_generation, cache_epoch, updated_at) "
            "VALUES(1,2,5,%s)",
            (TS,),
        )
        self.conn.commit()

    def add_generation(self, generation, status, count_doc, manifest=HEX_A, *, pipeline=True):
        self.conn.execute(
            "INSERT INTO catalog_generations(generation, status, snapshot_digest, "
            "source_snapshot_digest, created_at, activated_at, counts_json, manifest_digest) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                generation,
                status,
                "c" * 64,
                "d" * 64,
                TS,
                TS if status in ("active", "retired") else None,
                json.dumps(count_doc, sort_keys=True, separators=(",", ":")),
                manifest,
            ),
        )
        if pipeline:
            self.conn.execute(
                "INSERT INTO catalog_pipeline(generation, as_of, digest, snapshot_json) "
                "VALUES(%s,%s,%s,%s)",
                (generation, TS, "e" * 64, "{}"),
            )
        self.conn.commit()

    def test_rollback_switches_generation_atomically_and_is_idempotent(self):
        result = rollback_projection(
            self.conn, 1, expected_active_generation=2, now="2026-12-22T12:05:00Z"
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["changed"])
        self.assertEqual(result["active_generation"], 1)
        self.assertEqual(result["previous_generation"], 2)
        self.assertEqual(result["cache_epoch"], 6)
        state = self.conn.execute("SELECT * FROM catalog_state WHERE id=1").fetchone()
        self.assertEqual(state["active_generation"], 1)
        self.assertEqual(state["cache_epoch"], 6)
        rows = self.conn.execute(
            "SELECT generation, status FROM catalog_generations ORDER BY generation"
        ).fetchall()
        self.assertEqual(
            [(int(r["generation"]), r["status"]) for r in rows],
            [(1, "active"), (2, "retired")],
        )
        again = rollback_projection(self.conn, 1, now="2026-12-22T12:06:00Z")
        self.assertFalse(again["changed"])
        self.assertEqual(again["cache_epoch"], 6)
        listed = list_generations(self.conn)
        self.assertEqual([item["generation"] for item in listed], [2, 1])

    def test_rollback_refuses_incomplete_or_non_retained_generation(self):
        self.conn.execute(
            "UPDATE catalog_generations SET counts_json=%s WHERE generation=1",
            (json.dumps(counts(repositories=1)),),
        )
        self.conn.commit()
        with self.assertRaises(RollbackError) as ctx:
            rollback_projection(self.conn, 1)
        self.assertIn("row counts do not match", str(ctx.exception))

        self.conn.execute("UPDATE catalog_generations SET status='staging' WHERE generation=1")
        self.conn.commit()
        with self.assertRaises(RollbackError) as ctx:
            rollback_projection(self.conn, 1)
        self.assertIn("not retained", str(ctx.exception))

        self.conn.execute("UPDATE catalog_generations SET status='retired' WHERE generation=1")
        self.conn.execute("DELETE FROM catalog_pipeline WHERE generation=1")
        self.conn.commit()
        with self.assertRaises(RollbackError) as ctx:
            rollback_projection(self.conn, 1)
        self.assertIn("row counts do not match", str(ctx.exception))

        with self.assertRaises(RollbackError) as ctx:
            rollback_projection(self.conn, 99)
        self.assertIn("does not exist", str(ctx.exception))

    def test_rollback_requires_fenced_writer_and_expected_state(self):
        with self.assertRaises(RollbackError) as ctx:
            rollback_projection(self.conn, 1, expected_active_generation=1)
        self.assertIn("active generation changed", str(ctx.exception))

        lock_path = self.root / "writer.lock"
        with lock_path.open("a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(RollbackError) as ctx:
                rollback_projection(self.conn, 1, data_dir=self.root)
            self.assertIn("writer is busy", str(ctx.exception))
        result = rollback_projection(self.conn, 1, data_dir=self.root)
        self.assertTrue(result["changed"])
        # Lock is released after success and can be reacquired.
        with lock_path.open("a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def test_verify_generation_rejects_invalid_digests_and_counts(self):
        self.conn.execute("UPDATE catalog_generations SET manifest_digest='bad' WHERE generation=1")
        self.conn.commit()
        with self.assertRaises(RollbackError) as ctx:
            verify_generation(self.conn, 1)
        self.assertIn("invalid manifest_digest", str(ctx.exception))

        self.conn.execute(
            "UPDATE catalog_generations SET manifest_digest=%s, counts_json=%s WHERE generation=1",
            (HEX_A, json.dumps(counts(pipeline=0))),
        )
        self.conn.commit()
        with self.assertRaises(RollbackError) as ctx:
            verify_generation(self.conn, 1)
        self.assertIn("pipeline count must be 1", str(ctx.exception))

    def test_cli_list_and_rollback(self):
        code = contabo_rollback.main(
            ["list", "--sqlite-db", str(self.db_path), "--dsn-env", "MISSING_DSN"]
        )
        self.assertEqual(code, 0)
        code = contabo_rollback.main(
            [
                "rollback",
                "--sqlite-db",
                str(self.db_path),
                "--to-generation",
                "1",
                "--now",
                "2026-12-22T12:05:00Z",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            self.conn.execute("SELECT active_generation FROM catalog_state WHERE id=1").fetchone()[
                "active_generation"
            ],
            1,
        )
        self.assertEqual(
            contabo_rollback.main(
                [
                    "rollback",
                    "--sqlite-db",
                    str(self.db_path),
                    "--to-generation",
                    "99",
                ]
            ),
            1,
        )
        env = os.environ.pop("MISSING_DSN", None)
        try:
            self.assertEqual(contabo_rollback.main(["list", "--dsn-env", "MISSING_DSN"]), 1)
        finally:
            if env is not None:
                os.environ["MISSING_DSN"] = env


if __name__ == "__main__":
    unittest.main()
