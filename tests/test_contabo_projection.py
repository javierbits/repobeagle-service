import json
import tempfile
import unittest
from pathlib import Path

from rb_service import catalog_projection as cp


class ContaboProjectionCompatibilityTests(unittest.TestCase):
    def write_pipeline(self, doc):
        root = Path(self.td.name)
        path = root / "v1" / "pipeline.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")
        return root

    def base_doc(self, complete):
        return {
            "schema": "pipeline",
            "schema_version": 1,
            "as_of": "2026-12-22T12:00:00Z",
            "counts": {
                "queued": 1,
                "in_progress": 0,
                "failed": 0,
                "queue_total": 1,
                "catalog_candidates": 1,
                "deferred_candidates": 0,
                "processed_candidates": 0,
                "scans_completed": 1,
                "public_repositories": 1,
            },
            "in_progress": [],
            "queued": [],
            "recent": [
                {
                    "repo": "owner/model",
                    "sha": "a" * 40,
                    "verdict": "GREEN",
                    "outcome": "ALLOW",
                    "action": "download",
                    "complete": complete,
                    "scanned_at": "2026-12-22T12:00:00Z",
                    "when": "2026-12-22T12:00:00Z",
                }
            ],
        }

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)

    def test_sqlite_integer_complete_flag_is_normalized_to_boolean(self):
        root = self.write_pipeline(self.base_doc(1))
        loaded = cp._load_pipeline(root)
        self.assertIs(loaded["doc"]["recent"][0]["complete"], True)
        root = self.write_pipeline(self.base_doc(0))
        loaded = cp._load_pipeline(root)
        self.assertIs(loaded["doc"]["recent"][0]["complete"], False)
        root = self.write_pipeline(self.base_doc(True))
        self.assertIs(cp._load_pipeline(root)["doc"]["recent"][0]["complete"], True)

    def test_invalid_complete_flag_is_rejected(self):
        for value in (2, -1, "true", None):
            root = self.write_pipeline(self.base_doc(value))
            with self.assertRaises(cp.ProjectionError):
                cp._load_pipeline(root)

    def test_mysql_migrations_keep_case_sensitive_repository_keys(self):
        root = Path(__file__).resolve().parent.parent
        for path in sorted((root / "migrations").glob("*/*.sql")):
            for line in path.read_text(encoding="utf-8").splitlines():
                if "ENGINE=InnoDB" in line:
                    self.assertIn("COLLATE=utf8mb4_bin", line, f"{path}: {line}")


if __name__ == "__main__":
    unittest.main()
