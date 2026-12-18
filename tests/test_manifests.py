import sqlite3
import tempfile
import unittest
from pathlib import Path

from rb_service import manifests
from rb_service.manifests import ManifestEntry
from rb_service.providers.base import Budget, ManifestResult, RepoRef, utc_iso

REPO = "owner/model"
SHA_A = "a" * 40
SHA_B = "b" * 40


def entry(path, *, size=10, digest="1" * 64, lfs=False, kind="file", **kwargs):
    return ManifestEntry(
        path=path,
        kind=kind,
        size=size,
        lfs_sha256=digest if lfs else None,
        provider_digest=digest,
        digest_algorithm="sha256",
        identity_quality="lfs_sha256" if lfs else "provider_sha256",
        **kwargs,
    )


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        manifests.init_schema(self.db)

    def store(self, entries, *, sha=SHA_A, complete=True, reason=None, observed_at=None, visibility="public"):
        return manifests.store_manifest(
            self.db,
            repo_id=REPO,
            sha=sha,
            adapter_version="test-v1",
            observed_at=observed_at or utc_iso(1800000000),
            visibility=visibility,
            complete=complete,
            reason=reason,
            entries=entries,
        )

    def test_path_validation_and_normalized_collisions(self):
        bad_paths = [
            "",
            "/abs",
            "trailing/",
            "a//b",
            "a/./b",
            "a/../b",
            "a\\b",
            "a\x00b",
            "a/\x01b",
            "x" * 256,
            "a/" * 129 + "b",
        ]
        for path in bad_paths:
            with self.assertRaises(ValueError, msg=path):
                manifests.validate_path(path)
        # NFD vs NFC normalized collision.
        with self.assertRaisesRegex(ValueError, "normalized path collision"):
            manifests.normalize_entries(
                [entry("caf\u00e9.txt"), entry("cafe\u0301.txt")], complete=True
            )
        # Case-insensitive normalized collision.
        with self.assertRaisesRegex(ValueError, "normalized path collision"):
            manifests.normalize_entries([entry("Model.bin"), entry("model.bin")], complete=True)
        # Exact duplicate path.
        with self.assertRaisesRegex(ValueError, "duplicate manifest path"):
            manifests.normalize_entries([entry("a.bin"), entry("a.bin")], complete=True)

    def test_size_oid_and_completeness_validation(self):
        for bad in (
            ManifestEntry("x.bin", "file", -1),
            ManifestEntry("x.bin", "file", 2**63),
            ManifestEntry("x.bin", "file", True),
            ManifestEntry("x.bin", "file", 1, digest_algorithm="md5", provider_digest="1" * 64),
            ManifestEntry("x.bin", "file", 1, lfs_sha256="short", digest_algorithm="sha256", provider_digest="1" * 64),
            ManifestEntry("x.bin", "file", 1, digest_algorithm="sha256", provider_digest="1" * 40),
            ManifestEntry("x.bin", "other", 1),
        ):
            with self.assertRaises(ValueError):
                manifests.validate_entry(bad)
        # Complete manifests require file sizes; incomplete attempts may omit them.
        with self.assertRaises(ValueError):
            manifests.normalize_entries(
                [ManifestEntry("x.bin", "file", None, digest_algorithm="sha256", provider_digest="1" * 64)],
                complete=True,
            )
        normalized, _, _ = manifests.normalize_entries(
            [ManifestEntry("x.bin", "file", None, digest_algorithm="sha256", provider_digest="1" * 64)],
            complete=False,
        )
        self.assertEqual(len(normalized), 1)

    def test_deterministic_digest_ordering_and_immutability(self):
        entries = [entry("b/model.gguf", lfs=True), entry("a/config.json")]
        digest_a = manifests.compute_tree_digest(entries)
        digest_b = manifests.compute_tree_digest(list(reversed(entries)))
        self.assertEqual(digest_a, digest_b)

        first = self.store(entries, observed_at="2026-12-17T00:00:00Z")
        second = self.store(list(reversed(entries)), observed_at="2026-12-18T00:00:00Z")
        self.assertEqual(first.manifest_id, second.manifest_id)
        self.assertEqual(first.tree_digest, second.tree_digest)
        self.assertEqual(
            [e.path for e in first.entries], ["a/config.json", "b/model.gguf"]
        )
        count = self.db.execute("SELECT count(*) FROM manifests").fetchone()[0]
        self.assertEqual(count, 1)
        # Incomplete attempts are recorded separately and excluded from complete history.
        incomplete = self.store(
            entries[:1], complete=False, reason="page_budget_exhausted", sha=SHA_B
        )
        self.assertFalse(incomplete.complete)
        complete = manifests.latest_complete(self.db, REPO)
        self.assertEqual([m.manifest_id for m in complete], [first.manifest_id])
        # Same manifest id with different content cannot overwrite immutable bytes.
        self.db.execute(
            "UPDATE manifest_items SET size=999 WHERE manifest_id=?",
            (first.manifest_id,),
        )
        self.db.commit()
        with self.assertRaises(ValueError):
            self.store(entries, observed_at="2026-12-19T00:00:00Z")

    def test_items_unique_and_no_filesystem_paths_created(self):
        weird = "owner@github.com/../escape/name"
        stored = self.store([entry("safe/nested/file.bin", lfs=True)])
        row = self.db.execute(
            "SELECT path, kind, size FROM manifest_items WHERE manifest_id=?",
            (stored.manifest_id,),
        ).fetchone()
        self.assertEqual(tuple(row), ("safe/nested/file.bin", "file", 10))
        # Provider names are never turned into filesystem paths.
        with tempfile.TemporaryDirectory() as td:
            conn = sqlite3.connect(Path(td) / "sidecar.db")
            manifests.init_schema(conn)
            manifests.store_manifest(
                conn,
                repo_id="owner@github.com/model",
                sha=SHA_A,
                adapter_version="test-v1",
                observed_at=utc_iso(1800000000),
                visibility="public",
                complete=True,
                reason=None,
                entries=[entry("model.gguf", lfs=True)],
            )
            conn.close()
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ["sidecar.db"])
        # Duplicate manifest_id/path is prevented by the primary key.
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO manifest_items VALUES(?,?,?,?,?,?,?,?,?)",
                (stored.manifest_id, "safe/nested/file.bin", "file", 1, None, None, None, None, "unknown"),
            )

    def test_fetch_manifest_pagination_budget_and_loops(self):
        class FakeAdapter:
            adapter_version = "fake-v1"

            def __init__(self, pages):
                self.pages = pages
                self.calls = []

            def manifest(self, ref, sha, cursor, budget):
                self.calls.append(cursor)
                return self.pages[cursor]

        ref = RepoRef.from_key(REPO)
        pages = {
            None: ManifestResult(
                repo=ref,
                sha=SHA_A,
                entries=[entry("a.bin", lfs=True)],
                next_cursor="page2",
                complete=True,
                visibility="public",
            ),
            "page2": ManifestResult(
                repo=ref,
                sha=SHA_A,
                entries=[entry("b.bin", lfs=True)],
                next_cursor=None,
                complete=True,
                visibility="public",
            ),
        }
        result = manifests.fetch_manifest(FakeAdapter(pages), REPO, SHA_A, Budget(max_pages=5))
        self.assertTrue(result.complete)
        self.assertEqual([e.path for e in result.entries], ["a.bin", "b.bin"])

        # Page budget exhaustion is explicit and incomplete.
        result = manifests.fetch_manifest(FakeAdapter(pages), REPO, SHA_A, Budget(max_pages=1))
        self.assertFalse(result.complete)
        self.assertEqual(result.error_class, "budget_exceeded")
        self.assertEqual(result.reason, "page_budget_exhausted")

        # Looping cursors are rejected.
        loop_pages = {
            None: ManifestResult(
                repo=ref, sha=SHA_A, entries=[entry("a.bin", lfs=True)],
                next_cursor="same", complete=True, visibility="public",
            ),
            "same": ManifestResult(
                repo=ref, sha=SHA_A, entries=[entry("b.bin", lfs=True)],
                next_cursor="same", complete=True, visibility="public",
            ),
        }
        looped = manifests.fetch_manifest(FakeAdapter(loop_pages), REPO, SHA_A, Budget(max_pages=5))
        self.assertFalse(looped.complete)
        self.assertIn("loop", looped.reason)

        # Provider error results stay typed.
        error_pages = {
            None: ManifestResult(
                repo=ref, sha=SHA_A, complete=False, reason="rate limited",
                error_class="rate_limited", retry_after=123.0, visibility="public",
            )
        }
        errored = manifests.fetch_manifest(FakeAdapter(error_pages), REPO, SHA_A, Budget())
        self.assertFalse(errored.complete)
        self.assertEqual(errored.error_class, "rate_limited")
        self.assertEqual(errored.retry_after, 123.0)


if __name__ == "__main__":
    unittest.main()
