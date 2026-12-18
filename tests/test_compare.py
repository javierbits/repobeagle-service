import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from rb_service import compare, manifests
from rb_service.compare import compare_manifests, dry_run, path_family
from rb_service.manifests import ManifestEntry
from rb_service.providers import HttpTransport, RepoRef
from rb_service.providers.base import (
    HeadResult,
    HttpResponse,
    ManifestResult,
    utc_iso,
)

REPO = "owner/model"
SHA_A = "a" * 40
SHA_B = "b" * 40
TS = utc_iso(1800000000)


def e(path, *, size=10, digest="1" * 64, lfs=True, kind="file", **kw):
    return ManifestEntry(
        path=path,
        kind=kind,
        size=size,
        lfs_sha256=digest if lfs else None,
        provider_digest=digest,
        digest_algorithm="sha256" if digest else None,
        identity_quality="lfs_sha256" if lfs else "unknown",
        **kw,
    )


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        manifests.init_schema(self.conn)

    def store(self, entries, *, sha=SHA_A, complete=True, reason=None, repo=REPO, visibility="public", observed=TS):
        return manifests.store_manifest(
            self.conn,
            repo_id=repo,
            sha=sha,
            adapter_version="test-v1",
            observed_at=observed,
            visibility=visibility,
            complete=complete,
            reason=reason,
            entries=entries,
        )

    def test_baseline_and_deterministic_identical_snapshots(self):
        first = self.store([e("model.gguf", digest="2" * 64), e("README.md", digest="3" * 64, lfs=False)])
        doc = compare_manifests(None, first)
        self.assertEqual(doc["classification"], "baseline")
        self.assertIn("baseline", doc["flags"])
        self.assertTrue(doc["policy"]["requires_scan"])
        self.assertEqual(doc["policy"]["reuse_scope"], "none")

        again = self.store(
            [e("model.gguf", digest="2" * 64), e("README.md", digest="3" * 64, lfs=False)],
            observed="2026-12-18T00:00:00Z",
        )
        d1 = compare_manifests(first, again)
        d2 = compare_manifests(first, again)
        self.assertEqual(d1, d2)
        self.assertEqual(d1["classification"], "content_equivalent")
        self.assertEqual(d1["policy"]["reuse_scope"], "content_only")
        self.assertTrue(d1["policy"]["requires_new_revision_binding"])
        self.assertIn("same_revision", d1["reason_codes"])
        # Observed timestamp is not part of the deterministic comparison.
        self.assertNotIn("observed_at", d1["to"])

    def test_weight_same_size_replacement_add_remove_and_shard(self):
        old = self.store([e("model.safetensors", digest="1" * 64, size=100)])
        same_size = self.store(
            [e("model.safetensors", digest="2" * 64, size=100)], sha=SHA_B
        )
        doc = compare_manifests(old, same_size)
        self.assertEqual(doc["classification"], "weight_change")
        self.assertIn("weight_replaced", doc["flags"])
        self.assertTrue(doc["policy"]["requires_scan"])
        self.assertEqual(doc["changes"]["changed"][0]["old"]["digest"], "1" * 64)

        shard = self.store(
            [
                e("model-00001-of-00002.safetensors", digest="5" * 64, size=100),
                e("model-00002-of-00002.safetensors", digest="3" * 64, size=100),
            ],
            sha=SHA_B,
        )
        shard_doc = compare_manifests(old, shard)
        self.assertEqual(shard_doc["classification"], "weight_change")
        self.assertIn("shard_membership_changed", shard_doc["flags"])
        self.assertIn("weight_added", shard_doc["flags"])
        self.assertIn("weight_removed", shard_doc["flags"])

        removed = self.store([], sha=SHA_B)
        rem_doc = compare_manifests(old, removed)
        self.assertEqual(rem_doc["classification"], "weight_change")
        self.assertIn("weight_removed", rem_doc["flags"])

    def test_renames_unambiguous_and_ambiguous(self):
        old = self.store(
            [e("weights/old.gguf", digest="1" * 64, size=100), e("docs/a.md", digest="2" * 64, lfs=False)]
        )
        renamed = self.store(
            [e("weights/new.gguf", digest="1" * 64, size=100), e("docs/a.md", digest="2" * 64, lfs=False)],
            sha=SHA_B,
        )
        doc = compare_manifests(old, renamed)
        self.assertEqual(doc["classification"], "weight_change")
        self.assertIn("weight_renamed", doc["flags"])
        self.assertEqual(doc["changes"]["renamed"][0]["from"], "weights/old.gguf")
        self.assertEqual(doc["changes"]["renamed"][0]["to"], "weights/new.gguf")
        self.assertEqual(doc["counts"]["added"], 0)
        self.assertEqual(doc["counts"]["removed"], 0)

        docs_renamed = self.store(
            [e("weights/old.gguf", digest="1" * 64, size=100), e("docs/b.md", digest="2" * 64, lfs=False)],
            sha=SHA_B,
        )
        ddoc = compare_manifests(old, docs_renamed)
        self.assertEqual(ddoc["classification"], "docs_only")
        self.assertTrue(ddoc["policy"]["requires_scan"])
        self.assertEqual(ddoc["changes"]["renamed"][0]["to"], "docs/b.md")

        # Two identical-content candidates are ambiguous, not a rename.
        ambiguous = self.store(
            [e("w1.gguf", digest="1" * 64, size=100), e("w2.gguf", digest="1" * 64, size=100)],
            sha=SHA_B,
        )
        adoc = compare_manifests(old, ambiguous)
        self.assertIn("ambiguous_rename", adoc["flags"])
        self.assertEqual(adoc["counts"]["renamed"], 0)
        self.assertGreaterEqual(adoc["counts"]["added"], 2)

    def test_code_template_docs_metadata_and_priority(self):
        old = self.store(
            [
                e("model.gguf", digest="1" * 64, size=100),
                e("modeling_custom.py", digest="2" * 64, lfs=False),
                e("chat_template.jinja", digest="3" * 64, lfs=False),
                e("docs/install.md", digest="4" * 64, lfs=False),
            ]
        )
        code_only = self.store(
            [
                e("model.gguf", digest="1" * 64, size=100),
                e("modeling_custom.py", digest="9" * 64, lfs=False),
                e("chat_template.jinja", digest="3" * 64, lfs=False),
                e("docs/install.md", digest="4" * 64, lfs=False),
            ],
            sha=SHA_B,
        )
        doc = compare_manifests(old, code_only)
        self.assertEqual(doc["classification"], "code_or_loader_change")
        self.assertIn("code_or_loader_changed", doc["flags"])
        self.assertTrue(doc["policy"]["requires_scan"])

        template_only = self.store(
            [
                e("model.gguf", digest="1" * 64, size=100),
                e("modeling_custom.py", digest="2" * 64, lfs=False),
                e("chat_template.jinja", digest="8" * 64, lfs=False),
                e("docs/install.md", digest="4" * 64, lfs=False),
            ],
            sha=SHA_B,
        )
        self.assertEqual(compare_manifests(old, template_only)["classification"], "metadata_change")

        docs_only = self.store(
            [
                e("model.gguf", digest="1" * 64, size=100),
                e("modeling_custom.py", digest="2" * 64, lfs=False),
                e("chat_template.jinja", digest="3" * 64, lfs=False),
                e("docs/install.md", digest="7" * 64, lfs=False),
            ],
            sha=SHA_B,
        )
        ddoc = compare_manifests(old, docs_only)
        self.assertEqual(ddoc["classification"], "docs_only")
        # A risky command in docs still requires a fresh scan; never reuse verdict.
        self.assertTrue(ddoc["policy"]["requires_scan"])
        self.assertTrue(ddoc["policy"]["never_copy_previous_verdict"])
        self.assertEqual(ddoc["policy"]["reuse_scope"], "none")

        # Both code and weight changed: code/loader classification outranks weight.
        both = self.store(
            [
                e("model.gguf", digest="5" * 64, size=100),
                e("modeling_custom.py", digest="6" * 64, lfs=False),
                e("chat_template.jinja", digest="3" * 64, lfs=False),
                e("docs/install.md", digest="4" * 64, lfs=False),
            ],
            sha=SHA_B,
        )
        bdoc = compare_manifests(old, both)
        self.assertEqual(bdoc["classification"], "code_or_loader_change")
        self.assertIn("weight_replaced", bdoc["flags"])

    def test_metadata_sidecars_hidden_extensionless_and_empty_repo(self):
        empty = self.store([], sha=SHA_A)
        self.assertEqual(compare_manifests(None, empty)["classification"], "baseline")
        first_file = self.store([e("config.json", digest="1" * 64, lfs=False)], sha=SHA_B)
        doc = compare_manifests(empty, first_file)
        self.assertEqual(doc["classification"], "metadata_change")

        old = self.store(
            [e("config.json", digest="1" * 64, lfs=False), e(".hidden", digest="2" * 64, lfs=False)]
        )
        new = self.store(
            [
                e("config.json", digest="1" * 64, lfs=False),
                e(".hidden", digest="3" * 64, lfs=False),
                e("nested/sidecar", digest="4" * 64, lfs=False),
                e("params", digest="5" * 64, lfs=False),
            ],
            sha=SHA_B,
        )
        ndoc = compare_manifests(old, new)
        self.assertEqual(ndoc["classification"], "metadata_change")
        self.assertEqual(
            [c["path"] for c in ndoc["changes"]["added"]], ["nested/sidecar", "params"]
        )

    def test_force_push_content_equivalent_and_identity_mismatch(self):
        old = self.store([e("model.gguf", digest="1" * 64, size=100)])
        force = self.store([e("model.gguf", digest="2" * 64, size=100)], sha=SHA_B)
        doc = compare_manifests(old, force, force_push=True)
        self.assertEqual(doc["classification"], "weight_change")
        self.assertIn("force_push", doc["flags"])
        self.assertEqual(doc["policy"]["reuse_scope"], "none")

        # Same content identities at a changed revision is scoped reuse only.
        equivalent = self.store([e("model.gguf", digest="1" * 64, size=100)], sha=SHA_B)
        eq = compare_manifests(old, equivalent)
        self.assertEqual(eq["classification"], "content_equivalent")
        self.assertEqual(eq["policy"]["reuse_scope"], "content_only")
        self.assertIn("same_content_identities", eq["reason_codes"])

        # Git object identity vs provider sha256 on the same path is not comparable.
        old_git = self.store(
            [ManifestEntry("model.gguf", "file", 100, git_oid="4" * 40, provider_digest="4" * 40, digest_algorithm="git-sha1", identity_quality="git_oid")]
        )
        mismatch = compare_manifests(old_git, equivalent)
        self.assertEqual(mismatch["classification"], "unknown")
        self.assertIn("identity_mismatch", mismatch["flags"])
        self.assertTrue(mismatch["policy"]["hold_publication"])

    def test_incomplete_tree_never_reports_removals(self):
        old = self.store([e("model.gguf", digest="1" * 64, size=100), e("config.json", digest="2" * 64, lfs=False)])
        partial = self.store(
            [e("model.gguf", digest="1" * 64, size=100)],
            sha=SHA_B,
            complete=False,
            reason="page_budget_exhausted",
        )
        doc = compare_manifests(old, partial)
        self.assertEqual(doc["classification"], "unknown")
        self.assertIn("incomplete", doc["flags"])
        self.assertTrue(doc["policy"]["hold_publication"])
        self.assertFalse(doc["policy"]["requires_scan"])
        self.assertEqual(doc["counts"]["removed"], 0)
        self.assertEqual(doc["changes"]["removed"], [])

        private = self.store(
            [e("model.gguf", digest="1" * 64, size=100)],
            sha=SHA_B,
            complete=False,
            reason="private",
            visibility="private",
        )
        self.assertEqual(compare_manifests(old, private)["classification"], "unavailable")

    def test_cross_provider_names_never_merge_and_path_families(self):
        a = RepoRef.from_key("owner/model")
        b = RepoRef.from_key("owner@github.com/model")
        c = RepoRef.from_key("owner@modelscope.cn/model")
        d = RepoRef.from_key("owner@modelscope.ai/model")
        self.assertEqual(len({x.canonical_key for x in (a, b, c, d)}), 4)
        self.assertEqual(len({x.identity_key for x in (a, b, c, d)}), 4)
        other = self.store([e("model.gguf", digest="1" * 64)], repo="owner@github.com/model")
        hub = self.store([e("model.gguf", digest="1" * 64)])
        with self.assertRaises(ValueError):
            compare_manifests(other, hub)
        # Rename is explicit and keeps identity within a provider.
        renamed = a.renamed("new-owner", "new-model", provider_id="stable-1")
        self.assertTrue(renamed.same_repository(a.renamed("other", "other", provider_id="stable-1")))
        self.assertFalse(a.renamed("x", "y").same_repository(b))
        # Family matrix checks.
        self.assertEqual(path_family("model.safetensors"), "weight")
        self.assertEqual(path_family("model.safetensors.index.json"), "weight")
        self.assertEqual(path_family("model.pt"), "code_or_loader")
        self.assertEqual(path_family("requirements.txt"), "code_or_loader")
        self.assertEqual(path_family("tokenizer.json"), "metadata")
        self.assertEqual(path_family("README.md"), "docs")
        self.assertEqual(path_family("docs/install.sh"), "code_or_loader")
        self.assertEqual(path_family("link", kind="symlink"), "code_or_loader")

    def test_compare_stored_latest_two_complete(self):
        first = self.store([e("model.gguf", digest="1" * 64)], sha=SHA_A)
        second = self.store([e("model.gguf", digest="2" * 64)], sha=SHA_B, observed="2027-01-16T00:00:00Z")
        doc = compare.compare_stored(self.conn, REPO)
        self.assertEqual(doc["from"]["manifest_id"], first.manifest_id)
        self.assertEqual(doc["to"]["manifest_id"], second.manifest_id)
        self.assertEqual(doc["classification"], "weight_change")


class DryRunTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.db = Path(self.td.name) / "sidecar.sqlite3"

    def test_http_fixture_metadata_only_and_zero_jobs(self):
        model = {
            "id": "owner/model",
            "sha": SHA_A,
            "lastModified": "2026-12-17T00:00:00Z",
            "createdAt": "2026-01-01T00:00:00Z",
            "private": False,
            "gated": False,
            "disabled": False,
        }
        tree = [
            {"type": "file", "path": "model.gguf", "oid": "1" * 40, "size": 100, "lfs": {"oid": "2" * 64, "size": 100}},
            {"type": "file", "path": "config.json", "oid": "3" * 40, "size": 10},
        ]
        urls = []

        def fetcher(url, headers, timeout, max_bytes):
            urls.append(url)
            body = tree if "/tree/" in url else model
            return HttpResponse(200, {"ETag": '"v1"'}, json.dumps(body).encode(), url)

        transport = HttpTransport(fetcher=fetcher)
        result = dry_run(["owner/model"], self.db, transport=transport)
        self.assertEqual(result["jobs_enqueued"], 0)
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["classifications"], {"baseline": 1})
        self.assertEqual(result["bytes_fetched"], sum(
            len(json.dumps(tree).encode()) if "/tree/" in u else len(json.dumps(model).encode())
            for u in urls
        ))
        for url in urls:
            self.assertTrue(url.startswith("https://huggingface.co/api/models"))
            self.assertNotIn("/resolve/", url)
            self.assertNotIn("model.gguf", url)
        # Sidecar contains only manifest tables, never the scan queue.
        conn = sqlite3.connect(self.db)
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        conn.close()
        self.assertEqual(tables, {"manifests", "manifest_items"})

    def test_batch_limit_budget_cooldown_and_aggregates(self):
        calls = []

        class FakeAdapter:
            adapter_version = "fake-v1"

            def __init__(self, *, rate_limit=False, spend=0, pages=1, error=None):
                self.rate_limit = rate_limit
                self.spend = spend
                self.pages = pages
                self.error = error

            def resolve_head(self, ref, budget):
                if self.error:
                    return HeadResult(repo=ref, error_class=self.error, reason="fail", retry_after=999999.0)
                return HeadResult(repo=ref, sha=SHA_A, visibility="public")

            def manifest(self, ref, sha, cursor, budget):
                calls.append((ref.canonical_key, cursor))
                if self.spend:
                    budget.spend_bytes(self.spend)
                entries = [e("model.gguf", digest="1" * 64, size=10)]
                page_number = 1 if cursor is None else int(cursor.removeprefix("page"))
                next_cursor = (
                    f"page{page_number + 1}" if page_number < self.pages else None
                )
                return ManifestResult(
                    repo=ref, sha=sha, entries=entries if cursor is None else [],
                    next_cursor=next_cursor, complete=True, visibility="public",
                    bytes_fetched=self.spend,
                )

        # Batch limit 10: 12 candidates -> 10 processed, 2 deferred.
        candidates = [f"owner/m{i}" for i in range(12)]
        result = dry_run(
            candidates,
            self.db,
            adapters={"huggingface": FakeAdapter()},
        )
        self.assertEqual(result["processed"], 10)
        self.assertEqual(result["deferred"], 2)
        self.assertEqual(result["jobs_enqueued"], 0)
        self.assertEqual(result["classifications"], {"baseline": 10})

        # Rate limit puts the provider on cooldown for the rest of the pass.
        db2 = Path(self.td.name) / "cooldown.sqlite3"
        limited = dry_run(
            ["owner/a", "owner/b"],
            db2,
            adapters={"huggingface": FakeAdapter(error="rate_limited")},
        )
        self.assertEqual(limited["processed"], 2)
        self.assertEqual(limited["errors"]["rate_limited"], 1)
        self.assertEqual(limited["results"][1]["error_class"], "provider_cooldown")

        # Total byte budget stops further candidates; no crash.
        db3 = Path(self.td.name) / "bytes.sqlite3"
        big = dry_run(
            ["owner/a", "owner/b"],
            db3,
            adapters={"huggingface": FakeAdapter(spend=compare.DRY_RUN_MAX_TOTAL)},
        )
        self.assertEqual(big["processed"], 1)
        self.assertEqual(big["deferred"], 1)

        # Per-candidate page cap is three.
        calls.clear()
        db4 = Path(self.td.name) / "pages.sqlite3"
        paged = dry_run(
            ["owner/a"],
            db4,
            adapters={"huggingface": FakeAdapter(pages=5)},
        )
        self.assertEqual(len(calls), compare.DRY_RUN_MAX_PAGES)
        self.assertEqual(paged["results"][0]["classification"], "unknown")
        self.assertIn("incomplete", paged["results"][0]["flags"])

        # Deadline stops the pass and defers remaining candidates.
        db5 = Path(self.td.name) / "deadline.sqlite3"
        now = [0.0]

        class ClockAdapter(FakeAdapter):
            def resolve_head(self, ref, budget):
                now[0] += 70.0
                return super().resolve_head(ref, budget)

        timed = dry_run(
            ["owner/a", "owner/b"],
            db5,
            adapters={"huggingface": ClockAdapter()},
            clock=lambda: now[0],
        )
        self.assertEqual(timed["processed"], 1)
        self.assertEqual(timed["deferred"], 1)

    def test_second_observation_classifies_change(self):
        state = {"digest": "1" * 64}

        class FakeAdapter:
            adapter_version = "fake-v1"

            def resolve_head(self, ref, budget):
                return HeadResult(repo=ref, sha=SHA_B, visibility="public")

            def manifest(self, ref, sha, cursor, budget):
                return ManifestResult(
                    repo=ref,
                    sha=sha,
                    entries=[e("model.gguf", digest=state["digest"], size=10)],
                    complete=True,
                    visibility="public",
                    bytes_fetched=10,
                )

        adapter = FakeAdapter()
        first = dry_run(["owner/model"], self.db, adapters={"huggingface": adapter})
        self.assertEqual(first["results"][0]["classification"], "baseline")
        state["digest"] = "9" * 64
        second = dry_run(["owner/model"], self.db, adapters={"huggingface": adapter})
        self.assertEqual(second["results"][0]["classification"], "weight_change")
        self.assertTrue(second["results"][0]["policy"]["requires_scan"])


if __name__ == "__main__":
    unittest.main()
