import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rb_service import curated, hub
from rb_service.db import State

A = "a" * 40
B = "b" * 40
NOW = "2026-12-17T10:00:00Z"
LATER = "2026-12-18T10:00:00Z"


def write_lists(folder: Path, repos=(), hf=(), ms=()):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "index-repos.txt").write_text("\n".join(repos) + "\n")
    (folder / "index-huggingface.txt").write_text("\n".join(hf) + "\n")
    (folder / "index-modelscope.txt").write_text("\n".join(ms) + "\n")


class CuratedTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.folder = self.root / "tools"
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_parse_provenance_and_require_commit(self):
        write_lists(
            self.folder,
            repos=["owner/repo  # comment", "https://github.com/other/repo"],
            hf=["hf:owner/model", "owner/model"],
            ms=["ms:owner/model"],
        )
        sources, proposed = curated.parse_lists(self.folder)
        self.assertEqual(len(sources), 3)
        self.assertTrue(all(len(s["digest"]) == 64 for s in sources))
        self.assertIn("owner@github.com/repo", proposed)
        self.assertIn("other@github.com/repo", proposed)
        self.assertIn("owner/model", proposed)
        self.assertIn("owner@modelscope.ai/model", proposed)
        # Duplicate canonical identity is deduplicated.
        self.assertEqual(proposed["owner/model"], "huggingface")
        with self.assertRaises(ValueError):
            curated.import_curated(self.state, self.folder, source_commit="")

    def test_membership_diff_removal_review_next_due_and_reinstatement(self):
        write_lists(
            self.folder,
            repos=["owner/a", "owner/b"],
            hf=["hf:owner/model"],
        )
        first = curated.import_curated(self.state, self.folder, source_commit="abc1234", now=NOW)
        self.assertEqual(
            sorted(first["added"]),
            sorted(["owner@github.com/a", "owner@github.com/b", "owner/model"]),
        )
        self.assertEqual(first["removed"], [])
        members = {r["repo"]: r for r in self.state.curated_members()}
        self.assertEqual(members["owner/model"]["state"], "active")
        self.assertEqual(members["owner/model"]["next_due"], NOW)

        # Mark one member checked in the future; reordering/adding lists must not skip it.
        self.state.mark_curated_checked("owner/model", LATER, now=NOW)
        write_lists(
            self.folder,
            repos=["owner/new", "owner/a"],
            hf=["hf:owner/model"],
        )
        diff = curated.diff_membership(self.state, curated.parse_lists(self.folder)[1])
        self.assertEqual(diff["added"], ["owner@github.com/new"])
        self.assertEqual(diff["removed"], ["owner@github.com/b"])
        second = curated.import_curated(self.state, self.folder, source_commit="def5678", now=NOW)
        self.assertEqual(second["added"], ["owner@github.com/new"])
        self.assertEqual(second["removed"], ["owner@github.com/b"])
        members = {r["repo"]: r for r in self.state.curated_members()}
        # Removed entry enters review, is not deleted, and preserves history.
        self.assertEqual(members["owner@github.com/b"]["state"], "review_removed")
        self.assertEqual(members["owner@github.com/b"]["removed_at"], NOW)
        self.assertIsNone(members["owner@github.com/b"]["next_due"])
        # Existing checked entry keeps its next_due.
        self.assertEqual(members["owner/model"]["next_due"], LATER)

        # Re-adding a removed entry reinstates it.
        write_lists(
            self.folder,
            repos=["owner/new", "owner/a", "owner/b"],
            hf=["hf:owner/model"],
        )
        third = curated.import_curated(self.state, self.folder, source_commit="9999999", now=NOW)
        self.assertEqual(third["reinstated"], ["owner@github.com/b"])
        members = {r["repo"]: r for r in self.state.curated_members()}
        self.assertEqual(members["owner@github.com/b"]["state"], "active")
        self.assertIsNone(members["owner@github.com/b"]["removed_at"])

    def test_import_if_changed_skips_same_commit_and_digests(self):
        write_lists(self.folder, repos=["owner/a"], hf=["hf:owner/model"])
        first = curated.import_if_changed(self.state, self.folder, source_commit="abc1234", now=NOW)
        self.assertEqual(first["added"], ["owner/model", "owner@github.com/a"])
        second = curated.import_if_changed(
            self.state, self.folder, source_commit="abc1234", now=LATER
        )
        self.assertEqual(second["skipped"], "unchanged")
        write_lists(
            self.folder,
            repos=["owner/a", "owner/b"],
            hf=["hf:owner/model"],
        )
        third = curated.import_if_changed(
            self.state, self.folder, source_commit="abc1234", now=LATER
        )
        self.assertEqual(third["added"], ["owner@github.com/b"])
        # Reverting to an earlier list must be detected even though history rows
        # remain; then reapplying the newer list must not be skipped.
        write_lists(self.folder, repos=["owner/a"], hf=["hf:owner/model"])
        reverted = curated.import_if_changed(
            self.state, self.folder, source_commit="abc1234", now=LATER
        )
        self.assertEqual(reverted["removed"], ["owner@github.com/b"])
        write_lists(
            self.folder,
            repos=["owner/a", "owner/b"],
            hf=["hf:owner/model"],
        )
        reapplied = curated.import_if_changed(
            self.state, self.folder, source_commit="abc1234", now=LATER
        )
        self.assertEqual(reapplied["reinstated"], ["owner@github.com/b"])
        active = {
            row["name"]
            for row in self.state.conn.execute("SELECT name FROM curated_sources WHERE active=1")
        }
        self.assertEqual(active, {"repos", "huggingface", "modelscope"})

    def test_reconcile_observes_without_enqueueing_and_round_robins(self):
        write_lists(
            self.folder,
            repos=["owner/a", "owner/b"],
            hf=["hf:owner/model"],
        )
        curated.import_curated(self.state, self.folder, source_commit="abc1234", now=NOW)
        looked_up = []

        def lookup(repo):
            looked_up.append(repo)
            return A if repo != "owner/model" else B

        result = curated.reconcile_curated(
            self.state, lookup=lookup, limit=2, now=NOW, interval_seconds=3600
        )
        self.assertEqual(result["checked"], 2)
        self.assertEqual(result["observed"], 2)
        self.assertEqual(len(looked_up), 2)
        self.assertEqual(self.state.queue_size(), 0)  # discovery never enqueues
        due = self.state.due_curated_members("2026-12-17T10:00:30Z")
        # The remaining member is still due immediately; the checked ones are next due at +1h.
        self.assertEqual([r["repo"] for r in due], ["owner@github.com/b"])
        # Unavailable lookup marks visibility unavailable without deleting the member.
        result2 = curated.reconcile_curated(
            self.state,
            lookup=lambda repo: (_ for _ in ()).throw(ValueError("unavailable")),
            limit=1,
            now="2026-12-17T10:00:30Z",
            interval_seconds=3600,
        )
        self.assertEqual(result2["unavailable"], 1)
        row = self.state.repository("owner@github.com/b")
        self.assertEqual(row["visibility"], "unavailable")
        # Transient lookup failures preserve visibility and schedule retry.
        self.state.set_visibility("owner@github.com/b", "public", source="curated", observed_at=NOW)
        self.state.mark_curated_checked("owner@github.com/b", NOW, now=NOW)
        transient = curated.reconcile_curated(
            self.state,
            lookup=lambda repo: (_ for _ in ()).throw(subprocess.TimeoutExpired(["git"], 1)),
            limit=1,
            now=NOW,
            interval_seconds=3600,
        )
        self.assertEqual(transient["transient"], 1)
        self.assertEqual(self.state.repository("owner@github.com/b")["visibility"], "public")
        due = self.state.due_curated_members("2026-12-17T10:05:01Z")
        self.assertIn("owner@github.com/b", {row["repo"] for row in due})
        self.state.mark_curated_checked("owner@github.com/b", NOW, now=NOW)
        malformed = curated.reconcile_curated(
            self.state,
            lookup=lambda repo: (_ for _ in ()).throw(json.JSONDecodeError("bad", "", 0)),
            limit=1,
            now=NOW,
            interval_seconds=3600,
        )
        self.assertEqual(malformed["malformed"], 1)
        self.assertEqual(self.state.repository("owner@github.com/b")["visibility"], "public")

    def test_provider_lookup_classification(self):
        def response(payload):
            return json.dumps(payload).encode(), {}

        with mock.patch(
            "rb_service.hub._get",
            side_effect=hub.HubNotFound("404 for https://huggingface.co/api/models/a/b"),
        ):
            with self.assertRaises(curated.ProviderUnavailable) as missing:
                curated._resolve("a/b")
            self.assertEqual(missing.exception.visibility, "unavailable")
        with mock.patch("rb_service.hub._get", return_value=(b"not json", {})):
            with self.assertRaises(curated.MalformedProviderResponse):
                curated._resolve("a/b")
        with mock.patch("rb_service.hub._get", return_value=response({})):
            with self.assertRaises(curated.MalformedProviderResponse):
                curated._resolve("a/b")
        with mock.patch("rb_service.hub._get", return_value=response({"gated": True})):
            with self.assertRaises(curated.ProviderUnavailable) as gated:
                curated._resolve("a/b")
            self.assertEqual(gated.exception.visibility, "gated")
        with mock.patch("rb_service.hub._get", return_value=response({"private": True})):
            with self.assertRaises(curated.ProviderUnavailable) as private:
                curated._resolve("a/b")
            self.assertEqual(private.exception.visibility, "private")
        with mock.patch("rb_service.hub._get", return_value=response({"sha": 123})):
            with self.assertRaises(curated.MalformedProviderResponse):
                curated._resolve("a/b")
        for malformed in (
            {"private": "false", "sha": A},
            {"disabled": "false", "sha": A},
            {"gated": "false", "sha": A},
            {"gated": 1, "sha": A},
            {"private": None, "sha": A},
        ):
            with mock.patch("rb_service.hub._get", return_value=response(malformed)):
                with self.assertRaises(curated.MalformedProviderResponse):
                    curated._resolve("a/b")
        with mock.patch("rb_service.hub._get", return_value=response({"gated": "auto", "sha": A})):
            with self.assertRaises(curated.ProviderUnavailable) as gated_auto:
                curated._resolve("a/b")
            self.assertEqual(gated_auto.exception.visibility, "gated")
        with mock.patch("rb_service.hub._get", return_value=response({"sha": A})):
            self.assertEqual(curated._resolve("a/b"), A)
        with mock.patch(
            "rb_service.hub._get",
            side_effect=hub.HubError("HTTP 503 for https://huggingface.co"),
        ):
            with self.assertRaises(curated.TransientProviderError):
                curated._resolve("a/b")
        # A typed not-found from a custom lookup is authoritative, not transient.
        write_lists(self.folder, repos=["owner/a"])
        curated.import_curated(self.state, self.folder, source_commit="abc1234", now=NOW)
        result = curated.reconcile_curated(
            self.state,
            lookup=lambda repo: (_ for _ in ()).throw(hub.HubNotFound("404 for x")),
            limit=1,
            now=NOW,
        )
        self.assertEqual(result["unavailable"], 1)

    def test_malformed_visibility_preserves_existing_visibility(self):
        write_lists(self.folder, hf=["hf:owner/model"])
        curated.import_curated(self.state, self.folder, source_commit="abc1234", now=NOW)
        self.state.set_visibility("owner/model", "public", source="curated", observed_at=NOW)
        self.state.mark_curated_checked("owner/model", NOW, now=NOW)
        payload = json.dumps({"private": "false", "sha": A}).encode()
        with mock.patch("rb_service.hub._get", return_value=(payload, {})):
            result = curated.reconcile_curated(self.state, limit=1, now=NOW)
        self.assertEqual(result["malformed"], 1)
        self.assertEqual(self.state.repository("owner/model")["visibility"], "public")

    def test_real_cli_tools_lists_parse(self):
        tools = Path(__file__).resolve().parent.parent / "ops" / "tools"
        sources, proposed = curated.parse_lists(tools)
        self.assertEqual(len(sources), 3)
        self.assertIn("javierbits@github.com/repobeagle", proposed)
        self.assertIn("0xbyt4/LFM3-1.7B-Apple5-GGUF", proposed)
        self.assertIn("Qwen@modelscope.ai/Qwen3-0.6B-GGUF", proposed)
        cli_tools = Path(__file__).resolve().parent.parent.parent / "repobeagle" / "tools"
        if cli_tools.is_dir():
            _, full = curated.parse_lists(cli_tools)
            self.assertGreater(len(full), 100)


if __name__ == "__main__":
    unittest.main()
