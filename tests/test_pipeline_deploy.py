import json
import tempfile
import unittest
from pathlib import Path

from rb_service import cfdeploy, live, modes, roles
from rb_service.db import State
from rb_service.pipeline import pipeline_snapshot, refresh_pipeline, write_pipeline

A = "a" * 40
B = "b" * 40
C = "c" * 40
TS = "2026-12-17T10:00:00Z"


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_snapshot_shows_public_queue_active_and_recent_work(self):
        self.state.enqueue("owner/active", A, priority=10)
        self.state.enqueue("owner/queued", B, priority=1)
        self.state.claim(1)
        self.state.record_scan(
            repo="owner/recent",
            sha=C,
            scanned_at=TS,
            meta={"commit": C, "report_digest": "digest"},
            verdict="GREEN",
            counts={"high": 0},
            complete=True,
            tools_ok=True,
            report_path="results/owner/recent.json",
            action="download",
            outcome="ALLOW",
        )
        doc = write_pipeline(self.state, self.root / "site")
        self.assertEqual(doc["schema"], "pipeline")
        self.assertEqual(doc["counts"]["in_progress"], 1)
        self.assertEqual(doc["counts"]["queued"], 1)
        self.assertEqual(doc["counts"]["scans_completed"], 1)
        self.assertEqual(doc["in_progress"][0]["repo"], "owner/active")
        self.assertEqual(doc["queued"][0]["repo"], "owner/queued")
        self.assertEqual(doc["recent"][0]["repo"], "owner/recent")
        self.assertEqual(doc["recent"][0]["verdict"], "GREEN")
        serialized = (self.root / "site/v1/pipeline.json").read_text()
        self.assertNotIn("lease", serialized)
        self.assertNotIn("failure", serialized)

    def test_snapshot_excludes_private_repositories(self):
        self.state.enqueue("owner/private", A)
        self.state.set_visibility("owner/private", "private")
        doc = pipeline_snapshot(self.state)
        self.assertEqual(doc["counts"]["queued"], 0)
        self.assertEqual(doc["queued"], [])

    def test_refresh_pipeline_writes_dedicated_feed_with_new_timestamp_and_row(self):
        import stat

        output = self.root / "live" / "pipeline.json"
        self.state.enqueue("owner/active", A, priority=10)
        first = refresh_pipeline(self.root, output, now=1_797_508_800.0, limit=10)
        self.assertEqual(first["as_of"], "2026-12-17T12:00:00Z")
        self.assertEqual(first["counts"]["queued"], 1)
        self.assertEqual(first["queued"][0]["repo"], "owner/active")
        self.assertEqual(first["in_progress"], [])
        self.assertTrue(output.is_file())
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o644)
        self.assertNotIn("lease", output.read_text())
        self.assertNotIn("failure", output.read_text())
        self.state.claim(1)
        second = refresh_pipeline(self.root, output, now=1_797_508_805.0, limit=10)
        self.assertEqual(second["as_of"], "2026-12-17T12:00:05Z")
        self.assertEqual(second["counts"]["queued"], 0)
        self.assertEqual(second["counts"]["in_progress"], 1)
        self.assertEqual(second["in_progress"][0]["repo"], "owner/active")
        self.assertEqual(json.loads(output.read_text())["as_of"], second["as_of"])
        leftovers = list((self.root / "live").glob(".rb-publish-*"))
        self.assertEqual(leftovers, [])


class CloudflareDeployTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.state = State(self.root / "state.sqlite3")
        self.addCleanup(self.state.close)
        self.site = self.root / "site"
        (self.site / "v1").mkdir(parents=True)
        (self.site / "index.html").write_text("<!doctype html><title>RepoBeagle</title>")
        (self.site / "v1/pipeline.json").write_text('{"schema":"pipeline"}')
        (self.site / "_headers").write_text("/*\n  X-Content-Type-Options: nosniff\n")
        (self.site / "_redirects").write_text("/old /new 301\n")

    def test_token_file_requires_private_mode_and_real_file(self):
        token = self.root / "token"
        token.write_text("secret-token\n")
        token.chmod(0o600)
        self.assertEqual(cfdeploy.read_token_file(token), "secret-token")
        token.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            cfdeploy.read_token_file(token)
        link = self.root / "token-link"
        link.symlink_to(token)
        with self.assertRaisesRegex(ValueError, "symlink"):
            cfdeploy.read_token_file(link)

    def test_deploy_uploads_missing_assets_and_skips_unchanged_site(self):
        calls = []

        def fake(method, path, *, token, body=None, content_type=None, timeout=90):
            calls.append((method, path, content_type, body))
            if path.endswith("/upload-token"):
                return {"success": True, "result": {"jwt": "upload-jwt"}}
            if path == "/pages/assets/check-missing":
                return {
                    "success": True,
                    "result": sorted({json.loads(body)["hashes"][0]}),
                }
            if path in ("/pages/assets/upload", "/pages/assets/upsert-hashes"):
                return {"success": True, "result": {}}
            if path.endswith("/deployments"):
                return {
                    "success": True,
                    "result": {
                        "id": "dep-1",
                        "url": "https://dep-1.repobeagle-com.pages.dev",
                        "latest_stage": {"status": "success"},
                    },
                }
            if path.endswith("/deployments/dep-1"):
                return {
                    "success": True,
                    "result": {
                        "id": "dep-1",
                        "url": "https://dep-1.repobeagle-com.pages.dev",
                        "latest_stage": {"status": "success"},
                    },
                }
            return {"success": True, "result": {}}

        # Make check-missing report only the first file as missing, so the
        # uploader exercises both upload and already-uploaded paths.
        files, _, _, oversized = cfdeploy.collect_site(self.site)
        self.assertEqual(oversized, [])
        first_hash = files[0]["hash"]

        def fake_missing(method, path, *, token, body=None, content_type=None, timeout=90):
            if path == "/pages/assets/check-missing":
                calls.append((method, path, content_type, body))
                return {"success": True, "result": [first_hash]}
            return fake(method, path, token=token, body=body, content_type=content_type)

        state_file = self.root / "deploy-state.json"
        result = cfdeploy.deploy_pages(
            self.site,
            token="api-token",
            account_id="332bd6a6682fd01b3da0a003681eb7fc",
            project="repobeagle-com",
            state_file=state_file,
            request=fake_missing,
            sleep=lambda _: None,
        )
        self.assertEqual(result["deployment_id"], "dep-1")
        self.assertEqual(result["uploaded"], 1)
        self.assertTrue(any(path == "/pages/assets/upload" for _, path, _, _ in calls))
        self.assertTrue(any(path.endswith("/deployments") for _, path, _, _ in calls))
        self.assertEqual(state_file.stat().st_mode & 0o077, 0)
        count = len(calls)
        skipped = cfdeploy.deploy_pages(
            self.site,
            token="api-token",
            account_id="332bd6a6682fd01b3da0a003681eb7fc",
            project="repobeagle-com",
            state_file=state_file,
            request=fake_missing,
            sleep=lambda _: None,
        )
        self.assertEqual(skipped["skipped"], "unchanged")
        self.assertEqual(len(calls), count)

    def test_site_validation_rejects_symlinks_and_skips_oversized_assets(self):
        link = self.site / "link.txt"
        link.symlink_to(self.site / "index.html")
        with self.assertRaisesRegex(ValueError, "symlink"):
            cfdeploy.collect_site(self.site)
        link.unlink()
        big = self.site / "big.bin"
        with big.open("wb") as handle:
            handle.truncate(25 * 1024 * 1024 + 1)
        files, _, _, oversized = cfdeploy.collect_site(self.site)
        self.assertEqual(oversized, ["big.bin"])
        self.assertNotIn("big.bin", {item["path"] for item in files})

    def test_collect_site_excludes_legacy_bucket_tree(self):
        (self.site / "search").mkdir()
        (self.site / "search/old.json").write_text("{}")
        (self.site / "manifests").mkdir()
        (self.site / "manifests/old.json").write_text("{}")
        (self.site / "manifest.json").write_text("{}")
        (self.site / "v1/search").mkdir()
        (self.site / "v1/search/shard.json").write_text("[]")
        files, _, _, _ = cfdeploy.collect_site(self.site)
        paths = {item["path"] for item in files}
        self.assertIn("index.html", paths)
        self.assertIn("v1/pipeline.json", paths)
        self.assertIn("v1/search/shard.json", paths)
        self.assertNotIn("manifest.json", paths)
        self.assertFalse(any(path.startswith(("search/", "manifests/")) for path in paths))

    def test_live_push_skips_unchanged_and_publishes_cors_headers(self):
        token = self.root / "token"
        token.write_text("secret\n")
        token.chmod(0o600)
        calls = []

        def fake(method, path, *, token, body=None, content_type=None, timeout=90):
            calls.append((method, path))
            if path.endswith("/upload-token"):
                return {"success": True, "result": {"jwt": "upload-jwt"}}
            if path == "/pages/assets/check-missing":
                return {"success": True, "result": []}
            if path.endswith("/deployments"):
                return {
                    "success": True,
                    "result": {
                        "id": "live-dep-1",
                        "url": "https://live-dep-1.repobeagle-live.pages.dev",
                        "latest_stage": {"status": "success"},
                    },
                }
            if path.endswith("/deployments/live-dep-1"):
                return {
                    "success": True,
                    "result": {
                        "id": "live-dep-1",
                        "url": "https://live-dep-1.repobeagle-live.pages.dev",
                        "latest_stage": {"status": "success"},
                    },
                }
            return {"success": True, "result": {}}

        state_file = self.root / "live-state.json"
        result = live.push_live(
            self.state,
            out=self.root / "live-site",
            token_file=token,
            account_id="332bd6a6682fd01b3da0a003681eb7fc",
            state_file=state_file,
            request=fake,
            now=1797680000,
        )
        self.assertEqual(result["deployment_id"], "live-dep-1")
        self.assertEqual(result["live_url"], live.LIVE_URL)
        headers = (self.root / "live-site/_headers").read_text()
        self.assertIn("Access-Control-Allow-Origin: *", headers)
        self.assertIn("Cache-Control: no-store", headers)
        self.assertEqual(state_file.stat().st_mode & 0o077, 0)
        count = len(calls)
        skipped = live.push_live(
            self.state,
            out=self.root / "live-site",
            token_file=token,
            account_id="332bd6a6682fd01b3da0a003681eb7fc",
            state_file=state_file,
            request=fake,
            now=1797680010,
        )
        self.assertEqual(skipped["skipped"], "unchanged")
        self.assertEqual(len(calls), count)

    def test_live_role_is_gated_by_mode(self):
        token = self.root / "token"
        token.write_text("secret\n")
        token.chmod(0o600)
        disabled = modes.effective_modes({})
        self.assertEqual(
            roles.role_live(
                self.state,
                modes=disabled,
                out=self.root / "live-site",
                token_file=token,
                account_id="332bd6a6682fd01b3da0a003681eb7fc",
            ),
            {"skipped": "live_disabled"},
        )

    def test_deploy_role_is_gated_by_mode(self):
        token = self.root / "token"
        token.write_text("secret\n")
        token.chmod(0o600)
        disabled = modes.effective_modes({})
        self.assertEqual(
            roles.role_deploy(
                modes=disabled,
                out=self.site,
                account_id="332bd6a6682fd01b3da0a003681eb7fc",
                project="repobeagle-com",
                token_file=token,
            ),
            {"skipped": "deploy_disabled"},
        )


if __name__ == "__main__":
    unittest.main()
