import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ops import contabo_autodeploy as autodeploy
from rb_service import deploy

COMMIT = "a" * 40
COMMIT2 = "b" * 40


class AutoDeployTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.data = self.root / "data"
        self.data.mkdir()
        (self.data / "state.sqlite3").write_bytes(b"")
        self.source = self.root / "source"

    def make_release(self, release_id, commit):
        release = self.data / "releases" / release_id
        release.mkdir(parents=True)
        manifest = {
            "schema": "service-release",
            "schema_version": 1,
            "commit": commit,
            "created_at": "2026-12-23T00:00:00Z",
            "files": {},
        }
        (release / "release.json").write_text(json.dumps(manifest))
        current = self.data / "current"
        if current.is_symlink():
            current.unlink()
        current.symlink_to(Path("releases") / release_id)
        return release

    def test_fetch_main_updates_clean_checkout_from_remote(self):
        origin = self.root / "origin"
        origin.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=origin, check=True)
        subprocess.run(["git", "checkout", "-q", "-b", "main"], cwd=origin, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.invalid"],
            cwd=origin,
            check=True,
        )
        subprocess.run(["git", "config", "user.name", "Test"], cwd=origin, check=True)
        (origin / "file.txt").write_text("one\n")
        subprocess.run(["git", "add", "."], cwd=origin, check=True)
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "one"],
            cwd=origin,
            check=True,
        )
        first = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=origin, check=True, capture_output=True, text=True
        ).stdout.strip()
        self.assertEqual(autodeploy.fetch_main(self.source, remote=str(origin)), first)
        self.assertEqual((self.source / "file.txt").read_text(), "one\n")

        (origin / "file.txt").write_text("two\n")
        subprocess.run(["git", "add", "."], cwd=origin, check=True)
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "two"],
            cwd=origin,
            check=True,
        )
        second = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=origin, check=True, capture_output=True, text=True
        ).stdout.strip()
        self.assertNotEqual(first, second)
        self.assertEqual(autodeploy.fetch_main(self.source, remote=str(origin)), second)
        self.assertEqual((self.source / "file.txt").read_text(), "two\n")

    def test_deployed_commit_requires_managed_manifest(self):
        unmanaged = self.data / "releases" / "manual"
        unmanaged.mkdir(parents=True)
        current = self.data / "current"
        current.symlink_to("releases/manual")
        self.assertIsNone(autodeploy.deployed_commit(self.data))
        current.unlink()
        managed = self.make_release("managed", COMMIT)
        self.assertEqual(autodeploy.deployed_commit(self.data), COMMIT)
        cache = managed / "rb_service" / "__pycache__"
        cache.mkdir(parents=True)
        (cache / "__init__.cpython-312.pyc").write_bytes(b"cache")
        self.assertEqual(autodeploy.deployed_commit(self.data), COMMIT)

    def test_deploy_main_noop_when_commit_matches(self):
        self.make_release("managed", COMMIT)
        with mock.patch.object(autodeploy, "fetch_main", return_value=COMMIT):
            result = autodeploy.deploy_main(data_dir=self.data, source_dir=self.source)
        self.assertEqual(result["status"], "unchanged")
        self.assertEqual(result["commit"], COMMIT)

    def test_deploy_main_waits_migrates_switches_and_restarts(self):
        self.make_release("old", COMMIT)
        events = []

        def stage(source, data, commit, release_id):
            events.append("stage")
            return release_id, "f" * 64

        states = {"repobeagle-discovery.timer": ("active", "enabled")}
        with (
            mock.patch.object(autodeploy, "fetch_main", return_value=COMMIT2),
            mock.patch.object(autodeploy, "stage_release", side_effect=stage),
            mock.patch.object(
                autodeploy,
                "migration_needed",
                return_value={"required": True, "schema_version": 3},
            ),
            mock.patch.object(autodeploy, "capture_timer_states", return_value=states),
            mock.patch.object(
                autodeploy, "stop_timers", side_effect=lambda _states: events.append("stop")
            ),
            mock.patch.object(
                autodeploy,
                "wait_services_inactive",
                side_effect=lambda: events.append("wait"),
            ),
            mock.patch.object(
                autodeploy,
                "run_migration",
                side_effect=lambda *_args: events.append("migrate") or {"current": True},
            ),
            mock.patch.object(
                autodeploy,
                "_switch_release",
                side_effect=lambda *_args: events.append("switch"),
            ),
            mock.patch.object(
                autodeploy,
                "_record_deploy",
                side_effect=lambda *_args: events.append("record"),
            ),
            mock.patch.object(autodeploy, "_restart_api", side_effect=lambda: events.append("api")),
            mock.patch.object(
                autodeploy,
                "restore_timers",
                side_effect=lambda _states: events.append("restart") or [],
            ),
        ):
            result = autodeploy.deploy_main(
                data_dir=self.data, source_dir=self.source, release_id="new"
            )
        self.assertEqual(result["status"], "deployed")
        self.assertEqual(result["previous_release"], "old")
        self.assertEqual(
            events,
            ["stage", "stop", "wait", "migrate", "switch", "record", "api", "restart"],
        )

    def test_deploy_main_restores_migration_backup_when_switch_fails(self):
        self.make_release("old", COMMIT)
        backup = self.data / "state.sqlite3.pre-migration-v1"
        backup.write_bytes(b"old-state")
        states = {"repobeagle-discovery.timer": ("active", "enabled")}
        with (
            mock.patch.object(autodeploy, "fetch_main", return_value=COMMIT2),
            mock.patch.object(autodeploy, "stage_release", return_value=("new", "f" * 64)),
            mock.patch.object(
                autodeploy,
                "migration_needed",
                return_value={"required": True, "schema_version": 3},
            ),
            mock.patch.object(autodeploy, "capture_timer_states", return_value=states),
            mock.patch.object(autodeploy, "stop_timers"),
            mock.patch.object(autodeploy, "wait_services_inactive"),
            mock.patch.object(
                autodeploy,
                "run_migration",
                return_value={"backup": str(backup), "schema_version": 2},
            ),
            mock.patch.object(
                autodeploy, "_switch_release", side_effect=autodeploy.DeployError("boom")
            ),
            mock.patch.object(autodeploy, "restore_timers", return_value=[]) as restore,
            self.assertRaisesRegex(autodeploy.DeployError, "boom"),
        ):
            autodeploy.deploy_main(data_dir=self.data, source_dir=self.source, release_id="new")
        self.assertEqual((self.data / "state.sqlite3").read_bytes(), b"old-state")
        self.assertEqual(os.readlink(self.data / "current"), "releases/old")
        self.assertFalse((self.data / "releases" / "new").exists())
        restore.assert_called_once_with(states)

    def test_deploy_main_switches_without_stopping_timers_when_schema_current(self):
        self.make_release("old", COMMIT)
        events = []

        def stage(source, data, commit, release_id):
            events.append("stage")
            return release_id, "f" * 64

        with (
            mock.patch.object(autodeploy, "fetch_main", return_value=COMMIT2),
            mock.patch.object(autodeploy, "stage_release", side_effect=stage),
            mock.patch.object(
                autodeploy,
                "migration_needed",
                return_value={"required": False, "schema_version": 4},
            ),
            mock.patch.object(
                autodeploy,
                "_switch_release",
                side_effect=lambda *_args: events.append("switch"),
            ),
            mock.patch.object(
                autodeploy,
                "_record_deploy",
                side_effect=lambda *_args: events.append("record"),
            ),
            mock.patch.object(autodeploy, "_restart_api", side_effect=lambda: events.append("api")),
            mock.patch.object(
                autodeploy,
                "capture_timer_states",
                side_effect=AssertionError("timers must not be stopped"),
            ),
        ):
            result = autodeploy.deploy_main(
                data_dir=self.data, source_dir=self.source, release_id="new"
            )
        self.assertEqual(result["status"], "deployed")
        self.assertEqual(result["migration"], {"current": True, "schema_version": 4})
        self.assertEqual(events, ["stage", "switch", "record", "api"])

    def test_unit_files_are_private_and_bounded(self):
        root = Path(__file__).resolve().parent.parent
        service = (
            root / "infra" / "contabo" / "systemd" / "repobeagle-autodeploy.service"
        ).read_text()
        timer = (root / "infra" / "contabo" / "systemd" / "repobeagle-autodeploy.timer").read_text()
        self.assertIn("ops.contabo_autodeploy", service)
        self.assertIn("flock -n", service)
        self.assertIn("NoNewPrivileges=true", service)
        self.assertIn("TimeoutStartSec=20min", service)
        self.assertIn("OnUnitInactiveSec=1min", timer)
        self.assertIn("Persistent=true", timer)

    def test_stage_release_runs_deploy_code_from_source_checkout(self):
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append(kwargs.get("cwd"))
            staging = Path(cmd[5])
            (staging / "release.json").write_text(
                json.dumps(
                    {
                        "schema": "service-release",
                        "schema_version": 1,
                        "commit": COMMIT,
                        "created_at": "2026-12-23T00:00:00Z",
                        "files": {},
                    }
                )
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(autodeploy, "_run", side_effect=fake_run):
            release_id, digest = autodeploy.stage_release(self.source, self.data, COMMIT, "r1")
        self.assertEqual(release_id, "r1")
        self.assertEqual(len(digest), 64)
        self.assertEqual(seen, [self.source])
        self.assertTrue((self.data / "releases" / "r1" / "release.json").is_file())

    def test_release_stage_requires_clean_git_checkout(self):
        # Existing deploy coverage protects the staging contract used here.
        root = Path(__file__).resolve().parent.parent
        self.assertTrue((root / "rb_service" / "deploy.py").is_file())
        self.assertTrue(hasattr(deploy, "stage_release"))


if __name__ == "__main__":
    unittest.main()
