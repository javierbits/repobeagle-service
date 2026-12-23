import hashlib
import hmac
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ops import vps_monitor
from ops.vps_monitor import MonitorError, collect

ROOT = Path(__file__).resolve().parent.parent
SPEC_SOURCE = ROOT / "ops" / "spec.vps.example.json"
NOW = "2026-12-22T12:05:00Z"
DIGEST = "a" * 64
IMAGE = f"ghcr.io/javierbits/repobeagle@sha256:{DIGEST}"
GIB = 1024**3


class VPSMonitorTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.data = self.root / "data"
        self.backup_dir = self.root / "backups"
        self.data.mkdir()
        self.backup_dir.mkdir()
        self.key_file = self.root / "signing.key"
        self.key_file.write_text("monitor-test-key\n", encoding="utf-8")
        os.chmod(self.key_file, 0o600)
        self.dsn_file = self.root / "history.dsn"
        self.dsn_file.write_text(
            "mysql://monitor:test@127.0.0.1:3306/repobeagle_history?ssl=required\n"
        )
        os.chmod(self.dsn_file, 0o600)
        spec = json.loads(SPEC_SOURCE.read_text(encoding="utf-8"))
        spec["image"] = IMAGE
        self.spec_path = self.root / "spec.json"
        self.spec_path.write_text(json.dumps(spec), encoding="utf-8")
        self.heartbeat = {
            "updated": "2026-12-22T12:04:00Z",
            "components": {
                "queue": {"oldest_queue_seconds": 10, "failed": 0},
                "discovery": {"age_seconds": 60},
            },
        }
        self.write_heartbeat()
        self.artifact = self.backup_dir / "repobeagle-vps-backup-20261222T120000Z.tar.gz.gpg"
        self.artifact.write_bytes(b"encrypted-placeholder")
        os.chmod(self.artifact, 0o600)
        self.write_manifest("2026-12-22T12:00:00Z")
        self.config = {
            "api_url": "http://127.0.0.1:8080",
            "data_dir": str(self.data),
            "backup_dir": str(self.backup_dir),
            "spec_path": str(self.spec_path),
            "docker_network": "rb-restricted-vps",
            "docker_image": IMAGE,
            "expected_platform": "linux/amd64",
            "disk_reserve_gib": 32,
            "backup_max_age_hours": 26,
            "heartbeat_max_age_seconds": 1500,
            "signing_key_file": str(self.key_file),
            "mysql_history_dsn_file": str(self.dsn_file),
            "mysql_history_tables_min": 1,
        }
        self.probes = {
            "http_get": self.http_get,
            "run": self.run_docker,
            "disk_usage": lambda path: SimpleNamespace(free=100 * GIB),
            "mysql_probe": lambda dsn, db, minimum: {"ok": True, "tables": 5},
        }

    def write_heartbeat(self):
        (self.data / "heartbeat.json").write_text(json.dumps(self.heartbeat), encoding="utf-8")

    def write_manifest(self, created_at, *, artifact_bytes=None, schema="vps-backup-manifest"):
        data = artifact_bytes if artifact_bytes is not None else self.artifact.read_bytes()
        manifest = {
            "schema": schema,
            "schema_version": 1,
            "created_at": created_at,
            "format": "tar.gz.gpg",
            "encryption": "openpgp",
            "recipient": "A" * 40,
            "platform": "linux/amd64",
            "ciphertext": {
                "path": self.artifact.name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
            "plaintext_tar_sha256": "0" * 64,
            "envelope_digest": "1" * 64,
            "service_backup_inventory_digest": "2" * 64,
            "mysql": {},
        }
        raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        manifest_path = self.backup_dir / (
            self.artifact.name[: -len(".tar.gz.gpg")] + ".manifest.json"
        )
        sig_path = self.backup_dir / (self.artifact.name[: -len(".tar.gz.gpg")] + ".manifest.sig")
        manifest_path.write_bytes(raw)
        os.chmod(manifest_path, 0o600)
        sig = hmac.new(b"monitor-test-key", raw, hashlib.sha256).hexdigest() + "\n"
        sig_path.write_text(sig, encoding="utf-8")
        os.chmod(sig_path, 0o600)

    def http_get(self, url):
        if url.endswith("/livez"):
            return 200, b'{"ok":true,"live":true}'
        if url.endswith("/readyz"):
            return 200, b'{"ok":true,"ready":true,"generation":3,"cache_epoch":7}'
        return 404, b"{}"

    def run_docker(self, cmd):
        if cmd[:5] == ["docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}"]:
            return 0, "linux/amd64\n", ""
        if cmd[:5] == ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}"]:
            return 0, json.dumps([IMAGE]) + "\n", ""
        if cmd[:4] == ["docker", "network", "inspect", "--format"]:
            return 0, "true isolated\n", ""
        return 1, "", "unexpected"

    def test_healthy_status_and_alert_rules(self):
        status = collect(self.config, probes=self.probes, now=NOW)
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["alerts"], [])
        self.assertTrue(all(check["ok"] for check in status["checks"].values()))
        self.assertEqual(status["checks"]["api"]["generation"], 3)
        self.assertEqual(status["checks"]["mysql_catalog"]["via"], "api_readyz")
        self.assertEqual(
            status["checks"]["backup"]["ciphertext_sha256"],
            hashlib.sha256(b"encrypted-placeholder").hexdigest(),
        )
        self.assertEqual(status["checks"]["docker"]["platform"], "linux/amd64")
        self.assertEqual(
            status["checks"]["spec"]["spec_digest"], status["checks"]["spec"]["spec_digest"]
        )

    def test_monitor_accepts_generic_backup_schema_suffix(self):
        self.write_manifest("2026-12-22T12:00:00Z", schema="legacy-backup-manifest")
        status = collect(self.config, probes=self.probes, now=NOW)
        self.assertTrue(status["checks"]["backup"]["ok"], status)

    def test_api_backup_disk_and_heartbeat_failures_alert(self):
        probes = dict(self.probes)
        probes["http_get"] = lambda url: (503, b'{"ok":false}')
        status = collect(self.config, probes=probes, now=NOW)
        self.assertFalse(status["ok"])
        self.assertFalse(status["checks"]["api"]["ok"])
        self.assertFalse(status["checks"]["mysql_catalog"]["ok"])
        self.assertIn("api:livez_status_503", status["reasons"])

        self.write_manifest("2026-12-21T09:00:00Z")
        status = collect(self.config, probes=self.probes, now=NOW)
        self.assertFalse(status["checks"]["backup"]["ok"])
        self.assertEqual(status["checks"]["backup"]["reason"], "backup_stale")
        self.assertIn("backup_failed", [a["rule"] for a in status["alerts"]])

        self.write_manifest("2026-12-22T12:00:00Z")
        self.artifact.write_bytes(b"tampered")
        status = collect(self.config, probes=self.probes, now=NOW)
        self.assertEqual(status["checks"]["backup"]["reason"], "backup_invalid")
        self.assertIn("backup_failed", [a["rule"] for a in status["alerts"]])

        self.artifact.write_bytes(b"encrypted-placeholder")
        probes = dict(self.probes)
        probes["disk_usage"] = lambda path: SimpleNamespace(free=1 * GIB)
        status = collect(self.config, probes=probes, now=NOW)
        self.assertFalse(status["checks"]["disk"]["ok"])
        self.assertIn("disk_below_reserve", [a["rule"] for a in status["alerts"]])

        (self.data / "heartbeat.json").unlink()
        status = collect(self.config, probes=self.probes, now=NOW)
        self.assertEqual(status["checks"]["heartbeat"]["reason"], "heartbeat_missing")
        self.assertIn("heartbeat_missing", [a["rule"] for a in status["alerts"]])

    def test_docker_spec_and_mysql_failures(self):
        probes = dict(self.probes)
        probes["run"] = lambda cmd: (
            (0, "linux/arm64\n", "")
            if cmd[:5] == ["docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}"]
            else self.run_docker(cmd)
        )
        status = collect(self.config, probes=probes, now=NOW)
        self.assertEqual(status["checks"]["docker"]["reason"], "docker_image_platform_mismatch")

        spec = json.loads(self.spec_path.read_text())
        spec["image"] = "ghcr.io/javierbits/repobeagle@sha256:" + "b" * 64
        self.spec_path.write_text(json.dumps(spec), encoding="utf-8")
        status = collect(self.config, probes=self.probes, now=NOW)
        self.assertEqual(status["checks"]["spec"]["reason"], "spec_image_mismatch")

        probes = dict(self.probes)
        probes["mysql_probe"] = lambda dsn, db, minimum: {
            "ok": False,
            "reason": "mysql_schema_missing",
        }
        status = collect(self.config, probes=probes, now=NOW)
        self.assertFalse(status["checks"]["mysql_history"]["ok"])
        self.assertNotIn("mysql://", json.dumps(status))

    def test_config_rejects_non_loopback_and_bad_fields(self):
        for bad_url in (
            "https://127.0.0.1:8080",
            "http://0.0.0.0:8080",
            "http://example.com:8080",
            "http://127.0.0.1:8080/v1",
            "http://user:pass@127.0.0.1:8080",
        ):
            config = dict(self.config)
            config["api_url"] = bad_url
            with self.assertRaises(MonitorError) as ctx:
                collect(config, probes=self.probes, now=NOW)
            self.assertIn("loopback", str(ctx.exception))
        config = dict(self.config)
        config["surprise"] = True
        with self.assertRaises(MonitorError):
            collect(config, probes=self.probes, now=NOW)
        config = dict(self.config)
        del config["backup_dir"]
        with self.assertRaises(MonitorError):
            collect(config, probes=self.probes, now=NOW)
        config = dict(self.config)
        config["expected_platform"] = "linux/arm64"
        with self.assertRaises(MonitorError):
            collect(config, probes=self.probes, now=NOW)
        config = dict(self.config)
        config["disk_reserve_gib"] = 16
        with self.assertRaises(MonitorError):
            collect(config, probes=self.probes, now=NOW)

    def test_default_mysql_probe_handles_dictionary_rows(self):
        class FakeResult:
            def fetchone(self):
                return {"n": 17}

        class FakeConnection:
            def execute(self, sql, params=()):
                self.sql = sql
                self.params = params
                return FakeResult()

            def close(self):
                self.closed = True

        fake = FakeConnection()
        with mock.patch.object(vps_monitor, "connect_mysql", return_value=fake):
            result = vps_monitor._default_mysql_probe(
                "mysql+tls://user:pass@127.0.0.1:3306/repobeagle_history?ssl=required",
                "repobeagle_history",
                1,
            )
        self.assertEqual(result, {"ok": True, "tables": 17})
        self.assertTrue(fake.closed)

    def test_cli_writes_private_status_and_exit_code(self):
        config_path = self.root / "monitor.json"
        out_path = self.root / "status.json"
        config = dict(self.config)
        config["out"] = str(out_path)
        config_path.write_text(json.dumps(config), encoding="utf-8")
        fake_status = {"ok": True, "checked_at": NOW, "checks": {}, "alerts": [], "reasons": []}
        with mock.patch.object(vps_monitor, "collect", return_value=fake_status):
            self.assertEqual(vps_monitor.main(["--config", str(config_path), "--now", NOW]), 0)
        self.assertEqual(out_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(out_path.read_text()), fake_status)
        bad = self.root / "bad.json"
        bad.write_text("{}", encoding="utf-8")
        self.assertEqual(vps_monitor.main(["--config", str(bad), "--now", NOW]), 1)


if __name__ == "__main__":
    unittest.main()
