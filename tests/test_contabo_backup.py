import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from io import BytesIO
from pathlib import Path

from ops import contabo_backup
from ops.contabo_backup import BackupError
from rb_service.db import State

FAKE_MYSQLDUMP = """#!/usr/bin/env bash
set -eu
out=""
db=""
printf '%s\\n' "$@" > "${FAKE_MYSQL_ARGV:?}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --result-file=*) out="${1#*=}" ;;
    --databases) shift; db="$1" ;;
  esac
  shift
done
[ -n "$out" ] && [ -n "$db" ]
printf -- '-- MySQL dump 10.13  Distrib 8.0.39\\n-- Host: localhost    Database: %s\\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ `%s`;\\nUSE `%s`;\\nCREATE TABLE `records` (id INT NOT NULL);\\nINSERT INTO `records` VALUES (1);\\n' "$db" "$db" "$db" > "$out"
"""


def _gpg(home: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)
    result = subprocess.run(
        ["gpg", "--batch", "--yes", "--no-tty", "--pinentry-mode", "loopback", *args],
        input=input_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode(errors="replace"))
    return result.stdout


class ContaboBackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("gpg") is None:
            raise unittest.SkipTest("gpg unavailable")
        cls.td = tempfile.TemporaryDirectory()
        cls.root = Path(cls.td.name)
        cls.vps_gnupg = cls.root / "vps-gnupg"
        cls.hardware_gnupg = cls.root / "hardware-gnupg"
        cls.vps_gnupg.mkdir(mode=0o700)
        cls.hardware_gnupg.mkdir(mode=0o700)
        _gpg(
            cls.vps_gnupg,
            "--passphrase",
            "",
            "--quick-generate-key",
            "RepoBeagle Test <test@example.invalid>",
            "default",
            "default",
            "0",
        )
        out = _gpg(cls.vps_gnupg, "--with-colons", "--list-keys")
        cls.fingerprint = ""
        for line in out.decode().splitlines():
            if line.startswith("fpr:"):
                cls.fingerprint = line.split(":")[9]
                break
        if not cls.fingerprint:
            raise RuntimeError("no test key fingerprint")
        secret = _gpg(
            cls.vps_gnupg,
            "--passphrase",
            "",
            "--export-secret-keys",
            "--armor",
            cls.fingerprint,
        )
        _gpg(cls.hardware_gnupg, "--import", input_bytes=secret)
        _gpg(cls.vps_gnupg, "--delete-secret-keys", cls.fingerprint)

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory()
        self.addCleanup(self.case.cleanup)
        self.base = Path(self.case.name)
        self.data = self.base / "data"
        self.data.mkdir()
        state = State(self.data / "state.sqlite3")
        state.close()
        self.out = self.base / "backups"
        self.out.mkdir(mode=0o700)
        self.key_file = self.base / "signing.key"
        self.key_file.write_text("test-signing-key-not-a-real-secret\n", encoding="utf-8")
        os.chmod(self.key_file, 0o600)
        self.defaults = self.base / "mysql.cnf"
        self.defaults.write_text("[client]\nuser=backup_reader\n", encoding="utf-8")
        os.chmod(self.defaults, 0o600)
        self.mysqldump = self.base / "fake-mysqldump"
        self.mysqldump.write_text(FAKE_MYSQLDUMP, encoding="utf-8")
        os.chmod(self.mysqldump, 0o700)
        self.argv_file = self.base / "mysqldump.argv"
        self.old_argv = os.environ.get("FAKE_MYSQL_ARGV")
        os.environ["FAKE_MYSQL_ARGV"] = str(self.argv_file)
        self.addCleanup(self._restore_argv)

    def _restore_argv(self):
        if self.old_argv is None:
            os.environ.pop("FAKE_MYSQL_ARGV", None)
        else:
            os.environ["FAKE_MYSQL_ARGV"] = self.old_argv

    def create_backup(self, **overrides):
        kwargs = {
            "mysql_defaults_file": self.defaults,
            "recipient": self.fingerprint,
            "signing_key_file": self.key_file,
            "now": "2026-12-22T12:00:00Z",
            "reserve_gib": 0,
            "mysqldump": str(self.mysqldump),
            "gpg_home": self.vps_gnupg,
        }
        kwargs.update(overrides)
        return contabo_backup.create(self.data, self.out, **kwargs)

    def test_create_verify_copy_and_restore_roundtrip(self):
        created = self.create_backup()
        self.assertTrue(created["ok"])
        artifact = Path(created["artifact"])
        self.assertTrue(artifact.is_file())
        self.assertTrue(Path(created["manifest"]).is_file())
        self.assertTrue(Path(created["signature"]).is_file())
        self.assertNotIn("password", self.argv_file.read_text().lower())
        self.assertIn("--defaults-extra-file=", self.argv_file.read_text())
        self.assertIn("--single-transaction", self.argv_file.read_text())
        self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)
        self.assertEqual(created["mysql"]["public"]["database"], "repobeagle_catalog")
        self.assertEqual(created["mysql"]["private"]["database"], "repobeagle_history")
        self.assertFalse(any(p.name.startswith(".contabo-backup-") for p in self.out.iterdir()))

        verified = contabo_backup.verify_artifact(
            artifact,
            signing_key_file=self.key_file,
            gpg_home=self.hardware_gnupg,
            now="2026-12-22T12:05:00Z",
        )
        self.assertTrue(verified["ok"])
        self.assertEqual(
            verified["service_backup_inventory_digest"],
            created["service_backup_inventory_digest"],
        )
        self.assertEqual(verified["restore"], None)
        self.assertEqual(
            verified["mysql"]["public"]["sha256"], created["mysql"]["public"]["sha256"]
        )

        hardware = self.base / "existing-hardware"
        copied = contabo_backup.copy_artifact(
            artifact,
            hardware,
            signing_key_file=self.key_file,
        )
        self.assertTrue(copied["ok"])
        self.assertEqual(copied["ciphertext_sha256"], created["ciphertext_sha256"])
        copied_again = contabo_backup.copy_artifact(
            artifact,
            hardware,
            signing_key_file=self.key_file,
        )
        self.assertTrue(copied_again["ok"])

        restore_dest = self.base / "restore"
        restored = contabo_backup.verify_artifact(
            hardware / artifact.name,
            signing_key_file=self.key_file,
            gpg_home=self.hardware_gnupg,
            dest=restore_dest,
            now="2026-12-22T12:10:00Z",
        )
        self.assertTrue(restored["ok"])
        self.assertTrue(restored["restore"]["ok"])
        self.assertEqual(restored["restore"]["discrepancies"], [])
        self.assertTrue((restore_dest / "service" / "state.sqlite3").is_file())
        self.assertTrue((restore_dest / "service" / "inventory.json").is_file())
        public_dump = restore_dest / "mysql" / "repobeagle_catalog.sql"
        private_dump = restore_dest / "mysql" / "repobeagle_history.sql"
        self.assertTrue(public_dump.is_file())
        self.assertTrue(private_dump.is_file())
        self.assertEqual(public_dump.stat().st_mode & 0o777, 0o600)
        self.assertIn("repobeagle_catalog", public_dump.read_text())
        self.assertNotIn("repobeagle_history", public_dump.read_text())

    def test_tampering_and_missing_signature_fail_closed(self):
        created = self.create_backup()
        artifact = Path(created["artifact"])
        manifest = Path(created["manifest"])
        signature = Path(created["signature"])
        original_artifact = artifact.read_bytes()
        artifact.write_bytes(original_artifact + b"x")
        with self.assertRaises(BackupError) as ctx:
            contabo_backup.verify_artifact(
                artifact,
                signing_key_file=self.key_file,
                gpg_home=self.hardware_gnupg,
            )
        self.assertIn("ciphertext size mismatch", str(ctx.exception))
        artifact.write_bytes(original_artifact)

        manifest.write_bytes(manifest.read_bytes() + b" ")
        with self.assertRaises(BackupError) as ctx:
            contabo_backup.verify_artifact(
                artifact,
                signing_key_file=self.key_file,
                gpg_home=self.hardware_gnupg,
            )
        self.assertIn("manifest signature mismatch", str(ctx.exception))
        signature.unlink()
        with self.assertRaises(BackupError):
            contabo_backup.verify_artifact(
                artifact,
                signing_key_file=self.key_file,
                gpg_home=self.hardware_gnupg,
            )

    def test_wrong_key_and_tool_gaps(self):
        created = self.create_backup()
        with self.assertRaises(BackupError) as ctx:
            contabo_backup.verify_artifact(
                created["artifact"],
                signing_key_file=self.key_file,
                gpg_home=self.vps_gnupg,
            )
        self.assertIn("gpg", str(ctx.exception).lower())

        wrong_key = self.base / "wrong.key"
        wrong_key.write_text("different-key\n", encoding="utf-8")
        os.chmod(wrong_key, 0o600)
        with self.assertRaises(BackupError) as ctx:
            contabo_backup.verify_artifact(
                created["artifact"],
                signing_key_file=wrong_key,
                gpg_home=self.hardware_gnupg,
            )
        self.assertIn("manifest signature mismatch", str(ctx.exception))

        with self.assertRaises(BackupError) as ctx:
            self.create_backup(
                now="2026-12-22T13:00:00Z",
                mysqldump=str(self.base / "missing-mysqldump"),
            )
        self.assertIn("unavailable", str(ctx.exception))
        self.assertFalse(
            any(
                p.name.startswith("repobeagle-contabo-backup-20261222T130000Z")
                for p in self.out.iterdir()
            )
        )

    def test_unsafe_tar_and_uninitialized_dump_rejected(self):
        archive = self.base / "evil.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("../escape.txt")
            data = b"escape"
            info.size = len(data)
            tar.addfile(info, BytesIO(data))
        with self.assertRaises(BackupError) as ctx:
            contabo_backup._safe_extract_tar(archive, self.base / "extract")
        self.assertIn("unsafe archive path", str(ctx.exception))

        bad_dump = self.base / "bad.sql"
        bad_dump.write_text("-- MySQL dump\n-- no tables\n", encoding="utf-8")
        with self.assertRaises(BackupError) as ctx:
            contabo_backup._validate_dump(bad_dump, "repobeagle_catalog", "repobeagle_history")
        self.assertIn("lacks a valid header", str(ctx.exception))
        bad_dump.write_text(
            "-- MySQL dump\nCREATE DATABASE `repobeagle_catalog`;\n"
            "CREATE TABLE `x` (id INT);\nUSE `repobeagle_history`;\n",
            encoding="utf-8",
        )
        with self.assertRaises(BackupError) as ctx:
            contabo_backup._validate_dump(bad_dump, "repobeagle_catalog", "repobeagle_history")
        self.assertIn("contains repobeagle_history", str(ctx.exception))

    def test_missing_recipient_and_existing_artifact_refused(self):
        with self.assertRaises(BackupError) as ctx:
            self.create_backup(recipient="not-a-fingerprint")
        self.assertIn("recipient", str(ctx.exception))
        created = self.create_backup()
        with self.assertRaises(BackupError) as ctx:
            self.create_backup()
        self.assertIn("already exists", str(ctx.exception))
        self.assertTrue(Path(created["artifact"]).is_file())


if __name__ == "__main__":
    unittest.main()
