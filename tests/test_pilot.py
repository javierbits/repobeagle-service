import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ops.relay import Relay
from rb_service.pilot import GIB, asset, cycle, heartbeat


class PilotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()

    def test_only_staging_files(self):
        site = self.root / "site"
        site.mkdir()
        (site / "index.html").touch()
        self.assertEqual(asset(site, "/"), site / "index.html")
        (self.root / "state.sqlite3").touch()
        (site / "results").symlink_to(self.root)
        (self.root / "secret.json").touch()
        (site / "CNAME").touch()
        (site / "spec.json").touch()
        for path in (
            "/CNAME",
            "/spec.json",
            "/../state.sqlite3",
            "/results/%2e%2e/spec.json",
            "/results/secret.json",
            "/results/",
        ):
            self.assertIsNone(asset(site, path))

    @patch.dict(os.environ, RESERVE_GIB="32")
    @patch("rb_service.pilot.subprocess.run")
    @patch("rb_service.pilot.usage", return_value=0)
    @patch("rb_service.pilot.shutil.disk_usage")
    def test_hold_and_expiry(self, disk, usage, run):
        self.assertFalse(heartbeat(self.root)["ok"])
        for disk.return_value.free, usage.return_value in [
            (31 * GIB, 0),
            (50 * GIB, 2 * GIB),
        ]:
            cycle(self.root)
            self.assertEqual(heartbeat(self.root)["reasons"], ["storage_hold"])
        run.assert_not_called()
        with patch("time.time", return_value=heartbeat(self.root)["updated"] + 1600):
            self.assertEqual(heartbeat(self.root)["reasons"], ["timer_stale"])

    @patch("socket.create_connection")
    @patch("socket.gethostbyname", return_value="127.0.0.1")
    def test_relay_denies_unknown_hosts_and_local_answers(self, dns, connect):
        for addr in ("example.org:443", "github.com:80", "github.com:443"):
            a, b = socket.socketpair()
            with a, b:
                a.sendall(f"CONNECT {addr} HTTP/1.1\r\n\r\n".encode())
                Relay(b, None, None)
        dns.assert_called_once_with("github.com")
        connect.assert_not_called()
