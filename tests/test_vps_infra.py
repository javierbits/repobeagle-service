import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra" / "vps"


class VPSInfraTests(unittest.TestCase):
    def test_mysql_is_loopback_tls_and_accounts_are_separated(self):
        cnf = (INFRA / "mysql" / "99-repobeagle.cnf").read_text()
        self.assertIn("bind-address = 127.0.0.1", cnf)
        self.assertIn("mysqlx-bind-address = 127.0.0.1", cnf)
        self.assertIn("require_secure_transport = ON", cnf)
        self.assertNotIn("0.0.0.0", cnf)
        grants = (INFRA / "mysql" / "grants.sql.example").read_text()
        self.assertIn("GRANT SELECT ON repobeagle_catalog.* TO 'catalog_api'@'127.0.0.1'", grants)
        self.assertIn("GRANT SELECT, INSERT, UPDATE, DELETE ON repobeagle_catalog.*", grants)
        self.assertIn("GRANT SELECT, INSERT, UPDATE, DELETE ON repobeagle_history.*", grants)
        self.assertIn("'catalog_migrator'@'127.0.0.1'", grants)
        self.assertIn("CREATE, ALTER, INDEX, REFERENCES", grants)
        self.assertIn("'backup_reader'@'127.0.0.1'", grants)
        for statement in grants.split(";"):
            if "GRANT " not in statement or "repobeagle_" not in statement:
                continue
            self.assertIn("@'127.0.0.1'", statement)
            if "repobeagle_history" in statement:
                self.assertNotIn("catalog_api", statement)
                self.assertNotIn("catalog_writer", statement)
        self.assertNotIn("'%'", grants)

    def test_firewall_exposes_only_ssh_http_https(self):
        text = (INFRA / "firewall" / "ufw.sh.example").read_text()
        self.assertIn("ufw default deny incoming", text)
        self.assertIn("port 22 proto tcp", text)
        self.assertIn("ufw allow 80/tcp", text)
        self.assertIn("ufw allow 443/tcp", text)
        commands = "\n".join(
            line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")
        )
        self.assertNotIn("3306", commands)
        self.assertNotIn("8080", commands)

    def test_nginx_serves_public_copy_and_proxies_loopback_api(self):
        text = (INFRA / "nginx" / "repobeagle.conf").read_text()
        self.assertIn("listen 443 ssl", text)
        self.assertIn("root /srv/repobeagle-public;", text)
        self.assertIn("location = /v1/index.json", text)
        self.assertIn("location = /v1/pipeline.json", text)
        self.assertIn("alias /srv/repobeagle-live/pipeline.json;", text)
        self.assertIn(
            'add_header Cache-Control "no-store, max-age=0, must-revalidate" always;', text
        )
        self.assertIn("location /v1/search/", text)
        self.assertIn("location /v1/", text)
        self.assertIn("proxy_pass http://127.0.0.1:8080;", text)
        self.assertIn("location /openapi.json", text)
        self.assertIn("autoindex off;", text)
        self.assertNotIn("0.0.0.0:8080", text)

    def test_units_are_private_and_parallel_workers(self):
        units = INFRA / "systemd"
        api = (units / "repobeagle-api.service").read_text()
        self.assertIn("EnvironmentFile=%h/.config/repobeagle/api.env", api)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", api)
        self.assertIn("venv/bin/python -m api", api)
        self.assertNotIn("RB_ORACLE_MYSQL_DSN=", api)
        scan = (units / "repobeagle-scan.service").read_text()
        self.assertIn("--workers 3", scan)
        self.assertIn("--limit 6", scan)
        self.assertIn("--timeout 600", scan)
        self.assertNotIn("--limit 12", scan)
        self.assertNotIn("--limit 60", scan)
        scan_timer = (ROOT / "ops" / "repobeagle-scan.timer").read_text()
        self.assertIn("OnUnitInactiveSec=15s", scan_timer)
        self.assertIn("AccuracySec=5s", scan_timer)
        backup = (units / "repobeagle-vps-backup.service").read_text()
        self.assertIn("ops.vps_backup create", backup)
        self.assertNotIn("RB_BACKUP_SIGNING_KEY=", backup)
        monitor = (units / "repobeagle-vps-monitor.service").read_text()
        self.assertIn("ops.vps_monitor", monitor)
        self.assertIn("venv/bin/python", monitor)
        self.assertNotIn("password", monitor.lower())
        sync = (units / "repobeagle-public-sync.service").read_text()
        self.assertIn("/srv/repobeagle-public/", sync)
        self.assertIn("--delete", sync)
        self.assertIn("--exclude=.rb-publish-*.tmp", sync)
        self.assertNotIn("--exclude=tmp*", sync)
        pipeline = (units / "repobeagle-pipeline.service").read_text()
        self.assertIn("-m rb_service.pipeline", pipeline)
        self.assertIn("/srv/repobeagle-live/pipeline.json", pipeline)
        pipeline_timer = (units / "repobeagle-pipeline.timer").read_text()
        self.assertIn("OnUnitInactiveSec=5s", pipeline_timer)
        self.assertIn("AccuracySec=1s", pipeline_timer)
        projection = (units / "repobeagle-public-projection.service").read_text()
        self.assertIn("rb_service.catalog_projection", projection)
        self.assertIn("EnvironmentFile=%h/.config/repobeagle/publisher.env", projection)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", projection)
        self.assertIn("flock -s", projection)
        self.assertNotIn("RB_ORACLE_MYSQL_DSN=", projection)

    def test_worker_spec_is_amd64_and_digest_pinned(self):
        spec = json.loads((ROOT / "ops" / "spec.vps.example.json").read_text())
        self.assertEqual(spec["platform"], "linux/amd64")
        self.assertEqual(spec["network"], "rb-restricted-vps")
        self.assertRegex(spec["image"], r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(spec["args"][:2], ["--consumer", "--action"])

    def test_docs_include_preservation_cutover_and_rollback(self):
        deployment = (ROOT / "docs" / "vps-deployment.md").read_text()
        runbook = (ROOT / "docs" / "vps-runbook.md").read_text()
        for needle in (
            "Historical preservation and cutover",
            "encrypted off-host",
            "Cloudflare DNS",
            "Rollback",
        ):
            self.assertIn(needle, deployment)
        for needle in (
            "vps_preflight",
            "oracle_history cutover-check",
            "vps_backup",
            "vps_rollback",
            "sole writer",
        ):
            self.assertIn(needle, runbook)


if __name__ == "__main__":
    unittest.main()
