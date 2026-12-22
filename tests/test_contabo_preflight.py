import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime
from pathlib import Path

from ops import contabo_preflight
from ops.contabo_preflight import ValidationError, validate_inventory

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "ops" / "contabo-inventory.example.json"
AS_OF = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def load_sample():
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


class ContaboPreflightTests(unittest.TestCase):
    def assertInvalid(self, doc, needle, *, as_of=AS_OF):
        with self.assertRaises(ValidationError) as ctx:
            validate_inventory(doc, as_of=as_of)
        messages = " | ".join(f"{e['path']}: {e['message']}" for e in ctx.exception.errors)
        self.assertIn(needle, messages)
        return ctx.exception.errors

    def test_sample_inventory_passes_and_reports_envelope(self):
        result = validate_inventory(load_sample(), as_of=AS_OF)
        self.assertTrue(result["ok"])
        summary = result["summary"]
        self.assertEqual(summary["provider"], "contabo")
        self.assertEqual(summary["os"], "ubuntu-24.04")
        self.assertEqual(summary["arch"], "amd64")
        self.assertEqual(summary["vcpus"], 6)
        self.assertEqual(summary["memory_gb"], 12)
        self.assertEqual(summary["disk_gb"], 200)
        self.assertEqual(summary["disk_usable_gib"], 186.26)
        self.assertEqual(summary["allocated_gib"], 166.0)
        self.assertEqual(summary["free_after_allocations_gib"], 20.26)
        self.assertEqual(summary["mysql_public_database"], "repobeagle_catalog")
        self.assertEqual(summary["mysql_private_database"], "repobeagle_history")
        self.assertEqual(summary["api_bind"], "loopback")
        self.assertEqual(summary["api_port"], 8080)
        self.assertEqual(summary["docker_platform"], "linux/amd64")
        self.assertEqual(summary["workers"], 1)
        self.assertEqual(summary["backup_target"], "existing-hardware")
        self.assertEqual(summary["backup_required_gb"], 20)
        self.assertEqual(summary["backup_free_gb"], 200)
        self.assertEqual(summary["previous_projection_generation"], 1)

    def test_cli_command_and_failure_exit(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with redirect_stdout(out):
                self.assertEqual(
                    contabo_preflight.main([str(bad), "--as-of", "2026-12-22T12:00:00Z"]), 1
                )
            self.assertIn("invalid JSON", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                contabo_preflight.main([str(SAMPLE), "--as-of", "2026-12-22T12:00:00Z"]), 0
            )
        self.assertIn('"ok": true', out.getvalue())

    def test_missing_unknown_and_boolean_values_rejected(self):
        doc = load_sample()
        del doc["target"]["alias"]
        self.assertInvalid(doc, "$.target.alias: is required")
        doc = load_sample()
        doc["surprise"] = True
        self.assertInvalid(doc, "$.surprise: is not a recognized field")
        doc = load_sample()
        doc["target"]["vps_id"] = None
        self.assertInvalid(doc, "$.target.vps_id: must be a string")
        doc = load_sample()
        doc["target"]["vcpus"] = True
        self.assertInvalid(
            doc, "$.target.vcpus: must be a finite number (booleans are not numbers)"
        )
        doc = load_sample()
        doc["capacity"]["reserve_gib"] = False
        self.assertInvalid(
            doc, "$.capacity.reserve_gib: must be a finite number (booleans are not numbers)"
        )
        doc = load_sample()
        doc["docker"]["workers"] = "1"
        self.assertInvalid(doc, "$.docker.workers: must be a finite number")

    def test_target_envelope_and_capacity_limits(self):
        doc = load_sample()
        doc["target"]["os"] = "debian-12"
        self.assertInvalid(doc, "$.target.os: must be 'ubuntu-24.04' for staging")
        doc = load_sample()
        doc["target"]["arch"] = "arm64"
        self.assertInvalid(doc, "$.target.arch: must be 'amd64'")
        doc = load_sample()
        doc["target"]["kernel_arch"] = "aarch64"
        self.assertInvalid(doc, "$.target.kernel_arch: must be 'x86_64'")
        doc = load_sample()
        doc["target"]["vcpus"] = 5
        self.assertInvalid(doc, "$.target.vcpus: must be >= 6 vCPUs")
        doc = load_sample()
        doc["target"]["memory_gb"] = 11
        self.assertInvalid(doc, "$.target.memory_gb: must be >= 12 GB")
        doc = load_sample()
        doc["target"]["disk_gb"] = 199
        self.assertInvalid(doc, "$.target.disk_gb: must be >= 200 GB")
        doc = load_sample()
        doc["capacity"]["reserve_gib"] = 31
        self.assertInvalid(doc, "$.capacity.reserve_gib: must be >= 32 GiB")
        doc = load_sample()
        doc["capacity"]["backup_staging_gb"] = 60
        self.assertInvalid(doc, "$.capacity: allocations and reserve require")
        doc = load_sample()
        doc["capacity"]["mysql_history_gb"] = 10
        self.assertInvalid(doc, "$.capacity.mysql_history_gb: 10 GB is below estimate 32 GB")
        doc = load_sample()
        doc["capacity"]["logs_gb"] = -1
        self.assertInvalid(doc, "$.capacity.logs_gb: must be >= 0")

    def test_mysql_separation_and_api_privileges(self):
        doc = load_sample()
        doc["mysql"]["private_database"] = "repobeagle_catalog"
        self.assertInvalid(doc, "$.mysql.private_database: must differ from public_database")
        doc = load_sample()
        doc["mysql"]["api_account"] = "catalog_writer"
        self.assertInvalid(
            doc,
            "$.mysql.publisher_write_account: must differ from $.mysql.api_account",
        )
        doc = load_sample()
        doc["mysql"]["api_select_only"] = False
        self.assertInvalid(doc, "$.mysql.api_select_only: must be true")
        doc = load_sample()
        doc["mysql"]["api_no_private_privileges"] = False
        self.assertInvalid(doc, "$.mysql.api_no_private_privileges: must be true")
        doc = load_sample()
        doc["mysql"]["bind"] = "0.0.0.0"
        self.assertInvalid(doc, "$.mysql.bind: must be 'loopback'")
        doc = load_sample()
        doc["mysql"]["tls_required"] = False
        self.assertInvalid(doc, "$.mysql.tls_required: must be true")
        doc = load_sample()
        doc["mysql"]["separate_databases"] = False
        self.assertInvalid(doc, "$.mysql.separate_databases: must be true")
        doc = load_sample()
        doc["mysql"]["public_database"] = "Bad-Name"
        self.assertInvalid(doc, "$.mysql.public_database: does not match")

    def test_api_loopback_and_no_public_exposure(self):
        doc = load_sample()
        doc["api"]["bind"] = "0.0.0.0"
        self.assertInvalid(doc, "$.api.bind: must be 'loopback'")
        doc = load_sample()
        doc["api"]["public_ingress"] = True
        self.assertInvalid(doc, "$.api.public_ingress: must be false")
        doc = load_sample()
        doc["api"]["raw_reports_served"] = True
        self.assertInvalid(doc, "$.api.raw_reports_served: must be false")
        doc = load_sample()
        doc["api"]["private_routes_denied"] = False
        self.assertInvalid(doc, "$.api.private_routes_denied: must be true")
        doc = load_sample()
        doc["api"]["port"] = 70000
        self.assertInvalid(doc, "$.api.port: must be <= 65535")
        doc = load_sample()
        doc["api"]["port"] = 8080.5
        self.assertInvalid(doc, "$.api.port: must be an integer")
        doc = load_sample()
        doc["api"]["tls_termination"] = "public-listener"
        self.assertInvalid(doc, "$.api.tls_termination: must be 'loopback-only'")

    def test_docker_amd64_isolation_and_qualification(self):
        doc = load_sample()
        doc["docker"]["image_platform"] = "linux/arm64"
        self.assertInvalid(doc, "$.docker.image_platform: must be 'linux/amd64' for amd64 staging")
        doc = load_sample()
        doc["docker"]["spec_platform"] = "linux/arm64"
        self.assertInvalid(doc, "$.docker.spec_platform: must be 'linux/amd64' for amd64 staging")
        doc = load_sample()
        doc["docker"]["arm64_image_rejected"] = False
        self.assertInvalid(doc, "$.docker.arm64_image_rejected: must be true")
        doc = load_sample()
        doc["docker"]["network"] = "bridge"
        self.assertInvalid(doc, "$.docker.network: does not match")
        doc = load_sample()
        doc["docker"]["network_internal"] = False
        self.assertInvalid(doc, "$.docker.network_internal: must be true")
        doc = load_sample()
        doc["docker"]["gateway_isolated"] = False
        self.assertInvalid(doc, "$.docker.gateway_isolated: must be true")
        doc = load_sample()
        doc["docker"]["relay_restricted"] = False
        self.assertInvalid(doc, "$.docker.relay_restricted: must be true")
        doc = load_sample()
        doc["docker"]["workers"] = 2
        self.assertInvalid(doc, "$.docker.workers: must be <= 1")
        doc = load_sample()
        doc["docker"]["image_ref"] = "ghcr.io/javierbits/repobeagle:latest"
        self.assertInvalid(doc, "$.docker.image_ref: does not match")
        doc = load_sample()
        doc["docker"]["provenance_verified"] = False
        self.assertInvalid(doc, "$.docker.provenance_verified: must be true")
        doc = load_sample()
        doc["docker"]["qualification_action"] = "push"
        self.assertInvalid(doc, "$.docker.qualification_action: must be a supported")
        doc = load_sample()
        doc["docker"]["qualification_report_digest"] = "abc"
        self.assertInvalid(doc, "$.docker.qualification_report_digest: does not match")
        doc = load_sample()
        doc["docker"]["qualified_at"] = "2026-12-01T10:00:00Z"
        self.assertInvalid(doc, "$.docker.qualified_at: image qualification is older than 168")

    def test_encrypted_off_host_backup_requirements(self):
        doc = load_sample()
        doc["backup"]["off_host"] = False
        self.assertInvalid(doc, "$.backup.off_host: must be true")
        doc = load_sample()
        doc["backup"]["independent"] = False
        self.assertInvalid(doc, "$.backup.independent: must be true")
        doc = load_sample()
        doc["backup"]["encrypted"] = False
        self.assertInvalid(doc, "$.backup.encrypted: must be true")
        doc = load_sample()
        doc["backup"]["encryption"] = "plain"
        self.assertInvalid(doc, "$.backup.encryption: must be 'openpgp'")
        doc = load_sample()
        doc["backup"]["recipient_fingerprint"] = "not-a-fingerprint"
        self.assertInvalid(doc, "$.backup.recipient_fingerprint: does not match")
        doc = load_sample()
        doc["backup"]["private_key_off_host"] = False
        self.assertInvalid(doc, "$.backup.private_key_off_host: must be true")
        doc = load_sample()
        doc["backup"]["includes_mysql_dumps"] = False
        self.assertInvalid(doc, "$.backup.includes_mysql_dumps: must be true")
        doc = load_sample()
        doc["backup"]["includes_private_history"] = False
        self.assertInvalid(doc, "$.backup.includes_private_history: must be true")
        doc = load_sample()
        doc["backup"]["keep_all_history"] = False
        self.assertInvalid(doc, "$.backup.keep_all_history: must be true")
        doc = load_sample()
        doc["backup"]["restore_tested"] = False
        self.assertInvalid(doc, "$.backup.restore_tested: must be true")
        doc = load_sample()
        doc["backup"]["restore_report_digest"] = "xyz"
        self.assertInvalid(doc, "$.backup.restore_report_digest: does not match")
        doc = load_sample()
        doc["backup"]["free_gb"] = 40
        self.assertInvalid(
            doc,
            "$.backup.free_gb: off-host free space 40 GB is below backup 20 GB plus reserve 32",
        )
        doc = load_sample()
        doc["backup"]["restore_tested_at"] = "2026-12-01T10:00:00Z"
        self.assertInvalid(doc, "$.backup.restore_tested_at: restore test is older than 168")

    def test_monitoring_rollback_and_scope_requirements(self):
        doc = load_sample()
        doc["monitoring"]["checks"].remove("alert_state")
        self.assertInvalid(doc, "$.monitoring.checks: missing required checks: alert_state")
        doc = load_sample()
        doc["monitoring"]["checks"].append("api_health")
        self.assertInvalid(doc, "$.monitoring.checks: duplicate checks: api_health")
        doc = load_sample()
        doc["monitoring"]["off_host"] = False
        self.assertInvalid(doc, "$.monitoring.off_host: must be true")
        doc = load_sample()
        doc["monitoring"]["independent"] = False
        self.assertInvalid(doc, "$.monitoring.independent: must be true")
        doc = load_sample()
        doc["monitoring"]["notify_enabled"] = True
        self.assertInvalid(doc, "$.monitoring.notify_enabled: must be false")
        doc = load_sample()
        doc["monitoring"]["disk_reserve_gib"] = 16
        self.assertInvalid(doc, "$.monitoring.disk_reserve_gib: must be >= 32 GiB")
        doc = load_sample()
        doc["monitoring"]["tested_at"] = "2026-12-01T10:00:00Z"
        self.assertInvalid(doc, "$.monitoring.tested_at: monitoring test is older than 168")
        doc = load_sample()
        doc["rollback"]["previous_release_id"] = ""
        self.assertInvalid(doc, "$.rollback.previous_release_id: must not be empty")
        doc = load_sample()
        doc["rollback"]["previous_projection_generation"] = 0
        self.assertInvalid(doc, "$.rollback.previous_projection_generation: must be >= 1")
        doc = load_sample()
        doc["rollback"]["backup_inventory_digest"] = "bad"
        self.assertInvalid(doc, "$.rollback.backup_inventory_digest: does not match")
        doc = load_sample()
        doc["rollback"]["single_writer_enforced"] = False
        self.assertInvalid(doc, "$.rollback.single_writer_enforced: must be true")
        doc = load_sample()
        doc["rollback"]["projection_rollback_tested"] = False
        self.assertInvalid(doc, "$.rollback.projection_rollback_tested: must be true")
        doc = load_sample()
        doc["rollback"]["no_data_deleted"] = False
        self.assertInvalid(doc, "$.rollback.no_data_deleted: must be true")
        doc = load_sample()
        doc["rollback"]["rehearsed_at"] = "2026-12-01T10:00:00Z"
        self.assertInvalid(doc, "$.rollback.rehearsed_at: rollback rehearsal is older than 168")
        doc = load_sample()
        doc["scope"]["staging_only"] = False
        self.assertInvalid(doc, "$.scope.staging_only: must be true")
        for key in (
            "production_changes",
            "dns_changes",
            "publishing",
            "paid_services",
            "oracle_changes",
        ):
            doc = load_sample()
            doc["scope"][key] = True
            self.assertInvalid(doc, f"$.scope.{key}: must be false")

    def test_stale_and_future_facts_rejected(self):
        doc = load_sample()
        doc["observed_at"] = "2026-12-21T11:00:00Z"
        self.assertInvalid(doc, "$.observed_at: live facts are older than 24 hours")
        doc = load_sample()
        doc["observed_at"] = "2026-12-23T12:00:00Z"
        self.assertInvalid(doc, "$.observed_at: is in the future")
        doc = load_sample()
        doc["docker"]["qualified_at"] = "2026-12-23T12:00:00Z"
        self.assertInvalid(doc, "$.docker.qualified_at: is in the future")
        doc = load_sample()
        doc["observed_at"] = "not-a-timestamp"
        self.assertInvalid(doc, "$.observed_at: must be an ISO-8601 UTC timestamp ending in Z")


if __name__ == "__main__":
    unittest.main()
