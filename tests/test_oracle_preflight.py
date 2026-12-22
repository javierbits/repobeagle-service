import copy
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from ops import oracle_preflight
from ops.oracle_preflight import ValidationError, run, validate_inventory

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "ops" / "oracle-inventory.example.json"
AS_OF = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def load_sample():
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


class OraclePreflightTests(unittest.TestCase):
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
        self.assertEqual(summary["a1_ocpu_hours"], 1488)
        self.assertEqual(summary["a1_memory_gb_hours"], 8928)
        self.assertEqual(summary["block_storage_gb"], 200)
        self.assertEqual(summary["mysql_data_gb"], 50)
        self.assertEqual(summary["reserve_gib"], 32)
        self.assertEqual(summary["backup_required_gb"], 132)
        self.assertEqual(summary["backup_free_gb"], 200)

    def test_cli_command_and_failure_exit(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            self.assertEqual(
                oracle_preflight.main([str(bad), "--as-of", "2026-12-20T12:00:00Z"]), 1
            )
        self.assertEqual(
            oracle_preflight.main([str(SAMPLE), "--as-of", "2026-12-20T12:00:00Z"]),
            0,
        )

    def test_missing_and_unknown_fields_rejected(self):
        doc = load_sample()
        del doc["tenancy"]["always_free_confirmed"]
        self.assertInvalid(doc, "$.tenancy.always_free_confirmed: is required")
        doc = load_sample()
        doc["tenancy"]["home_region"] = None
        self.assertInvalid(doc, "$.tenancy.home_region: must be a string")
        doc = load_sample()
        doc["surprise"] = True
        self.assertInvalid(doc, "$.surprise: is not a recognized field")
        doc = load_sample()
        doc["tenancy"]["shape_available"]["VM.Standard.A1.Flex"] = "unknown"
        self.assertInvalid(doc, "$.tenancy.shape_available.VM.Standard.A1.Flex: must be a boolean")
        doc = load_sample()
        doc["images"]["scanner_image_id"] = "unknown"
        self.assertInvalid(doc, "$.images.scanner_image_id: must be a known live value")
        doc = load_sample()
        doc["images"]["scanner_image_id"] = "not-an-image"
        self.assertInvalid(doc, "$.images.scanner_image_id: does not match")
        doc = load_sample()
        doc["tenancy"]["shape_available"]["VM.Standard.E2.1.Micro"] = True
        self.assertInvalid(
            doc, "$.tenancy.shape_available.VM.Standard.E2.1.Micro: is not a recognized field"
        )

    def test_negative_and_boolean_as_number_rejected(self):
        doc = load_sample()
        doc["existing_usage"]["a1_ocpus"] = -1
        self.assertInvalid(doc, "$.existing_usage.a1_ocpus: must be >= 0")
        doc = load_sample()
        doc["proposed"]["scanner"]["ocpus"] = True
        self.assertInvalid(
            doc,
            "$.proposed.scanner.ocpus: must be a finite number (booleans are not numbers)",
        )
        doc = load_sample()
        doc["reserve"]["gib"] = False
        self.assertInvalid(doc, "$.reserve.gib: must be a finite number (booleans are not numbers)")
        doc = load_sample()
        doc["proposed"]["scanner"]["memory_gb"] = "12"
        self.assertInvalid(doc, "$.proposed.scanner.memory_gb: must be a finite number")
        doc = load_sample()
        doc["proposed"]["api"]["ocpus"] = True
        self.assertInvalid(
            doc,
            "$.proposed.api.ocpus: must be a finite number (booleans are not numbers)",
        )

    def test_over_limit_values_rejected_with_actionable_paths(self):
        doc = load_sample()
        doc["existing_usage"]["a1_ocpus"] = 1
        errors = self.assertInvalid(doc, "exceeds limit 1500 A1 OCPU-hours/month")
        self.assertTrue(any(e["path"] == "$.existing_usage.a1_ocpus" for e in errors))
        doc = load_sample()
        doc["existing_usage"]["a1_memory_gb"] = 1
        self.assertInvalid(doc, "exceeds limit 9000 A1 GB-hours/month")
        doc = load_sample()
        doc["existing_usage"]["orphaned_disk_gb"] = 1
        self.assertInvalid(doc, "exceeds limit 200 GB block storage")
        doc = load_sample()
        doc["existing_usage"]["mysql_data_gb"] = 1
        self.assertInvalid(doc, "exceeds limit 50 GiB MySQL data and logs")
        doc = load_sample()
        doc["proposed"]["scanner"]["boot_gb"] = 151
        self.assertInvalid(doc, "exceeds limit 200 GB block storage")
        doc = load_sample()
        doc["proposed"]["scanner"]["ocpus"] = 2
        self.assertInvalid(doc, "3 A1 OCPUs exceeds limit 2 A1 OCPUs")
        self.assertInvalid(doc, "exceeds limit 1500 A1 OCPU-hours/month")
        doc = load_sample()
        doc["proposed"]["api"]["memory_gb"] = 7
        self.assertInvalid(doc, "13 A1 GB memory exceeds limit 12 A1 GB memory")
        self.assertInvalid(doc, "exceeds limit 9000 A1 GB-hours/month")

    def test_region_arch_shape_workers_and_boundary_rejected(self):
        doc = load_sample()
        doc["tenancy"]["target_region"] = "eu-frankfurt-1"
        self.assertInvalid(doc, "must equal home_region (us-ashburn-1)")
        doc = load_sample()
        doc["images"]["availability_domain"] = "example:eu-frankfurt-1-AD-1"
        self.assertInvalid(doc, "must belong to region us-ashburn-1")
        doc = load_sample()
        doc["proposed"]["scanner"]["arch"] = "amd64"
        self.assertInvalid(doc, "$.proposed.scanner.arch: must be arm64")
        doc = load_sample()
        doc["proposed"]["api"]["arch"] = "amd64"
        self.assertInvalid(doc, "$.proposed.api.arch: must be arm64")
        doc = load_sample()
        doc["proposed"]["scanner"]["shape"] = "VM.Standard.E2.1.Micro"
        self.assertInvalid(doc, "must be VM.Standard.A1.Flex")
        doc = load_sample()
        doc["proposed"]["api"]["shape"] = "VM.Standard.E2.1.Micro"
        self.assertInvalid(doc, "$.proposed.api.shape: must be VM.Standard.A1.Flex")
        doc = load_sample()
        doc["proposed"]["scanner"]["workers"] = 2
        self.assertInvalid(doc, "must be exactly 1 worker")
        doc = load_sample()
        doc["proposed"]["api"]["workers"] = 2
        self.assertInvalid(doc, "must be exactly 1 API worker")
        doc = load_sample()
        doc["proposed"]["mysql"]["public"] = True
        self.assertInvalid(doc, "$.proposed.mysql.public: must be false")
        doc = load_sample()
        doc["exposure"]["public_ingress"] = True
        self.assertInvalid(doc, "$.exposure.public_ingress: must be false")
        doc = load_sample()
        doc["exposure"]["api_bind"] = "0.0.0.0"
        self.assertInvalid(doc, "$.exposure.api_bind: must be loopback")
        doc = load_sample()
        doc["replacements"]["overlapping"] = True
        self.assertInvalid(doc, "$.replacements.overlapping: must be false")

    def test_reserve_and_independent_backup_capacity(self):
        doc = load_sample()
        doc["reserve"]["gib"] = 31
        self.assertInvalid(doc, "never lower the reserve")
        doc = load_sample()
        doc["backup"]["independent"] = False
        self.assertInvalid(doc, "$.backup.independent: must be true")
        doc = load_sample()
        doc["backup"]["off_host"] = False
        self.assertInvalid(doc, "$.backup.off_host: must be true")
        doc = load_sample()
        doc["backup"]["encrypted"] = False
        self.assertInvalid(doc, "$.backup.encrypted: must be true")
        doc = load_sample()
        doc["backup"]["restore_tested"] = False
        self.assertInvalid(doc, "$.backup.restore_tested: must be true")
        doc = load_sample()
        doc["backup"]["free_gb"] = 131
        self.assertInvalid(doc, "131 GiB free is below 132 GiB")

    def test_stale_future_and_unconfirmed_live_facts_fail_closed(self):
        doc = load_sample()
        self.assertInvalid(
            doc,
            "older than 24 hours; recheck before applying",
            as_of=datetime(2026, 12, 22, 12, 0, tzinfo=UTC),
        )
        doc = load_sample()
        self.assertInvalid(
            doc,
            "is in the future; recheck live facts",
            as_of=datetime(2026, 12, 20, 11, 0, tzinfo=UTC),
        )
        doc = load_sample()
        doc["tenancy"]["always_free_confirmed"] = False
        self.assertInvalid(doc, "must be true")
        doc = load_sample()
        doc["tenancy"]["always_free_checked_on"] = "2026-12-01"
        self.assertInvalid(doc, "eligibility check is older than 7 days")
        doc = load_sample()
        doc["tenancy"]["cost_estimate"]["monthly_usd"] = 5
        self.assertInvalid(doc, "must be 0 for the Always Free envelope")
        doc = load_sample()
        doc["tenancy"]["shape_available"]["MySQL.Free"] = False
        self.assertInvalid(doc, "$.tenancy.shape_available.MySQL.Free: must be true")

    def test_run_reads_file_and_reports_malformed_json(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "inventory.json"
            path.write_text(json.dumps(load_sample()), encoding="utf-8")
            self.assertTrue(run(path, as_of=AS_OF)["ok"])
            path.write_text("{", encoding="utf-8")
            with self.assertRaises(ValidationError) as ctx:
                run(path, as_of=AS_OF)
            self.assertIn("invalid JSON", ctx.exception.errors[0]["message"])
            with self.assertRaises(ValidationError) as ctx:
                run(Path(td) / "missing.json", as_of=AS_OF)
            self.assertIn("cannot read inventory", ctx.exception.errors[0]["message"])

    def test_multiple_errors_reported_together(self):
        doc = copy.deepcopy(load_sample())
        doc["proposed"]["scanner"]["ocpus"] = -2
        doc["proposed"]["api"]["boot_gb"] = -5
        doc["reserve"]["gib"] = 1
        with self.assertRaises(ValidationError) as ctx:
            validate_inventory(doc, as_of=AS_OF)
        paths = {e["path"] for e in ctx.exception.errors}
        self.assertGreaterEqual(len(paths), 3)


if __name__ == "__main__":
    unittest.main()
