import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra" / "oracle"


def read(name):
    return (INFRA / name).read_text(encoding="utf-8")


def resource_blocks(text):
    blocks = {}
    for match in re.finditer(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', text):
        kind, name = match.groups()
        depth = 1
        index = match.end()
        while index < len(text) and depth:
            char = text[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            index += 1
        blocks[(kind, name)] = text[match.end() : index - 1]
    return blocks


class OracleInfraTests(unittest.TestCase):
    def setUp(self):
        self.main = read("main.tf")
        self.variables = read("variables.tf")
        self.versions = read("versions.tf")
        self.outputs = read("outputs.tf")
        self.example = read("terraform.tfvars.example")
        self.readme = read("README.md")
        self.blocks = resource_blocks(self.main)

    def test_provider_is_pinned_and_state_is_remote(self):
        self.assertRegex(
            self.versions,
            r'source\s*=\s*"oracle/oci"',
        )
        self.assertRegex(self.versions, r'version\s*=\s*"\d+\.\d+\.\d+"')
        self.assertIn('backend "oci"', self.versions)
        self.assertNotIn('backend "local"', self.versions)

    def assertBlock(self, body, pattern):
        self.assertRegex(body, pattern)

    def test_expected_private_footprint_shapes_and_sizes(self):
        scanner = self.blocks[("oci_core_instance", "scanner")]
        self.assertBlock(scanner, r'shape\s*=\s*"VM\.Standard\.A1\.Flex"')
        self.assertBlock(scanner, r"ocpus\s*=\s*var\.scanner_ocpus")
        self.assertBlock(scanner, r"memory_in_gbs\s*=\s*var\.scanner_memory_gb")
        self.assertBlock(scanner, r"source_id\s*=\s*var\.scanner_image_id")
        self.assertBlock(scanner, r"boot_volume_size_in_gbs\s*=\s*var\.scanner_boot_gb")
        self.assertBlock(scanner, r"availability_domain\s*=\s*var\.availability_domain")
        api = self.blocks[("oci_core_instance", "api")]
        self.assertBlock(api, r'shape\s*=\s*"VM\.Standard\.A1\.Flex"')
        self.assertBlock(api, r"ocpus\s*=\s*var\.api_ocpus")
        self.assertBlock(api, r"memory_in_gbs\s*=\s*var\.api_memory_gb")
        self.assertBlock(api, r"source_id\s*=\s*var\.api_image_id")
        self.assertBlock(api, r"boot_volume_size_in_gbs\s*=\s*var\.api_boot_gb")
        self.assertNotIn("VM.Standard.E2.1.Micro", self.main)
        self.assertNotIn("VM.Standard.E2.1.Micro", self.variables)
        mysql = self.blocks[("oci_mysql_mysql_db_system", "catalog")]
        self.assertBlock(mysql, r'shape_name\s*=\s*"MySQL\.Free"')
        self.assertBlock(mysql, r"data_storage_size_in_gb\s*=\s*var\.mysql_data_gb")
        self.assertBlock(mysql, r"admin_password\s*=\s*var\.mysql_admin_password")
        self.assertNotRegex(mysql, r"backup_policy\s*\{")
        for default in (
            r'variable "scanner_ocpus"[\s\S]*?default\s*=\s*1',
            r'variable "scanner_memory_gb"[\s\S]*?default\s*=\s*6',
            r'variable "api_ocpus"[\s\S]*?default\s*=\s*1',
            r'variable "api_memory_gb"[\s\S]*?default\s*=\s*6',
            r'variable "scanner_boot_gb"[\s\S]*?default\s*=\s*150',
            r'variable "api_boot_gb"[\s\S]*?default\s*=\s*50',
            r'variable "mysql_data_gb"[\s\S]*?default\s*=\s*50',
        ):
            self.assertRegex(self.variables, default)

    def test_no_public_ingress_no_public_ip_no_load_balancer(self):
        self.assertNotIn("oci_core_internet_gateway", self.main)
        self.assertNotIn("oci_load_balancer", self.main)
        self.assertNotIn("assign_public_ip = true", self.main)
        self.assertNotIn("assign_public_ip = true", self.variables)
        for (kind, name), body in self.blocks.items():
            if kind == "oci_core_subnet":
                self.assertIn("prohibit_public_ip_on_vnic = true", body, name)
                self.assertIn(
                    "security_list_ids          = [oci_core_security_list.deny_all.id]",
                    body,
                )
                self.assertIn(
                    "route_table_id             = oci_core_route_table.egress.id",
                    body,
                    name,
                )
            if kind == "oci_core_instance":
                self.assertIn("assign_public_ip = false", body, name)
                self.assertIn("nsg_ids", body)
        self.assertIn("oci_core_nat_gateway", self.main)
        self.assertIn("oci_core_route_table", self.main)
        # Only HTTPS/443 may egress to the internet; never inbound from 0.0.0.0/0.
        for (kind, name), body in self.blocks.items():
            if 'direction                 = "INGRESS"' in body:
                self.assertNotIn('source                    = "0.0.0.0/0"', body, name)
                self.assertNotIn('source                    = "::/0"', body, name)
            if 'destination               = "0.0.0.0/0"' in body:
                self.assertIn("EGRESS", body, name)
                self.assertIn("min = 443", body, name)
                self.assertIn("max = 443", body, name)
        # The security lists carry no default allow rules.
        deny = self.blocks[("oci_core_security_list", "deny_all")]
        self.assertNotIn("ingress_security_rules", deny)
        self.assertNotIn("egress_security_rules", deny)

    def test_private_database_and_tunnel_egress(self):
        rule = "oci_core_network_security_group_security_rule"
        db = self.blocks[rule, "mysql_out"]
        for role in ("api", "scanner", "mysql"):
            self.assertIn(f"oci_core_network_security_group.{role}.id", db)
        self.assertIn('destination_type          = "NETWORK_SECURITY_GROUP"', db)
        tunnel = self.blocks[rule, "api_tunnel_out"]
        self.assertIn("oci_core_network_security_group.api.id", tunnel)
        self.assertNotIn("scanner.id", tunnel)
        self.assertIn('/32"', tunnel)
        for body, port in ((db, 3306), (tunnel, 7844)):
            self.assertIn('direction                 = "EGRESS"', body)
            self.assertIn(f"min = {port}", body)
            self.assertIn(f"max = {port}", body)
            self.assertNotIn("0.0.0.0/0", body)

    def test_mysql_accepts_only_api_and_publisher_nsgs(self):
        mysql = self.blocks[("oci_mysql_mysql_db_system", "catalog")]
        self.assertBlock(mysql, r"nsg_ids\s*=\s*\[oci_core_network_security_group\.mysql\.id\]")
        ingress = {
            name: body
            for (kind, name), body in self.blocks.items()
            if kind == "oci_core_network_security_group_security_rule"
            and 'direction                 = "INGRESS"' in body
        }
        self.assertEqual(
            set(ingress),
            {
                "mysql_from_api",
                "mysql_from_scanner",
                "scanner_ssh_management",
                "api_ssh_management",
            },
        )
        self.assertIn(
            "source                    = oci_core_network_security_group.api.id",
            ingress["mysql_from_api"],
        )
        self.assertIn(
            "source                    = oci_core_network_security_group.scanner.id",
            ingress["mysql_from_scanner"],
        )
        for name in ("mysql_from_api", "mysql_from_scanner"):
            self.assertIn('source_type               = "NETWORK_SECURITY_GROUP"', ingress[name])
            self.assertIn("min = 3306", ingress[name])
        for name in ("scanner_ssh_management", "api_ssh_management"):
            self.assertIn("count                     = var.management_source_cidr", ingress[name])
            self.assertIn("min = 22", ingress[name])
        # The optional management CIDR explicitly rejects public ranges.
        self.assertIn(
            '!contains(["0.0.0.0/0", "::/0"], var.management_source_cidr)',
            self.variables,
        )

    def test_outbound_https_dns_and_time_sync_documented(self):
        names = {name for _, name in self.blocks}
        for name in (
            "scanner_https_out",
            "api_https_out",
            "scanner_dns_udp_out",
            "scanner_dns_tcp_out",
            "scanner_ntp_out",
            "api_dns_udp_out",
            "api_dns_tcp_out",
            "api_ntp_out",
            "mysql_https_out",
            "mysql_dns_udp_out",
            "mysql_dns_tcp_out",
            "mysql_ntp_out",
        ):
            self.assertIn(name, names)
        self.assertIn("server 169.254.169.254 iburst", self.main)
        for needle in (
            "Management",
            "Time sync",
            "tofu init -backend=false",
            "tofu validate",
            "Recovery",
            "Teardown",
            "TF_VAR_mysql_admin_password",
            "mysqldbsystem",
        ):
            self.assertIn(needle, self.readme)

    def test_no_embedded_secrets_and_images_are_inputs(self):
        self.assertNotRegex(self.main, r'admin_password\s*=\s*"[^"]+"')
        self.assertNotRegex(self.example, r"(?m)^\s*mysql_admin_password\s*=")
        self.assertNotRegex(self.main, r"ocid1\.image\.")
        self.assertNotIn('scanner_image_id = "ocid1.image', self.main)
        self.assertIn("source_id               = var.scanner_image_id", self.main)
        self.assertIn("source_id               = var.api_image_id", self.main)
        self.assertNotRegex(self.main, r"BEGIN [A-Z ]*PRIVATE KEY")
        self.assertIn("TF_VAR_mysql_admin_password", self.example)
        self.assertIn("length(var.mysql_admin_password) <= 32", self.variables)

    def test_outputs_do_not_expose_secret_material(self):
        self.assertNotIn("admin_password", self.outputs)
        self.assertIn("sensitive(", self.outputs)

    def test_gitignore_protects_state_and_private_inputs(self):
        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for pattern in ("*.tfstate", "*.tfplan", ".terraform/", "infra/oracle/terraform.tfvars"):
            self.assertIn(pattern, ignore)


if __name__ == "__main__":
    unittest.main()
