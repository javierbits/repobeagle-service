provider "oci" {
  region = var.region
}

locals {
  common_tags = merge(
    {
      "service"     = "repobeagle"
      "environment" = "staging"
      "managed-by"  = "opentofu"
      "boundary"    = "private-no-public-ingress"
    },
    var.oci_tags,
  )

  # Both VMs use OCI link-local time sync; operator verifies chrony after boot.
  scanner_cloud_init = <<-CLOUD
    #cloud-config
    timezone: UTC
    disable_root: true
    ssh_pwauth: false
    write_files:
      - path: /etc/chrony/conf.d/oci-ntp.conf
        permissions: "0644"
        content: |
          # OCI link-local NTP/DNS endpoint; verify in the target tenancy.
          server 169.254.169.254 iburst
  CLOUD

  api_cloud_init = <<-CLOUD
    #cloud-config
    timezone: UTC
    disable_root: true
    ssh_pwauth: false
    write_files:
      - path: /etc/chrony/conf.d/oci-ntp.conf
        permissions: "0644"
        content: |
          # OCI link-local NTP/DNS endpoint; verify in the target tenancy.
          server 169.254.169.254 iburst
  CLOUD

  scanner_metadata = merge(
    { user_data = base64encode(local.scanner_cloud_init) },
    var.ssh_public_key != "" ? { ssh_authorized_keys = var.ssh_public_key } : {},
  )
  api_metadata = merge(
    { user_data = base64encode(local.api_cloud_init) },
    var.ssh_public_key != "" ? { ssh_authorized_keys = var.ssh_public_key } : {},
  )
}

resource "oci_core_vcn" "catalog" {
  compartment_id = var.compartment_id
  cidr_block     = var.vcn_cidr
  display_name   = "repobeagle-staging"
  dns_label      = "repobeagle"
  freeform_tags  = local.common_tags
}

# OCI NAT Gateway is part of the VCN/Always Free envelope and is not a billed
# appliance. It provides outbound-only egress; there is no Internet Gateway,
# no public subnet, no public IP and no load balancer.
resource "oci_core_nat_gateway" "egress" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.catalog.id
  display_name   = "repobeagle-outbound-only"
  freeform_tags  = local.common_tags
}

resource "oci_core_route_table" "egress" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.catalog.id
  display_name   = "repobeagle-private-egress"
  freeform_tags  = local.common_tags

  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_nat_gateway.egress.id
  }
}

# Empty security lists guarantee that NSGs are the only allow path and that the
# default VCN rules cannot add public ingress.
resource "oci_core_security_list" "deny_all" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.catalog.id
  display_name   = "repobeagle-deny-all"
  freeform_tags  = local.common_tags
}

resource "oci_core_subnet" "scanner" {
  compartment_id             = var.compartment_id
  vcn_id                     = oci_core_vcn.catalog.id
  cidr_block                 = var.scanner_subnet_cidr
  display_name               = "repobeagle-scanner-private"
  dns_label                  = "scanner"
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.egress.id
  security_list_ids          = [oci_core_security_list.deny_all.id]
  freeform_tags              = local.common_tags
}

resource "oci_core_subnet" "api" {
  compartment_id             = var.compartment_id
  vcn_id                     = oci_core_vcn.catalog.id
  cidr_block                 = var.api_subnet_cidr
  display_name               = "repobeagle-api-private"
  dns_label                  = "api"
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.egress.id
  security_list_ids          = [oci_core_security_list.deny_all.id]
  freeform_tags              = local.common_tags
}

resource "oci_core_subnet" "db" {
  compartment_id             = var.compartment_id
  vcn_id                     = oci_core_vcn.catalog.id
  cidr_block                 = var.db_subnet_cidr
  display_name               = "repobeagle-mysql-private"
  dns_label                  = "mysql"
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.egress.id
  security_list_ids          = [oci_core_security_list.deny_all.id]
  freeform_tags              = local.common_tags
}

resource "oci_core_network_security_group" "scanner" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.catalog.id
  display_name   = "repobeagle-scanner-publisher"
  freeform_tags  = local.common_tags
}

resource "oci_core_network_security_group" "api" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.catalog.id
  display_name   = "repobeagle-api"
  freeform_tags  = local.common_tags
}

resource "oci_core_network_security_group" "mysql" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.catalog.id
  display_name   = "repobeagle-mysql"
  freeform_tags  = local.common_tags
}

# Outbound HTTPS for provider APIs, Docker image pulls and
# staging publication. No inbound rules are attached to scanner or API.
resource "oci_core_network_security_group_security_rule" "scanner_https_out" {
  network_security_group_id = oci_core_network_security_group.scanner.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = "0.0.0.0/0"
  destination_type          = "CIDR_BLOCK"
  description               = "outbound HTTPS only"
  tcp_options {
    destination_port_range {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_network_security_group_security_rule" "api_https_out" {
  network_security_group_id = oci_core_network_security_group.api.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = "0.0.0.0/0"
  destination_type          = "CIDR_BLOCK"
  description               = "outbound HTTPS for API host"
  tcp_options {
    destination_port_range {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_network_security_group_security_rule" "scanner_dns_udp_out" {
  network_security_group_id = oci_core_network_security_group.scanner.id
  direction                 = "EGRESS"
  protocol                  = "17"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local DNS and NTP"
  udp_options {
    destination_port_range {
      min = 53
      max = 53
    }
  }
}

resource "oci_core_network_security_group_security_rule" "scanner_dns_tcp_out" {
  network_security_group_id = oci_core_network_security_group.scanner.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local DNS over TCP"
  tcp_options {
    destination_port_range {
      min = 53
      max = 53
    }
  }
}

resource "oci_core_network_security_group_security_rule" "scanner_ntp_out" {
  network_security_group_id = oci_core_network_security_group.scanner.id
  direction                 = "EGRESS"
  protocol                  = "17"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local NTP"
  udp_options {
    destination_port_range {
      min = 123
      max = 123
    }
  }
}

resource "oci_core_network_security_group_security_rule" "api_dns_udp_out" {
  network_security_group_id = oci_core_network_security_group.api.id
  direction                 = "EGRESS"
  protocol                  = "17"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local DNS and NTP"
  udp_options {
    destination_port_range {
      min = 53
      max = 53
    }
  }
}

resource "oci_core_network_security_group_security_rule" "api_dns_tcp_out" {
  network_security_group_id = oci_core_network_security_group.api.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local DNS over TCP"
  tcp_options {
    destination_port_range {
      min = 53
      max = 53
    }
  }
}

resource "oci_core_network_security_group_security_rule" "api_ntp_out" {
  network_security_group_id = oci_core_network_security_group.api.id
  direction                 = "EGRESS"
  protocol                  = "17"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local NTP"
  udp_options {
    destination_port_range {
      min = 123
      max = 123
    }
  }
}

# MySQL.Free reaches OCI services (including Object Storage backups) through
# the outbound-only NAT gateway; ingress stays limited to the client NSGs.
resource "oci_core_network_security_group_security_rule" "mysql_https_out" {
  network_security_group_id = oci_core_network_security_group.mysql.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = "0.0.0.0/0"
  destination_type          = "CIDR_BLOCK"
  description               = "outbound HTTPS for OCI service access"
  tcp_options {
    destination_port_range {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_network_security_group_security_rule" "mysql_dns_udp_out" {
  network_security_group_id = oci_core_network_security_group.mysql.id
  direction                 = "EGRESS"
  protocol                  = "17"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local DNS"
  udp_options {
    destination_port_range {
      min = 53
      max = 53
    }
  }
}

resource "oci_core_network_security_group_security_rule" "mysql_dns_tcp_out" {
  network_security_group_id = oci_core_network_security_group.mysql.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local DNS over TCP"
  tcp_options {
    destination_port_range {
      min = 53
      max = 53
    }
  }
}

resource "oci_core_network_security_group_security_rule" "mysql_ntp_out" {
  network_security_group_id = oci_core_network_security_group.mysql.id
  direction                 = "EGRESS"
  protocol                  = "17"
  destination               = var.dns_ntp_cidr
  destination_type          = "CIDR_BLOCK"
  description               = "link-local NTP"
  udp_options {
    destination_port_range {
      min = 123
      max = 123
    }
  }
}

# Permit both sides of the private, stateful database connection.
resource "oci_core_network_security_group_security_rule" "mysql_out" {
  for_each = {
    api     = oci_core_network_security_group.api.id
    scanner = oci_core_network_security_group.scanner.id
  }
  network_security_group_id = each.value
  direction                 = "EGRESS"
  protocol                  = "6"
  destination_type          = "NETWORK_SECURITY_GROUP"
  destination               = oci_core_network_security_group.mysql.id
  tcp_options {
    destination_port_range {
      min = 3306
      max = 3306
    }
  }
}

# Use cloudflared --protocol http2. Refresh the IPv4 list from
# https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/
resource "oci_core_network_security_group_security_rule" "api_tunnel_out" {
  for_each = toset([
    "198.41.192.167", "198.41.192.67", "198.41.192.57", "198.41.192.107", "198.41.192.27",
    "198.41.192.7", "198.41.192.227", "198.41.192.47", "198.41.192.37", "198.41.192.77",
    "198.41.200.13", "198.41.200.193", "198.41.200.33", "198.41.200.233", "198.41.200.53",
    "198.41.200.63", "198.41.200.113", "198.41.200.73", "198.41.200.43", "198.41.200.23",
  ])
  network_security_group_id = oci_core_network_security_group.api.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination_type          = "CIDR_BLOCK"
  destination               = "${each.value}/32"
  tcp_options {
    destination_port_range {
      min = 7844
      max = 7844
    }
  }
}

# MySQL accepts 3306 only from the API and scanner/publisher NSGs.
resource "oci_core_network_security_group_security_rule" "mysql_from_api" {
  network_security_group_id = oci_core_network_security_group.mysql.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = oci_core_network_security_group.api.id
  source_type               = "NETWORK_SECURITY_GROUP"
  description               = "MySQL from API NSG only"
  tcp_options {
    destination_port_range {
      min = 3306
      max = 3306
    }
  }
}

resource "oci_core_network_security_group_security_rule" "mysql_from_scanner" {
  network_security_group_id = oci_core_network_security_group.mysql.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = oci_core_network_security_group.scanner.id
  source_type               = "NETWORK_SECURITY_GROUP"
  description               = "MySQL from scanner/publisher NSG only"
  tcp_options {
    destination_port_range {
      min = 3306
      max = 3306
    }
  }
}

# Optional private management path (for example an OCI Bastion private
# endpoint). Empty by default, so no inbound rule exists unless an operator
# explicitly supplies a non-public CIDR.
resource "oci_core_network_security_group_security_rule" "scanner_ssh_management" {
  count                     = var.management_source_cidr == "" ? 0 : 1
  network_security_group_id = oci_core_network_security_group.scanner.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = var.management_source_cidr
  source_type               = "CIDR_BLOCK"
  description               = "operator management SSH from private CIDR"
  tcp_options {
    destination_port_range {
      min = 22
      max = 22
    }
  }
}

resource "oci_core_network_security_group_security_rule" "api_ssh_management" {
  count                     = var.management_source_cidr == "" ? 0 : 1
  network_security_group_id = oci_core_network_security_group.api.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = var.management_source_cidr
  source_type               = "CIDR_BLOCK"
  description               = "operator management SSH from private CIDR"
  tcp_options {
    destination_port_range {
      min = 22
      max = 22
    }
  }
}

resource "oci_core_instance" "scanner" {
  availability_domain = var.availability_domain
  compartment_id      = var.compartment_id
  display_name        = "repobeagle-scanner-publisher"
  shape               = "VM.Standard.A1.Flex"
  freeform_tags       = local.common_tags
  metadata            = local.scanner_metadata

  shape_config {
    ocpus         = var.scanner_ocpus
    memory_in_gbs = var.scanner_memory_gb
  }

  source_details {
    source_type             = "image"
    source_id               = var.scanner_image_id
    boot_volume_size_in_gbs = var.scanner_boot_gb
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.scanner.id
    assign_public_ip = false
    nsg_ids          = [oci_core_network_security_group.scanner.id]
    hostname_label   = "repobeagle-scanner"
  }
}

resource "oci_core_instance" "api" {
  availability_domain = var.availability_domain
  compartment_id      = var.compartment_id
  display_name        = "repobeagle-api"
  shape               = "VM.Standard.A1.Flex"
  freeform_tags       = local.common_tags
  metadata            = local.api_metadata

  shape_config {
    ocpus         = var.api_ocpus
    memory_in_gbs = var.api_memory_gb
  }

  source_details {
    source_type             = "image"
    source_id               = var.api_image_id
    boot_volume_size_in_gbs = var.api_boot_gb
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.api.id
    assign_public_ip = false
    nsg_ids          = [oci_core_network_security_group.api.id]
    hostname_label   = "repobeagle-api"
  }
}

resource "oci_mysql_mysql_db_system" "catalog" {
  availability_domain     = var.availability_domain
  compartment_id          = var.compartment_id
  display_name            = "repobeagle-catalog"
  subnet_id               = oci_core_subnet.db.id
  nsg_ids                 = [oci_core_network_security_group.mysql.id]
  shape_name              = "MySQL.Free"
  mysql_version           = var.mysql_version
  admin_username          = var.mysql_admin_username
  admin_password          = var.mysql_admin_password
  data_storage_size_in_gb = var.mysql_data_gb
  hostname_label          = "repobeagle-catalog"
  freeform_tags           = local.common_tags

  # MySQL.Free rejects an explicit backup_policy on CreateDbSystem; OCI manages
  # the Always Free backup behavior. Keep independent off-host backups.
}
