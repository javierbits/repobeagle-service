output "vcn_id" {
  description = "Private VCN OCID."
  value       = oci_core_vcn.catalog.id
}

output "scanner_subnet_id" {
  description = "Private scanner/publisher subnet OCID."
  value       = oci_core_subnet.scanner.id
}

output "api_subnet_id" {
  description = "Private API subnet OCID."
  value       = oci_core_subnet.api.id
}

output "db_subnet_id" {
  description = "Private MySQL subnet OCID."
  value       = oci_core_subnet.db.id
}

output "scanner_instance_id" {
  description = "Scanner/publisher compute instance OCID."
  value       = oci_core_instance.scanner.id
}

output "api_instance_id" {
  description = "Read API compute instance OCID."
  value       = oci_core_instance.api.id
}

output "mysql_db_system_id" {
  description = "Private MySQL.Free DB system OCID."
  value       = oci_mysql_mysql_db_system.catalog.id
}

output "mysql_private_ip" {
  description = "Private MySQL endpoint IP (sensitive; never commit)."
  value       = sensitive(try(oci_mysql_mysql_db_system.catalog.endpoints[0].ip_address, null))
  sensitive   = true
}

output "mysql_hostname" {
  description = "Private MySQL endpoint hostname (sensitive; never commit)."
  value       = sensitive(try(oci_mysql_mysql_db_system.catalog.endpoints[0].hostname, null))
  sensitive   = true
}
