variable "compartment_id" {
  type        = string
  description = "OCI compartment for the isolated RepoBeagle staging resources."
  validation {
    condition     = can(regex("^ocid1\\.compartment\\.", var.compartment_id))
    error_message = "compartment_id must be an OCI compartment OCID."
  }
}

variable "region" {
  type        = string
  description = "Tenancy home region for the Always Free staging footprint."
  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]+-[0-9]+$", var.region))
    error_message = "region must be an OCI region identifier such as us-ashburn-1."
  }
}

variable "availability_domain" {
  type        = string
  description = "Availability domain in the home region; operator-supplied, never hardcoded."
}

variable "scanner_image_id" {
  type        = string
  description = "Ubuntu ARM64 image OCID for VM.Standard.A1.Flex (operator-supplied)."
  validation {
    condition     = can(regex("^ocid1\\.image\\.", var.scanner_image_id))
    error_message = "scanner_image_id must be an OCI image OCID."
  }
}

variable "api_image_id" {
  type        = string
  description = "Ubuntu ARM64 image OCID for VM.Standard.A1.Flex (operator-supplied)."
  validation {
    condition     = can(regex("^ocid1\\.image\\.", var.api_image_id))
    error_message = "api_image_id must be an OCI image OCID."
  }
}

variable "vcn_cidr" {
  type        = string
  default     = "10.0.0.0/16"
  description = "Private VCN CIDR; no public subnets are created."
}

variable "scanner_subnet_cidr" {
  type        = string
  default     = "10.0.1.0/24"
  description = "Private subnet for the scanner and publisher VM."
}

variable "api_subnet_cidr" {
  type        = string
  default     = "10.0.2.0/24"
  description = "Private subnet for the read API VM."
}

variable "db_subnet_cidr" {
  type        = string
  default     = "10.0.3.0/24"
  description = "Private subnet for MySQL.Free."
}

variable "scanner_ocpus" {
  type        = number
  default     = 1
  description = "Always Free A1 OCPU for the scanner/publisher VM."
  validation {
    condition     = var.scanner_ocpus == 1
    error_message = "The two-A1 staging envelope fixes scanner_ocpus at 1."
  }
}

variable "scanner_memory_gb" {
  type        = number
  default     = 6
  description = "Always Free A1 memory in GB for the scanner/publisher VM."
  validation {
    condition     = var.scanner_memory_gb == 6
    error_message = "The two-A1 staging envelope fixes scanner_memory_gb at 6."
  }
}

variable "api_ocpus" {
  type        = number
  default     = 1
  description = "Always Free A1 OCPU for the read API VM."
  validation {
    condition     = var.api_ocpus == 1
    error_message = "The two-A1 staging envelope fixes api_ocpus at 1."
  }
}

variable "api_memory_gb" {
  type        = number
  default     = 6
  description = "Always Free A1 memory in GB for the read API VM."
  validation {
    condition     = var.api_memory_gb == 6
    error_message = "The two-A1 staging envelope fixes api_memory_gb at 6."
  }
}

variable "scanner_boot_gb" {
  type        = number
  default     = 150
  description = "Boot volume size in GB for the scanner/publisher VM."
  validation {
    condition     = var.scanner_boot_gb == 150
    error_message = "The staging envelope fixes scanner_boot_gb at 150."
  }
}

variable "api_boot_gb" {
  type        = number
  default     = 50
  description = "Boot volume size in GB for the API VM."
  validation {
    condition     = var.api_boot_gb == 50
    error_message = "The staging envelope fixes api_boot_gb at 50."
  }
}

variable "mysql_data_gb" {
  type        = number
  default     = 50
  description = "MySQL.Free data and logs allocation in GiB."
  validation {
    condition     = var.mysql_data_gb == 50
    error_message = "The staging envelope fixes mysql_data_gb at 50."
  }
}

variable "mysql_version" {
  type        = string
  default     = null
  description = "Leave null for the provider default; MySQL.Free requires the latest active MySQL version."
}

variable "mysql_admin_username" {
  type        = string
  default     = "repobeagle_admin"
  description = "Private MySQL administrator username (not a secret)."
  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9_]{2,31}$", var.mysql_admin_username))
    error_message = "mysql_admin_username must be a simple MySQL identifier."
  }
}

variable "mysql_admin_password" {
  type        = string
  sensitive   = true
  description = "MySQL administrator password supplied only through TF_VAR_mysql_admin_password or private tfvars."
  validation {
    condition     = length(var.mysql_admin_password) >= 16 && length(var.mysql_admin_password) <= 32 && !can(regex("(?i)placeholder|changeme|replace", var.mysql_admin_password))
    error_message = "mysql_admin_password must be operator-supplied (16-32 characters, OCI MySQL limit), never a committed placeholder."
  }
}

variable "ssh_public_key" {
  type        = string
  default     = ""
  description = "Optional operator SSH public key for break-glass access; never a private key."
}

variable "management_source_cidr" {
  type        = string
  default     = ""
  description = "Optional private management/bastion CIDR allowed to reach SSH; empty disables all inbound SSH."
  validation {
    condition     = var.management_source_cidr == "" || (can(cidrhost(var.management_source_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], var.management_source_cidr))
    error_message = "management_source_cidr must be empty or a private CIDR, never 0.0.0.0/0 or ::/0."
  }
}

variable "dns_ntp_cidr" {
  type        = string
  default     = "169.254.169.254/32"
  description = "Link-local OCI DNS/NTP endpoint; verify in the target tenancy before apply."
}

variable "oci_tags" {
  type        = map(string)
  default     = {}
  description = "Optional non-secret freeform tags applied to created resources."
}
