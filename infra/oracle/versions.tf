terraform {
  required_version = ">= 1.6.0"

  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "10.0.0"
    }
  }

  # Remote state is required: it contains private IPs and instance metadata.
  # Configure a private, versioned, encrypted OCI Object Storage bucket through
  # private backend config (never commit backend credentials or state).
  # Validate offline with: tofu init -backend=false
  backend "oci" {}
}
