# Private Oracle Cloud staging infrastructure (OpenTofu)

Isolated, Always Free staging footprint for RepoBeagle:

| Role | Resource | Boundary |
| --- | --- | --- |
| Scanner and publisher | `oci_core_instance.scanner` — `VM.Standard.A1.Flex`, 1 OCPU, 6 GB, 150 GB boot, ARM64 | Private subnet, no public IP, no inbound rules |
| Read API | `oci_core_instance.api` — `VM.Standard.A1.Flex`, 1 OCPU, 6 GB, 50 GB boot, ARM64 | Private subnet, no public IP, no inbound rules |
| Catalog | `oci_mysql_mysql_db_system.catalog` — `MySQL.Free`, 50 GiB data/logs | Private subnet; TCP 3306 only from API and scanner/publisher NSGs |
| Network | VCN, three private subnets, NSGs, outbound-only NAT gateway, empty security lists | No Internet Gateway, no public subnet, no load balancer, no paid NAT appliance |

Both compute roles use ARM64 A1.Flex so the combined footprint stays within the
2 OCPU / 12 GB / 200 GB boot staging envelope when `VM.Standard.E2.1.Micro` is
unavailable in the home availability domain.

`oci_core_nat_gateway.egress` is the OCI VCN outbound-only gateway; it is not a
separate billed appliance. Outbound rules permit HTTPS/443, private MySQL TCP/3306, API-only TCP/7844 to Cloudflare Tunnel endpoints (use `--protocol http2`) plus link-local DNS
(53) and NTP (123). The private MySQL subnet uses the same outbound-only route
so MySQL.Free can reach OCI services and Object Storage for backups; its 3306
ingress still accepts only the API and scanner/publisher NSGs. No resource
embeds credentials, keys or private hostnames.

## Inputs

Copy `terraform.tfvars.example` to a private file outside the repository (or
pass `-var-file`). Required live inputs are:

- `compartment_id`, `region`, `availability_domain`
- `scanner_image_id` (Ubuntu ARM64) and `api_image_id` (Ubuntu ARM64)
- `mysql_admin_password` (16-32 characters, OCI MySQL limit) through
  `TF_VAR_mysql_admin_password` or private tfvars
- `mysql_version` is left null for the provider default; MySQL.Free requires
  the latest active MySQL version

Never commit state, plans, private tfvars, OCIDs or credentials. The `oci`
provider is pinned in `versions.tf`; the `oci` backend is intentionally empty so
operators supply a private, versioned, encrypted OCI Object Storage backend
configuration with `-backend-config` (or environment). Keep a second encrypted
copy of state and the backend credentials in the separate credential system.

MySQL.Free with NSGs uses a resource principal (`mysqldbsystem`) to create its
VNIC and update NSG membership. Before apply, an operator must provision a
tenancy-level IAM policy scoped to the staging compartment (never commit the
compartment OCID):

```
Allow any-user to {NETWORK_SECURITY_GROUP_UPDATE_MEMBERS} in compartment <staging-compartment> where all {request.principal.type='mysqldbsystem', request.resource.compartment.id='<staging-compartment-ocid>'}
Allow any-user to {VNIC_CREATE, VNIC_UPDATE, VNIC_ASSOCIATE_NETWORK_SECURITY_GROUP, VNIC_DISASSOCIATE_NETWORK_SECURITY_GROUP} in compartment <staging-compartment> where all {request.principal.type='mysqldbsystem', request.resource.compartment.id='<staging-compartment-ocid>'}
```

The operating group also needs `manage mysql-family`, `VCN_READ`,
`SUBNET_ATTACH`, `NETWORK_SECURITY_GROUP_UPDATE_MEMBERS` and related network
permissions in the staging compartment. Without the resource-principal policy,
`CreateDbSystem` reaches `FAILED` with an `AuthorizationFailed` work-request
error even though the API accepted the request.

## Management and time-sync path

- **Management:** no public SSH ingress exists by default. Use OCI Cloud Shell
  and the OCI Bastion service to open a session to the private instance, or
  supply a non-public `management_source_cidr` (for example the bastion
  endpoint's private CIDR) for temporary SSH/22 access. Serial console is the
  break-glass path. Set `ssh_public_key` from the operator workstation; never
  place a private key in Terraform.
- **Time sync:** cloud-init writes `/etc/chrony/conf.d/oci-ntp.conf` pointing at
  the OCI link-local endpoint (`169.254.169.254`, controlled by
  `dns_ntp_cidr`). Verify `chronyc tracking` and `systemctl status chrony` on
  each instance after boot and confirm the tenancy's documented NTP endpoint.
- **DNS:** link-local OCI resolver at the same endpoint; verify
  `resolvectl status`/`/etc/resolv.conf` after boot.

## Bootstrap and validation (before any apply)

```sh
cd infra/oracle
tofu fmt
tofu init -backend=false
tofu validate
tofu plan -var-file=/private/repobeagle-oracle.tfvars -out=/private/repobeagle.tfplan
tofu show -json /private/repobeagle.tfplan > /private/repobeagle.plan.json
```

`tofu init` downloads the pinned provider and is an online/live step; it was
not run in the offline implementation worktree. `tofu validate` must pass
against the provider schema before any apply. A freshly created bucket may
briefly return `404 BucketNotFound` from `ListObjects` during backend init;
verify direct bucket access and retry init with backoff. Never switch to local
or unprotected state to bypass the error. Inspect the saved plan for:

- exactly two `VM.Standard.A1.Flex` instances (1 OCPU and 6 GB each, 150 GB and
  50 GB boot), one `MySQL.Free` (50 GiB), no load balancer, no Internet
  Gateway, no public IP;
- total boot storage 200 GB and no overlapping replacements;
- MySQL ingress only from the API and scanner/publisher NSGs;
- no embedded secrets, no public ingress rules, no extra paid resources;
- images/AD match the home region and preflight inventory.

The offline preflight command must pass first:

```sh
python3 -m ops.oracle_preflight ops/oracle-inventory.example.json --as-of 2026-12-20T12:00:00Z
```

## Recovery

- **State loss:** restore the versioned backend object and re-run
  `tofu plan`; reconcile any drift before applying. Never import blindly.
- **MySQL restore:** MySQL.Free manages its own short backup retention and
  rejects an explicit `backup_policy` at creation. Keep encrypted, off-host
  backup copies of private evidence and keys separately recoverable.
  Rebuild the public catalog projection from a verified snapshot (see
  `docs/oracle-runbook.md`) rather than relying on database snapshots alone.
- **VM replacement:** stop timers, take a signed backup, restore into private
  staging on the fresh host, verify architecture-specific image digests and
  only then switch the single writer. Never overlap old and new writers.

## Teardown

1. Freeze and stop all timers/writers; export encrypted off-host backups and
   the final verified catalog snapshot.
2. Destroy only the staging stack with the reviewed plan:
   `tofu plan -destroy ...` then `tofu destroy ...`.
3. Confirm boot volumes, orphaned disks, NAT gateway, subnets, NSGs, VCN and
   MySQL.Free are released so Always Free quota returns. Do not destroy the
   existing production host or its public index.
