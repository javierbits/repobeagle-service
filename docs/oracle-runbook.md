# Oracle staging implementation runbook (offline milestones 1–4 and historical preservation)

This runbook covers the offline increments in `docs/oracle-deployment.md`:
capacity preflight, private OpenTofu infrastructure, MySQL catalog projection,
the isolated read API and mandatory private historical preservation. Milestones
5–7 remain live operator work and are listed at the end. No live provisioning,
installs, credentials, DNS, commits, pushes, timers or production changes were
made while preparing this tree. `docs/oracle-deployment.md` is the unchanged
plan.

## 1. Capacity and staging preflight

Validate the proposed Always Free footprint before any cloud action. The
inventory must contain current live facts; missing, unknown, stale, negative,
boolean-as-number, malformed or over-limit values fail closed with a path and
message.

```sh
python3 -m ops.oracle_preflight ops/oracle-inventory.example.json \
  --as-of 2026-12-20T12:00:00Z
```

Expected result (exit 0):

```json
{
  "ok": true,
  "summary": {
    "a1_memory_gb_hours": 8928.0,
    "a1_memory_gb_hours_limit": 9000,
    "a1_ocpu_hours": 1488.0,
    "a1_ocpu_hours_limit": 1500,
    "availability_domain": "example:us-ashburn-1-AD-1",
    "backup_free_gb": 200.0,
    "backup_required_gb": 132.0,
    "block_storage_gb": 200.0,
    "block_storage_gb_limit": 200,
    "home_region": "us-ashburn-1",
    "mysql_data_gb": 50.0,
    "mysql_data_gb_limit": 50,
    "reserve_gib": 32.0,
    "target_region": "us-ashburn-1"
  }
}
```

Invalid inventories print `{"ok": false, "errors": [...]}` and exit 1. Replace
the example's placeholder OCIDs/AD with live values and re-run without
`--as-of` immediately before provisioning. The preflight enforces: home region,
Always Free confirmation and zero cost, shape availability, two ARM64 A1.Flex
VMs with one worker each, combined 2 OCPU / 12 GB / 200 GB boot (150 GB scanner
plus 50 GB API), 50 GiB MySQL.Free, total block storage including existing and
orphaned disks, no overlapping replacements, a reserve of at least 32 GiB,
independent encrypted off-host backup capacity, no public ingress, loopback API
binding and MySQL TLS with separate publisher write and API SELECT accounts.

Local test:

```sh
python3 -m unittest tests.test_oracle_preflight -q
```

## 2. Private infrastructure (OpenTofu)

Files: `infra/oracle/{versions,variables,main,outputs}.tf`,
`infra/oracle/terraform.tfvars.example`, `infra/oracle/README.md`.

The configuration creates one private VCN, three private subnets, NSGs, an
outbound-only OCI NAT gateway (not a billed appliance), an empty deny-all
security list, two ARM64 A1.Flex VMs (scanner/publisher and API, 1 OCPU and
6 GB each) and private MySQL.Free. Image OCIDs and availability domain are
required inputs. Both VMs use the ARM64 Ubuntu image because E2.1.Micro may be
unavailable in the home availability domain. MySQL.Free rejects an explicit
`backup_policy` on creation and requires the latest active MySQL version, so
OCI manages its short Always Free retention and `mysql_version` stays null for
the provider default; independent off-host backups remain mandatory. The
provider is pinned in `versions.tf`. There is no Internet Gateway, public
subnet, public IP, load balancer, paid NAT appliance or embedded secret.
Outbound rules allow HTTPS/443, private MySQL TCP/3306, API-only TCP/7844 to Cloudflare Tunnel endpoints (use `--protocol http2`), link-local DNS 53 and NTP 123. The
private MySQL subnet shares the outbound-only NAT route for OCI service and
backup access; MySQL ingress 3306 accepts only the API and scanner/publisher
NSGs. Optional management SSH is empty by default and rejects public CIDRs.

Before any apply, in a networked operator environment:

```sh
cd infra/oracle
tofu fmt
tofu init -backend=false
tofu validate
tofu plan -var-file=/private/repobeagle-oracle.tfvars -out=/private/repobeagle.tfplan
tofu show -json /private/repobeagle.tfplan > /private/repobeagle.plan.json
```

Provider-schema validation (`tofu init`/`tofu validate`) was **not run in this
offline worktree** because OpenTofu/provider downloads are disallowed here.
Inspect the saved plan for the exact shapes/sizes (two A1.Flex VMs at 1 OCPU and
6 GB each), 200 GB block storage, no public ingress, MySQL NSG-only access, no
extra paid resources and no embedded secrets. State must use a private,
versioned, encrypted OCI Object Storage backend supplied with `-backend-config`;
never commit state, plans or private tfvars. A freshly created bucket may
briefly return `404 BucketNotFound` from `ListObjects` during backend init;
verify direct bucket access and retry init with backoff. Never switch to local
or unprotected state to bypass the error. Management uses OCI Cloud Shell +
OCI Bastion/private CIDR or serial console; time sync uses cloud-init chrony to
the link-local OCI endpoint
(verify `chronyc tracking` after boot). Recovery and teardown are documented in
`infra/oracle/README.md`.

MySQL.Free with NSGs requires a tenancy-level resource-principal policy scoped
to the staging compartment so `mysqldbsystem` can create its VNIC and update
NSG membership; see `infra/oracle/README.md` for the statements. Without it,
`CreateDbSystem` accepts the request and then fails with `AuthorizationFailed`.

Local test:

```sh
python3 -m unittest tests.test_oracle_infra -q
```

## 3. Catalog projection (MySQL)

Versioned migrations: `migrations/mysql/0001_catalog.sql`,
`migrations/mysql/0002_pipeline_public.sql`. Stable keys are host/repository,
host/repository/revision, and host/repository/revision/action/spec/report
digests. Tables stage a generation, reconcile row/history counts, then switch
`catalog_state.active_generation` and increment `cache_epoch` in one
transaction. Withdrawals are recorded and current selections are cleared.
Public pipeline snapshots are allowlist-projected; queue rows, leases, raw
report bytes, signer material and `results/` paths never enter MySQL.

Projection reads only `evidence/` public derivatives, verifies the stored
`public_digest`, schema, sensitive-field scan and field allowlists, and rejects
conflicting duplicates. A retry of the same snapshot digest is idempotent; an
interrupted staging write leaves the active generation untouched.

Apply migrations and project from the publisher vault/site (requires the
isolated `PyMySQL` driver; TLS is mandatory):

```sh
export RB_ORACLE_MYSQL_DSN='mysql://publisher_writer:PASSWORD@PRIVATE_MYSQL:3306/catalog?ssl=required&ssl_ca=/private/mysql-ca.pem'
python3 -m rb_service.catalog_projection \
  --publisher-db "$DATA/vault/publisher.sqlite3" \
  --site "$DATA/site"
```

Rebuild from a sealed, verified snapshot (requires
`RB_BACKUP_SIGNING_KEY`; tampered, unlisted, unsigned or missing files fail):

```sh
python3 -m rb_service.catalog_projection \
  --snapshot /private/backups/repobeagle-backup-YYYYMMDDTHHMMSSZ \
  --require-signature
```

The API database account should have SELECT-only access; the publisher account
writes projections. Never put either DSN or password in the repository.

Local test:

```sh
python3 -m unittest tests.test_oracle_projection -q
```

## 4. Read API (isolated FastAPI)

FastAPI, Uvicorn, PyMySQL and cryptography are pinned only in
`api/requirements.txt`; the core `rb_service` package remains standard-library
only. Dependencies were **not installed** in this offline worktree.

Run the server bound to loopback only and expose it through the outbound
Cloudflare Tunnel (no inbound port):

```sh
export RB_ORACLE_MYSQL_DSN='mysql://api_select:PASSWORD@PRIVATE_MYSQL:3306/catalog?ssl=required&ssl_ca=/private/mysql-ca.pem'
export RB_API_PORT=8080
python3 -m api
```

`api/__main__.py` always binds `127.0.0.1`. Routes:

| Route | Purpose |
| --- | --- |
| `/openapi.json` | FastAPI OpenAPI document |
| `/healthz`, `/livez`, `/readyz` | Liveness; DB + active-generation readiness (`no-store`) |
| `/v1/manifest.json` | Versioned manifest, counts, freshness, routes |
| `/v1/index.json` | Bounded catalog index (`limit` ≤ 500, `offset` ≤ 10000) |
| `/v1/search` | Bounded prefix search with provider/host/risk/outcome/status/coverage filters (`limit` ≤ 100) |
| `/v1/repos/{host}/{owner}/{name}/latest.json` | Repository view with status precedence and partial/pending/stale/withdrawn semantics |
| `/v1/repos/{host}/{owner}/{name}/commits/{sha}` | Exact revision assessments and allowlisted public findings |
| `/v1/repos/{host}/{owner}/{name}/history/index.json` | Bounded pagination (`page` ≤ 1000, `limit` ≤ 100) |
| `/v1/pipeline.json` | Public allowlisted pipeline snapshot (`limit` ≤ 100) |

Mutable JSON responses carry `Cache-Control: no-cache, max-age=0,
must-revalidate`, `ETag` and `Last-Modified`; `If-None-Match` returns 304.
Private/control prefixes (`/pilot`, `/internal`, `/v1/control`, `/raw`,
`/reports`, `/queue`, `/leases`, `/signer`, etc.) return 404. The API never
reads files or returns raw report bytes; it serves only projected public
derivative fields.

Local tests (SQLite adapter + projected fixture):

```sh
python3 -m unittest tests.test_oracle_api -q
```

Disposable MySQL integration test (not run offline because no MySQL server or
PyMySQL driver is installed here):

```sh
export ORACLE_TEST_MYSQL_DSN='mysql://user:password@127.0.0.1:3306/disposable?ssl=required'
# Local disposable MySQL without TLS only: also set ORACLE_TEST_MYSQL_ALLOW_INSECURE=1
python3 -m unittest tests.test_oracle_api.DisposableMySQLIntegrationTests -q
```

The integration test drops and recreates the catalog tables in the named
disposable database, projects a generated fixture and exercises the API. Never
point it at production or the public index.

## 4.5 Mandatory historical preservation before cutover

The private MySQL schema is separate from the public catalog projection:
`migrations/mysql_private/0001_history.sql` creates `history_*` tables in a
separate database (for example `repobeagle_history`). The public API account
must have no privileges on that schema. `ops.backup` now snapshots every
SQLite database under the service/observer roots and copies all vault files
while excluding credential and signing-key path patterns; the sealed backup
remains signed and retains its inventory.

The preservation workflow is read-only until `import`, never prunes sources to
fit MySQL.Free, and fails closed on every blocker below:

1. **Freeze both writers.** Stop the legacy CLI publisher and service
   publisher. Write a signed-inventory-compatible freeze attestation using the
   fields in `ops/oracle-history-writer-freeze.example.json` (`frozen=true`,
   `frozen_at`, `legacy_writer_stopped=true`, `service_writer_stopped=true`,
   `writer_id`). The final inventory must be created at or after `frozen_at`.
2. **Take/retain the final signed service backup.** Use the existing backup
   command (it now includes all SQLite snapshots and vault files):
   ```sh
   export RB_BACKUP_SIGNING_KEY=... # private key material, never in the tree
   python3 -m ops.backup --data-dir "$DATA" --dest "$BACKUP_ROOT" \
     --observer-dir "$OBSERVER" --commit "$FULL_COMMIT" --require-signature
   ```
   Retain the original sources and the sealed backup. Do not delete or prune
   them to make a quota fit.
3. **Record current capacity including logs and staging.** Copy
   `ops/oracle-history-capacity.example.json` to a private path and replace
   every value with live facts (observed within 24 hours): private MySQL.Free
   50 GiB data/logs capacity and usage, log overhead ratio, free staging space
   and independent off-host encrypted backup space plus `restore_tested=true`.
   The check requires MySQL capacity for unique blobs plus log overhead and
   staging/off-host capacity for the full restored byte count. A shortfall
   blocks; it never reduces the import.
4. **Inventory all sources read-only.** Point at the signed service backup,
   the legacy CLI Git repository with its full 40/64-character pinned commit
   (all commits reachable from it are preserved), the observer root, any
   additional pilot roots/report trees, and discovery roots:
   ```sh
   export RB_HISTORY_SIGNING_KEY=... # separate private signing key
   python3 -m ops.oracle_history inventory \
     --service-backup "$SIGNED_BACKUP" \
     --legacy-repo /private/repobeagle-cli \
     --legacy-commit "$FULL_40_OR_64_HEX_COMMIT" \
     --capacity /private/history-capacity.json \
     --freeze-attestation /private/history-writer-freeze.json \
     --observer-dir "$OBSERVER" \
     --extra-root pilot=/private/pilot \
     --discovery-root /private \
     --out /private/history-inventory
   ```
   `inventory` writes `inventory.json` and `inventory.sig` even when blockers
   exist; it exits non-zero on blockers. It verifies the signed backup, checks
   capacity, preserves every file in the signed backup (all SQLite snapshots
   and vault files), extracts attempts/specs/withdrawals/manifests/signatures
   and legacy history, records credentials/signing-key exclusions without
   copying bytes, and flags any artifact under `--discovery-root` that is not
   covered by the backup/observer/extra roots or pinned legacy tree.
5. **Import idempotently into private MySQL.** Use the private schema DSN
   (`--private-db` is only the SQLite test adapter):
   ```sh
   export RB_ORACLE_HISTORY_MYSQL_DSN='mysql://history_importer:PASSWORD@PRIVATE_MYSQL:3306/repobeagle_history?ssl=required&ssl_ca=/private/mysql-ca.pem'
   python3 -m ops.oracle_history import \
     --inventory /private/history-inventory --now "$NOW"
   ```
   The importer applies the private migrations, stores original bytes in
   256 KiB digest-checked chunks, deduplicates identical blob bytes, and keeps
   every attempt row (including failed and repeated scans of one revision) as
   a distinct queryable record. Stable source IDs include root label, relative
   path and content digest. Re-running the same inventory is a no-op; a new
   inventory after final freeze adds only new records and retains prior ones.
   Example grants (operator provisioned, not performed here):
   ```sql
   CREATE DATABASE repobeagle_history CHARACTER SET utf8mb4;
   GRANT SELECT, INSERT, UPDATE, DELETE ON repobeagle_history.*
     TO 'history_importer'@'%';
   -- Do not grant any privilege on repobeagle_history to the API account.
   ```
6. **Reconcile against database readback and perform a byte-for-byte restore.**
   ```sh
   python3 -m ops.oracle_history reconcile --inventory /private/history-inventory
   python3 -m ops.oracle_history restore \
     --inventory /private/history-inventory --dest /private/history-restore
   ```
   Reconciliation checks every source/attempt/assessment/spec/withdrawal/
   manifest/signature/legacy commit/entry count, identity, path and digest and
   verifies each chunk and assembled blob. Restore requires a new/empty
   destination, streams chunks from MySQL readback, writes content-addressed
   objects and reconstructed source/legacy trees, and verifies every restored
   file digest and size before recording a verified restore row.
7. **Run the cutover gate.** This is mandatory before any Oracle cutover:
   ```sh
   python3 -m ops.oracle_history cutover-check \
     --inventory /private/history-inventory \
     --restore-dir /private/history-restore
   ```
   Exit 0 requires a signed inventory, verified signed independent off-host
   backup, capacity including logs/staging, valid final writer freeze, no
   missing/changed/new sources, no broken references or digest mismatches, full
   database reconciliation, and a verified byte-for-byte restore. Any missing
   source, broken reference, digest mismatch, missing record, unverified
   restore, uncovered discovery artifact or capacity shortfall returns non-zero
   with `blockers`. Never silently prune to fit the free tier.

Private MySQL integration test (not run offline because PyMySQL/MySQL are not
installed here):

```sh
export ORACLE_TEST_PRIVATE_MYSQL_DSN='mysql://user:password@127.0.0.1:3306/disposable?ssl=required'
# Disposable local MySQL without TLS only: also set ORACLE_TEST_PRIVATE_MYSQL_ALLOW_INSECURE=1
python3 -m unittest tests.test_oracle_history.PrivateMySQLIntegrationTests -q
```

The test drops only the private `history_*` tables in the named disposable
database. Never point it at production or the public catalog schema.

## 5. Remaining live validation: shadow deployment

Not performed offline. Before cutover, on the actual staging footprint:

- Restore a signed snapshot into private staging per `docs/operations.md`;
  verify ARM image digest, Docker relay, isolation, effective modes and the
  staging-only one-worker override.
- Run a seven-day benchmark covering throughput, peak RAM, free disk, API
  latency, database growth and egress; compare against production for identical
  inputs.
- Rehearse failure and restore on a fresh host; verify alerts independently for
  stale evidence, queue age, budget and backup failure.
- Keep encrypted off-host copies of private evidence and keys separately
  recoverable; MySQL.Free short backup retention alone is insufficient.
- Validate `tofu init`/`tofu validate`/`tofu plan` against the pinned provider
  schema in a networked operator environment, then apply only after reviewing
  the plan and re-running the capacity preflight.

## 6. Remaining live validation: cutover and rollback

Not performed offline. Requires operator approval, passing release gates, zero
unexplained evidence differences, tested restore, quota headroom and an
independent TLS check. Freeze and drain the legacy writer before transferring
ownership; switch frontend reads gradually. On failure freeze the new writer,
restore the verified previous generation and routing, reconcile new work and
resume only one writer. Follow `docs/index-migration.md` and
`docs/release-gates.md`. Before cutover, execute section 4.5 against the real
signed service backup, real full legacy CLI commit, live MySQL schema and
independent off-host copy; `cutover-check` must exit 0 with no blockers.
Verify the API account has no privileges on the private schema, TLS is
enforced, all discovery roots are covered, and the final catch-up inventory
was taken under the writer freeze.

## 7. Later writes (separate milestone)

Not implemented: authenticated scan requests, quotas, deduplication and
watchlists must be introduced separately. Workers pull bounded requests through
admission; never accept arbitrary fetch URLs or run a scan inside an HTTP
request.

## Local verification summary

```sh
python3.11 -m unittest tests.test_oracle_preflight tests.test_oracle_infra \
  tests.test_oracle_projection tests.test_oracle_api tests.test_oracle_history -q
python3.12 -m unittest tests.test_oracle_preflight tests.test_oracle_infra \
  tests.test_oracle_projection tests.test_oracle_api tests.test_oracle_history -q
```

Expected: 54 tests, 52 passing and 2 skipped (disposable public/private MySQL
integration tests) unless their `ORACLE_TEST_*` DSNs are supplied. Existing
repository tests remain unchanged and timers were not modified.
