# RepoBeagle on Oracle Cloud

Target a zero-cost staging deployment in the tenancy's home region. Keep the existing public index and private scanner authoritative until the cutover gate. A successful local test does not establish available capacity or a zero bill.

## Resource envelope

Use [OCI Always Free](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) and [MySQL.Free](https://docs.oracle.com/en-us/iaas/mysql-database/doc/features-mysql-heatwave-service.html), checked 2026-12-20. Recheck eligibility, existing tenancy usage, region, machine images, and cost estimate before applying. Do not select paid fallback shapes. Budget alerts do not cap charges.

| Role | Allocation | Boundary |
| --- | --- | --- |
| Scanner and publisher | Ubuntu ARM64 VM.Standard.A1.Flex, 1 OCPU, 6 GB, 150 GB boot | Existing Docker relay and timers, no public ingress |
| API | Ubuntu ARM64 VM.Standard.A1.Flex, 1 OCPU, 6 GB, 50 GB boot | One API process bound to loopback behind an outbound Cloudflare Tunnel |
| Public catalog | Private MySQL.Free, 50 GiB data and logs | TLS, publisher write account, separate SELECT-only API account |
| Web | Existing Cloudflare frontend | Preserve existing JSON routes, cache approved immutable assets |

A 31-day month uses 1,488 OCPU-hours and 8,928 GB-hours against 1,500 and 9,000. Boot volumes consume all 200 GB. Both compute roles use ARM64 A1.Flex so the footprint stays within Always Free when VM.Standard.E2.1.Micro is unavailable in the home availability domain; the two VMs combined use 2 OCPUs, 12 GB and 200 GB boot. Count existing volumes, orphaned disks and other A1 usage. No overlapping replacements. Stop if a shape is unavailable. Never lower the 32 GiB reserve to fit a deployment. Keep the old host available because idle VMs may be reclaimed.

## Implementation sequence for DeepSeek

Deliver reviewable increments in order. Work offline in the supplied tree. No installs, cloud operations, credentials, commits, pushes, DNS changes, signing or external calls. Keep the core stdlib-only, outward roles disabled, and use generated fixtures. Document incomplete checks honestly. Follow CONTRIBUTING.md.

1. **Capacity and staging preflight.** Implement an offline Python CLI under ops with a sample JSON inventory and unittest coverage. Validate the proposed footprint including existing tenancy usage, Always Free confirmation, home region, boot storage, ARM architecture, one worker, reserve and independent backup capacity. Reject missing, malformed, negative, boolean-as-number and over-limit values with actionable errors. Fail closed on unknown live facts. Include the command and expected result in a runbook. Do not change existing timers.
2. **Private infrastructure.** Add isolated OpenTofu configuration and example inputs for the above VMs, VCN, subnets, network security groups and private MySQL.Free. Pin the provider, take image IDs and availability domains as inputs. Allow outbound HTTPS and necessary DNS with a documented management and time-sync path. No public inbound rules, paid NAT, load balancer or embedded secrets. Permit MySQL only from API and publisher. Protect sensitive state and document bootstrap, plan inspection, recovery and teardown. Validate against provider schema before any apply.
3. **Catalog projection.** Add versioned MySQL migrations, stable keys for host/repo/revision/action/spec and idempotent imports from verified, approved public derivatives only. Stage generations and atomically switch after reconciliation. Apply withdrawals and invalidate caches. Keep queue, leases, raw bytes and signer private. Test duplicate imports, interrupted writes, stale heads, withdrawals, pagination and field allowlists. Rebuild the public DB from a verified snapshot.
4. **Read API.** Isolate FastAPI and its dependencies from the core package. Implement OpenAPI, bounded search, repository lookup, exact commit and history, public pipeline and health. Preserve docs/read-api.md semantics including freshness, pending, partial and withdrawn states. Keep static compatibility paths. Add limits, cache validators and integration tests against disposable MySQL. Deny direct access to private control routes. Never serve raw reports.
5. **Shadow deployment.** Restore a signed snapshot into private staging per docs/operations.md. Verify ARM digest, relay, isolation and effective modes. Use a staging-only one-worker override. Benchmark throughput, peak RAM, free disk, API latency, database growth and egress for seven days. Compare against production for identical inputs, rehearse failure and restore on a fresh host, and alert independently on stale evidence, queue age, budget and backup failure. Keep encrypted off-host copies of private evidence and keys separately recoverable. MySQL's short backup retention alone is insufficient.
6. **Cutover and rollback.** Require operator approval, passing release gates, zero unexplained evidence differences, tested restore, quota headroom and an independent TLS check. Freeze and drain the legacy writer before transferring ownership. Switch frontend reads gradually. On failure freeze the new writer, restore the verified previous generation and routing, reconcile new work and resume only one writer. Follow docs/index-migration.md and docs/release-gates.md.
7. **Later writes.** Introduce authenticated scan requests, quotas, deduplication and watchlists separately. Workers pull bounded requests through admission. Never accept arbitrary fetch URLs or run a scan inside an HTTP request.

## Review evidence

For each increment provide changed files, reproducible tests, results and remaining live checks. Use Python 3.11 and 3.12 where available. No live provisioning or service switch is part of this implementation handoff.

## Mandatory historical preservation before cutover

Import all prior work into a private MySQL schema separate from the public projection. Preserve every original report byte, all attempts including failures and repeated scans of one revision, timestamps, specs, signatures, manifests, withdrawals and provenance. Retain the signed service backup including all SQLite snapshots and vault files, plus the complete legacy CLI index history pinned to a full commit. Check for additional pilot roots, observer data and reports outside the default backup inventory. Exclude credentials and signing keys. No public API account access to this schema.

Inventory all sources read-only before migration. Require a signed inventory, verified independent off-host backup and enough capacity including logs and staging. Import idempotently with stable source IDs, queryable attempt records and chunked, digest-checked original bytes. Never discard historical attempts when deduplicating identical bytes. Reconcile all source counts, identities, paths and hashes against database readback and perform a byte-for-byte restore into a fresh location. Catch up changes under a final writer freeze. Any missing source, broken reference, digest mismatch, missing record, unverified restore or capacity shortfall blocks cutover. Retain original sources and backups. Never silently prune to fit the free tier.
