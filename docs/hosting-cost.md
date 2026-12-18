# Hosting, cost and portability

No paid infrastructure was introduced. Rates below are illustrative inputs to
`rb_service.cost`, not provider quotes; verify current provider documentation,
limits, cache behavior, residency, request/egress/purge/log costs and real
traffic before selecting any product.

## Provider-neutral static origin

`rb_service.origin.LocalOrigin` implements the interface needed for any
object store/CDN adapter:

- immutable `put` with read-back digest verification and conflict refusal;
- `get`, `metadata`, `exists`;
- atomic compare-and-swap generation pointer (`atomic_pointer`);
- `audit_listing` for inventory/reconciliation;
- `rollback` to a retained verified manifest.

A production adapter must add conditional put, immutable get, metadata,
atomic generation pointer, audit listing and rollback with provider-specific
auth, plus lifecycle/retention rules. The public site only needs immutable
objects and a small mutable pointer; it never needs database access or private
service credentials.

## Cost model and quotas

`rb_service.cost.CostModel` has configurable monthly rates for storage per GB,
Class A/B operations per 10k, egress per GB, API requests per 10k, CPU hours,
backup GB, log GB and replica multiplier. `Usage` covers retained history,
replicas, backups, logs, PUT/GET/LIST/API requests, egress, burst egress, CPU
hours and an abuse margin. `estimate_monthly_cost` returns a breakdown and
total; `Quota` + `enforce_quota` stop work on storage, egress, CPU or total
monthly cost limits.

Illustrative scenario (not a quote): 100 GB retained history × 2 replicas,
50 GB backups, 10 GB logs, 1M PUT, 5M GET, 100k LIST, 100k API, 550 GB
egress, 100 CPU hours, 10% abuse margin at the model's default illustrative
rates produces a positive monthly total with a full category breakdown; tests
assert the sum and each quota stop.

Estimate monthly cost by object class and provider for: retained history,
replicas, backups, logs, GET/LIST/PUT operations, API requests, CPU hours,
egress, traffic bursts and abuse. Enforce quotas and cost stops before
enabling unattended expansion. Do not promise free hosting.

## Options to evaluate (no selection made)

| Option | Public static objects | Pros | Watch |
| --- | --- | --- | --- |
| Existing GitHub Pages writer | Weekly static site | Already operational; fallback | Weekly cadence, workflow coupling, no atomic generation pointer |
| Object store + CDN (e.g. Cloudflare R2/Cloudflare, S3/CloudFront) | Verified static objects + short-cache pointers | Decoupled from home host; cache control; provider-neutral adapter | Egress/operation pricing, residency, purge/rollback behavior, abuse |
| Small VPS origin | Static files behind nginx/CDN | Full control; simple local origin | Disk/backups/TLS/availability; still needs CDN for bursts |

Keep the legacy public index until the replacement passes shadow validation and
explicit approval. Never expose the service host's operator UI, Docker socket or
privileged content publicly.

## VPS move runbook

1. Freeze the old writer (stop timers/publisher) and record the last verified
   release ID, signed manifest, routing, TTL and deployment configuration.
2. Restore the latest sealed backup into private staging on the new host using
   `ops.restore`; verify inventory signature, DB integrity, objects and a
   synthetic render.
3. Re-resolve current heads; invalidate mismatched specs; transfer only the
   single-writer lease. Confirm the old host cannot write.
4. Requalify architecture-specific scanner images and invalidate affected
   specs when moving ARM64→x86 (and vice versa); never reuse current status
   without rechecking HEAD.
5. Verify from independent TLS clients (fresh and cached), old links, history,
   JSON lookups, CLI verification, freshness and error behavior. Record smoke
   evidence and retain the prior release for rollback.

## Retention and approval gates

Before production, owner must approve: signing identity, trust/rotation plan,
RPO/RTO, retention/deletion and legal hold policy, hosting budget and quotas,
freshness target, monitoring channel and incident contact. Until then, run
local rehearsal only and keep public serving on the existing publisher.
