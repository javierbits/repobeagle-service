# Durable identities, migrations and provenance (PR C)

## Schema versions

- `schema_version` lives in `meta`. Current version: **4** (v3 adds admission/discovery/curated/manual/webhook tables; v4 adds candidate source/deferred state, discovery ordering boundary, approval revocation reason; see docs/admission.md).
- Fresh databases initialise directly at the latest version with `PRAGMA foreign_keys=ON`.
- Existing version 0 (legacy Hub schema), version 1 (pilot schema with
  `spec` columns) and version 2 are upgraded only by
  `python3 -m rb_service.migrate DB --apply`.
  Opening an unmigrated or newer database fails instead of mutating it.
- Every `State` connection enables foreign keys and refuses to open when
  `PRAGMA foreign_key_check` reports violations.

### Upgrade

```bash
# preflight (no writes)
python3 -m rb_service.migrate data/state.sqlite3
# backup + upgrade (one transaction, invariant checks)
python3 -m rb_service.migrate data/state.sqlite3 --apply
```

The migration takes a consistent SQLite backup via the backup API to
`<db>.pre-migration-v<old>` (mode 0600), preserves `queue`/`repos`/`scans` row
counts and IDs, backfills `repositories`, aliases, `revisions`, `head_events`,
`scan_specs`, takes a state-database writer fence (active `State` writers hold
a shared lock), runs the migration in one transaction, and verifies row counts,
foreign keys and the recorded schema
version. Any failure rolls back and restores the original database bytes.

### Rollback

1. Stop all writers (timers, workers, publisher).
2. Restore the `.pre-migration-v<old>` backup into a clean path without
   `-wal`/`-shm` sidecars.
3. Run the prior service revision. Never open a v2 database with an older
   binary and never restore over a running database.

## Provenance tables

- `repositories`: immutable ID (`repo:<sha256-prefix>` from provider/host/owner/
  name at creation), provider, exact host, canonical key, visibility,
  `latest_observed_sha`, monotonic `head_generation`, first/last success/attempt,
  next due.
- `repository_aliases`: old/renamed keys mapped to the stable ID. Explicit
  renames keep the ID and add an alias; cross-provider renames are rejected.
- `revisions`: `(repo_id, sha)` with first/last observation, provider timestamp,
  manifest reference and availability.
- `head_events`: every confirmed transition including A→B→A reversions, with
  unique event key. Never ordered by lexical SHA.
- `scan_specs`: immutable canonical JSON, SHA-256 fingerprint, action, tool
  provenance, schema version and approval.
- `queue` extended with `estimated_cost`, `reason`, `retry_class`,
  `request_generation`, `lease_generation`. Uniqueness stays
  `(repo, sha, spec)`, so two actions or spec changes at one SHA are distinct.
- `scans` (attempts) extended with started/ended timestamps, lease generation,
  worker, status, exit code, tool inventory, missing checks, bytes, actual spec
  JSON and raw digest. Failed/partial attempts remain auditable.
- `current_assessments`: keyed by `(repo_id, action, policy_family)` with desired
  spec, head generation, chosen evidence, release, expiry, state and reason.
- `approvals`: binds exact attempt, repo, SHA, action, scope, coverage, head
  generation, spec hash, raw/public digests, release policy, reviewer, policy
  revision, decision, time and reason. Missing mandatory bindings or mismatches
  are rejected. Visibility withdrawal, head changes and withdrawals append
  revocation rows superseding prior approvals.
- `events_outbox`: durable events with unique idempotency key and sequence.
- `consumer_checkpoints`: per-consumer sequence; a restored database with a
  lower sequence replays idempotency-keyed events instead of stalling.

## Transactions and late writes

`State.record_observation` updates visibility, current head, head events,
revision observation, assessment invalidation and outbox in **one transaction**.
Conditional updates use `expected_generation`; a delayed poll cannot overwrite a
newer resolution. `select_assessment` only succeeds when the attempt is
completed, matches the requested action/spec, current head generation and
observed SHA, repository is public, and an ALLOW attempt is complete with no
missing checks, so a late or mismatched completion cannot restore an earlier
result. `valid_approval` additionally requires public visibility, current head
and matching head generation, raw/disclosure digests and any supplied exact
bindings.

## Scan specification fingerprints

- **v1** is preserved byte-for-byte: SHA-256 over the sorted compact JSON of the
  full original document. Old fingerprints are never reinterpreted.
- **v2** is prefixed `v2:` and hashes a canonical document with domain
  `repobeagle-scan-spec`, schema version 2, exact image and platform fields,
  scanner build, tool versions, ruleset, policy, selection, selected files and
  byte scope, action, profile, args, coverage, vulnerability-intelligence
  version and effective network policy. Ephemeral proxy names are excluded only
  when `network_policy`/`egress_policy` is independently bound; otherwise the
  raw proxy participates.
- `validate_operator_labels` checks claimed image, platform, scanner version,
  ruleset, profile, args, action and tool versions against observed evidence and
  refuses missing evidence.

## Verified invariants

Tests in `tests/test_provenance.py` cover A→B→A, delayed observations, a
mid-transaction failure rollback, late completion, withdrawal, spec changes and
two actions at one SHA, cross-provider identities and renames, sequence
regression after restore, approval bindings, partial-vs-complete eligibility,
v1/v2 test vectors, operator label checks, legacy and v1 migration, injected
migration failure rollback and refusal of newer schemas.
