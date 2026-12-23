# Operating RepoBeagle Service 24/7

Private runbook. Keep credentials, keys and host details out of public issues,
fixtures and logs.

## Roles, timers and modes

Split one-shot roles replace `pilot.cycle` once the shadow run passes:

| Role | Unit | Cadence | Notes |
| --- | --- | --- | --- |
| Discovery | `repobeagle-discovery.service/.timer` | every 10 min | Imports changed `$DATA/tools` lists using `$DATA/curated.commit`, reconciles curated members, runs a bounded recent sweep and a resumable full-catalog sweep; emits candidates only |
| Admission | `repobeagle-admission.service/.timer` | 2 min after completion | Dry-run by default; durable enqueue only when enabled; queue capped at 200 jobs with provider share 1.0 so full-Hub catalog work is not starved |
| Scan | `repobeagle-scan.service/.timer` | 2 min after completion | Runs only when `scan_enabled`; bounded to 60 jobs per pass across 4 workers; requires isolated spec and manages a per-job relay |
 | Staging | `repobeagle-staging.service/.timer` | 2 min after completion | Runs only when `publish_enabled`; syncs/renders staging, writes the public pipeline snapshot, and when `promote_enabled` signs eligible current scans through the configured evidence key |
 | Deploy | `repobeagle-deploy.service/.timer` | 5 min after completion | Runs only when `deploy_enabled`; uploads the staged site to the Cloudflare Pages project through the API, skipping unchanged manifests |
 | Live push | `repobeagle-live.service/.timer` | 5 seconds after completion | Runs only when `live_enabled`; pushes a small CORS-enabled pipeline snapshot to the `repobeagle-live` Pages project when operational state changes |
 | Health | `repobeagle-health.service/.timer` | 2 min after completion | Writes heartbeat, metrics and alert state |

Each service uses `WorkingDirectory=%h/.local/share/repobeagle-service/current`,
a per-role `flock`, minimal `env -i`, `UMask=0077`, `NoNewPrivileges`,
`MemoryMax`, `CPUQuota`, `TasksMax` and `TimeoutStartSec`. No approval keys are
passed to timers. The stock health unit clears inherited environment
variables. It supplies none of `RB_REQUIRE_SIGNED=1`, `RB_RELEASE_PUBLIC_KEY`,
`RB_RELEASE_AUTHORITY` or `RB_OBSERVER_DB`. Before relying on it for
production readiness, explicitly wire the approved public verifier settings
and observer path through the clean environment and test rejection of
missing and wrong signatures. Never supply a signing key to health checks.

 Mode flags live in `$DATA/modes.json` (template: `ops/modes.example.json`).
 **Every outward action defaults off** (`observe_only: true`,
 `admission_dry_run: true`, `admission_enabled/scan_enabled/publish_enabled/
deploy_enabled/live_enabled/promote_enabled/webhook_enabled/notify_enabled: false`). Effective mode digests
 are logged without secrets. `ops/upgrade.sh` installs the example if no mode
 file exists and only enables discovery/admission/health timers; enable
 scan/staging/deploy timers explicitly after reviewing the mode file.

### Cloudflare Pages deployment security

`rb_service.cfdeploy` talks directly to the Cloudflare Pages API using a
dedicated account-scoped API token with only **Account → Cloudflare Pages →
Edit**. The token lives outside the repository at
`~/.config/repobeagle/cloudflare-pages.token`, must be a regular file with mode
0600 (symlinks and group/world-readable files are rejected), and is passed only
as an `Authorization: Bearer` header. It is never placed in command arguments,
unit files, logs or deployment state. The deploy role validates the staged
 tree (real directory, no symlinks, ≤20,000 files, ≤25 MiB each), excludes the
 root legacy `search/`, `manifests/` and `manifest.json` tree to stay under the
 Pages file limit, redirects assets over 25 MiB to the existing signed copy,
 computes the Cloudflare asset manifest locally, uploads only missing hashes,
 and stores only a non-secret `site_digest`/deployment URL in
 `$DATA/cloudflare-deploy.json`.
The service needs outbound HTTPS to `api.cloudflare.com`; no inbound port is
exposed. `deploy_enabled` defaults off and the timer also requires the token
file to exist.

## Versioned upgrade and rollback

Before upgrade, confirm the backup process has a separate, privately
provisioned `RB_BACKUP_SIGNING_KEY` and rehearse restore with the matching
key. Upgrade requires a signed backup (`--require-signature`); it fails
before migration when the key is absent. `--observer-dir` is optional and is
auto-detected at `$HOME/.local/share/repobeagle-observe` when its database
exists. Preserve a verified backup independently and record the current
commit, installed units and mode file.

```bash
# From a reviewed checkout, with a private existing backup destination:
bash ops/upgrade.sh upgrade --backup-dir /private/backups
# Roll back to a verified previous release and restore compatible state:
bash ops/upgrade.sh rollback --release-id "$PREVIOUS_RELEASE_ID"
```

`ops/upgrade.sh` stages an immutable release under `releases/<id>` with a
SHA-256 file manifest (`rb_service.deploy`), verifies it, refuses a spec
mismatch between release and data directory, refuses unknown/missing files,
symlinked or escaping release roots before staging/removal, binds staging
creation/cleanup and both release-move operands to verified data/release-root
directory descriptors so path replacement cannot redirect them, or a
non-symlink legacy `app`
directory, stops timers including the legacy pilot timer, takes
the exclusive writer lock, runs a required signed backup, migrates
SQLite with the new release code, records a private deployment record under
`upgrades/<id>.json` (previous release, backup path, inventory digest, schema
before/after and modes presence), installs transactionally rendered unit files
for the selected data directory, copies missing curated lists and writes
`curated.commit` when absent, then atomically replaces the `current` symlink
and restarts the safe timers. The upgrade tolerates timers/services not loaded
on a fresh host, pins the verified release directory descriptor, revalidates
it before use, binds switch and rollback to both directory identity and
expected manifest bytes (including compensation rollbacks), rejects symlinked
runtime destinations, writes copies atomically, waits for compensation
eligibility and confirmed quiescence before removing files created by a failed
upgrade, and restores pre-existing empty curated markers with original
metadata. Automatic
curated import uses the separate
bootstrap integration (#48). To change the scan specification, update the data
directory's `spec.json` atomically and run `python3 -m rb_service.manual --db state.sqlite3 spec-change --old-spec OLD --new-spec NEW --reason TEXT` before starting the new worker; pending and
failed queue rows move to the new spec, reset retries and receive fresh queue
timestamps, while completed scans remain immutable under their old spec. Timer
startup failures are visible; failures
before or after the switch attempt compensating restoration of units, data,
release pointer and previously active timers. Compensation first requires
positively confirmed service inactivity and the exclusive writer lock, and
timer restoration failures propagate. If compensation cannot complete,
writers remain stopped. The prior release directory and pre-migration SQLite
backup stay for rollback. Do not copy modules in place over a running service.

Rollback requires the recorded previous release and verifies the target release,
its rendered units, and the exact recorded backup inventory digest before
stopping writers. When the schema changed (or `--restore-backup` is passed), it
transactionally restores the verified SQLite databases and removes WAL/SHM
sidecars; it restores `modes.json` from the backup (or removes it within the
same compensatable transaction when the backup predates it), installs that
release's rendered units with a rollback copy, then switches the release and
starts timers with errors surfaced. Failed restoration or switching compensates from
the saved rollback directory and unit backup, or keeps writers stopped.
Immutable raw/site/vault objects are preserved for audit. If no upgrade record
exists, rollback refuses rather than guessing schema compatibility; restore
privately first.

## Health, readiness and alerts

- `/healthz` (pilot loopback handler): existing heartbeat check (25 min
  heartbeat freshness, storage hold, queue health); HTTP 503 when unhealthy.
- `/livez`: process liveness (`200 {"ok":true,"live":true}`).
- `/readyz`: aggregated readiness from `rb_service.health.components`:
  database access; discovery age and per-provider progress; oldest
  ready/delayed job; failed jobs and expired leases; latest observations;
  discovery checkpoints and curated reconciliation; signed generation/freshness
  (verified manifest/bundle signature, authority, expiry; unverified signatures
  never report valid); disk reserve; worker image availability; alert delivery
  state; separate observer status. Observer transitions to `completed` only
  when successful coverage reaches the planned end, not merely because time
  elapsed. Empty queue reports `no_work: true` separately from `stalled`.
  Partial evidence count is reported as a separate quality indicator. The
  scheduled health role writes `heartbeat.json`, records a health pass metric,
  evaluates alerts and updates alert state; it does not merely print status.
- Host header restriction remains on all pilot endpoints. Do not bind to all
  interfaces, expose the Docker socket or publish control paths.

### Starting alert rules (`rb_service/alerts.py`)

Missing heartbeat (25 min), unexplained discovery gap over two intervals plus
jitter, repeated provider outage, oldest ready work beyond goal, exhausted
retries, missing mandatory tool, disk below reserve, failed backup, expired
evidence, verifier failure and signing failure. Verifier and signing failures
set `stop_promotion` immediately. Alerts are deduplicated by rule/subject with
a quiet period; recovery events are delivered once. Delivery is **disabled by
default** (`sink=None`) and state is recorded to `alerts.json`; a fake sink is
used in tests. Do not enable a live channel until an operator selects and
approves one; monitoring must survive the monitored host failing.

### Runbook table

| Signal | Diagnosis | Safe action | Expected recovery | Timeout | Escalate |
| --- | --- | --- | --- | --- | --- |
| `/healthz` 503 heartbeat stale | timer stopped, machine down, lock held | check `systemctl --user status`, journal, `flock` holders; restart timer | next pass writes heartbeat | 25 min | host/operator |
| `/readyz` discovery_stale | provider outage, cursor reset, mode observe-only misconfig | inspect checkpoint reason/retry-after; do not reset cursor | next successful sweep advances watermark | 2 intervals + jitter | operator |
| queue oldest_ready_exceeded | worker disabled, disk hold, image missing, repeated failures | check mode flags, disk reserve, image digest, failed rows | worker drains; backlog falls | 15 min | operator |
| retries_exhausted | deterministic validation/containment failure | inspect attempt retry_class/error; fix or explicit `retry` | new attempt completes | 30 min | security reviewer if containment |
| missing_mandatory_tool | OSV/trust unavailable, CLI tool state missing | use dated offline advisory snapshot/provider-bound trust; do not waive ALLOW | required tool successful or outcome stays partial/BLOCK | 1 hour | owner |
| disk_below_reserve / storage_hold | volume full, Docker/log growth | stop new work, verify backups, investigate; never delete operator files | free space above reserve | immediate | operator |
| backup_failed | destination space/lock/corruption | verify dest, rerun backup, inspect inventory signature | verified inventory | 1 hour | operator |
| evidence_expired / unsigned | expiry passed, signer missing, verifier failure | stop promotion; publish fresh verified generation or show unavailable | new verified generation within freshness | immediate | owner |
| verifier/signing failure | tamper, wrong identity, key unavailable | stop promotion immediately, preserve evidence, check trust root/key | root cause fixed and reverified | immediate | owner/security |
| observer stale/incomplete | observer timer stopped or machine down | check observer journal/storage hold; finite sample completes at planned end | pass resumes or study completes | 2 intervals | operator |

Never report healthy solely because a process is running. A partial assessment
is a quality signal, not a green light.

## Per-pass metrics

`rb_service.metrics` records bounded-label pass summaries (role, provider,
action, wall/CPU, memory peak, payload bytes, tool gaps, failure class, config
digest, storage delta, jobs, wait, publication lag, review age, missing checks,
catalog rewrites, rate limits, signing failures, transfer bytes/cost). It
aggregates p50/p95/max, throughput, failures and tool gaps by role/provider/
action and prunes by retention days. No raw identifiers or unbounded labels are
stored. Run `python3 -m rb_service.metrics --db metrics.sqlite3 --format markdown`.

## Backup, restore rehearsal and GC

- Role units and `run_role` hold a shared `writer.lock` around the role lock;
  backup takes it shared (SQLite backup API plus atomic published files), while
  upgrade/rollback take it exclusively. Upgrade passes `--lock-held` to
  `ops.backup` while it owns the exclusive lock, avoiding self-deadlock; direct
  backup still acquires the lock itself. Upgrade also
  exports `PYTHONDONTWRITEBYTECODE=1` so migration cannot add `__pycache__`
  files to an immutable release directory. Staging sync projects repository
  visibility: private repositories become withdrawn in the catalog and cannot
  be approved; first-seen private repositories are omitted from public
  catalogs entirely and existing public rows are withdrawn without SHA/reason
  leakage. Returning to public clears only visibility withdrawals (tracked by
  a dedicated catalog flag), preserving manual withdrawals. Renames retire old
  catalog entries; visibility changes bump head generation so selection
  invalidation survives between syncs; alias/provider-id rows resolve to the
  canonical repository (private aliases never enter public catalogs). Expired
  evidence (including numeric 0/malformed or as evaluation time advances) is
  stale in both read-model paths and triggers a one-time dirty render; approval
  rejects an expiry that is not in the future. Upgrades stage only from a
  verified git commit with a clean working tree for release files, validate
  release IDs, stop and wait for active service units, hold the exclusive
  writer lock, and migrate under a state-database writer fence.
- `python3 -m ops.backup --data-dir $DATA --dest $PRIVATE_BACKUP_DIR
  --observer-dir $OBSERVER --commit <sha>` takes the writer lock, refuses if
  less than data size + 32 GiB free, snapshots SQLite databases with the
  backup API (state, vault archive/publisher, observer), copies raw/site/tools/
  vault objects/imports/spec/snapshot/import/modes (excluding SQLite files and
  WAL), seals an inventory with per-file SHA-256 and DB integrity/table counts.
  With `RB_BACKUP_SIGNING_KEY` set, the inventory gets an HMAC-SHA256 signature;
  otherwise only a SHA-256 checksum is written. `--require-signature` makes
  missing key material fail closed (used by upgrade). Restore requires a signed
  inventory by default and rejects missing signatures, empty inventories and
  missing required databases (state, publisher when present, observer when
  included); an explicit `require_signature=False` opt-out exists only for
  local fixture rehearsals. Keep credentials/keys in a
  separate credential system. A same-disk copy is rehearsal only; encrypt and
  transfer off-host only after RPO/RTO/retention approval.
- `python3 -m ops.restore --backup DIR --dest NEW_EMPTY_DIR` verifies the
  inventory signature/digests and file set (rejecting symlinks), copies into a
  clean directory, checks SQLite integrity/foreign keys/table counts, verifies
  raw report digests, publisher evidence/bundles, search shards, aliases and
  manifests, reports queue/lease recovery counts, asserts a no-change render
  writes zero files, and renders one synthetic change in an isolated copy.
  Corrupt/missing files and DB corruption fail. `--verify-only` checks a sealed
  backup without restoring; `--restore-data --data-dir DIR [--restore-databases]
  [--restore-modes]` is the operator rollback helper and must run under the
  exclusive writer lock with writers stopped. Never replace running data
  during a rehearsal.
- `python3 -m ops.gc --site SITE --publisher-db DB` is dry-run by default. It
  marks current evidence/bundles, history chunks, search shards,
  retained manifests/releases and explicit holds; only unreferenced
  `evidence/`/`results/` objects older than the grace period are candidates.
  `--apply` requires `--backup-verified`. Object loss or hash mismatch freezes
  release.
- Approved proposal to record: daily recovery points plus pre-upgrade backup
  and weekly restore rehearsal; retention/deletion policy requires owner
  approval.

## Hosting, cost and portability

See `docs/hosting-cost.md`. Continue compute on the service host while resources permit;
keep public verified static objects decoupled so a home outage cannot serve
privileged content. A later VPS move freezes the old writer, restores into
private staging, verifies a final delta, transfers the single-writer lease and
requalifies architecture-specific images/specs. Never run two active writers.
