# Production rehearsal and release gates (PR I)

**No production change was made.** The existing weekly CLI workflow remains the
public publisher. Do not change DNS, visibility, signing identity, budget or
cut over without explicit owner approval.

## Shadow comparison

`python3 -m rb_service.shadow --baseline LEGACY_SITE --candidate CANDIDATE_SITE
--format markdown` joins reports by provider, repository, exact commit,
requested action and comparable spec/evidence scope.

- Legacy advisory reports without a requested action are matched uniquely by
  exact commit to a candidate action and counted under `advisory_vs_enforced`;
  they are never treated as equivalent enforced decisions.
- Missing site/report directories, malformed reports, and missing summary
  counters are blockers; go/no-go requires non-empty valid comparisons, positive
  matched reports and zero parse errors. Publisher `public-assessment` evidence
  is accepted with required tool inventory/required checks/public-allow fields;
  publisher assessment expiry is mapped (numeric zero is expired); safety checks
  cover every candidate report including duplicates; expired evidence, missing
  checks and coverage regressions are discrepancies; public spec differences are
  preserved; required-check omission is marked incomplete; signed withdrawal
  history is carried forward; a resolution counts only with both an owner and an
  explanation. Outcome/risk differences, spec differences, coverage deltas, incomplete
  favorable authorizations, unresolved disclosures, missing signatures,
  missing/extra reports, unmatched revisions, broken links and signature
  policy differences are recorded separately.
- Color/outcome totals are not used as proof of equivalence.
- Every discrepancy has an `id`, `kind`, `provider`, `repository`, `sha`,
  `action`, `details`, `owner`, `resolution` and `status`. Resolutions can be
  supplied in a JSON file keyed by discrepancy id or `provider|repo|sha|action`.
  Unresolved discrepancies remain blockers.
- Operational inputs (p95 latency, queue age, storage, cost) can be supplied
  with `--operational`; if absent the report states they were not supplied.
- Output is machine-readable JSON plus a concise Markdown operator report.

### Shadow-run prerequisite still open

A real shadow run requires an isolated staging origin with no production
credentials across **at least one complete scheduled legacy refresh** (the
seven-day metadata experiment does not satisfy this). Capture the legacy
baseline generation, post-refresh snapshot and candidate generation privately,
run the comparison, and resolve every discrepancy with a named owner. This has
not been performed against production.

## Go/no-go checklist

`rb_service.shadow.go_no_go(report, evidence)` evaluates:

1. Historical snapshot accounted for, URLs preserved, zero unresolved public
   signature/link failures.
2. New verifier released and trust migration tested on supported clients,
   including historical reports.
3. Zero unexplained evidence differences, zero stale/incomplete favorable
   authorizations, zero disallowed public fields.
4. Isolation, budgets, owner-approved freshness targets, sustained throughput
   and backlog recovery demonstrated under measured load.
5. Signed publication and atomic switch tested with failures at each step;
   independent rollback and restore drills passed.
6. Operational owner, incident contact, private monitoring, alert tests,
   hosting limits, retention and budget agreed.
7. Public domain and TLS checked, docs updated, previous generation retained,
   actual approval and change window recorded.

Any unmet **or unknown** gate is a blocker. Evidence keys are listed in
`shadow.py`; the current state has open gates (production signing identity,
shadow refresh cycle, approvals, domain/TLS confirmation, live monitoring
channel, budget/retention/RPO/RTO).

## Rehearsal matrix

All listed drills are automated offline tests (no production credentials):

| Scenario | Test |
| --- | --- |
| Expired signature / tamper / wrong identity / rollback | `tests.test_release.ReleaseTests.test_manifest_verification_tamper_identity_expiry_rollback_and_recovery` |
| Stale pointer / changed HEAD during approval | `tests.test_release.ReleaseTests.test_changed_head_during_approval_blocks_pointer` |
| Interrupted upload / failed pointer swap | `tests.test_release.ReleaseTests.test_interrupted_upload_and_failed_pointer_leave_previous_intact` |
| Provider outage / rate limit resume | `tests.test_discovery.DiscoveryTests.test_rate_limit_preserves_checkpoint_and_resumes` |
| Compromised source withdrawal | `tests.test_release.ReleaseTests.test_withdrawal_publishes_signed_record_and_removes_current_object` |
| Failed signing | `tests.test_shadow.ShadowTests.test_failed_signing_leaves_pointer_intact` |
| Disk pressure / storage hold | `tests.test_operations.HealthTests.test_components_fresh_stale_queue_and_no_work` |
| Backup/restore rehearsal and corruption | `tests.test_operations.BackupRestoreGcCostTests.test_backup_restore_rehearsal_corruption_and_lock` |

`rb_service.shadow.REHEARSAL_MATRIX` records this mapping for the reviewer.

## Cutover sequence (only for an approved operator)

1. Announce maintenance privately. Freeze candidate promotion and capture the
   previous release ID, signed manifest, routing, cache behavior, TTL, storage
   inventory and deployment configuration.
2. In the CLI repository, remove or disable the temporary Monday schedule
   **and** prevent manual/retry/other legacy production writes. Preserve
   fixture-only CI, local CLI indexing and a documented recovery process.
   Fence credentials or enforce a central writer token so an old workflow
   rerun cannot bypass the change. Drain active/queued deployments and confirm
   the legacy generation is stable.
3. Import the final immutable delta into a fresh vault. Reconcile collisions,
   validate every new object, re-resolve selected current heads, invalidate
   mismatches, build the release, sign and independently verify. Stop if
   anything is missing.
4. Switch only the authorized origin/generation pointer. Acquire the service's
   fenced production writer role before its first production write. Verify
   externally over TLS with fresh and cached clients: home page, multiple
   providers, old links, history, bundles, JSON lookups, CLI verification,
   freshness and error behavior. Record smoke-test evidence.
5. Monitor queue age, coverage, availability, alerts, storage and cost. Keep a
   read-only legacy deployment for the agreed observation period. Update
   README, service docs and CLI instructions to describe the actual publisher
   and recovery procedure.

## Rollback sequence

1. Stop and fence the service publisher first.
2. If trust is in doubt, revoke affected authority and show a dated outage
   notice.
3. Restore the last verified origin or publish a new signed generation pointing
   to safe retained objects (`LocalOrigin.rollback` / `publish_withdrawal`).
4. Invalidate stale mutable caches, verify from independent clients, and retain
   queue and immutable evidence for diagnosis.
5. Only after confirming the service cannot write may an operator reactivate
   the legacy publisher. Record the event, affected users, data loss (if any)
   and follow-up tests.

## Remaining decisions requiring owner approval

- Merge the stacked PRs (#28–#36) or choose integration order.
- Production signing identity and rotation/dual-read plan (CLI #206).
- Shadow run window against a real legacy refresh; cutover window.
- Hosting provider, CDN/cache policy, domain/TLS confirmation and budget.
- Retention, legal hold, RPO/RTO, encryption and off-host backup destination.
- Live alert channel and incident contact.
- Expanding admission beyond dry-run/canary cohorts.
- Repository visibility/licensing/open-source release (#11).
