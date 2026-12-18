# Production rehearsal and release gates (PR I)

**No production cutover was made.** The existing CLI index workflow remains the
public publisher. Do not change production DNS/TLS, signing identity, budget or
cut over without explicit owner approval; repository visibility/Apache-2.0
licensing was approved separately under #11.

## Shadow comparison

`python3 -m rb_service.shadow --baseline LEGACY_PRE --candidate CANDIDATE_SITE
--post-refresh LEGACY_POST --generated-manifest private/generated-manifest.json
--format markdown` joins reports by provider, repository, exact commit,
requested action and comparable spec/evidence scope. The saved comparison
records exact manifest digests for baseline, post-refresh and candidate
generations, parses the actual post-refresh inventory, and binds generated
coverage to an independent manifest of completed service attempts in the
rehearsal window. Only manifest-bound reports count as `origin=service`;
legacy history is `origin=imported`, and anything else is `origin=unknown`.
Imported/unknown reports never satisfy `refresh_coverage`.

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
  missing/extra reports, unmatched revisions, broken links,
  bundle counts and ruleset differences are recorded separately.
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
3. Isolated shadow comparison over a complete scheduled legacy refresh.
4. Zero unexplained evidence differences, zero stale/incomplete favorable
   authorizations, zero disallowed public fields.
5. Matched shadow evidence covers all three curated sources (GitHub, Hugging
   Face and ModelScope); `summary.matched_provider_counts` must have a positive
   count for each required provider, sum to `summary.matched`, and not exceed
   either baseline or candidate report totals.
6. Freshly generated service assessments (not imported history) cover all three
   curated sources and reconcile with the post-refresh inventory:
   `summary.matched_provider_counts_generated_in_refresh` must be positive for
   GitHub, Hugging Face and ModelScope, consistent with generated/imported/
   unknown totals, candidate unique counts and generated-manifest attempt
   counts, with zero unknown provenance and no post-refresh parse errors.
   Post-refresh action/outcome/risk/coverage conflicts and unaccounted
   refreshed assessments are discrepancies. Saved comparison freshness must
   still be valid at gate evaluation time.
7. Isolation, budgets, owner-approved freshness targets, sustained throughput
   and backlog recovery demonstrated under measured load.
8. Signed publication and atomic switch tested with failures at each step;
   independent rollback and restore drills passed.
9. Operational owner, incident contact, private monitoring, alert tests,
   hosting limits, retention and budget agreed.
10. Public domain and TLS checked, docs updated, previous generation retained,
    actual approval and change window recorded.

Any unmet **or unknown** gate is a blocker. Evidence keys are listed in
`shadow.py` and the versioned template is documented in
`docs/rehearsal-evidence.md`. Use `python3 -m ops.rehearse template/bundle` and
`python3 -m ops.go_no_go --comparison ... --evidence ...` to validate the
template, exact generation bindings, drill results, approval record and
`valid_until` before evaluating gates. The three-source gate requires
`summary.matched_provider_counts` in the saved comparison to have a positive
count for GitHub, Hugging Face and ModelScope; `refresh_coverage` requires the
same for freshly generated assessments, and `freshness_at_evaluation` rejects
comparisons whose saved earliest expiry has passed. The current state has open
gates (production signing identity, shadow refresh cycle, approvals,
domain/TLS confirmation, live monitoring channel, budget/retention/RPO/RTO).

The comparison CLI reports discrepancies. Its exit status alone cannot
authorize cutover. Bundle counts check file presence only. Set
`signatures_verified` only after independently verifying the exact historical
and candidate bytes and bundles under the approved policies. Keep evidence
and approver records with the compared generation IDs. Require explicit JSON
`true` for each evidence key, including `shadow_refresh_completed`,
`backlog_recovered`, `incident_contact_agreed`, `alerts_tested` and
`change_window_recorded`. Evaluate the saved JSON comparison and evidence
from the repository root with this command.

```sh
python3 - comparison.json evidence.json <<'PYTHON'
import json, sys
from pathlib import Path
from rb_service.shadow import go_no_go
result = go_no_go(*(json.loads(Path(p).read_bytes()) for p in sys.argv[1:]))
print(json.dumps(result, indent=2))
raise SystemExit(0 if result["ready"] else 1)
PYTHON
```

## Production origin decision

Keep the existing origin pending owner approval of the provider, public
hostname, TLS ownership and renewal, private write permissions, traffic
limits, storage and egress caps, retention, purge deadlines and cost stops.
Only `LocalOrigin` exists. Before routing any traffic, require the following.

1. Implement and rehearse a private origin adapter with immutable create,
   read-back digest verification, audit listing and a strongly consistent
   conditional pointer write. Fence stale writers at the origin. Test races,
   interrupted writes and ambiguous acknowledgments. Never expose the vault,
   operator endpoints or unapproved objects.
2. Cache only immutable, digest-addressed public bytes long term. Revalidate
   pointers, mutable pages, withdrawal state and errors on every use. Disable
   stale fallback for mutable state. Demonstrate purge and origin denial for
   withdrawn URLs. Purging cannot recall downloaded copies.
3. Measure cold and warm TLS reads, historical URLs, redirects, bundles,
   cache headers, propagation and rollback against an isolated staging origin.
   Verify the previous deployment remains recoverable and test an independent
   encrypted restore against approved RPO/RTO before scheduling cutover.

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
2. In the CLI repository, remove or disable the temporary schedule and other
   legacy publishing triggers, and prevent manual/retry/other legacy production
   writes. Preserve fixture-only CI, local CLI indexing and a documented
   recovery process.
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
3. Follow [release trust recovery](release-trust.md#rollback). Restore routing
   only if it preserves verified state. Use a forward signed generation for
   recovery or withdrawal. Never rewind a production pointer.
4. Invalidate stale mutable caches, verify from independent clients, and retain
   queue and immutable evidence for diagnosis.
5. Only after confirming the service cannot write may an operator reactivate
   the legacy publisher. Record the event, affected users, data loss (if any)
   and follow-up tests.

## Remaining decisions requiring owner approval

- Stacked PRs #16/#18/#28–#36, post-review PRs #46–#48 and follow-up docs
  PRs #49–#50 are merged on main; no production cutover yet.
- Production signing identity and rotation/dual-read plan (separate from CLI #206).
- Shadow run window against a real legacy refresh; cutover window.
- Hosting provider, CDN/cache policy, domain/TLS confirmation and budget.
- Retention, legal hold, RPO/RTO, encryption and off-host backup destination.
- Live alert channel and incident contact.
- Expanding admission beyond dry-run/canary cohorts.
- Hosted-access terms and production launch approval remain separate from the
  Apache-2.0 software license; open-source provenance review is in
  `docs/open-source.md`.
