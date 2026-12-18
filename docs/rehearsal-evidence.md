# Rehearsal evidence and release-gate automation

This document describes the private, offline evidence format used to evaluate
production-readiness gates. Nothing here signs, promotes, publishes, changes
DNS or authorizes a cutover. The existing public publisher remains active until
an explicitly approved cutover.

## Generated-evidence manifest

Candidate reports count as freshly generated only when their exact
`report_digest` appears in an independently exported manifest of completed
service attempts from the rehearsal window. Self-declared provenance and file
paths are not sufficient. Export the manifest from the service state database
with the approved window:

```bash
python3 -m ops.rehearse manifest \
  --db "$DATA/state.sqlite3" \
  --since 2026-12-17T00:00:00Z \
  --until 2026-12-18T00:00:00Z \
  --out private/generated-manifest.json
```

The manifest records `report_digest`, `attempt_id`, repository, exact revision,
`scanned_at`, scanner `spec` and `status=completed` for each attempt. Non-
completed attempts and attempts outside the window are excluded. The manifest
digest binds the comparison to those attempts.

## Evidence template

`rb_service.shadow.evidence_template()` returns a versioned
`rehearsal-evidence` document containing every `go_no_go` key plus metadata
binding the result to exact artifacts:

- `commits.service` and `commits.cli`
- `spec` scanner/spec identifiers (`image`, `ruleset`, `toolchain`, `profile`,
  `policy`)
- `trust_policy` (`authority`, `issuer`, `verifier`, `transparency_log`)
- `generated_manifest_sha256` and matching `rehearsal_window` (`start`, `end`)
- `generations` for `baseline`, `post_refresh` and `candidate`, each with an
  `id` and exact `manifest_sha256`
- `drills` results for every scenario in `REHEARSAL_MATRIX`, each with
  `passed: true`, evidence reference, owner and valid timestamp
- `resolutions` entries with id, owner, explanation and `status=resolved`
  corresponding to resolved report discrepancies
- `approvals` (`approved_by`, `change_window`, `recorded_at`)
- valid `generated_at` and `valid_until` (after `generated_at`), so stale or
  malformed evidence cannot satisfy gates
- all 25 boolean gate keys required by `shadow.go_no_go()`

Create a template locally (mode `0600`, refuses to overwrite unless `--force`):

```bash
python3 -m ops.rehearse template \
  --out private/evidence.json \
  --now 2026-12-17T10:00:00Z \
  --valid-until 2026-12-18T00:00:00Z \
  --service-commit "$SERVICE_COMMIT" \
  --cli-commit "$CLI_COMMIT" \
  --spec private/spec.json \
  --trust-policy private/trust-policy.json \
  --generations private/generations.json \
  --resolutions private/resolutions.json \
  --generated-manifest private/generated-manifest.json
```

`private/generations.json` must bind the exact manifest bytes compared by the
shadow report:

```json
{
  "baseline": {"id": "legacy-pre-refresh", "manifest_sha256": "<64 hex>"},
  "post_refresh": {"id": "legacy-post-refresh", "manifest_sha256": "<64 hex>"},
  "candidate": {"id": "service-candidate", "manifest_sha256": "<64 hex>"}
}
```

`python3 -m ops.rehearse matrix` prints the automated rehearsal test mapping.

## Sealing a private bundle

```bash
python3 -m ops.rehearse bundle \
  --comparison private/comparison.json \
  --evidence private/evidence.json \
  --out private/rehearsal-bundle.json \
  --now 2026-12-17T12:00:00Z
```

The bundle contains the comparison, evidence, exact digests, commits, spec,
trust policy, generation bindings, drill results, resolutions, approvals and
the go/no-go result. A sibling `.sha256` records the bundle digest. Keep the
bundle and any sensitive operator records private; do not commit them.

## Evaluating gates

```bash
python3 -m ops.go_no_go \
  --comparison private/comparison.json \
  --evidence private/evidence.json \
  --now 2026-12-17T12:00:00Z
```

The command prints JSON and exits `0` only when every gate passes. It rejects:

- missing or malformed template/schema versions;
- missing commits, spec, trust-policy, generation bindings, manifest/window
  bindings, drill results, resolutions or approval records;
- expired `valid_until`, invalid timestamps, or evidence expired at gate
  evaluation time according to the saved comparison `freshness.earliest_expiry`;
- generation or generated-manifest digests that do not match the saved
  comparison;
- non-boolean gate values;
- unresolved discrepancies, incomplete favorable authorizations, expired
  evidence, signature/link failures, missing provider coverage, or inconsistent
  generated/imported/unknown totals;
- imported historical or unknown-provenance candidate reports standing in for
  freshly generated service coverage;
- missing/empty post-refresh inventories or parse errors.

`shadow.go_no_go()` remains callable directly for unit tests and fixtures. It
accepts the flat legacy evidence mapping, but any evidence containing
`"schema"` is validated with the same strict rules. `refresh_coverage` requires
`summary.matched_provider_counts_generated_in_refresh` to have positive counts
for GitHub, Hugging Face and ModelScope, reconcile with
`matched_generated_in_refresh`, the generated totals, the post-refresh inventory
and candidate totals, and have zero `matched_unknown`. All matches must sum to
`matched` with consistent per-provider counts. `freshness_at_evaluation`
rechecks the saved earliest expiry at evaluation time.

## Shadow comparison bindings

```bash
python3 -m rb_service.shadow \
  --baseline LEGACY_PRE_REFRESH \
  --post-refresh LEGACY_POST_REFRESH \
  --candidate CANDIDATE_SITE \
  --generated-manifest private/generated-manifest.json \
  --format json
```

The saved comparison records exact `v1/manifest.json` or legacy `manifest.json`
digests for baseline, post-refresh and candidate generations, parses the actual
post-refresh report inventory, records the earliest candidate expiry and
evaluation time, and classifies candidate reports by the independent manifest:
`origin=service` only for manifest-bound completed attempts, `origin=imported`
 for legacy `results/` history, otherwise `origin=unknown`. Manifest entries
 must match repository, revision, action and scan timestamp; public derivatives
 are matched through their verified raw-report provenance digest. Generated
 matches are reconciled against the actual post-refresh assessments, including
 action, outcome, risk and coverage, so copied history, unrelated attempts or
 conflicting refreshed assessments cannot satisfy refresh coverage.

## Production boundary

Evidence automation is a read-only evaluation tool. Production signing
identity, origin/CDN qualification, encrypted off-host restore, monitoring and
cutover remain separate owner-approved activities tracked in
`docs/release-gates.md`.
