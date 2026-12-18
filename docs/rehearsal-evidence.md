# Rehearsal evidence and release-gate automation

This document describes the private, offline evidence format used to evaluate
production-readiness gates. Nothing here signs, promotes, publishes, changes
DNS or authorizes a cutover. The existing public publisher remains active until
an explicitly approved cutover.

## Evidence template

`rb_service.shadow.evidence_template()` returns a versioned
`rehearsal-evidence` document containing every `go_no_go` key plus the metadata
needed to bind the result to exact artifacts:

- `commits.service` and `commits.cli`
- `spec` scanner/spec identifiers (`image`, `ruleset`, `toolchain`, `profile`,
  `policy`)
- `trust_policy` (`authority`, `issuer`, `verifier`, `transparency_log`)
- `generations` for `baseline`, `post_refresh` and `candidate`, each with an
  `id` and exact `manifest_sha256`
- `drills` results for every scenario in `REHEARSAL_MATRIX`, including an
  evidence reference, owner and timestamp
- `resolutions` with owner and explanation for every accepted discrepancy
- `approvals` (`approved_by`, `change_window`, `recorded_at`)
- `valid_until`, so stale evidence cannot satisfy gates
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
  --resolutions private/resolutions.json
```

`private/generations.json` must bind the exact manifest bytes compared by the
shadow report:

```json
{
  "baseline": {"id": "legacy-post-refresh", "manifest_sha256": "<64 hex>"},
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
- missing commits, spec, trust-policy, generation bindings, drill results,
  resolutions or approval records;
- expired `valid_until` or malformed timestamps;
- generation manifest digests that do not match the saved comparison;
- non-boolean gate values;
- unresolved discrepancies, incomplete favorable authorizations, expired
  evidence, signature/link failures, or missing provider coverage;
- imported historical candidate reports standing in for freshly generated
  service coverage.

`shadow.go_no_go()` remains callable directly for unit tests and fixtures. It
accepts the flat legacy evidence mapping, but any evidence containing
`"schema"` is validated with the same strict rules. `refresh_coverage` requires
`summary.matched_provider_counts_generated` to have positive counts for GitHub,
Hugging Face and ModelScope, sum to `summary.matched_generated`, and not exceed
baseline/candidate report totals. `summary.matched_provider_counts` and the
three-source gate still account for all matches separately.

## Shadow comparison bindings

`python3 -m rb_service.shadow --baseline LEGACY_POST --candidate CANDIDATE
--post-refresh LEGACY_POST --format json` records the exact `v1/manifest.json`
or legacy `manifest.json` digest for baseline, post-refresh and candidate
generations. Reports loaded from legacy `results/` paths are marked
`origin=imported`; generated service reports use `origin=service`. Both counts
are reported so imported history cannot be mistaken for refresh processing.

## Production boundary

Evidence automation is a read-only evaluation tool. Production signing
identity, origin/CDN qualification, encrypted off-host restore, monitoring and
cutover remain separate owner-approved activities tracked in
`docs/release-gates.md`.
