# Open-source release review and separate terms

**Decision:** On 2026-12-18 the owner approved Apache-2.0 licensing and public
repository visibility for RepoBeagle Service. This document records the
provenance review and distinguishes the software license from hosted access,
third-party data, report reuse and trademarks.

## Software license and notices

- **Code license:** [Apache License, Version 2.0](../LICENSE). The license
  includes an express patent grant and trademark limitation.
- **Notices:** [`NOTICE`](../NOTICE) records the copyright and identifies
  external runtime tools that are not bundled. External tools and provider
  data remain under their own licenses/terms.
- **Historical signed reports:** The repository does not relicense third-party
  reports, provider responses or evidence bytes. Existing signed history stays
  preserved under the original provenance; the license applies to the service
  code and to original documentation/fixtures in this repository.

## Provenance, dependency and repository review

Reviewed before public release:

- **Source provenance:** service code is original implementation in this
  repository; the standalone RepoBeagle CLI remains in
  `javierbits/repobeagle` and is invoked only as an external tool.
- **Python dependencies:** `rb_service/` uses the standard library only. CI
  installs Python and pinned cosign; no package lockfile or vendored runtime
  dependency is committed.
- **External tools:** Docker, cosign, the RepoBeagle CLI and scanner tools are
  installed/operated separately and are not redistributed here. The service
  fails closed or reports tool gaps when they are missing rather than silently
  substituting behavior.
- **History and fixtures:** `gitleaks` history scan found only placeholder
  test-fixture strings (for example literal fake key/path values in
  `tests/test_hardening.py`); no real credentials, private keys or production
  tokens were found. Fixtures are generated in temporary directories and
  use throwaway keys/local origins.
- **GitHub Actions:** workflow permissions are read-only with
  `persist-credentials: false`; there are no uploaded Actions artifacts and no
  production secrets in workflow configuration.
- **Issues, logs and examples:** public examples use local paths/placeholders
  and do not include live credentials, raw private reports or production
  signing material. Current tracked docs sanitize internal service-host aliases
  and mutable PR descriptions were sanitized after review. Historical commits,
  diffs and unreachable/older records may retain earlier internal host labels or
  operational metadata; that residual non-credential exposure was assessed, and
  no credentials or private keys were found. Anything sensitive found later
  should be handled through the private advisory channel in `SECURITY.md`.
- **Untracked private material:** the implementation handoff copy under
  `docs/server-implementation-handoff.md` is intentionally untracked and is not
  part of the public repository.

## Separate hosted-access, data and report terms

The Apache-2.0 license covers the software, not an operated service or
third-party data:

- **Hosted access:** a future hosted RepoBeagle Service endpoint, if offered,
  requires separate service terms covering availability, acceptable use,
  quotas, retention, privacy and support. No public endpoint or production
  cutover is authorized by this repository.
- **Third-party data:** repository metadata, model metadata, advisory feeds
  and trust signals come from GitHub, Hugging Face, ModelScope, OSV and other
  providers and remain subject to their terms. Do not use the service to
  bypass provider access controls or redistribute restricted data.
- **Reports and evidence:** scans are scoped evidence for an exact revision,
  action and coverage set; they are not a certification of safety and do not
  prove model weights are free of poisoning. Report reuse must preserve
  provenance, signatures, limitations and any applicable third-party terms.
  Public pages/read-model output use the disclosure allowlist and new
  `evidence/` objects store only the public derivative; historical signed
  `results/` bytes remain byte-for-byte preserved and may contain raw/redacted
  fields, so raw storage must remain private and access-controlled.
- **Trademarks:** the RepoBeagle name, beagle logo and service marks are not
  granted by Apache-2.0 except as required for reasonable/ customary use in
  describing the origin of the software. Do not imply endorsement or official
  status without permission.

## Support and governance

This is a small maintainer-operated project. Community support is best-effort
and no service-level agreement is promised for the software. Report security
issues privately as described in `SECURITY.md`; discuss ordinary changes in
issues/PRs. Production signing identity, origin/CDN, retention/RPO/RTO,
monitoring and cutover approvals remain tracked separately in
`docs/release-gates.md`.

## Release checklist

- [x] Owner approved Apache-2.0 code license and public visibility
- [x] LICENSE, NOTICE, README license section and repository metadata updated
- [x] Provenance/dependency/history/actions review recorded above
- [x] SECURITY.md, CONTRIBUTING.md, reproducible local setup and synthetic
  fixture guidance added; private vulnerability reporting enabled
- [x] Separate hosted-access, third-party-data, report-reuse and trademark
  notes documented
- [ ] Production service launch, signing trust root, origin/CDN and cutover
  remain outside this issue; see `docs/release-gates.md`
