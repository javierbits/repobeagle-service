# Signed history, disclosure and release trust boundary (PR F)

## Historical archive (`archive.py`)

- Import remains idempotent and never rewrites original report or bundle
  bytes. Every input file is accounted for in `manifest.accounting`
  (`files`, `reports`, `verified`, `quarantined`, `orphans`, `excluded`,
  `unaccounted` must be empty).
- Quarantine entries carry machine-readable `reasons`:
  `missing_bundle`, `case_conflict`, `ambiguous_identity`,
  `unexpected_binary`, `invalid_report`, `provenance_mismatch`,
  `signature_failed`, `invalid_bundle`, `path_traversal`, `orphan_bundle`,
  `orphan_report`.
- Verification cache keys bind **path, report digest, bundle digest, trust
  root digest, signer identity, issuer and verifier version**. Changing any
  binding re-verifies. If the verifier identity cannot be established
  (`verifier_version()` returns `None`), cache reuse is disabled and every
  report is verified. The pinned signer remains
  `https://github.com/javierbits/repobeagle/.github/workflows/index.yml@refs/heads/main`
  with issuer `https://token.actions.githubusercontent.com`.
- Symlinks are rejected; traversal, case-conflicting report paths, ambiguous
  legacy aliases (for example Hugging Face `owner/model` and GitHub
  `owner@github.com/model`) and duplicate destinations are quarantined rather
  than silently merged.
- An interrupted import leaves no verification cache success; retry resumes
  and verifies normally.

## Public disclosure projection (`disclosure.py`)

- `project_report` produces a versioned `public-assessment` (schema v1)
  allowlist: provenance, provider/host/repository, observed SHA/time, action,
  outcome, risk/verdict, numeric counts, allowlisted finding fields, coverage
  summary and fixed limitations. Unknown fields are dropped.
- `sensitive_field_scan` detects forbidden field names (`token`, `password`,
  `secret`, `api_key`, `authorization`, `private_key`, `cookie`, `session`,
  `credential`, …) and secret patterns (GitHub/HF/AWS/OpenAI-style tokens,
  private key blocks, bearer tokens) without echoing secret values. Findings
  are de-duplicated by location and kind.
- Public strings strip control characters, replace absolute/file URI paths with
  `<path>`, redact emails and secret patterns (including generic credential
  assignments) and are length-bounded. The allowlist now
  also carries the sanitized weight summary; previously projected public
  evidence is digest-checked before display and, when unsafe or tampered, is
  quarantined outside the public tree with digest verification, conflict
  preservation and renderer invalidation; nested parsed
  metadata is filtered to an allowlist of safe scalar model metadata
  keys/values, never arbitrary
  dictionaries, JSON-object strings, lists or unknown `key=value` pairs. The
  public assessment also carries the allowlisted spec summary (ruleset/profile/
  scanner/schema) so shadow comparison preserves specification differences.
- New evidence objects staged by `Publisher` under `evidence/` store only the
  public derivative, not the raw report. Historical raw report bytes at legacy
  `results/` URLs remain byte-for-byte preserved as required; pages/read-model
  JSON project them through the allowlist and new evidence never writes
  nonallowlisted fields.
- `disclosure_check` returns the exact deterministic public bytes, their
  digest, the raw digest, issue locations and whether redaction occurred. The
  public derivative always records `provenance.derivative_of_raw_digest`.
- `verify_disclosure(raw, public_bytes)` confirms exact projection match and
  that the public bytes contain no sensitive issues. Approval binds the exact
  attempt, repository identity, SHA, action, scope, coverage, raw digest,
  disclosure digest, specification, head generation and release policy; absent
  or mismatched bindings are rejected. Visibility withdrawal, head changes and
  withdrawals persist revocation rows. `Publisher.approve` signs public bytes
  and refuses raw reports with sensitive fields.

## Signed release generations (`release.py`)

- `build_manifest` creates a deterministic canonical manifest with schema,
  generation, parent digest, issued/expires times, freshness policy, snapshot
  ID, UI version, authority, writer fencing token, immutable object digest
  pairs (path, public digest, raw report digest, bundle digest) with the
  approval binding identity (`attempt_id`, `head_generation`, `spec_hash`,
  `release_policy`), shard digests, withdrawals and optional recovery
  reference.
- `verify_manifest` requires a valid signature, matching authority and writer
  fencing token, valid freshness/expiry, well-formed objects/shards, monotonic
  generation (`previous + 1`), matching parent digest, and rejects rollback or
  freeze. A designated recovery may publish a **new forward-moving** generation
  whose `recovery.references_digest` points at old verified content; it cannot
  reuse an old generation or freeze.
- `CosignSigner` uses an explicit key pair and pins the public key identity
  (`key:<sha256 prefix>`). Keyless OIDC verification remains a separate
  identity path; no wildcard owner or workflow trust is added here.
- `publish_release` requires valid, current approval bindings, signs public
  bytes, verifies from the destination, builds/signs/verifies the manifest,
  rechecks approvals, canonical repository identity and heads immediately
  before selection, revalidates carried previous objects in a bounded loop
  after every manifest signing (dropping revoked/private/renamed/head-changed
  entries and rebuilding the manifest when needed), verifies consistent report
  identity/action/outcome/safety metadata and ALLOW coverage, reuses verified
  immutable object and manifest bundles for identical bytes/retries, then
  performs a compare-and-swap pointer update. Any failure before the pointer
  leaves the previous generation serving; a retry after a successful pointer
  CAS with a missing receipt recovers and writes the receipt/event when the
  current pointer is the attempted generation, including when carried objects
  were later revoked; recovery requires the exact submitted attempt identity,
  approval bindings, unchanged carried objects and an available verified parent
  manifest. Withdrawal receipts are also recovered across later generations by
  a cycle-checked lineage walk. Retries are idempotent because immutable object
  and manifest writes verify/reuse existing bytes.
- `publish_withdrawal` publishes a signed forward generation removing the
  revoked repo/SHA from current objects, records the withdrawal with a
  reference to the prior manifest digest, updates the pointer, and then
  atomically revokes approvals, invalidates the SHA's assessment and settles
  the withdrawal marker in one SQLite transaction; a prepared marker blocks
  competing withdrawals for the same repo/SHA. An indeterminate pointer
  outcome preserves a prepared marker for recovery; the receipt is written
  before the outbox event.
- `origin.LocalOrigin` provides the provider-neutral operations needed later
  for object storage/CDN: immutable put with read-back verification, get,
  metadata, audit listing, file-lock-serialized generation pointer CAS and
  operator rollback.
  `rollback` accepts only a validated `release-pointer` envelope whose manifest
  and bundle objects exist and match their digests; arbitrary bytes are
  rejected.

## Production identity coordination

[CLI #206](https://github.com/javierbits/repobeagle/issues/206) covers
historical regression tests only. The CLI default in `repobeagle/fetch.py`
matches scan, service or index workflows in the CLI repository on main or
version tags. Neither that pattern nor the narrower archive pin covers a
publisher in this repository. Dual-read requires separate implementation
and release. Preserve the archive pin and original bundles.

Two candidate signing identities:

| Option | Pros | Constraints |
| --- | --- | --- |
| Release-only GitHub OIDC workflow | Short-lived keyless identity, no long-lived key | Requires CLI verifier support for the new workflow/ref identity, dual-read release before use, and strict ref/environment protection |
| Dedicated managed key | Offline verifiable with pinned public key, simple rotation | Key custody, rotation, revocation and signing-service isolation required |

Required before any production publication:

1. Record issuer, exact identity/key constraints, trust roots, revocation and
   rotation plan, transparency-log policy and offline verification behavior.
2. Release dual-read support for the old historical identity and the approved
   new identity in the CLI before signing anything under the new identity.
3. Test wrong identity, tampered bytes, substituted bundle, expired evidence,
   mix-and-match revisions and replay. No wildcard owner or workflow trust.
4. Keep signing secrets out of workers and out of any component that processes
   target content; accept only a minimal validated immutable envelope.

Current status: local cosign key pairs are for rehearsal only and do not
establish production trust. No production signing material is used and no
domain or origin has been switched.

## Recommended decision and sequence

1. Keep the existing publisher until the owner approves a protected,
   release-only OIDC workflow, exact repository/workflow/ref and issuer,
   and independent environment approval. Prefer this if transparency-log
   disclosure is acceptable. Otherwise defer publication pending an approved
   isolated managed key, full public key digest, custody and cost plan.
   The current local signer disables log upload and its verifier skips log
   verification. Neither implements the production OIDC path.
2. Have the trust owner authenticate and pin the Sigstore root source,
   version and digest, define expiry, offline updates, overlap and emergency
   revocation, and approve log inclusion and timestamp requirements. Legacy
   bundles require the preinitialized cache to match the supplied root.
   Reverify the archive on trust changes. Keep historical verification
   separate from permission to publish new generations.
3. Ship and test dual-read on supported clients first. Pin an authenticated
   initial checkpoint and persist the last verified generation and digest.
   Verify the exact parent bytes, authority, writer token, expiry and object
   bindings. Rehearse rotation, revocation, wrong identity, tamper, replay,
   withdrawal and offline failure with test identities. Require separate
   operator authorization for any production signing exercise.

## Rollback

Fence the writer. `LocalOrigin.rollback` checks envelope paths and digests,
without authenticating signatures, freshness or monotonicity. Use it only
for isolated rehearsal. A client with a newer checkpoint rejects an old
pointer. Revalidate retained content against withdrawals and current
approvals, then publish a fresh signed successor under trusted authority.
If trust is lost, suspend publication, revoke the compromised identity and
use an independently trusted outage channel until recovery is verified.
Purge mutable caches and verify with fresh and previously synced clients.
