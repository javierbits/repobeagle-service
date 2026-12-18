# Security policy

## Reporting a vulnerability

Do not open a public issue. Use [private vulnerability
reporting](https://github.com/javierbits/repobeagle-service/security/advisories/new)
so only the maintainers see the report until an advisory is published.

Include:

- the affected commit or release and the component involved;
- the smallest reproduction you can provide, using throwaway/local fixtures
  where possible;
- what you observed and the security impact;
- whether the issue involves credentials, signed evidence, publication,
  worker isolation, webhook intake or the read model.

Never include live credentials, production signing material, private report
contents, raw provider responses or personal data in a public issue, commit,
fixture or test log. If a report requires sensitive data, use the private
advisory channel.

## Scope

This repository contains the RepoBeagle Service control plane, providers,
worker controller, release builder, archive/disclosure pipeline, publisher and
read model. The standalone RepoBeagle CLI and scanner live in
[`javierbits/repobeagle`](https://github.com/javierbits/repobeagle); report CLI
scanner findings there.

Reports are most useful when they demonstrate a violation of a trust boundary:

- execution of untrusted repository code or unsafe deserialization of model
  weights;
- disclosure of raw report bytes, credentials, private repository names or
  operator paths through public output;
- approval, signature, pointer, withdrawal or rollback bypasses;
- worker escape, host filesystem/socket access or unbounded resource use;
- webhook authentication/deduplication bypasses;
- stale or unverified evidence presented as current verified evidence.

## Security model and non-goals

- Static scans and artifact metadata checks are **evidence, not proof of
  safety**. A scan cannot certify that model weights are free of poisoning or
  that a repository is harmless.
- Untrusted targets are data. The service must not execute repository code,
  load model weights, follow untrusted URLs or deserialize unsafe formats.
- Signed reports authenticate provenance and integrity under the selected
  trust policy; they do not prove absence of malicious behavior.
- Public pages/read-model output must use the allowlisted disclosure projection,
  and new `evidence/` objects store only the public derivative. Historical
  signed `results/` bytes remain byte-for-byte preserved as required and may
  contain raw/redacted report fields, secrets, personal data or sensitive
  snippets; access to that storage must remain private and access-controlled.
- Production signing identity, trust-root rotation, origin/CDN policy, backup
  destination/RPO/RTO and cutover approval are separate operator decisions
  tracked in `docs/release-gates.md`.

## Supported versions

Only the current `main` branch and the latest deployed release receive fixes.
There is no long-term support branch. Security fixes may require a new signed
generation or published advisory; historical signed reports are preserved and
never silently rewritten.

## Security practices

- Public CI runs offline unit/integration tests and uses read-only workflow
  permissions with persisted credentials disabled.
- Tests use generated fixtures, temporary keys and local origins; they must
  not contact production hosts, use production credentials or require access
  to private signing material.
- Main branch protection requires pull requests, the `offline (3.11)` and
  `offline (3.12)` checks, linear history and disallows force pushes/deletions.
- See `docs/open-source.md` for the public-release review, third-party
  notices and separate hosted/data/trademark terms.
