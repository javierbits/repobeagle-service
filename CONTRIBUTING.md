# Contributing to RepoBeagle Service

RepoBeagle Service is the continuous discovery, isolated scanning, signed
evidence and publication control plane behind RepoBeagle. Contributions that
make evidence more accurate, publication safer, or operation more auditable
are welcome. Please keep changes small, testable and scoped.

## Ground rules

- **Never execute untrusted repository code or deserialize unsafe models.**
  Targets, repository names, manifests, provider responses and cached files
  are untrusted data.
- **Never weaken evidence integrity.** Preserve raw report bytes, signed
  historical releases and withdrawal records. A newer scan must never
  silently become evidence for a different commit or action.
- **Never claim a scan proves safety.** Reports and public pages are scoped
  evidence for an exact revision, action and coverage set.
- **Keep the standalone CLI independent.** The service may invoke an approved
  RepoBeagle CLI, but the CLI must remain usable offline without service code
  or service credentials.
- **No production changes from ordinary PRs.** Do not add DNS changes, public
  listeners, paid infrastructure, production signing material or cutover
  automation without operator approval. Keep outward roles disabled by
  default.
- **Privacy by default.** Do not commit real tokens, keys, private hostnames,
  customer data, raw private reports or personal information. Use generated
  fixtures and placeholder values.
- **No unnecessary dependencies.** The service uses the Python standard
  library; external runtime tools (Docker, cosign, RepoBeagle CLI, scanners)
  are invoked explicitly and must degrade with clear tool gaps when absent.

## Local setup

Requirements:

- Python 3.11 or 3.12
- Git
- Optional for full staging/release rehearsal: Docker Engine with isolated
  bridge networking and cosign 3.1.3
- Optional: the RepoBeagle CLI checkout or a `repobeagle` command

The core service has no runtime Python package dependency:

```bash
git clone https://github.com/javierbits/repobeagle-service
cd repobeagle-service
python3 -m unittest discover -s tests -v
```

Run the suite on both supported interpreters before opening a PR:

```bash
python3.11 -m unittest discover -s tests -q
python3.12 -m unittest discover -s tests -q
```

Useful additional checks:

```bash
for f in ops/*.sh; do bash -n "$f"; done
python3 -m compileall -q rb_service ops
```

Tests create temporary databases, local origins, generated fixtures and
throwaway keys. Do not point tests at the live service host, production
databases, the public index or real signing material.

## Formatting hook

The repository includes the same tracked hook used by RepoBeagle:

```bash
git config core.hooksPath .githooks
```

`.githooks/pre-commit` runs `ruff format --check` on staged Python files and
rejects unformatted commits. Install Ruff in `.venv/bin/ruff` (or
`.build-venv/bin/ruff`), put `ruff` on `PATH`, or set `RUFF=/path/to/ruff`.
The hook does not auto-format; run `ruff format <files> && git add <files>`
and commit again. Scope formatting to changed modules when touching older
files.

## Pull requests and review

- Branch from `main`, keep one logical change per PR, and use a Conventional
  Commit-style title where practical.
- Main branch protection requires a PR, the `offline (3.11)` and
  `offline (3.12)` checks, linear history, up-to-date checks and no force
  pushes or deletions. Squash merging is the only enabled merge method.
- New behavior needs focused unit or integration tests. Regression tests
  should catch a plausible consumer-visible failure, not just assert wiring.
- Update the relevant document in `docs/` when behavior, operations, release
  gates or public contracts change. Keep private operator handoffs and
  production credentials outside the public tree.
- Describe security-sensitive changes in the PR: trust boundary, input
  validation, failure behavior and rollback.

## Security reports

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md)
and use GitHub private vulnerability reporting. For ordinary bugs, include the
affected commit, reproduction and observed behavior without secrets or raw
private report contents.

## License and notices

By contributing, you agree that your contribution is licensed under the
repository's [Apache License, Version 2.0](LICENSE). See
[`docs/open-source.md`](docs/open-source.md) and [`NOTICE`](NOTICE) for the
separate hosted-access, third-party-data, report-reuse and trademark notes.
