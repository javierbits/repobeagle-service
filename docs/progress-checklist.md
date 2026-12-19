# Handoff progress checklist

Snapshot 18 December 2026. Each item maps to the original handoff sections
1–15. Status is evidence-based; "done" means component-level implementation
with offline fixtures, not deployed or production-approved. Integrated
acceptance (real provider refresh, scheduled shadow cycle, approved signing
identity, restore/cutover on live state) remains open and is listed below.

| Handoff section | Work | Issue / PR | Status | Evidence |
| --- | --- | --- | --- | --- |
| 1 | Outcome, nonnegotiable behavior, system boundary | tracker #1 | respected | No importable Python CLI dependency; standalone CLI is invoked externally for scans; no target execution/model loading; no production cutover/DNS/spend; safety claims scoped. Public visibility/Apache-2.0 approved separately under #11. |
| 2 | Baseline before editing | #1, #17 | done (read-only) | Local PRs #16/#18 inspected, baseline 25 tests on 3.11/3.12, service-host read-only preflight: 3 partial scans, observer 37 passes/6,296 rows, 32+ GiB floor observed |
| 3 | Work tracking and engineering rules | #19–#27 | done | Focused issues created/claimed; stacked PRs #28–#36; standard library only; pinned CI actions unchanged |
| 4 / PR A | Observation sizing report | #19, PR #28 | done | `observation_report.py`, 10 tests; service-host live read-only report aggregates |
| 5 / PR B | Provider manifests and artifact-level comparison | #20, PR #29 | done (dry-run) | `providers/`, `manifests.py`, `compare.py`; 27 new tests; live 4-repo metadata-only dry run, 0 jobs |
| 6 / PR C | Durable identities, migrations, provenance | #21, PR #30 | done (component); review hardening applied | Schema v2→v4, numbered migration backup/rollback with writer fence, outbox, exact approval bindings/revocations, v2 spec fingerprints; 15 tests |
| 7 / PR D | Roles, discovery, admission, webhooks | #22, PR #31 | done (component; admission dry-run default) | Roles/modes, curated provenance, durable discovery with persisted ordering boundary/CAS, authoritative-head admission, deferred reconsideration, simulation, webhook/manual; 27+ tests; 126k-event week benchmark |
| 8 / PR E | Worker isolation, leases, coverage repair, OSV/trust | #23, PR #32 | done offline; live OSV/trust gaps documented | Lease generations/late-result audit, bounded output/relay, tool-state taxonomy, retry classes, offline advisory/trust spec fields; 18 tests; service-host gap inspection sanitized |
| 9 / PR F | Signed history, disclosure, production trust | #24, PR #33 | rehearsal done; production identity open | Archive cache bindings/quarantine/accounting (unknown verifier disables cache), disclosure allowlist enforced on new public evidence, exact approval bindings + persistent revocation, signed manifests/generations, CAS origin + validated pointer rollback, withdrawals; 10+ tests; identity decision documented |
| 10 / PR G | Incremental website, report pages, read API | #25, PR #34 | done (component) | v1 read model/prefix shards/history index; no-op zero writes; single change writes bounded objects but still scales with affected prefix/legacy bucket; incremental search counts; status filters; empty query does not fetch all shards; 14 tests; 1k/10k/100k render benchmark after #52 (100k full 1,094.67 s, single change 0.195 s; previous 2,878.58 s); repo 375px mobile screenshot verified after header wrap fix (#50) |
| 11 / PR H | 24/7 operations, monitoring, backup, DR, cost | #26, PR #35 | done (component offline); live channel/deployment open | `/livez` `/readyz` components (checkpoint discovery, verified signed generation), scheduled health role writes heartbeat/metrics/alerts, verified git deploy provenance, release-id validation, writer-fenced migrations, backup/restore signature+required-DB policy, GC dry-run, cost model; 11+ tests; runbooks |
| 12 / PR I | Shadow comparison and release gates | #27, PR #36 | comparison/gates implemented; real shadow refresh open | `shadow.py` + 19 tests; rehearsal matrix; go/no-go blockers; no production change |
| 13 | Optional clients, watches, lineage, open-source readiness | #11 / open-source docs | open-source readiness documented; optional clients/watches/lineage not started | LICENSE, NOTICE, SECURITY.md, CONTRIBUTING.md, docs/open-source.md; public repo + branch protection; clients/watches/lineage require stable trust contract |
| 14 | Test matrix and handback | this doc + handoff | done (offline) | Original 272-test snapshot; current branch 313 tests on Python 3.11 and 3.12 after PRs #46–#53 and final review hardening; edge-case fixtures per area; definition-of-done notes per PR |
| Post-review A–C | Rehearsal evidence/gates, upgrade recovery, curated worker integration | #43–#45, PRs #46–#48 | merged | Independent Codex review approved exact commits after seven rounds; 303 tests on main (3.11/3.12) including #51–#53 follow-ups; issues #43–#45 closed; final review hardening adds 10 tests (313 total) |
| Post-review hardening | Independent review findings H1–H13 / M1–M6 / minors | PR #36 | merged on main | Public projection on new evidence, exact approval bindings/revocation, discovery boundary/CAS, signed-generation verification, scheduled health, backup policy, migration fence, git deploy provenance, pointer rollback, observation completion, verifier cache identity, render/search honesty; tests added |
| 15 | Copy-ready prompt | — | executed | Work implemented across PRs; see implementation handoff |

## Explicitly not done / open

- PRs #16/#18/#28–#36, #46–#53 and follow-up docs merges are merged; issues
  #43–#45 are closed; repository is public under Apache-2.0 with branch
  protection. No production cutover, DNS/TLS change, paid infrastructure or
  live alert channel.
- No live shadow cycle against a scheduled legacy refresh.
- Production signing identity/rotation/dual-read not approved.
- OSV/trust gaps in the pilot remain partial until offline advisory snapshot /
  provider-bound trust and CLI tool-state vocabulary alignment are delivered.
- Backup encryption/off-host transfer and RPO/RTO/retention require approval.
- CLI coordination items #201–#207 and #212 remain in the CLI repository.
