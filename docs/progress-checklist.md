# Handoff progress checklist

Snapshot 18 December 2026. Each item maps to the original handoff sections
1–15. Status is evidence-based; "done" means implemented and tested offline,
not deployed or production-approved.

| Handoff section | Work | Issue / PR | Status | Evidence |
| --- | --- | --- | --- | --- |
| 1 | Outcome, nonnegotiable behavior, system boundary | tracker #1 | respected | No CLI dependency added; no target execution/model loading; no public exposure/DNS/visibility/spend; safety claims scoped |
| 2 | Baseline before editing | #1, #17 | done (read-only) | Local PRs #16/#18 inspected, baseline 25 tests on 3.11/3.12, Faraday read-only preflight: 3 partial scans, observer 37 passes/6,296 rows, 32+ GiB floor observed |
| 3 | Work tracking and engineering rules | #19–#27 | done | Focused issues created/claimed; stacked PRs #28–#36; standard library only; pinned CI actions unchanged |
| 4 / PR A | Observation sizing report | #19, PR #28 | done | `observation_report.py`, 10 tests; Faraday live read-only report aggregates |
| 5 / PR B | Provider manifests and artifact-level comparison | #20, PR #29 | done (dry-run) | `providers/`, `manifests.py`, `compare.py`; 37 new tests; live 4-repo metadata-only dry run, 0 jobs |
| 6 / PR C | Durable identities, migrations, provenance | #21, PR #30 | done | Schema v2→v3, numbered migration backup/rollback, outbox, approvals, v2 spec fingerprints, 15 tests |
| 7 / PR D | Roles, discovery, admission, webhooks | #22, PR #31 | done (admission dry-run default) | Roles/modes, curated provenance, durable discovery, admission simulation, webhook/manual; 27 tests; 126k-event week benchmark |
| 8 / PR E | Worker isolation, leases, coverage repair, OSV/trust | #23, PR #32 | done offline; live OSV/trust gaps documented | Lease generations/late-result audit, bounded output/relay, tool-state taxonomy, retry classes, offline advisory/trust spec fields; 13 tests; Faraday gap inspection sanitized |
| 9 / PR F | Signed history, disclosure, production trust | #24, PR #33 | rehearsal done; production identity open | Archive cache bindings/quarantine/accounting, disclosure allowlist + secret scan, signed manifests/generations, CAS origin, withdrawals; 10 tests; identity decision documented |
| 10 / PR G | Incremental website, report pages, read API | #25, PR #34 | done | v1 read model/prefix shards/history index; no-op zero writes; single change bounded; 8 tests; 1k/10k render benchmark; 100k fixture not executed; repo 375px screenshot gap |
| 11 / PR H | 24/7 operations, monitoring, backup, DR, cost | #26, PR #35 | done offline; live channel/deployment open | `/livez` `/readyz` components, alerts fake sink, metrics, immutable upgrades, role timers, backup/restore rehearsal, GC dry-run, cost model; 11 tests; runbooks |
| 12 / PR I | Shadow comparison and release gates | #27, PR #36 | comparison/gates implemented; real shadow refresh open | `shadow.py` + 3 tests; rehearsal matrix; go/no-go blockers; no production change |
| 13 | Optional clients, watches, lineage, open-source readiness | separate decisions | not started (intentionally) | Requires stable trust contract and owner decisions; #11 remains open |
| 14 | Test matrix and handback | this doc + handoff | done | Full suite both interpreters; edge-case fixtures per area; definition-of-done notes per PR |
| 15 | Copy-ready prompt | — | executed | Work implemented across PRs; see implementation handoff |

## Explicitly not done / open

- No PR merged, no production cutover, no DNS/TLS change, no repository
  visibility/license change, no paid infrastructure, no live alert channel.
- No live shadow cycle against a scheduled legacy refresh.
- Production signing identity/rotation/dual-read with CLI #206 not approved.
- OSV/trust gaps in the pilot remain partial until offline advisory snapshot /
  provider-bound trust and CLI explicit tool states are delivered.
- 100k render benchmark not executed; repository mobile (375px) headless
  screenshot timed out (HTML/CSS fixture checks only).
- Backup encryption/off-host transfer and RPO/RTO/retention require approval.
- CLI #203–#212 coordination items remain in the CLI repository.
