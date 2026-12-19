# RepoBeagle Service implementation handoff

Prepared 18 December 2026 UTC for an independent reviewer. Historical snapshot.
Status update: stacked PRs, follow-up docs merges and post-review PRs #46–#53
(issues #43–#45 closed) are on main; main has 315 offline tests passing on
Python 3.11 and 3.12; the repository is public under Apache-2.0. No production
cutover, DNS/TLS change, paid infrastructure or live notification channel was
performed; the service host
remains on the baseline deployment. See `docs/progress-checklist.md` and
`docs/open-source.md` for current state.

## 1. What was implemented (mapped to the specification)

| Handoff | Deliverable | PR / issue | Status |
| --- | --- | --- | --- |
| §2 | Live baseline verification, PR stack/issue inspection, read-only service-host preflight | #1/#17 | Done read-only |
| §4 | Deterministic read-only observation sizing report (JSON/Markdown) | PR #28 / #19 | Done |
| §5 | Provider adapters, immutable manifests, sorted-merge comparison, bounded metadata-only dry run | PR #29 / #20 | Done |
| §6 | Numbered migrations (v0/v1→v4), durable identities, revisions, head events, outbox, approvals, spec v1/v2 | PR #30 / #21 | Done |
| §7 | Role split, mode flags (outward off by default), curated provenance, durable discovery, admission decisions + week simulation, webhook/manual | PR #31 / #22 | Done (admission dry-run default) |
| §8 | Bounded worker I/O/isolation, lease generations, late-result audit, coverage taxonomy, retry classes, offline advisory/trust spec fields | PR #32 / #23 | Done offline; live OSV/trust gaps documented |
| §9 | Archive verification cache/quarantine/accounting, public disclosure projection, signed generation manifests, atomic origin/pointer, withdrawals | PR #33 / #24 | Rehearsal done; production identity open |
| §10 | v1 read model, prefix search shards, bounded history, incremental render, report/index UX | PR #34 / #25 | Done |
| §11 | Readiness/liveness components, alerts (disabled sink), metrics, immutable upgrades, role timers, backup/restore rehearsal, GC, cost model | PR #35 / #26 | Done offline; live deployment/channel open |
| §12 | Shadow reconciliation, go/no-go gates, rehearsal matrix, cutover/rollback runbook | PR #36 / #27 | Comparison/gates done; real shadow refresh open |
| §13 | Optional clients, watches, lineage, open-source readiness | #11 / open-source docs | Open-source readiness completed; optional clients/watches/lineage not started |
| §14–15 | Tests, benchmarks, documentation, persistent checklist | all PRs | See below |

Full item-by-item status: `docs/progress-checklist.md`. Design/runbooks:
`docs/observation.md`, `docs/manifests.md`, `docs/provenance.md`,
`docs/admission.md`, `docs/worker-isolation.md`, `docs/release-trust.md`,
`docs/read-api.md`, `docs/operations.md`, `docs/hosting-cost.md`,
`docs/release-gates.md`, `docs/measurements.md`.

## 2. Issues and pull requests

Focused issues created and claimed (assignee `javierbits`, labels
`enhancement`, `status: claimed`): **#19–#27**. Existing tracker/claimed issues
#1–#17 were respected and not reassigned. At snapshot time existing open PRs
#16 and #18 were not modified or merged; all stack PRs were later merged into
main after review.

Stacked PRs at snapshot time (later merged into main; table records the
original stack):

| PR | Branch | Base | Title |
| ---: | --- | --- | --- |
| #28 | `feat/observation-report` | `feat/hub-observation` | PR A: deterministic observation sizing report |
| #29 | `feat/manifest-comparison` | `feat/observation-report` | PR B: bounded provider manifests and artifact-level comparison |
| #30 | `feat/durable-provenance` | `feat/manifest-comparison` | PR C: durable identities, numbered migrations and provenance |
| #31 | `feat/admission-discovery` | `feat/durable-provenance` | PR D: scheduler roles, durable discovery and controlled admission |
| #32 | `feat/worker-isolation` | `feat/admission-discovery` | PR E: worker isolation, leases, coverage validation and gap resolution |
| #33 | `feat/signed-release` | `feat/worker-isolation` | PR F: signed history, disclosure and production trust boundary |
| #34 | `feat/read-api-site` | `feat/signed-release` | PR G: incremental read API, prefix search shards and report pages |
| #35 | `feat/operations` | `feat/read-api-site` | PR H: operating the service 24/7 |
| #36 | `feat/shadow-gates` | `feat/operations` | PR I: shadow comparison, go/no-go gates and cutover/rollback runbook |
| #46 | `feat/rehearsal-evidence` | `main` | Release evidence templates, bundle sealing and go/no-go CLI |
| #47 | `fix/upgrade-recovery` | `main` | Signed backup/upgrade recovery, rollback compensation and descriptor-bound release operations |
| #48 | `feat/curated-worker-integration` | `main` | Curated bootstrap, managed relay, strict worker spec and provider outcomes |
| #49 | `docs/post-review-status` | `main` | Record merged post-review PRs and 296-test main status |
| #50 | `fix/mobile-repo-header` | `main` | Keep repository header brand intact on narrow screens |
| #51 | `docs/rehearsal-status` | `main` | Record 100k benchmark, mobile smoke check and migration rehearsal |
| #52 | `fix/render-findings` | `main` | Project CLI findings and repair incremental render correctness |
| #53 | `fix/search-index-repair` | `main` | Repair missing or corrupt search index on no-op render |

CI repair commits were propagated to earlier PR branches (migration test uses
current schema version; publisher creates DB parent; backup reserve override
for low-space CI runners). The local private handoff copy
`docs/server-implementation-handoff.md` remains untracked and was not committed.

## 2.1 Post-review hardening pass (18 December 2026)

Independent review findings were addressed in local commits on the stacked
branches before this handback:

- **Public boundary:** new `Publisher` evidence objects store the allowlisted
  public derivative (including sanitized weight summary) rather than raw
  report bytes; historical `results/` bytes stay preserved and pages/read-model
  project them. New-evidence tests assert a harmless nonallowlisted field
  cannot appear anywhere under the output tree.
- **Provenance:** approvals require and bind exact attempt, repository, SHA,
  action, scope, coverage, raw/disclosure digests, specification, generation
  and release policy; visibility/head changes and withdrawals persist
  revocations; selection checks action, spec, head generation, visibility and
  complete ALLOW; release matching is exact; rollback requires a validated
  pointer envelope; archive cache reuse is disabled when verifier identity is
  unknown.
- **Discovery/admission:** checkpoint updates are conditional SQL with a
  persisted descending-order boundary; recent candidates require authoritative
  head resolution or fail closed; curated candidates come from authoritative
  reconciliation; repair obeys physical caps; curated reserve and deferred
  reconsideration are modeled in simulation and role admission.
- **Health/operations:** signed-generation readiness verifies manifest/bundle
  signature, authority and expiry (unverified never reports valid); discovery
  health reads checkpoints/curated reconciliation; scheduled health role writes
  heartbeat, metrics and alerts; observer completes only with successful
  coverage near planned end; migrations take a writer fence and use one
  transaction; deploy verifies git commit/clean tree and validates release IDs;
  backup restore requires signature/required databases/empty-backup rejection;
  upgrade waits for active units.
- **Read model honesty:** search summaries use view status precedence and
  incremental counts; blank queries do not fetch all shards; docs remove the
  unsupported O(1) claim and disclose prefix/bucket worst-case work and
  unmeasured browser memory.
- **Second Codex review findings:** admission role always carries the configured
  non-legacy spec into queue rows (claimable by workers); deferred candidates
  remain eligible for reconsideration after a hold clears; shadow comparison
  rejects missing directories/malformed reports and go/no-go requires all
  summary counters and non-empty inputs; role units and `run_role` hold a shared
  `writer.lock` so backup/upgrade exclusive locks fence active writers.
- **Third Codex review findings:** upgrade passes `--lock-held` to backup so
  maintenance does not deadlock on its own exclusive lock; shadow accepts
  publisher `public-assessment` evidence, treats missing tool inventory as a
  gap, checks unmatched candidate safety, requires positive matched reports and
  owner+explanation for resolutions; authoritative admission resolution records
  observation/advances provenance and revokes prior approvals; transient
  resolver failures defer candidates for retry; weight metadata only forwards
  allowlisted scalar keys; deploy rejects deleted tracked release files.
- **Fourth Codex review findings:** deploy collects `rb_service/providers/*.py`
  and matches tracked paths component-wise; upgrade sets
  `PYTHONDONTWRITEBYTECODE=1` so migration does not add pycache to a release;
  private/inaccessible resolutions call `set_visibility` (revoking approvals);
  delayed resolvers use an expected-generation fence; superseding attempts
  invalidate prior approvals and cannot be newly approved; shadow validates
  public-assessment `tool_states`/`public_allow_eligible`, checks safety on all
  candidate reports including duplicates, flags expired evidence and coverage
  regressions as discrepancies; weight metadata rejects JSON-string/list
  smuggling and only parses allowlisted `key=value` or scalar fields.
- **Fifth Codex review findings:** resolver fences cover new repositories and
  concurrent visibility changes (expected generation/visibility on both
  `record_observation` and `set_visibility`); `Publisher.sync` projects private
  visibility into withdrawn catalog state and approval refuses withdrawn rows;
  `select_assessment`/`valid_approval` reject superseded attempts across specs
  and changed active specs; worker `required_checks` omission is marked
  `required_missing` and public coverage includes `required_checks`/`spec`;
  shadow maps publisher assessment expiry (including numeric 0), compares
  missing checks as coverage deltas, detects public spec differences and
  strictly filters weight metadata values.
- **Sixth Codex review findings:** added expected-absent fencing for
  first-seen repositories and made `set_visibility` use an immediate write
  transaction; approval rechecks live public visibility/head and expiry;
  publisher sync clears visibility withdrawals on same-SHA public
  observations, preserves manual withdrawals, and refuses older-spec evidence
  when a newer attempt exists; selection/approval reject changed active specs
  and superseded attempts; `validate`, publisher coverage and public
  projections include required-check omissions; expiry 0/invalid fails closed
  in the read model; weight metadata values exclude paths/emails; signed
  withdrawal history is carried into later manifests.
- **Seventh Codex review findings:** expected-absent fences always apply and
  same-SHA public observations touch the change stream; visibility withdrawals
  use an explicit catalog flag so manual withdrawals (even visibility-looking
  reasons) survive; selection/approval require the active spec and use
  immediate write transactions; publisher tracks attempt ids (newer same-digest
  attempts clear selection), fences head generation across signing, retires
  renamed entries and excludes first-seen private repositories from public
  catalogs; expiry is evaluated at render/read time with one-time dirty
  marking; malformed required-check values fail closed; all weight summary
  fields reject paths/emails.
- **Eighth Codex review findings:** publisher joins repositories through
  aliases/provider identities so private aliases cannot leak; visibility
  changes bump head generation and touch canonical change rows so renames and
  A→B→A/private→public gaps invalidate catalog selections; same-digest
  reapproval upserts path/bundle/expiry/attempt id (only when changed);
  visibility-only observation fences work without a generation; null
  required_checks are malformed; Windows and `file=/...` weight paths are
  rejected; carried release objects are revalidated against current public
  head/generation and approvals so revoked repositories are dropped.
- **Ninth Codex review findings:** multi-step renames resolve the durable
  canonical key, alias all old keys, move the legacy row, and touch every
  changed key; legacy nullable `state_generation` rows with selected evidence
  are cleared on first sync; quoted/one-segment/Windows/`file=` weight paths are
  rejected; release publication validates report identity/action and refuses
  incomplete ALLOW, reuses a verified immutable bundle for identical bytes,
  revalidates all objects after `before_pointer` (rebuilding the manifest if
  carried objects were revoked), and withdrawals filter revoked carried
  objects.
- **Tenth Codex review findings:** no-change sync clears legacy selected rows
  with NULL generation/visibility; rename reversal clears system-renamed
  withdrawals when a canonical repository is public again (manual withdrawals
  remain); weight values reject protocol/UNC/bracketed/colon-prefixed paths;
  disclosure rejects conflicting report revision/action/outcome/safety identity
  before projection; release publication requires canonical repository identity,
  revalidates objects in a bounded loop after every manifest signing (including
  rebuilds/withdrawals), and reuses verified manifest bundles on identical
  retries.
- **Eleventh Codex review findings:** legacy selected rows are cleared at the
  end of any incremental sync; all weight scalar values reject `/` except
  numeric ratios, backslashes and `~`; disclosure checks `ref`,
  `resolved_revision`, `artifact_digest` and safety decision action/outcome
  consistency; release retry recovers a missing receipt/event when the pointer
  already advanced to the same parent/entries; withdrawn objects require an
  approval reviewed after withdrawal; carried objects/shards are validated
  against origin bytes/bundles/signatures, and withdrawal rebuilds search
  shards to remove withdrawn repos.
- **Twelfth Codex review findings:** post-CAS receipt recovery reconstructs the
  previous pointer digest from the parent manifest and recovers withdrawals as
  well; withdrawal freshness is bound to a persisted prepared/settled marker
  written before and after pointer CAS, with approvals revoked and assessments
  invalidated only after CAS; safety decision subject digest, missing checks
  and risk must agree with the outer decision; shard filtering removes private
  repositories entirely and withdrawn `(repo, sha)` refs without suppressing a
  newer valid SHA; weight schemes such as `file:`/`path:` are rejected.
- **Fourteenth Codex review findings:** release receipt recovery refuses to
  claim withdrawal manifests; withdrawal events are emitted only after the
  receipt; failed withdrawal CAS restores the prior marker; unresolved markers
  block carry-forward regardless of fresh approval; private shard reads are
  followed by state revalidation; safety missing/required coverage is validated
  as identifiers and merged; drive-letter/loader path schemes are rejected.
- **Fifteenth Codex review findings:** withdrawals without a settled marker
  cannot be republished; a losing withdrawal CAS preserves a concurrent
  winner's marker; withdrawal receipt recovery walks later generations and
  emits the missing receipt/event once; malformed decision coverage types are
  rejected; meta required-check identifiers are validated before projection.
- **Sixteenth Codex review findings:** entry freshness binds the marker to the
  latest withdrawal manifest digest in lineage; marker writes/restores use an
  atomic compare-and-set so a losing CAS preserves concurrent winner state;
  older withdrawal receipt recovery never overwrites a newer marker; null
  safety coverage fields are rejected; tool identifiers are validated before
  projection; ordinary release receipt recovery is documented as immediate
  retry only, while withdrawal recovery walks the available ancestor lineage
  with cycle protection.
- **Seventeenth Codex review findings:** marker compare-and-set uses atomic
  conditional SQL; successful withdrawal settlement checks marker ownership
  before revoking/settling and uses conditional settlement; recovery revokes
  before settling markers; withdrawal lineage walks are not capped at 128 and
  require a real marker digest; tool names matching secret patterns are
  rejected; ordinary release receipt recovery tolerates carried objects revoked
  after publication.
- **Eighteenth Codex review findings:** withdrawal preparation takes a marker
  lock; completion atomically revokes approvals, invalidates SHA-scoped
  assessments and settles the marker inside a write-locked transaction so
  competing or stale writers cannot skip or over-revoke; carried objects must
  match the latest withdrawal manifest digest in lineage; ordinary receipt
  recovery verifies unchanged carried objects against the previous manifest;
  recovery captures the pointer digest from the loaded pointer bytes; GitHub
  fine-grained PAT-shaped tool names are rejected.
- **Nineteenth Codex review findings:** `LocalOrigin` pointer CAS is serialized
  with an exclusive file lock; pre-CAS pointer exceptions restore the prepared
  marker; carried-object validation fails closed on incomplete withdrawal
  lineage and skips lineage walks when no withdrawal record exists; ordinary
  receipt recovery compares approval bindings (`head_generation`, `spec_hash`,
  `release_policy`) and fails closed when the parent manifest is unavailable.
- **Twentieth Codex review findings:** ordinary recovery also checks submitted
  entries' approval bindings against the published object; withdrawal catches
  post-CAS pointer exceptions by verifying the installed pointer digest before
  deciding whether to restore the marker; `LocalOrigin` unlock/close errors do
  not turn a completed pointer replacement into an ambiguous failure; CI
  documentation now reports that the latest hardening commit has no reported
  GitHub check runs yet.
- **Twenty-first Codex review findings:** manifest rebuilds track the last
  signed object/shard snapshot so late visibility changes during shard reads
  cannot leave a stale private manifest selected; recovery validates submitted
  entries against approvals and normalizes `head_generation`; pre-CAS pointer
  errors restore the prepared marker even when a follow-up pointer read fails.
- **Twenty-second Codex review findings:** signed objects record `attempt_id`
  and recovery requires the exact attempt; post-CAS pointer read failures are
  retried briefly before deciding marker restoration; submitted entries are
  revalidated after late shard reads so superseding approvals reject
  publication; release-trust documentation reflects exact attempt identity and
  fail-closed recovery requirements.
- **Twenty-third Codex review findings:** carried objects validate their
  `attempt_id`; post-CAS pointer detection falls back to `origin.get` and the
  local pointer file before marker restoration; object origin verification runs
  before final approval validation so late origin reads cannot supersede an
  approval after the last check.
- **Twenty-fourth Codex review findings:** an indeterminate CAS outcome marks
  and preserves the prepared withdrawal marker for recovery; retries complete
  the installed withdrawal or may replace a marker explicitly flagged
  `cas_indeterminate`; carried objects require an `attempt_id`; final
  verification completes all origin reads before validating approvals across
  every submitted and carried object.
- **Twenty-fifth Codex review findings:** post-CAS exceptions that observe a
  later unrelated generation preserve the prepared marker for recovery instead
  of restoring the previous marker; transient origin failures for submitted
  objects abort publication; carried object `attempt_id` must be an exact
  integer.
- **Twenty-sixth Codex review findings:** submitted objects cannot be dropped
  by earlier origin/state filters and abort publication on verification
  failure; submitted `attempt_id` must be an exact integer in both fresh and
  recovery paths, and `valid_approval` rejects non-integer attempt IDs.
- **Twenty-seventh Codex review findings:** final state verification aborts
  when a submitted object becomes invalid during late reads; submitted
  `head_generation` must normalize to a non-negative integer (integer strings
  accepted, fractional values rejected) in fresh and recovery paths.
- **Twenty-eighth Codex review findings:** `record_approval` and
  `attempt_bindings` require exact positive integer attempt IDs and exact
  non-negative integer head generations instead of truncating fractions.
- **Twenty-ninth Codex review findings:** `select_assessment` rejects
  fractional or non-integer attempt IDs and head generations without persisting
  selected evidence.
- **Final review hardening (18 December 2026):** public finding projection
  redacts generic credential assignments (quoted, prefixed, structured JSON,
  authorization headers and numeric values), email addresses and absolute,
  colon-prefixed and spaced Windows/file URI paths; search-index validation
  checks document shape, shard digests, entry field types, prefix membership,
  nested counts, exact shard sets and authoritative catalog coverage before
  incremental rebuilds, repairs corrupt unaffected shards and omits assessment
  fields from stale search entries; search status/freshness/availability fields
  are type-checked before membership, malformed rehashed shards and empty
  indexes rebuild on no-op renders, and regression coverage exercises list and
  object values for all three fields; previously projected public evidence is
  digest-checked before rendering and before constructing public views, unsafe
  or tampered evidence is quarantined out of the public tree with
  digest-preserving private copies and conflict preservation, incremental
  renders publish pending status immediately, rendered snapshots retain their
  generation so concurrent observations stay dirty, and renderer invalidation
  rewrites pages; Windows/UNC path redaction covers spaced terminal components
  and filename punctuation; direct and bound switch/rollback always pin an
  internal directory descriptor through activation; upgrade tolerates
  not-loaded systemd units, pins and revalidates the verified release
  directory, binds switch and rollback (including compensation) to both
  directory identity and expected manifest bytes, rejects symlinked runtime
  destinations, copies atomically, waits for compensation eligibility and
  quiescence before removing created files, and restores empty curated markers
  with original full mode (including special bits), ownership and
  access/modification timestamps; install resolves its repository root and
  rejects
  symlinked runtime directories; mobile smoke rejects option-like targets and
  supports disabling the Chromium sandbox.

## 3. Test results and CI status

The following counts describe the original handoff. On 18 December, both
offline jobs passed on the heads of #28–#35. On #36, head `bbfde6c` had
zero checks and zero runs because the base CI repairs conflicted in
`ops/backup.py`. The workflow listens to pull requests and pushes to main
only. Syncing #35 into the topic branch at `e6067e6` preserved the exact
tree, cleared the conflict and passed both jobs in [run 50250814766](https://github.com/javierbits/repobeagle-service/actions/runs/50250814766).
Historically, each subsequent head was checked with `gh pr checks` before
integration.

### Stack review and integration decision

After the gate and parent verification fixes, `cb96165` passed 273 tests
locally on each interpreter with cosign v3.1.3. The counts below are
cumulative test methods in each branch, including 25 from #18.

| PR | Tests | Review focus and remaining boundary |
| --- | ---: | --- |
| #28 | 35 | Read-only observation, fixed time, gaps and incomplete samples. A metadata sample cannot establish shadow equivalence. |
| #29 | 62 | Provider budgets, revision pinning and incomplete-tree comparisons. Git LFS pointers remain unresolved. |
| #30 | 77 | Migration backup, failure rollback and identity history. Rehearse on a copy of the real database before deployment. |
| #31 | 104 | Checkpoint recovery and admission caps. The measured simulation does not establish backlog recovery. |
| #32 | 117 | Lease loss, bounded worker output and incomplete coverage. Keep pilot OSV and trust gaps visible. |
| #33 | 127 | Disclosure, generation verification, pointer failures and withdrawals. Signing remains rehearsal-only. |
| #34 | 135 | Incremental rebuilds and link checks. Prefix cost was later measured at 100k; the narrow repository page was verified at 375px after #50. |
| #35 | 146 | Role locks, backup integrity and alerts. Check the stock unit and rollback limitations in [operations](operations.md). |
| #36 | 273 | Cross-stack hardening, shadow coverage and explicit evidence gates. See [release gates](release-gates.md) for the blocked production decision. |

Integrate only after owner review. The dependency path is main → #16 →
#18 → #28 through #36. Preserve ancestry, verify each next base after
integration and rerun checks on changed heads. For #32–#35 the separate
base-side migration assertion repairs produced identical trees to the
respective heads in local `git merge-tree --write-tree` checks. Keep
intermediate heads undeployed because #36 contains fixes across the stack.

### Original offline snapshot

- Local full suite after final edits: **315 tests passed on Python 3.11
  and 3.12** after PRs #46–#53 (original stack snapshot: 272 tests;
  `python3.11 -m unittest discover -s tests`,
  `python3.12 -m unittest discover -s tests`). Shell syntax and compileall
  also passed. Baseline
  was 25 tests.
- Shell syntax: `for f in ops/*.sh; do bash -n "$f"; done` passed.
- CI runs are offline fixture-only; internet-dependent provider checks remain
  canary-style (live metadata dry run was executed manually, not in CI).
- Test highlights: observation report fixtures; provider origin/budget/cache
  and metadata-only HTTP fixture; manifest path/immutability/pagination;
  comparison classification matrix; migration legacy/v1/failure rollback;
  A→B→A, delayed poll, late lease result, bounded repair; discovery disorder/
  future/429/expired cursor/concurrency; curated review/reinstate/next_due;
  admission caps/fairness/simulation; worker output cap/timeout/operator
  labels/tool states; archive quarantine/resume; disclosure secret redaction;
  signed manifest tamper/identity/expiry/rollback/recovery/withdrawal/interrupted
  upload/failed pointer/changed head; read-model precedence/no-op/single-change/
  prefix split/HTML escaping/CSP/link crawl; health components/observer
  completion/alerts/metrics/deploy/backup/restore/GC/cost; shadow
  reconciliation/gates/failed signing; hardening tests for public projection,
  exact approval bindings/revocation, selection guards, discovery ordering
  boundary, observation completion, verifier cache identity, backup policy,
  git provenance, scheduled health role, migration writer lock, incremental
  search counts/status and authoritative admission.

## 4. Performance and resource measurements

See `docs/measurements.md`. Summary:

- Observation report on a service-host copy: 37 passes, 6,296 rows, 2,018 first
  sightings, 2,210 observed SHA transitions, 841 created in window, 0 failures/
  gaps, staleness 391 s; ~1.4 s runtime.
- Live metadata-only manifest dry run: 4 public repos, 160,960 bytes fetched,
  9.25 s / 8.13 s, 0 jobs enqueued; 424 files listed for the GitHub repo
  without downloading listed bytes.
- Admission simulation (synthetic 126k-event week at 750/h, re-measured after
  deferred reconsideration/coalescing/curated-slot modeling): 6/h admits
  1,517 (154 curated), peak backlog 510, p50 wait 185,821 s, 39.4 s wall;
  24/h admits 4,232 (402 curated), peak 209, p50 314 s, p95 97,796 s, 44.4 s
  wall; hot publisher capped; no catch-up at this arrival rate. Provider
  request budgets/cooldowns are approximated, not full API simulation.
- Render benchmark (re-measured after PR #52 removed the per-repository
  `_as_of()` scan and stale history/immutable rewrites): 1k repos full 9.615 s
  / 5,301 files (11.8 MB), 3,000 rows examined; 10k full 93.431 s / 50,324
  files (109.4 MB); 100k full 1,094.67 s / 500,504 files (1.01 GiB), 300,000
  rows examined (previous 100k: 2,878.58 s; 2.6× faster); no-op writes 0 files
  and a small constant number of SQL statements (3 in these runs); single
  change writes 11 files and reads 1 raw report in 0.049 s (1k, 25 SQL, 9 rows
  examined, 932 MiB peak RSS) / 0.076 s (10k, 54 SQL, 38 rows examined,
  932 MiB peak RSS) / 0.195 s (100k, 357 SQL, 341 rows examined, 911 MiB peak
  RSS). A change still loads the affected legacy bucket and search prefix
  (worst-case prefix distributions grow with catalog size; no O(1) claim).
  Final review hardening added shard-content validation to each render; no-op
  was re-measured at 1k (0.003 s) and 10k (0.0249 s), while the 100k row above
  predates that validation and was not re-run.

## 5. What is actually deployed and running

- **Service host (snapshot):** unchanged; the existing local pilot, observer
  experiment and health endpoint remained active, with the seven-day observer
  untouched. Detailed live counters, unit names, storage figures and deployment
  timestamps are intentionally omitted from this public snapshot and belong in
  private operator records.
- The only service-host write was a temporary module copy used to run the
  read-only observation report, removed immediately after. No app, unit, DB,
  spec, timer or observer file was changed.
- **Local/GitHub (snapshot):** nine stacked branches were pushed and nine PRs
  were open; see §3 for the subsequent CI diagnosis. They were later merged
  into main after review. No production deployment was performed.

## 6. Remaining limitations and security risks

- Pilot OSV and GitHub trust tools still return `ok:false` without explicit
  reason/version; all three pilot attempts are partial (`complete=0`,
  `tools_ok=0`). Resolution needs offline dated OSV snapshot / provider-bound
  trust and alignment of the CLI tool-state vocabulary (`completed`,
  `unavailable`, `timed_out`, `failed`, `skipped`, `partial`) with the service
  taxonomy; do not waive or relabel to turn green.
- No production signing identity, trust root, rotation/dual-read or
  transparency-log policy approved. Local cosign keys are rehearsal only.
- No real shadow run across a scheduled legacy refresh; no cutover approval.
- Public origin is `LocalOrigin` only; production object-store/CDN adapter,
  cache headers and TLS/domain verification are not implemented/confirmed.
- Backup encryption, off-host destination, RPO/RTO, retention/legal-hold and
  deletion policies are not approved; backup inventory signing is HMAC-only
  (restore now requires a signature by default; unsigned rehearsal requires
  an explicit opt-out).
- Alerts delivery is disabled by default; no live channel/incident contact.
- Broad auto-enqueue remains off; admission is dry-run by default. Canary
  expansion and freshness target need approval.
- Render benchmark 100k completed (full render 2,878.58 s, single change
  0.26 s); worst-case prefix/bucket rebuild and browser memory remain
  unmeasured. Repository page 375×800 headless Chromium screenshot verified
  after header wrap fix (#50); `ops/smoke_mobile.sh` reproduces it (index
  screenshots require HTTP, not `file://`).
- GitHub LFS pointers remain git-object references (not resolved to SHA-256);
  ModelScope visibility assumes observed `Visibility == 5` enum; unsupported
  values are held unknown. These are documented manifest limitations.
- Observation report showed expected 36 vs actual 37 passes on the live sample
  (timer/manual start extra pass); the report surfaces the difference rather
  than hiding it.
- Optional §13 work (clients/watches/lineage) is not started; open-source
  readiness is completed in `docs/open-source.md`; CLI coordination issues
  #201–#207 and #212 remain in the CLI repository.
- A few operator scripts (`ops/backup.py`, `ops/restore.py`, `ops/gc.py`,
  `ops/bench_*.py`) are invoked as Python modules with the checkout on
  `PYTHONPATH`; runbook commands reflect that.

## 7. Decisions requiring owner approval

1. (Completed) Review/merge stacked PRs #28–#36 and follow-up docs work; merged
   into main.
2. Production signing identity: release-only OIDC workflow vs dedicated managed
   key; rotation/revocation and a separate CLI dual-read release.
   CLI #206 covers historical verification tests only.
3. Shadow run window against a complete legacy refresh; cutover window and
   public domain/TLS confirmation (`repobeagle.com` vs current host).
4. Hosting/CDN provider, budget, quotas and cost stops.
5. Backup destination/encryption, RPO/RTO, retention, deletion and legal hold.
6. Live alert channel and incident contact.
7. Admission enablement/canary cohort (3/10/50/measured) and freshness target.
8. OSV offline advisory snapshot provenance/expiry and trust broker privacy
   review; CLI rule regression corpus/severity changes.
9. (Completed) Repository visibility/license/open-source release (#11).

## 8. Exact next steps

1. (Completed) Review PRs #28–#36 and the hardening commits; the offline suite
   runs on Python 3.11/3.12 and they are merged on main.
2. (Completed 18 December) Rehearsed migration on a read-only copy of the
   service-host state DB using `python3 -m rb_service.migrate COPY --apply`;
   schema 1→4 preserved `repos=3`, `scans=3`, `queue=0`; the pre-migration
   backup restored to schema 1 with the same counts.
3. Approve signing identity; release CLI dual-read verifier support; run
   controlled sign/verify/withdrawal/tamper tests with the approved identity.
4. Schedule one complete legacy refresh in isolated shadow staging covering all
   three curated sources; capture baseline/post/candidate; run
   `python3 -m rb_service.shadow`; resolve every discrepancy with a named owner
   and fill the go/no-go evidence keys, including `matched_provider_counts`.
5. Deliver CLI changes: tool-state vocabulary alignment/versions, offline OSV
   snapshot, provider-bound trust, #207 regression corpus; rerun a controlled
   sample for GitHub/Hugging Face/ModelScope with `download`/`load`/`open`.
6. Approve backup/alert/hosting decisions; configure encrypted off-host backup,
   weekly restore rehearsal and a private alert sink.
7. (Completed 18 December) Ran the 100k render fixture and added
   `ops/smoke_mobile.sh`; fixed the 375px repository header wrap and inspected
   the clean 375×800 screenshot.
8. Enable discovery/admission dry-run/health timers on a staging release via
   `ops/upgrade.sh`; keep scan/publish outward flags off until approved.
9. After all gates pass and approval is recorded, execute the cutover sequence
   in `docs/release-gates.md` with the legacy writer fenced and rollback ready.

## 9. Reviewer guide

- Start with `docs/progress-checklist.md`, then each PR diff in order.
- Verify claims with the listed commands/tests in `docs/measurements.md` and
  the runbooks; every design tradeoff/limitation is called out in the module
  docs and above.
- For the live baseline, use read-only SSH preflight commands from §2 of the
  original handoff; do not paste credentials or raw logs.
- Reproduce the observation report with `--db` on a read-only copy and a fixed
  `--now`; reproduce manifest dry run with `rb_service.compare --candidates`.
- Check that no secrets/keys/production credentials were committed; local
  cosign keys were generated only in temporary test directories.
