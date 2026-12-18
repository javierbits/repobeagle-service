# Scheduler roles, discovery and controlled admission (PR D)

## Roles and modes

`python3 -m rb_service.roles <discovery|admission|worker|staging|health> --root DIR [--mode-file FILE]`
runs independent one-shot roles. `pilot.cycle` remains available for the
existing pilot until the replacement passes a shadow run.

Mode flags default to **every outward action off**:

| Flag | Default | Effect |
| --- | --- | --- |
| `observe_only` | `true` | Forces all outward flags off; discovery/health remain active |
| `admission_dry_run` | `true` | Admission evaluates and reports decisions without persisting or enqueueing |
| `admission_enabled` | `false` | Enables durable admission decisions and unique enqueue |
| `scan_enabled` | `false` | Enables the worker role |
| `publish_enabled` | `false` | Enables the staging/publisher role |
| `webhook_enabled` | `false` | Reserved for a future webhook receiver role |
| `notify_enabled` | `false` | Reserved for future notifications |

Unknown flags or non-boolean values are rejected. Effective mode digests can be
logged without secrets. `State` schema version 4 adds `admission_decisions`,
`curated_sources`, `curated_members`, `discovery_checkpoints`,
`discovery_candidates`, `manual_requests` and `webhook_inbox`.

## Curated sources

`python3 -m rb_service.curated import FOLDER --db DB --commit SHA` parses the
three `index-*.txt` lists from an approved commit, records per-file SHA-256
provenance, normalizes canonical keys, deduplicates, and diffs membership
before activation (`diff` subcommand). Added entries become active; removed
entries enter `review_removed` (never deleted automatically); re-added entries
are reinstated. `next_due` is stored per repository so reordering or adding
sources cannot skip a repository. `reconcile` observes due members round-robin
and never enqueues scans; admission is a separate role.

## Recent-model discovery

`rb_service.discovery.run_sweep` emits candidates into
`discovery_candidates`, never jobs.

- Per-provider/per-stream checkpoint: cursor, complete watermark, sweep ID,
  local sweep start, status, reason and persisted descending-order boundary
  (`last_modified`), so a restart cannot accept a newer row on a later page.
- Page writes (candidates + checkpoint) are one conditional SQL transaction
  comparing the expected cursor and sweep ID; two schedulers cannot advance
  the same cursor (`conflict`).
- A sweep stops when older than the previous complete watermark minus overlap
  on a verified descending stream, or when the stream is exhausted. The new
  complete watermark is the **local sweep start**, never a provider timestamp.
- Future timestamps are recorded as diagnostics and cannot advance the
  checkpoint. Missing timestamps, disorder, page caps, timeouts and provider
  errors leave the sweep incomplete without advancing the watermark.
- A 429/5xx/timeout preserves the cursor for resume. An expired/invalid cursor
  resets to the last complete checkpoint (`cursor_reset`) and replays
  idempotently.
- Candidate identity deduplicates replay of an identical page by sweep ID,
  cursor digest and row identity, plus a per-sweep natural unique index so a
  transition A→B→A across sweeps is counted again.

## Admission algorithm

`rb_service.admission.decide` is deterministic. Inputs: event, current view
(pending jobs/bytes, per-provider/publisher counts, active work, valid
evidence, partial attempts, cooldowns, provider budget, storage hold), config
and time.

1. Deleted/private/unknown visibility → `hold` (`unavailable_or_private`).
2. Missing SHA/spec/action → `hold`; non-authoritative recent listing → `hold`
   (`authoritative_head_required`).
3. Future eligibility → `defer` with due time.
4. Exact valid current evidence → `reuse` (`valid_current_evidence`).
5. Same work already active → `merge` (`same_work_active`).
6. Incomplete attempt exists → `repair` under bounded repair policy
   (`max_repair_attempts`, priority ≥ 70) or `defer`
   (`partial_repair_exhausted`); repair still obeys physical/circuit caps.
7. Storage hold, provider cooldown or exhausted provider budget → `defer` with
   due time.
8. Normal caps: `max_queue_jobs`, `max_queue_bytes`, `max_per_publisher`
   burst cap, per-provider fair share (`max_provider_share`), and a curated
   reserve so untracked backfill cannot consume all queue slots
   (`untracked_backfill_cap`).
9. High-priority work (`≥ reserve_priority`, e.g. watched regressions or
   previously trusted code changes) may use reserved slots/bytes above normal
   caps, but not the hard cap.
10. Otherwise `enqueue` uniquely and persist the decision + outbox event in one
    transaction (`State.apply_admission`). Deferred decisions are reconsidered
    when due and update the same decision row; an earlier defer that becomes
    enqueue inserts the queue row exactly once.

Recent discovery candidates are not treated as authoritative heads: the
admission role resolves the provider head (or fails closed with a hold) before
enqueueing. Curated candidates come from authoritative reconciliation. The
admission role carries the configured state/spec digest (including non-legacy
specs) into every queue row so workers using the same spec can claim it.
Deferred candidates are persisted as `deferred` with `deferred_until` and are
reconsidered after a hold/cap clears rather than being consumed.

Priority bands: incident / previously trusted code change 100; watched or
high-impact 80; ordinary curated 50; untracked discovery/backfill 10. Bounded
aging adds up to +30. Popularity adds at most +5 urgency and **never** grants
trust (`trust_granted: false`). A changed head or spec sets
`assessment_pending: true`.

## Measured simulation (17 December 2026)

`python3 -m ops.bench_admission` generates a deterministic one-week stream of
126,000 events (750/hour, the handoff upper estimate from the observation
sample) with 25% from one hot publisher, 10% curated, 2% watched, and a
weight/code/metadata/docs mix. This is a synthetic replay, not the recorded
Hub event stream (the observer only stores latest SHAs).

| Capacity | Admitted | Curated admitted | Deferred total | Deferred reasons (top) | Peak backlog | p50 wait | p95 wait | Starved >1h | Download GB | Wall |
| ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 6/h | 1,517 | 154 | 123,862 | untracked cap 92,666; fair share 14,243; queue cap 10,160; burst 5,558 | 510 | 185,821 s | 863,869 s | 1,503 | 24.7 | 39.4 s |
| 24/h | 4,232 | 402 | 121,160 | fair share 90,454; burst 30,706 | 209 | 314 s | 97,796 s | 1,525 | 74.7 | 44.4 s |

Re-measured 18 December after deferred reconsideration, active-work
coalescing, repair and curated-slot modeling; wall time increased because
deferred events are reconsidered during the week. Earlier runs at 12/h and
60/h admitted 2,524 and 10,279 events respectively with peak backlogs 510 and
204 under the older model. The hot publisher cannot monopolize the queue
(25% of arrivals are capped by `publisher_burst_cap`), while watched
regressions use reserved capacity. At 750 arrivals/hour and 6–60 jobs/hour
capacity, no catch-up projection exists because spare throughput is negative.
This confirms that broad auto-enqueue must remain off; a small curated cohort
is the only safe initial scope.

## Manual requests and advisories

`python3 -m rb_service.manual --db DB request --request-id ID --reason TEXT --repo REPO [--action A]`
records operator, reason and request id durably and idempotently.
`policy-change --old-spec S1 --new-spec S2 --reason TEXT` marks dependent
`current_assessments` stale (preserving chosen evidence), records an outbox
event, and enqueues only missing complete work under the new spec. Re-running
does not duplicate queue rows.

## Webhook intake adapter (not exposed)

`rb_service.webhook.WebhookReceiver` verifies HMAC-SHA256 over the raw bytes
before JSON parsing, supports secret rotation, bounds body size, accepts known
event types only, deduplicates by delivery ID or payload digest, and writes a
durable inbox row before returning success. Payload fields are hints only;
supplied URLs, SHAs, hosts, signatures and commands are never trusted and
nothing is enqueued. The service host must not be exposed to receive webhooks.

## Rollback

Turn off `admission_enabled`, `scan_enabled` or `publish_enabled` in the mode
file independently; leave discovery read-only. Never reset a discovery cursor
to hide backlog. Schema v4 is additive; restore the pre-migration backup to
roll back.
