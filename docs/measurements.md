# Measured results (17–18 December 2026)

All numbers are measured on the local workstation or on the service host read-only
where noted. They describe the tested fixtures/samples only, not promises.

## Observation sizing report (PR A)

Run against a read-only copy of the service-host observer DB at
2026-12-17T23:27:14Z (`python3 -m rb_service.observation_report`):

- Collection: started 2026-12-17T17:35:02Z, planned end
  2026-12-24T17:35:02Z, watermark 2026-12-17T23:20:43Z, elapsed covered
  21,132 s, status `in_progress`.
- Passes: expected 36, actual 37, 0 failures/rate limits, 0 gaps, 0 empty hours,
  source staleness 391 s.
- Totals: 37 pages, 6,296 rows seen, 2,018 first sightings, 2,210 observed SHA
  transitions, 402 skipped, 20 future rows.
- Model counts: 2,018 models in store; 841 created in window; 2,018 first
  observed in window.
- Complete-hour medians (5 complete hours): 6 passes/hour, 1,051 rows/hour,
  301 first sightings/hour, 379 observed SHA transitions/hour, 63 skipped/hour.
- Report command runtime ~1.4 s including SSH transfer.

## Manifest comparison dry run (PR B)

Four public repositories, isolated sidecar DB, metadata endpoints only, zero
scan jobs enqueued:

| Repository | Items | Listed bytes | Fetched metadata bytes | First pass | Second pass |
| --- | ---: | ---: | ---: | --- | --- |
| `hf-internal-testing/tiny-random-bert` | 10 | 28,183,891 | 1,950 | baseline | content_equivalent |
| `Qwen/Qwen3-0.6B-GGUF` | 5 | 639,466,546 | 929 | baseline | content_equivalent |
| `javierbits@github.com/repobeagle` | 424 | 12,270,590 | 123,576 | baseline | content_equivalent |
| `Qwen@modelscope.cn/Qwen3-0.6B-GGUF` | 6 | 639,466,919 | 34,505 | baseline | content_equivalent |

First pass 9.25 s, second pass 8.13 s, 160,960 bytes total, 0 errors. Listed
bytes are never downloaded.

## Admission week simulation (PR D)

`python3 -m ops.bench_admission`: deterministic 126,000-event synthetic week
(750 arrivals/hour upper estimate; 25% from one hot publisher; 10% curated;
2% watched; weight/code/metadata/docs mix). Synthetic replay, not the recorded
Hub event stream.

| Capacity | Admitted | Curated admitted | Deferred | Peak backlog | p50 wait | p95 wait | Starved >1h | Download GB | Wall |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 6/h | 1,517 | 154 | 123,862 | 510 | 185,821 s | 863,869 s | 1,503 | 24.7 | 39.4 s |
| 24/h | 4,232 | 402 | 121,160 | 209 | 314 s | 97,796 s | 1,525 | 74.7 | 44.4 s |

Re-measured 18 December after deferred reconsideration, active-work
coalescing, repair and curated-slot modeling. Deferred reasons at 6/h:
untracked backfill cap 92,666; provider fair share 14,243; queue job cap
10,160; publisher burst cap 5,558; hard queue cap 1,235. At 24/h: provider
fair share 90,454; publisher burst cap 30,706. No catch-up projection is
possible at this arrival rate and capacity. Hot publisher is capped; watched
regressions use reserved capacity. The wall time rose because deferred events
are reconsidered during the week; provider request budgets/cooldowns are
approximated by event fields, not full provider API simulation.

## Render benchmark (PR G)

`python3 -m ops.bench_render`: synthetic catalogs, one hot repository with
2,000 history entries, one raw report available for the hot repo.

| Size | Full render | Files (full) | No-op return | No-op time / writes / SQL | Single change | Single-change writes / raw reads / SQL | Peak RSS |
| ---: | ---: | ---: | ---: | --- | ---: | --- | ---: |
| 1,000 | 9.615 s | 5,301 (11.8 MB) | 0 | 0.0003 s / 0 / 3 | 0.049 s | 11 files (80 KiB) / 1 / 25 / 9 rows | 932 MiB |
| 10,000 | 93.431 s | 50,324 (109.4 MB) | 0 | 0.0026 s / 0 / 3 | 0.076 s | 11 files (109 KiB) / 1 / 54 / 38 rows | 932 MiB |
| 100,000 | 1,094.67 s | 500,504 (1.01 GiB) | 0 | 0.024 s / 0 / 3 | 0.195 s | 11 files (398 KiB) / 1 / 357 / 341 rows | 911 MiB |

Final review hardening added shard-content validation to each render. No-op was
re-measured after that change at 1,000 repositories (0.003 s, 0 writes, 3 SQL)
and 10,000 repositories (0.0249 s, 0 writes, 3 SQL); the 100,000 row above
predates this validation and was not re-run.

These rows were re-measured 18 December after PR #52 removed the per-repository
`_as_of()` scan and invalidated stale history/immutable rewrites. The previous
100k run took 2,878.58 s; the current 100k fixture (`ops/bench_render.py
--sizes 100000`) completed in 1,094.67 s (2.6× faster) with 500,504 files
(1,087,849,377 bytes), no-op 0.024 s / 0 writes / 3 SQL, single change 0.195 s /
11 files written (407,526 bytes) / 9 files read including 1 raw report / 357 SQL
/ 341 rows examined, and peak RSS 911 MiB. Full render 1k examined 3,000 rows;
single change examined 9 rows (dirty row + affected legacy bucket + affected
prefix old/new). A no-op pass writes zero files and executes a small constant
number of SQL statements (3 in these runs). A single change writes 11 files and
reads only 1 raw report, but it still examines every row in the affected legacy
bucket and search prefix: worst-case prefix/bucket distributions are not
bounded independent of catalog size, so no O(1) claim is made.

## Migration rehearsal on a service-host copy

18 December 2026: a read-only SQLite backup of the Faraday service-host state
database was copied locally and rehearsed without modifying the host DB.
`python3 -m rb_service.migrate COPY --apply` upgraded schema 1 → 4 while
preserving `repos=3`, `scans=3`, `queue=0`; the pre-migration backup restored
to schema 1 with the same counts.

## Test suite

- Baseline (handoff snapshot): 25 tests passing on Python 3.11 and 3.12.
- Original handoff after PRs A–I plus hardening: 272 tests passing on Python 3.11 and
  3.12 locally; current branch after PRs #46–#53 and final review hardening: 314 tests passing on both
  interpreters (`python3.11 -m unittest discover -s tests`,
  `python3.12 -m unittest discover -s tests`).
- Use `gh pr checks NUMBER` or `gh run list --branch main` for current CI results.
