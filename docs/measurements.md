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
| 1,000 | 7.63 s | 5,301 (11.6 MB) | 0 | 0.0002 s / 0 / 2 | 0.039 s | 11 files (82 KB) / 1 / 32 / 9 rows | 793 MB |
| 10,000 | 145.51 s | 50,324 (108.5 MB) | 0 | 0.0005 s / 0 / 2 | 0.098 s | 11 files (110 KB) / 1 / 90 | 784 MB |

Both rows were re-measured 18 December after incremental search counts and
the public-report projection (the 10k run predates only the rows-examined
counter). Full render 1k examined 3,000 rows; single change examined 9 rows
(dirty row + affected legacy bucket + affected prefix old/new). 100k was not
executed (projected linear full-render cost and ~1.1 GB generated output); the
fixture script supports it. A no-op pass writes zero files. A single change
writes 11 files and reads only 1 raw report, but it still examines every row in
the affected legacy bucket and search prefix: worst-case prefix/bucket
distributions are not bounded independent of catalog size, so no O(1) claim is
made.

## Test suite

- Baseline (handoff snapshot): 25 tests passing on Python 3.11 and 3.12.
- Original handoff after PRs A–I plus hardening: 272 tests passing on Python 3.11 and
  3.12 locally; current main after PRs #46–#48: 296 tests passing on both
  interpreters (`python3.11 -m unittest discover -s tests`,
  `python3.12 -m unittest discover -s tests`).
- Use `gh pr checks NUMBER` or `gh run list --branch main` for current CI results.
