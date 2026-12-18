# Measured results (17–18 December 2026)

All numbers are measured on the local workstation or on Faraday read-only
where noted. They describe the tested fixtures/samples only, not promises.

## Observation sizing report (PR A)

Run against a read-only copy of the Faraday observer DB at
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
| 6/h | 1,517 | 149 | 124,483 | 510 | 185,707 s | 863,869 s | 1,503 | 25.2 | 6.2 s |
| 24/h | 4,232 | 412 | 121,768 | 209 | 313 s | 96,376 s | 1,518 | 73.5 | 6.5 s |

Deferred reasons at 6/h: queue job cap 101,813; provider fair share 15,383;
publisher burst cap 6,045; hard queue cap 1,242. At 24/h: provider fair share
91,393; publisher burst cap 30,375. No catch-up projection is possible at this
arrival rate and capacity. Hot publisher is capped; watched regressions use
reserved capacity.

## Render benchmark (PR G)

`python3 -m ops.bench_render`: synthetic catalogs, one hot repository with
2,000 history entries, one raw report available for the hot repo.

| Size | Full render | Files (full) | No-op return | No-op time / writes / SQL | Single change | Single-change writes / raw reads / SQL | Peak RSS |
| ---: | ---: | ---: | ---: | --- | ---: | --- | ---: |
| 1,000 | 6.79 s | 5,300 (11.5 MB) | 0 | 0.0001 s / 0 / 2 | 0.029 s | 11 files (81 KB) / 1 / 43 | 479 MB |
| 10,000 | 91.52 s | 50,324 (107.4 MB) | 0 | 0.405 s / 0 / 2 | 0.122 s | 11 files (109 KB) / 1 / 72 | 478 MB |

100k was not executed (projected ~15 min and ~1.1 GB generated output); the
fixture script supports it. Single-change and no-op costs stay bounded with
catalog size.

## Test suite

- Baseline (handoff snapshot): 25 tests passing on Python 3.11 and 3.12.
- Current after PRs A–G: 135 tests passing on Python 3.11 and 3.12
  (`python3.11 -m unittest discover -s tests`, `python3.12 -m unittest discover -s tests`).
- CI: see PR checks for each stacked PR.
