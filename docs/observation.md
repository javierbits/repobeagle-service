# Measure Hugging Face model activity

This optional seven-day sample answers a capacity question. How many different public model repositories and changed revisions do we actually see? It reads the Hub listing anonymously. There are no model file requests, scanner jobs, credentials, signing, public pages or changes to the pilot database.

From a reviewed checkout on a Linux host with Python 3.11+, GNU date and a persistent systemd user manager, run `bash ops/observe.sh`. It refuses to overwrite an existing sample. The first pass runs immediately. The timer then runs every ten minutes on the eight UTC dates spanned by the sample. The observer stops requesting data seven days after the first pass, even if the timer still has ticks left that day. A failed initial request leaves the timer disabled. Investigate the journal, retry the service and enable the timer after a successful pass.

```bash
d=$HOME/.local/share/repobeagle-observe
(cd "$d/app" && python3 -m rb_service.observe "$d" --stats)
systemctl --user list-timers repobeagle-observe.timer
journalctl --user -u repobeagle-observe.service --since '7 days ago'
# Stop the timer and any in-flight metadata request.
systemctl --user disable --now repobeagle-observe.timer
systemctl --user stop repobeagle-observe.service
```

The dedicated SQLite file contains a latest revision per observed model, compact counters per pass and a pagination checkpoint. Limit each pass to three 500-row pages and 2 MiB per response. Skip work below 32 GiB free or within 4 MiB of the 256 MiB SQLite cap. The 128 MiB memory limit and two-minute timeout apply to this process only. See the journal for storage holds, interruptions or timeouts outside the recorded API failures.

## Interpret the sample

- `first_seen` counts distinct models seen for the first time, including pre-existing models. `created_since_start` uses the Hub creation date. Initial discovery includes a 15-minute lookback.
- `changes` counts observed SHA changes for previously seen models. A commit could change documentation alone. Several updates between checks may appear as a single change. No conclusion about a weight upload or model safety follows from this listing.
- `rows_seen`, `future_rows` and `skipped` include repeat sightings. Exclude future timestamps, incomplete visibility metadata, private, disabled and gated models. A model's later disappearance does not erase the earlier private observation.
- Each completed sweep advances to its local start time with a five-minute overlap. Partial sweeps resume their next page. `lag_seconds` measures checkpoint lag at the last pass. Check `last_pass` separately for outages. Timestamps are Unix seconds. Late indexing, backdated commits or a changing listing can leave gaps.
- Review failures, lag, distinct observations, database growth and worker throughput before enabling any broader scan policy. Keep collection separate from the scan queue.

## Sizing report (PR A)

Produce a deterministic report from the observer database without touching the
queue or mutating the input. The command opens SQLite read-only
(`?mode=ro`, `PRAGMA query_only=ON`), uses one consistent read transaction and
never initialises or migrates tables.

```bash
python3 -m rb_service.observation_report \
  --db "$HOME/.local/share/repobeagle-observe/observations.sqlite3" \
  --format markdown
```

JSON is the default format. `--now` freezes the host clock for reproducible
output; `--cadence` (default 600 s) and `--tolerance` (default 120 s) control
hole detection; repeatable `--journal-start`/`--journal-stop` timestamps attach
user-journal outages to detected gaps. The report includes collection bounds,
elapsed covered time, expected versus actual passes, gaps and empty hours,
hourly UTC bins (partial first/last hours marked), median/p95/max over complete
intervals using the sorted nearest-rank method, creation counts filtered to the
window, source staleness against the last successful completed sweep, and a
reconciliation with `observe --stats` totals.

Limitations: the latest-only model store cannot reconstruct every intermediate
SHA or per-file event. Revision changes are listing observations, not proof of
weight uploads or file coverage.
