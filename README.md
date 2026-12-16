# repobeagle-service

Continuous, commit-pinned [RepoBeagle](https://github.com/javierbits/repobeagle) scans for
Hugging Face model repositories. This is a wrapper around the RepoBeagle CLI, not a fork:
SQLite state, Hugging Face discovery, a work queue, pinned scan workers, and a static site
with per-repository scan history.

```
poller (HF /api/models, lastModified cursor)
   -> SQLite: repos + scans + queue
   -> worker: repobeagle scan <hf-url> --ref <sha> --json ...
   -> verify report meta.commit == sha
   -> immutable report + history row
   -> static site: index.html, repo.html?repo=..., history/*.json, report pages
```

## Requirements

- Python 3.11+ (stdlib only)
- A working `repobeagle` command (or set `RB_SERVICE_REPOBEAGLE` to the CLI path, e.g.
  `python3 /path/to/repobeagle/repobeagle.py`)
- Optional `HF_TOKEN` for Hub API / clone rate limits
- Docker for the pinned scanner image; pass `--no-docker` to scan locally

## Quick start

```bash
# 1) see what changed on the Hub and queue unseen commits (pilot: latest 2 pages)
python3 -m rb_service --db data/state.sqlite3 poll --pages 2

# 2) scan the queue (pinned to each resolved commit) and record results
python3 -m rb_service --db data/state.sqlite3 scan --out public --workers 4 --no-docker

# 3) build the static site (index + per-repo history JSON + report pages)
python3 -m rb_service --db data/state.sqlite3 build-site --out public

# or all of the above every 10 minutes, forever
python3 -m rb_service --db data/state.sqlite3 run --out public --interval 600 --workers 4 --no-docker
```

`run --once` performs one cycle and exits (useful under systemd timers or cron).

Enqueue a specific repo manually:

```bash
python3 -m rb_service --db data/state.sqlite3 enqueue owner/name
```

After a ruleset bump, requeue the latest commit of every repo scanned with the old ruleset:

```bash
python3 -m rb_service --db data/state.sqlite3 rescan-stale --ruleset-version 1.1.0
```

## What it tracks

- `repos`: last observed Hub `sha` / `lastModified`.
- `scans`: one row per `(repo, sha, ruleset_version, scanner_version)` with verdict, counts,
  `complete`, `tools_ok`, and report path. Every scanned commit stays in history.
- `queue`: commits waiting to be scanned, with attempts and backoff.

A repo is rescanned whenever its Hub `sha` changes to a commit with no scan row. Results from
older rulesets/tools are not reused by RepoBeagle's own index; for this service, a ruleset
upgrade is a new `(repo, sha, ruleset_version, scanner_version)` row when the repo is rescanned.

## Static site

- `index.html` — latest verdict per repo, searchable/filterable, pagination, recent regressions.
- `repo.html?repo=owner/name` — full history timeline for one repo (loads
  `history/<owner>/<name>.json`).
- `history/<owner>/<name>.json` — every scan, newest first.
- `report/<owner>/<name>/<sha>/<ruleset>.html` — findings for one scan.
- `results/<owner>/<name>/<sha>/<ruleset>.json` — immutable raw report.
- `changes.json` — recent verdict changes.

Publish the `public/` directory with GitHub Pages, Cloudflare Pages, or any static host.

## Safety and limits

- Scans are static and never execute repository code; reports verify `meta.commit == sha`
  before being stored.
- `complete` requires `meta.complete` **and** every recorded tool `ok`; a missing scanner is
  shown as a tool gap, not silently treated as clean.
- Static analysis cannot detect tensor-level poisoning (backdoors, alignment removal) in
  structurally valid weights, and pickle payloads in `.pt`/`.bin` are not decoded.
- A GREEN verdict is evidence, not proof.
