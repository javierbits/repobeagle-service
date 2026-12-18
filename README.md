![RepoBeagle Service — Watch commits. Verify scans.](assets/banner.png)

[![RepoBeagle self-scan at 8fa94f7, YELLOW](assets/repobeagle.svg)](#self-scan)
[![Service CI](https://github.com/javierbits/repobeagle-service/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/javierbits/repobeagle-service/actions/workflows/test.yml)
[![Python 3.11 and 3.12](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)](#requirements)
[![License](https://img.shields.io/badge/License-Apache--2.0-F5C2E7)](LICENSE)
[![Public index](https://img.shields.io/badge/RepoBeagle-public%20index-14D4C5)](https://repobeagle.javierbits.com/)
[![Support on Ko-fi](https://img.shields.io/badge/Support%20on-Ko--fi-FF5E5B?logo=kofi&logoColor=white)](https://ko-fi.com/javierbits)

# RepoBeagle Service

**Does the last scan still cover the commit you’re about to download?** RepoBeagle Service tracks changes to code and model repositories on GitHub, Hugging Face and ModelScope. It runs the [RepoBeagle CLI](https://github.com/javierbits/repobeagle) against exact revisions and keeps the evidence behind each verdict.

[Staging runbook](docs/staging.md) · [Private Linux pilot](docs/pilot.md) · [Operations](docs/operations.md) · [Read API](docs/read-api.md) · [Release trust](docs/release-trust.md) · [Migration plan](docs/index-migration.md) · [Local pilot](#local-pilot) · [Safety and limits](#safety-and-limits)

> [!NOTE]
> **In staging.** The [public index](https://repobeagle.javierbits.com/) still uses the CLI’s weekly workflow. Once the service is ready to publish, operators must disable that fallback and drain existing runs before switching over. You can keep using the CLI on its own.

## What happens when a repository changes?

Suppose a model author uploads new weights after a scan. The previous report stays in the history. The staging catalog marks the new revision as pending until it has reviewed evidence for that revision.

| Step | What the service does |
| --- | --- |
| Discover | Checks tracked repositories in batches and resolves each revision to a commit SHA. |
| Queue | Uses SQLite to track work by repository, commit and scan configuration. A ruleset change can trigger a fresh scan of the same commit. |
| Scan | Runs the CLI, checks the reported commit against the requested SHA and records gaps in scanner coverage. |
| Review | Keeps raw results private. Operators review new evidence before signing it for staging. |
| Update | Rebuilds affected catalog entries and search data while preserving earlier signed reports. |

## Local pilot

The original pilot below follows the Hugging Face Hub and builds a private preview. For the multi-provider scheduler, isolated workers, signed history and recovery procedures, follow the [staging runbook](docs/staging.md).

> [!WARNING]
> The pilot’s `public/` directory contains raw reports. Keep it outside any web root. The examples use `--no-docker` and run scanners directly on the host.

### Requirements

- Python 3.11+ (stdlib only)
- A working `repobeagle` command (or set `RB_SERVICE_REPOBEAGLE` to the CLI path, e.g.
  `python3 /path/to/repobeagle/repobeagle.py`)
- Optional `HF_TOKEN` for Hub API / clone rate limits
- Docker for the pinned scanner image; pass `--no-docker` to scan locally

### Quick start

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

### What it tracks

- `repos`: last observed Hub `sha` / `lastModified`.
- `scans`: one immutable row per completed scan attempt with verdict, counts,
  `complete`, `tools_ok`, and report path. Every scanned commit stays in history.
- `queue`: commits waiting to be scanned, with attempts and backoff.

A repo is rescanned whenever its Hub `sha` changes to a commit with no scan row. Results from
older rulesets/tools are not reused by RepoBeagle's own index; for this service, each rescan appends an attempt and keeps historical report bytes.

### Static site

- `index.html` — latest verdict per repo, searchable/filterable, pagination, recent regressions.
- `repo.html?repo=owner/name` — full history timeline for one repo (loads
  `history/<owner>/<name>.json`).
- `history/<owner>/<name>.json` — every scan, newest first.
- `report/<owner>/<name>/<sha>/<report-digest>.html` — findings for one scan.
- `results/<owner>/<name>/<sha>/<report-digest>.json` — immutable raw report.
- `changes.json` — recent verdict changes.

Use this directory for local preview only. Production promotion requires separate disclosure review and signature verification.

## Safety and limits

- Scans are static and never execute repository code; reports verify `meta.commit == sha`
  before being stored.
- `complete` requires `meta.complete` **and** every recorded tool `ok`; a missing scanner is
  shown as a tool gap, not silently treated as clean.
- Static analysis cannot detect tensor-level poisoning (backdoors, alignment removal) in
  structurally valid weights, and pickle payloads in `.pt`/`.bin` are not decoded.
- A GREEN verdict is evidence, not proof.

## Self-scan

The RepoBeagle badge shows a **snapshot** of [`8fa94f7`](https://github.com/javierbits/repobeagle-service/commit/8fa94f73f515bc604aaa8ecbc2c447d7bdd952a8). RepoBeagle v1.205.1 reported **YELLOW** with 0 critical, 0 high, 6 medium and 27 low findings. The balanced scan ran on a local export with OSV and GitHub trust lookups disabled. The CI badge tracks tests on `main` separately.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [`NOTICE`](NOTICE) and [`docs/open-source.md`](docs/open-source.md) for provenance, third-party notices, and separate hosted-access, data, report-reuse, and trademark notes.

## Contributing and security

- [Contributing guide](CONTRIBUTING.md): local setup, tests, formatting hook, and PR rules
- [Security policy](SECURITY.md): private vulnerability reporting and trust boundaries
- [Open-source release review](docs/open-source.md): provenance, notices, and separate terms
