"""Command line for the continuous Hugging Face scan service."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

from . import hub
from .db import State
from .poller import enqueue_repo, poll_once, process_queue
from .scheduler import spec_id
from .site import build_site


def _default_db() -> str:
    return os.environ.get("RB_SERVICE_DB") or "data/state.sqlite3"


def _default_out() -> str:
    return os.environ.get("RB_SERVICE_OUT") or "public"


def _extra_args(a) -> list[str]:
    extra: list[str] = []
    if getattr(a, "no_docker", False):
        extra.append("--no-docker")
    extra.extend(getattr(a, "scan_arg", None) or [])
    return extra


def _drain(state: State, a, out: str, log) -> dict[str, int]:
    totals = {"scanned": 0, "failed": 0, "claimed": 0}
    max_scans = getattr(a, "max_scans", None)
    while True:
        remaining = (
            None if not max_scans else max(0, int(max_scans) - totals["claimed"])
        )
        if remaining == 0:
            break
        batch_limit = remaining if remaining is not None else max(1, int(a.workers) * 2)
        batch_limit = min(batch_limit, max(1, int(a.workers) * 2))
        res = process_queue(
            state,
            out_dir=out,
            workers=a.workers,
            limit=batch_limit,
            profile=getattr(a, "profile", "balanced"),
            extra_args=_extra_args(a),
            timeout=getattr(a, "timeout", 1800),
            spec=json.loads(Path(a.spec).read_bytes()) if a.spec else None,
            log=log,
        )
        totals["scanned"] += res["scanned"]
        totals["failed"] += res["failed"]
        totals["claimed"] += res["claimed"]
        if res["claimed"] == 0:
            break
    return totals


def cmd_poll(a) -> int:
    state = State(a.db, spec_id(a.spec))
    try:
        poll_once(
            state,
            token=hub.token_from_env(a.token),
            max_pages=a.pages if a.pages and a.pages > 0 else None,
            limit=a.limit,
            overlap_minutes=a.overlap,
            bootstrap=a.bootstrap,
        )
    finally:
        state.close()
    return 0


def cmd_scan(a) -> int:
    state = State(a.db, spec_id(a.spec))
    try:
        totals = _drain(state, a, a.out, lambda msg: print(msg, file=sys.stderr))
    finally:
        state.close()
    print(
        f"scan: {totals['scanned']} scanned, {totals['failed']} failed, "
        f"{totals['claimed']} claimed",
        file=sys.stderr,
    )
    return 0 if totals["failed"] == 0 else 1


def cmd_run(a) -> int:
    state = State(a.db, spec_id(a.spec))
    log = lambda msg: print(msg, file=sys.stderr)
    try:
        cycles = 0
        while True:
            cycles += 1
            started = time.time()
            try:
                poll_once(
                    state,
                    token=hub.token_from_env(a.token),
                    max_pages=a.pages if a.pages and a.pages > 0 else None,
                    limit=a.limit,
                    overlap_minutes=a.overlap,
                    bootstrap=bool(a.bootstrap and cycles == 1),
                    log=log,
                )
            except (ValueError, OSError, hub.HubError, sqlite3.Error) as ex:
                log(f"poll failed: {type(ex).__name__}: {ex}")
            totals = _drain(state, a, a.out, log)
            try:
                built = build_site(state, a.out, title=a.title, max_rows=a.max_rows)
                log(
                    f"site: {built['repos']} repo(s), {built['scans']} scan(s) in {built['out']}"
                )
            except (ValueError, OSError, hub.HubError, sqlite3.Error) as ex:
                log(f"site build failed: {type(ex).__name__}: {ex}")
            log(
                f"cycle {cycles} done in {time.time() - started:.1f}s "
                f"(scanned {totals['scanned']}, failed {totals['failed']})"
            )
            if a.once:
                return 0 if totals["failed"] == 0 else 1
            time.sleep(max(1, int(a.interval)))
    finally:
        state.close()


def cmd_build_site(a) -> int:
    state = State(a.db, spec_id(a.spec))
    try:
        built = build_site(state, a.out, title=a.title, max_rows=a.max_rows)
    finally:
        state.close()
    print(
        f"site: {built['repos']} repo(s), {built['scans']} scan(s) in {built['out']}",
        file=sys.stderr,
    )
    return 0


def cmd_enqueue(a) -> int:
    state = State(a.db, spec_id(a.spec))
    try:
        res = enqueue_repo(state, a.repo, token=hub.token_from_env(a.token))
    finally:
        state.close()
    print(
        f"enqueue: {res['repo']}@{res['sha'][:12]} queued={res['queued']}",
        file=sys.stderr,
    )
    return 0


def cmd_retry(a):
    state = State(a.db, spec_id(a.spec))
    try:
        with state.conn:
            changed = state.conn.execute(
                """UPDATE queue SET attempts=0,failure=NULL,available_at=NULL
                WHERE repo=? AND sha=? AND spec=? AND failure IS NOT NULL AND lease IS NULL""",
                (a.repo, a.sha, state.spec),
            ).rowcount
    finally:
        state.close()
    print(f"failed jobs returned to queue: {changed}")
    return 0 if changed else 1


def cmd_status(a) -> int:
    state = State(a.db, spec_id(a.spec))
    try:
        stats = state.stats()
        wm = state.get_meta("last_modified_watermark")
        last = state.get_meta("last_poll_at")
    finally:
        state.close()
    print(f"db: {a.db}")
    print(
        f"seen: {stats['seen_repos']} · scanned: {stats['repos']} · "
        f"scans: {stats['scans']} · queue: {stats['queue']}"
    )
    print(f"verdicts: {stats['verdicts']}")
    print(f"failed jobs: {stats['failed']}")
    print(f"last poll: {last or 'never'} · watermark: {wm or 'none'}")
    return 0


def cmd_rescan_stale(a) -> int:
    state = State(a.db, spec_id(a.spec))
    try:
        queued = state.enqueue_stale_ruleset(a.ruleset_version)
    finally:
        state.close()
    print(
        f"rescan-stale: {queued} repo(s) queued for ruleset {a.ruleset_version}",
        file=sys.stderr,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rb-service",
        description="Continuous pinned RepoBeagle scans for Hugging Face repositories",
    )
    p.add_argument(
        "--db", default=_default_db(), help="SQLite state path (default %(default)s)"
    )
    p.add_argument(
        "--spec", help="approved worker specification JSON, shared with discovery"
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_scan_args(sp, with_scan: bool = True):
        sp.add_argument(
            "--out", default=_default_out(), help="static site/output directory"
        )
        if with_scan:
            sp.add_argument("--workers", type=int, default=4)
            sp.add_argument(
                "--profile",
                choices=["strict", "balanced", "relaxed"],
                default="balanced",
            )
            sp.add_argument("--timeout", type=int, default=1800)
            sp.add_argument("--no-docker", action="store_true")
            sp.add_argument(
                "--scan-arg",
                action="append",
                default=[],
                help="extra argument passed to repobeagle scan (repeatable)",
            )
            sp.add_argument(
                "--max-scans",
                type=int,
                default=200,
                help="max scans per cycle (0 = unlimited)",
            )

    sp = sub.add_parser("poll", help="list updated HF repos and enqueue unseen commits")
    sp.add_argument(
        "--pages", type=int, default=2, help="listing pages per poll (0 = all)"
    )
    sp.add_argument("--limit", type=int, default=1000, help="repos per listing page")
    sp.add_argument(
        "--overlap", type=int, default=5, help="overlap minutes when resuming watermark"
    )
    sp.add_argument(
        "--bootstrap", action="store_true", help="ignore the stored watermark"
    )
    sp.add_argument("--token", help="HF token (default: HF_TOKEN env)")
    sp.set_defaults(func=cmd_poll)

    sp = sub.add_parser("scan", help="process queued commits")
    add_scan_args(sp)
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("run", help="poll + scan + build site in a loop")
    add_scan_args(sp)
    sp.add_argument("--pages", type=int, default=2)
    sp.add_argument("--limit", type=int, default=1000)
    sp.add_argument("--overlap", type=int, default=5)
    sp.add_argument("--bootstrap", action="store_true")
    sp.add_argument("--token")
    sp.add_argument("--interval", type=int, default=600, help="seconds between cycles")
    sp.add_argument("--once", action="store_true", help="run a single cycle and exit")
    sp.add_argument("--title", default="RepoBeagle HF Index")
    sp.add_argument(
        "--max-rows", type=int, default=None, help="cap rows written to index.html"
    )
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser(
        "build-site", help="regenerate the static site from SQLite state"
    )
    sp.add_argument("--out", default=_default_out())
    sp.add_argument("--title", default="RepoBeagle HF Index")
    sp.add_argument("--max-rows", type=int, default=None)
    sp.set_defaults(func=cmd_build_site)

    sp = sub.add_parser("enqueue", help="enqueue one HF repository by owner/name")
    sp.add_argument("repo")
    sp.add_argument("--token")
    sp.set_defaults(func=cmd_enqueue)

    sp = sub.add_parser(
        "rescan-stale",
        help="queue the latest commit of repos scanned with a different ruleset version",
    )
    sp.add_argument("--ruleset-version", required=True)
    sp.set_defaults(func=cmd_rescan_stale)

    sp = sub.add_parser("retry", help="retry one failed job under the selected spec")
    sp.add_argument("repo")
    sp.add_argument("sha")
    sp.set_defaults(func=cmd_retry)

    sp = sub.add_parser("status", help="show state counts and watermark")
    sp.set_defaults(func=cmd_status)
    return p


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    a = p.parse_args(argv)
    if a.spec and a.cmd in ("run", "build-site"):
        p.error("use separate poll, scan and staging publisher processes with --spec")
    if (
        a.spec
        and a.cmd == "scan"
        and (a.no_docker or a.scan_arg or a.profile != "balanced")
    ):
        p.error("configure isolated worker arguments in --spec")
    if getattr(a, "max_scans", None) == 0:
        a.max_scans = None
    return int(a.func(a))


if __name__ == "__main__":
    raise SystemExit(main())
