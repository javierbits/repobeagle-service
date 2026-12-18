"""Measure public Hub model revisions for one week. No scanner or publisher access."""

import argparse
import json
import shutil
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from . import hub
from .sources import identity, revision

WEEK = 7 * 86400
OVERLAP = 300
MAX_DB = 256 * 1024**2
FIRST = (
    hub.API + "/models?sort=lastModified&direction=-1&limit=500"
    "&expand[]=createdAt&expand[]=lastModified&expand[]=sha"
    "&expand[]=private&expand[]=gated&expand[]=disabled"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS progress (
 id INTEGER PRIMARY KEY CHECK(id=1), started INTEGER, watermark INTEGER,
 sweep INTEGER, next_url TEXT
);
CREATE TABLE IF NOT EXISTS models (
 repo TEXT PRIMARY KEY, sha TEXT, modified INTEGER, created INTEGER, first_seen INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS passes (
 at INTEGER, pages INTEGER, rows_seen INTEGER, first_seen INTEGER, changes INTEGER,
 skipped INTEGER, future INTEGER, error TEXT, lag INTEGER
);
"""


def stamp(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("timezone missing")
    return int(dt.timestamp())


def fetch(url):
    if not url.startswith(hub.API + "/models?"):
        raise ValueError("unexpected Hub listing URL")
    body, headers = hub._get(url, timeout=20, retries=1, max_bytes=2 * 1024**2)
    data = json.loads(body)
    if not isinstance(data, list) or len(data) > 500:
        raise ValueError("invalid Hub page")
    return data, hub.parse_next_link(headers.get("Link"))


def observe(db, now, load=fetch, cap=3):
    db.executescript(SCHEMA)
    db.execute(
        "INSERT OR IGNORE INTO progress VALUES(1,?,?,NULL,NULL)", (now, now - 600)
    )
    db.commit()
    start, water, sweep, url = db.execute(
        "SELECT started,watermark,sweep,next_url FROM progress"
    ).fetchone()
    if now >= start + WEEK:
        return {"status": "finished"}
    sweep = sweep or now
    pages = rows = added = changes = skipped = future = 0
    error = None
    for _ in range(cap):
        try:
            items, nxt = load(url or FIRST)
            if nxt and (
                not nxt.startswith(hub.API + "/models?")
                or nxt == url
                or len(nxt) > 8192
            ):
                raise ValueError("bad pagination")
        except (ValueError, hub.HubError) as exc:
            error = (
                "rate_limited"
                if str(exc).startswith("HTTP 429")
                else type(exc).__name__
            )
            if url and str(exc).startswith(("HTTP 400", "404", "HTTP 410")):
                with db:
                    db.execute("UPDATE progress SET next_url=NULL,sweep=NULL")
            break
        pages += 1
        done = not nxt
        with db:
            for item in items:
                rows += 1
                try:
                    repo = item["id"]
                    if (
                        not isinstance(repo, str)
                        or identity(repo)[0] != "huggingface.co"
                    ):
                        raise ValueError
                    if any(
                        item.get(k) is not False
                        for k in ("gated", "private", "disabled")
                    ):
                        raise ValueError
                    sha = revision(item["sha"])
                    ts = stamp(item["lastModified"])
                    created = stamp(item["createdAt"])
                except (KeyError, TypeError, ValueError, OverflowError):
                    skipped += 1
                    continue
                if ts < water - OVERLAP:
                    done = True
                    break
                # A future-dated commit must never advance the observation window.
                if ts > now or created > now:
                    future += 1
                    continue
                old = db.execute(
                    "SELECT sha,modified FROM models WHERE repo=?", (repo,)
                ).fetchone()
                if old is None:
                    db.execute(
                        "INSERT INTO models VALUES(?,?,?,?,?)",
                        (repo, sha, ts, created, now),
                    )
                    added += 1
                elif ts >= old[1] and (sha, ts) != old:
                    changes += int(sha != old[0])
                    db.execute(
                        "UPDATE models SET sha=?,modified=? WHERE repo=?",
                        (sha, ts, repo),
                    )
            if done:
                water = sweep
                db.execute(
                    "UPDATE progress SET watermark=?,sweep=NULL,next_url=NULL", (water,)
                )
            else:
                url = nxt
                db.execute("UPDATE progress SET sweep=?,next_url=?", (sweep, url))
        if done:
            break
    with db:
        db.execute(
            "INSERT INTO passes VALUES(?,?,?,?,?,?,?,?,?)",
            (now, pages, rows, added, changes, skipped, future, error, now - water),
        )
    return summary(db)


def summary(db):
    result = dict(
        zip(
            (
                "passes",
                "pages",
                "rows_seen",
                "first_seen",
                "changes",
                "skipped",
                "future_rows",
                "failures",
            ),
            db.execute(
                "SELECT count(*),sum(pages),sum(rows_seen),sum(first_seen),sum(changes),sum(skipped),sum(future),count(error) FROM passes"
            ).fetchone(),
        )
    )
    start, water = db.execute("SELECT started,watermark FROM progress").fetchone()
    result.update(
        started=start,
        ends=start + WEEK,
        watermark=water,
        created_since_start=db.execute(
            "SELECT count(*) FROM models WHERE created>=?", (start,)
        ).fetchone()[0],
    )
    row = db.execute(
        "SELECT at,error,lag FROM passes ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    if row:
        result.update(last_pass=row[0], last_error=row[1], lag_seconds=row[2])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--stats", action="store_true")
    args = parser.parse_args()
    file = (args.folder / "observations.sqlite3").resolve()
    if args.stats:
        db = sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)
    else:
        if shutil.disk_usage(file.parent).free < 32 * 1024**3 or (
            file.exists() and file.stat().st_size >= MAX_DB - 4 * 1024**2
        ):
            raise SystemExit("storage hold")
        db = sqlite3.connect(file)
        page = db.execute("PRAGMA page_size").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={MAX_DB // page}")
    try:
        result = summary(db) if args.stats else observe(db, int(time.time()))
        print(json.dumps({**result, "bytes": file.stat().st_size}))
        if result.get("last_error") and not args.stats:
            raise SystemExit(1)
    finally:
        db.close()


if __name__ == "__main__":
    main()
