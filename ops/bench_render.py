"""Incremental render benchmark at 1k/10k/100k repositories (not a unit test)."""

import argparse
import hashlib
import json
import resource
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

from rb_service.publish import Publisher
from rb_service.sources import target

A = "a" * 40
B = "b" * 40
TS = "2026-12-17T10:00:00Z"


def raw_report(repo, sha, *, outcome="REVIEW", verdict="YELLOW"):
    return json.dumps(
        {
            "schema": "report",
            "schema_version": 2,
            "verdict": verdict,
            "risk": verdict,
            "action": "download",
            "decision": {"outcome": outcome, "action": "download", "missing_checks": []},
            "findings": [
                {"rule": "r", "severity": "medium", "title": "t", "file": "f.py", "line": 1}
            ],
            "meta": {
                "target": target(repo),
                "commit": sha,
                "scanned_at": TS,
                "complete": True,
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "tools": {"agent": {"ok": True}},
            },
        }
    ).encode()


def seed(db_path, size, hot_history=2000):
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """CREATE TABLE IF NOT EXISTS catalog(repo TEXT PRIMARY KEY, bucket TEXT, head TEXT,
        chosen INTEGER, generation INTEGER DEFAULT 0, dirty INTEGER DEFAULT 1, alias TEXT UNIQUE,
        unavailable INTEGER DEFAULT 0, observed_at TEXT, withdrawn INTEGER DEFAULT 0,
        withdrawn_reason TEXT, provider TEXT, host TEXT);
        CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, repo TEXT, sha TEXT,
        report TEXT UNIQUE, bundle TEXT, path TEXT, scanned TEXT, risk TEXT, action TEXT,
        outcome TEXT, complete INTEGER, missing TEXT, expiry TEXT);
        CREATE TABLE IF NOT EXISTS prefixes(prefix TEXT NOT NULL, repo TEXT NOT NULL,
        PRIMARY KEY(prefix, repo));"""
    )
    conn.execute("INSERT OR REPLACE INTO catalog(repo,bucket,head,observed_at,provider,host) VALUES('owner/hot',?,?,?,?,?)",
                 (hashlib.sha256(b"owner/hot").hexdigest()[:2], A, TS, "huggingface", "huggingface.co"))
    conn.commit()
    rows = []
    ev_rows = []
    for i in range(size):
        repo = "owner/hot" if i == 0 else f"pub{i % 500}/model{i}"
        bucket = hashlib.sha256(repo.encode()).hexdigest()[:2]
        rows.append((repo, bucket, A, 0, 1, 1, None, 0, TS, 0, None, "huggingface", "huggingface.co"))
    conn.executemany(
        "INSERT OR IGNORE INTO catalog(repo,bucket,head,chosen,generation,dirty,alias,unavailable,"
        "observed_at,withdrawn,withdrawn_reason,provider,host) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    conn.commit()
    # Evidence for each repo (plus long history for hot repo).
    for i in range(size):
        repo = "owner/hot" if i == 0 else f"pub{i % 500}/model{i}"
        digest = hashlib.sha256(repo.encode()).hexdigest()
        cur = conn.execute(
            "INSERT OR IGNORE INTO evidence(repo,sha,report,bundle,path,scanned,risk,action,outcome,complete,missing) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (repo, A, digest, digest, f"evidence/{digest[:2]}/{digest}.json", TS, "YELLOW", "download", "REVIEW", 1, "[]"),
        )
        if i == 0:
            for h in range(hot_history):
                conn.execute(
                    "INSERT OR IGNORE INTO evidence(repo,sha,report,bundle,path,scanned,risk,action,outcome,complete,missing) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (repo, f"{h:040x}", hashlib.sha256(f"hot{h}".encode()).hexdigest(), "b" * 64,
                     "evidence/hot.json", TS, "YELLOW", "download", "REVIEW", 1, "[]"),
                )
        if i == 0:
            row = conn.execute(
                "SELECT id FROM evidence WHERE repo=? AND report=?", (repo, digest)
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT id FROM evidence WHERE repo=? ORDER BY id DESC LIMIT 1", (repo,)
            ).fetchone()
        conn.execute("UPDATE catalog SET chosen=? WHERE repo=?", (row[0], repo))
    conn.execute(
        "INSERT OR IGNORE INTO prefixes(prefix,repo) SELECT lower(substr(repo,1,2)),repo FROM catalog"
    )
    conn.commit()
    conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", default="1000,10000")
    args = parser.parse_args()
    for size in [int(x) for x in args.sizes.split(",")]:
        root = Path(tempfile.mkdtemp(prefix=f"rb-bench-{size}-"))
        try:
            out = root / "site"
            db = root / "publisher.sqlite3"
            seed(db, size)
            pub = Publisher(db, out)
            # Provide a raw report for the hot repo so single-change read is measured.
            hot_raw = raw_report("owner/hot", A)
            hot_digest = hashlib.sha256(b"owner/hot").hexdigest()
            hot_path = out / f"evidence/ho/{hot_digest}.json"
            hot_path.parent.mkdir(parents=True, exist_ok=True)
            hot_path.write_bytes(hot_raw)
            with pub.db:
                pub.db.execute(
                    "UPDATE evidence SET path=? WHERE repo='owner/hot' AND report=?",
                    (f"evidence/ho/{hot_digest}.json", hot_digest),
                )
            statements = [0]
            pub.db.set_trace_callback(lambda sql: statements.__setitem__(0, statements[0] + 1))
            start = time.monotonic()
            pub.render(full=True)
            full_s = time.monotonic() - start
            full_stats = dict(pub.last_stats)
            full_files = sum(1 for p in out.rglob("*") if p.is_file())
            full_bytes = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
            statements[0] = 0
            start = time.monotonic()
            noop = pub.render()
            noop_s = time.monotonic() - start
            noop_stats = dict(pub.last_stats)
            noop_statements = statements[0]
            # Single change to the hot repository.
            with pub.db:
                pub.db.execute(
                    "UPDATE catalog SET head=?,dirty=1,generation=generation+1 WHERE repo='owner/hot'",
                    (B,),
                )
                cur = pub.db.execute(
                    "INSERT INTO evidence(repo,sha,report,bundle,path,scanned,risk,action,outcome,complete,missing) "
                    "VALUES('owner/hot',?,?,?,?,?,?,?,?,?,?)",
                    (B, hashlib.sha256(b"new-hot").hexdigest(), "b" * 64, f"evidence/ho/{hot_digest}.json", TS, "RED", "download", "BLOCK", 1, "[]"),
                )
                pub.db.execute("UPDATE catalog SET chosen=? WHERE repo='owner/hot'", (cur.lastrowid,))
            statements[0] = 0
            start = time.monotonic()
            changed = pub.render()
            change_s = time.monotonic() - start
            change_stats = dict(pub.last_stats)
            change_statements = statements[0]
            print(
                json.dumps(
                    {
                        "size": size,
                        "full_s": round(full_s, 3),
                        "full_stats": full_stats,
                        "full_files": full_files,
                        "full_bytes": full_bytes,
                        "noop_return": noop,
                        "noop_s": round(noop_s, 4),
                        "noop_stats": noop_stats,
                        "noop_sql_statements": noop_statements,
                        "single_change_repos": changed,
                        "single_change_s": round(change_s, 3),
                        "single_change_stats": change_stats,
                        "single_change_sql_statements": change_statements,
                        "peak_rss_kb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    },
                    sort_keys=True,
                )
            )
            pub.db.close()
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
