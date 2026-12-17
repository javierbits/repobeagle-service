"""Upgrade an offline v1 Hub catalog with a mandatory SQLite backup."""

import argparse
import sqlite3
from pathlib import Path

from .db import SCHEMA
from .sources import identity, revision


def migrate(path, apply=False):
    path = Path(path).resolve(strict=True)
    conn = sqlite3.connect(path)
    try:
        counts = {
            t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            for t in ("queue", "repos", "scans")
        }
        if "spec" in [r[1] for r in conn.execute("pragma table_info(scans)")]:
            return dict(counts, current=True)
        for repo, sha in conn.execute(
            "SELECT repo,sha FROM scans UNION SELECT repo,sha FROM queue UNION SELECT repo,last_seen_sha FROM repos"
        ):
            if identity(repo)[0] != "huggingface.co":
                raise ValueError("unrecognized legacy provider")
            revision(sha)
        if not apply:
            return counts
        backup = path.with_name(path.name + ".pre-migration")
        backup.touch(mode=0o600, exist_ok=False)
        dest = sqlite3.connect(backup)
        try:
            conn.backup(dest)
        finally:
            dest.close()
        with conn:
            conn.executescript(
                """BEGIN IMMEDIATE;
             ALTER TABLE scans RENAME TO old_scans;
             ALTER TABLE queue RENAME TO old_queue;
             DROP INDEX IF EXISTS idx_scans_repo_time;
             DROP INDEX IF EXISTS idx_scans_sha;
             """
                + SCHEMA[SCHEMA.index("CREATE TABLE") :]
                + """
             INSERT INTO scans(id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,counts_json,complete,tools_ok,report_path,scanned_sha)
               SELECT id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,counts_json,complete,tools_ok,report_path,scanned_sha FROM old_scans;
             INSERT INTO queue(repo,sha,enqueued_at,attempts,available_at)
               SELECT repo,sha,enqueued_at,attempts,available_at FROM old_queue;
             DROP TABLE old_scans;
             DROP TABLE old_queue;
             """
            )
            for table, count in counts.items():
                if conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] != count:
                    raise RuntimeError("row count mismatch")
        return dict(counts, backup=str(backup))
    finally:
        conn.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("database")
    p.add_argument("--apply", action="store_true")
    args = p.parse_args()
    print(migrate(args.database, args.apply))
