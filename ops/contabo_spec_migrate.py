"""Migrate the queue and publisher spec without dropping historical public evidence.

Used for the Contabo amd64 platform migration. Existing signed evidence stays
selected until a new-spec scan is promoted or the repository head changes;
new queue work uses the new isolated spec. This is a one-time operator action
and does not replace the normal manual policy-change workflow.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rb_service.db import State
from rb_service.publish import Publisher
from rb_service.specs import fingerprint


class SpecMigrationError(RuntimeError):
    """Spec migration failed validation."""


def _now(now: str | None) -> str:
    if now is None:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return now


def migrate_spec(
    state_db: str | Path,
    publisher_db: str | Path,
    site_dir: str | Path,
    spec_path: str | Path,
    *,
    old_spec: str,
    now: str | None = None,
) -> dict[str, Any]:
    spec_doc = json.loads(Path(spec_path).read_bytes())
    if not isinstance(spec_doc, dict):
        raise SpecMigrationError("spec must be a JSON object")
    new_spec = fingerprint(spec_doc)
    if old_spec == new_spec:
        raise SpecMigrationError("old and new spec fingerprints are identical")
    publisher_path = Path(publisher_db)
    if not publisher_path.is_file() or publisher_path.is_symlink():
        raise SpecMigrationError("publisher database is missing")
    conn = sqlite3.connect(publisher_path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        before_chosen = int(
            conn.execute("SELECT count(*) FROM catalog WHERE chosen IS NOT NULL").fetchone()[0]
        )
        row = conn.execute("SELECT value FROM settings WHERE key='spec'").fetchone()
        current_spec = row[0] if row else None
    finally:
        conn.close()
    if current_spec not in (None, old_spec, new_spec):
        raise SpecMigrationError("publisher spec does not match old or new spec")
    state = State(state_db, new_spec)
    try:
        migrated = state.migrate_spec_queue(old_spec, new_spec, now=_now(now))
    finally:
        state.close()
    publisher = Publisher(publisher_path, site_dir)
    try:
        with publisher.db:
            publisher.db.execute(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('spec',?)", (new_spec,)
            )
            checkpoint_row = publisher.db.execute(
                "SELECT value FROM settings WHERE key='checkpoint'"
            ).fetchone()
            if checkpoint_row is not None:
                try:
                    checkpoint = json.loads(checkpoint_row[0])
                except ValueError as exc:
                    raise SpecMigrationError("publisher checkpoint is invalid") from exc
                if isinstance(checkpoint, dict):
                    checkpoint["spec"] = new_spec
                    publisher.db.execute(
                        "INSERT OR REPLACE INTO settings(key,value) VALUES('checkpoint',?)",
                        (json.dumps(checkpoint, sort_keys=True, separators=(",", ":")),),
                    )
        after_chosen = int(
            publisher.db.execute(
                "SELECT count(*) FROM catalog WHERE chosen IS NOT NULL"
            ).fetchone()[0]
        )
    finally:
        publisher.db.close()
    if after_chosen != before_chosen:
        raise SpecMigrationError(
            f"selected evidence count changed during migration: {before_chosen} -> {after_chosen}"
        )
    return {
        "ok": True,
        "old_spec": old_spec,
        "new_spec": new_spec,
        "queue_migrated": migrated,
        "chosen_before": before_chosen,
        "chosen_after": after_chosen,
        "now": _now(now),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-db", type=Path, required=True)
    parser.add_argument("--publisher-db", type=Path, required=True)
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--old-spec", required=True)
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        result = migrate_spec(
            args.state_db,
            args.publisher_db,
            args.site,
            args.spec,
            old_spec=args.old_spec,
            now=args.now,
        )
    except (SpecMigrationError, ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
