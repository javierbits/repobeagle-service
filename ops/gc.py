"""Mark-and-sweep GC for unreferenced public objects (dry-run by default)."""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path


def _referenced(site: Path, pub_db: Path | None, holds: list[str]) -> set[str]:
    refs: set[str] = set()
    if pub_db and pub_db.is_file():
        conn = sqlite3.connect(pub_db.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            for row in conn.execute("SELECT path, report FROM evidence"):
                path, report_digest = row
                refs.add(path)
                if path.endswith(".json"):
                    refs.add(path[:-5] + ".sigstore.json")
                if report_digest:
                    refs.add(f"v1/assessments/{report_digest}.json")
            for row in conn.execute("SELECT path FROM chunks"):
                refs.add(row[0])
            try:
                for row in conn.execute("SELECT path FROM catalog"):
                    pass
            except sqlite3.Error:
                pass
        finally:
            conn.close()
    if (site / "manifest.json").is_file():
        try:
            legacy = json.loads((site / "manifest.json").read_bytes())
            refs.update(legacy.get("shards", {}).values())
        except ValueError:
            pass
    if (site / "v1" / "search" / "index.json").is_file():
        try:
            index = json.loads((site / "v1" / "search" / "index.json").read_bytes())
            refs.update(index.get("shards", {}).keys())
            for paths in index.get("prefix_map", {}).values():
                refs.update(paths)
        except ValueError:
            pass
    # Retained manifests and releases are never GC candidates.
    for path in site.rglob("*"):
        if path.is_file() and (
            path.relative_to(site).as_posix().startswith(("manifests/", "releases/", "v1/"))
        ):
            refs.add(path.relative_to(site).as_posix())
    for hold in holds:
        refs.add(hold)
    return refs


def collect(
    site: str | Path,
    *,
    pub_db: str | Path | None = None,
    apply: bool = False,
    grace_seconds: int = 7 * 86400,
    backup_verified: bool = False,
    holds: list[str] | None = None,
    now: float | None = None,
) -> dict:
    site = Path(site)
    pub_db = Path(pub_db) if pub_db else None
    now = now if now is not None else time.time()
    refs = _referenced(site, pub_db, list(holds or []))
    candidates = []
    retained = 0
    for path in sorted(site.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(site).as_posix()
        if not rel.startswith(("evidence/", "results/")):
            continue
        if rel in refs or any(rel.startswith(h.rstrip("/") + "/") for h in (holds or [])):
            retained += 1
            continue
        age = now - path.stat().st_mtime
        if age < grace_seconds:
            retained += 1
            continue
        candidates.append({"path": rel, "size": path.stat().st_size, "age_seconds": int(age)})
    if apply and not backup_verified:
        raise ValueError("verified backup is required before deletion")
    deleted = []
    if apply and backup_verified:
        for item in candidates:
            (site / item["path"]).unlink()
            deleted.append(item["path"])
    return {
        "schema": "gc-report",
        "schema_version": 1,
        "dry_run": not apply,
        "referenced": len(refs),
        "retained": retained,
        "candidates": candidates,
        "candidate_bytes": sum(c["size"] for c in candidates),
        "deleted": deleted,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", required=True, type=Path)
    parser.add_argument("--publisher-db", type=Path)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--backup-verified", action="store_true")
    parser.add_argument("--grace-seconds", type=int, default=7 * 86400)
    parser.add_argument("--hold", action="append", default=[])
    args = parser.parse_args(argv)
    print(
        json.dumps(
            collect(
                args.site,
                pub_db=args.publisher_db,
                apply=args.apply,
                grace_seconds=args.grace_seconds,
                backup_verified=args.backup_verified,
                holds=args.hold,
            ),
            sort_keys=True,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
