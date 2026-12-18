"""Restore a sealed backup into a clean directory and rehearse recovery."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path

from rb_service.publish import Publisher


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_inventory(backup_dir: Path, *, require_signature: bool = True) -> dict:
    inventory_path = backup_dir / "inventory.json"
    if not inventory_path.is_file():
        raise ValueError("missing inventory.json")
    data = inventory_path.read_bytes()
    signature = backup_dir / "inventory.sig"
    key = os.environ.get("RB_BACKUP_SIGNING_KEY")
    if signature.is_file():
        if not key:
            raise ValueError("signed inventory requires RB_BACKUP_SIGNING_KEY")
        expected = hmac.new(key.encode(), data, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature.read_text().strip(), expected):
            raise ValueError("inventory signature mismatch")
    elif require_signature:
        raise ValueError("missing inventory signature")
    try:
        inventory = json.loads(data)
    except ValueError as exc:
        raise ValueError("invalid inventory") from exc
    if inventory.get("schema") != "service-backup":
        raise ValueError("unrecognized backup inventory")
    files = inventory.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("empty backup inventory")
    expected_files = {f["path"]: f for f in files}
    actual = set()
    for path in backup_dir.rglob("*"):
        if path.is_symlink():
            raise ValueError("symlink in backup")
        if path.is_file():
            rel = path.relative_to(backup_dir).as_posix()
            if rel in ("inventory.json", "inventory.sig", "SHA256SUMS"):
                continue
            actual.add(rel)
    if actual != set(expected_files):
        missing = sorted(set(expected_files) - actual)
        extra = sorted(actual - set(expected_files))
        raise ValueError(
            "backup inventory mismatch: "
            + (f"missing {missing[0]}" if missing else f"unexpected {extra[0]}")
        )
    for rel, meta in expected_files.items():
        path = backup_dir / rel
        if path.stat().st_size != meta["size"] or _digest(path) != meta["sha256"]:
            raise ValueError("backup file digest mismatch: " + rel)
    return inventory


def verify_inventory(backup_dir: str | Path, *, require_signature: bool = True) -> dict:
    """Verify a sealed backup inventory, signatures and every file digest."""
    return _verify_inventory(Path(backup_dir).resolve(), require_signature=require_signature)


def restore_runtime_data(
    backup_dir: str | Path,
    data_dir: str | Path,
    *,
    require_signature: bool = True,
    restore_databases: bool = True,
    restore_modes: bool = True,
) -> dict:
    """Restore verified runtime databases/config from a sealed backup.

    Only called by an operator rollback while all writers are stopped and the
    exclusive writer lock is held. Immutable raw/site/vault objects are left
    untouched so post-upgrade audit evidence is not silently discarded.
    """
    backup_dir = Path(backup_dir).resolve()
    data_dir = Path(data_dir).resolve()
    inventory = verify_inventory(backup_dir, require_signature=require_signature)
    if not data_dir.is_dir():
        raise ValueError("data directory missing")
    restored: list[str] = []
    if restore_databases:
        databases = inventory.get("databases")
        if not isinstance(databases, dict) or "state.sqlite3" not in databases:
            raise ValueError("backup missing state.sqlite3")
        for rel in ("state.sqlite3", "vault/archive.sqlite3", "vault/publisher.sqlite3"):
            source = backup_dir / rel
            if rel not in databases or not source.is_file():
                continue
            target = data_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(target) + suffix)
                if sidecar.exists():
                    sidecar.unlink()
            temp = target.with_name(target.name + ".restore.tmp")
            shutil.copyfile(source, temp)
            os.chmod(temp, 0o600)
            os.replace(temp, target)
            restored.append(rel)
    if restore_modes:
        source = backup_dir / "modes.json"
        if source.is_file():
            target = data_dir / "modes.json"
            temp = target.with_name(target.name + ".restore.tmp")
            shutil.copyfile(source, temp)
            os.chmod(temp, 0o600)
            os.replace(temp, target)
            restored.append("modes.json")
    return {"ok": True, "restored": restored}


def _check_db(path: Path, expected_counts: dict | None) -> dict:
    if not path.is_file():
        raise ValueError("missing database: " + str(path.name))
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        integrity = [r[0] for r in conn.execute("PRAGMA integrity_check")]
        if integrity != ["ok"]:
            raise ValueError("sqlite integrity failure: " + path.name)
        fk = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk:
            raise ValueError("foreign key violation: " + path.name)
        tables = [
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        ]
        counts = {t: int(conn.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]) for t in tables}
    finally:
        conn.close()
    if expected_counts is not None:
        for table, count in expected_counts.items():
            if table in counts and counts[table] != count:
                raise ValueError(f"table count mismatch: {path.name}:{table}")
    return counts


def rehearse(
    backup_dir: str | Path,
    dest: str | Path,
    *,
    require_signature: bool = True,
    required_databases: tuple[str, ...] | None = None,
) -> dict:
    backup_dir = Path(backup_dir).resolve()
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise ValueError("restore destination must be new or empty")
    inventory = _verify_inventory(backup_dir, require_signature=require_signature)
    databases_inventory = inventory.get("databases")
    if not isinstance(databases_inventory, dict):
        raise ValueError("missing database inventory")
    required = set(required_databases or ("state.sqlite3",))
    if (
        "vault/publisher.sqlite3" in databases_inventory
        or (backup_dir / "site").is_dir()
        or (backup_dir / "vault" / "publisher.sqlite3").is_file()
    ):
        required.add("vault/publisher.sqlite3")
    if inventory.get("observer_included"):
        required.add("observer")
    for name in sorted(required):
        if name not in databases_inventory:
            raise ValueError("missing required database: " + name)
        rel = "observer/observations.sqlite3" if name == "observer" else name
        if not (backup_dir / rel).is_file():
            raise ValueError("missing required database: " + name)
    dest.mkdir(parents=True, exist_ok=True)
    # Copy only regular files and directories validated above.
    for path in sorted(backup_dir.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlink in backup")
        rel = path.relative_to(backup_dir)
        target = dest / rel
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    report: dict = {"ok": True, "discrepancies": []}
    databases = {}
    for rel, target_rel in (
        ("state.sqlite3", "state.sqlite3"),
        ("vault/archive.sqlite3", "vault/archive.sqlite3"),
        ("vault/publisher.sqlite3", "vault/publisher.sqlite3"),
    ):
        path = dest / target_rel
        if path.is_file() or rel in inventory.get("databases", {}):
            databases[rel] = _check_db(
                path, (inventory.get("databases", {}).get(rel) or {}).get("tables")
            )
    if "observer" in inventory.get("databases", {}):
        databases["observer"] = _check_db(
            dest / "observer" / "observations.sqlite3",
            inventory["databases"]["observer"].get("tables"),
        )
    report["databases"] = databases

    # Verify immutable raw evidence referenced by scan attempts.
    state_db = dest / "state.sqlite3"
    if state_db.is_file():
        conn = sqlite3.connect(state_db.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            for report_path, digest in conn.execute(
                "SELECT report_path, report_digest FROM scans "
                "WHERE report_path IS NOT NULL AND report_digest IS NOT NULL"
            ):
                path = dest / "raw" / report_path
                if not path.is_file() or _digest(path) != digest:
                    raise ValueError("raw report object missing or corrupted: " + report_path)
            queued = conn.execute("SELECT count(*) FROM queue WHERE failure IS NULL").fetchone()[0]
            leased = conn.execute("SELECT count(*) FROM queue WHERE lease IS NOT NULL").fetchone()[
                0
            ]
            expired = conn.execute(
                "SELECT count(*) FROM queue WHERE lease IS NOT NULL AND expires<=strftime('%Y-%m-%dT%H:%M:%SZ','now')"
            ).fetchone()[0]
            failed = conn.execute(
                "SELECT count(*) FROM queue WHERE failure IS NOT NULL"
            ).fetchone()[0]
            report["queue"] = {
                "queued": queued,
                "leased": leased,
                "expired_leases": expired,
                "failed": failed,
            }
        finally:
            conn.close()

    # Verify publisher evidence objects and aliases.
    pub_db = dest / "vault" / "publisher.sqlite3"
    site = dest / "site"
    if pub_db.is_file():
        conn = sqlite3.connect(pub_db.resolve().as_uri() + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            evidence_count = 0
            evidence_cols = {r[1] for r in conn.execute("PRAGMA table_info(evidence)")}
            for row in conn.execute("SELECT * FROM evidence"):
                evidence_count += 1
                path = site / row["path"]
                expected_digest = (
                    row["public_digest"]
                    if "public_digest" in evidence_cols and row["public_digest"]
                    else row["report"]
                )
                if not path.is_file() or _digest(path) != expected_digest:
                    raise ValueError("publisher evidence missing or corrupted: " + row["path"])
                bundle = site / (row["path"][:-5] + ".sigstore.json")
                if not bundle.is_file() or _digest(bundle) != row["bundle"]:
                    raise ValueError("publisher bundle missing or corrupted: " + row["path"])
            catalog = conn.execute("SELECT count(*) FROM catalog").fetchone()[0]
            generation = conn.execute("SELECT max(generation) FROM catalog").fetchone()[0]
            report["catalog"] = {
                "repositories": catalog,
                "evidence": evidence_count,
                "max_generation": generation,
            }
        finally:
            conn.close()
        if (site / "manifest.json").is_file():
            legacy = json.loads((site / "manifest.json").read_bytes())
            for shard in legacy.get("shards", {}).values():
                if not (site / shard).is_file():
                    raise ValueError("missing legacy search shard: " + shard)
        if (site / "v1" / "manifest.json").is_file():
            v1 = json.loads((site / "v1" / "manifest.json").read_bytes())
            if not (site / v1.get("search", "v1/search/index.json")).is_file():
                raise ValueError("missing v1 search index")
        # Re-render must be a no-op; a synthetic change must render.
        publisher = Publisher(pub_db, site)
        try:
            rerender = publisher.render()
            rerender_writes = publisher.last_stats.get("files_written", 0)
            report["rerender"] = {
                "repos_rendered": rerender,
                "files_written": rerender_writes,
            }
            if rerender_writes:
                raise ValueError("no-change rerender wrote files")
        finally:
            publisher.db.close()
        # Synthetic change in an isolated copy.
        with tempfile.TemporaryDirectory(prefix="rb-restore-synth-") as td:
            td_path = Path(td)
            shutil.copyfile(pub_db, td_path / "publisher.sqlite3")
            synthetic_site = td_path / "site"
            shutil.copytree(site, synthetic_site)
            synthetic = Publisher(td_path / "publisher.sqlite3", synthetic_site)
            try:
                synthetic.observe("synthetic/restore-check", "f" * 40)
                changed = synthetic.render()
                report["synthetic"] = {
                    "repos_rendered": changed,
                    "files_written": synthetic.last_stats.get("files_written", 0),
                }
                if changed != 1:
                    raise ValueError("synthetic change did not render")
            finally:
                synthetic.db.close()
    report["files"] = len(inventory.get("files", []))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--dest", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--restore-data", action="store_true")
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--restore-databases", action="store_true")
    parser.add_argument("--restore-modes", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.verify_only:
            inventory = verify_inventory(args.backup)
            report = {
                "ok": True,
                "files": len(inventory.get("files", [])),
                "databases": sorted(inventory.get("databases", {})),
            }
        elif args.restore_data:
            if args.data_dir is None:
                parser.error("--restore-data requires --data-dir")
            report = restore_runtime_data(
                args.backup,
                args.data_dir,
                restore_databases=args.restore_databases,
                restore_modes=args.restore_modes,
            )
        else:
            if args.dest is None:
                parser.error("--dest is required unless --verify-only or --restore-data")
            report = rehearse(args.backup, args.dest)
    except (ValueError, OSError, sqlite3.Error, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
