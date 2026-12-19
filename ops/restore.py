"""Restore a sealed backup into a clean directory and rehearse recovery."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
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


def _verify_inventory_bytes(
    backup_dir: Path, *, require_signature: bool = True
) -> tuple[dict, bytes]:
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
    databases = inventory.get("databases")
    if not isinstance(databases, dict):
        raise ValueError("missing database inventory")
    recognized_databases = {
        "state.sqlite3",
        "vault/archive.sqlite3",
        "vault/publisher.sqlite3",
        "observer/observations.sqlite3",
    }
    declared_files = set()
    for name, meta in databases.items():
        rel = "observer/observations.sqlite3" if name == "observer" else name
        if rel not in recognized_databases:
            raise ValueError("unknown declared database: " + str(name))
        if rel not in expected_files:
            raise ValueError("missing required database: " + str(name))
        declared_files.add(rel)
        if (
            not isinstance(meta, dict)
            or meta.get("integrity") != "ok"
            or not isinstance(meta.get("tables"), dict)
            or not meta["tables"]
        ):
            raise ValueError("invalid database inventory: " + str(name))
        for table, count in meta["tables"].items():
            if (
                not isinstance(table, str)
                or not table
                or not isinstance(count, int)
                or isinstance(count, bool)
                or count < 0
            ):
                raise ValueError("invalid database table count inventory")
    undeclared = sorted(recognized_databases & set(expected_files) - declared_files)
    if undeclared:
        raise ValueError("database file missing from database inventory: " + undeclared[0])
    return inventory, data


def _verify_inventory(backup_dir: Path, *, require_signature: bool = True) -> dict:
    return _verify_inventory_bytes(backup_dir, require_signature=require_signature)[0]


def verify_inventory(backup_dir: str | Path, *, require_signature: bool = True) -> dict:
    """Verify a sealed backup inventory, signatures and every file digest."""
    return _verify_inventory(Path(backup_dir).resolve(), require_signature=require_signature)


def verify_inventory_with_digest(
    backup_dir: str | Path, *, require_signature: bool = True
) -> tuple[dict, str]:
    inventory, data = _verify_inventory_bytes(
        Path(backup_dir).resolve(), require_signature=require_signature
    )
    return inventory, hashlib.sha256(data).hexdigest()


def _atomic_copy(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + f".restore-{os.getpid()}.tmp")
    try:
        shutil.copyfile(source, temp)
        os.chmod(temp, 0o600)
        os.replace(temp, target)
    finally:
        if temp.exists():
            temp.unlink()


def restore_previous(rollback_dir: str | Path, data_dir: str | Path) -> dict:
    """Restore the exact pre-restore runtime files saved in a rollback dir.

    The complete manifest, saved files and digests are validated and staged
    before any live file is touched.
    """
    allowed_targets = {
        "state.sqlite3",
        "vault/archive.sqlite3",
        "vault/publisher.sqlite3",
        "modes.json",
    }
    rollback_dir = Path(rollback_dir).resolve()
    data_dir = Path(data_dir).resolve()
    manifest_path = rollback_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("missing restore rollback manifest")
    try:
        manifest = json.loads(manifest_path.read_bytes())
    except ValueError as exc:
        raise ValueError("invalid restore rollback manifest") from exc
    targets = manifest.get("targets")
    files = manifest.get("files")
    digests = manifest.get("digests")
    absent_targets = manifest.get("absent_targets")
    if (
        not isinstance(targets, list)
        or not isinstance(files, list)
        or not isinstance(digests, dict)
        or not isinstance(absent_targets, list)
    ):
        raise ValueError("invalid restore rollback manifest")
    target_set = set()
    for rel in targets:
        if not isinstance(rel, str) or rel not in allowed_targets or rel in target_set:
            raise ValueError("unsafe restore target")
        target_set.add(rel)
    absent_set = set()
    for rel in absent_targets:
        if not isinstance(rel, str) or rel not in target_set or rel in absent_set:
            raise ValueError("invalid absent rollback target")
        absent_set.add(rel)
    file_set = set()
    for candidate in files:
        if (
            not isinstance(candidate, str)
            or candidate.startswith("/")
            or ".." in candidate.split("/")
        ):
            raise ValueError("unsafe restore rollback file")
        if candidate in file_set:
            raise ValueError("duplicate restore rollback file")
        base = candidate
        sidecar = False
        for suffix in ("-wal", "-shm"):
            if candidate.endswith(suffix):
                base = candidate[: -len(suffix)]
                sidecar = True
                break
        if base not in target_set:
            raise ValueError("rollback file does not match a restore target")
        if sidecar and not base.endswith(".sqlite3"):
            raise ValueError("rollback sidecar does not match a sqlite target")
        file_set.add(candidate)
    if set(digests) != file_set:
        raise ValueError("rollback digest inventory does not match files")
    present_targets = {candidate for candidate in file_set if candidate in target_set}
    if present_targets & absent_set:
        raise ValueError("rollback target both present and absent")
    if target_set != present_targets | absent_set:
        raise ValueError("rollback manifest target coverage mismatch")
    for candidate in files:
        expected = digests.get(candidate)
        source = rollback_dir / candidate
        if (
            not isinstance(expected, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected)
            or not source.is_file()
            or _digest(source) != expected
        ):
            raise ValueError("restore rollback file missing or corrupted: " + candidate)
    stage = Path(tempfile.mkdtemp(prefix=".restore-compensate-", dir=data_dir))
    try:
        os.chmod(stage, 0o700)
        for candidate in sorted(file_set):
            staged = stage / candidate
            staged.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(rollback_dir / candidate, staged)
            os.chmod(staged, 0o600)
            if _digest(staged) != digests[candidate]:
                raise ValueError("staged rollback digest mismatch: " + candidate)
        for rel in targets:
            candidates = (rel, rel + "-wal", rel + "-shm") if rel.endswith(".sqlite3") else (rel,)
            if rel in absent_set:
                for candidate in candidates:
                    if candidate not in file_set:
                        path = data_dir / candidate
                        if path.is_file():
                            path.unlink()
                for candidate in candidates:
                    if candidate in file_set:
                        _atomic_copy(stage / candidate, data_dir / candidate)
                continue
            if rel.endswith(".sqlite3"):
                for suffix in ("-wal", "-shm"):
                    sidecar = rel + suffix
                    if sidecar not in file_set:
                        path = data_dir / sidecar
                        if path.is_file():
                            path.unlink()
            _atomic_copy(stage / rel, data_dir / rel)
            if rel.endswith(".sqlite3"):
                for suffix in ("-wal", "-shm"):
                    sidecar = rel + suffix
                    if sidecar in file_set:
                        _atomic_copy(stage / sidecar, data_dir / sidecar)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return {"ok": True, "restored": targets}


def discard_rollback(rollback_dir: str | Path) -> dict:
    path = Path(rollback_dir).resolve()
    if not path.name.startswith(".restore-rollback-"):
        raise ValueError("not a restore rollback directory")
    if path.exists():
        shutil.rmtree(path)
    return {"ok": True, "discarded": str(path)}


def restore_runtime_data(
    backup_dir: str | Path,
    data_dir: str | Path,
    *,
    require_signature: bool = True,
    restore_databases: bool = True,
    restore_modes: bool = True,
    keep_rollback: bool = False,
    expected_inventory_digest: str | None = None,
) -> dict:
    """Transactionally restore verified runtime databases/config from a backup.

    Only called by an operator rollback while all writers are stopped and the
    exclusive writer lock is held. All replacements are staged and validated
    before any live file changes; the previous files and sidecars are kept in
    a rollback directory until the caller commits or compensates.
    """
    backup_dir = Path(backup_dir).resolve()
    data_dir = Path(data_dir).resolve()
    inventory, inventory_bytes = _verify_inventory_bytes(
        backup_dir, require_signature=require_signature
    )
    inventory_digest = hashlib.sha256(inventory_bytes).hexdigest()
    if expected_inventory_digest is not None and inventory_digest != expected_inventory_digest:
        raise ValueError("backup inventory digest mismatch")
    if not data_dir.is_dir():
        raise ValueError("data directory missing")
    inventory_files = {
        item["path"]: item
        for item in inventory.get("files", [])
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    targets: list[str] = []
    if restore_databases:
        databases = inventory.get("databases")
        if not isinstance(databases, dict) or "state.sqlite3" not in databases:
            raise ValueError("backup missing state.sqlite3")
        allowed_databases = {
            "state.sqlite3",
            "vault/archive.sqlite3",
            "vault/publisher.sqlite3",
            "observer",
        }
        unknown_databases = set(databases) - allowed_databases
        if unknown_databases:
            raise ValueError("unknown declared database: " + sorted(unknown_databases)[0])
        for rel in ("state.sqlite3", "vault/archive.sqlite3", "vault/publisher.sqlite3"):
            if rel in databases:
                if not (backup_dir / rel).is_file():
                    raise ValueError("missing declared database: " + rel)
                if not isinstance((databases.get(rel) or {}).get("tables"), dict):
                    raise ValueError("missing table inventory for database: " + rel)
                targets.append(rel)
    if restore_modes:
        targets.append("modes.json")
    if not targets:
        return {
            "ok": True,
            "restored": [],
            "inventory_digest": inventory_digest,
            "rollback_dir": None,
        }
    stage = Path(tempfile.mkdtemp(prefix=".restore-stage-", dir=data_dir))
    rollback = Path(tempfile.mkdtemp(prefix=".restore-rollback-", dir=data_dir))
    preserve_rollback = False
    try:
        os.chmod(stage, 0o700)
        os.chmod(rollback, 0o700)
        deletion_targets = {
            rel for rel in targets if rel == "modes.json" and not (backup_dir / rel).is_file()
        }
        for rel in targets:
            if rel in deletion_targets:
                continue
            staged = stage / rel
            staged.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(backup_dir / rel, staged)
            os.chmod(staged, 0o600)
            expected_file = inventory_files.get(rel)
            if expected_file is None:
                raise ValueError("declared restore file missing from inventory: " + rel)
            if (
                staged.stat().st_size != expected_file["size"]
                or _digest(staged) != expected_file["sha256"]
            ):
                raise ValueError("staged restore file digest mismatch: " + rel)
            if rel.endswith(".sqlite3"):
                expected = (inventory.get("databases", {}).get(rel) or {}).get("tables")
                if not isinstance(expected, dict):
                    raise ValueError("missing table inventory for database: " + rel)
                _check_db(staged, expected)
        manifest = {"targets": targets, "files": [], "digests": {}, "absent_targets": []}
        for rel in targets:
            candidates = (rel, rel + "-wal", rel + "-shm") if rel.endswith(".sqlite3") else (rel,)
            for candidate in candidates:
                current = data_dir / candidate
                if current.is_file():
                    saved = rollback / candidate
                    saved.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(current, saved)
                    os.chmod(saved, 0o600)
                    manifest["files"].append(candidate)
                    manifest["digests"][candidate] = _digest(saved)
        present_targets = {
            candidate for candidate in manifest["files"] if candidate in set(targets)
        }
        manifest["absent_targets"] = sorted(set(targets) - present_targets)
        (rollback / "manifest.json").write_text(
            json.dumps(manifest, sort_keys=True), encoding="utf-8"
        )
        try:
            for rel in targets:
                target = data_dir / rel
                if rel in deletion_targets:
                    if target.exists() or target.is_symlink():
                        target.unlink()
                    continue
                for suffix in ("-wal", "-shm"):
                    sidecar = Path(str(target) + suffix)
                    if sidecar.exists():
                        sidecar.unlink()
                _atomic_copy(stage / rel, target)
        except Exception:
            try:
                restore_previous(rollback, data_dir)
            except Exception as restore_exc:
                preserve_rollback = True
                raise RuntimeError(
                    f"restore failed and compensation failed; rollback preserved at {rollback}: {restore_exc}"
                ) from restore_exc
            raise
        if not keep_rollback:
            shutil.rmtree(rollback, ignore_errors=True)
            rollback_result = None
        else:
            rollback_result = str(rollback)
        return {
            "ok": True,
            "restored": targets,
            "inventory_digest": inventory_digest,
            "rollback_dir": rollback_result,
        }
    except Exception:
        if not preserve_rollback:
            shutil.rmtree(rollback, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)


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
        if set(counts) != set(expected_counts):
            missing = sorted(set(expected_counts) - set(counts))
            extra = sorted(set(counts) - set(expected_counts))
            raise ValueError(
                f"table set mismatch: {path.name}: "
                + (f"missing {missing[0]}" if missing else f"unexpected {extra[0]}")
            )
        for table, count in expected_counts.items():
            if counts[table] != count:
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
                quarantined = "quarantined" in evidence_cols and bool(row["quarantined"])
                base = pub_db.parent / "quarantine" if quarantined else site
                path = base / row["path"]
                expected_digest = (
                    row["public_digest"]
                    if "public_digest" in evidence_cols and row["public_digest"]
                    else row["report"]
                )
                if not path.is_file() or _digest(path) != expected_digest:
                    raise ValueError("publisher evidence missing or corrupted: " + row["path"])
                bundle = base / (row["path"][:-5] + ".sigstore.json")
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
    parser.add_argument("--backup", type=Path)
    parser.add_argument("--dest", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--restore-data", action="store_true")
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--restore-databases", action="store_true")
    parser.add_argument("--restore-modes", action="store_true")
    parser.add_argument("--keep-rollback", action="store_true")
    parser.add_argument("--expected-inventory-digest")
    parser.add_argument("--restore-previous", type=Path)
    parser.add_argument("--discard-rollback", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.restore_previous is not None:
            if args.data_dir is None:
                parser.error("--restore-previous requires --data-dir")
            report = restore_previous(args.restore_previous, args.data_dir)
        elif args.discard_rollback is not None:
            report = discard_rollback(args.discard_rollback)
        elif args.verify_only:
            if args.backup is None:
                parser.error("--verify-only requires --backup")
            inventory = verify_inventory(args.backup)
            report = {
                "ok": True,
                "files": len(inventory.get("files", [])),
                "databases": sorted(inventory.get("databases", {})),
            }
        elif args.restore_data:
            if args.backup is None or args.data_dir is None:
                parser.error("--restore-data requires --backup and --data-dir")
            report = restore_runtime_data(
                args.backup,
                args.data_dir,
                restore_databases=args.restore_databases,
                restore_modes=args.restore_modes,
                keep_rollback=args.keep_rollback,
                expected_inventory_digest=args.expected_inventory_digest,
            )
        else:
            if args.backup is None or args.dest is None:
                parser.error(
                    "--dest and --backup are required unless --verify-only, "
                    "--restore-data, --restore-previous or --discard-rollback"
                )
            report = rehearse(args.backup, args.dest)
    except (ValueError, OSError, sqlite3.Error, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
