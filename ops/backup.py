"""Coordinated private backup of service, vault, publication and observer state."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from rb_service.pilot import usage

GIB = 1024**3
SQLITE_DBS = (
    ("state.sqlite3", "state.sqlite3"),
    ("vault/archive.sqlite3", "vault/archive.sqlite3"),
    ("vault/publisher.sqlite3", "vault/publisher.sqlite3"),
)
COPY_DIRS = ("raw", "site", "tools", "vault/objects", "vault/imports", "vault/quarantine")
COPY_FILES = ("spec.json", "snapshot", "import.json", "modes.json")


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _backup_sqlite(source: Path, target: Path) -> dict:
    target.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst)
        integrity = [r[0] for r in dst.execute("PRAGMA integrity_check")]
        if integrity != ["ok"]:
            raise RuntimeError("backup integrity check failed")
        tables = [
            r[0]
            for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        ]
        counts = {t: int(dst.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]) for t in tables}
    finally:
        dst.close()
        src.close()
    return {"integrity": "ok", "tables": counts}


def backup(
    data_dir: Path,
    dest: Path,
    *,
    observer_dir: Path | None = None,
    source_commit: str | None = None,
    now: str | None = None,
    reserve_gib: int = 32,
    lock_held: bool = False,
    require_signature: bool = False,
) -> dict:
    data_dir = data_dir.resolve()
    dest = dest.resolve()
    key = os.environ.get("RB_BACKUP_SIGNING_KEY")
    if require_signature and not key:
        raise ValueError("signed backup requires RB_BACKUP_SIGNING_KEY")
    if not dest.is_dir():
        raise ValueError("backup destination must be an existing directory")
    if dest.is_relative_to(data_dir):
        raise ValueError("backup destination must be outside data directory")
    lock_path = data_dir / "writer.lock"
    lock_handle = lock_path.open("a+") if data_dir.is_dir() and not lock_held else None
    if lock_handle is not None:
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            lock_handle.close()
            raise RuntimeError("writer is busy") from exc
    try:
        if not (data_dir / "state.sqlite3").is_file():
            raise ValueError("missing required database: state.sqlite3")
        if (data_dir / "vault").is_dir() and not (
            data_dir / "vault" / "publisher.sqlite3"
        ).is_file():
            raise ValueError("missing required database: vault/publisher.sqlite3")
        if observer_dir is not None and not (observer_dir / "observations.sqlite3").is_file():
            raise ValueError("missing observer database")
        need = usage(data_dir) if data_dir.is_dir() else 0
        free = shutil.disk_usage(dest).free
        if free < need + max(0, int(reserve_gib)) * GIB:
            raise RuntimeError("insufficient space for backup and reserve")
        out = Path(tempfile.mkdtemp(prefix="repobeagle-backup-", dir=dest))
        databases = {}
        for rel, target_rel in SQLITE_DBS:
            source = data_dir / rel
            if source.is_file():
                databases[rel] = _backup_sqlite(source, out / target_rel)
        observer_db = None
        if observer_dir is not None:
            source = observer_dir / "observations.sqlite3"
            if source.is_file():
                observer_db = "observer/observations.sqlite3"
                databases["observer"] = _backup_sqlite(source, out / observer_db)
        for rel in COPY_DIRS:
            source = data_dir / rel
            if source.is_dir():
                shutil.copytree(
                    source,
                    out / rel,
                    ignore=shutil.ignore_patterns("*.sqlite3", "*.sqlite3-*", "*-wal", "*-shm"),
                    symlinks=False,
                )
        for rel in COPY_FILES:
            source = data_dir / rel
            if source.is_file():
                target = out / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
        files = []
        for path in sorted(out.rglob("*")):
            if not path.is_file() or path.name == "inventory.json":
                continue
            rel = path.relative_to(out).as_posix()
            files.append({"path": rel, "size": path.stat().st_size, "sha256": _digest(path)})
        inventory = {
            "schema": "service-backup",
            "schema_version": 1,
            "created_at": now or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_commit": source_commit,
            "databases": databases,
            "observer_included": observer_db is not None,
            "files": files,
            "counts": {"files": len(files), "bytes": sum(f["size"] for f in files)},
        }
        data = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
        (out / "inventory.json").write_bytes(data)
        inventory_digest = hashlib.sha256(data).hexdigest()
        if key:
            signature = hmac.new(key.encode(), data, hashlib.sha256).hexdigest()
            (out / "inventory.sig").write_text(signature + "\n")
        (out / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  inventory.json\n")
        return {
            "backup": str(out),
            "files": len(files),
            "bytes": sum(f["size"] for f in files),
            "observer_included": observer_db is not None,
            "signed": bool(key),
            "inventory_digest": inventory_digest,
        }
    finally:
        if lock_handle is not None:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            lock_handle.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--observer-dir", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--now")
    parser.add_argument("--reserve-gib", type=int, default=32)
    parser.add_argument("--lock-held", action="store_true")
    parser.add_argument("--require-signature", action="store_true")
    args = parser.parse_args(argv)
    print(
        json.dumps(
            backup(
                args.data_dir,
                args.dest,
                observer_dir=args.observer_dir,
                source_commit=args.commit,
                now=args.now,
                reserve_gib=args.reserve_gib,
                lock_held=args.lock_held,
                require_signature=args.require_signature,
            ),
            sort_keys=True,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
