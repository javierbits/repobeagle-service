"""CLI for private historical preservation before Oracle cutover."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from rb_service import preservation
from rb_service.sqlcompat import DBError


def _load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_bytes())
    except OSError as exc:
        raise preservation.PreservationError(f"unable to read {path.name}") from exc
    except ValueError as exc:
        raise preservation.PreservationError(f"invalid JSON in {path.name}") from exc
    if not isinstance(value, dict):
        raise preservation.PreservationError(f"{path.name} must contain a JSON object")
    return value


def _extra_roots(values: list[str]) -> list[tuple[str, Path] | Path]:
    roots: list[tuple[str, Path] | Path] = []
    for value in values:
        if "=" in value and not value.startswith("="):
            label, _, raw_path = value.partition("=")
            if not raw_path:
                raise preservation.PreservationError("--extra-root requires LABEL=PATH or PATH")
            roots.append((label, Path(raw_path)))
        else:
            roots.append(Path(value))
    return roots


def _connect(args):
    return preservation.connect_private_db(
        args.private_db, dsn_env=getattr(args, "dsn_env", "RB_ORACLE_HISTORY_MYSQL_DSN")
    )


def cmd_inventory(args) -> int:
    capacity = _load_json(args.capacity)
    freeze = _load_json(args.freeze_attestation) if args.freeze_attestation else None
    doc = preservation.build_inventory(
        service_backup=args.service_backup,
        capacity=capacity,
        legacy_repo=args.legacy_repo,
        legacy_commit=args.legacy_commit,
        observer_dir=args.observer_dir,
        extra_roots=_extra_roots(args.extra_root),
        discovery_roots=[Path(value) for value in args.discovery_root],
        freeze=freeze,
        now=args.now,
    )
    written = preservation._write_signed_inventory(args.out, doc)
    result = {
        "ok": doc["ok"],
        "inventory": written["inventory"],
        "inventory_digest": written["inventory_digest"],
        "counts": doc["counts"],
        "capacity": (doc.get("capacity") or {}).get("summary", {}),
        "blocking_issues": doc.get("blocking_issues", []),
    }
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if doc["ok"] else 1


def cmd_verify(args) -> int:
    doc, _, digest = preservation.load_signed_inventory(args.inventory)
    blockers = list(doc.get("blocking_issues") or [])
    blockers.extend(preservation.verify_inventory_sources(doc))
    result = {
        "ok": not blockers,
        "inventory_digest": digest,
        "counts": doc.get("counts", {}),
        "blockers": blockers,
    }
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if not blockers else 1


def cmd_import(args) -> int:
    conn = _connect(args)
    try:
        result = preservation.import_inventory(
            conn,
            args.inventory,
            now=args.now,
            refresh_existing=bool(getattr(args, "refresh_existing", False)),
            verify_existing_blobs=not bool(getattr(args, "skip_existing_blob_verify", False)),
        )
    finally:
        conn.close()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


def cmd_reconcile(args) -> int:
    conn = _connect(args)
    try:
        doc, _, digest = preservation.load_signed_inventory(args.inventory)
        result = preservation.reconcile_database(conn, doc)
        result["inventory_digest"] = digest
    finally:
        conn.close()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["ok"] else 1


def cmd_restore(args) -> int:
    conn = _connect(args)
    try:
        result = preservation.restore_archive(conn, args.inventory, args.dest, now=args.now)
    finally:
        conn.close()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


def cmd_cutover_check(args) -> int:
    conn = _connect(args)
    try:
        result = preservation.cutover_check(
            conn, args.inventory, restore_dir=args.restore_dir, now=args.now
        )
    finally:
        conn.close()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["ready"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    inventory = sub.add_parser("inventory", help="inventory all historical sources read-only")
    inventory.add_argument("--service-backup", type=Path, required=True)
    inventory.add_argument("--legacy-repo", type=Path, required=True)
    inventory.add_argument("--legacy-commit", required=True)
    inventory.add_argument("--capacity", type=Path, required=True)
    inventory.add_argument("--observer-dir", type=Path)
    inventory.add_argument("--extra-root", action="append", default=[])
    inventory.add_argument("--discovery-root", action="append", default=[])
    inventory.add_argument("--freeze-attestation", type=Path)
    inventory.add_argument("--out", type=Path, required=True)
    inventory.add_argument("--now")
    inventory.set_defaults(func=cmd_inventory)

    verify = sub.add_parser("verify", help="verify signed inventory and current source files")
    verify.add_argument("--inventory", type=Path, required=True)
    verify.set_defaults(func=cmd_verify)

    for name, func in (
        ("import", cmd_import),
        ("reconcile", cmd_reconcile),
        ("restore", cmd_restore),
        ("cutover-check", cmd_cutover_check),
    ):
        command = sub.add_parser(name)
        command.add_argument("--inventory", type=Path, required=True)
        command.add_argument("--private-db", type=Path)
        command.add_argument("--dsn-env", default="RB_ORACLE_HISTORY_MYSQL_DSN")
        if name == "restore":
            command.add_argument("--dest", type=Path, required=True)
        if name == "cutover-check":
            command.add_argument("--restore-dir", type=Path)
        if name in ("import", "restore", "cutover-check"):
            command.add_argument("--now")
        if name == "import":
            command.add_argument(
                "--refresh-existing",
                action="store_true",
                help="refresh mutable historical rows from a newer signed inventory",
            )
            command.add_argument(
                "--skip-existing-blob-verify",
                action="store_true",
                help="skip re-reading already stored blobs during incremental import",
            )
        command.set_defaults(func=func)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (preservation.PreservationError, DBError, ValueError, OSError, sqlite3.Error) as exc:
        blockers = getattr(exc, "blockers", None)
        result = {"ok": False, "error": str(exc)}
        if blockers:
            result["blockers"] = blockers
        print(json.dumps(result, sort_keys=True, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
