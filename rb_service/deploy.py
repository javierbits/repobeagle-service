"""Versioned immutable release directories with verification and atomic switch."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

RELEASE_MANIFEST = "release.json"
RELEASE_SCHEMA = "service-release"
RELEASE_SCHEMA_VERSION = 1
ALLOWED_PATTERNS = (
    "rb_service/*.py",
    "rb_service/providers/*.py",
    "ops/*.py",
    "ops/*.sh",
    "ops/*.service",
    "ops/*.timer",
    "ops/spec.json",
    "ops/modes.example.json",
    "ops/tools/index-*.txt",
)


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for pattern in ALLOWED_PATTERNS:
        for path in sorted(root.glob(pattern)):
            if path.is_symlink() or not path.is_file():
                continue
            files.append(path)
    return files


def _verify_git_commit(root: Path, files: list[Path], commit: str) -> None:
    try:
        inside = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        inside = None
    if inside is None or inside.returncode != 0 or inside.stdout.strip() != "true":
        raise ValueError("not a git checkout; cannot verify commit")
    head = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if head.returncode != 0:
        raise ValueError("cannot resolve git HEAD")
    head_sha = head.stdout.strip()
    if not (head_sha == commit or head_sha.startswith(commit)):
        raise ValueError("commit does not match checkout HEAD")
    tree = subprocess.run(
        ["git", "-C", str(root), "ls-tree", "-r", "--name-only", "HEAD", "--", "rb_service", "ops"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if tree.returncode != 0:
        raise ValueError("cannot list tracked release files")
    tracked = {
        rel
        for rel in (line.strip() for line in tree.stdout.splitlines())
        if rel and any(PurePosixPath(rel).match(pattern) for pattern in ALLOWED_PATTERNS)
    }
    present = {f.relative_to(root).as_posix() for f in files}
    missing = sorted(tracked - present)
    if missing:
        raise ValueError("tracked release file missing from checkout: " + missing[0])
    dirty = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--",
            "rb_service",
            "ops",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if dirty.returncode != 0:
        raise ValueError("cannot inspect working tree")
    if dirty.stdout.strip():
        raise ValueError("working tree has uncommitted release files")


def stage_release(
    root: str | Path,
    dest: str | Path,
    *,
    commit: str,
    created_at: str | None = None,
    allow_unverified: bool = False,
) -> dict[str, Any]:
    root = Path(root).resolve()
    dest = Path(dest)
    if not commit or len(commit) < 7:
        raise ValueError("a full or short commit is required")
    if dest.exists() and any(dest.iterdir()):
        raise ValueError("release destination is not empty")
    files = _collect_files(root)
    if not files:
        raise ValueError("no release files found")
    if not allow_unverified:
        _verify_git_commit(root, files, commit)
    dest.mkdir(parents=True, exist_ok=True)
    manifest_files: dict[str, dict[str, Any]] = {}
    for source in files:
        rel = source.relative_to(root).as_posix()
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        os.chmod(target, 0o600)
        manifest_files[rel] = {
            "sha256": _digest(target),
            "size": target.stat().st_size,
        }
    manifest = {
        "schema": RELEASE_SCHEMA,
        "schema_version": RELEASE_SCHEMA_VERSION,
        "commit": commit,
        "created_at": created_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": dict(sorted(manifest_files.items())),
    }
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    (dest / RELEASE_MANIFEST).write_bytes(data)
    os.chmod(dest / RELEASE_MANIFEST, 0o600)
    verify_release(dest)
    return manifest


def verify_release(
    release_dir: str | Path,
    *,
    allow_proc_fd: bool = False,
    manifest_bytes: bytes | None = None,
) -> dict[str, Any]:
    release_dir = Path(release_dir)
    proc_fd = allow_proc_fd and bool(re.fullmatch(r"/proc/self/fd/[0-9]+", str(release_dir)))
    if release_dir.is_symlink() and not proc_fd:
        raise ValueError("release directory must not be a symlink")
    manifest_path = release_dir / RELEASE_MANIFEST
    if not manifest_path.is_file():
        raise ValueError("partial or incomplete release: missing manifest")
    try:
        current_manifest = manifest_path.read_bytes()
        if manifest_bytes is not None and current_manifest != manifest_bytes:
            raise ValueError("release manifest changed during validation")
        manifest = json.loads(manifest_bytes if manifest_bytes is not None else current_manifest)
    except (OSError, ValueError) as exc:
        raise ValueError("invalid release manifest") from exc
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema") != RELEASE_SCHEMA
        or manifest.get("schema_version") != RELEASE_SCHEMA_VERSION
        or not isinstance(manifest.get("files"), dict)
        or not manifest.get("commit")
    ):
        raise ValueError("invalid release manifest")
    expected = manifest["files"]
    actual = set()
    for path in release_dir.rglob("*"):
        if path.is_symlink():
            raise ValueError("symlink in release")
        if path.is_file():
            rel = path.relative_to(release_dir).as_posix()
            if rel == RELEASE_MANIFEST:
                continue
            actual.add(rel)
    unknown = sorted(actual - set(expected))
    if unknown:
        raise ValueError("unknown file in release: " + unknown[0])
    missing = sorted(set(expected) - actual)
    if missing:
        raise ValueError("missing file in release: " + missing[0])
    for rel, meta in expected.items():
        path = release_dir / rel
        if not isinstance(meta, dict):
            raise ValueError("invalid release file entry")
        if path.stat().st_size != meta.get("size") or _digest(path) != meta.get("sha256"):
            raise ValueError("release file hash mismatch: " + rel)
    return manifest


def check_spec(release_dir: str | Path, data_spec: str | Path) -> None:
    release_spec = Path(release_dir) / "ops" / "spec.json"
    data_spec = Path(data_spec)
    if not release_spec.is_file() or not data_spec.is_file():
        raise ValueError("missing spec for comparison")
    try:
        a = json.loads(release_spec.read_bytes())
        b = json.loads(data_spec.read_bytes())
    except ValueError as exc:
        raise ValueError("invalid spec JSON") from exc
    if a != b:
        raise ValueError("spec mismatch between release and data directory")


def _release_path(releases_root: Path, release_id: str) -> Path:
    if not isinstance(release_id, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", release_id
    ):
        raise ValueError("invalid release id")
    return releases_root / release_id


def _digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _open_release_dir(releases_root: Path, release_id: str, expected_fd: int | None) -> int:
    root_fd = os.open(releases_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        target_fd = os.open(
            release_id,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=root_fd,
        )
    finally:
        os.close(root_fd)
    if expected_fd is not None and not os.path.samestat(os.fstat(target_fd), os.fstat(expected_fd)):
        os.close(target_fd)
        raise ValueError("release directory changed during validation")
    return target_fd


def _restore_current(current: Path, previous: str | None) -> None:
    temp_link = current.parent / f".current-restore-{os.getpid()}"
    if temp_link.exists() or temp_link.is_symlink():
        temp_link.unlink()
    if previous is None:
        if current.exists() or current.is_symlink():
            current.unlink()
        return
    os.symlink(previous, temp_link)
    os.replace(temp_link, current)


def switch_release(
    data_dir: str | Path,
    release_id: str,
    *,
    allow_legacy: bool = False,
    expected_manifest_digest: str | None = None,
    expected_fd: int | None = None,
) -> dict[str, Any]:
    data_dir = Path(data_dir).resolve()
    releases_root = data_dir / "releases"
    if releases_root.is_symlink():
        raise ValueError("releases root must not be a symlink")
    target = _release_path(releases_root, release_id)
    if target.is_symlink():
        raise ValueError("release directory must not be a symlink")
    if expected_manifest_digest is not None and not re.fullmatch(
        r"[0-9a-f]{64}", expected_manifest_digest
    ):
        raise ValueError("invalid expected manifest digest")
    if expected_fd is not None and (not isinstance(expected_fd, int) or expected_fd < 0):
        raise ValueError("invalid expected release descriptor")
    target_fd = None
    try:
        if expected_fd is not None:
            target_fd = _open_release_dir(releases_root, release_id, expected_fd)
            manifest_fd = os.open(
                RELEASE_MANIFEST,
                os.O_RDONLY | os.O_NOFOLLOW,
                dir_fd=target_fd,
            )
            with os.fdopen(manifest_fd, "rb") as handle:
                manifest_raw = handle.read(1024 * 1024 + 1)
            manifest = verify_release(
                f"/proc/self/fd/{target_fd}",
                allow_proc_fd=True,
                manifest_bytes=manifest_raw,
            )
        else:
            manifest_raw = (target / RELEASE_MANIFEST).read_bytes()
            manifest = verify_release(target, manifest_bytes=manifest_raw)
        verified_manifest_digest = _digest_bytes(manifest_raw)
        if expected_manifest_digest and verified_manifest_digest != expected_manifest_digest:
            raise ValueError("release manifest changed during validation")
    except Exception:
        if target_fd is not None:
            os.close(target_fd)
        raise
    try:
        if (
            target.resolve().parent != releases_root.resolve()
            or target.resolve().name != release_id
        ):
            raise ValueError("release directory escapes releases root")
        current = data_dir / "current"
        legacy = data_dir / "app"
        if current.exists() or current.is_symlink():
            if not current.is_symlink():
                raise ValueError("current is not a managed symlink")
        elif legacy.exists() and not allow_legacy:
            raise ValueError("legacy app directory exists; migrate explicitly")
        previous = os.readlink(current) if current.is_symlink() else None
        temp_link = data_dir / f".current-{os.getpid()}"
        if temp_link.exists() or temp_link.is_symlink():
            temp_link.unlink()
        try:
            if target_fd is not None:
                check_fd = _open_release_dir(releases_root, release_id, expected_fd)
                os.close(check_fd)
            os.symlink(os.path.join("releases", release_id), temp_link)
            os.replace(temp_link, current)
            activated = os.open(current, os.O_RDONLY | os.O_DIRECTORY)
            try:
                if target_fd is not None and not os.path.samestat(
                    os.fstat(activated), os.fstat(target_fd)
                ):
                    raise ValueError("release activation changed during switch")
                activated_manifest_fd = os.open(
                    RELEASE_MANIFEST,
                    os.O_RDONLY | os.O_NOFOLLOW,
                    dir_fd=activated,
                )
                with os.fdopen(activated_manifest_fd, "rb") as handle:
                    activated_manifest = handle.read(1024 * 1024 + 1)
                if (
                    activated_manifest != manifest_raw
                    or _digest_bytes(activated_manifest) != verified_manifest_digest
                    or (
                        expected_manifest_digest
                        and _digest_bytes(activated_manifest) != expected_manifest_digest
                    )
                ):
                    raise ValueError("release activation changed during switch")
                verify_release(
                    f"/proc/self/fd/{activated}",
                    allow_proc_fd=True,
                    manifest_bytes=manifest_raw,
                )
            finally:
                os.close(activated)
        except Exception:
            _restore_current(current, previous)
            raise
    finally:
        if target_fd is not None:
            os.close(target_fd)
    return {"release_id": release_id, "commit": manifest["commit"]}


def rollback_release(
    data_dir: str | Path,
    release_id: str,
    *,
    expected_manifest_digest: str | None = None,
    expected_fd: int | None = None,
) -> dict[str, Any]:
    return switch_release(
        data_dir,
        release_id,
        allow_legacy=True,
        expected_manifest_digest=expected_manifest_digest,
        expected_fd=expected_fd,
    )


def _write_atomic_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(handle.name, 0o600)
    os.replace(handle.name, path)


def render_units(source_ops: str | Path, data_dir: str | Path) -> dict[str, str]:
    source_ops = Path(source_ops).resolve()
    data_dir = Path(data_dir).resolve()
    if "\n" in str(data_dir) or "\r" in str(data_dir):
        raise ValueError("invalid data directory path")
    default = Path.home() / ".local/share/repobeagle-service"
    replacement = (
        "%h/.local/share/repobeagle-service"
        if data_dir == default
        else str(data_dir).replace("%", "%%")
    )
    rendered: dict[str, str] = {}
    for pattern in ("repobeagle-*.service", "repobeagle-*.timer"):
        for source in sorted(source_ops.glob(pattern)):
            if source.is_symlink() or not source.is_file():
                raise ValueError("invalid unit source: " + source.name)
            text = source.read_text(encoding="utf-8")
            rendered[source.name] = text.replace("%h/.local/share/repobeagle-service", replacement)
    if not rendered:
        raise ValueError("release contains no service units")
    return rendered


def install_units(
    source_ops: str | Path,
    units_dir: str | Path,
    data_dir: str | Path,
    *,
    backup_file: str | Path | None = None,
) -> list[str]:
    """Transactionally install rendered unit files, preserving the old set."""
    rendered = render_units(source_ops, data_dir)
    units_dir = Path(units_dir)
    units_dir.mkdir(parents=True, exist_ok=True)
    existing: dict[str, bytes] = {}
    for pattern in ("repobeagle-*.service", "repobeagle-*.timer"):
        for path in sorted(units_dir.glob(pattern)):
            if path.is_symlink() or not path.is_file():
                raise ValueError("invalid existing unit file: " + path.name)
            existing[path.name] = path.read_bytes()
    if backup_file is not None:
        backup_doc = {
            "schema": "service-units-backup",
            "schema_version": 1,
            "files": {
                name: base64.b64encode(data).decode("ascii")
                for name, data in sorted(existing.items())
            },
        }
        _write_atomic_private(
            Path(backup_file),
            json.dumps(backup_doc, sort_keys=True, separators=(",", ":")).encode(),
        )
    temps: dict[str, Path] = {}
    try:
        for name, text in rendered.items():
            temp = units_dir / f".{name}.tmp-{os.getpid()}"
            temp.write_text(text, encoding="utf-8")
            os.chmod(temp, 0o600)
            temps[name] = temp
        for name, temp in temps.items():
            os.replace(temp, units_dir / name)
        for name in sorted(set(existing) - set(rendered)):
            path = units_dir / name
            if path.exists():
                path.unlink()
    except Exception:
        for name in set(rendered) - set(existing):
            path = units_dir / name
            if path.exists():
                path.unlink()
        for name, data in existing.items():
            _write_atomic_private(units_dir / name, data)
        raise
    finally:
        for temp in temps.values():
            if temp.exists():
                temp.unlink()
    return sorted(rendered)


def restore_units(backup_file: str | Path, units_dir: str | Path) -> list[str]:
    """Restore a previously saved unit set transactionally."""
    backup_file = Path(backup_file)
    units_dir = Path(units_dir)
    if not backup_file.is_file():
        raise ValueError("missing units backup")
    try:
        doc = json.loads(backup_file.read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError("invalid units backup") from exc
    files = doc.get("files") if isinstance(doc, dict) else None
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != "service-units-backup"
        or doc.get("schema_version") != 1
        or not isinstance(files, dict)
    ):
        raise ValueError("invalid units backup")
    restored: dict[str, bytes] = {}
    for name, encoded in files.items():
        if not isinstance(name, str) or not re.fullmatch(
            r"repobeagle-[A-Za-z0-9._-]+\.(?:service|timer)", name
        ):
            raise ValueError("unsafe unit name in backup")
        if not isinstance(encoded, str):
            raise ValueError("invalid unit backup payload")
        try:
            restored[name] = base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise ValueError("invalid unit backup payload") from exc
    units_dir.mkdir(parents=True, exist_ok=True)
    existing: dict[str, bytes] = {}
    for pattern in ("repobeagle-*.service", "repobeagle-*.timer"):
        for path in units_dir.glob(pattern):
            if path.is_symlink() or not path.is_file():
                raise ValueError("invalid existing unit file: " + path.name)
            existing[path.name] = path.read_bytes()
    temps: dict[str, Path] = {}
    try:
        for name, data in restored.items():
            temp = units_dir / f".{name}.restore-tmp-{os.getpid()}"
            temp.write_bytes(data)
            os.chmod(temp, 0o600)
            temps[name] = temp
        for name, temp in temps.items():
            os.replace(temp, units_dir / name)
        for name in sorted(set(existing) - set(restored)):
            path = units_dir / name
            if path.exists():
                path.unlink()
    except Exception:
        for name in set(restored) - set(existing):
            path = units_dir / name
            if path.exists():
                path.unlink()
        for name, data in existing.items():
            _write_atomic_private(units_dir / name, data)
        raise
    finally:
        for temp in temps.values():
            if temp.exists():
                temp.unlink()
    return sorted(restored)


def _record_path(data_dir: str | Path, release_id: str) -> Path:
    return Path(data_dir) / "upgrades" / (release_id + ".json")


def record_upgrade(data_dir: str | Path, release_id: str, record: dict[str, Any]) -> Path:
    """Write a private deployment record for coordinated rollback/recovery."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", release_id):
        raise ValueError("invalid release id")
    path = _record_path(data_dir, release_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(handle.name, 0o600)
    os.replace(handle.name, path)
    return path


def read_upgrade_record(data_dir: str | Path, release_id: str) -> dict[str, Any]:
    path = _record_path(data_dir, release_id)
    if not path.is_file():
        raise ValueError("missing upgrade record for release: " + release_id)
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError("invalid upgrade record") from exc
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != "service-upgrade"
        or doc.get("schema_version") != 1
        or doc.get("release_id") != release_id
    ):
        raise ValueError("invalid upgrade record")
    return doc


def current_release_id(data_dir: str | Path) -> str | None:
    data_path = Path(data_dir).resolve()
    current = data_path / "current"
    if not current.is_symlink():
        return None
    target = os.readlink(current)
    parts = PurePosixPath(target).parts
    if (
        target.startswith("/")
        or len(parts) != 2
        or parts[0] != "releases"
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", parts[1])
    ):
        raise ValueError("current is not a managed release symlink")
    releases_root = data_path / "releases"
    if releases_root.is_symlink():
        raise ValueError("releases root must not be a symlink")
    release_dir = releases_root / parts[1]
    if (
        release_dir.is_symlink()
        or not release_dir.is_dir()
        or release_dir.resolve().parent != releases_root.resolve()
        or release_dir.resolve().name != parts[1]
    ):
        raise ValueError("current release target is not managed")
    return parts[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("stage")
    sp.add_argument("root", type=Path)
    sp.add_argument("dest", type=Path)
    sp.add_argument("--commit", required=True)
    sp = sub.add_parser("verify")
    sp.add_argument("release", type=Path)
    sp = sub.add_parser("check-spec")
    sp.add_argument("release", type=Path)
    sp.add_argument("data_spec", type=Path)
    sp = sub.add_parser("switch")
    sp.add_argument("data_dir", type=Path)
    sp.add_argument("release_id")
    sp.add_argument("--expected-manifest-digest")
    sp.add_argument("--expected-fd", type=int)
    sp = sub.add_parser("rollback")
    sp.add_argument("data_dir", type=Path)
    sp.add_argument("release_id")
    sp.add_argument("--expected-manifest-digest")
    sp.add_argument("--expected-fd", type=int)
    sp = sub.add_parser("install-units")
    sp.add_argument("source_ops", type=Path)
    sp.add_argument("units_dir", type=Path)
    sp.add_argument("data_dir", type=Path)
    sp.add_argument("--backup-file", type=Path)
    sp = sub.add_parser("restore-units")
    sp.add_argument("backup_file", type=Path)
    sp.add_argument("units_dir", type=Path)
    sp = sub.add_parser("render-units")
    sp.add_argument("source_ops", type=Path)
    sp.add_argument("data_dir", type=Path)
    sp = sub.add_parser("current-release")
    sp.add_argument("data_dir", type=Path)
    sp = sub.add_parser("read-upgrade-record")
    sp.add_argument("data_dir", type=Path)
    sp.add_argument("release_id")
    args = parser.parse_args(argv)
    if args.cmd == "stage":
        out = stage_release(args.root, args.dest, commit=args.commit)
    elif args.cmd == "verify":
        out = verify_release(args.release)
    elif args.cmd == "check-spec":
        check_spec(args.release, args.data_spec)
        out = {"ok": True}
    elif args.cmd == "switch":
        out = switch_release(
            args.data_dir,
            args.release_id,
            expected_manifest_digest=args.expected_manifest_digest,
            expected_fd=args.expected_fd,
        )
    elif args.cmd == "rollback":
        out = rollback_release(
            args.data_dir,
            args.release_id,
            expected_manifest_digest=args.expected_manifest_digest,
            expected_fd=args.expected_fd,
        )
    elif args.cmd == "install-units":
        out = {
            "installed": install_units(
                args.source_ops,
                args.units_dir,
                args.data_dir,
                backup_file=args.backup_file,
            )
        }
    elif args.cmd == "restore-units":
        out = {"restored": restore_units(args.backup_file, args.units_dir)}
    elif args.cmd == "render-units":
        out = {"units": sorted(render_units(args.source_ops, args.data_dir))}
    elif args.cmd == "current-release":
        out = {"release_id": current_release_id(args.data_dir)}
    else:
        out = read_upgrade_record(args.data_dir, args.release_id)
    print(json.dumps(out, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
