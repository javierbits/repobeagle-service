"""Encrypted off-host backups for the VPS single-server staging host.

The tool composes the existing sealed service backup with separate MySQL dumps
for the public projection and private history, wraps them in a signed envelope,
encrypts the archive to an operator-supplied OpenPGP recipient and can verify,
copy and restore the result on existing hardware. No credentials are written
to Git or argv; key material stays in private files/keyrings.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ops import backup as backup_mod
from ops import restore as restore_mod

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FINGERPRINT_RE = re.compile(r"^[0-9A-Fa-f]{40}$")
DB_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
MAX_ARCHIVE_ENTRIES = 1_000_000
MAX_ARCHIVE_BYTES = 50 * 1024**3
DEFAULT_PUBLIC_DB = "repobeagle_catalog"
DEFAULT_PRIVATE_DB = "repobeagle_history"
ARTIFACT_SUFFIX = ".tar.gz.gpg"


class BackupError(RuntimeError):
    """Backup, encryption or restore verification failed safely."""


def _digest_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac_hex(key: str, data: bytes) -> str:
    return hmac.new(key.encode(), data, hashlib.sha256).hexdigest()


def _private_file(path: str | Path, label: str) -> Path:
    candidate = Path(path)
    if candidate.is_symlink():
        raise BackupError(f"{label} must not be a symlink")
    if not candidate.is_file():
        raise BackupError(f"{label} is missing")
    mode = stat.S_IMODE(candidate.stat().st_mode)
    if mode & 0o077:
        raise BackupError(f"{label} must not be group/world accessible (use mode 0600)")
    return candidate


def _private_dir(path: str | Path, label: str) -> Path:
    candidate = Path(path)
    if candidate.is_symlink():
        raise BackupError(f"{label} must not be a symlink")
    if not candidate.is_dir():
        raise BackupError(f"{label} must be an existing directory")
    mode = stat.S_IMODE(candidate.stat().st_mode)
    if mode & 0o077:
        raise BackupError(f"{label} must not be group/world accessible (use mode 0700)")
    return candidate


def _read_signing_key(signing_key_file: str | Path | None) -> str:
    if signing_key_file is not None:
        path = _private_file(signing_key_file, "signing key file")
        key = path.read_text(encoding="utf-8").strip()
    else:
        key = os.environ.get("RB_BACKUP_SIGNING_KEY", "").strip()
    if not key:
        raise BackupError("signed backup requires RB_BACKUP_SIGNING_KEY or --signing-key-file")
    return key


@contextmanager
def _with_signing_key(key: str):
    previous = os.environ.get("RB_BACKUP_SIGNING_KEY")
    os.environ["RB_BACKUP_SIGNING_KEY"] = key
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("RB_BACKUP_SIGNING_KEY", None)
        else:
            os.environ["RB_BACKUP_SIGNING_KEY"] = previous


def _run_tool(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 1800,
) -> None:
    try:
        result = subprocess.run(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BackupError(f"{cmd[0]} unavailable: install the required external tool") from exc
    except subprocess.TimeoutExpired as exc:
        raise BackupError(f"{cmd[0]} timed out") from exc
    if result.returncode != 0:
        raise BackupError(f"{cmd[0]} failed with exit code {result.returncode}")


def _normalize_now(now: str | None) -> tuple[str, str]:
    if now is None:
        dt = datetime.now(UTC)
    else:
        if not isinstance(now, str) or not ISO_TS_RE.fullmatch(now):
            raise BackupError("now must be an ISO-8601 UTC timestamp ending in Z")
        try:
            dt = datetime.fromisoformat(now.replace("Z", "+00:00")).astimezone(UTC)
        except ValueError as exc:
            raise BackupError("invalid now timestamp") from exc
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt.strftime("%Y%m%dT%H%M%SZ")


def _validate_gpg_home(gpg_home: str | Path | None) -> Path | None:
    if gpg_home is None:
        return None
    return _private_dir(gpg_home, "GPG home")


def _gpg_env(gpg_home: Path | None) -> dict[str, str]:
    env = os.environ.copy()
    if gpg_home is not None:
        env["GNUPGHOME"] = str(gpg_home)
    return env


def _encrypt_gpg(
    plaintext: Path,
    ciphertext: Path,
    *,
    recipient: str,
    gpg_bin: str,
    gpg_home: Path | None,
) -> None:
    cmd = [
        gpg_bin,
        "--batch",
        "--yes",
        "--no-tty",
        "--trust-model",
        "always",
        "--recipient",
        recipient,
        "--output",
        str(ciphertext),
        "--encrypt",
        str(plaintext),
    ]
    _run_tool(cmd, env=_gpg_env(gpg_home))
    if ciphertext.is_symlink() or not ciphertext.is_file() or ciphertext.stat().st_size == 0:
        raise BackupError("gpg did not produce a ciphertext")
    os.chmod(ciphertext, 0o600)


def _decrypt_gpg(
    ciphertext: Path,
    plaintext: Path,
    *,
    gpg_bin: str,
    gpg_home: Path | None,
) -> None:
    cmd = [
        gpg_bin,
        "--batch",
        "--yes",
        "--no-tty",
        "--output",
        str(plaintext),
        "--decrypt",
        str(ciphertext),
    ]
    _run_tool(cmd, env=_gpg_env(gpg_home))
    if plaintext.is_symlink() or not plaintext.is_file():
        raise BackupError("gpg decryption failed; verify the private key is available")
    os.chmod(plaintext, 0o600)


def _file_contains(path: Path, needle: bytes) -> bool:
    if not needle:
        return True
    overlap = len(needle) - 1
    tail = b""
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            data = tail + chunk
            if needle in data:
                return True
            tail = data[-overlap:] if overlap else b""
    return False


def _validate_dump(path: Path, database: str, forbidden_database: str) -> None:
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise BackupError(f"MySQL dump for {database} is missing or empty")
    with path.open("rb") as handle:
        head = handle.read(65536)
    db_bytes = database.encode()
    if b"-- MySQL dump" not in head or db_bytes not in head:
        raise BackupError(f"MySQL dump for {database} lacks a valid header")
    if not _file_contains(path, b"CREATE TABLE"):
        raise BackupError(f"MySQL dump for {database} contains no tables")
    if _file_contains(path, b"`" + forbidden_database.encode() + b"`"):
        raise BackupError(f"MySQL dump for {database} contains {forbidden_database}")


def _dump_mysql(
    database: str,
    output: Path,
    *,
    mysqldump: str,
    defaults_file: Path,
    forbidden_database: str,
) -> None:
    cmd = [
        mysqldump,
        f"--defaults-extra-file={defaults_file}",
        "--single-transaction",
        "--quick",
        "--routines",
        "--triggers",
        "--events",
        "--hex-blob",
        "--default-character-set=utf8mb4",
        "--databases",
        database,
        f"--result-file={output}",
    ]
    _run_tool(cmd)
    _validate_dump(output, database, forbidden_database)


def _list_files(root: Path) -> list[str]:
    found: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise BackupError("symlink in backup bundle")
        if path.is_dir():
            continue
        if not path.is_file():
            raise BackupError("non-regular file in backup bundle")
        found.append(path.relative_to(root).as_posix())
    return found


def _file_meta(root: Path, rel: str) -> dict[str, Any]:
    path = root / rel
    return {"path": rel, "size": path.stat().st_size, "sha256": _digest_file(path)}


def _bundle_files(root: Path, *, exclude: set[str] | None = None) -> list[dict[str, Any]]:
    excluded = exclude or set()
    return [_file_meta(root, rel) for rel in _list_files(root) if rel not in excluded]


def _copy_tree_regular(source: Path, target: Path) -> None:
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            raise BackupError("symlink in sealed service backup")
        rel = path.relative_to(source)
        dest = target / rel
        if path.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
            os.chmod(dest, 0o600)
        else:
            raise BackupError("non-regular file in sealed service backup")


def _write_new(path: Path, data: bytes) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise BackupError(f"refusing to overwrite existing file: {path.name}") from exc
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _link_new(source: Path, target: Path) -> None:
    try:
        os.link(source, target)
    except FileExistsError as exc:
        raise BackupError(f"refusing to overwrite existing file: {target.name}") from exc


def _safe_extract_tar(archive: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            if len(members) > MAX_ARCHIVE_ENTRIES:
                raise BackupError("archive contains too many entries")
            seen: set[str] = set()
            total = 0
            for member in members:
                raw_name = member.name
                if (
                    not isinstance(raw_name, str)
                    or not raw_name
                    or raw_name.startswith("/")
                    or "\\" in raw_name
                    or "\x00" in raw_name
                ):
                    raise BackupError("unsafe archive path")
                name = raw_name.rstrip("/")
                parts = name.split("/")
                if not name or any(part in ("", ".", "..") for part in parts):
                    raise BackupError("unsafe archive path")
                if name in seen:
                    raise BackupError("duplicate archive entry")
                seen.add(name)
                target = dest.joinpath(*parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    raise BackupError("unsafe archive member type")
                total += member.size
                if total > MAX_ARCHIVE_BYTES:
                    raise BackupError("archive exceeds size limit")
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                if source is None:
                    raise BackupError("unreadable archive member")
                try:
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except OSError as exc:
                    raise BackupError("unsafe archive layout") from exc
                with os.fdopen(fd, "wb") as handle:
                    shutil.copyfileobj(source, handle)
                source.close()
    except tarfile.TarError as exc:
        raise BackupError("invalid archive") from exc


def _validate_manifest_fields(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise BackupError("manifest must be a JSON object")
    schema = manifest.get("schema")
    version = manifest.get("schema_version")
    if (
        not isinstance(schema, str)
        or not schema.endswith("-backup-manifest")
        or isinstance(version, bool)
        or version != 1
    ):
        raise BackupError("unrecognized backup manifest")
    if manifest.get("format") != "tar.gz.gpg" or manifest.get("encryption") != "openpgp":
        raise BackupError("unsupported backup encryption format")
    recipient = manifest.get("recipient")
    if not isinstance(recipient, str) or not FINGERPRINT_RE.fullmatch(recipient):
        raise BackupError("manifest recipient must be an OpenPGP fingerprint")
    created_at = manifest.get("created_at")
    if not isinstance(created_at, str) or not ISO_TS_RE.fullmatch(created_at):
        raise BackupError("manifest created_at is invalid")
    ciphertext = manifest.get("ciphertext")
    if not isinstance(ciphertext, dict):
        raise BackupError("manifest ciphertext metadata is missing")
    if not isinstance(ciphertext.get("path"), str) or not ciphertext["path"]:
        raise BackupError("manifest ciphertext path is missing")
    if not isinstance(ciphertext.get("size"), int) or isinstance(ciphertext["size"], bool):
        raise BackupError("manifest ciphertext size is invalid")
    if ciphertext["size"] < 0 or not HEX64_RE.fullmatch(str(ciphertext.get("sha256", ""))):
        raise BackupError("manifest ciphertext digest is invalid")
    for key in ("plaintext_tar_sha256", "envelope_digest", "service_backup_inventory_digest"):
        if not HEX64_RE.fullmatch(str(manifest.get(key, ""))):
            raise BackupError(f"manifest {key} is invalid")
    if manifest.get("platform") != "linux/amd64":
        raise BackupError("manifest platform must be linux/amd64")
    if not isinstance(manifest.get("mysql"), dict):
        raise BackupError("manifest mysql metadata is missing")
    return manifest


def load_signed_manifest(
    manifest_path: str | Path,
    signature_path: str | Path,
    signing_key: str,
) -> tuple[dict[str, Any], bytes]:
    manifest_file = _private_file(manifest_path, "manifest")
    signature_file = _private_file(signature_path, "manifest signature")
    data = manifest_file.read_bytes()
    signature = signature_file.read_text(encoding="utf-8").strip()
    expected = _hmac_hex(signing_key, data)
    if not hmac.compare_digest(signature, expected):
        raise BackupError("manifest signature mismatch")
    try:
        manifest = json.loads(data)
    except ValueError as exc:
        raise BackupError("invalid manifest JSON") from exc
    return _validate_manifest_fields(manifest), data


def verify_ciphertext(manifest: dict[str, Any], artifact_path: str | Path) -> dict[str, Any]:
    artifact = Path(artifact_path)
    if artifact.is_symlink() or not artifact.is_file():
        raise BackupError("backup artifact is missing")
    meta = manifest["ciphertext"]
    if meta["path"] != artifact.name:
        raise BackupError("manifest artifact path does not match")
    size = artifact.stat().st_size
    if size != meta["size"]:
        raise BackupError("ciphertext size mismatch")
    digest = _digest_file(artifact)
    if digest != meta["sha256"]:
        raise BackupError("ciphertext digest mismatch")
    return {"path": str(artifact), "size": size, "sha256": digest}


def _validate_envelope(envelope: Any) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        raise BackupError("envelope must be a JSON object")
    schema = envelope.get("schema")
    version = envelope.get("schema_version")
    if (
        not isinstance(schema, str)
        or not schema.endswith("-backup-envelope")
        or isinstance(version, bool)
        or version != 1
        or envelope.get("platform") != "linux/amd64"
    ):
        raise BackupError("unrecognized backup envelope")
    created_at = envelope.get("created_at")
    if not isinstance(created_at, str) or not ISO_TS_RE.fullmatch(created_at):
        raise BackupError("envelope created_at is invalid")
    service = envelope.get("service_backup")
    if not isinstance(service, dict) or service.get("path") != "service-backup":
        raise BackupError("envelope service backup metadata is invalid")
    if not HEX64_RE.fullmatch(str(service.get("inventory_digest", ""))):
        raise BackupError("envelope service inventory digest is invalid")
    if service.get("signed") is not True:
        raise BackupError("envelope service backup must be signed")
    mysql = envelope.get("mysql")
    if not isinstance(mysql, dict) or set(mysql) != {"public", "private"}:
        raise BackupError("envelope mysql metadata is invalid")
    databases = set()
    for side in ("public", "private"):
        entry = mysql[side]
        if not isinstance(entry, dict):
            raise BackupError("envelope mysql entry is invalid")
        db = entry.get("database")
        if not isinstance(db, str) or not DB_RE.fullmatch(db):
            raise BackupError("envelope database name is invalid")
        if db in databases:
            raise BackupError("envelope databases must be distinct")
        databases.add(db)
        if entry.get("path") != f"mysql/{db}.sql":
            raise BackupError("envelope mysql path is invalid")
        if (
            not isinstance(entry.get("size"), int)
            or isinstance(entry["size"], bool)
            or entry["size"] < 0
        ):
            raise BackupError("envelope mysql size is invalid")
        if not HEX64_RE.fullmatch(str(entry.get("sha256", ""))):
            raise BackupError("envelope mysql digest is invalid")
    files = envelope.get("files")
    if not isinstance(files, list) or not files:
        raise BackupError("envelope file list is empty")
    seen = set()
    for entry in files:
        if not isinstance(entry, dict):
            raise BackupError("envelope file entry is invalid")
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in rel.split("/"):
            raise BackupError("envelope file path is invalid")
        if rel in seen:
            raise BackupError("envelope file path is duplicated")
        seen.add(rel)
        if (
            not isinstance(entry.get("size"), int)
            or isinstance(entry["size"], bool)
            or entry["size"] < 0
        ):
            raise BackupError("envelope file size is invalid")
        if not HEX64_RE.fullmatch(str(entry.get("sha256", ""))):
            raise BackupError("envelope file digest is invalid")
    return envelope


def _verify_files(root: Path, entries: list[dict[str, Any]], *, exclude: set[str]) -> None:
    actual = set(_list_files(root)) - exclude
    expected = {entry["path"] for entry in entries}
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        detail = f"missing {missing[0]}" if missing else f"unexpected {extra[0]}"
        raise BackupError("backup bundle file list mismatch: " + detail)
    for entry in entries:
        path = root / entry["path"]
        if path.stat().st_size != entry["size"] or _digest_file(path) != entry["sha256"]:
            raise BackupError("backup bundle file digest mismatch: " + entry["path"])


def create(
    data_dir: str | Path,
    out_dir: str | Path,
    *,
    mysql_defaults_file: str | Path,
    recipient: str,
    signing_key_file: str | Path | None = None,
    observer_dir: str | Path | None = None,
    source_commit: str | None = None,
    now: str | None = None,
    reserve_gib: int = 32,
    public_db: str = DEFAULT_PUBLIC_DB,
    private_db: str = DEFAULT_PRIVATE_DB,
    mysqldump: str = "mysqldump",
    gpg_bin: str = "gpg",
    gpg_home: str | Path | None = None,
) -> dict[str, Any]:
    data_dir = Path(data_dir).resolve()
    out_dir = Path(out_dir)
    if out_dir.is_symlink():
        raise BackupError("backup output directory must not be a symlink")
    if not out_dir.exists():
        out_dir.mkdir(parents=True, mode=0o700)
    if not out_dir.is_dir():
        raise BackupError("backup output directory must be a directory")
    out_dir = out_dir.resolve()
    if not data_dir.is_dir():
        raise BackupError("data directory is missing")
    if out_dir.is_relative_to(data_dir):
        raise BackupError("backup output directory must be outside data directory")
    if observer_dir is not None:
        observer_path = Path(observer_dir).resolve()
        if out_dir.is_relative_to(observer_path):
            raise BackupError("backup output directory must be outside observer directory")
    if not DB_RE.fullmatch(public_db) or not DB_RE.fullmatch(private_db):
        raise BackupError("database names must be simple lowercase identifiers")
    if public_db == private_db:
        raise BackupError("public and private databases must differ")
    recipient = recipient.upper()
    if not FINGERPRINT_RE.fullmatch(recipient):
        raise BackupError("recipient must be a 40-hex OpenPGP fingerprint")
    key = _read_signing_key(signing_key_file)
    defaults = _private_file(mysql_defaults_file, "MySQL defaults file")
    gpg_home_path = _validate_gpg_home(gpg_home)
    now_str, stamp = _normalize_now(now)

    base_name = f"repobeagle-vps-backup-{stamp}"
    final_artifact = out_dir / (base_name + ARTIFACT_SUFFIX)
    final_manifest = out_dir / (base_name + ".manifest.json")
    final_signature = out_dir / (base_name + ".manifest.sig")
    for path in (final_artifact, final_manifest, final_signature):
        if path.exists() or path.is_symlink():
            raise BackupError(f"backup artifact already exists: {path.name}")

    work = Path(tempfile.mkdtemp(prefix=".vps-backup-", dir=out_dir))
    created: list[Path] = []
    try:
        bundle = work / "bundle"
        bundle.mkdir(mode=0o700)
        service_dest = work / "service"
        service_dest.mkdir(mode=0o700)
        with _with_signing_key(key):
            result = backup_mod.backup(
                data_dir,
                service_dest,
                observer_dir=Path(observer_dir) if observer_dir is not None else None,
                source_commit=source_commit,
                now=now_str,
                reserve_gib=reserve_gib,
                require_signature=True,
            )
            service_backup = Path(result["backup"])
            target_service = bundle / "service-backup"
            service_backup.rename(target_service)
            inventory, inventory_digest = restore_mod.verify_inventory_with_digest(
                target_service, require_signature=True
            )
        if inventory_digest != result["inventory_digest"]:
            raise BackupError("service backup inventory digest mismatch")
        if inventory.get("schema") != "service-backup":
            raise BackupError("unrecognized service backup inventory")

        mysql_dir = bundle / "mysql"
        mysql_dir.mkdir(mode=0o700)
        mysql_meta: dict[str, dict[str, Any]] = {}
        for side, database, forbidden in (
            ("public", public_db, private_db),
            ("private", private_db, public_db),
        ):
            output = mysql_dir / f"{database}.sql"
            _dump_mysql(
                database,
                output,
                mysqldump=mysqldump,
                defaults_file=defaults,
                forbidden_database=forbidden,
            )
            meta = _file_meta(bundle, f"mysql/{database}.sql")
            mysql_meta[side] = {
                "database": database,
                "path": meta["path"],
                "size": meta["size"],
                "sha256": meta["sha256"],
            }

        files = _bundle_files(bundle)
        service_files = [entry for entry in files if entry["path"].startswith("service-backup/")]
        service_bytes = sum(entry["size"] for entry in service_files)
        envelope = {
            "schema": "vps-backup-envelope",
            "schema_version": 1,
            "created_at": now_str,
            "platform": "linux/amd64",
            "source_commit": source_commit,
            "service_backup": {
                "path": "service-backup",
                "inventory_digest": inventory_digest,
                "signed": True,
                "files": len(service_files),
                "bytes": service_bytes,
            },
            "mysql": mysql_meta,
            "files": files,
        }
        envelope_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
        envelope_digest = _digest_bytes(envelope_bytes)
        _write_new(bundle / "envelope.json", envelope_bytes)
        _write_new(
            bundle / "envelope.sig",
            (_hmac_hex(key, envelope_bytes) + "\n").encode(),
        )

        plaintext = work / "bundle.tar.gz"
        with plaintext.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=1) as gz:
                with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                    for rel in _list_files(bundle):
                        path = bundle / rel
                        info = tar.gettarinfo(str(path), arcname=rel)
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        info.mtime = 0
                        info.mode = 0o600
                        with path.open("rb") as handle:
                            tar.addfile(info, handle)
        plaintext_sha = _digest_file(plaintext)
        ciphertext = work / (base_name + ARTIFACT_SUFFIX)
        _encrypt_gpg(
            plaintext,
            ciphertext,
            recipient=recipient,
            gpg_bin=gpg_bin,
            gpg_home=gpg_home_path,
        )
        ciphertext_size = ciphertext.stat().st_size
        ciphertext_sha = _digest_file(ciphertext)
        manifest = {
            "schema": "vps-backup-manifest",
            "schema_version": 1,
            "created_at": now_str,
            "format": "tar.gz.gpg",
            "encryption": "openpgp",
            "recipient": recipient,
            "platform": "linux/amd64",
            "ciphertext": {
                "path": final_artifact.name,
                "size": ciphertext_size,
                "sha256": ciphertext_sha,
            },
            "plaintext_tar_sha256": plaintext_sha,
            "envelope_digest": envelope_digest,
            "service_backup_inventory_digest": inventory_digest,
            "mysql": mysql_meta,
        }
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        signature_bytes = (_hmac_hex(key, manifest_bytes) + "\n").encode()

        _link_new(ciphertext, final_artifact)
        created.append(final_artifact)
        _write_new(final_manifest, manifest_bytes)
        created.append(final_manifest)
        _write_new(final_signature, signature_bytes)
        created.append(final_signature)
        return {
            "ok": True,
            "artifact": str(final_artifact),
            "manifest": str(final_manifest),
            "signature": str(final_signature),
            "created_at": now_str,
            "recipient": recipient,
            "ciphertext_size": ciphertext_size,
            "ciphertext_sha256": ciphertext_sha,
            "plaintext_tar_sha256": plaintext_sha,
            "envelope_digest": envelope_digest,
            "service_backup_inventory_digest": inventory_digest,
            "mysql": mysql_meta,
        }
    except Exception:
        for path in created:
            try:
                path.unlink()
            except OSError:
                pass
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _derive_paths(
    artifact: str | Path,
    manifest: str | Path | None,
    signature: str | Path | None,
) -> tuple[Path, Path, Path]:
    artifact_path = Path(artifact)
    if not artifact_path.name.endswith(ARTIFACT_SUFFIX):
        raise BackupError(f"artifact name must end with {ARTIFACT_SUFFIX}")
    base = artifact_path.name[: -len(ARTIFACT_SUFFIX)]
    manifest_path = (
        Path(manifest) if manifest is not None else artifact_path.with_name(base + ".manifest.json")
    )
    if signature is None:
        if not manifest_path.name.endswith(".manifest.json"):
            raise BackupError("manifest name must end with .manifest.json")
        signature_path = manifest_path.with_name(
            manifest_path.name[: -len(".manifest.json")] + ".manifest.sig"
        )
    else:
        signature_path = Path(signature)
    return artifact_path, manifest_path, signature_path


def verify_artifact(
    artifact: str | Path,
    *,
    manifest: str | Path | None = None,
    signature: str | Path | None = None,
    signing_key_file: str | Path | None = None,
    gpg_home: str | Path | None = None,
    gpg_bin: str = "gpg",
    dest: str | Path | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    key = _read_signing_key(signing_key_file)
    artifact_path, manifest_path, signature_path = _derive_paths(artifact, manifest, signature)
    manifest_doc, _manifest_bytes = load_signed_manifest(
        manifest_path, signature_path, signing_key=key
    )
    ciphertext_meta = verify_ciphertext(manifest_doc, artifact_path)
    gpg_home_path = _validate_gpg_home(gpg_home)
    now_str, _stamp = _normalize_now(now)

    restore_dest = None
    if dest is not None:
        restore_dest = Path(dest)
        if restore_dest.is_symlink():
            raise BackupError("restore destination must not be a symlink")
        if restore_dest.exists():
            if not restore_dest.is_dir() or any(restore_dest.iterdir()):
                raise BackupError("restore destination must be new or empty")

    with tempfile.TemporaryDirectory(prefix="vps-restore-") as td:
        temp = Path(td)
        plaintext = temp / "bundle.tar.gz"
        _decrypt_gpg(
            artifact_path,
            plaintext,
            gpg_bin=gpg_bin,
            gpg_home=gpg_home_path,
        )
        if _digest_file(plaintext) != manifest_doc["plaintext_tar_sha256"]:
            raise BackupError("decrypted archive digest mismatch")
        extract = temp / "extract"
        _safe_extract_tar(plaintext, extract)

        envelope_path = extract / "envelope.json"
        envelope_sig_path = extract / "envelope.sig"
        if not envelope_path.is_file() or not envelope_sig_path.is_file():
            raise BackupError("backup envelope is missing")
        envelope_bytes = envelope_path.read_bytes()
        if _digest_bytes(envelope_bytes) != manifest_doc["envelope_digest"]:
            raise BackupError("envelope digest mismatch")
        expected_sig = _hmac_hex(key, envelope_bytes)
        if not hmac.compare_digest(
            envelope_sig_path.read_text(encoding="utf-8").strip(), expected_sig
        ):
            raise BackupError("envelope signature mismatch")
        try:
            envelope = json.loads(envelope_bytes)
        except ValueError as exc:
            raise BackupError("invalid envelope JSON") from exc
        envelope = _validate_envelope(envelope)
        _verify_files(
            extract,
            envelope["files"],
            exclude={"envelope.json", "envelope.sig"},
        )
        service_meta = envelope["service_backup"]
        if service_meta["inventory_digest"] != manifest_doc["service_backup_inventory_digest"]:
            raise BackupError("manifest service inventory digest mismatch")
        service_dir = extract / "service-backup"
        with _with_signing_key(key):
            inventory, inventory_digest = restore_mod.verify_inventory_with_digest(
                service_dir, require_signature=True
            )
        if inventory_digest != service_meta["inventory_digest"]:
            raise BackupError("service backup inventory digest mismatch")
        if inventory.get("schema") != "service-backup":
            raise BackupError("unrecognized service backup inventory")

        mysql_meta = envelope["mysql"]
        public_meta = mysql_meta["public"]
        private_meta = mysql_meta["private"]
        if mysql_meta != manifest_doc["mysql"]:
            raise BackupError("manifest mysql metadata does not match envelope")
        _validate_dump(
            extract / public_meta["path"],
            public_meta["database"],
            private_meta["database"],
        )
        _validate_dump(
            extract / private_meta["path"],
            private_meta["database"],
            public_meta["database"],
        )

        restore_report = None
        restored = None
        if restore_dest is not None:
            restore_dest.mkdir(parents=True, exist_ok=True, mode=0o700)
            with _with_signing_key(key):
                restore_report = restore_mod.rehearse(
                    service_dir,
                    restore_dest / "service",
                    require_signature=True,
                )
            mysql_out = restore_dest / "mysql"
            mysql_out.mkdir(mode=0o700)
            for side in ("public", "private"):
                meta = mysql_meta[side]
                target = mysql_out / f"{meta['database']}.sql"
                shutil.copyfile(extract / meta["path"], target)
                os.chmod(target, 0o600)
            restored = {
                "service": str(restore_dest / "service"),
                "mysql": {
                    "public": str(mysql_out / f"{public_meta['database']}.sql"),
                    "private": str(mysql_out / f"{private_meta['database']}.sql"),
                },
            }

        return {
            "ok": True,
            "verified_at": now_str,
            "artifact": str(artifact_path),
            "ciphertext": ciphertext_meta,
            "plaintext_tar_sha256": manifest_doc["plaintext_tar_sha256"],
            "envelope_digest": manifest_doc["envelope_digest"],
            "service_backup_inventory_digest": inventory_digest,
            "recipient": manifest_doc["recipient"],
            "mysql": mysql_meta,
            "files": len(envelope["files"]),
            "restore": restore_report,
            "restored": restored,
        }


def copy_artifact(
    artifact: str | Path,
    dest_dir: str | Path,
    *,
    manifest: str | Path | None = None,
    signature: str | Path | None = None,
    signing_key_file: str | Path | None = None,
) -> dict[str, Any]:
    key = _read_signing_key(signing_key_file)
    artifact_path, manifest_path, signature_path = _derive_paths(artifact, manifest, signature)
    manifest_doc, _ = load_signed_manifest(manifest_path, signature_path, signing_key=key)
    ciphertext = verify_ciphertext(manifest_doc, artifact_path)
    dest = Path(dest_dir)
    if dest.is_symlink():
        raise BackupError("off-host destination must not be a symlink")
    if not dest.exists():
        dest.mkdir(parents=True, mode=0o700)
    if not dest.is_dir():
        raise BackupError("off-host destination must be a directory")
    copied: dict[str, str] = {}
    for source in (artifact_path, manifest_path, signature_path):
        target = dest / source.name
        if target.exists() or target.is_symlink():
            if target.is_symlink() or not target.is_file():
                raise BackupError(f"off-host destination contains non-file: {target.name}")
            if _digest_file(target) == _digest_file(source):
                copied[source.name] = str(target)
                continue
            raise BackupError(f"refusing to overwrite existing off-host file: {target.name}")
        temp_target = dest / (".incoming-" + source.name)
        if temp_target.exists():
            temp_target.unlink()
        try:
            shutil.copyfile(source, temp_target)
            os.chmod(temp_target, 0o600)
            os.replace(temp_target, target)
        finally:
            if temp_target.exists():
                temp_target.unlink()
        copied[source.name] = str(target)
    verify_ciphertext(manifest_doc, Path(copied[artifact_path.name]))
    return {
        "ok": True,
        "destination": str(dest),
        "files": copied,
        "ciphertext_sha256": ciphertext["sha256"],
    }


def _load_config(path: str | Path) -> dict[str, Any]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise BackupError("unable to read backup config") from exc
    except ValueError as exc:
        raise BackupError("invalid backup config JSON") from exc
    if not isinstance(doc, dict):
        raise BackupError("backup config must be a JSON object")
    return doc


def _pick(args: argparse.Namespace, config: dict[str, Any], name: str, default: Any = None) -> Any:
    value = getattr(args, name)
    if value is not None:
        return value
    return config.get(name, default)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    create_parser = sub.add_parser("create", help="create an encrypted backup bundle")
    create_parser.add_argument("--config", type=Path)
    create_parser.add_argument("--data-dir", type=Path)
    create_parser.add_argument("--out-dir", type=Path)
    create_parser.add_argument("--observer-dir", type=Path)
    create_parser.add_argument("--commit")
    create_parser.add_argument("--now")
    create_parser.add_argument("--reserve-gib", type=int)
    create_parser.add_argument("--mysql-defaults-file", type=Path)
    create_parser.add_argument("--recipient")
    create_parser.add_argument("--signing-key-file", type=Path)
    create_parser.add_argument("--gpg-home", type=Path)
    create_parser.add_argument("--gpg")
    create_parser.add_argument("--mysqldump")
    create_parser.add_argument("--public-db")
    create_parser.add_argument("--private-db")

    for name in ("verify", "restore"):
        verify_parser = sub.add_parser(name, help=f"{name} and verify an encrypted backup")
        verify_parser.add_argument("--artifact", type=Path, required=True)
        verify_parser.add_argument("--manifest", type=Path)
        verify_parser.add_argument("--manifest-sig", type=Path)
        verify_parser.add_argument("--signing-key-file", type=Path)
        verify_parser.add_argument("--gpg-home", type=Path)
        verify_parser.add_argument("--gpg")
        verify_parser.add_argument("--dest", type=Path, required=(name == "restore"))
        verify_parser.add_argument("--now")

    copy_parser = sub.add_parser("copy", help="copy verified artifacts to off-host storage")
    copy_parser.add_argument("--artifact", type=Path, required=True)
    copy_parser.add_argument("--manifest", type=Path)
    copy_parser.add_argument("--manifest-sig", type=Path)
    copy_parser.add_argument("--dest", type=Path, required=True)
    copy_parser.add_argument("--signing-key-file", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "create":
            config = _load_config(args.config) if args.config else {}
            data_dir = _pick(args, config, "data_dir")
            out_dir = _pick(args, config, "out_dir")
            mysql_defaults = _pick(args, config, "mysql_defaults_file")
            recipient = _pick(args, config, "recipient")
            if not data_dir or not out_dir or not mysql_defaults or not recipient:
                raise BackupError(
                    "create requires data_dir, out_dir, mysql_defaults_file and recipient"
                )
            result = create(
                Path(data_dir),
                Path(out_dir),
                mysql_defaults_file=Path(mysql_defaults),
                recipient=str(recipient),
                signing_key_file=_pick(args, config, "signing_key_file"),
                observer_dir=(
                    Path(_pick(args, config, "observer_dir"))
                    if _pick(args, config, "observer_dir")
                    else None
                ),
                source_commit=_pick(args, config, "commit"),
                now=_pick(args, config, "now"),
                reserve_gib=int(_pick(args, config, "reserve_gib", 32)),
                public_db=str(_pick(args, config, "public_db", DEFAULT_PUBLIC_DB)),
                private_db=str(_pick(args, config, "private_db", DEFAULT_PRIVATE_DB)),
                mysqldump=str(_pick(args, config, "mysqldump", "mysqldump")),
                gpg_bin=str(_pick(args, config, "gpg", "gpg")),
                gpg_home=_pick(args, config, "gpg_home"),
            )
        elif args.cmd in ("verify", "restore"):
            result = verify_artifact(
                args.artifact,
                manifest=args.manifest,
                signature=args.manifest_sig,
                signing_key_file=args.signing_key_file,
                gpg_home=args.gpg_home,
                gpg_bin=args.gpg or "gpg",
                dest=args.dest,
                now=args.now,
            )
        else:
            result = copy_artifact(
                args.artifact,
                args.dest,
                manifest=args.manifest,
                signature=args.manifest_sig,
                signing_key_file=args.signing_key_file,
            )
    except (BackupError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
