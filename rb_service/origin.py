"""Provider-neutral static origin interface and local content-addressed origin."""

from __future__ import annotations

import fcntl
import hashlib
import os
import tempfile
from pathlib import Path
from typing import Any

POINTER_PATH = "manifest.json"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_path(path: str) -> str:
    if not isinstance(path, str) or not path or path.startswith("/"):
        raise ValueError("invalid origin path")
    if "\\" in path or "\x00" in path:
        raise ValueError("invalid origin path")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("invalid origin path")
    return path


class LocalOrigin:
    """Immutable object store plus an atomic compare-and-swap generation pointer."""

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, path: str) -> Path:
        path = _validate_path(path)
        full = (self.root / path).resolve()
        if not full.is_relative_to(self.root.resolve()):
            raise ValueError("origin path escapes root")
        return full

    def put(self, path: str, data: bytes) -> str:
        full = self._path(path)
        data = bytes(data)
        value = digest(data)
        if full.exists():
            existing = full.read_bytes()
            if existing != data:
                raise ValueError("immutable origin object conflict")
            return value
        full.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=full.parent, delete=False) as tmp:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp_path = tmp.name
        try:
            os.link(tmp_path, full)
        except FileExistsError:
            if full.read_bytes() != data:
                raise ValueError("immutable origin object conflict")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        if full.read_bytes() != data:
            raise ValueError("origin read-back mismatch")
        return value

    def get(self, path: str) -> bytes:
        return self._path(path).read_bytes()

    def metadata(self, path: str) -> dict[str, Any]:
        full = self._path(path)
        data = full.read_bytes()
        return {"path": path, "size": len(data), "digest": digest(data)}

    def exists(self, path: str) -> bool:
        try:
            return self._path(path).is_file()
        except ValueError:
            return False

    def pointer(self) -> bytes | None:
        full = self._path(POINTER_PATH)
        return full.read_bytes() if full.exists() else None

    def pointer_digest(self) -> str | None:
        data = self.pointer()
        return digest(data) if data is not None else None

    def _pointer_lock(self):
        lock_path = self.root.resolve() / ".pointer.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def atomic_pointer(self, data: bytes, expected_previous_digest: str | None) -> bool:
        lock_fd = self._pointer_lock()
        try:
            current = self.pointer()
            current_digest = digest(current) if current is not None else None
            if current_digest != expected_previous_digest:
                return False
            full = self._path(POINTER_PATH)
            full.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=full.parent, delete=False) as tmp:
                tmp.write(data)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp_path = tmp.name
            try:
                os.replace(tmp_path, full)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            return True
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(lock_fd)
            except OSError:
                pass

    def audit_listing(self) -> list[dict[str, Any]]:
        rows = []
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                rel = path.relative_to(self.root).as_posix()
                if rel == ".pointer.lock":
                    continue
                data = path.read_bytes()
                rows.append({"path": rel, "size": len(data), "digest": digest(data)})
        return rows

    def rollback(self, previous_pointer_bytes: bytes) -> str:
        """Restore a verified retained pointer envelope atomically."""
        import json

        try:
            doc = json.loads(previous_pointer_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("rollback requires a pointer envelope") from exc
        if not isinstance(doc, dict) or doc.get("schema") != "release-pointer":
            raise ValueError("rollback requires a pointer envelope")
        manifest_path = _validate_path(doc.get("manifest_path", ""))
        bundle_path = _validate_path(doc.get("bundle_path", ""))
        if not self.exists(manifest_path) or not self.exists(bundle_path):
            raise ValueError("rollback pointer references missing objects")
        if digest(self.get(manifest_path)) != doc.get("manifest_digest"):
            raise ValueError("rollback manifest digest mismatch")
        if digest(self.get(bundle_path)) != doc.get("bundle_digest"):
            raise ValueError("rollback bundle digest mismatch")
        current = self.pointer()
        current_digest = digest(current) if current is not None else None
        if not self.atomic_pointer(previous_pointer_bytes, current_digest):
            raise ValueError("rollback pointer CAS failed")
        return str(doc["manifest_digest"])
