"""Provider-neutral static origin interface and local content-addressed origin."""

from __future__ import annotations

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

    def atomic_pointer(self, data: bytes, expected_previous_digest: str | None) -> bool:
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
        os.replace(tmp_path, full)
        return True

    def audit_listing(self) -> list[dict[str, Any]]:
        rows = []
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                rel = path.relative_to(self.root).as_posix()
                data = path.read_bytes()
                rows.append({"path": rel, "size": len(data), "digest": digest(data)})
        return rows

    def rollback(self, previous_manifest_bytes: bytes) -> str:
        value = digest(previous_manifest_bytes)
        manifest_path = f"manifests/{value}.json"
        if self.exists(manifest_path):
            stored = self.get(manifest_path)
            if stored != previous_manifest_bytes:
                raise ValueError("rollback manifest digest mismatch")
        else:
            self.put(manifest_path, previous_manifest_bytes)
        current = self.pointer()
        if current != previous_manifest_bytes:
            # Operator rollback restores a verified retained generation.
            self.atomic_pointer(previous_manifest_bytes, digest(current) if current else None)
        return value
