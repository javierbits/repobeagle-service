"""Publish the generated static site through the Cloudflare Pages API.

The service never needs Node or a local Cloudflare CLI.  The API token is read
from a caller-selected mode-0600 file, used only as an Authorization header,
and never written to logs or the deployment state file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import os
import re
import secrets
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

API_BASE = "https://api.cloudflare.com/client/v4"
MAX_ASSET_COUNT = 20_000
MAX_ASSET_SIZE = 25 * 1024 * 1024
MAX_BUCKET_BYTES = 32 * 1024 * 1024
MAX_BUCKET_FILES = 1_000
IGNORED_FILES = {"_headers", "_redirects", "_routes.json", "_worker.js"}
IGNORED_DIRS = {".git", ".wrangler", "node_modules", "functions"}
LEGACY_ROOT_DIRS = {"search", "manifests"}


class CloudflareError(RuntimeError):
    """Bounded Cloudflare API failure without leaking credentials."""


def read_token_file(path: str | Path) -> str:
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Cloudflare token file must not be a symlink")
    st = path.stat()
    if st.st_mode & 0o077:
        raise ValueError("Cloudflare token file must be mode 0600")
    token = path.read_text(encoding="utf-8").strip()
    if not token or "\n" in token or "\r" in token or len(token) > 4096:
        raise ValueError("invalid Cloudflare token file")
    return token


def _validate_site_file(path: Path, root: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("site contains a symlink or non-regular file")
    size = path.stat().st_size
    raw = path.read_bytes()
    extension = path.suffix[1:] if path.suffix else ""
    # Pages asset hashes are opaque keys; keep the same 32-hex shape as the
    # official uploader so Cloudflare's asset cache accepts them.
    digest = hashlib.sha256(base64.b64encode(raw) + extension.encode("utf-8")).hexdigest()[:32]
    return {
        "path": path.relative_to(root).as_posix(),
        "abs": path,
        "hash": digest,
        "size": size,
        "content_type": mimetypes.guess_type(str(path))[0] or "application/octet-stream",
    }


def collect_site(
    out_dir: str | Path,
) -> tuple[list[dict[str, Any]], bytes | None, bytes | None, list[str]]:
    root = Path(out_dir)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("site output must be a real directory")
    files: list[dict[str, Any]] = []
    headers: bytes | None = None
    redirects: bytes | None = None
    oversized: list[str] = []
    for current, dirs, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in list(dirs):
            child = current_path / name
            if child.is_symlink():
                raise ValueError("site contains a symlinked directory")
            if name in IGNORED_DIRS:
                dirs.remove(name)
            elif current_path == root and name in LEGACY_ROOT_DIRS:
                dirs.remove(name)
        for name in sorted(names):
            child = current_path / name
            rel = child.relative_to(root).as_posix()
            if rel == "_headers":
                headers = child.read_bytes()
                continue
            if rel == "_redirects":
                redirects = child.read_bytes()
                continue
            if rel == "manifest.json":
                # The legacy bucket manifest points at legacy shards; the
                # Cloudflare Pages free file limit cannot carry both the v1
                # catalog and the old shard set. Keep the legacy tree in
                # staging for local compatibility.
                continue
            if name in IGNORED_FILES or name == ".DS_Store":
                continue
            if child.is_symlink() or not child.is_file():
                raise ValueError("site contains a symlink or non-regular file")
            if child.stat().st_size > MAX_ASSET_SIZE:
                oversized.append(rel)
                continue
            files.append(_validate_site_file(child, root))
            if len(files) > MAX_ASSET_COUNT:
                raise ValueError("site exceeds the 20,000-file Cloudflare Pages limit")
    if not files:
        raise ValueError("site has no deployable files")
    if not any(item["path"] == "index.html" for item in files):
        raise ValueError("site is missing index.html")
    return sorted(files, key=lambda item: item["path"]), headers, redirects, oversized


def site_manifest(
    files: list[dict[str, Any]], headers: bytes | None, redirects: bytes | None
) -> tuple[str, str]:
    manifest = {"/" + item["path"]: item["hash"] for item in files}
    digest = hashlib.sha256(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        + (headers or b"")
        + (redirects or b"")
    ).hexdigest()
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")), digest


def _http_request(
    method: str,
    path: str,
    *,
    token: str,
    body: bytes | None = None,
    content_type: str | None = None,
    timeout: int = 90,
) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {token}"}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(
        API_BASE + path,
        data=body,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read(8192)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            errors = parsed.get("errors") or []
            message = "; ".join(
                str(item.get("message") or item.get("code") or "API error")
                for item in errors[:3]
                if isinstance(item, dict)
            )
        except (ValueError, UnicodeDecodeError):
            message = "HTTP error"
        raise CloudflareError(f"Cloudflare API {exc.code}: {message or 'request failed'}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise CloudflareError(f"Cloudflare API request failed: {type(exc).__name__}") from exc
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CloudflareError("Cloudflare API returned invalid JSON") from exc
    if not isinstance(parsed, dict) or parsed.get("success") is not True:
        raise CloudflareError("Cloudflare API reported failure")
    return parsed


def _multipart(
    fields: list[tuple[str, str]],
    files: list[tuple[str, str, bytes, str]],
) -> tuple[bytes, str]:
    boundary = "----repobeagle-" + secrets.token_hex(12)
    chunks: list[bytes] = []
    for name, value in fields:
        chunks.extend(
            [
                f"--{boundary}\r\n".encode(),
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode(),
                str(value).encode("utf-8"),
                b"\r\n",
            ]
        )
    for name, filename, data, content_type in files:
        chunks.extend(
            [
                f"--{boundary}\r\n".encode(),
                f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode(),
                f"Content-Type: {content_type}\r\n\r\n".encode(),
                data,
                b"\r\n",
            ]
        )
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def _buckets(files: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    buckets: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    size = 0
    for item in sorted(files, key=lambda entry: (-entry["size"], entry["hash"])):
        if current and (size + item["size"] > MAX_BUCKET_BYTES or len(current) >= MAX_BUCKET_FILES):
            buckets.append(current)
            current = []
            size = 0
        current.append(item)
        size += item["size"]
    if current:
        buckets.append(current)
    return buckets


def _upload_missing(
    missing_files: list[dict[str, Any]],
    jwt: str,
    *,
    request: Callable[..., dict[str, Any]] = _http_request,
    log: Callable[[str], None] | None = None,
) -> int:
    # Cloudflare stores one object per hash; duplicate content is uploaded once.
    unique: dict[str, dict[str, Any]] = {}
    for item in missing_files:
        unique.setdefault(item["hash"], item)
    uploaded = 0
    for bucket in _buckets(list(unique.values())):
        payload = []
        for item in bucket:
            payload.append(
                {
                    "key": item["hash"],
                    "value": base64.b64encode(item["abs"].read_bytes()).decode("ascii"),
                    "metadata": {"contentType": item["content_type"]},
                    "base64": True,
                }
            )
        request(
            "POST",
            "/pages/assets/upload",
            token=jwt,
            body=json.dumps(payload, separators=(",", ":")).encode(),
            content_type="application/json",
        )
        uploaded += len(bucket)
        if log:
            log(f"uploaded {uploaded} new site assets")
    return uploaded


def deploy_pages(
    out_dir: str | Path,
    *,
    token: str,
    account_id: str,
    project: str,
    branch: str = "main",
    commit_message: str | None = None,
    commit_hash: str | None = None,
    commit_dirty: bool = True,
    state_file: str | Path | None = None,
    force: bool = False,
    request: Callable[..., dict[str, Any]] = _http_request,
    sleep: Callable[[float], None] = time.sleep,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{32}", account_id):
        raise ValueError("invalid Cloudflare account id")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", project):
        raise ValueError("invalid Cloudflare Pages project")
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,128}", branch):
        raise ValueError("invalid deployment branch")
    files, headers, redirects, oversized = collect_site(out_dir)
    if oversized:
        base = (redirects or b"").decode("utf-8", errors="strict").splitlines()
        existing = set(base)
        for rel in oversized:
            line = f"/{rel} https://repobeagle.javierbits.com/{rel} 301"
            if line not in existing:
                base.append(line)
                existing.add(line)
        redirects = ("\n".join(base) + "\n").encode()
    manifest_json, digest = site_manifest(files, headers, redirects)
    state_path = Path(state_file) if state_file is not None else None
    if state_path is not None and not force and state_path.is_file():
        try:
            previous = json.loads(state_path.read_bytes())
        except (OSError, ValueError):
            previous = None
        if isinstance(previous, dict) and previous.get("site_digest") == digest:
            return {
                "skipped": "unchanged",
                "site_digest": digest,
                "deployment_id": previous.get("deployment_id"),
                "url": previous.get("url"),
                "files": len(files),
                "oversized": oversized,
            }

    project_path = f"/accounts/{account_id}/pages/projects/{project}"
    request("GET", project_path, token=token)
    upload = request("GET", project_path + "/upload-token", token=token)
    jwt = (upload.get("result") or {}).get("jwt")
    if not isinstance(jwt, str) or not jwt:
        raise CloudflareError("Cloudflare did not return an upload token")
    hashes = sorted({item["hash"] for item in files})
    checked = request(
        "POST",
        "/pages/assets/check-missing",
        token=jwt,
        body=json.dumps({"hashes": hashes}).encode(),
        content_type="application/json",
    )
    missing = checked.get("result")
    if not isinstance(missing, list):
        raise CloudflareError("Cloudflare check-missing response was invalid")
    missing_set = {str(item) for item in missing}
    missing_files = [item for item in files if item["hash"] in missing_set]
    uploaded = _upload_missing(missing_files, jwt, request=request, log=log)
    try:
        request(
            "POST",
            "/pages/assets/upsert-hashes",
            token=jwt,
            body=json.dumps({"hashes": hashes}).encode(),
            content_type="application/json",
        )
    except CloudflareError:
        # The deployment still works; only future upload caching is affected.
        pass

    fields: list[tuple[str, str]] = [("manifest", manifest_json), ("branch", branch)]
    if commit_message:
        fields.append(("commit_message", commit_message[:384]))
    if commit_hash:
        fields.append(("commit_hash", commit_hash))
    if commit_dirty:
        fields.append(("commit_dirty", "true"))
    multipart_files: list[tuple[str, str, bytes, str]] = []
    if headers is not None:
        multipart_files.append(("_headers", "_headers", headers, "text/plain"))
    if redirects is not None:
        multipart_files.append(("_redirects", "_redirects", redirects, "text/plain"))
    body, content_type = _multipart(fields, multipart_files)
    created = request(
        "POST",
        project_path + "/deployments",
        token=token,
        body=body,
        content_type=content_type,
    )
    result = created.get("result") or {}
    deployment_id = result.get("id")
    if not isinstance(deployment_id, str) or not deployment_id:
        raise CloudflareError("Cloudflare deployment response had no id")
    url = result.get("url")
    stage_status = None
    if result.get("latest_stage"):
        for attempt in range(60):
            if attempt:
                sleep(1)
            current = (
                request(
                    "GET",
                    f"{project_path}/deployments/{deployment_id}",
                    token=token,
                ).get("result")
                or {}
            )
            stage_status = (current.get("latest_stage") or {}).get("status")
            url = current.get("url") or url
            if stage_status in ("success", "failure", "canceled"):
                break
        if stage_status == "failure":
            raise CloudflareError("Cloudflare deployment failed")
    if state_path is not None:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = state_path.with_name(state_path.name + ".tmp")
        tmp.write_text(
            json.dumps(
                {
                    "site_digest": digest,
                    "deployment_id": deployment_id,
                    "url": url,
                    "branch": branch,
                    "files": len(files),
                    "uploaded": uploaded,
                    "deployed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        os.chmod(tmp, 0o600)
        os.replace(tmp, state_path)
    return {
        "site_digest": digest,
        "deployment_id": deployment_id,
        "url": url,
        "branch": branch,
        "files": len(files),
        "oversized": oversized,
        "uploaded": uploaded,
        "skipped": 0,
        "stage_status": stage_status,
    }
