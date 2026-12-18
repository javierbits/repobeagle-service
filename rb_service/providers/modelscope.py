"""ModelScope adapter.  .ai and .cn hosts are kept strictly separate."""

from __future__ import annotations

import os
import subprocess
from typing import Any, Callable

from .base import (
    Budget,
    ChangePage,
    HeadResult,
    HttpTransport,
    INACCESSIBLE,
    INVALID,
    ManifestEntry,
    ManifestResult,
    NOT_FOUND,
    ProviderAdapter,
    ProviderError,
    RepoRef,
    TIMEOUT,
    TRANSIENT,
    UNKNOWN_VISIBILITY,
    UNSUPPORTED,
    VISIBILITY_PUBLIC,
    VISIBILITY_UNKNOWN,
    as_ref,
    check_sha,
    check_sha256,
    check_size,
    normalize_provider_timestamp,
    quote_component,
    utc_iso,
)

PUBLIC_VISIBILITY = 5


def _default_git(argv: list[str], timeout: float):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "LC_ALL": "C",
    }
    try:
        return subprocess.run(
            argv,
            env=env,
            timeout=max(0.1, timeout),
            capture_output=True,
            text=True,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ProviderError(TIMEOUT, "git lookup timed out") from exc
    except OSError as exc:
        raise ProviderError(TRANSIENT, "git unavailable") from exc


class ModelScopeAdapter(ProviderAdapter):
    provider = "modelscope"
    adapter_version = "ms-v1"
    hosts = ("modelscope.cn", "modelscope.ai")

    def __init__(
        self,
        transport: HttpTransport | None = None,
        git_runner: Callable[[list[str], float], Any] | None = None,
    ):
        super().__init__(transport or HttpTransport())
        self.git_runner = git_runner or _default_git

    @staticmethod
    def _api_origin(ref: RepoRef) -> str:
        if ref.host not in ("modelscope.cn", "modelscope.ai"):
            raise ValueError("unrecognized ModelScope host")
        return f"www.{ref.host}"

    def _model_prefix(self, ref: RepoRef) -> str:
        return (
            f"/api/v1/models/{quote_component(ref.owner)}/"
            f"{quote_component(ref.name)}"
        )

    def _model_info(self, ref: RepoRef, budget: Budget) -> tuple[dict[str, Any], Any]:
        origin = self._api_origin(ref)
        prefix = self._model_prefix(ref)
        response = self.transport.get(
            f"https://{origin}{prefix}",
            origin=origin,
            prefix=prefix,
            budget=budget,
            key=f"ms:model:{ref.host}:{ref.canonical_key}",
        )
        try:
            doc = response.json()
        except ProviderError as exc:
            raise ProviderError(INVALID, "invalid model response") from exc
        if not isinstance(doc, dict) or doc.get("Code") != 200:
            raise ProviderError(INVALID, "unexpected model response")
        data = doc.get("Data")
        if not isinstance(data, dict):
            raise ProviderError(INVALID, "missing model data")
        return data, response

    @staticmethod
    def _visibility(data: dict[str, Any]) -> str:
        for key, visibility in (
            ("Private", "private"),
            ("Gated", "gated"),
            ("Disabled", "disabled"),
        ):
            if data.get(key) is True:
                return visibility
        visibility = data.get("Visibility")
        if visibility is None:
            return VISIBILITY_UNKNOWN
        if visibility == PUBLIC_VISIBILITY:
            return VISIBILITY_PUBLIC
        return VISIBILITY_UNKNOWN

    def _git_head(self, ref: RepoRef, budget: Budget) -> str:
        budget.check()
        target = f"https://www.{ref.host}/{ref.owner}/{ref.name}.git"
        argv = [
            "git",
            "-c",
            "http.followRedirects=false",
            "ls-remote",
            "--exit-code",
            target,
            "HEAD",
        ]
        result = self.git_runner(argv, min(45.0, budget.remaining_seconds()))
        budget.spend_request()
        code = getattr(result, "returncode", 1)
        stderr = str(getattr(result, "stderr", "") or "")
        if code == 0:
            lines = str(getattr(result, "stdout", "") or "").strip().splitlines()
            if not lines:
                raise ProviderError(INVALID, "empty git head response")
            parts = lines[0].split()
            if len(parts) < 2 or parts[1] != "HEAD":
                raise ProviderError(INVALID, "unexpected git head response")
            return check_sha(parts[0])
        if code == 2:
            raise ProviderError(NOT_FOUND, "repository or HEAD not found")
        lowered = stderr.casefold()
        if "could not resolve host" in lowered or "failed to connect" in lowered:
            raise ProviderError(TRANSIENT, "network error during git lookup")
        if "timed out" in lowered:
            raise ProviderError(TIMEOUT, "git lookup timed out")
        raise ProviderError(INACCESSIBLE, "git head lookup failed")

    def list_changes(
        self, cursor: str | None, budget: Budget, *, limit: int = 500
    ) -> ChangePage:
        return ChangePage(
            complete=False,
            reason="recent change feed not supported; use curated reconciliation",
            error_class=UNSUPPORTED,
        )

    def resolve_head(self, key: str | RepoRef, budget: Budget) -> HeadResult:
        ref = as_ref(key, self)
        try:
            data, response = self._model_info(ref, budget)
            visibility = self._visibility(data)
            if visibility != VISIBILITY_PUBLIC:
                return HeadResult(
                    repo=ref,
                    visibility=visibility,
                    error_class=(
                        "unknown_visibility"
                        if visibility == VISIBILITY_UNKNOWN
                        else visibility
                    ),
                    reason="public visibility not established",
                    fetched_at=utc_iso(),
                    validator=response.header("ETag") or response.header("Last-Modified"),
                )
            sha = self._git_head(ref, budget)
        except ProviderError as exc:
            return HeadResult(
                repo=ref,
                error_class=exc.error_class,
                reason=exc.reason,
                retry_after=exc.retry_after,
                visibility=VISIBILITY_UNKNOWN,
            )
        return HeadResult(
            repo=ref,
            sha=sha,
            visibility=visibility,
            provider_time=normalize_provider_timestamp(data.get("GmtModified")),
            fetched_at=utc_iso(),
            validator=response.header("ETag") or response.header("Last-Modified"),
        )

    def manifest(
        self,
        key: str | RepoRef,
        full_sha: str,
        cursor: str | None,
        budget: Budget,
    ) -> ManifestResult:
        ref = as_ref(key, self)
        sha = check_sha(full_sha)
        if cursor is not None:
            return ManifestResult(
                repo=ref,
                sha=sha,
                complete=False,
                reason="unexpected file cursor",
                error_class=INVALID,
            )
        origin = self._api_origin(ref)
        prefix = self._model_prefix(ref)
        try:
            data, info_response = self._model_info(ref, budget)
            visibility = self._visibility(data)
            if visibility != VISIBILITY_PUBLIC:
                return ManifestResult(
                    repo=ref,
                    sha=sha,
                    visibility=visibility,
                    complete=False,
                    reason="public visibility not established",
                    error_class=(
                        "unknown_visibility"
                        if visibility == VISIBILITY_UNKNOWN
                        else visibility
                    ),
                )
            url = (
                f"https://{origin}{prefix}/repo/files"
                f"?Revision={sha}&Recursive=true"
            )
            response = self.transport.get(
                url,
                origin=origin,
                prefix=prefix,
                budget=budget,
                key=f"ms:files:{ref.host}:{ref.canonical_key}:{sha}",
            )
            doc = response.json()
        except ProviderError as exc:
            return ManifestResult(
                repo=ref,
                sha=sha,
                complete=False,
                reason=exc.reason,
                error_class=exc.error_class,
                retry_after=exc.retry_after,
                visibility=VISIBILITY_UNKNOWN,
            )
        if not isinstance(doc, dict) or doc.get("Code") != 200:
            return ManifestResult(
                repo=ref,
                sha=sha,
                visibility=visibility,
                complete=False,
                reason="unexpected file listing response",
                error_class=INVALID,
            )
        payload = doc.get("Data")
        files = payload.get("Files") if isinstance(payload, dict) else None
        if not isinstance(files, list):
            return ManifestResult(
                repo=ref,
                sha=sha,
                visibility=visibility,
                complete=False,
                reason="missing file list",
                error_class=INVALID,
            )
        entries: list[ManifestEntry] = []
        complete = True
        reason: str | None = None
        for item in files:
            if not isinstance(item, dict):
                complete, reason = False, "invalid file entry"
                continue
            path = item.get("Path")
            entry_type = item.get("Type")
            if not isinstance(path, str) or not path:
                complete, reason = False, "invalid file path"
                continue
            if entry_type == "tree":
                continue
            if entry_type != "blob":
                complete, reason = False, "unsupported file entry"
                continue
            mode = str(item.get("Mode") or "")
            digest = check_sha256(item.get("Sha256"))
            size = check_size(item.get("Size"))
            if digest is None:
                complete, reason = False, "missing or invalid sha256"
            if size is None:
                complete, reason = False, "missing file size"
            if mode == "120000":
                entries.append(
                    ManifestEntry(
                        path=path,
                        kind="symlink",
                        size=size,
                        provider_digest=digest,
                        digest_algorithm="sha256" if digest else None,
                        identity_quality="provider_sha256" if digest else "unknown",
                    )
                )
                continue
            if mode == "160000":
                entries.append(
                    ManifestEntry(
                        path=path,
                        kind="submodule",
                        size=None,
                        provider_digest=digest,
                        digest_algorithm="sha256" if digest else None,
                        identity_quality="provider_sha256" if digest else "unknown",
                    )
                )
                continue
            is_lfs = item.get("IsLFS") is True
            entries.append(
                ManifestEntry(
                    path=path,
                    kind="file",
                    size=size,
                    lfs_sha256=digest if is_lfs else None,
                    provider_digest=digest,
                    digest_algorithm="sha256" if digest else None,
                    identity_quality=(
                        "lfs_sha256"
                        if is_lfs and digest
                        else "provider_sha256"
                        if digest
                        else "unknown"
                    ),
                )
            )
        paths = [e.path for e in entries]
        if len(paths) != len(set(paths)):
            complete, reason = False, "duplicate file path"
        budget.spend_page()
        return ManifestResult(
            repo=ref,
            sha=sha,
            entries=entries,
            fetched_at=utc_iso(),
            provider_time=normalize_provider_timestamp(data.get("GmtModified")),
            visibility=visibility,
            complete=complete,
            reason=reason,
            validator=info_response.header("ETag")
            or info_response.header("Last-Modified"),
            bytes_fetched=len(response.body),
        )
