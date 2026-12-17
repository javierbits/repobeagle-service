"""GitHub adapter: constrained git head lookup and bounded commit tree listing."""

from __future__ import annotations

import os
import subprocess
from typing import Any, Callable

from .base import (
    BUDGET_EXCEEDED,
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
    UNSUPPORTED,
    VISIBILITY_PUBLIC,
    VISIBILITY_UNKNOWN,
    as_ref,
    check_sha,
    check_size,
    quote_component,
    utc_iso,
)

API_ORIGIN = "api.github.com"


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


class GitHubAdapter(ProviderAdapter):
    provider = "github"
    adapter_version = "gh-v1"
    hosts = ("github.com",)
    api_origin = API_ORIGIN
    api_prefix = "/repos/"

    def __init__(
        self,
        transport: HttpTransport | None = None,
        git_runner: Callable[[list[str], float], Any] | None = None,
    ):
        super().__init__(transport or HttpTransport())
        self.git_runner = git_runner or _default_git

    @staticmethod
    def _tree_prefix(ref: RepoRef) -> str:
        return (
            f"/repos/{quote_component(ref.owner)}/"
            f"{quote_component(ref.name)}/git/trees/"
        )

    def _git_head(self, ref: RepoRef, budget: Budget) -> str:
        budget.check()
        target = f"https://github.com/{ref.owner}/{ref.name}.git"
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
            line = str(getattr(result, "stdout", "") or "").strip().splitlines()
            if not line:
                raise ProviderError(INVALID, "empty git head response")
            parts = line[0].split()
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
        # Authentication, private repository and permission errors are holds,
        # never confirmed withdrawals.
        raise ProviderError(INACCESSIBLE, "git head lookup failed")

    def list_changes(
        self, cursor: str | None, budget: Budget, *, limit: int = 500
    ) -> ChangePage:
        # A global GitHub feed is not assumed. Curated reconciliation or
        # targeted webhooks supply candidates instead.
        return ChangePage(
            complete=False,
            reason="recent change feed not supported; use curated reconciliation",
            error_class=UNSUPPORTED,
        )

    def resolve_head(self, key: str | RepoRef, budget: Budget) -> HeadResult:
        ref = as_ref(key, self)
        try:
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
            visibility=VISIBILITY_PUBLIC,
            fetched_at=utc_iso(),
        )

    def _get_tree(
        self, ref: RepoRef, tree_sha: str, *, recursive: bool, budget: Budget
    ) -> dict[str, Any]:
        prefix = self._tree_prefix(ref)
        query = "?recursive=1" if recursive else ""
        url = f"https://{API_ORIGIN}{prefix}{tree_sha}{query}"
        response = self.transport.get(
            url,
            origin=API_ORIGIN,
            prefix=prefix,
            budget=budget,
            key=f"gh:tree:{ref.canonical_key}:{tree_sha}:{int(recursive)}",
        )
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("tree"), list):
            raise ProviderError(INVALID, "invalid GitHub tree response")
        return data

    def _entries_from_tree(
        self, tree: list[Any], *, complete: bool, reason: str | None
    ) -> tuple[list[ManifestEntry], bool, str | None]:
        entries: list[ManifestEntry] = []
        for item in tree:
            if not isinstance(item, dict):
                complete, reason = False, "invalid tree entry"
                continue
            entry_type = item.get("type")
            path = item.get("path")
            if not isinstance(path, str) or not path:
                complete, reason = False, "invalid tree path"
                continue
            if entry_type == "tree":
                continue
            if entry_type not in ("blob", "commit"):
                complete, reason = False, "unsupported tree entry"
                continue
            oid = item.get("sha")
            git_oid = None
            if isinstance(oid, str) and len(oid) in (40, 64) and all(
                c in "0123456789abcdef" for c in oid.lower()
            ):
                git_oid = oid.lower()
            else:
                complete, reason = False, "invalid git object id"
            algorithm = (
                "git-sha1"
                if git_oid and len(git_oid) == 40
                else "git-sha256"
                if git_oid and len(git_oid) == 64
                else None
            )
            mode = str(item.get("mode") or "")
            if entry_type == "commit" or mode == "160000":
                # Submodules are never followed; recorded as references only.
                entries.append(
                    ManifestEntry(
                        path=path,
                        kind="submodule",
                        size=None,
                        git_oid=git_oid,
                        provider_digest=git_oid,
                        digest_algorithm=algorithm,
                        identity_quality="git_oid" if git_oid else "unknown",
                    )
                )
                continue
            size = check_size(item.get("size"))
            if size is None:
                complete, reason = False, "missing file size"
            if mode == "120000":
                # Symlinks are recorded, never followed.
                entries.append(
                    ManifestEntry(
                        path=path,
                        kind="symlink",
                        size=size,
                        git_oid=git_oid,
                        provider_digest=git_oid,
                        digest_algorithm=algorithm,
                        identity_quality="git_oid" if git_oid else "unknown",
                    )
                )
                continue
            entries.append(
                ManifestEntry(
                    path=path,
                    kind="file",
                    size=size,
                    git_oid=git_oid,
                    lfs_sha256=None,
                    provider_digest=git_oid,
                    digest_algorithm=algorithm,
                    identity_quality="git_oid" if git_oid else "unknown",
                )
            )
        return entries, complete, reason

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
                reason="unexpected tree cursor",
                error_class=INVALID,
            )
        entries: list[ManifestEntry] = []
        complete = True
        reason: str | None = None
        bytes_fetched = 0
        validator = None
        try:
            root = self._get_tree(ref, sha, recursive=True, budget=budget)
            budget.spend_page()
            if not root.get("truncated"):
                parsed, complete, reason = self._entries_from_tree(
                    root["tree"], complete=True, reason=None
                )
                entries.extend(parsed)
            else:
                # Walk required subtrees within the same bounded budget.
                root_nr = self._get_tree(ref, sha, recursive=False, budget=budget)
                budget.spend_page()
                parsed, complete, reason = self._entries_from_tree(
                    root_nr["tree"], complete=True, reason=None
                )
                entries.extend(parsed)
                queue = [
                    item["sha"]
                    for item in root_nr["tree"]
                    if isinstance(item, dict) and item.get("type") == "tree"
                ]
                seen = {sha}
                while queue:
                    sub_sha = queue.pop(0)
                    if not isinstance(sub_sha, str) or sub_sha in seen:
                        continue
                    seen.add(sub_sha)
                    try:
                        subtree = self._get_tree(
                            ref, check_sha(sub_sha), recursive=True, budget=budget
                        )
                        budget.spend_page()
                    except ProviderError as exc:
                        if exc.error_class == BUDGET_EXCEEDED:
                            complete = False
                            reason = "tree_budget_exhausted"
                            break
                        raise
                    if subtree.get("truncated"):
                        try:
                            shallow = self._get_tree(
                                ref, check_sha(sub_sha), recursive=False, budget=budget
                            )
                            budget.spend_page()
                        except ProviderError as exc:
                            if exc.error_class == BUDGET_EXCEEDED:
                                complete = False
                                reason = "tree_budget_exhausted"
                                break
                            raise
                        parsed, complete, reason = self._entries_from_tree(
                            shallow["tree"], complete=complete, reason=reason
                        )
                        entries.extend(parsed)
                        queue.extend(
                            item["sha"]
                            for item in shallow["tree"]
                            if isinstance(item, dict) and item.get("type") == "tree"
                        )
                    else:
                        parsed, complete, reason = self._entries_from_tree(
                            subtree["tree"], complete=complete, reason=reason
                        )
                        entries.extend(parsed)
        except ProviderError as exc:
            return ManifestResult(
                repo=ref,
                sha=sha,
                entries=entries,
                complete=False,
                reason=exc.reason,
                error_class=exc.error_class,
                retry_after=exc.retry_after,
                visibility=VISIBILITY_UNKNOWN,
            )
        # Keep the last entry for duplicate paths deterministic; manifests.py
        # rejects duplicates, so surface duplicate as incomplete here.
        paths = [e.path for e in entries]
        if len(paths) != len(set(paths)):
            complete = False
            reason = "duplicate tree path"
        return ManifestResult(
            repo=ref,
            sha=sha,
            entries=entries,
            fetched_at=utc_iso(),
            visibility=VISIBILITY_PUBLIC,
            complete=complete,
            reason=reason,
            validator=validator,
            bytes_fetched=bytes_fetched,
        )
