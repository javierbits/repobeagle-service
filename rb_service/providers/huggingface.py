"""Hugging Face Hub adapter: bounded listing, public eligibility and pinned tree."""

from __future__ import annotations

from typing import Any

from ..tokens import hf_token
from .base import (
    BUDGET_EXCEEDED,
    Budget,
    ChangePage,
    ChangeRecord,
    HeadResult,
    HttpTransport,
    INVALID,
    ManifestEntry,
    ManifestResult,
    ProviderAdapter,
    ProviderError,
    RepoRef,
    UNKNOWN_VISIBILITY,
    VISIBILITY_PUBLIC,
    VISIBILITY_UNKNOWN,
    as_ref,
    check_sha,
    check_sha256,
    check_size,
    normalize_provider_timestamp,
    parse_next_link,
    quote_component,
    utc_iso,
    visibility_error,
    visibility_from_flags,
)

ORIGIN = "huggingface.co"
API_PREFIX = "/api/models"
LISTING_PREFIX = "/api/models"
LIST_FIELDS = (
    "expand[]=createdAt&expand[]=lastModified&expand[]=sha"
    "&expand[]=private&expand[]=gated&expand[]=disabled"
)


class HuggingFaceAdapter(ProviderAdapter):
    provider = "huggingface"
    adapter_version = "hf-v1"
    hosts = ("huggingface.co",)
    api_origin = ORIGIN
    api_prefix = API_PREFIX

    def __init__(
        self,
        transport: HttpTransport | None = None,
        token: str | None = None,
    ):
        super().__init__(transport or HttpTransport())
        self._token = token if token is not None else hf_token()

    def _auth_headers(self) -> dict[str, str] | None:
        if not self._token:
            return None
        return {"Authorization": f"Bearer {self._token}"}

    # -- helpers --------------------------------------------------------
    @staticmethod
    def _model_url(ref: RepoRef) -> str:
        owner = quote_component(ref.owner)
        name = quote_component(ref.name)
        return f"https://{ORIGIN}{API_PREFIX}/{owner}/{name}?{LIST_FIELDS}"

    @staticmethod
    def _tree_prefix(ref: RepoRef, sha: str) -> str:
        return f"{API_PREFIX}/{quote_component(ref.owner)}/{quote_component(ref.name)}/tree/{sha}"

    @staticmethod
    def _listing_url(limit: int) -> str:
        return (
            f"https://{ORIGIN}{LISTING_PREFIX}?sort=lastModified&direction=-1"
            f"&limit={int(limit)}&{LIST_FIELDS}"
        )

    # -- listing --------------------------------------------------------
    def list_changes(self, cursor: str | None, budget: Budget, *, limit: int = 500) -> ChangePage:
        limit = max(1, min(int(limit), 500))
        url = cursor or self._listing_url(limit)
        try:
            if cursor:
                if not cursor.startswith(f"https://{ORIGIN}{LISTING_PREFIX}?"):
                    raise ProviderError(INVALID, "invalid listing cursor")
            response = self.transport.get(
                url,
                origin=ORIGIN,
                prefix=LISTING_PREFIX,
                budget=budget,
                key="hf:list",
                headers=self._auth_headers(),
            )
        except ProviderError as exc:
            return ChangePage(
                complete=False,
                reason=exc.reason,
                error_class=exc.error_class,
                retry_after=exc.retry_after,
            )
        try:
            data = response.json()
        except ProviderError as exc:
            return ChangePage(
                complete=False,
                reason=exc.reason,
                error_class=exc.error_class,
            )
        if not isinstance(data, list) or len(data) > limit:
            return ChangePage(
                complete=False,
                reason="invalid listing page",
                error_class=INVALID,
            )
        records: list[ChangeRecord] = []
        skipped = 0
        for item in data:
            try:
                if not isinstance(item, dict):
                    raise ValueError("not an object")
                repo_id = item["id"]
                if not isinstance(repo_id, str):
                    raise ValueError("bad id")
                ref = RepoRef.from_key(repo_id)
                if ref.host != ORIGIN:
                    raise ValueError("wrong host")
                sha = check_sha(item["sha"])
                modified = normalize_provider_timestamp(item.get("lastModified"))
                created = normalize_provider_timestamp(item.get("createdAt"))
                if modified is None:
                    raise ValueError("bad timestamp")
                visibility = visibility_from_flags(
                    private=item.get("private"),
                    gated=item.get("gated"),
                    disabled=item.get("disabled"),
                )
            except (KeyError, TypeError, ValueError, ProviderError):
                skipped += 1
                continue
            records.append(
                ChangeRecord(
                    repo=ref,
                    sha=sha,
                    modified_at=modified,
                    created_at=created,
                    visibility=visibility,
                )
            )
        next_url = parse_next_link(response.header("Link"))
        complete = True
        reason = None
        error_class = None
        if next_url:
            if next_url == url:
                return ChangePage(
                    records=records,
                    complete=False,
                    reason="looping pagination cursor",
                    error_class=INVALID,
                    skipped=skipped,
                )
            try:
                from .base import validate_url

                validate_url(next_url, origin=ORIGIN, prefix=LISTING_PREFIX)
                if not next_url.startswith(f"https://{ORIGIN}{LISTING_PREFIX}?"):
                    raise ProviderError(INVALID, "next link is not a listing page")
            except ProviderError as exc:
                next_url = None
                complete = False
                reason = "invalid next link"
                error_class = exc.error_class
        budget.spend_page()
        return ChangePage(
            records=records,
            next_cursor=next_url,
            fetched_at=utc_iso(),
            complete=complete,
            reason=reason,
            validator=response.header("ETag") or response.header("Last-Modified"),
            skipped=skipped,
            error_class=error_class,
        )

    # -- head -----------------------------------------------------------
    def resolve_head(self, key: str | RepoRef, budget: Budget) -> HeadResult:
        ref = as_ref(key, self)
        try:
            response = self.transport.get(
                self._model_url(ref),
                origin=ORIGIN,
                prefix=API_PREFIX,
                budget=budget,
                key=f"hf:model:{ref.canonical_key}",
                headers=self._auth_headers(),
            )
            data = response.json()
        except ProviderError as exc:
            return HeadResult(
                repo=ref,
                error_class=exc.error_class,
                reason=exc.reason,
                retry_after=exc.retry_after,
                visibility=VISIBILITY_UNKNOWN,
            )
        if not isinstance(data, dict):
            return HeadResult(
                repo=ref,
                error_class=INVALID,
                reason="invalid model response",
                visibility=VISIBILITY_UNKNOWN,
            )
        try:
            sha = check_sha(data.get("sha"))
        except ProviderError as exc:
            return HeadResult(
                repo=ref,
                error_class=exc.error_class,
                reason="missing or invalid revision",
                visibility=VISIBILITY_UNKNOWN,
            )
        visibility = visibility_from_flags(
            private=data.get("private"),
            gated=data.get("gated"),
            disabled=data.get("disabled"),
        )
        provider_time = normalize_provider_timestamp(data.get("lastModified"))
        if visibility != VISIBILITY_PUBLIC:
            return HeadResult(
                repo=ref,
                sha=sha,
                visibility=visibility,
                provider_time=provider_time,
                fetched_at=utc_iso(),
                validator=response.header("ETag") or response.header("Last-Modified"),
                error_class=visibility_error(visibility),
                reason=(
                    "visibility flags missing"
                    if visibility == VISIBILITY_UNKNOWN
                    else f"repository is {visibility}"
                ),
            )
        return HeadResult(
            repo=ref,
            sha=sha,
            visibility=visibility,
            provider_time=provider_time,
            fetched_at=utc_iso(),
            validator=response.header("ETag") or response.header("Last-Modified"),
        )

    # -- manifest -------------------------------------------------------
    def manifest(
        self,
        key: str | RepoRef,
        full_sha: str,
        cursor: str | None,
        budget: Budget,
    ) -> ManifestResult:
        ref = as_ref(key, self)
        sha = check_sha(full_sha)
        prefix = self._tree_prefix(ref, sha)
        visibility = VISIBILITY_UNKNOWN
        provider_time = None
        if cursor is None:
            # Public eligibility is re-queried before any file-listing request.
            head = self.resolve_head(ref, budget)
            if head.error_class:
                return ManifestResult(
                    repo=ref,
                    sha=sha,
                    visibility=head.visibility,
                    complete=False,
                    reason=head.reason,
                    error_class=head.error_class,
                    retry_after=head.retry_after,
                )
            visibility = head.visibility
            provider_time = head.provider_time
            url = f"https://{ORIGIN}{prefix}?recursive=true"
        else:
            url = cursor
            try:
                from .base import validate_url

                validate_url(url, origin=ORIGIN, prefix=prefix)
            except ProviderError as exc:
                return ManifestResult(
                    repo=ref,
                    sha=sha,
                    complete=False,
                    reason="invalid tree cursor",
                    error_class=exc.error_class,
                )
        try:
            response = self.transport.get(
                url,
                origin=ORIGIN,
                prefix=prefix,
                budget=budget,
                key=f"hf:tree:{ref.canonical_key}:{sha}",
                headers=self._auth_headers(),
            )
            data = response.json()
        except ProviderError as exc:
            return ManifestResult(
                repo=ref,
                sha=sha,
                visibility=visibility,
                provider_time=provider_time,
                complete=False,
                reason=exc.reason,
                error_class=exc.error_class,
                retry_after=exc.retry_after,
            )
        if not isinstance(data, list):
            return ManifestResult(
                repo=ref,
                sha=sha,
                visibility=visibility,
                provider_time=provider_time,
                complete=False,
                reason="invalid tree response",
                error_class=INVALID,
            )
        entries: list[ManifestEntry] = []
        complete = True
        reason: str | None = None
        for item in data:
            if not isinstance(item, dict):
                complete, reason = False, "invalid tree entry"
                continue
            entry_type = item.get("type")
            path = item.get("path")
            if not isinstance(path, str) or not path:
                complete, reason = False, "invalid tree path"
                continue
            if entry_type == "directory":
                # Recursive listings include directory markers; children follow.
                continue
            if entry_type != "file":
                complete, reason = False, "unsupported tree entry"
                continue
            oid = item.get("oid")
            git_oid = None
            if (
                isinstance(oid, str)
                and len(oid) in (40, 64)
                and all(c in "0123456789abcdef" for c in oid.lower())
            ):
                git_oid = oid.lower()
            else:
                complete, reason = False, "invalid git object id"
            size = check_size(item.get("size"))
            lfs = item.get("lfs")
            if isinstance(lfs, dict):
                lfs_sha = check_sha256(lfs.get("oid"))
                lfs_size = check_size(lfs.get("size"))
                if lfs_sha is None:
                    complete, reason = False, "invalid lfs digest"
                    entries.append(
                        ManifestEntry(
                            path=path,
                            kind="file",
                            size=size if size is not None else lfs_size,
                            git_oid=git_oid,
                            lfs_sha256=None,
                            provider_digest=None,
                            digest_algorithm=None,
                            identity_quality="unknown",
                        )
                    )
                    continue
                entries.append(
                    ManifestEntry(
                        path=path,
                        kind="file",
                        size=lfs_size if lfs_size is not None else size,
                        git_oid=git_oid,
                        lfs_sha256=lfs_sha,
                        provider_digest=lfs_sha,
                        digest_algorithm="sha256",
                        identity_quality="lfs_sha256",
                    )
                )
                continue
            if size is None:
                complete, reason = False, "missing file size"
            algorithm = (
                "git-sha1"
                if git_oid and len(git_oid) == 40
                else "git-sha256"
                if git_oid and len(git_oid) == 64
                else None
            )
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
        next_url = parse_next_link(response.header("Link"))
        if next_url:
            if next_url == url:
                complete, reason = False, "looping pagination cursor"
                next_url = None
            else:
                try:
                    from .base import validate_url

                    validate_url(next_url, origin=ORIGIN, prefix=prefix)
                except ProviderError:
                    complete, reason = False, "invalid next link"
                    next_url = None
        budget.spend_page()
        return ManifestResult(
            repo=ref,
            sha=sha,
            entries=entries,
            next_cursor=next_url,
            fetched_at=utc_iso(),
            provider_time=provider_time,
            visibility=visibility,
            complete=complete,
            reason=reason,
            validator=response.header("ETag") or response.header("Last-Modified"),
            bytes_fetched=len(response.body),
        )
