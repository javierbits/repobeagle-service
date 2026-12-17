"""Provider-neutral discovery contracts, budgets and bounded HTTP transport."""

from __future__ import annotations

import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Callable

from ..sources import HOSTS, identity, revision

USER_AGENT = "repobeagle-service/0.2"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 10 * 1024 * 1024
MAX_PAGES = 3
PASS_DEADLINE = 60.0

# Error classes are stable, sanitized reason codes.  They never contain raw
# provider payloads, URLs with credentials or private identifiers.
RATE_LIMITED = "rate_limited"
TRANSIENT = "transient"
TIMEOUT = "timeout"
INACCESSIBLE = "inaccessible"
GATED = "gated"
PRIVATE = "private"
DISABLED = "disabled"
NOT_FOUND = "not_found"
WITHDRAWN = "withdrawn"
INVALID = "invalid"
BUDGET_EXCEEDED = "budget_exceeded"
INCOMPLETE = "incomplete"
UNKNOWN_VISIBILITY = "unknown_visibility"
UNSUPPORTED = "unsupported"

RETRYABLE = {RATE_LIMITED, TRANSIENT, TIMEOUT}
WITHDRAWAL_CLASSES = {INACCESSIBLE, GATED, PRIVATE, DISABLED, NOT_FOUND, WITHDRAWN}

VISIBILITY_PUBLIC = "public"
VISIBILITY_PRIVATE = "private"
VISIBILITY_GATED = "gated"
VISIBILITY_DISABLED = "disabled"
VISIBILITY_UNKNOWN = "unknown"

_HEX = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def utc_iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(
        ts if ts is not None else time.time(), UTC
    ).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_provider_timestamp(value: Any) -> str | None:
    """Normalize an ISO provider timestamp to UTC seconds; invalid becomes None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    """Parse Retry-After seconds or HTTP-date into an absolute epoch second."""
    if not value:
        return None
    text = value.strip()
    now = time.time() if now is None else now
    if text.isdigit():
        return now + int(text)
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


@dataclass(frozen=True)
class RepoRef:
    """Normalized provider identity.  Canonical key preserves existing encodings."""

    provider: str
    host: str
    owner: str
    name: str
    provider_id: str | None = None

    @property
    def canonical_key(self) -> str:
        if self.host == "huggingface.co":
            return f"{self.owner}/{self.name}"
        return f"{self.owner}@{self.host}/{self.name}"

    @property
    def identity_key(self) -> str:
        """Provider case rules: hosts and repository components fold for matching."""
        return f"{self.provider}:{self.host.casefold()}:{self.owner.casefold()}/{self.name.casefold()}"

    def same_repository(self, other: "RepoRef") -> bool:
        if self.provider != other.provider or self.host != other.host:
            return False
        if self.provider_id and other.provider_id:
            return self.provider_id == other.provider_id
        return self.owner.casefold() == other.owner.casefold() and (
            self.name.casefold() == other.name.casefold()
        )

    def renamed(self, owner: str, name: str, *, provider_id: str | None = None) -> "RepoRef":
        """Explicit rename keeping provider identity (and provider_id when known)."""
        return RepoRef.from_parts(
            self.host,
            owner,
            name,
            provider_id=provider_id if provider_id is not None else self.provider_id,
        )

    @classmethod
    def from_parts(
        cls, host: str, owner: str, name: str, *, provider_id: str | None = None
    ) -> "RepoRef":
        host = host.casefold()
        if host not in HOSTS:
            raise ValueError("unrecognized provider host")
        key = (
            f"{owner}/{name}"
            if host == "huggingface.co"
            else f"{owner}@{host}/{name}"
        )
        parsed_host, parsed_owner, parsed_name = identity(key)
        if parsed_host != host:
            raise ValueError("invalid provider identity")
        return cls(
            provider=HOSTS[host],
            host=host,
            owner=parsed_owner,
            name=parsed_name,
            provider_id=provider_id,
        )

    @classmethod
    def from_key(cls, key: str) -> "RepoRef":
        host, owner, name = identity(key)
        return cls(provider=HOSTS[host], host=host, owner=owner, name=name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "host": self.host,
            "owner": self.owner,
            "name": self.name,
            "provider_id": self.provider_id,
            "canonical_key": self.canonical_key,
        }


@dataclass
class Budget:
    """Per-pass request, page, byte and wall-clock budget."""

    max_pages: int = MAX_PAGES
    max_response_bytes: int = MAX_RESPONSE_BYTES
    max_total_bytes: int = MAX_TOTAL_BYTES
    deadline_seconds: float = PASS_DEADLINE
    max_requests: int = 30
    started: float = field(default_factory=time.monotonic)
    clock: Callable[[], float] = time.monotonic
    pages: int = 0
    requests: int = 0
    bytes_used: int = 0

    def elapsed(self) -> float:
        return max(0.0, self.clock() - self.started)

    def remaining_seconds(self) -> float:
        return max(0.0, self.deadline_seconds - self.elapsed())

    def check(self) -> None:
        if self.remaining_seconds() <= 0:
            raise ProviderError(BUDGET_EXCEEDED, "pass deadline exceeded")
        if self.requests >= self.max_requests:
            raise ProviderError(BUDGET_EXCEEDED, "request budget exhausted")
        if self.pages >= self.max_pages:
            raise ProviderError(BUDGET_EXCEEDED, "page budget exhausted")

    def spend_request(self) -> None:
        self.requests += 1

    def spend_page(self) -> None:
        self.pages += 1

    def spend_bytes(self, count: int) -> None:
        if count < 0:
            raise ValueError("negative byte count")
        if self.bytes_used + count > self.max_total_bytes:
            raise ProviderError(BUDGET_EXCEEDED, "total byte budget exhausted")
        self.bytes_used += count


class ProviderError(RuntimeError):
    def __init__(
        self,
        error_class: str,
        reason: str = "",
        *,
        retry_after: float | None = None,
        status: int | None = None,
    ):
        super().__init__(reason or error_class)
        self.error_class = error_class
        self.reason = reason
        self.retry_after = retry_after
        self.status = status


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    cached: bool = False

    def header(self, name: str) -> str | None:
        target = name.casefold()
        for key, value in self.headers.items():
            if key.casefold() == target:
                return value
        return None

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProviderError(INVALID, "invalid JSON response") from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D102
        return None


def validate_url(url: str, *, origin: str, prefix: str) -> str:
    """Enforce exact HTTPS origin, no credentials/port, and path prefix."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise ProviderError(INVALID, "unparseable URL") from exc
    if parts.scheme != "https":
        raise ProviderError(INVALID, "non-HTTPS URL")
    if parts.username or parts.password:
        raise ProviderError(INVALID, "credentials in URL")
    if parts.hostname != origin or parts.port not in (None, 443):
        raise ProviderError(INVALID, "unexpected origin")
    if parts.fragment:
        raise ProviderError(INVALID, "URL fragment not allowed")
    path = parts.path or "/"
    if ".." in path.split("/"):
        raise ProviderError(INVALID, "path traversal in URL")
    if not path.startswith(prefix):
        raise ProviderError(INVALID, "URL outside provider prefix")
    return url


def _default_fetch(
    url: str, headers: dict[str, str], timeout: float, max_bytes: int
) -> HttpResponse:
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=max(0.1, timeout)) as resp:
            length = resp.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > max_bytes:
                raise ProviderError(BUDGET_EXCEEDED, "response exceeds byte cap")
            body = resp.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ProviderError(BUDGET_EXCEEDED, "response exceeds byte cap")
            return HttpResponse(
                status=resp.status,
                headers=dict(resp.headers.items()),
                body=body,
                url=url,
            )
    except urllib.error.HTTPError as exc:
        body = b""
        try:
            body = exc.read(max_bytes + 1)[:max_bytes]
        except Exception:  # noqa: BLE001 - body is diagnostic only
            pass
        headers_out = dict(exc.headers.items()) if exc.headers else {}
        return HttpResponse(status=exc.code, headers=headers_out, body=body, url=url)
    except (socket.timeout, TimeoutError) as exc:
        raise ProviderError(TIMEOUT, "request timed out") from exc
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise ProviderError(TIMEOUT, "request timed out") from exc
        raise ProviderError(TRANSIENT, "network error") from exc
    except OSError as exc:
        raise ProviderError(TRANSIENT, "network error") from exc


class HttpTransport:
    """Bounded HTTP GET with origin enforcement, no redirects and validator cache."""

    def __init__(
        self,
        *,
        fetcher: Callable[[str, dict[str, str], float, int], HttpResponse] | None = None,
        cache_size: int = 64,
    ):
        self._fetch = fetcher or _default_fetch
        self.cache: dict[tuple[str, str], dict[str, Any]] = {}
        self.cache_size = cache_size

    def get(
        self,
        url: str,
        *,
        origin: str,
        prefix: str,
        budget: Budget,
        key: str,
        headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        validate_url(url, origin=origin, prefix=prefix)
        budget.check()
        limit = min(max_bytes or budget.max_response_bytes, budget.max_response_bytes)
        request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if headers:
            request_headers.update(headers)
        cache_key = (url, key)
        cached = self.cache.get(cache_key)
        if cached:
            if cached.get("etag"):
                request_headers["If-None-Match"] = cached["etag"]
            if cached.get("last_modified"):
                request_headers["If-Modified-Since"] = cached["last_modified"]
        budget.spend_request()
        timeout = min(10.0, budget.remaining_seconds())
        if timeout <= 0:
            raise ProviderError(BUDGET_EXCEEDED, "pass deadline exceeded")
        response = self._fetch(url, request_headers, timeout, limit)
        if response.status == 304:
            if not cached or not cached.get("validator"):
                raise ProviderError(INVALID, "unsolicited 304 response")
            return HttpResponse(
                status=200,
                headers=dict(cached["headers"]),
                body=cached["body"],
                url=url,
                cached=True,
            )
        if response.status in (301, 302, 303, 307, 308):
            raise ProviderError(INVALID, "unexpected redirect", status=response.status)
        if response.status == 429:
            raise ProviderError(
                RATE_LIMITED,
                "rate limited",
                retry_after=parse_retry_after(response.header("Retry-After")),
                status=429,
            )
        if (
            response.status == 403
            and response.header("X-RateLimit-Remaining") == "0"
        ):
            reset = response.header("X-RateLimit-Reset")
            retry_after = parse_retry_after(response.header("Retry-After"))
            if retry_after is None and reset and reset.isdigit():
                retry_after = float(int(reset))
            raise ProviderError(
                RATE_LIMITED,
                "rate limited",
                retry_after=retry_after,
                status=403,
            )
        if response.status in (401, 403):
            raise ProviderError(INACCESSIBLE, "inaccessible", status=response.status)
        if response.status == 410:
            raise ProviderError(WITHDRAWN, "withdrawn", status=410)
        if response.status == 404:
            raise ProviderError(NOT_FOUND, "not found", status=404)
        if response.status >= 500:
            raise ProviderError(TRANSIENT, "provider error", status=response.status)
        if response.status != 200:
            raise ProviderError(INVALID, "unexpected HTTP status", status=response.status)
        if len(response.body) > limit:
            raise ProviderError(BUDGET_EXCEEDED, "response exceeds byte cap")
        budget.spend_bytes(len(response.body))
        etag = response.header("ETag")
        modified = response.header("Last-Modified")
        validator = etag or modified
        if validator:
            if len(self.cache) >= self.cache_size:
                self.cache.pop(next(iter(self.cache)))
            self.cache[cache_key] = {
                "etag": etag,
                "last_modified": modified,
                "validator": validator,
                "body": response.body,
                "headers": dict(response.headers),
            }
        return response


@dataclass(frozen=True)
class ChangeRecord:
    repo: RepoRef
    sha: str
    modified_at: str | None
    created_at: str | None
    visibility: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo.to_dict(),
            "sha": self.sha,
            "modified_at": self.modified_at,
            "created_at": self.created_at,
            "visibility": self.visibility,
        }


@dataclass
class ChangePage:
    records: list[ChangeRecord] = field(default_factory=list)
    next_cursor: str | None = None
    fetched_at: str = field(default_factory=utc_iso)
    complete: bool = True
    reason: str | None = None
    validator: str | None = None
    skipped: int = 0
    error_class: str | None = None
    retry_after: float | None = None


@dataclass(frozen=True)
class ManifestEntry:
    path: str
    kind: str
    size: int | None
    git_oid: str | None = None
    lfs_sha256: str | None = None
    provider_digest: str | None = None
    digest_algorithm: str | None = None
    identity_quality: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "size": self.size,
            "git_oid": self.git_oid,
            "lfs_sha256": self.lfs_sha256,
            "provider_digest": self.provider_digest,
            "digest_algorithm": self.digest_algorithm,
            "identity_quality": self.identity_quality,
        }


@dataclass
class HeadResult:
    repo: RepoRef
    sha: str | None = None
    visibility: str = VISIBILITY_UNKNOWN
    provider_time: str | None = None
    fetched_at: str = field(default_factory=utc_iso)
    validator: str | None = None
    error_class: str | None = None
    reason: str | None = None
    retry_after: float | None = None

    @property
    def ok(self) -> bool:
        return self.error_class is None and self.sha is not None


@dataclass
class ManifestResult:
    repo: RepoRef
    sha: str
    entries: list[ManifestEntry] = field(default_factory=list)
    next_cursor: str | None = None
    fetched_at: str = field(default_factory=utc_iso)
    provider_time: str | None = None
    visibility: str = VISIBILITY_UNKNOWN
    complete: bool = True
    reason: str | None = None
    validator: str | None = None
    error_class: str | None = None
    retry_after: float | None = None
    bytes_fetched: int = 0


class ProviderAdapter:
    provider = ""
    adapter_version = ""
    hosts: tuple[str, ...] = ()
    api_origin = ""
    api_prefix = ""

    def __init__(self, transport: HttpTransport | None = None):
        self.transport = transport or HttpTransport()

    def list_changes(self, cursor: str | None, budget: Budget, *, limit: int = 500) -> ChangePage:
        raise NotImplementedError

    def resolve_head(self, key: str | RepoRef, budget: Budget) -> HeadResult:
        raise NotImplementedError

    def manifest(
        self, key: str | RepoRef, full_sha: str, cursor: str | None, budget: Budget
    ) -> ManifestResult:
        raise NotImplementedError

    def resolve_artifact(
        self, key: str | RepoRef, sha: str, path: str, budget: Budget
    ) -> Any:
        raise ProviderError(UNSUPPORTED, "artifact body resolution is not enabled")


def as_ref(key: str | RepoRef, adapter: ProviderAdapter) -> RepoRef:
    ref = key if isinstance(key, RepoRef) else RepoRef.from_key(key)
    if ref.host not in adapter.hosts:
        raise ValueError("repository host does not belong to this provider adapter")
    return ref


def check_sha(value: Any) -> str:
    if not isinstance(value, str) or not _HEX.fullmatch(value.lower()):
        raise ProviderError(INVALID, "invalid revision identifier")
    return value.lower()


def check_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.lower()
    return value if _SHA256.fullmatch(value) else None


def check_size(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value > 2**63 - 1:
        return None
    return value


def visibility_from_flags(
    *, private: Any, gated: Any, disabled: Any
) -> str:
    """Never infer public visibility from missing fields."""
    if private is True:
        return VISIBILITY_PRIVATE
    if disabled is True:
        return VISIBILITY_DISABLED
    if gated not in (False, None) or gated is True:
        if gated is not False:
            return VISIBILITY_GATED
    if private is False and disabled is False and gated is False:
        return VISIBILITY_PUBLIC
    return VISIBILITY_UNKNOWN


def visibility_error(visibility: str) -> str:
    return {
        VISIBILITY_PRIVATE: PRIVATE,
        VISIBILITY_GATED: GATED,
        VISIBILITY_DISABLED: DISABLED,
    }.get(visibility, UNKNOWN_VISIBILITY)


def parse_next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    match = re.search(r'<([^>]+)>\s*;\s*rel="next"', link_header)
    return match.group(1) if match else None


def quote_component(value: str) -> str:
    return urllib.parse.quote(value, safe="")


__all__ = [
    "BUDGET_EXCEEDED",
    "Budget",
    "ChangePage",
    "ChangeRecord",
    "DISABLED",
    "GATED",
    "HeadResult",
    "HttpResponse",
    "HttpTransport",
    "INACCESSIBLE",
    "INCOMPLETE",
    "INVALID",
    "ManifestEntry",
    "ManifestResult",
    "NOT_FOUND",
    "PRIVATE",
    "ProviderAdapter",
    "ProviderError",
    "RATE_LIMITED",
    "RETRYABLE",
    "RepoRef",
    "TIMEOUT",
    "TRANSIENT",
    "UNKNOWN_VISIBILITY",
    "UNSUPPORTED",
    "VISIBILITY_DISABLED",
    "VISIBILITY_GATED",
    "VISIBILITY_PRIVATE",
    "VISIBILITY_PUBLIC",
    "VISIBILITY_UNKNOWN",
    "WITHDRAWN",
    "WITHDRAWAL_CLASSES",
    "as_ref",
    "check_sha",
    "check_sha256",
    "check_size",
    "normalize_provider_timestamp",
    "parse_next_link",
    "parse_retry_after",
    "quote_component",
    "utc_iso",
    "validate_url",
    "visibility_error",
    "visibility_from_flags",
]
