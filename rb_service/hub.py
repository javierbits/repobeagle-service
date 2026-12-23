"""Hugging Face Hub API client: cursor listing by lastModified and repo HEAD lookup."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from typing import Any

from .tokens import hf_token

API = "https://huggingface.co/api"
USER_AGENT = "repobeagle-service/0.1"
_NEXT_LINK = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


class HubError(RuntimeError):
    pass


class HubNotFound(HubError):
    """The provider authoritatively reports the model does not exist."""


class HubResponseError(HubError):
    """The provider returned a malformed or incomplete JSON payload."""


def token_from_env(token: str | None = None) -> str | None:
    return hf_token(token)


def parse_next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    m = _NEXT_LINK.search(link_header)
    return m.group(1) if m else None


def _get(
    url: str,
    token: str | None = None,
    timeout: int = 60,
    retries: int = 6,
    *,
    max_bytes: int | None = None,
):
    if not url.startswith(API + "/models?") and not url.startswith(API + "/models/"):
        raise HubError("unexpected Hub URL")
    if token is None:
        token = token_from_env()
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers)
        try:
            # Authenticated requests and persisted cursors stay on the Hub origin.
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    return None

            with urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout) as resp:
                body = resp.read() if max_bytes is None else resp.read(max_bytes + 1)
                if max_bytes is not None and len(body) > max_bytes:
                    raise HubError("oversized Hub response")
                return body, resp.headers
        except urllib.error.HTTPError as ex:
            if ex.code == 404:
                raise HubNotFound(f"404 for {url}") from ex
            if ex.code not in (429, 500, 502, 503, 504) or attempt == retries - 1:
                raise HubError(f"HTTP {ex.code} for {url}: {str(ex)[:160]}") from ex
            retry_after = ex.headers.get("Retry-After") if ex.headers else None
            pause = (
                int(retry_after) if retry_after and retry_after.isdigit() else 2 ** (attempt + 1)
            )
            time.sleep(min(120, pause))
        except Exception as ex:
            if attempt == retries - 1:
                raise HubError(f"request failed for {url}: {str(ex)[:160]}") from ex
            time.sleep(min(60, 2 ** (attempt + 1)))
    raise HubError(f"request failed for {url}")


def list_models_page(
    url: str | None = None,
    *,
    limit: int = 1000,
    token: str | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """One page of models sorted by lastModified (newest first)."""
    if url is None:
        url = (
            f"{API}/models?limit={int(limit)}&sort=lastModified&direction=-1"
            "&expand[]=sha&expand[]=lastModified"
        )
    body, headers = _get(url, token=token)
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise HubResponseError("invalid Hub listing JSON") from exc
    if not isinstance(data, list):
        raise HubResponseError("Hub listing did not return a list")
    return data, parse_next_link(headers.get("Link"))


def get_model(repo: str, token: str | None = None) -> dict[str, Any]:
    body, _ = _get(f"{API}/models/{urllib.parse.quote(repo, safe='/')}", token=token)
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise HubResponseError(f"invalid Hub response for {repo}") from exc
    if not isinstance(data, dict):
        raise HubResponseError(f"invalid Hub response for {repo}")
    for field in ("private", "disabled"):
        if field in data and not isinstance(data[field], bool):
            raise HubResponseError(f"invalid Hub {field} field for {repo}")
    if "gated" in data:
        gated = data["gated"]
        if not isinstance(gated, bool) and gated not in ("auto", "manual"):
            raise HubResponseError(f"invalid Hub gated field for {repo}")
    # Visibility is authoritative even when a gated/private payload omits a revision.
    if data.get("private") is True or data.get("disabled") is True:
        return data
    gated = data.get("gated")
    if gated is not False and gated is not None:
        return data
    sha = data.get("sha")
    if not isinstance(sha, str) or not sha.strip():
        raise HubResponseError(f"invalid or missing Hub revision for {repo}")
    return data


def iter_updated(
    *,
    token: str | None = None,
    limit: int = 1000,
    max_pages: int | None = None,
    stop_before: str | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield model records newest-first until `stop_before` (ISO UTC) or page cap."""
    url: str | None = None
    pages = 0
    while True:
        items, next_url = list_models_page(url, limit=limit, token=token)
        pages += 1
        if not items:
            return
        for item in items:
            modified = str(item.get("lastModified") or "")
            if stop_before and modified and modified <= stop_before:
                return
            yield item
        if not next_url or (max_pages and pages >= max_pages):
            return
        url = next_url
