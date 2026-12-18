"""Validated webhook intake.  Hints only; never exposed on the service host.

Signature is verified on the raw bytes before parsing.  Accepted events are
stored in a bounded durable inbox; they never enqueue work or trust supplied
URLs, SHAs, hosts or redirects.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from .db import State, utcnow
from .providers.base import RepoRef

KNOWN_EVENTS = {"repo.update", "repo.created", "repo.deleted", "push"}
DEFAULT_MAX_BODY = 64 * 1024
EVENT_HEADERS = ("X-HF-Event", "X-GitHub-Event", "X-Webhook-Event")
DELIVERY_HEADERS = ("X-HF-Delivery", "X-GitHub-Delivery", "X-Webhook-Delivery")


def _headers_lower(headers: dict[str, Any]) -> dict[str, str]:
    return {str(k).casefold(): str(v) for k, v in (headers or {}).items()}


class WebhookReceiver:
    def __init__(
        self,
        state: State,
        *,
        secrets: list[str] | tuple[str, ...],
        provider: str = "huggingface",
        max_body_bytes: int = DEFAULT_MAX_BODY,
        signature_header: str = "X-Hub-Signature-256",
    ):
        cleaned = [s for s in secrets if isinstance(s, str) and s]
        if not cleaned:
            raise ValueError("at least one webhook secret is required")
        self.state = state
        self.secrets = tuple(cleaned)
        self.provider = provider
        self.max_body_bytes = int(max_body_bytes)
        self.signature_header = signature_header.casefold()

    def _verify(self, raw: bytes, headers: dict[str, str]) -> bool:
        signature = headers.get(self.signature_header)
        if not signature or not signature.startswith("sha256="):
            return False
        supplied = signature.removeprefix("sha256=")
        if len(supplied) != 64:
            return False
        matched = False
        for secret in self.secrets:
            expected = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
            matched = hmac.compare_digest(expected, supplied) or matched
        return matched

    def _repo_hint(self, payload: dict[str, Any]) -> str | None:
        candidates = []
        for key in ("repo", "repository", "model"):
            value = payload.get(key)
            if isinstance(value, dict):
                value = value.get("name") or value.get("id")
            if isinstance(value, str):
                candidates.append(value)
        if isinstance(payload.get("id"), str):
            candidates.append(payload["id"])
        for candidate in candidates:
            try:
                return RepoRef.from_key(candidate).canonical_key
            except ValueError:
                continue
        return None

    def receive(
        self,
        headers: dict[str, Any],
        raw_body: bytes,
        *,
        now: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not isinstance(raw_body, (bytes, bytearray)):
            return 400, {"error": "invalid_body"}
        raw = bytes(raw_body)
        if len(raw) > self.max_body_bytes:
            return 413, {"error": "body_too_large"}
        normalized = _headers_lower(headers)
        if not self._verify(raw, normalized):
            return 401, {"error": "invalid_signature"}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return 400, {"error": "invalid_json"}
        if not isinstance(payload, dict):
            return 400, {"error": "invalid_payload"}
        event_type = None
        for header in EVENT_HEADERS:
            if normalized.get(header.casefold()):
                event_type = normalized[header.casefold()]
                break
        if event_type is None:
            event_type = payload.get("event")
        if event_type not in KNOWN_EVENTS:
            return 400, {"error": "unknown_event"}
        delivery_id = None
        for header in DELIVERY_HEADERS:
            if normalized.get(header.casefold()):
                delivery_id = normalized[header.casefold()]
                break
        digest = hashlib.sha256(raw).hexdigest()
        if not delivery_id:
            delivery_id = digest
        if not isinstance(delivery_id, str) or len(delivery_id) > 256:
            return 400, {"error": "invalid_delivery_id"}
        hint = self._repo_hint(payload)
        inserted = self.state.record_webhook_delivery(
            delivery_id=delivery_id,
            provider=self.provider,
            event_type=event_type,
            payload_digest=digest,
            repo_hint=hint,
            status="recorded",
            now=now or utcnow(),
        )
        if not inserted:
            return 200, {"status": "duplicate", "delivery_id": delivery_id}
        return 200, {
            "status": "recorded",
            "delivery_id": delivery_id,
            "event_type": event_type,
            "repo_hint": hint,
        }
