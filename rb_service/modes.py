"""Explicit mode flags.  Every outward action is off by default."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

DEFAULT_MODES = {
    "observe_only": True,
    "admission_dry_run": True,
    "admission_enabled": False,
    "scan_enabled": False,
    "publish_enabled": False,
    "promote_enabled": False,
    "deploy_enabled": False,
    "live_enabled": False,
    "webhook_enabled": False,
    "notify_enabled": False,
}

OUTWARD_FLAGS = (
    "admission_enabled",
    "scan_enabled",
    "publish_enabled",
    "promote_enabled",
    "deploy_enabled",
    "live_enabled",
    "webhook_enabled",
    "notify_enabled",
)


def effective_modes(modes: dict[str, bool]) -> dict[str, bool]:
    result = dict(DEFAULT_MODES)
    result.update(modes)
    if result["observe_only"]:
        for flag in OUTWARD_FLAGS:
            result[flag] = False
        result["admission_dry_run"] = True
    return result


def load_modes(path: str | Path | None = None) -> dict[str, bool]:
    if path is None:
        return effective_modes({})
    path = Path(path)
    if not path.exists():
        return effective_modes({})
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError("invalid mode file") from exc
    if not isinstance(raw, dict):
        raise ValueError("mode file must be a JSON object")
    unknown = set(raw) - set(DEFAULT_MODES)
    if unknown:
        raise ValueError("unknown mode flag: " + ", ".join(sorted(unknown)))
    for key, value in raw.items():
        if not isinstance(value, bool):
            raise ValueError(f"mode flag {key} must be boolean")
    return effective_modes(raw)


def mode_digest(modes: dict[str, bool]) -> str:
    payload = json.dumps(effective_modes(modes), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def role_enabled(role: str, modes: dict[str, bool]) -> bool:
    modes = effective_modes(modes)
    if role in ("discovery", "health"):
        return True
    if role == "admission":
        return True  # dry-run is always safe; apply requires admission_enabled
    if role == "worker":
        return modes["scan_enabled"]
    if role == "staging":
        return modes["publish_enabled"]
    if role == "promote":
        return modes["promote_enabled"]
    if role == "deploy":
        return modes["deploy_enabled"]
    if role == "live":
        return modes["live_enabled"]
    if role == "webhook":
        return modes["webhook_enabled"]
    if role == "notify":
        return modes["notify_enabled"]
    raise ValueError("unknown role")


def describe(modes: dict[str, bool]) -> dict[str, Any]:
    effective = effective_modes(modes)
    return {"modes": effective, "digest": mode_digest(effective)}
