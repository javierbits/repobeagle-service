"""Load provider tokens from explicit arguments, environment or private files."""

from __future__ import annotations

import os
import re
from pathlib import Path

TOKEN_PATTERN = re.compile(r"[^\s\x00-\x1f=]+")


def read_token_file(path: str | Path | None) -> str | None:
    if path is None:
        return None
    candidate = Path(path).expanduser()
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return None
        raw = candidate.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not raw or len(raw) > 4096 or not TOKEN_PATTERN.fullmatch(raw):
        return None
    return raw


def hf_token(token: str | None = None) -> str | None:
    """Resolve the Hugging Face token without placing it in argv or logs."""
    if token:
        return token
    configured = os.environ.get("RB_HF_TOKEN_FILE")
    if configured:
        return read_token_file(configured)
    for name in ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"):
        value = os.environ.get(name)
        if value:
            return value
    return read_token_file(Path.home() / ".cache" / "huggingface" / "token")
