"""Push a bounded live pipeline snapshot to a tiny Cloudflare Pages project."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .cfdeploy import deploy_pages, read_token_file
from .pipeline import pipeline_snapshot
from .publish import atomic, encode

LIVE_PROJECT = "repobeagle-live"
LIVE_URL = "https://repobeagle-live.pages.dev/pipeline.json"
LIVE_HEADERS = (
    b"/*\n"
    b"  Access-Control-Allow-Origin: *\n"
    b"  Cache-Control: no-store, max-age=0, must-revalidate\n"
    b"  X-Content-Type-Options: nosniff\n"
)
LIVE_INDEX = (
    b'<!doctype html><html lang="en"><head><meta charset="utf-8">'
    b"<title>RepoBeagle live pipeline</title></head><body>"
    b'<p>Live pipeline snapshot: <a href="pipeline.json">pipeline.json</a></p>'
    b"</body></html>"
)


def _comparable(doc: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in doc.items() if key != "as_of"}


def push_live(
    state,
    *,
    out: str | Path,
    token_file: str | Path,
    account_id: str,
    project: str = LIVE_PROJECT,
    state_file: str | Path | None = None,
    force: bool = False,
    request=None,
    now: float | None = None,
    log=None,
) -> dict[str, Any]:
    """Publish a live snapshot only when the operational state changed.

    The service performs the push through the Pages API. Browsers fetch the
    tiny CORS-enabled endpoint every couple of seconds; no secret is exposed.
    """
    token = read_token_file(token_file)
    doc = pipeline_snapshot(state, now=now if now is not None else time.time(), limit=60)
    state_path = Path(state_file) if state_file is not None else None
    previous = None
    if state_path is not None and state_path.is_file():
        try:
            previous = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous = None
    if not force and isinstance(previous, dict) and previous.get("pipeline") == _comparable(doc):
        return {
            "skipped": "unchanged",
            "as_of": doc["as_of"],
            "counts": doc["counts"],
            "url": LIVE_URL,
        }
    live_dir = Path(out)
    live_dir.mkdir(parents=True, exist_ok=True)
    atomic(live_dir / "pipeline.json", encode(doc))
    atomic(live_dir / "index.html", LIVE_INDEX)
    atomic(live_dir / "_headers", LIVE_HEADERS)
    kwargs: dict[str, Any] = {
        "token": token,
        "account_id": account_id,
        "project": project,
        "branch": "main",
        "state_file": None,
        "force": True,
    }
    if request is not None:
        kwargs["request"] = request
    if log is not None:
        kwargs["log"] = log
    result = deploy_pages(live_dir, **kwargs)
    if state_path is not None:
        atomic(
            state_path,
            encode(
                {
                    "pipeline": _comparable(doc),
                    "as_of": doc["as_of"],
                    "deployment_id": result.get("deployment_id"),
                    "url": result.get("url"),
                    "files": result.get("files"),
                    "uploaded": result.get("uploaded"),
                }
            ),
        )
    return {**result, "as_of": doc["as_of"], "counts": doc["counts"], "live_url": LIVE_URL}
