"""Curated provider list import with provenance, membership diff and next-due."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from . import hub
from .db import State, parse_ts, utcnow
from .providers import RepoRef
from .sources import identity, revision, source

GROUPS = ("repos", "huggingface", "modelscope")


class ProviderUnavailable(Exception):
    def __init__(self, visibility: str = "unavailable"):
        super().__init__(visibility)
        self.visibility = visibility


class TransientProviderError(Exception):
    pass


class MalformedProviderResponse(Exception):
    pass


def parse_lists(folder: str | Path) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Parse the three versioned lists and return provenance plus members."""
    folder = Path(folder)
    sources: list[dict[str, Any]] = []
    proposed: dict[str, str] = {}
    for group in GROUPS:
        path = folder / f"index-{group}.txt"
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        sources.append(
            {
                "name": group,
                "path": path.name,
                "digest": digest,
            }
        )
        for line in raw.decode("utf-8").splitlines():
            entry = line.partition("#")[0].strip()
            if not entry:
                continue
            if entry.startswith("hf:"):
                entry = "https://huggingface.co/" + entry[3:]
            elif entry.startswith("ms:"):
                entry = "https://www.modelscope.ai/" + entry[3:]
            elif "://" not in entry:
                entry = "https://github.com/" + entry
            repo = RepoRef.from_key(source(entry)).canonical_key
            proposed.setdefault(repo, group)
    return sources, proposed


def diff_membership(state: State, proposed: dict[str, str]) -> dict[str, Any]:
    existing = {row["repo"]: row for row in state.curated_members()}
    return {
        "added": sorted(set(proposed) - set(existing)),
        "removed": sorted(
            repo
            for repo, row in existing.items()
            if row["state"] == "active" and repo not in proposed
        ),
        "reinstated": sorted(
            repo for repo, row in existing.items() if row["state"] != "active" and repo in proposed
        ),
        "unchanged": sorted(set(proposed) & set(existing)),
        "proposed": len(proposed),
    }


def import_curated(
    state: State,
    folder: str | Path,
    *,
    source_commit: str,
    now: str | None = None,
) -> dict[str, Any]:
    if not source_commit or len(source_commit) < 7:
        raise ValueError("an approved source commit is required")
    sources, proposed = parse_lists(folder)
    for item in sources:
        item["source_commit"] = source_commit
    now = now or utcnow()
    result = state.apply_curated_import(sources, proposed, now=now)
    result["source_commit"] = source_commit
    result["digests"] = {item["name"]: item["digest"] for item in sources}
    return result


def import_if_changed(
    state: State,
    folder: str | Path,
    *,
    source_commit: str,
    now: str | None = None,
) -> dict[str, Any]:
    """Import curated lists only when the approved commit or digests changed."""
    if not source_commit or len(source_commit) < 7:
        raise ValueError("an approved source commit is required")
    sources, proposed = parse_lists(folder)
    with state._lock:
        rows = state.conn.execute(
            "SELECT name, source_commit, digest FROM curated_sources WHERE active=1"
        ).fetchall()
    existing = {row[0]: (row[1], row[2]) for row in rows}
    if len(existing) == len(sources) and all(
        existing.get(item["name"]) == (source_commit, item["digest"]) for item in sources
    ):
        return {
            "skipped": "unchanged",
            "source_commit": source_commit,
            "digests": {item["name"]: item["digest"] for item in sources},
            "active": len(proposed),
        }
    return import_curated(state, folder, source_commit=source_commit, now=now)


def _resolve(repo: str) -> str:
    host, _, _ = identity(repo)
    if host == "huggingface.co":
        try:
            info = hub.get_model(repo)
        except hub.HubNotFound as exc:
            raise ProviderUnavailable("unavailable") from exc
        except hub.HubResponseError as exc:
            raise MalformedProviderResponse("invalid Hub response") from exc
        except hub.HubError as exc:
            raise TransientProviderError(str(exc)) from exc
        except ValueError as exc:
            raise MalformedProviderResponse("invalid Hub response") from exc
        if not isinstance(info, dict):
            raise MalformedProviderResponse("invalid Hub response")
        if info.get("private") is True:
            raise ProviderUnavailable("private")
        if info.get("disabled") is True:
            raise ProviderUnavailable("disabled")
        gated = info.get("gated")
        if gated is not False and gated is not None:
            raise ProviderUnavailable("gated")
        sha = info.get("sha")
        if not isinstance(sha, str):
            raise MalformedProviderResponse("invalid Hub revision")
        try:
            return revision(sha)
        except ValueError as exc:
            raise MalformedProviderResponse("invalid Hub revision") from exc
    from .scheduler import resolve as scheduler_resolve

    try:
        return scheduler_resolve(repo)
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 2:
            raise ProviderUnavailable("unavailable") from exc
        raise TransientProviderError("git lookup failed") from exc
    except subprocess.TimeoutExpired as exc:
        raise TransientProviderError("git lookup timed out") from exc
    except OSError as exc:
        raise TransientProviderError("git lookup failed") from exc
    except ValueError as exc:
        raise MalformedProviderResponse("invalid git response") from exc


def reconcile_curated(
    state: State,
    *,
    lookup: Callable[[str], str] | None = None,
    limit: int | None = None,
    now: str | None = None,
    interval_seconds: int = 86400,
    delay: float = 0.0,
) -> dict[str, Any]:
    """Observe due curated members.  Never enqueues scans (admission is separate)."""
    lookup = lookup or _resolve
    now = now or utcnow()
    now_dt = parse_ts(now)
    next_time: dict[str, float] = {}
    due = state.due_curated_members(now, limit=limit)
    counts = {
        "checked": 0,
        "observed": 0,
        "transitioned": 0,
        "unavailable": 0,
        "transient": 0,
        "malformed": 0,
    }
    for row in due:
        repo = row["repo"]
        host, _, _ = identity(repo)
        time.sleep(max(0.0, next_time.get(host, 0.0) - time.monotonic()))
        counts["checked"] += 1
        transient = False
        try:
            sha = revision(lookup(repo))
        except ProviderUnavailable as exc:
            counts["unavailable"] += 1
            state.set_visibility(repo, exc.visibility, source="curated", observed_at=now)
        except MalformedProviderResponse:
            counts["malformed"] += 1
            transient = True
        except (TransientProviderError, subprocess.SubprocessError, TimeoutError, OSError):
            counts["transient"] += 1
            transient = True
        except hub.HubNotFound:
            counts["unavailable"] += 1
            state.set_visibility(repo, "unavailable", source="curated", observed_at=now)
        except hub.HubResponseError:
            counts["malformed"] += 1
            transient = True
        except hub.HubError:
            counts["transient"] += 1
            transient = True
        except ValueError as exc:
            message = str(exc)
            if message in ("unavailable", "private", "gated", "disabled"):
                counts["unavailable"] += 1
                state.set_visibility(repo, message, source="curated", observed_at=now)
            else:
                counts["malformed"] += 1
                transient = True
        except (KeyError, IndexError):
            counts["malformed"] += 1
            transient = True
        else:
            result = state.record_observation(
                repo,
                sha,
                source="curated",
                observed_at=now,
                visibility="public",
            )
            host_name, _, _ = identity(repo)
            from .sources import HOSTS

            state.add_candidate(
                provider=HOSTS[host_name],
                host=host_name,
                repo=repo,
                sha=sha,
                source="curated",
                visibility="public",
                observed_at=now,
                sweep_id="curated:reconcile",
            )
            counts["observed"] += 1
            counts["transitioned"] += int(bool(result.get("transitioned")))
        retry_seconds = min(interval_seconds, 300) if transient else interval_seconds
        next_due = (now_dt + timedelta(seconds=retry_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        state.mark_curated_checked(repo, next_due, now=now)
        next_time[host] = time.monotonic() + max(0.0, delay)
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--spec", default="legacy")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("diff")
    sp.add_argument("folder", type=Path)
    sp = sub.add_parser("import")
    sp.add_argument("folder", type=Path)
    sp.add_argument("--commit", required=True)
    sp = sub.add_parser("reconcile")
    sp.add_argument("--limit", type=int)
    sp.add_argument("--interval", type=int, default=86400)
    args = parser.parse_args(argv)
    state = State(args.db, args.spec)
    try:
        if args.cmd == "diff":
            _, proposed = parse_lists(args.folder)
            out = diff_membership(state, proposed)
        elif args.cmd == "import":
            out = import_curated(state, args.folder, source_commit=args.commit)
        else:
            out = reconcile_curated(state, limit=args.limit, interval_seconds=args.interval)
    finally:
        state.close()
    print(json.dumps(out, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
