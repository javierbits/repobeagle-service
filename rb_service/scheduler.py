"""One reconciliation pass over the three curated lists, independent of workers."""

import argparse
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

from . import hub
from .db import State, utcnow
from .sources import identity, revision, source, target


def spec_id(path):
    if not path:
        return "legacy"
    doc = json.loads(Path(path).read_bytes())
    return fingerprint(doc)


def fingerprint(doc):
    for key in (
        "image",
        "ruleset",
        "toolchain",
        "profile",
        "policy",
        "selection",
        "platform",
        "args",
    ):
        if key not in doc:
            raise ValueError(f"missing scan specification field {key}")
    return hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def curated(folder):
    for group in ("repos", "huggingface", "modelscope"):
        for line in (Path(folder) / f"index-{group}.txt").read_text().splitlines():
            entry = line.partition("#")[0].strip()
            if not entry:
                continue
            if entry.startswith("hf:"):
                entry = "https://huggingface.co/" + entry[3:]
            elif entry.startswith("ms:"):
                entry = "https://www.modelscope.ai/" + entry[3:]
            elif "://" not in entry:
                entry = "https://github.com/" + entry
            yield source(entry)


def resolve(repo):
    host, _, _ = identity(repo)
    if host == "huggingface.co":
        info = hub.get_model(repo)
        if info.get("gated") or info.get("private") or info.get("disabled"):
            raise ValueError("unavailable")
        return revision(info["sha"])
    result = subprocess.run(
        [
            "git",
            "-c",
            "http.followRedirects=false",
            "ls-remote",
            "--exit-code",
            target(repo),
            "HEAD",
        ],
        env={
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
        },
        timeout=45,
        capture_output=True,
        text=True,
        check=True,
    )
    return revision(result.stdout.split()[0])


def reconcile(state, repos, *, lookup=resolve, delay=1.0, limit=None):
    counts = {"checked": 0, "queued": 0, "unavailable": 0}
    next_time = {}
    names = list(dict.fromkeys(repos))
    if not names:
        raise ValueError("empty catalog")
    offset = int(state.get_meta("catalog_offset", "0")) % len(names)
    for repo in (names[offset:] + names[:offset])[:limit]:
        host, _, _ = identity(repo)
        time.sleep(max(0, next_time.get(host, 0) - time.monotonic()))
        counts["checked"] += 1
        try:
            sha = revision(lookup(repo))
        except (
            ValueError,
            KeyError,
            IndexError,
            hub.HubError,
            subprocess.SubprocessError,
            OSError,
        ):
            counts["unavailable"] += 1
            state.set_meta("unavailable:" + repo, utcnow())
        else:
            state.set_meta("unavailable:" + repo, "")
            state.upsert_repo(repo, sha, None)
            if not state.has_scan(repo, sha):
                counts["queued"] += int(state.enqueue(repo, sha, priority=10))
        next_time[host] = time.monotonic() + delay
        state.set_meta("catalog_offset", str((offset + counts["checked"]) % len(names)))
    if counts["checked"] > counts["unavailable"]:
        state.set_meta("last_reconcile", utcnow())
        state.set_meta("last_reconcile:" + state.spec, utcnow())
    return counts


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder")
    p.add_argument("--db", required=True)
    p.add_argument("--spec", required=True)
    p.add_argument("--limit", type=int)
    args = p.parse_args()
    state = State(args.db, spec_id(args.spec))
    try:
        summary = reconcile(state, curated(args.folder), limit=args.limit)
        print(json.dumps(summary))
        raise SystemExit(int(bool(summary["unavailable"])))
    finally:
        state.close()
