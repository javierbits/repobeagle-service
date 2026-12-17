"""Import signed legacy reports into a private, content-addressed staging area."""

import argparse
import concurrent.futures
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
from pathlib import Path

from .sources import HOSTS, identity, legacy, revision, source

SIGNER = "https://github.com/javierbits/repobeagle/.github/workflows/index.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def store(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            pass
    if path.is_symlink() or path.read_bytes() != data:
        raise ValueError("immutable object conflict")


def verify(report, bundle, root):
    material = json.loads(bundle.read_bytes())
    flags = ["--trusted-root", str(root)]
    if "verificationMaterial" not in material:
        # Legacy cosign bundles do not accept --trusted-root. Only permit
        # the matching, pre-initialized local Sigstore trust cache.
        cached = (
            Path.home()
            / ".sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json"
        )
        if (
            not {"base64Signature", "cert", "rekorBundle"} <= material.keys()
            or cached.read_bytes() != root.read_bytes()
        ):
            raise ValueError("unrecognized legacy bundle or trust root")
        flags = ["--offline"]
    result = subprocess.run(
        [
            "cosign",
            "verify-blob",
            *flags,
            "--bundle",
            str(bundle),
            "--certificate-identity",
            SIGNER,
            "--certificate-oidc-issuer",
            ISSUER,
            str(report),
        ],
        check=False,
        capture_output=True,
        timeout=60,
    )
    if result.returncode:
        raise ValueError("signature verification failed")


def inspect(raw, rel):
    doc = json.loads(raw)
    m = doc["meta"]
    repo = source(m["target"])
    sha = revision(m["commit"])
    if (
        m["scanned_sha"] != sha
        or m["scanned_repo"] != legacy(repo)
        or rel != f"results/{legacy(repo)}@{sha}.json"
        or m["index"]["mode"] != HOSTS[identity(repo)[0]]
        or doc["verdict"] not in ("GREEN", "YELLOW", "RED")
        or m.get("pii_redacted") is not True
    ):
        raise ValueError("report provenance or disclosure mismatch")
    return repo, sha


def ingest(snapshot, vault, root, jobs=4):
    snapshot, vault, root = map(Path, (snapshot, vault, root))
    if not root.is_file() or not (snapshot / "results").is_dir():
        raise ValueError("missing trusted root or index snapshot")
    vault.mkdir(parents=True, exist_ok=True, mode=0o700)
    trust = digest(root.read_bytes())
    db = sqlite3.connect(vault / "archive.sqlite3")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS verified(
        path TEXT, repo TEXT, sha TEXT, report TEXT, bundle TEXT, trust TEXT,
        verified_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(path,report,bundle,trust));
    """)
    cached = set(
        db.execute("SELECT path,report,bundle FROM verified WHERE trust=?", (trust,))
    )
    items = {}
    for path in snapshot.rglob("*"):
        if path.is_symlink():
            raise ValueError("symlink in historical export")
        if path.is_file():
            items[path.relative_to(snapshot).as_posix()] = path
    reports = [
        p
        for p in items
        if p.startswith("results/")
        and p.endswith(".json")
        and not p.endswith(".sigstore.json")
    ]
    if not reports:
        raise ValueError("empty catalog")

    def process(rel):
        pair = rel[:-5] + ".sigstore.json"
        if pair not in items:
            return rel, {
                "error": "missing bundle",
                "report": digest(items[rel].read_bytes()),
            }
        raw = items[rel].read_bytes()
        sig = items[pair].read_bytes()
        rh, bh = digest(raw), digest(sig)
        entry = {"report": rh, "bundle": bh}
        try:
            repo, sha = inspect(raw, rel)
            report = vault / "objects" / rh
            bundle = vault / "objects" / bh
            store(report, raw)
            store(bundle, sig)
            if (rel, rh, bh) not in cached:
                verify(report, bundle, root)
            entry.update(repo=repo, sha=sha)
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            subprocess.TimeoutExpired,
        ) as exc:
            entry["error"] = (
                str(exc)[:120] if type(exc) is ValueError else type(exc).__name__
            )
        return rel, entry

    entries = {}
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            for rel, e in pool.map(process, reports):
                entries[rel] = e
                if "error" not in e:
                    with db:
                        db.execute(
                            "INSERT OR IGNORE INTO verified(path,repo,sha,report,bundle,trust) VALUES(?,?,?,?,?,?)",
                            (rel, e["repo"], e["sha"], e["report"], e["bundle"], trust),
                        )
    finally:
        db.close()
    additional = {
        p: digest(f.read_bytes())
        for p, f in items.items()
        if p not in entries
        and not (
            p.endswith(".sigstore.json")
            and p.removesuffix(".sigstore.json") + ".json" in entries
        )
    }
    rejects = [p for p in additional if p.startswith("results/")]
    rejected = sum("error" in e for e in entries.values()) + len(rejects)
    manifest = {
        "trust": trust,
        "signer": SIGNER,
        "reports": entries,
        "excluded_assets": additional,
        "orphans": rejects,
    }
    data = json.dumps(manifest, sort_keys=True, indent=2).encode()
    name = digest(data)
    for asset in ("og.png", "CNAME"):
        if asset in additional:
            store(vault / "objects" / additional[asset], items[asset].read_bytes())
    store(vault / "imports" / (name + ".json"), data)
    return {
        "manifest": name,
        "reports": len(entries),
        "files": len(items),
        "quarantined": rejected,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot")
    parser.add_argument("vault")
    parser.add_argument("--trusted-root", required=True)
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 9))
    args = parser.parse_args()
    result = ingest(args.snapshot, args.vault, args.trusted_root, args.jobs)
    print(json.dumps(result))
    raise SystemExit(int(bool(result["quarantined"])))
