"""Import signed legacy reports into a private, content-addressed staging area."""

from __future__ import annotations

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
_VERIFIER_CACHE: str | None = None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verifier_version() -> str | None:
    """Return the observed verifier identity, or None when it cannot be established."""
    global _VERIFIER_CACHE
    if _VERIFIER_CACHE is not None:
        return _VERIFIER_CACHE or None
    try:
        proc = subprocess.run(
            ["cosign", "version", "--json"],
            check=False,
            capture_output=True,
            timeout=10,
        )
        if proc.returncode == 0:
            doc = json.loads(proc.stdout.decode("utf-8"))
            value = str(doc.get("gitVersion") or doc.get("version") or "").strip()
            _VERIFIER_CACHE = value if value and value != "unknown" else ""
        else:
            _VERIFIER_CACHE = ""
    except (OSError, subprocess.SubprocessError, ValueError):
        _VERIFIER_CACHE = ""
    return _VERIFIER_CACHE or None


def store(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or path.read_bytes() != data:
            raise ValueError("immutable object conflict")
        return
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


def _safe_rel(rel: str) -> None:
    if (
        not isinstance(rel, str)
        or rel.startswith("/")
        or "\\" in rel
        or "\x00" in rel
        or any(part in ("", ".", "..") for part in rel.split("/"))
    ):
        raise ValueError("unsafe historical path")


def inspect(raw, rel):
    _safe_rel(rel)
    try:
        text = raw.decode("utf-8")
        doc = json.loads(text)
    except (UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, UnicodeDecodeError):
            raise ValueError("unexpected binary content") from exc
        raise ValueError("invalid report JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError("invalid report JSON")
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


def _reason_code(exc: BaseException) -> str:
    text = str(exc)
    if isinstance(exc, UnicodeDecodeError):
        return "unexpected_binary"
    mapping = {
        "unrecognized report source": "provenance_mismatch",
        "unexpected binary content": "unexpected_binary",
        "invalid report JSON": "invalid_report",
        "report provenance or disclosure mismatch": "provenance_mismatch",
        "signature verification failed": "signature_failed",
        "unrecognized legacy bundle or trust root": "invalid_bundle",
        "unsafe historical path": "path_traversal",
        "invalid catalog repository": "provenance_mismatch",
        "full revision required": "provenance_mismatch",
    }
    return mapping.get(text, "invalid_report")


def ingest(snapshot, vault, root, jobs=4):
    snapshot, vault, root = map(Path, (snapshot, vault, root))
    if not root.is_file() or not (snapshot / "results").is_dir():
        raise ValueError("missing trusted root or index snapshot")
    vault.mkdir(parents=True, exist_ok=True, mode=0o700)
    trust = digest(root.read_bytes())
    signer_identity = SIGNER
    issuer = ISSUER
    verifier = verifier_version()
    db = sqlite3.connect(vault / "archive.sqlite3")
    db.executescript(
        """
    CREATE TABLE IF NOT EXISTS verified(
        path TEXT, repo TEXT, sha TEXT, report TEXT, bundle TEXT, trust TEXT,
        verified_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(path,report,bundle,trust));
    CREATE TABLE IF NOT EXISTS verification_cache(
        path TEXT NOT NULL, report TEXT NOT NULL, bundle TEXT NOT NULL,
        trust TEXT NOT NULL, signer TEXT NOT NULL, issuer TEXT NOT NULL,
        verifier_version TEXT NOT NULL, verified_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(path,report,bundle,trust,signer,issuer,verifier_version));
    """
    )
    cached = (
        set(
            db.execute(
                "SELECT path,report,bundle FROM verification_cache WHERE trust=? "
                "AND signer=? AND issuer=? AND verifier_version=?",
                (trust, signer_identity, issuer, verifier),
            )
        )
        if verifier
        else set()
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
    case_groups: dict[str, list[str]] = {}
    for rel in reports:
        case_groups.setdefault(rel.casefold(), []).append(rel)
    case_conflicts = {
        rel
        for group in case_groups.values()
        if len(group) > 1
        for rel in group
    }

    def process(rel):
        pair = rel[:-5] + ".sigstore.json"
        if rel in case_conflicts:
            return rel, {
                "error": "case_conflict",
                "reasons": ["case_conflict"],
                "report": digest(items[rel].read_bytes()),
            }
        if pair not in items:
            return rel, {
                "error": "missing bundle",
                "reasons": ["missing_bundle"],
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
            UnicodeDecodeError,
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:
            code = _reason_code(exc)
            entry["error"] = code
            entry["reasons"] = [code]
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
                        if verifier:
                            db.execute(
                                "INSERT OR IGNORE INTO verification_cache(path,report,bundle,"
                                "trust,signer,issuer,verifier_version) VALUES(?,?,?,?,?,?,?)",
                                (rel, e["report"], e["bundle"], trust, signer_identity, issuer, verifier),
                            )
    finally:
        db.close()
    # Ambiguous legacy identities and duplicate destinations are quarantined.
    alias_map: dict[str, set[str]] = {}
    dest_map: dict[tuple[str, str], set[str]] = {}
    for rel, e in entries.items():
        if "error" in e:
            continue
        alias = legacy(e["repo"])
        alias_map.setdefault(alias, set()).add(e["repo"])
        dest_map.setdefault((alias.casefold(), e["sha"]), set()).add(e["repo"])
    ambiguous_aliases = {a for a, repos in alias_map.items() if len(repos) > 1}
    ambiguous_dests = {k for k, repos in dest_map.items() if len(repos) > 1}
    for rel, e in entries.items():
        if "error" in e:
            continue
        alias = legacy(e["repo"])
        if alias in ambiguous_aliases or (alias.casefold(), e["sha"]) in ambiguous_dests:
            e["error"] = "ambiguous_identity"
            e["reasons"] = ["ambiguous_identity"]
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
    quarantine = []
    for rel in sorted(entries):
        e = entries[rel]
        if "error" in e:
            quarantine.append(
                {
                    "path": rel,
                    "reasons": e.get("reasons") or [_reason_code(ValueError(e["error"]))],
                    "report": e.get("report"),
                    "bundle": e.get("bundle"),
                }
            )
    for rel in sorted(rejects):
        quarantine.append(
            {
                "path": rel,
                "reasons": ["orphan_bundle" if rel.endswith(".sigstore.json") else "orphan_report"],
                "report": additional[rel],
            }
        )
    bundle_paths = {
        rel[:-5] + ".sigstore.json"
        for rel in entries
        if rel[:-5] + ".sigstore.json" in items
    }
    accounted = set(entries) | set(additional) | bundle_paths
    unaccounted = sorted(set(items) - accounted)
    manifest = {
        "trust": trust,
        "signer": signer_identity,
        "issuer": issuer,
        "verifier_version": verifier,
        "reports": entries,
        "excluded_assets": additional,
        "orphans": rejects,
        "quarantine": quarantine,
        "accounting": {
            "files": len(items),
            "reports": len(entries),
            "verified": sum(1 for e in entries.values() if "error" not in e),
            "quarantined": len(quarantine),
            "orphans": len(rejects),
            "excluded": len(additional),
            "unaccounted": unaccounted,
        },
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
        "quarantined": len(quarantine),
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
