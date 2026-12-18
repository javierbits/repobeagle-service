"""Private rehearsal evidence template and sealed bundle helper.

The bundle is local operator evidence only. It does not sign, publish or
authorize production changes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rb_service import shadow


def _canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_private(path: Path, data: bytes, *, force: bool = False) -> None:
    if path.exists() and not force:
        raise FileExistsError(f"refusing to overwrite existing file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(handle.name, 0o600)
    os.replace(handle.name, path)


def _load_json(path: Path) -> Any:
    return json.loads(path.read_bytes())


def make_template(
    *,
    now: str | None = None,
    valid_until: str | None = None,
    service_commit: str | None = None,
    cli_commit: str | None = None,
    spec_path: Path | None = None,
    trust_policy_path: Path | None = None,
    generations_path: Path | None = None,
    resolutions_path: Path | None = None,
    generated_manifest_path: Path | None = None,
) -> dict[str, Any]:
    template = shadow.evidence_template(now=now)
    template["valid_until"] = valid_until
    if generated_manifest_path is not None:
        _manifest, manifest_digest, window = shadow.load_generated_manifest(generated_manifest_path)
        template["generated_manifest_sha256"] = manifest_digest
        template["rehearsal_window"] = window
    if service_commit:
        template["commits"]["service"] = service_commit
    if cli_commit:
        template["commits"]["cli"] = cli_commit
    if spec_path is not None:
        spec = _load_json(spec_path)
        if not isinstance(spec, dict):
            raise ValueError("spec file must contain a JSON object")
        template["spec"].update(spec)
    if trust_policy_path is not None:
        trust = _load_json(trust_policy_path)
        if not isinstance(trust, dict):
            raise ValueError("trust policy file must contain a JSON object")
        template["trust_policy"].update(trust)
    if generations_path is not None:
        generations = _load_json(generations_path)
        if not isinstance(generations, dict):
            raise ValueError("generations file must contain a JSON object")
        for side in ("baseline", "post_refresh", "candidate"):
            if isinstance(generations.get(side), dict):
                template["generations"][side].update(generations[side])
    if resolutions_path is not None:
        resolutions = _load_json(resolutions_path)
        if not isinstance(resolutions, (list, dict)):
            raise ValueError("resolutions must be a list or object")
        template["resolutions"] = resolutions
    return template


def make_bundle(
    report: dict[str, Any],
    evidence: dict[str, Any],
    *,
    now: str | None = None,
) -> dict[str, Any]:
    result = shadow.evaluate_release_gates(report, evidence, now=now, require_template=True)
    return {
        "schema": "rehearsal-bundle",
        "schema_version": 1,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "comparison_digest": _digest(_canonical(report)),
        "evidence_digest": _digest(_canonical(evidence)),
        "comparison": report,
        "evidence": evidence,
        "go_no_go": result,
        "commits": evidence.get("commits"),
        "spec": evidence.get("spec"),
        "trust_policy": evidence.get("trust_policy"),
        "generations": evidence.get("generations"),
        "drills": evidence.get("drills"),
        "resolutions": evidence.get("resolutions"),
        "approvals": evidence.get("approvals"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("template", help="write a versioned evidence template")
    sp.add_argument("--out", required=True, type=Path)
    sp.add_argument("--now")
    sp.add_argument("--valid-until")
    sp.add_argument("--service-commit")
    sp.add_argument("--cli-commit")
    sp.add_argument("--spec", type=Path)
    sp.add_argument("--trust-policy", type=Path)
    sp.add_argument("--generations", type=Path)
    sp.add_argument("--resolutions", type=Path)
    sp.add_argument("--generated-manifest", type=Path)
    sp.add_argument("--force", action="store_true")
    sp = sub.add_parser("manifest", help="export completed service attempts in a rehearsal window")
    sp.add_argument("--db", required=True, type=Path)
    sp.add_argument("--since", required=True)
    sp.add_argument("--until", required=True)
    sp.add_argument("--out", required=True, type=Path)
    sp.add_argument("--now")
    sp.add_argument("--force", action="store_true")
    sp = sub.add_parser("bundle", help="seal a comparison and evidence bundle")
    sp.add_argument("--comparison", required=True, type=Path)
    sp.add_argument("--evidence", required=True, type=Path)
    sp.add_argument("--out", required=True, type=Path)
    sp.add_argument("--now")
    sp.add_argument("--force", action="store_true")
    sp = sub.add_parser("matrix", help="print the automated rehearsal matrix")
    args = parser.parse_args(argv)
    if args.cmd == "matrix":
        print(json.dumps(shadow.REHEARSAL_MATRIX, indent=2))
        return 0
    try:
        if args.cmd == "manifest":
            doc = shadow.generated_manifest_from_db(
                args.db, since=args.since, until=args.until, now=args.now
            )
            data = json.dumps(doc, sort_keys=True, indent=2).encode() + b"\n"
            _write_private(args.out, data, force=args.force)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "out": str(args.out),
                        "digest": _digest(data),
                        "attempts": len(doc["attempts"]),
                    }
                )
            )
            return 0
        if args.cmd == "template":
            doc = make_template(
                now=args.now,
                valid_until=args.valid_until,
                service_commit=args.service_commit,
                cli_commit=args.cli_commit,
                spec_path=args.spec,
                trust_policy_path=args.trust_policy,
                generations_path=args.generations,
                resolutions_path=args.resolutions,
                generated_manifest_path=args.generated_manifest,
            )
            data = json.dumps(doc, sort_keys=True, indent=2).encode() + b"\n"
            _write_private(args.out, data, force=args.force)
            print(json.dumps({"ok": True, "out": str(args.out), "digest": _digest(data)}))
            return 0
        report = _load_json(args.comparison)
        evidence = _load_json(args.evidence)
        bundle = make_bundle(report, evidence, now=args.now)
        data = json.dumps(bundle, sort_keys=True, indent=2).encode() + b"\n"
        _write_private(args.out, data, force=args.force)
        checksum = _digest(data)
        _write_private(
            args.out.with_name(args.out.name + ".sha256"),
            f"{checksum}  {args.out.name}\n".encode(),
            force=args.force,
        )
        print(
            json.dumps(
                {
                    "ok": True,
                    "out": str(args.out),
                    "digest": checksum,
                    "ready": bundle["go_no_go"]["ready"],
                    "blockers": bundle["go_no_go"]["blockers"],
                },
                sort_keys=True,
            )
        )
        return 0
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
