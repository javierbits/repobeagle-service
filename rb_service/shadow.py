"""Shadow comparison between legacy and candidate generations and release gates."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sqlite3
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from . import disclosure
from .pilot import asset
from .sources import HOSTS, identity, legacy, source
from .worker import SUCCESS_STATES, TOOL_STATES, coverage_summary

ACTION_ORDER = ("download", "load", "open", "execute", "install", "extract", "inspect-isolated")
REQUIRED_PROVIDERS = ("github", "huggingface", "modelscope")
EVIDENCE_SCHEMA = "rehearsal-evidence"
EVIDENCE_SCHEMA_VERSION = 1
GENERATED_MANIFEST_SCHEMA = "service-generated-evidence"
GENERATED_MANIFEST_SCHEMA_VERSION = 1
EVIDENCE_GATE_KEYS = (
    "historical_accounted",
    "urls_preserved",
    "signatures_verified",
    "verifier_released",
    "trust_migration_tested",
    "shadow_refresh_completed",
    "isolation_demonstrated",
    "throughput_demonstrated",
    "backlog_recovered",
    "freshness_approved",
    "signed_publication_tested",
    "rollback_drills_passed",
    "restore_drills_passed",
    "operations_owner_agreed",
    "monitoring_agreed",
    "incident_contact_agreed",
    "alerts_tested",
    "hosting_limits_agreed",
    "retention_agreed",
    "budget_agreed",
    "domain_tls_checked",
    "docs_updated",
    "previous_generation_retained",
    "approval_recorded",
    "change_window_recorded",
)


def _canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _site_generation(site: Path) -> dict[str, Any] | None:
    """Describe the manifest bytes a generation publishes, if present."""
    for rel in ("v1/manifest.json", "manifest.json"):
        path = site / rel
        if not path.is_file():
            continue
        raw = path.read_bytes()
        try:
            doc = json.loads(raw)
        except ValueError:
            doc = None
        freshness = doc.get("freshness") if isinstance(doc, dict) else None
        signed = freshness.get("signed_manifest") if isinstance(freshness, dict) else None
        return {
            "path": rel,
            "sha256": _digest(raw),
            "generation": doc.get("generation") if isinstance(doc, dict) else None,
            "signed_manifest": signed,
        }
    return None


def _report_origin(rel: str, doc: dict[str, Any]) -> str:
    """Imported legacy reports cannot count as fresh service coverage."""
    provenance = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
    if provenance.get("origin") in ("imported", "service"):
        return str(provenance["origin"])
    if rel.startswith("results/") and not rel.startswith("evidence/"):
        return "imported"
    return "service"


def _repo_from_meta(meta: dict[str, Any]) -> str | None:
    target = meta.get("target")
    if isinstance(target, str):
        try:
            return source(target)
        except ValueError:
            pass
    scanned = meta.get("scanned_repo")
    index = meta.get("index") if isinstance(meta.get("index"), dict) else {}
    mode = str(index.get("mode") or "")
    if isinstance(scanned, str) and "/" in scanned:
        owner, _, name = scanned.partition("/")
        if mode == "github":
            return f"{owner}@github.com/{name}"
        if mode in ("modelscope", "modelscope.ai"):
            return f"{owner}@modelscope.ai/{name}"
        if mode == "modelscope.cn":
            return f"{owner}@modelscope.cn/{name}"
        return scanned
    return None


def _action(doc: dict[str, Any], meta: dict[str, Any]) -> str:
    decision = doc.get("decision") if isinstance(doc.get("decision"), dict) else {}
    for value in (
        doc.get("action"),
        decision.get("action"),
        meta.get("action"),
        (meta.get("safety") or {}).get("request", {}).get("action")
        if isinstance(meta.get("safety"), dict)
        else None,
    ):
        if isinstance(value, str) and value:
            return value
    return "advisory"


def _iso_from_epoch(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _validate_window(window: Any) -> dict[str, str]:
    if not isinstance(window, dict):
        raise ValueError("rehearsal_window must be an object")
    start = _epoch(window.get("start"))
    end = _epoch(window.get("end"))
    if start is None or end is None or start >= end:
        raise ValueError("rehearsal_window requires valid start < end timestamps")
    return {"start": str(window["start"]), "end": str(window["end"])}


def load_generated_manifest(
    source: dict[str, Any] | str | Path,
) -> tuple[dict[str, Any], str, dict[str, str]]:
    """Load and validate an independently produced service-generated manifest."""
    if isinstance(source, dict):
        doc = source
        raw = _canonical(doc)
    else:
        path = Path(source)
        raw = path.read_bytes()
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise ValueError("invalid generated evidence manifest JSON") from exc
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != GENERATED_MANIFEST_SCHEMA
        or doc.get("schema_version") != GENERATED_MANIFEST_SCHEMA_VERSION
    ):
        raise ValueError("unsupported generated evidence manifest")
    window = _validate_window(doc.get("rehearsal_window"))
    start = _epoch(window["start"])
    end = _epoch(window["end"])
    attempts = doc.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        raise ValueError("generated evidence manifest has no attempts")
    seen_digests = set()
    seen_attempts = set()
    for entry in attempts:
        if not isinstance(entry, dict):
            raise ValueError("invalid generated evidence attempt")
        digest = entry.get("report_digest")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid generated evidence report_digest")
        if digest in seen_digests:
            raise ValueError("duplicate generated evidence report_digest")
        seen_digests.add(digest)
        attempt_id = entry.get("attempt_id")
        if (
            not isinstance(attempt_id, int)
            or isinstance(attempt_id, bool)
            or attempt_id <= 0
            or attempt_id in seen_attempts
        ):
            raise ValueError("invalid generated evidence attempt_id")
        seen_attempts.add(attempt_id)
        if entry.get("status") != "completed":
            raise ValueError("generated evidence attempt is not completed")
        scanned = _epoch(entry.get("scanned_at"))
        if scanned is None or not (start <= scanned <= end):
            raise ValueError("generated evidence attempt outside rehearsal window")
        spec = entry.get("spec")
        if not ((isinstance(spec, str) and spec.strip()) or (isinstance(spec, dict) and spec)):
            raise ValueError("generated evidence attempt missing scanner spec")
        if not isinstance(entry.get("repository"), str) or not entry["repository"]:
            raise ValueError("generated evidence attempt missing repository")
        if not isinstance(entry.get("sha"), str) or not re.fullmatch(
            r"[0-9a-f]{40}(?:[0-9a-f]{24})?", entry["sha"]
        ):
            raise ValueError("generated evidence attempt missing revision")
    return doc, _digest(raw), window


def generated_manifest_from_db(
    db_path: str | Path,
    *,
    since: str,
    until: str,
    now: str | None = None,
) -> dict[str, Any]:
    """Export completed service attempts in a rehearsal window from state DB."""
    window = _validate_window({"start": since, "end": until})
    start = _epoch(window["start"])
    end = _epoch(window["end"])
    path = Path(db_path).resolve()
    if not path.is_file():
        raise ValueError("missing state database")
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(scans)")}
        required = {"id", "report_digest", "scanned_at", "status"}
        if not required <= columns:
            raise ValueError("state database lacks scan provenance columns")
        fields = ["id", "report_digest", "scanned_at", "status"]
        for optional in ("repo", "sha", "spec", "action"):
            if optional in columns:
                fields.append(optional)
        rows = conn.execute("SELECT " + ",".join(fields) + " FROM scans ORDER BY id").fetchall()
    finally:
        conn.close()
    attempts = []
    for row in rows:
        item = dict(row)
        if item.get("status") != "completed":
            continue
        scanned = _epoch(item.get("scanned_at"))
        if scanned is None or not (start <= scanned <= end):
            continue
        digest = item.get("report_digest")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            continue
        repo = item.get("repo")
        sha = item.get("sha")
        if not isinstance(repo, str) or not repo or not isinstance(sha, str):
            continue
        if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", sha):
            continue
        attempts.append(
            {
                "attempt_id": int(item["id"]),
                "report_digest": digest,
                "repository": repo,
                "sha": sha,
                "scanned_at": str(item["scanned_at"]),
                "spec": item.get("spec") or "unknown",
                "action": item.get("action"),
                "status": "completed",
            }
        )
    if not attempts:
        raise ValueError("no completed service attempts in rehearsal window")
    return {
        "schema": GENERATED_MANIFEST_SCHEMA,
        "schema_version": GENERATED_MANIFEST_SCHEMA_VERSION,
        "generated_at": now or _iso_now(),
        "rehearsal_window": window,
        "attempts": attempts,
    }


def _epoch(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            epoch = float(value)
        except OverflowError:
            return None
        return epoch if math.isfinite(epoch) else None
    text = str(value).strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.timestamp()


def _spec_summary(
    ruleset: Any = None,
    ruleset_version: Any = None,
    profile: Any = None,
    scanner_version: Any = None,
    schema_version: Any = None,
) -> dict[str, Any]:
    def text(value: Any) -> str | None:
        return str(value) if value is not None else None

    return {
        "ruleset": text(ruleset),
        "ruleset_version": text(ruleset_version),
        "profile": text(profile),
        "scanner_version": text(scanner_version),
        "schema_version": text(schema_version),
    }


def load_reports_checked(
    site_dir: str | Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load reports and report every missing root or malformed report file."""
    site = Path(site_dir)
    if not site.is_dir():
        raise ValueError("missing site directory: " + str(site))
    roots = [site / sub for sub in ("results", "evidence", "raw") if (site / sub).is_dir()]
    if not roots:
        raise ValueError("missing report directories under: " + str(site))
    paths: list[Path] = []
    for root in roots:
        for path in sorted(root.rglob("*.json")):
            if path.name.endswith(".sigstore.json"):
                continue
            paths.append(path)
    reports: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for path in paths:
        rel = path.relative_to(site).as_posix()
        try:
            raw = path.read_bytes()
            doc = json.loads(raw)
        except OSError:
            errors.append({"path": rel, "reason": "unreadable"})
            continue
        except ValueError:
            errors.append({"path": rel, "reason": "invalid_json"})
            continue
        if not isinstance(doc, dict):
            errors.append({"path": rel, "reason": "invalid_json"})
            continue
        if doc.get("schema") == disclosure.PUBLIC_SCHEMA:
            repo = doc.get("repository")
            observed = doc.get("observed") if isinstance(doc.get("observed"), dict) else {}
            sha = observed.get("sha")
            coverage = doc.get("coverage")
            if (
                not isinstance(repo, str)
                or not isinstance(sha, str)
                or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", sha)
                or not isinstance(coverage, dict)
            ):
                errors.append({"path": rel, "reason": "invalid_public_assessment"})
                continue
            try:
                host, owner, name = identity(repo)
            except ValueError:
                errors.append({"path": rel, "reason": "invalid_identity"})
                continue
            provider = HOSTS[host]
            missing_tools_raw = coverage.get("missing_tools")
            missing_checks_raw = coverage.get("missing_checks")
            required_checks_raw = coverage.get("required_checks")
            required_missing_raw = coverage.get("required_missing")
            tool_states = coverage.get("tool_states")
            public_allow = coverage.get("public_allow_eligible")
            if (
                not all(
                    isinstance(value, list)
                    for value in (
                        missing_tools_raw,
                        missing_checks_raw,
                        required_checks_raw,
                        required_missing_raw,
                    )
                )
                or not isinstance(tool_states, dict)
                or not isinstance(public_allow, bool)
                or any(
                    not isinstance(state, str) or state not in TOOL_STATES
                    for state in tool_states.values()
                )
            ):
                errors.append({"path": rel, "reason": "invalid_public_coverage"})
                continue
            state_gaps = sorted(
                str(name) for name, state in tool_states.items() if state not in SUCCESS_STATES
            )
            missing_tools = sorted(
                {str(v) for v in missing_tools_raw}
                | set(state_gaps)
                | (set() if tool_states else {"tool inventory"})
            )
            missing_checks = sorted(
                {str(v) for v in (missing_checks_raw + required_missing_raw)}
                | {
                    str(req)
                    for req in required_checks_raw
                    if tool_states.get(str(req)) not in SUCCESS_STATES
                }
            )
            complete = (
                coverage.get("report_complete") is True
                and public_allow is True
                and not missing_tools
                and not missing_checks
            )
            action = doc.get("action")
            outcome = doc.get("outcome")
            action_value = str(action) if isinstance(action, str) and action else "advisory"
            outcome_value = str(outcome) if isinstance(outcome, str) and outcome else None
            enforcement = "enforced" if action_value != "advisory" and outcome_value else "advisory"
            issues = disclosure.sensitive_field_scan(raw)
            bundle = path.with_name(path.name[:-5] + ".sigstore.json")
            provenance = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
            reports.append(
                {
                    "provider": provider,
                    "host": host,
                    "owner": owner,
                    "name": name,
                    "repository": repo,
                    "legacy_repo": legacy(repo),
                    "sha": sha,
                    "action": action_value,
                    "risk": doc.get("risk") or doc.get("verdict"),
                    "outcome": outcome_value,
                    "enforcement": enforcement,
                    "advisory": enforcement != "enforced",
                    "complete": complete,
                    "tools_ok": not missing_tools,
                    "tool_gaps": missing_tools,
                    "missing_checks": missing_checks,
                    "spec": _spec_summary(
                        **{
                            key: (
                                doc.get("spec", {}).get(key)
                                if isinstance(doc.get("spec"), dict)
                                else None
                            )
                            for key in (
                                "ruleset",
                                "ruleset_version",
                                "profile",
                                "scanner_version",
                                "schema_version",
                            )
                        }
                    ),
                    "scanned_at": observed.get("at"),
                    "report_digest": _digest(raw),
                    "raw_digest": provenance.get("derivative_of_raw_digest"),
                    "path": rel,
                    "signature_present": bundle.is_file(),
                    "pii_redacted": provenance.get("redacted") is True,
                    "disclosure_issues": len(issues),
                    "expiry": None,
                    "public_derivative": True,
                    "origin": _report_origin(rel, doc),
                }
            )
            continue
        if not isinstance(doc.get("meta"), dict):
            errors.append({"path": rel, "reason": "missing_meta"})
            continue
        meta = doc["meta"]
        repo = _repo_from_meta(meta)
        sha = meta.get("commit") or meta.get("scanned_sha")
        if (
            not repo
            or not isinstance(sha, str)
            or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", sha)
        ):
            errors.append({"path": rel, "reason": "invalid_identity"})
            continue
        try:
            host, owner, name = identity(repo)
        except ValueError:
            errors.append({"path": rel, "reason": "invalid_identity"})
            continue
        provider = HOSTS[host]
        decision = doc.get("decision") if isinstance(doc.get("decision"), dict) else {}
        safety = meta.get("safety") if isinstance(meta.get("safety"), dict) else {}
        enforcement = decision.get("enforcement") or safety.get("enforcement") or "advisory"
        coverage = coverage_summary(meta, decision)
        gaps = coverage["missing_tools"]
        missing_checks = sorted(set(coverage["missing_checks"]) | set(coverage["required_missing"]))
        complete = meta.get("complete") is True and not gaps
        issues = disclosure.sensitive_field_scan(raw)
        bundle = path.with_name(path.name[:-5] + ".sigstore.json")
        reports.append(
            {
                "provider": provider,
                "host": host,
                "owner": owner,
                "name": name,
                "repository": repo,
                "legacy_repo": legacy(repo),
                "sha": sha,
                "action": _action(doc, meta),
                "risk": doc.get("verdict") or doc.get("risk"),
                "outcome": decision.get("outcome") or meta.get("outcome"),
                "enforcement": enforcement,
                "advisory": enforcement != "enforced",
                "complete": complete,
                "tools_ok": not gaps,
                "tool_gaps": gaps,
                "missing_checks": missing_checks,
                "spec": _spec_summary(
                    meta.get("ruleset"),
                    meta.get("ruleset_version"),
                    meta.get("profile"),
                    doc.get("version") or meta.get("scanner_version") or meta.get("version"),
                    doc.get("schema_version"),
                ),
                "scanned_at": meta.get("scanned_at"),
                "report_digest": _digest(raw),
                "raw_digest": _digest(raw),
                "path": rel,
                "signature_present": bundle.is_file(),
                "pii_redacted": meta.get("pii_redacted") is True,
                "disclosure_issues": len(issues),
                "expiry": meta.get("expiry"),
                "origin": _report_origin(rel, doc),
            }
        )
    assessments: dict[str, Any] = {}
    assessments_by_digest: dict[str, Any] = {}
    view_expiry: dict[tuple[str, str], Any] = {}
    for view_path in sorted((site / "v1" / "repos").glob("**/latest.json")):
        try:
            view = json.loads(view_path.read_bytes())
        except (OSError, ValueError):
            continue
        if not isinstance(view, dict):
            continue
        if view.get("status") in ("verified_current", "stale"):
            repo = view.get("repository")
            observed = view.get("observed") if isinstance(view.get("observed"), dict) else {}
            sha = observed.get("sha")
            if isinstance(repo, str) and isinstance(sha, str) and view.get("expiry") is not None:
                view_expiry[(repo, sha)] = view.get("expiry")
        for assessment in view.get("assessments") or []:
            if not isinstance(assessment, dict):
                continue
            evidence = (
                assessment.get("evidence") if isinstance(assessment.get("evidence"), dict) else {}
            )
            path = evidence.get("path")
            digest_value = evidence.get("report_digest")
            expiry = assessment.get("expiry")
            if isinstance(path, str):
                assessments[path] = expiry
            if isinstance(digest_value, str):
                assessments_by_digest[digest_value] = expiry
    # Older rehearsal snapshots may still contain immutable assessment files.
    assessment_dir = site / "v1" / "assessments"
    if assessment_dir.is_dir():
        for apath in sorted(assessment_dir.glob("*.json")):
            rel = apath.relative_to(site).as_posix()
            try:
                adoc = json.loads(apath.read_bytes())
            except (OSError, ValueError):
                errors.append({"path": rel, "reason": "invalid_assessment"})
                continue
            if not isinstance(adoc, dict):
                errors.append({"path": rel, "reason": "invalid_assessment"})
                continue
            evidence = adoc.get("evidence") if isinstance(adoc.get("evidence"), dict) else {}
            path = evidence.get("path")
            digest_value = evidence.get("report_digest")
            expiry = adoc.get("expiry")
            if isinstance(path, str):
                assessments[path] = expiry
            if isinstance(digest_value, str):
                assessments_by_digest[digest_value] = expiry
    for report in reports:
        if report.get("expiry") is None:
            if report["path"] in assessments:
                report["expiry"] = assessments[report["path"]]
            else:
                raw_digest = report.get("raw_digest")
                if isinstance(raw_digest, str) and raw_digest in assessments_by_digest:
                    report["expiry"] = assessments_by_digest[raw_digest]
                elif (report.get("repository"), report.get("sha")) in view_expiry:
                    report["expiry"] = view_expiry[(report["repository"], report["sha"])]
    return reports, errors


def load_reports(site_dir: str | Path) -> list[dict[str, Any]]:
    reports, _ = load_reports_checked(site_dir)
    return reports


def _key(report: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        report["provider"],
        report["repository"],
        report["sha"],
        report["action"],
    )


def _index(
    reports: list[dict[str, Any]],
) -> tuple[dict[tuple[str, str, str, str], dict[str, Any]], int]:
    out: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    duplicates = 0
    for report in reports:
        key = _key(report)
        existing = out.get(key)
        if existing is not None:
            duplicates += 1
            if (report.get("scanned_at") or "") >= (existing.get("scanned_at") or ""):
                out[key] = report
        else:
            out[key] = report
    return out, duplicates


def _crawl_links(site: Path) -> dict[str, Any]:
    checked = 0
    broken = []
    for page in sorted(site.rglob("*.html")):
        try:
            text = page.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for href in re.findall(r'href="([^"]+)"', text):
            if href.startswith(("#", "http:", "https:", "mailto:", "javascript:", "data:")):
                continue
            checked += 1
            if asset(site, href) is None:
                broken.append({"page": page.relative_to(site).as_posix(), "href": href})
    return {"checked": checked, "broken": broken}


def compare_generations(
    baseline_dir: str | Path,
    candidate_dir: str | Path,
    *,
    resolutions: dict[str, dict[str, Any]] | None = None,
    operational: dict[str, Any] | None = None,
    now: str | None = None,
    post_refresh_dir: str | Path | None = None,
    generated_manifest: dict[str, Any] | str | Path | None = None,
) -> dict[str, Any]:
    baseline_site = Path(baseline_dir)
    candidate_site = Path(candidate_dir)
    baseline_reports, baseline_errors = load_reports_checked(baseline_site)
    candidate_reports, candidate_errors = load_reports_checked(candidate_site)
    post_refresh_reports: list[dict[str, Any]] = []
    post_refresh_errors: list[dict[str, Any]] = []
    post_refresh_generation = None
    post_refresh_keys: set[tuple[str, str, str]] = set()
    if post_refresh_dir is not None:
        post_site = Path(post_refresh_dir)
        post_refresh_reports, post_refresh_errors = load_reports_checked(post_site)
        post_refresh_generation = _site_generation(post_site)
        post_refresh_keys = {
            (report["provider"], report["repository"], report["sha"])
            for report in post_refresh_reports
        }
    manifest_doc = None
    manifest_digest = None
    manifest_window = None
    generated_attempts: dict[str, dict[str, Any]] = {}
    if generated_manifest is not None:
        manifest_doc, manifest_digest, manifest_window = load_generated_manifest(generated_manifest)
        generated_attempts = {entry["report_digest"]: entry for entry in manifest_doc["attempts"]}
    manifest_mismatches: list[tuple[dict[str, Any], str]] = []
    for report in candidate_reports:
        report["origin"] = "imported" if report.get("origin") == "imported" else "unknown"
        candidate_digests: list[str] = []
        if report.get("public_derivative"):
            raw_digest = report.get("raw_digest")
            if isinstance(raw_digest, str) and re.fullmatch(r"[0-9a-f]{64}", raw_digest):
                candidate_digests = [raw_digest]
            else:
                manifest_mismatches.append((report, "public derivative missing raw report digest"))
        else:
            digest_value = report.get("report_digest")
            if isinstance(digest_value, str):
                candidate_digests = [digest_value]
        entry = next(
            (generated_attempts[d] for d in candidate_digests if d in generated_attempts),
            None,
        )
        if entry is None:
            continue
        mismatch = None
        if entry.get("repository") != report.get("repository"):
            mismatch = "manifest repository mismatch"
        elif entry.get("sha") != report.get("sha"):
            mismatch = "manifest revision mismatch"
        elif entry.get("action") != report.get("action"):
            mismatch = "manifest action mismatch"
        elif _epoch(entry.get("scanned_at")) != _epoch(report.get("scanned_at")):
            mismatch = "manifest scan timestamp mismatch"
        if mismatch:
            manifest_mismatches.append((report, mismatch))
        else:
            report["origin"] = "service"
    baseline, baseline_dupes = _index(baseline_reports)
    candidate, candidate_dupes = _index(candidate_reports)
    resolutions = resolutions or {}
    if isinstance(resolutions, list):
        normalized: dict[str, dict[str, Any]] = {}
        for entry in resolutions:
            if not isinstance(entry, dict):
                raise ValueError("invalid resolution entry")
            rid = entry.get("id")
            if not isinstance(rid, str) or not re.fullmatch(r"[0-9a-f]{12}", rid):
                raise ValueError("invalid resolution id")
            if rid in normalized:
                raise ValueError("duplicate resolution id: " + rid)
            normalized[rid] = entry
        resolutions = normalized
    elif not isinstance(resolutions, dict):
        raise ValueError("resolutions must be an object or list")
    for key, entry in resolutions.items():
        if not isinstance(entry, dict):
            raise ValueError("invalid resolution entry")
        if "id" in entry:
            embedded = entry.get("id")
            if not isinstance(embedded, str) or not re.fullmatch(r"[0-9a-f]{12}", embedded):
                raise ValueError("invalid resolution id")
            if isinstance(key, str) and re.fullmatch(r"[0-9a-f]{12}", key) and embedded != key:
                raise ValueError("resolution embedded id does not match key")
    discrepancies: list[dict[str, Any]] = []

    def add(kind: str, key: tuple[str, str, str, str] | None, **details: Any) -> None:
        ident = _digest(_canonical({"kind": kind, "key": key, "details": details}))[:12]
        resolution = (
            resolutions.get(ident) or resolutions.get("|".join(key) if key else ident) or {}
        )
        if isinstance(resolution, dict) and "id" in resolution:
            embedded = resolution.get("id")
            if not isinstance(embedded, str) or not re.fullmatch(r"[0-9a-f]{12}", embedded):
                raise ValueError("invalid resolution id")
            if embedded != ident:
                raise ValueError("resolution id does not match discrepancy")
        owner_value = resolution.get("owner")
        explanation = resolution.get("resolution")
        resolved = (
            resolution.get("status") == "resolved"
            and isinstance(owner_value, str)
            and bool(owner_value.strip())
            and isinstance(explanation, str)
            and bool(explanation.strip())
        )
        discrepancies.append(
            {
                "id": ident,
                "kind": kind,
                "provider": key[0] if key else None,
                "repository": key[1] if key else None,
                "sha": key[2] if key else None,
                "action": key[3] if key else None,
                "details": details,
                "owner": owner_value,
                "resolution": explanation,
                "status": "resolved" if resolved else "open",
            }
        )

    for report, mismatch in manifest_mismatches:
        add(
            "generated_manifest_mismatch",
            (
                report["provider"],
                report["repository"],
                report["sha"],
                report.get("action") or "advisory",
            ),
            reason=mismatch,
            path=report.get("path"),
        )
    for side, errors in (
        ("baseline", baseline_errors),
        ("candidate", candidate_errors),
        ("post_refresh", post_refresh_errors),
    ):
        for error in errors:
            add("invalid_report", None, side=side, **error)
    post_refresh_by_sha: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for report in post_refresh_reports:
        post_refresh_by_sha.setdefault(
            (report["provider"], report["repository"], report["sha"]), []
        ).append(report)
    candidate_generated_by_sha: dict[
        tuple[str, str, str], list[tuple[tuple[str, str, str, str], dict[str, Any]]]
    ] = {}
    for ckey, report in candidate.items():
        if report.get("origin") == "service":
            candidate_generated_by_sha.setdefault(
                (report["provider"], report["repository"], report["sha"]), []
            ).append((ckey, report))
    reconciled_generated_keys: set[tuple[str, str, str, str]] = set()

    def reconcile_post(
        old: dict[str, Any], new: dict[str, Any], new_key: tuple[str, str, str, str]
    ):
        conflict = False
        old_action = old.get("action") or "advisory"
        new_action = new.get("action") or "advisory"
        if old_action != new_action:
            add(
                "post_refresh_action_mismatch",
                new_key,
                post_refresh_action=old.get("action"),
                candidate_action=new.get("action"),
            )
            conflict = True
        if old.get("outcome") is not None and new.get("outcome") != old.get("outcome"):
            add(
                "post_refresh_outcome_mismatch",
                new_key,
                post_refresh_outcome=old.get("outcome"),
                candidate_outcome=new.get("outcome"),
            )
            conflict = True
        if old.get("risk") != new.get("risk"):
            add(
                "post_refresh_risk_mismatch",
                new_key,
                post_refresh_risk=old.get("risk"),
                candidate_risk=new.get("risk"),
            )
            conflict = True
        if (
            old.get("tool_gaps") != new.get("tool_gaps")
            or old.get("complete") != new.get("complete")
            or old.get("missing_checks") != new.get("missing_checks")
        ):
            add(
                "post_refresh_coverage_difference",
                new_key,
                post_refresh_gaps=old.get("tool_gaps"),
                candidate_gaps=new.get("tool_gaps"),
                post_refresh_complete=old.get("complete"),
                candidate_complete=new.get("complete"),
            )
            conflict = True
        if not conflict:
            reconciled_generated_keys.add(new_key)

    for pkey, olds in sorted(post_refresh_by_sha.items()):
        unused = list(candidate_generated_by_sha.get(pkey, []))
        remaining: list[tuple[dict[str, Any], tuple[str, str, str, str]]] = []
        for old in sorted(
            olds,
            key=lambda item: (
                item.get("action") or "",
                item.get("scanned_at") or "",
                item.get("path") or "",
            ),
        ):
            old_key = (pkey[0], pkey[1], pkey[2], old.get("action") or "advisory")
            exact_index = next(
                (index for index, (ckey, _report) in enumerate(unused) if ckey == old_key),
                None,
            )
            if exact_index is None:
                remaining.append((old, old_key))
                continue
            new_key, new = unused.pop(exact_index)
            reconcile_post(old, new, new_key)
        for old, old_key in remaining:
            if len(unused) != 1:
                add(
                    "post_refresh_unaccounted",
                    old_key,
                    post_refresh_path=old.get("path"),
                )
                continue
            new_key, new = unused.pop(0)
            reconcile_post(old, new, new_key)
        for ckey, creport in unused:
            add(
                "post_refresh_unaccounted",
                ckey,
                candidate_path=creport.get("path"),
            )

    # Primary join is provider/repo/exact SHA/action.  Legacy advisory reports
    # may lack a requested consumer action; match them uniquely by exact SHA to
    # a candidate action and record the advisory-vs-enforced difference.
    pairs: list[tuple[tuple[str, str, str, str], dict[str, Any], dict[str, Any]]] = []
    used_candidate: set[tuple[str, str, str, str]] = set()
    used_baseline: set[tuple[str, str, str, str]] = set()
    for key in sorted(set(baseline) & set(candidate)):
        pairs.append((key, baseline[key], candidate[key]))
        used_baseline.add(key)
        used_candidate.add(key)
    candidate_by_sha: dict[
        tuple[str, str, str], list[tuple[tuple[str, str, str, str], dict[str, Any]]]
    ] = {}
    for ckey, report in candidate.items():
        if ckey in used_candidate:
            continue
        candidate_by_sha.setdefault((ckey[0], ckey[1], ckey[2]), []).append((ckey, report))
    for bkey in sorted(set(baseline) - used_baseline):
        old = baseline[bkey]
        if not old["advisory"]:
            continue
        options = candidate_by_sha.get((bkey[0], bkey[1], bkey[2]), [])
        options = [(k, r) for k, r in options if k not in used_candidate]
        if len(options) == 1:
            ckey, new = options[0]
            pairs.append((ckey, old, new))
            used_candidate.add(ckey)
            used_baseline.add(bkey)
    matched = 0
    compared_specs = Counter()
    matched_provider_counts: Counter[str] = Counter()
    matched_provider_counts_generated: Counter[str] = Counter()
    matched_provider_counts_generated_in_refresh: Counter[str] = Counter()
    matched_provider_counts_imported: Counter[str] = Counter()
    matched_provider_counts_unknown: Counter[str] = Counter()
    matched_generated = 0
    matched_generated_in_refresh = 0
    matched_imported = 0
    matched_unknown = 0
    matched_service_keys: set[tuple[str, str, str, str]] = set()
    coverage_deltas = []
    advisory_vs_enforced = 0
    stale_or_incomplete_favorable = []
    unresolved_disclosures = []
    signature_failures = []
    expired_evidence = []
    outcome_changes = []
    for key, old, new in pairs:
        matched += 1
        matched_provider_counts[key[0]] += 1
        origin = new.get("origin")
        if origin == "service":
            matched_generated += 1
            matched_provider_counts_generated[key[0]] += 1
            matched_service_keys.add(key)
        elif origin == "imported":
            matched_imported += 1
            matched_provider_counts_imported[key[0]] += 1
        else:
            matched_unknown += 1
            matched_provider_counts_unknown[key[0]] += 1
        old_spec, new_spec = old["spec"], new["spec"]
        comparable = old_spec == new_spec
        compared_specs["comparable" if comparable else "different_spec"] += 1
        if old["advisory"] != new["advisory"]:
            advisory_vs_enforced += 1
        if (
            old["tool_gaps"] != new["tool_gaps"]
            or old["complete"] != new["complete"]
            or old["missing_checks"] != new["missing_checks"]
        ):
            coverage_deltas.append(
                {
                    "provider": key[0],
                    "repository": key[1],
                    "sha": key[2],
                    "action": key[3],
                    "baseline_gaps": old["tool_gaps"],
                    "candidate_gaps": new["tool_gaps"],
                    "baseline_missing_checks": old["missing_checks"],
                    "candidate_missing_checks": new["missing_checks"],
                    "baseline_complete": old["complete"],
                    "candidate_complete": new["complete"],
                }
            )
            add(
                "coverage_difference",
                key,
                baseline_gaps=old["tool_gaps"],
                candidate_gaps=new["tool_gaps"],
                baseline_missing_checks=old["missing_checks"],
                candidate_missing_checks=new["missing_checks"],
                baseline_complete=old["complete"],
                candidate_complete=new["complete"],
            )
        outcome_differs = (
            old["outcome"] is not None
            and new["outcome"] is not None
            and old["outcome"] != new["outcome"]
        ) or old["risk"] != new["risk"]
        if outcome_differs:
            outcome_changes.append(
                {
                    "provider": key[0],
                    "repository": key[1],
                    "sha": key[2],
                    "action": key[3],
                    "baseline": {"risk": old["risk"], "outcome": old["outcome"]},
                    "candidate": {"risk": new["risk"], "outcome": new["outcome"]},
                }
            )
            add(
                "outcome_difference",
                key,
                baseline={"risk": old["risk"], "outcome": old["outcome"], "spec": old_spec},
                candidate={"risk": new["risk"], "outcome": new["outcome"], "spec": new_spec},
                comparable_spec=comparable,
            )
        elif not comparable:
            add("spec_difference", key, baseline_spec=old_spec, candidate_spec=new_spec)
    for key in sorted(matched_service_keys):
        if key in reconciled_generated_keys:
            matched_generated_in_refresh += 1
            matched_provider_counts_generated_in_refresh[key[0]] += 1
    missing_in_candidate = sorted(set(baseline) - used_baseline)
    extra_in_candidate = sorted(set(candidate) - used_candidate)
    for key in missing_in_candidate:
        add("missing_in_candidate", key, baseline_path=baseline[key]["path"])
    for key in extra_in_candidate:
        add("extra_in_candidate", key, candidate_path=candidate[key]["path"])
    now_epoch = _epoch(now) if now is not None else time.time()
    if now_epoch is None:
        now_epoch = time.time()
    for report in candidate_reports:
        key = _key(report)
        if report["outcome"] == "ALLOW" and (
            not report["complete"] or report["tool_gaps"] or report["missing_checks"]
        ):
            stale_or_incomplete_favorable.append(
                {
                    "repository": key[1],
                    "sha": key[2],
                    "action": key[3],
                    "path": report["path"],
                    "tool_gaps": report["tool_gaps"],
                    "missing_checks": report["missing_checks"],
                }
            )
            add("incomplete_favorable_authorization", key, path=report["path"])
        if not report["pii_redacted"] or report["disclosure_issues"]:
            unresolved_disclosures.append(
                {
                    "repository": key[1],
                    "sha": key[2],
                    "path": report["path"],
                    "issues": report["disclosure_issues"],
                    "pii_redacted": report["pii_redacted"],
                }
            )
            add("unresolved_disclosure", key, path=report["path"])
        if not report["signature_present"]:
            signature_failures.append({"repository": key[1], "sha": key[2], "path": report["path"]})
            add("missing_signature", key, path=report["path"])
        if report.get("expiry") is not None:
            expiry_epoch = _epoch(report["expiry"])
            if expiry_epoch is None or expiry_epoch <= now_epoch:
                expired_evidence.append(
                    {
                        "repository": key[1],
                        "sha": key[2],
                        "action": key[3],
                        "path": report["path"],
                        "expiry": report["expiry"],
                    }
                )
                add(
                    "expired_evidence",
                    key,
                    path=report["path"],
                    expiry=report["expiry"],
                )
    baseline_shas: dict[str, set[str]] = {}
    candidate_shas: dict[str, set[str]] = {}
    for r in baseline_reports:
        baseline_shas.setdefault(r["repository"], set()).add(r["sha"])
    for r in candidate_reports:
        candidate_shas.setdefault(r["repository"], set()).add(r["sha"])
    unmatched_revisions = []
    for repo in sorted(set(baseline_shas) | set(candidate_shas)):
        old_shas = baseline_shas.get(repo, set())
        new_shas = candidate_shas.get(repo, set())
        if old_shas != new_shas:
            unmatched_revisions.append(
                {
                    "repository": repo,
                    "baseline_only": sorted(old_shas - new_shas),
                    "candidate_only": sorted(new_shas - old_shas),
                }
            )
    baseline_links = _crawl_links(baseline_site)
    candidate_links = _crawl_links(candidate_site)
    for broken in candidate_links["broken"]:
        add("broken_link", None, **broken)
    baseline_policy = sorted(
        {r["spec"]["ruleset"] for r in baseline_reports if r["spec"]["ruleset"]}
    )
    candidate_policy = sorted(
        {r["spec"]["ruleset"] for r in candidate_reports if r["spec"]["ruleset"]}
    )
    open_discrepancies = [d for d in discrepancies if d["status"] != "resolved"]
    candidate_allow = sum(1 for r in candidate.values() if r["outcome"] == "ALLOW")
    baseline_allow = sum(1 for r in baseline.values() if r["outcome"] == "ALLOW")
    eval_epoch = _epoch(now) if now is not None else time.time()
    if eval_epoch is None:
        eval_epoch = time.time()
    expiring = [r.get("expiry") for r in candidate_reports if r.get("expiry") is not None]
    earliest_expiry = None
    for value in expiring:
        expiry_epoch = _epoch(value)
        if expiry_epoch is None:
            expiry_epoch = 0.0
        if earliest_expiry is None or expiry_epoch < earliest_expiry:
            earliest_expiry = expiry_epoch
    post_refresh_info = None
    if post_refresh_dir is not None:
        post_site = Path(post_refresh_dir)
        post_refresh_info = {
            "site": str(post_site),
            "reports": len(post_refresh_reports),
            "unique": len({_key(r) for r in post_refresh_reports}),
            "parse_errors": len(post_refresh_errors),
            "files": sum(1 for p in post_site.rglob("*") if p.is_file()),
            "bytes": sum(p.stat().st_size for p in post_site.rglob("*") if p.is_file()),
            "generation": post_refresh_generation,
        }
    report = {
        "schema": "shadow-reconciliation",
        "schema_version": 1,
        "now": now,
        "baseline": {
            "site": str(baseline_site),
            "reports": len(baseline_reports),
            "unique": len(baseline),
            "duplicates": baseline_dupes,
            "files": sum(1 for p in baseline_site.rglob("*") if p.is_file()),
            "bytes": sum(p.stat().st_size for p in baseline_site.rglob("*") if p.is_file()),
            "links": baseline_links,
            "rulesets": baseline_policy,
            "generation": _site_generation(baseline_site),
        },
        "candidate": {
            "site": str(candidate_site),
            "reports": len(candidate_reports),
            "unique": len(candidate),
            "duplicates": candidate_dupes,
            "files": sum(1 for p in candidate_site.rglob("*") if p.is_file()),
            "bytes": sum(p.stat().st_size for p in candidate_site.rglob("*") if p.is_file()),
            "links": candidate_links,
            "rulesets": candidate_policy,
            "generation": _site_generation(candidate_site),
        },
        "post_refresh": post_refresh_info,
        "freshness": {
            "evaluated_at": _iso_from_epoch(eval_epoch),
            "earliest_expiry": _iso_from_epoch(earliest_expiry)
            if earliest_expiry is not None
            else None,
            "expiring_reports": len(expiring),
        },
        "generated_manifest": (
            {
                "sha256": manifest_digest,
                "attempts": len(generated_attempts),
                "rehearsal_window": manifest_window,
            }
            if manifest_doc is not None
            else None
        ),
        "summary": {
            "baseline_reports": len(baseline_reports),
            "candidate_reports": len(candidate_reports),
            "post_refresh_reports": len(post_refresh_reports),
            "post_refresh_parse_errors": len(post_refresh_errors),
            "post_refresh_unique": len({_key(r) for r in post_refresh_reports}),
            "generated_manifest_attempts": len(generated_attempts)
            if manifest_doc is not None
            else 0,
            "generated_manifest_sha256": manifest_digest,
            "parse_errors": len(baseline_errors) + len(candidate_errors) + len(post_refresh_errors),
            "baseline_parse_errors": len(baseline_errors),
            "candidate_parse_errors": len(candidate_errors),
            "matched": matched,
            "matched_provider_counts": dict(sorted(matched_provider_counts.items())),
            "matched_generated": matched_generated,
            "matched_generated_in_refresh": matched_generated_in_refresh,
            "matched_imported": matched_imported,
            "matched_unknown": matched_unknown,
            "matched_provider_counts_generated": dict(
                sorted(matched_provider_counts_generated.items())
            ),
            "matched_provider_counts_generated_in_refresh": dict(
                sorted(matched_provider_counts_generated_in_refresh.items())
            ),
            "matched_provider_counts_imported": dict(
                sorted(matched_provider_counts_imported.items())
            ),
            "matched_provider_counts_unknown": dict(
                sorted(matched_provider_counts_unknown.items())
            ),
            "baseline_generated": sum(1 for r in baseline.values() if r.get("origin") == "service"),
            "baseline_imported": sum(1 for r in baseline.values() if r.get("origin") == "imported"),
            "candidate_generated": sum(
                1 for r in candidate.values() if r.get("origin") == "service"
            ),
            "candidate_imported": sum(
                1 for r in candidate.values() if r.get("origin") == "imported"
            ),
            "candidate_unknown": sum(1 for r in candidate.values() if r.get("origin") == "unknown"),
            "candidate_unique": len(candidate),
            "baseline_only": len(missing_in_candidate),
            "candidate_only": len(extra_in_candidate),
            "comparable_specs": compared_specs.get("comparable", 0),
            "different_specs": compared_specs.get("different_spec", 0),
            "advisory_vs_enforced": advisory_vs_enforced,
            "coverage_deltas": len(coverage_deltas),
            "outcome_changes": len(outcome_changes),
            "baseline_allow": baseline_allow,
            "candidate_allow": candidate_allow,
            "incomplete_favorable": len(stale_or_incomplete_favorable),
            "unresolved_disclosures": len(unresolved_disclosures),
            "signature_failures": len(signature_failures),
            "expired_evidence": len(expired_evidence),
            "broken_links": len(candidate_links["broken"]),
            "discrepancies": len(discrepancies),
            "open_discrepancies": len(open_discrepancies),
        },
        "discrepancies": discrepancies,
        "unmatched_revisions": unmatched_revisions,
        "coverage_deltas": coverage_deltas,
        "outcome_changes": outcome_changes,
        "incomplete_favorable": stale_or_incomplete_favorable,
        "unresolved_disclosures": unresolved_disclosures,
        "signature_failures": signature_failures,
        "expired_evidence": expired_evidence,
        "operational": operational
        or {
            "baseline": {},
            "candidate": {},
            "notes": "p95 latency, queue age, storage and cost were not supplied",
        },
        "signature_policy": {
            "baseline_rulesets": baseline_policy,
            "candidate_rulesets": candidate_policy,
            "candidate_signed_reports": sum(
                1 for r in candidate.values() if r["signature_present"]
            ),
            "candidate_unsigned_reports": sum(
                1 for r in candidate.values() if not r["signature_present"]
            ),
        },
    }
    return report


def to_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Shadow comparison",
        "",
        "| Metric | Baseline | Candidate |",
        "| --- | ---: | ---: |",
        f"| Reports | {report['baseline']['reports']} | {report['candidate']['reports']} |",
        f"| Unique keys | {report['baseline']['unique']} | {report['candidate']['unique']} |",
        f"| Files | {report['baseline']['files']} | {report['candidate']['files']} |",
        f"| Bytes | {report['baseline']['bytes']} | {report['candidate']['bytes']} |",
        f"| ALLOW outcomes | {s['baseline_allow']} | {s['candidate_allow']} |",
        f"| Broken links | {len(report['baseline']['links']['broken'])} | {s['broken_links']} |",
        "",
        "Color/outcome totals are not proof of equivalence. Matched reports by "
        "provider, repository, exact commit, action and spec are compared below.",
        "",
        f"- Matched keys: {s['matched']} · baseline-only: {s['baseline_only']} · candidate-only: {s['candidate_only']}",
        f"- Matched generated: {s.get('matched_generated', 0)} · in refresh: {s.get('matched_generated_in_refresh', 0)} · imported: {s.get('matched_imported', 0)} · unknown: {s.get('matched_unknown', 0)}",
        f"- Comparable specs: {s['comparable_specs']} · different specs: {s['different_specs']}",
        f"- Advisory vs enforced: {s['advisory_vs_enforced']}",
        f"- Coverage deltas: {s['coverage_deltas']} · outcome changes: {s['outcome_changes']}",
        f"- Incomplete favorable authorizations: {s['incomplete_favorable']}",
        f"- Unresolved disclosures: {s['unresolved_disclosures']} · signature failures: {s['signature_failures']}",
        f"- Discrepancies: {s['discrepancies']} (open: {s['open_discrepancies']})",
        "",
        "## Discrepancies",
        "",
    ]
    if report["discrepancies"]:
        lines.append("| ID | Kind | Repository | SHA | Action | Owner | Resolution | Status |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for d in report["discrepancies"]:
            lines.append(
                f"| {d['id']} | {d['kind']} | {d['repository'] or ''} | "
                f"{(d['sha'] or '')[:12]} | {d['action'] or ''} | "
                f"{d['owner'] or 'unassigned'} | {d['resolution'] or 'requires review'} | {d['status']} |"
            )
    else:
        lines.append("No discrepancies found.")
    lines.extend(["", "## Unmatched revisions", ""])
    if report["unmatched_revisions"]:
        for item in report["unmatched_revisions"]:
            lines.append(
                f"- {item['repository']}: baseline-only {item['baseline_only']} · candidate-only {item['candidate_only']}"
            )
    else:
        lines.append("None.")
    lines.extend(
        ["", "## Operational inputs", "", f"`{json.dumps(report['operational'], sort_keys=True)}`"]
    )
    return "\n".join(lines) + "\n"


def go_no_go(
    report: dict[str, Any],
    evidence: dict[str, Any] | None = None,
    *,
    now: float | str | None = None,
) -> dict[str, Any]:
    """Evaluate the go/no-go checklist; any unmet or unknown gate is a blocker."""
    evidence = evidence or {}
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    items: list[dict[str, Any]] = []
    validation: dict[str, Any] | None = None
    if isinstance(evidence, dict) and evidence.get("schema") is not None:
        errors = validate_evidence(report, evidence, now=now, require_template=True)
        validation = {"ok": not errors, "errors": errors}

    def zero_counters(*keys: str) -> bool | None:
        values = []
        for key in keys:
            if key not in summary:
                return None
            value = summary[key]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return None
            values.append(value)
        return all(value == 0 for value in values)

    def positive_counters(*keys: str) -> bool | None:
        values = []
        for key in keys:
            if key not in summary:
                return None
            value = summary[key]
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                return None
            values.append(value)
        return True

    def item(gate_id: str, label: str, passed: bool | None, detail: str = ""):
        items.append(
            {
                "id": gate_id,
                "label": label,
                "passed": passed,
                "blocker": passed is not True,
                "detail": detail,
            }
        )

    def gate(*keys: str) -> bool | None:
        values = [evidence.get(key) for key in keys]
        if any(value is None for value in values):
            return None
        return all(value is True for value in values)

    historical = gate("historical_accounted", "urls_preserved", "signatures_verified")
    historical_counts = zero_counters("broken_links", "signature_failures")
    item(
        "historical_accounted",
        "Historical snapshot accounted for, URLs preserved, zero unresolved public signature/link failures",
        None
        if historical is None or historical_counts is None
        else bool(historical and historical_counts),
        f"signatures_verified={evidence.get('signatures_verified')} broken_links={summary.get('broken_links')} signature_failures={summary.get('signature_failures')}",
    )
    item(
        "verifier_released",
        "New verifier released and trust migration tested on supported clients, including historical reports",
        gate("verifier_released", "trust_migration_tested"),
        "requires verifier_released and trust_migration_tested",
    )
    item(
        "shadow_refresh_completed",
        "Isolated shadow comparison covers a complete scheduled legacy refresh",
        gate("shadow_refresh_completed"),
    )
    difference_counts = zero_counters(
        "open_discrepancies",
        "incomplete_favorable",
        "unresolved_disclosures",
        "expired_evidence",
        "parse_errors",
    )
    nonempty = positive_counters("baseline_reports", "candidate_reports", "matched")
    provider_counts = summary.get("matched_provider_counts")
    provider_coverage = None
    if isinstance(provider_counts, dict):
        provider_coverage = False
        valid_counts = all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for value in provider_counts.values()
        )
        matched_count = summary.get("matched")
        baseline_reports = summary.get("baseline_reports")
        candidate_reports = summary.get("candidate_reports")
        if (
            valid_counts
            and isinstance(matched_count, int)
            and not isinstance(matched_count, bool)
            and matched_count > 0
            and isinstance(baseline_reports, int)
            and not isinstance(baseline_reports, bool)
            and baseline_reports > 0
            and isinstance(candidate_reports, int)
            and not isinstance(candidate_reports, bool)
            and candidate_reports > 0
            and sum(provider_counts.values()) == matched_count
            and matched_count <= baseline_reports
            and matched_count <= candidate_reports
        ):
            provider_coverage = all(
                provider_counts.get(provider, 0) > 0 for provider in REQUIRED_PROVIDERS
            )
    item(
        "three_source_coverage",
        "Matched shadow evidence covers all three curated sources (GitHub, Hugging Face, ModelScope)",
        provider_coverage,
        f"matched_provider_counts={provider_counts}",
    )
    generated_counts = summary.get("matched_provider_counts_generated")
    generated_in_refresh_counts = summary.get("matched_provider_counts_generated_in_refresh")
    imported_counts = summary.get("matched_provider_counts_imported")
    unknown_counts = summary.get("matched_provider_counts_unknown")
    generated_matched = summary.get("matched_generated")
    generated_in_refresh = summary.get("matched_generated_in_refresh")
    matched_imported = summary.get("matched_imported")
    matched_unknown = summary.get("matched_unknown")
    matched_total = summary.get("matched")
    candidate_generated = summary.get("candidate_generated")
    candidate_imported = summary.get("candidate_imported")
    candidate_unknown = summary.get("candidate_unknown")
    candidate_unique = summary.get("candidate_unique")
    candidate_reports = summary.get("candidate_reports")
    generated_manifest_attempts = summary.get("generated_manifest_attempts")
    post_refresh_reports = summary.get("post_refresh_reports")
    post_refresh_unique = summary.get("post_refresh_unique")
    post_refresh_parse_errors = summary.get("post_refresh_parse_errors")
    generated_coverage = None

    def valid_count_map(value: Any) -> bool:
        return isinstance(value, dict) and all(
            isinstance(item, int) and not isinstance(item, bool) and item >= 0
            for item in value.values()
        )

    if (
        valid_count_map(generated_counts)
        and valid_count_map(generated_in_refresh_counts)
        and valid_count_map(imported_counts)
        and valid_count_map(unknown_counts)
        and valid_count_map(provider_counts)
    ):
        generated_coverage = False
        ints = (
            generated_matched,
            generated_in_refresh,
            matched_imported,
            matched_unknown,
            matched_total,
            candidate_generated,
            candidate_imported,
            candidate_unknown,
            candidate_unique,
            candidate_reports,
            generated_manifest_attempts,
            post_refresh_reports,
            post_refresh_unique,
            post_refresh_parse_errors,
        )
        if all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0 for value in ints
        ):
            providers = (
                set(generated_counts)
                | set(generated_in_refresh_counts)
                | set(imported_counts)
                | set(unknown_counts)
                | set(provider_counts)
            )
            per_provider_consistent = all(
                generated_counts.get(provider, 0)
                + imported_counts.get(provider, 0)
                + unknown_counts.get(provider, 0)
                == provider_counts.get(provider, 0)
                for provider in providers
            )
            if (
                generated_matched > 0
                and generated_in_refresh > 0
                and matched_unknown == 0
                and matched_total > 0
                and post_refresh_reports > 0
                and post_refresh_parse_errors == 0
                and sum(generated_counts.values()) == generated_matched
                and sum(generated_in_refresh_counts.values()) == generated_in_refresh
                and sum(imported_counts.values()) == matched_imported
                and sum(unknown_counts.values()) == matched_unknown
                and generated_matched + matched_imported + matched_unknown == matched_total
                and sum(provider_counts.values()) == matched_total
                and per_provider_consistent
                and generated_in_refresh <= generated_matched
                and generated_in_refresh <= post_refresh_reports
                and generated_in_refresh <= post_refresh_unique
                and generated_matched <= candidate_generated
                and candidate_generated <= generated_manifest_attempts
                and candidate_generated + candidate_imported + candidate_unknown == candidate_unique
                and candidate_unique > 0
                and candidate_unique <= candidate_reports
                and generated_manifest_attempts > 0
                and generated_manifest_attempts >= generated_matched
                and post_refresh_unique > 0
                and post_refresh_unique <= post_refresh_reports
                and all(
                    generated_in_refresh_counts.get(provider, 0)
                    <= generated_counts.get(provider, 0)
                    for provider in providers
                )
            ):
                generated_coverage = all(
                    generated_in_refresh_counts.get(provider, 0) > 0
                    for provider in REQUIRED_PROVIDERS
                )
    item(
        "refresh_coverage",
        "Freshly generated service assessments (not imported history) cover all three curated sources and reconcile with the post-refresh inventory",
        generated_coverage,
        f"matched_provider_counts_generated_in_refresh={generated_in_refresh_counts} "
        f"matched_generated_in_refresh={generated_in_refresh} "
        f"matched_unknown={matched_unknown} post_refresh_reports={post_refresh_reports} "
        f"post_refresh_parse_errors={post_refresh_parse_errors}",
    )
    freshness = report.get("freshness")
    freshness_ok = False
    freshness_detail = "missing freshness metadata"
    if isinstance(freshness, dict) and _epoch(freshness.get("evaluated_at")) is not None:
        eval_now = _epoch(now) if now is not None else time.time()
        if eval_now is None:
            eval_now = time.time()
        expiring_count = freshness.get("expiring_reports")
        earliest = freshness.get("earliest_expiry")
        if (
            not isinstance(expiring_count, int)
            or isinstance(expiring_count, bool)
            or expiring_count < 0
        ):
            freshness_detail = "invalid or missing expiring_reports"
        elif not isinstance(summary.get("candidate_reports"), int) or (
            isinstance(summary.get("candidate_reports"), bool)
            or expiring_count > summary["candidate_reports"]
        ):
            freshness_detail = "expiring_reports exceeds candidate reports"
        elif expiring_count > 0:
            if earliest is None:
                freshness_detail = "earliest_expiry missing while expiring reports exist"
            else:
                expiry_epoch = _epoch(earliest)
                if expiry_epoch is None:
                    freshness_detail = "invalid earliest_expiry"
                elif expiry_epoch <= eval_now:
                    freshness_detail = f"earliest_expiry {earliest} has passed"
                else:
                    freshness_ok = True
                    freshness_detail = (
                        f"earliest_expiry={earliest} evaluated_at={freshness.get('evaluated_at')}"
                    )
        elif earliest is not None:
            freshness_detail = "earliest_expiry present with zero expiring reports"
        else:
            freshness_ok = True
            freshness_detail = "no expiring candidate evidence"
    item(
        "freshness_at_evaluation",
        "Saved comparison evidence is still fresh when gates are evaluated",
        freshness_ok,
        freshness_detail,
    )
    item(
        "zero_unexplained_differences",
        "Zero unexplained evidence differences, zero stale/incomplete favorable authorizations, zero disallowed public fields, non-empty valid inputs",
        None
        if difference_counts is None or nonempty is None
        else bool(difference_counts and nonempty),
        f"open={summary.get('open_discrepancies')} incomplete_favorable={summary.get('incomplete_favorable')} "
        f"disclosures={summary.get('unresolved_disclosures')} expired={summary.get('expired_evidence')} parse_errors={summary.get('parse_errors')} "
        f"baseline_reports={summary.get('baseline_reports')} candidate_reports={summary.get('candidate_reports')} "
        f"matched={summary.get('matched')}",
    )
    item(
        "isolation_and_budget",
        "Isolation, budgets, owner-approved freshness targets, sustained throughput and backlog recovery demonstrated under measured load",
        gate(
            "isolation_demonstrated",
            "throughput_demonstrated",
            "backlog_recovered",
            "freshness_approved",
        ),
        "requires isolation, throughput, backlog recovery and freshness evidence",
    )
    item(
        "publication_and_rollback",
        "Signed publication and atomic switch tested with failures at each step; independent rollback and restore drills passed",
        gate("signed_publication_tested", "rollback_drills_passed", "restore_drills_passed"),
        "requires publication, rollback and restore drill evidence",
    )
    item(
        "operations_owner",
        "Operational owner, incident contact, private monitoring, alert tests, hosting limits, retention and budget agreed",
        gate(
            "operations_owner_agreed",
            "monitoring_agreed",
            "incident_contact_agreed",
            "alerts_tested",
            "hosting_limits_agreed",
            "retention_agreed",
            "budget_agreed",
        ),
        "requires owner/contact/monitoring/hosting/retention/budget agreement and alert tests",
    )
    item(
        "domain_and_approval",
        "Public domain and TLS checked, docs updated, previous generation retained, actual approval and change window recorded",
        gate(
            "domain_tls_checked",
            "docs_updated",
            "previous_generation_retained",
            "approval_recorded",
            "change_window_recorded",
        ),
        "requires domain/TLS, docs, retained generation and approval with change window",
    )
    blockers = [i["id"] for i in items if i["blocker"]]
    if validation is not None and not validation["ok"]:
        if "evidence_invalid" not in blockers:
            blockers.append("evidence_invalid")
    blockers = sorted(set(blockers))
    result = {
        "schema": "go-no-go",
        "schema_version": 1,
        "ready": not blockers,
        "blockers": blockers,
        "checklist": items,
    }
    if validation is not None:
        result["validation"] = validation
    return result


def evidence_template(*, now: str | None = None) -> dict[str, Any]:
    """Return a versioned template containing every go/no-go evidence key."""
    return {
        "schema": EVIDENCE_SCHEMA,
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "generated_at": now or _iso_now(),
        "valid_until": None,
        "rehearsal_window": {"start": None, "end": None},
        "generated_manifest_sha256": None,
        "commits": {"service": None, "cli": None},
        "spec": {
            "image": None,
            "ruleset": None,
            "toolchain": None,
            "profile": None,
            "policy": None,
        },
        "trust_policy": {
            "authority": None,
            "issuer": None,
            "verifier": None,
            "transparency_log": None,
        },
        "generations": {
            "baseline": {"id": None, "manifest_sha256": None},
            "post_refresh": {"id": None, "manifest_sha256": None},
            "candidate": {"id": None, "manifest_sha256": None},
        },
        "drills": {
            name: {"passed": None, "evidence": None, "owner": None, "at": None}
            for name, _ in REHEARSAL_MATRIX
        },
        "resolutions": [],
        "approvals": {
            "approved_by": None,
            "change_window": None,
            "recorded_at": None,
        },
        **{key: None for key in EVIDENCE_GATE_KEYS},
    }


def validate_evidence(
    report: dict[str, Any],
    evidence: dict[str, Any],
    *,
    now: float | str | None = None,
    require_template: bool = True,
) -> list[str]:
    """Validate the versioned evidence template and generation bindings."""
    errors: list[str] = []
    if not isinstance(report, dict) or not isinstance(evidence, dict):
        return ["report and evidence must be JSON objects"]
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    has_template = "schema" in evidence or "gates" in evidence
    if require_template or has_template:
        if evidence.get("schema") != EVIDENCE_SCHEMA:
            errors.append("invalid evidence schema")
        if evidence.get("schema_version") != EVIDENCE_SCHEMA_VERSION:
            errors.append("unsupported evidence schema_version")

    now_epoch = _epoch(now) if now is not None else None
    if now_epoch is None:
        now_epoch = time.time()

    generated_at_epoch = _epoch(evidence.get("generated_at"))
    if require_template or "generated_at" in evidence:
        if generated_at_epoch is None:
            errors.append("evidence generated_at is missing or invalid")
    valid_until = evidence.get("valid_until")
    until_epoch = None
    if require_template or valid_until is not None:
        until_epoch = _epoch(valid_until)
        if until_epoch is None:
            errors.append("evidence valid_until is missing or invalid")
        elif until_epoch <= now_epoch:
            errors.append("evidence is stale (valid_until has passed)")
        elif generated_at_epoch is not None and until_epoch <= generated_at_epoch:
            errors.append("evidence valid_until must be after generated_at")

    evidence_window = None
    if require_template or "rehearsal_window" in evidence:
        try:
            evidence_window = _validate_window(evidence.get("rehearsal_window"))
        except ValueError as exc:
            errors.append(f"invalid rehearsal_window: {exc}")
    report_manifest = report.get("generated_manifest")
    if not isinstance(report_manifest, dict) or not isinstance(report_manifest.get("sha256"), str):
        errors.append("report has no generated manifest binding")
    else:
        attempts = report_manifest.get("attempts")
        if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts <= 0:
            errors.append("report generated manifest attempts is empty or invalid")
        elif (
            isinstance(summary.get("matched_generated"), int)
            and attempts < summary["matched_generated"]
        ):
            errors.append("report generated manifest attempts is less than matched_generated")
        if (
            summary.get("generated_manifest_attempts") is not None
            and summary.get("generated_manifest_attempts") != attempts
        ):
            errors.append("summary generated_manifest_attempts does not match report")
        if summary.get("generated_manifest_sha256") is not None and summary.get(
            "generated_manifest_sha256"
        ) != report_manifest.get("sha256"):
            errors.append("summary generated_manifest_sha256 does not match report")
        manifest_sha = evidence.get("generated_manifest_sha256")
        if not isinstance(manifest_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_sha):
            errors.append("evidence generated_manifest_sha256 is missing or invalid")
        elif manifest_sha != report_manifest["sha256"]:
            errors.append("evidence generated_manifest_sha256 does not match report")
        report_window = report_manifest.get("rehearsal_window")
        if evidence_window is not None:
            try:
                validated_report_window = _validate_window(report_window)
            except ValueError:
                errors.append("report generated manifest has invalid rehearsal_window")
            else:
                if validated_report_window != evidence_window:
                    errors.append("evidence rehearsal_window does not match report")
    post_refresh = report.get("post_refresh")
    if not isinstance(post_refresh, dict):
        errors.append("report has no post_refresh inventory")
    else:
        reports_count = post_refresh.get("reports")
        reports_valid = (
            isinstance(reports_count, int)
            and not isinstance(reports_count, bool)
            and reports_count > 0
        )
        if not reports_valid:
            errors.append("post_refresh inventory is empty or invalid")
        parse_errors = post_refresh.get("parse_errors")
        if not isinstance(parse_errors, int) or isinstance(parse_errors, bool) or parse_errors != 0:
            errors.append("post_refresh inventory has parse errors")
        unique_count = post_refresh.get("unique")
        unique_valid = (
            isinstance(unique_count, int)
            and not isinstance(unique_count, bool)
            and unique_count > 0
        )
        if not unique_valid:
            errors.append("post_refresh inventory unique is missing or invalid")
        elif reports_valid and unique_count > reports_count:
            errors.append("post_refresh unique exceeds reports")
        if summary.get("post_refresh_reports") != reports_count:
            errors.append("summary post_refresh_reports does not match report")
        if summary.get("post_refresh_parse_errors") != parse_errors:
            errors.append("summary post_refresh_parse_errors does not match report")
        if summary.get("post_refresh_unique") != unique_count:
            errors.append("summary post_refresh_unique does not match report")
    candidate_info = report.get("candidate")
    if isinstance(candidate_info, dict):
        if (
            candidate_info.get("reports") is not None
            and summary.get("candidate_reports") is not None
            and summary.get("candidate_reports") != candidate_info.get("reports")
        ):
            errors.append("summary candidate_reports does not match report")
        if (
            candidate_info.get("unique") is not None
            and summary.get("candidate_unique") is not None
            and summary.get("candidate_unique") != candidate_info.get("unique")
        ):
            errors.append("summary candidate_unique does not match report")

    def valid_discrepancy_id(value: Any) -> bool:
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{12}", value) is not None

    discrepancies_info = report.get("discrepancies")
    if not isinstance(discrepancies_info, list):
        errors.append("report discrepancies must be a list")
    else:
        actual_open = 0
        seen_ids = set()
        for item in discrepancies_info:
            if not isinstance(item, dict):
                errors.append("invalid discrepancy entry")
                continue
            rid = item.get("id")
            if not valid_discrepancy_id(rid):
                errors.append("invalid or missing discrepancy id")
            elif rid in seen_ids:
                errors.append("duplicate discrepancy id: " + rid)
            else:
                seen_ids.add(rid)
            status = item.get("status")
            if status not in ("open", "resolved"):
                errors.append("invalid discrepancy status")
            elif status != "resolved":
                actual_open += 1
        if summary.get("open_discrepancies") != actual_open:
            errors.append("summary open_discrepancies does not match discrepancies")
        if summary.get("discrepancies") != len(discrepancies_info):
            errors.append("summary discrepancies does not match discrepancies")
    for key in (
        "baseline_reports",
        "candidate_reports",
        "candidate_unique",
        "candidate_generated",
        "candidate_imported",
        "candidate_unknown",
        "post_refresh_reports",
        "post_refresh_unique",
        "post_refresh_parse_errors",
        "generated_manifest_attempts",
        "matched",
        "matched_generated",
        "matched_generated_in_refresh",
        "matched_imported",
        "matched_unknown",
        "parse_errors",
        "discrepancies",
        "open_discrepancies",
    ):
        if key in summary and (
            not isinstance(summary[key], int) or isinstance(summary[key], bool) or summary[key] < 0
        ):
            errors.append(f"invalid nonnegative count: summary.{key}")

    commits = evidence.get("commits")
    if not isinstance(commits, dict):
        errors.append("missing commits binding")
    else:
        for field in ("service", "cli"):
            value = commits.get(field)
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{7,64}", value):
                errors.append(f"missing or invalid commits.{field}")

    spec = evidence.get("spec")
    if not isinstance(spec, dict):
        errors.append("missing spec binding")
    else:
        for field in ("image", "ruleset", "toolchain", "profile", "policy"):
            if not isinstance(spec.get(field), str) or not spec[field].strip():
                errors.append(f"missing spec.{field}")

    trust = evidence.get("trust_policy")
    if not isinstance(trust, dict):
        errors.append("missing trust_policy binding")
    else:
        for field in ("authority", "issuer", "verifier", "transparency_log"):
            if not isinstance(trust.get(field), str) or not trust[field].strip():
                errors.append(f"missing trust_policy.{field}")

    generations = evidence.get("generations")
    if not isinstance(generations, dict):
        errors.append("missing generations binding")
    else:
        for side in ("baseline", "post_refresh", "candidate"):
            binding = generations.get(side)
            if not isinstance(binding, dict):
                errors.append(f"missing generations.{side}")
                continue
            if not isinstance(binding.get("id"), str) or not binding["id"].strip():
                errors.append(f"missing generations.{side}.id")
            manifest_sha = binding.get("manifest_sha256")
            if not isinstance(manifest_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_sha):
                errors.append(f"invalid generations.{side}.manifest_sha256")
                continue
            if side == "post_refresh":
                container = report.get("post_refresh")
                actual = container.get("generation") if isinstance(container, dict) else None
            else:
                container = report.get(side)
                actual = container.get("generation") if isinstance(container, dict) else None
            if not isinstance(actual, dict) or not isinstance(actual.get("sha256"), str):
                errors.append(f"report has no {side} generation manifest digest")
            elif actual["sha256"] != manifest_sha:
                errors.append(f"generations.{side}.manifest_sha256 does not match report")

    drills = evidence.get("drills")
    if not isinstance(drills, dict):
        errors.append("missing drills results")
    else:
        for name, _ in REHEARSAL_MATRIX:
            drill = drills.get(name)
            if not isinstance(drill, dict):
                errors.append(f"missing drill result: {name}")
                continue
            if drill.get("passed") is not True:
                errors.append(f"drill did not pass: {name}")
            if not isinstance(drill.get("evidence"), str) or not drill["evidence"].strip():
                errors.append(f"drill evidence missing: {name}")
            if not isinstance(drill.get("owner"), str) or not drill["owner"].strip():
                errors.append(f"drill owner missing: {name}")
            if _epoch(drill.get("at")) is None:
                errors.append(f"drill timestamp missing or invalid: {name}")

    if "resolutions" not in evidence:
        errors.append("missing resolutions list")
    else:
        resolutions = evidence.get("resolutions")
        resolution_map: dict[str, Any] = {}
        if isinstance(resolutions, dict):
            entries = list(resolutions.items())
            is_mapping = True
        elif isinstance(resolutions, list):
            entries = [(None, entry) for entry in resolutions]
            is_mapping = False
        else:
            entries = None
            is_mapping = False
            errors.append("resolutions must be a list or object")
        if entries is not None:
            for index, (key, entry) in enumerate(entries):
                if not isinstance(entry, dict):
                    errors.append(f"invalid resolution at index {index}")
                    continue
                if is_mapping:
                    if not valid_discrepancy_id(key):
                        errors.append(f"invalid resolution id at index {index}")
                        continue
                    rid = key
                    if "id" in entry and entry.get("id") != rid:
                        errors.append(f"resolution embedded id does not match key: {rid}")
                        continue
                else:
                    rid = entry.get("id")
                    if not valid_discrepancy_id(rid):
                        errors.append(f"invalid resolution id at index {index}")
                        continue
                if rid in resolution_map:
                    errors.append(f"duplicate resolution id: {rid}")
                    continue
                if entry.get("status") != "resolved":
                    errors.append(f"unresolved resolution: {rid}")
                for field in ("owner", "resolution"):
                    if not isinstance(entry.get(field), str) or not entry[field].strip():
                        errors.append(f"resolution missing {field}: {rid}")
                resolution_map[rid] = entry
            report_discrepancies = report.get("discrepancies")
            if isinstance(report_discrepancies, list):
                discrepancy_ids = {
                    d.get("id")
                    for d in report_discrepancies
                    if isinstance(d, dict) and valid_discrepancy_id(d.get("id"))
                }
                for discrepancy in report_discrepancies:
                    if not isinstance(discrepancy, dict):
                        continue
                    if discrepancy.get("status") == "resolved":
                        rid = discrepancy.get("id")
                        if not valid_discrepancy_id(rid):
                            continue
                        if rid not in resolution_map:
                            errors.append(f"resolved discrepancy missing resolution: {rid}")
                        else:
                            entry = resolution_map[rid]
                            if entry.get("owner") != discrepancy.get("owner"):
                                errors.append(f"resolution owner mismatch for discrepancy: {rid}")
                            if entry.get("resolution") != discrepancy.get("resolution"):
                                errors.append(
                                    f"resolution explanation mismatch for discrepancy: {rid}"
                                )
                resolved_ids = {
                    d.get("id")
                    for d in report_discrepancies
                    if isinstance(d, dict)
                    and d.get("status") == "resolved"
                    and valid_discrepancy_id(d.get("id"))
                }
                for rid in resolution_map:
                    if rid not in discrepancy_ids:
                        errors.append(f"resolution does not match a report discrepancy: {rid}")
                if set(resolution_map) != resolved_ids:
                    errors.append("resolutions must match resolved discrepancies exactly")

    approvals = evidence.get("approvals")
    if not isinstance(approvals, dict):
        errors.append("missing approval record")
    else:
        for field in ("approved_by", "change_window"):
            if not isinstance(approvals.get(field), str) or not approvals[field].strip():
                errors.append(f"approval missing {field}")
        if _epoch(approvals.get("recorded_at")) is None:
            errors.append("approval recorded_at is missing or invalid")

    for key in EVIDENCE_GATE_KEYS:
        if key not in evidence:
            errors.append(f"missing evidence key: {key}")
        elif not isinstance(evidence[key], bool) and evidence[key] is not None:
            errors.append(f"invalid evidence value for {key}")
    return errors


def evaluate_release_gates(
    report: dict[str, Any],
    evidence: dict[str, Any],
    *,
    now: float | str | None = None,
    require_template: bool = True,
) -> dict[str, Any]:
    """Validate a saved evidence bundle and evaluate go/no-go without side effects."""
    errors = validate_evidence(report, evidence, now=now, require_template=require_template)
    result = go_no_go(report, evidence, now=now)
    if errors:
        result["ready"] = False
        blockers = set(result.get("blockers", []))
        blockers.add("evidence_invalid")
        result["blockers"] = sorted(blockers)
        result["validation"] = {"ok": False, "errors": errors}
    else:
        result["validation"] = {"ok": True, "errors": []}
    return result


REHEARSAL_MATRIX = [
    (
        "expired_signature",
        "tests.test_release.ReleaseTests.test_manifest_verification_tamper_identity_expiry_rollback_and_recovery",
    ),
    (
        "stale_pointer",
        "tests.test_release.ReleaseTests.test_changed_head_during_approval_blocks_pointer",
    ),
    (
        "interrupted_upload",
        "tests.test_release.ReleaseTests.test_interrupted_upload_and_failed_pointer_leave_previous_intact",
    ),
    (
        "provider_outage",
        "tests.test_discovery.DiscoveryTests.test_rate_limit_preserves_checkpoint_and_resumes",
    ),
    (
        "source_withdrawal",
        "tests.test_release.ReleaseTests.test_withdrawal_publishes_signed_record_and_removes_current_object",
    ),
    ("failed_signing", "tests.test_shadow.ShadowTests.test_failed_signing_leaves_pointer_intact"),
    (
        "disk_pressure",
        "tests.test_operations.HealthTests.test_components_fresh_stale_queue_and_no_work",
    ),
    (
        "backup_recovery",
        "tests.test_operations.BackupRestoreGcCostTests.test_backup_restore_rehearsal_corruption_and_lock",
    ),
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--post-refresh", type=Path)
    parser.add_argument("--generated-manifest", type=Path)
    parser.add_argument("--resolutions", type=Path)
    parser.add_argument("--operational", type=Path)
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args(argv)
    resolutions = json.loads(args.resolutions.read_bytes()) if args.resolutions else None
    operational = json.loads(args.operational.read_bytes()) if args.operational else None
    try:
        report = compare_generations(
            args.baseline,
            args.candidate,
            resolutions=resolutions,
            operational=operational,
            post_refresh_dir=args.post_refresh,
            generated_manifest=args.generated_manifest,
        )
    except ValueError as exc:
        print(f"shadow comparison rejected: {exc}", file=sys.stderr)
        return 2
    if args.format == "markdown":
        print(to_markdown(report), end="")
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
    return (
        0
        if report["summary"]["open_discrepancies"] == 0
        and report["summary"].get("parse_errors", 0) == 0
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
