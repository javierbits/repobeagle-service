"""Shadow comparison between legacy and candidate generations and release gates."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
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
) -> dict[str, Any]:
    baseline_site = Path(baseline_dir)
    candidate_site = Path(candidate_dir)
    baseline_reports, baseline_errors = load_reports_checked(baseline_site)
    candidate_reports, candidate_errors = load_reports_checked(candidate_site)
    baseline, baseline_dupes = _index(baseline_reports)
    candidate, candidate_dupes = _index(candidate_reports)
    resolutions = resolutions or {}
    discrepancies: list[dict[str, Any]] = []

    def add(kind: str, key: tuple[str, str, str, str] | None, **details: Any) -> None:
        ident = _digest(_canonical({"kind": kind, "key": key, "details": details}))[:12]
        resolution = (
            resolutions.get(ident) or resolutions.get("|".join(key) if key else ident) or {}
        )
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

    for side, errors in (
        ("baseline", baseline_errors),
        ("candidate", candidate_errors),
    ):
        for error in errors:
            add("invalid_report", None, side=side, **error)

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
    matched_provider_counts_imported: Counter[str] = Counter()
    matched_generated = 0
    matched_imported = 0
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
        if new.get("origin") == "imported":
            matched_imported += 1
            matched_provider_counts_imported[key[0]] += 1
        else:
            matched_generated += 1
            matched_provider_counts_generated[key[0]] += 1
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
        "post_refresh": (
            {
                "site": str(Path(post_refresh_dir)),
                "generation": _site_generation(Path(post_refresh_dir)),
            }
            if post_refresh_dir is not None
            else None
        ),
        "summary": {
            "baseline_reports": len(baseline_reports),
            "candidate_reports": len(candidate_reports),
            "parse_errors": len(baseline_errors) + len(candidate_errors),
            "baseline_parse_errors": len(baseline_errors),
            "candidate_parse_errors": len(candidate_errors),
            "matched": matched,
            "matched_provider_counts": dict(sorted(matched_provider_counts.items())),
            "matched_generated": matched_generated,
            "matched_imported": matched_imported,
            "matched_provider_counts_generated": dict(
                sorted(matched_provider_counts_generated.items())
            ),
            "matched_provider_counts_imported": dict(
                sorted(matched_provider_counts_imported.items())
            ),
            "baseline_generated": sum(
                1 for r in baseline.values() if r.get("origin") != "imported"
            ),
            "baseline_imported": sum(1 for r in baseline.values() if r.get("origin") == "imported"),
            "candidate_generated": sum(
                1 for r in candidate.values() if r.get("origin") != "imported"
            ),
            "candidate_imported": sum(
                1 for r in candidate.values() if r.get("origin") == "imported"
            ),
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
        f"- Matched generated: {s.get('matched_generated', 0)} · imported: {s.get('matched_imported', 0)}",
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
    generated_matched = summary.get("matched_generated")
    generated_coverage = None
    if isinstance(generated_counts, dict):
        generated_coverage = False
        valid_generated = all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for value in generated_counts.values()
        )
        baseline_reports = summary.get("baseline_reports")
        candidate_reports = summary.get("candidate_reports")
        candidate_generated = summary.get("candidate_generated")
        if (
            valid_generated
            and isinstance(generated_matched, int)
            and not isinstance(generated_matched, bool)
            and generated_matched > 0
            and isinstance(baseline_reports, int)
            and not isinstance(baseline_reports, bool)
            and baseline_reports > 0
            and isinstance(candidate_reports, int)
            and not isinstance(candidate_reports, bool)
            and candidate_reports > 0
            and sum(generated_counts.values()) == generated_matched
            and generated_matched <= baseline_reports
            and generated_matched <= candidate_reports
            and isinstance(candidate_generated, int)
            and not isinstance(candidate_generated, bool)
            and generated_matched <= candidate_generated
        ):
            generated_coverage = all(
                generated_counts.get(provider, 0) > 0 for provider in REQUIRED_PROVIDERS
            )
    item(
        "refresh_coverage",
        "Freshly generated service assessments (not imported history) cover all three curated sources",
        generated_coverage,
        f"matched_provider_counts_generated={generated_counts} matched_generated={generated_matched}",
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
    has_template = "schema" in evidence or "gates" in evidence
    if require_template or has_template:
        if evidence.get("schema") != EVIDENCE_SCHEMA:
            errors.append("invalid evidence schema")
        if evidence.get("schema_version") != EVIDENCE_SCHEMA_VERSION:
            errors.append("unsupported evidence schema_version")

    now_epoch = _epoch(now) if now is not None else None
    if now_epoch is None:
        now_epoch = time.time()

    valid_until = evidence.get("valid_until")
    if require_template or valid_until is not None:
        until_epoch = _epoch(valid_until)
        if until_epoch is None:
            errors.append("evidence valid_until is missing or invalid")
        elif until_epoch <= now_epoch:
            errors.append("evidence is stale (valid_until has passed)")

    commits = evidence.get("commits")
    if not isinstance(commits, dict):
        errors.append("missing commits binding")
    else:
        for field in ("service", "cli"):
            if not isinstance(commits.get(field), str) or not commits[field].strip():
                errors.append(f"missing commits.{field}")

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

    resolutions = evidence.get("resolutions")
    if resolutions is not None:
        entries = list(resolutions.values()) if isinstance(resolutions, dict) else resolutions
        if not isinstance(entries, list):
            errors.append("resolutions must be a list or object")
        else:
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    errors.append(f"invalid resolution at index {index}")
                    continue
                if entry.get("status") != "resolved":
                    errors.append(f"unresolved resolution at index {index}")
                for field in ("owner", "resolution"):
                    if not isinstance(entry.get(field), str) or not entry[field].strip():
                        errors.append(f"resolution missing {field} at index {index}")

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
    parser.add_argument("--resolutions", type=Path)
    parser.add_argument("--operational", type=Path)
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args(argv)
    resolutions = json.loads(args.resolutions.read_bytes()) if args.resolutions else None
    operational = json.loads(args.operational.read_bytes()) if args.operational else None
    report = compare_generations(
        args.baseline,
        args.candidate,
        resolutions=resolutions,
        operational=operational,
        post_refresh_dir=args.post_refresh,
    )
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
