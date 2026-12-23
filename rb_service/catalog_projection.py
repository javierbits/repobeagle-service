"""Stage and atomically switch the public MySQL catalog projection.

Only verified, approved public derivatives are imported. Queue rows, leases,
raw report bytes and signer material never enter the public database.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import disclosure
from .providers import RepoRef
from .sources import HOSTS, identity, revision
from .sqlcompat import Connection, DBError, apply_migrations, connect_mysql

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations" / "mysql"
HISTORY_PAGE_SIZE = 50
PIPELINE_ENTRY_LIMIT = 200
MAX_TEXT = 255

PUBLIC_TOP_KEYS = {
    "schema",
    "schema_version",
    "provenance",
    "provider",
    "host",
    "repository",
    "observed",
    "action",
    "outcome",
    "risk",
    "verdict",
    "counts",
    "findings",
    "coverage",
    "spec",
    "weight",
    "limitations",
}
PUBLIC_REQUIRED_KEYS = {
    "schema",
    "schema_version",
    "provenance",
    "provider",
    "host",
    "repository",
    "observed",
    "action",
    "outcome",
    "risk",
    "counts",
    "findings",
    "coverage",
    "spec",
    "limitations",
}
PROVENANCE_KEYS = {
    "derivative_of_raw_digest",
    "disclosure_schema_version",
    "redacted",
    "source",
}
OBSERVED_KEYS = {"sha", "at"}
COVERAGE_KEYS = {
    "tool_states",
    "missing_tools",
    "missing_checks",
    "required_checks",
    "required_missing",
    "report_complete",
    "public_allow_eligible",
}
SPEC_KEYS = {"ruleset", "ruleset_version", "profile", "scanner_version", "schema_version"}
WEIGHT_PUBLIC_KEYS = disclosure.WEIGHT_METADATA_KEYS | {
    "format",
    "size",
    "bytes_inspected",
    "parsed_metadata",
    "shard_completeness",
    "loader_risk",
    "template_risk",
    "unsupported",
}

PIPELINE_TOP_KEYS = {
    "schema",
    "schema_version",
    "as_of",
    "counts",
    "in_progress",
    "queued",
    "recent",
}
PIPELINE_COUNT_KEYS = {
    "queued",
    "in_progress",
    "catalog_candidates",
    "deferred_candidates",
    "processed_candidates",
    "scans_completed",
    "public_repositories",
}
PIPELINE_ENTRY_KEYS = {
    "in_progress": {"repo", "sha", "claimed_at", "priority", "when"},
    "queued": {"repo", "sha", "enqueued_at", "priority", "when"},
    "recent": {"repo", "sha", "verdict", "outcome", "action", "complete", "scanned_at", "when"},
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ProjectionError(ValueError):
    """Projection failed closed; the active generation was not switched."""


def _iso(now: float | None = None) -> str:
    epoch = now if now is not None else datetime.now(UTC).timestamp()
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _digest_obj(value: Any) -> str:
    return _digest(_canonical(value))


def _sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise ProjectionError(f"{label} must be a 64-character lowercase SHA-256 digest")
    return value


def _expiry_epoch(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC).timestamp()
    except ValueError:
        return None


def _expiry_expired(value: Any, now_epoch: float) -> bool:
    if value is None:
        return False
    epoch = _expiry_epoch(value)
    return epoch is None or epoch <= now_epoch


def _normalize_expiry(value: Any) -> str | None:
    """Store expiry as UTC seconds so MySQL string comparison is safe."""
    if value is None:
        return None
    epoch = _expiry_epoch(value)
    if epoch is None:
        return "1970-01-01T00:00:00Z"
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_public_document(
    doc: Any,
    *,
    repo: str,
    host: str,
    provider: str,
    sha: str,
    action: str | None,
    outcome: str | None,
) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ProjectionError("public derivative must be a JSON object")
    extra = set(doc) - PUBLIC_TOP_KEYS
    if extra:
        raise ProjectionError(f"public derivative contains non-allowlisted fields: {sorted(extra)}")
    missing = PUBLIC_REQUIRED_KEYS - set(doc)
    if missing:
        raise ProjectionError(f"public derivative missing fields: {sorted(missing)}")
    if doc.get("schema") != disclosure.PUBLIC_SCHEMA or doc.get("schema_version") != 1:
        raise ProjectionError("unsupported public derivative schema")
    if doc.get("host") != host or doc.get("repository") != repo:
        raise ProjectionError("public derivative repository identity mismatch")
    if doc.get("provider") != provider or provider != HOSTS.get(host):
        raise ProjectionError("public derivative provider mismatch")
    observed = doc.get("observed")
    if (
        not isinstance(observed, dict)
        or set(observed) - OBSERVED_KEYS
        or observed.get("sha") != sha
    ):
        raise ProjectionError("public derivative revision mismatch")
    provenance = doc.get("provenance")
    if (
        not isinstance(provenance, dict)
        or set(provenance) - PROVENANCE_KEYS
        or provenance.get("redacted") is not True
    ):
        raise ProjectionError("public derivative provenance is invalid")
    coverage = doc.get("coverage")
    if not isinstance(coverage, dict) or set(coverage) - COVERAGE_KEYS:
        raise ProjectionError("public derivative coverage fields are not allowlisted")
    spec = doc.get("spec")
    if not isinstance(spec, dict) or set(spec) - SPEC_KEYS:
        raise ProjectionError("public derivative spec fields are not allowlisted")
    counts = doc.get("counts")
    if not isinstance(counts, dict):
        raise ProjectionError("public derivative counts must be an object")
    for key, value in counts.items():
        if (
            not isinstance(key, str)
            or not re.fullmatch(r"[a-z_]{1,32}", key)
            or isinstance(value, bool)
            or not isinstance(value, int)
        ):
            raise ProjectionError("public derivative counts are malformed")
    findings = doc.get("findings")
    if not isinstance(findings, list):
        raise ProjectionError("public derivative findings must be a list")
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) - set(disclosure.ALLOWED_FINDING_FIELDS):
            raise ProjectionError("public derivative finding fields are not allowlisted")
    weight = doc.get("weight")
    if weight is not None and (not isinstance(weight, dict) or set(weight) - WEIGHT_PUBLIC_KEYS):
        raise ProjectionError("public derivative weight fields are not allowlisted")
    limitations = doc.get("limitations")
    if not isinstance(limitations, list) or not all(isinstance(item, str) for item in limitations):
        raise ProjectionError("public derivative limitations are malformed")
    if doc.get("action") is not None and action is not None and doc["action"] != action:
        raise ProjectionError("public derivative action conflicts with evidence")
    if doc.get("outcome") is not None and outcome is not None and doc["outcome"] != outcome:
        raise ProjectionError("public derivative outcome conflicts with evidence")
    if disclosure.sensitive_field_scan(doc):
        raise ProjectionError("public derivative failed sensitive-field scan")
    cleaned = disclosure.sanitize_public_document(doc)
    # Canonical provider keys for GitHub/ModelScope contain "@host"; that is a
    # structural identifier, not an email address. Compare every other field.
    if isinstance(cleaned, dict):
        cleaned["repository"] = doc.get("repository")
    if disclosure.canonical(cleaned) != disclosure.canonical(doc):
        raise ProjectionError("public derivative is not canonical sanitized output")
    return doc


def _load_public_derivative(
    site_dir: Path,
    row: dict[str, Any],
    *,
    repo: str,
    host: str,
    provider: str,
) -> tuple[dict[str, Any], str, str, str]:
    path = row.get("path")
    if not isinstance(path, str) or not path.startswith("evidence/"):
        raise ProjectionError("public derivative path must start with evidence/")
    relative = Path(path)
    if relative.is_absolute() or ".." in relative.parts:
        raise ProjectionError("public derivative path escapes the site root")
    site_root = site_dir.resolve()
    target = (site_root / relative).resolve()
    if not target.is_relative_to(site_root) or not target.is_file() or target.is_symlink():
        raise ProjectionError(f"missing or unsafe public derivative: {path}")
    raw = target.read_bytes()
    public_digest = _sha(row.get("public_digest"), "public_digest")
    if _digest(raw) != public_digest:
        raise ProjectionError(f"public derivative digest mismatch: {path}")
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ProjectionError(f"public derivative is not valid JSON: {path}") from exc
    sha = revision(row["sha"])
    action = row.get("action")
    outcome = row.get("outcome")
    _validate_public_document(
        doc,
        repo=repo,
        host=host,
        provider=provider,
        sha=sha,
        action=action,
        outcome=outcome,
    )
    if not path.endswith(".json"):
        raise ProjectionError("public derivative path must end with .json")
    bundle_path = path[:-5] + ".sigstore.json"
    report_digest = _sha(row.get("report"), "report_digest")
    bundle_digest = _sha(row.get("bundle"), "bundle_digest")
    return doc, public_digest, bundle_path, report_digest + ":" + bundle_digest


def _source_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _load_source(publisher_db: Path, site_dir: Path) -> dict[str, Any]:
    if not publisher_db.is_file():
        raise ProjectionError("publisher database is missing")
    db = sqlite3.connect(publisher_db.resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"catalog", "evidence"} <= tables:
            raise ProjectionError("publisher database lacks catalog/evidence tables")
        catalog_cols = _source_columns(db, "catalog")
        evidence_cols = _source_columns(db, "evidence")
        required_catalog = {
            "repo",
            "head",
            "chosen",
            "unavailable",
            "withdrawn",
            "withdrawn_reason",
            "observed_at",
            "alias",
        }
        required_evidence = {
            "id",
            "repo",
            "sha",
            "report",
            "bundle",
            "path",
            "scanned",
            "risk",
            "action",
            "outcome",
            "complete",
            "missing",
            "expiry",
            "public_digest",
            "attempt_id",
            "quarantined",
        }
        if required_catalog - catalog_cols:
            raise ProjectionError("publisher catalog schema is missing required columns")
        if required_evidence - evidence_cols:
            raise ProjectionError("publisher evidence schema is missing required columns")
        catalog_rows = [dict(row) for row in db.execute("SELECT * FROM catalog ORDER BY repo")]
        evidence_rows = [dict(row) for row in db.execute("SELECT * FROM evidence ORDER BY id")]
    finally:
        db.close()

    evidence_by_repo: dict[str, list[dict[str, Any]]] = {}
    for row in evidence_rows:
        evidence_by_repo.setdefault(row["repo"], []).append(row)
    known_repos = {row["repo"] for row in catalog_rows}
    unknown = sorted(set(evidence_by_repo) - known_repos)
    if unknown:
        raise ProjectionError("evidence references a repository absent from catalog")

    skipped = {"non_public_evidence": 0, "quarantined": 0, "duplicates": 0}
    repos: list[dict[str, Any]] = []
    revisions: dict[tuple[str, str, str], dict[str, Any]] = {}
    assessments: dict[tuple[str, str, str, str, str, str, str], dict[str, Any]] = {}
    withdrawals: list[dict[str, Any]] = []
    now_epoch = datetime.now(UTC).timestamp()

    for cat in catalog_rows:
        repo = cat["repo"]
        try:
            ref = RepoRef.from_key(repo)
        except ValueError as exc:
            raise ProjectionError("catalog repository identity is invalid") from exc
        host, owner, name = ref.host, ref.owner, ref.name
        head = cat.get("head")
        if head is not None:
            head = revision(head)
        selected_id = cat.get("chosen")
        repo_evidence = evidence_by_repo.get(repo, [])
        selected_key: tuple[str, str, str, str, str, str, str] | None = None
        imported_for_repo: list[dict[str, Any]] = []
        has_other_revision = False
        for ev in repo_evidence:
            if ev.get("quarantined"):
                skipped["quarantined"] += 1
                if ev["sha"] != head:
                    has_other_revision = True
                continue
            if ev["sha"] != head:
                has_other_revision = True
            path = ev.get("path") or ""
            if not isinstance(path, str) or not path.startswith("evidence/"):
                skipped["non_public_evidence"] += 1
                continue
            doc, public_digest, bundle_path, _ = _load_public_derivative(
                site_dir, ev, repo=repo, host=host, provider=ref.provider
            )
            action = doc.get("action") or ev.get("action") or "unspecified"
            if not isinstance(action, str) or not action or len(action) > 64:
                raise ProjectionError("assessment action is invalid")
            outcome = doc.get("outcome") or ev.get("outcome")
            risk = doc.get("risk") or doc.get("verdict") or ev.get("risk")
            verdict = doc.get("verdict") or ev.get("risk")
            spec = doc.get("spec") or {}
            spec_digest = _digest_obj(spec)
            missing_raw = ev.get("missing")
            try:
                missing_list = json.loads(missing_raw) if isinstance(missing_raw, str) else []
            except ValueError as exc:
                raise ProjectionError("assessment missing coverage is malformed") from exc
            if not isinstance(missing_list, list) or not all(
                isinstance(item, str) for item in missing_list
            ):
                raise ProjectionError("assessment missing coverage is malformed")
            attempt_id = ev.get("attempt_id")
            if attempt_id is not None and (
                isinstance(attempt_id, bool) or not isinstance(attempt_id, int) or attempt_id < 0
            ):
                raise ProjectionError("assessment attempt id is invalid")
            report_digest = _sha(ev.get("report"), "report_digest")
            bundle_digest = _sha(ev.get("bundle"), "bundle_digest")
            key = (
                host,
                repo,
                ev["sha"],
                action,
                spec_digest,
                report_digest,
                bundle_digest,
            )
            assessment = {
                "generation": 0,
                "host": host,
                "repo_key": repo,
                "revision": ev["sha"],
                "action": action,
                "spec_digest": spec_digest,
                "report_digest": report_digest,
                "bundle_digest": bundle_digest,
                "public_digest": public_digest,
                "risk": risk if isinstance(risk, str) else None,
                "outcome": outcome if isinstance(outcome, str) else None,
                "verdict": verdict if isinstance(verdict, str) else None,
                "status": "verified_current",
                "scanned_at": ev.get("scanned"),
                "expiry": _normalize_expiry(ev.get("expiry")),
                "complete": 1 if ev.get("complete") else 0,
                "missing_json": json.dumps(missing_list, sort_keys=True, separators=(",", ":")),
                "evidence_path": path,
                "bundle_path": bundle_path,
                "attempt_id": attempt_id,
                "public_json": _canonical(doc).decode("utf-8"),
                "approved": 1,
                "selected": 1 if ev["id"] == selected_id else 0,
            }
            if key in assessments:
                existing = assessments[key]
                ignored = {"selected", "generation"}
                comparable = {k: v for k, v in existing.items() if k not in ignored}
                current = {k: v for k, v in assessment.items() if k not in ignored}
                if comparable != current:
                    raise ProjectionError("conflicting duplicate assessment for stable key")
                skipped["duplicates"] += 1
                if ev["id"] == selected_id:
                    existing["selected"] = 1
                if existing["selected"]:
                    selected_key = key
                continue
            assessments[key] = assessment
            imported_for_repo.append(assessment)
            if ev["id"] == selected_id:
                selected_key = key
            # Every observed or assessed revision gets a stable revision row.
        revision_values: set[str] = set()
        if head:
            revision_values.add(head)
        for ev in repo_evidence:
            try:
                revision_values.add(revision(ev["sha"]))
            except ValueError as exc:
                raise ProjectionError("evidence revision is invalid") from exc
        for sha in sorted(revision_values):
            revisions[(host, repo, sha)] = {
                "generation": 0,
                "host": host,
                "repo_key": repo,
                "revision": sha,
                "observed_at": cat.get("observed_at"),
                "available": 0 if (cat.get("unavailable") or cat.get("withdrawn")) else 1,
            }
        withdrawn = bool(cat.get("withdrawn"))
        unavailable = bool(cat.get("unavailable"))
        selected = assessments.get(selected_key) if selected_key is not None else None
        if withdrawn or unavailable:
            selected = None
        if withdrawn:
            withdrawals.append(
                {
                    "generation": 0,
                    "host": host,
                    "repo_key": repo,
                    "withdrawn_at": cat.get("observed_at") or _iso(now_epoch),
                    "reason": (str(cat.get("withdrawn_reason") or "withdrawn"))[:MAX_TEXT],
                }
            )
        if withdrawn:
            status, freshness, reason = "withdrawn", "withdrawn", cat.get("withdrawn_reason")
        elif unavailable:
            status, freshness, reason = "unavailable", "unavailable", "source_unavailable"
        elif not head:
            status, freshness, reason = "never_resolved", "never_resolved", "no_observed_head"
        elif selected is None or selected["revision"] != head:
            status, freshness = "pending", "pending"
            reason = "new_head_unassessed" if has_other_revision else "assessment_not_selected"
        elif _expiry_expired(selected["expiry"], now_epoch):
            status, freshness, reason = "stale", "stale", "assessment_expired"
        else:
            status, freshness, reason = "verified_current", "current", None
        slug_repo = "/".join(identity(repo))
        history_total = len(imported_for_repo)
        history_path = (
            f"v1/repos/{slug_repo}/history/index.json"
            if history_total > HISTORY_PAGE_SIZE
            else None
        )
        repo_row = {
            "generation": 0,
            "host": host,
            "repo_key": repo,
            "provider": ref.provider,
            "owner": owner,
            "name": name,
            "head_sha": head,
            "observed_at": cat.get("observed_at"),
            "visibility": "public",
            "availability": (
                "withdrawn" if withdrawn else "unavailable" if unavailable else "available"
            ),
            "status": status,
            "status_reason": (
                (reason if isinstance(reason, str) else str(reason))[:MAX_TEXT]
                if reason is not None
                else None
            ),
            "freshness": freshness,
            "withdrawn": 1 if withdrawn else 0,
            "withdrawn_reason": (
                str(cat.get("withdrawn_reason"))[:MAX_TEXT]
                if withdrawn and cat.get("withdrawn_reason") is not None
                else None
            ),
            "unavailable": 1 if unavailable else 0,
            "alias": cat.get("alias"),
            "history_total": history_total,
            "has_other_revision": 1 if has_other_revision else 0,
            "chosen_revision": selected["revision"] if selected else None,
            "chosen_action": selected["action"] if selected else None,
            "chosen_spec_digest": selected["spec_digest"] if selected else None,
            "chosen_report_digest": selected["report_digest"] if selected else None,
            "chosen_bundle_digest": selected["bundle_digest"] if selected else None,
            "chosen_public_digest": selected["public_digest"] if selected else None,
            "chosen_evidence_path": selected["evidence_path"] if selected else None,
            "chosen_bundle_path": selected["bundle_path"] if selected else None,
            "chosen_scanned_at": selected["scanned_at"] if selected else None,
            "chosen_expiry": selected["expiry"] if selected else None,
            "chosen_risk": selected["risk"] if selected else None,
            "chosen_outcome": selected["outcome"] if selected else None,
            "chosen_verdict": selected["verdict"] if selected else None,
            "chosen_complete": selected["complete"] if selected else 0,
            "chosen_missing_json": selected["missing_json"] if selected else None,
            "chosen_public_json": selected["public_json"] if selected else None,
            "page_path": f"repo/{slug_repo}.html",
            "latest_path": f"v1/repos/{slug_repo}/latest.json",
            "history_path": history_path,
            "updated_at": _iso(now_epoch),
        }
        repos.append(repo_row)

    pipeline = _load_pipeline(site_dir)
    return {
        "repos": repos,
        "revisions": list(revisions.values()),
        "assessments": list(assessments.values()),
        "withdrawals": withdrawals,
        "pipeline": pipeline,
        "skipped": skipped,
    }


def _load_pipeline(site_dir: Path) -> dict[str, Any]:
    path = site_dir / "v1" / "pipeline.json"
    empty = {
        "schema": "pipeline",
        "schema_version": 1,
        "as_of": None,
        "counts": {},
        "in_progress": [],
        "queued": [],
        "recent": [],
    }
    if not path.exists():
        return {"as_of": None, "digest": _digest_obj(empty), "doc": empty}
    if path.is_symlink() or not path.is_file():
        raise ProjectionError("pipeline snapshot is not a regular file")
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise ProjectionError("pipeline snapshot is invalid JSON") from exc
    if not isinstance(doc, dict):
        raise ProjectionError("pipeline snapshot must be an object")
    extra = set(doc) - PIPELINE_TOP_KEYS
    if extra:
        raise ProjectionError(f"pipeline snapshot has non-allowlisted fields: {sorted(extra)}")
    if doc.get("schema") != "pipeline" or doc.get("schema_version") != 1:
        raise ProjectionError("unsupported pipeline snapshot schema")
    counts_in = doc.get("counts")
    if not isinstance(counts_in, dict):
        raise ProjectionError("pipeline counts must be an object")
    counts: dict[str, int] = {}
    for key in PIPELINE_COUNT_KEYS:
        value = counts_in.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ProjectionError(f"pipeline count {key} is malformed")
        counts[key] = value
    clean: dict[str, Any] = {
        "schema": "pipeline",
        "schema_version": 1,
        "as_of": doc.get("as_of"),
        "counts": counts,
    }
    for section in ("in_progress", "queued", "recent"):
        entries = doc.get(section, [])
        if not isinstance(entries, list):
            raise ProjectionError(f"pipeline {section} must be a list")
        clean_entries = []
        for entry in entries[:PIPELINE_ENTRY_LIMIT]:
            if not isinstance(entry, dict):
                raise ProjectionError(f"pipeline {section} entry must be an object")
            allowed = PIPELINE_ENTRY_KEYS[section]
            repo = entry.get("repo")
            if not isinstance(repo, str):
                raise ProjectionError(f"pipeline {section} entry missing repo")
            try:
                RepoRef.from_key(repo)
            except ValueError as exc:
                raise ProjectionError(f"pipeline {section} repo is invalid") from exc
            item: dict[str, Any] = {}
            for key in sorted(allowed):
                if key not in entry:
                    continue
                value = entry[key]
                if key == "complete":
                    if isinstance(value, bool):
                        pass
                    elif isinstance(value, int) and value in (0, 1):
                        value = bool(value)
                    else:
                        raise ProjectionError("pipeline complete flag must be boolean or 0/1")
                elif key == "priority":
                    if isinstance(value, bool) or not isinstance(value, int):
                        raise ProjectionError("pipeline priority must be an integer")
                elif not isinstance(value, (str, int, bool)) and value is not None:
                    raise ProjectionError(f"pipeline field {key} is malformed")
                item[key] = value
            clean_entries.append(item)
        clean[section] = clean_entries
    return {"as_of": clean["as_of"], "digest": _digest_obj(clean), "doc": clean}


def _source_digest(source: dict[str, Any]) -> str:
    return _digest_obj(
        {
            "repos": [
                {
                    key: repo[key]
                    for key in (
                        "host",
                        "repo_key",
                        "head_sha",
                        "observed_at",
                        "withdrawn",
                        "withdrawn_reason",
                        "unavailable",
                        "alias",
                        "status",
                        "status_reason",
                    )
                }
                for repo in source["repos"]
            ],
            "revisions": source["revisions"],
            "assessments": [
                {
                    key: item[key]
                    for key in (
                        "host",
                        "repo_key",
                        "revision",
                        "action",
                        "spec_digest",
                        "report_digest",
                        "bundle_digest",
                        "public_digest",
                        "risk",
                        "outcome",
                        "verdict",
                        "scanned_at",
                        "expiry",
                        "complete",
                        "missing_json",
                        "evidence_path",
                        "bundle_path",
                        "attempt_id",
                        "public_json",
                    )
                }
                for item in source["assessments"]
            ],
            "withdrawals": source["withdrawals"],
            "pipeline": source["pipeline"]["digest"],
        }
    )


REPO_COLUMNS = (
    "generation",
    "host",
    "repo_key",
    "provider",
    "owner",
    "name",
    "head_sha",
    "observed_at",
    "visibility",
    "availability",
    "status",
    "status_reason",
    "freshness",
    "withdrawn",
    "withdrawn_reason",
    "unavailable",
    "alias",
    "history_total",
    "has_other_revision",
    "chosen_revision",
    "chosen_action",
    "chosen_spec_digest",
    "chosen_report_digest",
    "chosen_bundle_digest",
    "chosen_public_digest",
    "chosen_evidence_path",
    "chosen_bundle_path",
    "chosen_scanned_at",
    "chosen_expiry",
    "chosen_risk",
    "chosen_outcome",
    "chosen_verdict",
    "chosen_complete",
    "chosen_missing_json",
    "chosen_public_json",
    "page_path",
    "latest_path",
    "history_path",
    "updated_at",
)
REVISION_COLUMNS = ("generation", "host", "repo_key", "revision", "observed_at", "available")
ASSESSMENT_COLUMNS = (
    "generation",
    "host",
    "repo_key",
    "revision",
    "action",
    "spec_digest",
    "report_digest",
    "bundle_digest",
    "public_digest",
    "risk",
    "outcome",
    "verdict",
    "status",
    "scanned_at",
    "expiry",
    "complete",
    "missing_json",
    "evidence_path",
    "bundle_path",
    "attempt_id",
    "public_json",
    "approved",
    "selected",
)
WITHDRAWAL_COLUMNS = ("generation", "host", "repo_key", "withdrawn_at", "reason")


def _insert_rows(conn: Connection, generation: int, source: dict[str, Any]) -> None:
    def insert(table: str, columns: tuple[str, ...], rows: list[dict[str, Any]]) -> None:
        sql = (
            f"INSERT INTO {table}({','.join(columns)}) VALUES("
            + ",".join("%s" for _ in columns)
            + ")"
        )
        for row in rows:
            values = tuple(
                generation if column == "generation" else row.get(column) for column in columns
            )
            conn.execute(sql, values)

    insert("catalog_repositories", REPO_COLUMNS, source["repos"])
    insert("catalog_revisions", REVISION_COLUMNS, source["revisions"])
    insert("catalog_assessments", ASSESSMENT_COLUMNS, source["assessments"])
    insert("catalog_withdrawals", WITHDRAWAL_COLUMNS, source["withdrawals"])
    pipeline = source["pipeline"]
    conn.execute(
        "INSERT INTO catalog_pipeline(generation, as_of, digest, snapshot_json) "
        "VALUES(%s,%s,%s,%s)",
        (
            generation,
            pipeline["as_of"],
            pipeline["digest"],
            _canonical(pipeline["doc"]).decode("utf-8"),
        ),
    )


def _clear_generation(conn: Connection, generation: int) -> None:
    for table in (
        "catalog_repositories",
        "catalog_revisions",
        "catalog_assessments",
        "catalog_withdrawals",
        "catalog_pipeline",
    ):
        conn.execute(f"DELETE FROM {table} WHERE generation=%s", (generation,))


def _reconcile(conn: Connection, generation: int, source: dict[str, Any]) -> dict[str, int]:
    expected = {
        "repositories": len(source["repos"]),
        "revisions": len(source["revisions"]),
        "assessments": len(source["assessments"]),
        "withdrawals": len(source["withdrawals"]),
        "pipeline": 1,
    }
    actual: dict[str, int] = {}
    for table, key in (
        ("catalog_repositories", "repositories"),
        ("catalog_revisions", "revisions"),
        ("catalog_assessments", "assessments"),
        ("catalog_withdrawals", "withdrawals"),
        ("catalog_pipeline", "pipeline"),
    ):
        row = conn.execute(
            f"SELECT COUNT(*) AS n FROM {table} WHERE generation=%s", (generation,)
        ).fetchone()
        actual[key] = int(row["n"] if row else 0)
    if actual != expected:
        raise ProjectionError(f"reconciliation mismatch: expected {expected}, found {actual}")
    grouped = conn.execute(
        "SELECT host, repo_key, COUNT(*) AS n FROM catalog_assessments "
        "WHERE generation=%s GROUP BY host, repo_key",
        (generation,),
    ).fetchall()
    counts = {(row["host"], row["repo_key"]): int(row["n"]) for row in grouped}
    for repo in source["repos"]:
        if counts.get((repo["host"], repo["repo_key"]), 0) != int(repo["history_total"]):
            raise ProjectionError(f"history count mismatch for {repo['host']}/{repo['repo_key']}")
    return actual


def _get_state(conn: Connection) -> dict[str, Any] | None:
    return conn.execute(
        "SELECT active_generation, cache_epoch, updated_at FROM catalog_state WHERE id=1"
    ).fetchone()


def _existing_import(conn: Connection, snapshot_digest: str) -> dict[str, Any] | None:
    return conn.execute(
        "SELECT * FROM catalog_imports WHERE snapshot_digest=%s", (snapshot_digest,)
    ).fetchone()


GENERATION_TABLES = (
    "catalog_repositories",
    "catalog_revisions",
    "catalog_assessments",
    "catalog_withdrawals",
    "catalog_pipeline",
)


def _prune_generations(conn: Connection, *, keep: int = 5, max_delete: int = 25) -> list[int]:
    """Delete old retired generations in bounded per-generation transactions."""
    keep = max(1, int(keep))
    state = _get_state(conn)
    active = int(state["active_generation"]) if state else None
    rows = conn.execute(
        "SELECT generation,status FROM catalog_generations ORDER BY generation DESC"
    ).fetchall()
    keep_ids = {active} if active is not None else set()
    for row in rows:
        if len(keep_ids) >= keep:
            break
        if row["status"] in ("active", "retired"):
            keep_ids.add(int(row["generation"]))
    deleted: list[int] = []
    for row in rows:
        if len(deleted) >= max(0, int(max_delete)):
            break
        generation = int(row["generation"])
        if generation in keep_ids or row["status"] not in ("retired", "failed"):
            continue
        with conn.transaction():
            for table in GENERATION_TABLES:
                conn.execute(f"DELETE FROM {table} WHERE generation=%s", (generation,))
            conn.execute("DELETE FROM catalog_imports WHERE generation=%s", (generation,))
            conn.execute("DELETE FROM catalog_generations WHERE generation=%s", (generation,))
        deleted.append(generation)
    return deleted


def _activate(
    conn: Connection,
    generation: int,
    snapshot_digest: str,
    counts: dict[str, int],
    now_iso: str,
) -> dict[str, Any]:
    state = _get_state(conn)
    previous = int(state["active_generation"]) if state else None
    manifest_digest = _digest_obj(
        {"snapshot_digest": snapshot_digest, "generation": generation, "counts": counts}
    )
    counts_json = json.dumps(counts, sort_keys=True, separators=(",", ":"))
    if state is None:
        conn.execute(
            "INSERT INTO catalog_state(id, active_generation, cache_epoch, updated_at) "
            "VALUES(1,%s,1,%s)",
            (generation, now_iso),
        )
        cache_epoch = 1
    else:
        cache_epoch = int(state["cache_epoch"]) + 1
        conn.execute(
            "UPDATE catalog_state SET active_generation=%s, cache_epoch=%s, updated_at=%s "
            "WHERE id=1",
            (generation, cache_epoch, now_iso),
        )
    if previous is not None and previous != generation:
        conn.execute(
            "UPDATE catalog_generations SET status='retired' "
            "WHERE generation=%s AND status='active'",
            (previous,),
        )
    conn.execute(
        "UPDATE catalog_generations SET status='active', activated_at=%s, counts_json=%s, "
        "manifest_digest=%s WHERE generation=%s",
        (now_iso, counts_json, manifest_digest, generation),
    )
    conn.execute(
        "UPDATE catalog_imports SET status='complete', completed_at=%s, counts_json=%s, "
        "error_text=NULL WHERE snapshot_digest=%s",
        (now_iso, counts_json, snapshot_digest),
    )
    return {
        "generation": generation,
        "active_generation": generation,
        "previous_generation": previous,
        "cache_epoch": cache_epoch,
        "manifest_digest": manifest_digest,
    }


def project(
    publisher_db: str | Path,
    site_dir: str | Path,
    conn: Connection,
    *,
    now: float | None = None,
    snapshot_digest: str | None = None,
) -> dict[str, Any]:
    """Project verified public derivatives into a new staged generation."""
    publisher_db = Path(publisher_db)
    site_dir = Path(site_dir)
    now_iso = _iso(now)
    apply_migrations(conn, MIGRATIONS_DIR, now=now_iso)
    source = _load_source(publisher_db, site_dir)
    digest = snapshot_digest or _source_digest(source)
    if not isinstance(digest, str) or not HEX64.fullmatch(digest):
        raise ProjectionError("snapshot digest must be 64 lowercase hex characters")
    existing = _existing_import(conn, digest)
    if existing is not None and existing["status"] == "complete":
        state = _get_state(conn)
        counts = json.loads(existing["counts_json"] or "{}")
        pruned = _prune_generations(conn)
        return {
            "ok": True,
            "reused": True,
            "generation": int(existing["generation"]),
            "active_generation": int(state["active_generation"]) if state else None,
            "cache_epoch": int(state["cache_epoch"]) if state else None,
            "snapshot_digest": digest,
            "counts": counts,
            "pruned_generations": pruned,
            "skipped": source["skipped"],
        }
    if existing is not None and existing["status"] == "staging":
        generation = int(existing["generation"])
        with conn.transaction():
            _clear_generation(conn, generation)
            conn.execute(
                "UPDATE catalog_generations SET counts_json='{}', activated_at=NULL "
                "WHERE generation=%s",
                (generation,),
            )
    else:
        with conn.transaction():
            row = conn.execute(
                "SELECT COALESCE(MAX(generation),0)+1 AS next FROM catalog_generations"
            ).fetchone()
            generation = int(row["next"])
            conn.execute(
                "INSERT INTO catalog_generations(generation,status,snapshot_digest,"
                "source_snapshot_digest,created_at,counts_json) VALUES(%s,'staging',%s,%s,%s,'{}')",
                (generation, digest, digest, now_iso),
            )
            if existing is None:
                conn.execute(
                    "INSERT INTO catalog_imports(snapshot_digest,generation,status,started_at) "
                    "VALUES(%s,%s,'staging',%s)",
                    (digest, generation, now_iso),
                )
            else:
                conn.execute(
                    "UPDATE catalog_imports SET generation=%s, status='staging', started_at=%s, "
                    "completed_at=NULL, error_text=NULL WHERE snapshot_digest=%s",
                    (generation, now_iso, digest),
                )
    try:
        with conn.transaction():
            _insert_rows(conn, generation, source)
            counts = _reconcile(conn, generation, source)
        with conn.transaction():
            counts = _reconcile(conn, generation, source)
            activation = _activate(conn, generation, digest, counts, now_iso)
        pruned = _prune_generations(conn)
    except Exception as exc:
        try:
            conn.rollback()
        except Exception:
            pass
        message = f"{type(exc).__name__}: {exc}"[:MAX_TEXT]
        with conn.transaction():
            conn.execute(
                "UPDATE catalog_generations SET status='failed' WHERE generation=%s",
                (generation,),
            )
            conn.execute(
                "UPDATE catalog_imports SET status='failed', completed_at=%s, error_text=%s "
                "WHERE snapshot_digest=%s",
                (now_iso, message, digest),
            )
        if isinstance(exc, ProjectionError):
            raise
        raise ProjectionError(f"projection failed: {type(exc).__name__}") from exc
    return {
        "ok": True,
        "reused": False,
        "generation": generation,
        "active_generation": activation["active_generation"],
        "previous_generation": activation["previous_generation"],
        "cache_epoch": activation["cache_epoch"],
        "manifest_digest": activation["manifest_digest"],
        "snapshot_digest": digest,
        "counts": counts,
        "pruned_generations": pruned,
        "skipped": source["skipped"],
    }


def verify_snapshot(
    snapshot_dir: str | Path,
    *,
    require_signature: bool = False,
    key: str | None = None,
) -> dict[str, Any]:
    """Verify a sealed service backup snapshot before projecting from it."""
    root = Path(snapshot_dir).resolve()
    inventory_path = root / "inventory.json"
    if inventory_path.is_symlink() or not inventory_path.is_file():
        raise ProjectionError("snapshot inventory.json is missing")
    data = inventory_path.read_bytes()
    try:
        inventory = json.loads(data)
    except ValueError as exc:
        raise ProjectionError("snapshot inventory is invalid JSON") from exc
    if not isinstance(inventory, dict) or inventory.get("schema") != "service-backup":
        raise ProjectionError("unsupported snapshot inventory schema")
    if inventory.get("schema_version") != 1:
        raise ProjectionError("unsupported snapshot inventory version")
    if require_signature:
        secret = key if key is not None else os.environ.get("RB_BACKUP_SIGNING_KEY")
        if not secret:
            raise ProjectionError("signed snapshot requires RB_BACKUP_SIGNING_KEY")
        sig_path = root / "inventory.sig"
        if sig_path.is_symlink() or not sig_path.is_file():
            raise ProjectionError("signed snapshot requires inventory.sig")
        expected = hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig_path.read_text(encoding="utf-8").strip(), expected):
            raise ProjectionError("snapshot inventory signature mismatch")
    listed = inventory.get("files")
    if not isinstance(listed, list) or not listed:
        raise ProjectionError("snapshot inventory has no files")
    allowed_meta = {"inventory.json", "inventory.sig", "SHA256SUMS"}
    listed_paths: set[str] = set()
    for entry in listed:
        if not isinstance(entry, dict):
            raise ProjectionError("snapshot inventory entry is malformed")
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel:
            raise ProjectionError("snapshot inventory entry lacks a path")
        relative = Path(rel)
        if relative.is_absolute() or ".." in relative.parts or rel in listed_paths:
            raise ProjectionError(f"unsafe snapshot path: {rel}")
        listed_paths.add(rel)
        target = (root / relative).resolve()
        if not target.is_relative_to(root) or target.is_symlink() or not target.is_file():
            raise ProjectionError(f"missing or unsafe snapshot file: {rel}")
        raw = target.read_bytes()
        if entry.get("size") != len(raw) or entry.get("sha256") != _digest(raw):
            raise ProjectionError(f"snapshot file digest mismatch: {rel}")
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ProjectionError("snapshot contains a symlink")
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            if rel not in listed_paths and rel not in allowed_meta:
                raise ProjectionError(f"unlisted snapshot file: {rel}")
    return {
        "snapshot_dir": str(root),
        "inventory_digest": _digest(data),
        "files": len(listed),
        "signed": (root / "inventory.sig").is_file(),
    }


def rebuild_from_snapshot(
    snapshot_dir: str | Path,
    conn: Connection,
    *,
    require_signature: bool = True,
    key: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Rebuild the public database from a verified sealed snapshot."""
    verified = verify_snapshot(snapshot_dir, require_signature=require_signature, key=key)
    root = Path(snapshot_dir).resolve()
    publisher_db = root / "vault" / "publisher.sqlite3"
    site_dir = root / "site"
    if not publisher_db.is_file() or not site_dir.is_dir():
        raise ProjectionError("snapshot lacks vault/publisher.sqlite3 or site/")
    result = project(
        publisher_db,
        site_dir,
        conn,
        now=now,
        snapshot_digest=verified["inventory_digest"],
    )
    result["snapshot"] = verified
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publisher-db", type=Path)
    parser.add_argument("--site", type=Path)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--require-signature", action="store_true")
    parser.add_argument(
        "--mysql-dsn",
        default=os.environ.get("RB_ORACLE_MYSQL_DSN", ""),
        help="mysql://user:password@host:3306/catalog?ssl=required (or RB_ORACLE_MYSQL_DSN)",
    )
    args = parser.parse_args(argv)
    if not args.mysql_dsn:
        parser.error("--mysql-dsn or RB_ORACLE_MYSQL_DSN is required")
    if args.snapshot and (args.publisher_db or args.site):
        parser.error("use either --snapshot or --publisher-db/--site")
    if not args.snapshot and not (args.publisher_db and args.site):
        parser.error("provide --snapshot or both --publisher-db and --site")
    try:
        conn = connect_mysql(args.mysql_dsn)
        try:
            if args.snapshot:
                result = rebuild_from_snapshot(
                    args.snapshot, conn, require_signature=args.require_signature
                )
            else:
                result = project(args.publisher_db, args.site, conn)
        finally:
            conn.close()
    except (DBError, ProjectionError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
