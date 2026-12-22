"""Framework-independent read API logic for the public MySQL catalog.

Only the active public catalog generation is queried. Responses never read
files, raw report bytes, queue rows, leases or signer material.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any

HOSTS = {
    "huggingface.co": "huggingface",
    "github.com": "github",
    "modelscope.ai": "modelscope",
    "modelscope.cn": "modelscope",
}
PROVIDERS = {"huggingface", "github", "modelscope"}
STATUSES = {
    "verified_current",
    "pending",
    "stale",
    "never_resolved",
    "unavailable",
    "withdrawn",
}
COVERAGE_VALUES = {"complete", "partial"}
SORTS = {"repo", "-repo", "observed", "-observed"}
PRIVATE_PREFIXES = (
    "/control",
    "/internal",
    "/admin",
    "/private",
    "/pilot",
    "/vault",
    "/raw",
    "/reports",
    "/queue",
    "/leases",
    "/lease",
    "/signer",
    "/sign",
    "/debug",
    "/metrics",
)

DEFAULT_SEARCH_LIMIT = 40
MAX_SEARCH_LIMIT = 100
DEFAULT_INDEX_LIMIT = 100
MAX_INDEX_LIMIT = 500
DEFAULT_HISTORY_LIMIT = 50
MAX_HISTORY_LIMIT = 100
DEFAULT_PIPELINE_LIMIT = 50
MAX_PIPELINE_LIMIT = 100
MAX_QUERY_LENGTH = 128
MAX_OFFSET = 10000
MAX_PAGE = 1000
MAX_QUERY_STRING = 2048
MAX_QUERY_PARAMS = 32
UI_VERSION = "9"

OWNER_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")
REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_.@/-]{1,128}$")
FILTER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
RISK_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

STATUS_EXPR = (
    "(CASE "
    "WHEN r.withdrawn = 1 THEN 'withdrawn' "
    "WHEN r.unavailable = 1 THEN 'unavailable' "
    "WHEN r.head_sha IS NULL THEN 'never_resolved' "
    "WHEN r.chosen_revision IS NULL OR r.chosen_revision <> r.head_sha THEN 'pending' "
    "WHEN r.chosen_expiry IS NOT NULL AND r.chosen_expiry <> '' "
    "AND r.chosen_expiry <= %s THEN 'stale' "
    "ELSE 'verified_current' END)"
)

SEARCH_PARAMS = {
    "q",
    "provider",
    "host",
    "risk",
    "status",
    "outcome",
    "coverage",
    "sort",
    "limit",
    "offset",
}
INDEX_PARAMS = SEARCH_PARAMS - {"q"}
HISTORY_PARAMS = {"page", "limit"}
PIPELINE_PARAMS = {"limit"}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status = status
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass
class Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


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


def _iso(now_epoch: float) -> str:
    return datetime.fromtimestamp(now_epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _like_escape(value: str) -> str:
    return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def is_private_path(path: str) -> bool:
    lower = path.lower()
    for prefix in PRIVATE_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "/"):
            return True
        if lower == "/v1" + prefix or lower.startswith("/v1" + prefix + "/"):
            return True
    return False


def error_response(status: int, code: str, message: str) -> Response:
    body = _canonical({"error": code, "message": message})
    return Response(
        status,
        {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
        body,
    )


def _status_for(row: dict[str, Any], now_epoch: float) -> tuple[str, str, str | None]:
    withdrawn = bool(row["withdrawn"])
    unavailable = bool(row["unavailable"])
    head = row["head_sha"]
    chosen_revision = row["chosen_revision"]
    if withdrawn:
        return "withdrawn", "withdrawn", row["withdrawn_reason"]
    if unavailable:
        return "unavailable", "unavailable", "source_unavailable"
    if not head:
        return "never_resolved", "never_resolved", "no_observed_head"
    if not chosen_revision or chosen_revision != head:
        reason = "new_head_unassessed" if row["has_other_revision"] else "assessment_not_selected"
        return "pending", "pending", reason
    if _expiry_expired(row["chosen_expiry"], now_epoch):
        return "stale", "stale", "assessment_expired"
    return "verified_current", "current", None


def _coverage(row: dict[str, Any]) -> dict[str, Any]:
    try:
        missing = json.loads(row["chosen_missing_json"] or "[]")
    except (TypeError, ValueError):
        missing = []
    if not isinstance(missing, list):
        missing = []
    missing = [item for item in missing if isinstance(item, str)]
    missing_tools = [item.removeprefix("tool: ") for item in missing if item.startswith("tool: ")]
    missing_checks = [item for item in missing if not item.startswith("tool: ")]
    complete = bool(row["chosen_complete"])
    return {
        "report_complete": complete,
        "missing_tools": missing_tools,
        "missing_checks": missing_checks,
        "public_allow_eligible": complete and not missing,
    }


def _evidence(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "report_digest": row["chosen_report_digest"],
        "bundle_digest": row["chosen_bundle_digest"],
        "public_digest": row["chosen_public_digest"],
        "path": row["chosen_evidence_path"],
        "bundle_path": row["chosen_bundle_path"],
    }


def _assessment(row: dict[str, Any], status: str) -> dict[str, Any]:
    return {
        "action": row["chosen_action"],
        "outcome": row["chosen_outcome"],
        "risk": row["chosen_risk"],
        "status": status,
        "scanned_at": row["chosen_scanned_at"],
        "expiry": row["chosen_expiry"],
        "coverage": _coverage(row),
        "evidence": _evidence(row),
    }


def _item(
    row: dict[str, Any],
    now_epoch: float,
    historical: dict[str, Any] | None = None,
) -> dict[str, Any]:
    status, freshness, reason = _status_for(row, now_epoch)
    availability = (
        "withdrawn" if row["withdrawn"] else "unavailable" if row["unavailable"] else "available"
    )
    item = {
        "repo": row["repo_key"],
        "page": row["page_path"],
        "provider": row["provider"],
        "host": row["host"],
        "head": row["head_sha"],
        "status": status,
        "freshness": freshness,
        "availability": availability,
        "observed_at": row["observed_at"],
        "status_reason": reason,
    }
    if status == "verified_current":
        item.update(
            risk=row["chosen_risk"],
            outcome=row["chosen_outcome"],
            action=row["chosen_action"],
            complete=bool(row["chosen_complete"]),
        )
    if historical is not None and not row["withdrawn"] and not row["unavailable"]:
        item["historical"] = historical
    return item


class CatalogReader:
    def __init__(self, conn: Any, *, now: float | None = None):
        self.conn = conn
        self.now_epoch = float(now) if now is not None else time.time()
        self.now_iso = _iso(self.now_epoch)
        self._state: dict[str, Any] | None = None
        self._generation: int | None = None

    def state(self) -> dict[str, Any]:
        if self._state is None:
            row = self.conn.execute(
                "SELECT active_generation, cache_epoch, updated_at FROM catalog_state WHERE id=1"
            ).fetchone()
            if row is None:
                raise ApiError(503, "not_ready", "catalog has no active generation")
            generation = self.conn.execute(
                "SELECT status FROM catalog_generations WHERE generation=%s",
                (row["active_generation"],),
            ).fetchone()
            if generation is None or generation["status"] != "active":
                raise ApiError(503, "not_ready", "catalog has no active generation")
            self._state = row
        return self._state

    def generation(self) -> int:
        if self._generation is None:
            self._generation = int(self.state()["active_generation"])
        return self._generation

    def _repo_key(self, host: str, owner: str, name: str) -> str:
        host = host.casefold()
        if host not in HOSTS or not OWNER_RE.fullmatch(owner) or not OWNER_RE.fullmatch(name):
            raise ApiError(404, "not_found", "repository not found")
        if host == "huggingface.co":
            return f"{owner}/{name}"
        return f"{owner}@{host}/{name}"

    def _historical_for_rows(
        self, rows: list[dict[str, Any]]
    ) -> dict[tuple[str, str], dict[str, Any]]:
        keys = sorted({(row["host"], row["repo_key"]) for row in rows})
        if not keys:
            return {}
        clauses = " OR ".join("(host=%s AND repo_key=%s)" for _ in keys)
        params: list[Any] = [self.generation()]
        for host, repo_key in keys:
            params.extend((host, repo_key))
        assessments = self.conn.execute(
            "SELECT * FROM catalog_assessments WHERE generation=%s AND "
            f"({clauses}) ORDER BY scanned_at DESC, revision ASC, action ASC, "
            "spec_digest ASC, report_digest ASC",
            tuple(params),
        ).fetchall()
        result: dict[tuple[str, str], dict[str, Any]] = {}
        for item in assessments:
            key = (item["host"], item["repo_key"])
            if key in result:
                continue
            result[key] = {
                "sha": item["revision"],
                "revision": item["revision"],
                "risk": item["risk"],
                "outcome": item["outcome"],
                "action": item["action"],
                "scanned": item["scanned_at"],
                "scanned_at": item["scanned_at"],
                "complete": bool(item["complete"]),
                "path": item["evidence_path"],
                "status": "historical",
            }
        return result

    def _repo_row(self, host: str, owner: str, name: str) -> dict[str, Any]:
        repo_key = self._repo_key(host, owner, name)
        row = self.conn.execute(
            "SELECT * FROM catalog_repositories WHERE generation=%s AND host=%s AND repo_key=%s",
            (self.generation(), host.casefold(), repo_key),
        ).fetchone()
        if row is None:
            raise ApiError(404, "not_found", "repository not found")
        return row

    def repo_view(self, host: str, owner: str, name: str) -> dict[str, Any]:
        row = self._repo_row(host, owner, name)
        status, freshness, reason = _status_for(row, self.now_epoch)
        selected = bool(row["chosen_revision"])
        assessments = [_assessment(row, status)] if status == "verified_current" else []
        coverage = assessments[0]["coverage"] if assessments else None
        slug_repo = "/".join((row["host"], row["owner"], row["name"]))
        history_path = row["history_path"]
        historical = self._historical_for_rows([row]).get((row["host"], row["repo_key"]))
        view = {
            "schema": "repo-view",
            "schema_version": 1,
            "provider": row["provider"],
            "host": row["host"],
            "repository": row["repo_key"],
            "visibility": row["visibility"],
            "availability": row["availability"],
            "observed": {"sha": row["head_sha"], "at": row["observed_at"]},
            "freshness": freshness,
            "expiry": row["chosen_expiry"] if selected else None,
            "status": status,
            "status_reason": reason,
            "assessments": assessments,
            "coverage": coverage,
            "execution": {
                "status": "completed" if selected else "none",
                "scanner_version": None,
                "ruleset": None,
                "profile": None,
            },
            "history": {
                "latest_sha": row["head_sha"],
                "page": history_path,
                "total": int(row["history_total"]),
                "page_size": 50,
            },
            "links": {
                "page": row["page_path"],
                "latest": row["latest_path"],
                "history": history_path,
                "commit": f"v1/repos/{slug_repo}/commits/{{sha}}",
            },
        }
        if historical is not None and not row["withdrawn"] and not row["unavailable"]:
            view["historical"] = historical
        return view

    def repo_commit(self, host: str, owner: str, name: str, sha: str) -> dict[str, Any]:
        if not REVISION_RE.fullmatch(sha):
            raise ApiError(400, "invalid_revision", "revision must be 40 or 64 lowercase hex")
        row = self._repo_row(host, owner, name)
        generation = self.generation()
        revision_row = self.conn.execute(
            "SELECT * FROM catalog_revisions WHERE generation=%s AND host=%s AND repo_key=%s "
            "AND revision=%s",
            (generation, row["host"], row["repo_key"], sha),
        ).fetchone()
        assessments_rows = self.conn.execute(
            "SELECT * FROM catalog_assessments WHERE generation=%s AND host=%s AND repo_key=%s "
            "AND revision=%s ORDER BY scanned_at DESC, action ASC, spec_digest ASC, "
            "report_digest ASC",
            (generation, row["host"], row["repo_key"], sha),
        ).fetchall()
        if revision_row is None and not assessments_rows:
            raise ApiError(404, "not_found", "revision not found")
        status, freshness, reason = _status_for(row, self.now_epoch)
        if status not in ("withdrawn", "unavailable", "stale"):
            assessments_rows = [
                item
                for item in assessments_rows
                if not _expiry_expired(item["expiry"], self.now_epoch)
            ]
        else:
            assessments_rows = []
        assessments = []
        for item in assessments_rows:
            current = bool(
                status == "verified_current"
                and row["chosen_revision"] == item["revision"]
                and row["chosen_action"] == item["action"]
                and row["chosen_spec_digest"] == item["spec_digest"]
                and row["chosen_report_digest"] == item["report_digest"]
            )
            public: dict[str, Any] = {}
            try:
                parsed = json.loads(item["public_json"])
                if isinstance(parsed, dict):
                    public = parsed
            except (TypeError, ValueError):
                public = {}
            coverage = public.get("coverage")
            if not isinstance(coverage, dict):
                coverage = _coverage(
                    {
                        "chosen_missing_json": item["missing_json"],
                        "chosen_complete": item["complete"],
                    }
                )
            assessments.append(
                {
                    "action": item["action"],
                    "outcome": item["outcome"],
                    "risk": item["risk"],
                    "verdict": item["verdict"],
                    "status": "verified_current" if current else "historical",
                    "current": current,
                    "historical": not current,
                    "scanned_at": item["scanned_at"],
                    "expiry": item["expiry"],
                    "spec_digest": item["spec_digest"],
                    "coverage": coverage,
                    "spec": public.get("spec") if isinstance(public.get("spec"), dict) else {},
                    "findings": public.get("findings")
                    if isinstance(public.get("findings"), list)
                    else [],
                    "counts": public.get("counts")
                    if isinstance(public.get("counts"), dict)
                    else {},
                    "limitations": public.get("limitations")
                    if isinstance(public.get("limitations"), list)
                    else [],
                    "weight": public.get("weight")
                    if isinstance(public.get("weight"), dict)
                    else {},
                    "evidence": {
                        "report_digest": item["report_digest"],
                        "bundle_digest": item["bundle_digest"],
                        "public_digest": item["public_digest"],
                        "path": item["evidence_path"],
                        "bundle_path": item["bundle_path"],
                    },
                }
            )
        return {
            "schema": "repo-commit",
            "schema_version": 1,
            "provider": row["provider"],
            "host": row["host"],
            "repository": row["repo_key"],
            "revision": sha,
            "is_head": bool(row["head_sha"] and sha == row["head_sha"]),
            "observed": {"sha": row["head_sha"], "at": row["observed_at"]},
            "availability": row["availability"],
            "freshness": freshness,
            "status": status,
            "status_reason": reason,
            "assessments": assessments,
            "history_total": int(row["history_total"]),
            "links": {
                "latest": row["latest_path"],
                "history": row["history_path"],
            },
        }

    def history(self, host: str, owner: str, name: str, *, page: int, limit: int) -> dict[str, Any]:
        row = self._repo_row(host, owner, name)
        offset = (page - 1) * limit
        if offset > MAX_OFFSET:
            raise ApiError(400, "invalid_page", f"page offset must be <= {MAX_OFFSET}")
        generation = self.generation()
        total_row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM catalog_assessments WHERE generation=%s AND host=%s "
            "AND repo_key=%s",
            (generation, row["host"], row["repo_key"]),
        ).fetchone()
        total = int(total_row["n"])
        rows = self.conn.execute(
            "SELECT * FROM catalog_assessments WHERE generation=%s AND host=%s AND repo_key=%s "
            "ORDER BY scanned_at DESC, revision ASC, action ASC, spec_digest ASC, "
            "report_digest ASC LIMIT %s OFFSET %s",
            (generation, row["host"], row["repo_key"], limit + 1, offset),
        ).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        status, freshness, reason = _status_for(row, self.now_epoch)
        entries = []
        for item in rows:
            try:
                missing = json.loads(item["missing_json"] or "[]")
            except (TypeError, ValueError):
                missing = []
            if not isinstance(missing, list):
                missing = []
            selected = bool(
                row["chosen_revision"] == item["revision"]
                and row["chosen_action"] == item["action"]
                and row["chosen_spec_digest"] == item["spec_digest"]
                and row["chosen_report_digest"] == item["report_digest"]
            )
            current = bool(status == "verified_current" and selected)
            if current:
                entry_status = "verified_current"
            elif selected and _expiry_expired(item["expiry"], self.now_epoch):
                entry_status = "stale"
            else:
                entry_status = "historical"
            entries.append(
                {
                    "sha": item["revision"],
                    "revision": item["revision"],
                    "action": item["action"],
                    "spec_digest": item["spec_digest"],
                    "report_digest": item["report_digest"],
                    "bundle_digest": item["bundle_digest"],
                    "public_digest": item["public_digest"],
                    "risk": item["risk"],
                    "outcome": item["outcome"],
                    "verdict": item["verdict"],
                    "status": entry_status,
                    "current": current,
                    "historical": not current,
                    "scanned_at": item["scanned_at"],
                    "scanned": item["scanned_at"],
                    "expiry": item["expiry"],
                    "complete": bool(item["complete"]),
                    "missing": missing,
                    "path": item["evidence_path"],
                    "evidence_path": item["evidence_path"],
                    "bundle_path": item["bundle_path"],
                    "attempt_id": item["attempt_id"],
                }
            )
        next_page = page + 1 if has_more else None
        return {
            "schema": "repo-history",
            "schema_version": 1,
            "provider": row["provider"],
            "host": row["host"],
            "repository": row["repo_key"],
            "latest_sha": row["head_sha"],
            "availability": row["availability"],
            "status": status,
            "freshness": freshness,
            "status_reason": reason,
            "page_size": limit,
            "total": total,
            "page": page,
            "pages": [
                {
                    "page": page,
                    "count": len(entries),
                    "entries": entries,
                }
            ]
            if entries
            else [],
            "has_more": has_more,
            "next_page": next_page,
            "as_of": self.state()["updated_at"],
        }

    def _query_rows(
        self,
        *,
        q: str | None = None,
        provider: str | None = None,
        host: str | None = None,
        risk: str | None = None,
        status: str | None = None,
        outcome: str | None = None,
        coverage: str | None = None,
        sort: str = "repo",
        limit: int = DEFAULT_SEARCH_LIMIT,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], bool, int]:
        generation = self.generation()
        where = ["r.generation=%s"]
        params: list[Any] = [generation]
        if q:
            where.append("LOWER(r.repo_key) LIKE %s ESCAPE '!'")
            params.append(_like_escape(q.lower()) + "%")
        if provider:
            where.append("r.provider=%s")
            params.append(provider)
        if host:
            where.append("r.host=%s")
            params.append(host)
        if risk:
            where.append("r.chosen_risk=%s")
            params.append(risk)
        if outcome:
            where.append("r.chosen_outcome=%s")
            params.append(outcome)
        if status:
            where.append(f"{STATUS_EXPR} = %s")
            params.extend([self.now_iso, status])
        if coverage == "complete":
            where.append(f"{STATUS_EXPR} = 'verified_current' AND r.chosen_complete = 1")
            params.append(self.now_iso)
        elif coverage == "partial":
            where.append(f"{STATUS_EXPR} = 'verified_current' AND r.chosen_complete = 0")
            params.append(self.now_iso)
        order = {
            "repo": "r.repo_key ASC, r.host ASC",
            "-repo": "r.repo_key DESC, r.host DESC",
            "observed": "(CASE WHEN r.observed_at IS NULL THEN 1 ELSE 0 END) ASC, "
            "r.observed_at DESC, r.repo_key ASC",
            "-observed": "(CASE WHEN r.observed_at IS NULL THEN 1 ELSE 0 END) ASC, "
            "r.observed_at ASC, r.repo_key ASC",
        }[sort]
        sql = (
            "SELECT r.* FROM catalog_repositories r WHERE "
            + " AND ".join(where)
            + f" ORDER BY {order} LIMIT %s OFFSET %s"
        )
        params.extend([limit + 1, offset])
        rows = self.conn.execute(sql, tuple(params)).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        return rows, has_more, offset + len(rows)

    def search(
        self,
        *,
        q: str | None,
        provider: str | None,
        host: str | None,
        risk: str | None,
        status: str | None,
        outcome: str | None,
        coverage: str | None,
        sort: str,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        rows, has_more, next_offset = self._query_rows(
            q=q,
            provider=provider,
            host=host,
            risk=risk,
            status=status,
            outcome=outcome,
            coverage=coverage,
            sort=sort,
            limit=limit,
            offset=offset,
        )
        historical = self._historical_for_rows(rows)
        return {
            "schema": "search-results",
            "schema_version": 1,
            "as_of": self.state()["updated_at"],
            "query": {
                "q": q,
                "provider": provider,
                "host": host,
                "risk": risk,
                "status": status,
                "outcome": outcome,
                "coverage": coverage,
                "sort": sort,
            },
            "limit": limit,
            "offset": offset,
            "count": len(rows),
            "has_more": has_more,
            "next_offset": next_offset if has_more else None,
            "items": [
                _item(
                    row,
                    self.now_epoch,
                    historical.get((row["host"], row["repo_key"])),
                )
                for row in rows
            ],
        }

    def index(
        self,
        *,
        provider: str | None,
        host: str | None,
        risk: str | None,
        status: str | None,
        outcome: str | None,
        coverage: str | None,
        sort: str,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        rows, has_more, next_offset = self._query_rows(
            provider=provider,
            host=host,
            risk=risk,
            status=status,
            outcome=outcome,
            coverage=coverage,
            sort=sort,
            limit=limit,
            offset=offset,
        )
        historical = self._historical_for_rows(rows)
        return {
            "schema": "catalog-index",
            "schema_version": 1,
            "as_of": self.state()["updated_at"],
            "limit": limit,
            "offset": offset,
            "count": len(rows),
            "has_more": has_more,
            "next_offset": next_offset if has_more else None,
            "items": [
                _item(
                    row,
                    self.now_epoch,
                    historical.get((row["host"], row["repo_key"])),
                )
                for row in rows
            ],
        }

    def _counts(self) -> dict[str, Any]:
        generation = self.generation()
        status_rows = self.conn.execute(
            f"SELECT {STATUS_EXPR} AS s, COUNT(*) AS n FROM catalog_repositories r "
            "WHERE r.generation=%s GROUP BY s",
            (self.now_iso, generation),
        ).fetchall()
        status_counts = {row["s"]: int(row["n"]) for row in status_rows}
        counts: dict[str, Any] = {
            "repos": sum(status_counts.values()),
            "verified_current": status_counts.get("verified_current", 0),
            "pending": status_counts.get("pending", 0) + status_counts.get("stale", 0),
            "never_resolved": status_counts.get("never_resolved", 0),
            "unavailable": status_counts.get("unavailable", 0),
            "withdrawn": status_counts.get("withdrawn", 0),
            "partial": 0,
            "providers": {},
            "risks": {},
            "outcomes": {},
        }
        partial = self.conn.execute(
            f"SELECT COUNT(*) AS n FROM catalog_repositories r WHERE r.generation=%s "
            f"AND {STATUS_EXPR} = 'verified_current' AND r.chosen_complete = 0",
            (generation, self.now_iso),
        ).fetchone()
        counts["partial"] = int(partial["n"])
        providers = self.conn.execute(
            "SELECT provider, COUNT(*) AS n FROM catalog_repositories r WHERE r.generation=%s "
            "GROUP BY provider",
            (generation,),
        ).fetchall()
        counts["providers"] = {row["provider"]: int(row["n"]) for row in providers if row["n"]}
        risk_rows = self.conn.execute(
            f"SELECT r.chosen_risk AS risk, COUNT(*) AS n FROM catalog_repositories r "
            f"WHERE r.generation=%s AND {STATUS_EXPR} = 'verified_current' "
            "GROUP BY r.chosen_risk",
            (generation, self.now_iso),
        ).fetchall()
        risks: dict[str, int] = {}
        for row in risk_rows:
            key = row["risk"] or "unknown"
            risks[key] = risks.get(key, 0) + int(row["n"])
        counts["risks"] = {key: risks[key] for key in sorted(risks) if risks[key]}
        outcome_rows = self.conn.execute(
            f"SELECT r.chosen_outcome AS outcome, COUNT(*) AS n FROM catalog_repositories r "
            f"WHERE r.generation=%s AND {STATUS_EXPR} = 'verified_current' "
            "GROUP BY r.chosen_outcome",
            (generation, self.now_iso),
        ).fetchall()
        outcomes: dict[str, int] = {}
        for row in outcome_rows:
            key = row["outcome"] or "advisory"
            outcomes[key] = outcomes.get(key, 0) + int(row["n"])
        counts["outcomes"] = {key: outcomes[key] for key in sorted(outcomes) if outcomes[key]}
        return counts

    def manifest(self) -> dict[str, Any]:
        generation = self.generation()
        state = self.state()
        as_of_row = self.conn.execute(
            "SELECT MAX(v) AS v FROM ("
            "SELECT MAX(observed_at) AS v FROM catalog_repositories WHERE generation=%s "
            "UNION ALL SELECT MAX(chosen_scanned_at) AS v FROM catalog_repositories "
            "WHERE generation=%s) AS t",
            (generation, generation),
        ).fetchone()
        as_of = (as_of_row and as_of_row["v"]) or state["updated_at"]
        return {
            "schema": "catalog-manifest",
            "schema_version": 1,
            "ui_version": UI_VERSION,
            "as_of": as_of,
            "routes": {
                "latest": "v1/repos/{host}/{owner}/{name}/latest.json",
                "history": "v1/repos/{host}/{owner}/{name}/history/index.json",
                "commit": "v1/repos/{host}/{owner}/{name}/commits/{sha}",
                "search": "v1/search",
                "index": "v1/index.json",
                "pipeline": "v1/pipeline.json",
            },
            "search": "v1/search",
            "counts": self._counts(),
            "freshness": {
                "as_of": as_of,
                "expires_at": None,
                "signed_manifest": None,
            },
            "legacy_manifest": None,
        }

    def pipeline(self, *, limit: int) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT as_of, snapshot_json FROM catalog_pipeline WHERE generation=%s",
            (self.generation(),),
        ).fetchone()
        if row is None:
            return {
                "schema": "pipeline",
                "schema_version": 1,
                "as_of": None,
                "counts": {},
                "in_progress": [],
                "queued": [],
                "recent": [],
                "truncated": False,
            }
        try:
            doc = json.loads(row["snapshot_json"])
        except (TypeError, ValueError) as exc:
            raise ApiError(503, "not_ready", "pipeline snapshot is unavailable") from exc
        if not isinstance(doc, dict):
            raise ApiError(503, "not_ready", "pipeline snapshot is unavailable")
        result = {
            "schema": doc.get("schema", "pipeline"),
            "schema_version": doc.get("schema_version", 1),
            "as_of": row["as_of"],
            "counts": doc.get("counts") if isinstance(doc.get("counts"), dict) else {},
            "in_progress": [],
            "queued": [],
            "recent": [],
        }
        truncated = False
        for section in ("in_progress", "queued", "recent"):
            entries = doc.get(section)
            if not isinstance(entries, list):
                entries = []
            if len(entries) > limit:
                truncated = True
            result[section] = entries[:limit]
        result["truncated"] = truncated
        return result

    def ready(self) -> tuple[int, dict[str, Any]]:
        try:
            self.conn.execute("SELECT 1").fetchone()
            state = self.state()
        except Exception:
            return 503, {"ok": False, "ready": False, "error": "not_ready"}
        return 200, {
            "ok": True,
            "ready": True,
            "generation": int(state["active_generation"]),
            "cache_epoch": int(state["cache_epoch"]),
        }


def _parse_query(query_string: str, allowed: set[str]) -> dict[str, str]:
    if len(query_string) > MAX_QUERY_STRING:
        raise ApiError(400, "query_too_long", "query string is too long")
    try:
        parsed = urllib.parse.parse_qs(query_string, keep_blank_values=True, strict_parsing=False)
    except ValueError as exc:
        raise ApiError(400, "invalid_query", "query string is malformed") from exc
    if len(parsed) > MAX_QUERY_PARAMS:
        raise ApiError(400, "too_many_parameters", "too many query parameters")
    out: dict[str, str] = {}
    for key, values in parsed.items():
        if key not in allowed:
            raise ApiError(400, "unknown_parameter", f"unknown query parameter: {key}")
        if len(values) != 1:
            raise ApiError(400, "duplicate_parameter", f"duplicate query parameter: {key}")
        out[key] = values[0]
    return out


def _int_param(
    params: dict[str, str], name: str, default: int, *, minimum: int, maximum: int
) -> int:
    if name not in params:
        return default
    value = params[name]
    if not re.fullmatch(r"[0-9]+", value):
        raise ApiError(400, "invalid_parameter", f"{name} must be an integer")
    number = int(value)
    if number < minimum or number > maximum:
        raise ApiError(
            400,
            "invalid_parameter",
            f"{name} must be between {minimum} and {maximum}",
        )
    return number


def _optional_token(params: dict[str, str], name: str, *, max_length: int = 128) -> str | None:
    if name not in params:
        return None
    value = params[name]
    if not value:
        raise ApiError(400, "invalid_parameter", f"{name} must not be empty")
    if len(value) > max_length or not TOKEN_RE.fullmatch(value):
        raise ApiError(400, "invalid_parameter", f"{name} is malformed")
    return value


def _optional_filter(params: dict[str, str], name: str, pattern: re.Pattern[str]) -> str | None:
    if name not in params:
        return None
    value = params[name]
    if not value or not pattern.fullmatch(value):
        raise ApiError(400, "invalid_parameter", f"{name} is malformed")
    return value


def _validate_filters(params: dict[str, str]) -> dict[str, Any]:
    q = _optional_token(params, "q", max_length=MAX_QUERY_LENGTH)
    provider = _optional_filter(params, "provider", FILTER_RE)
    if provider is not None and provider not in PROVIDERS:
        raise ApiError(400, "invalid_parameter", "provider is not supported")
    host = _optional_filter(params, "host", FILTER_RE)
    if host is not None and host not in HOSTS:
        raise ApiError(400, "invalid_parameter", "host is not supported")
    risk = _optional_filter(params, "risk", RISK_RE)
    outcome = _optional_filter(params, "outcome", RISK_RE)
    status = _optional_filter(params, "status", FILTER_RE)
    if status is not None and status not in STATUSES:
        raise ApiError(400, "invalid_parameter", "status is not supported")
    coverage = _optional_filter(params, "coverage", FILTER_RE)
    if coverage is not None and coverage not in COVERAGE_VALUES:
        raise ApiError(400, "invalid_parameter", "coverage is not supported")
    sort = params.get("sort", "repo")
    if sort not in SORTS:
        raise ApiError(400, "invalid_parameter", "sort is not supported")
    return {
        "q": q,
        "provider": provider,
        "host": host,
        "risk": risk,
        "status": status,
        "outcome": outcome,
        "coverage": coverage,
        "sort": sort,
    }


def _etag_matches(header: str | None, etag: str) -> bool:
    if not header:
        return False
    for candidate in header.split(","):
        candidate = candidate.strip()
        if candidate == "*":
            return True
        if candidate == etag or candidate.removeprefix("W/") == etag:
            return True
    return False


def _last_modified(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None
    return format_datetime(dt, usegmt=True)


def handle(
    conn: Any,
    method: str,
    path: str,
    query_string: str = "",
    headers: dict[str, str] | None = None,
    *,
    now: float | None = None,
) -> Response:
    method = method.upper()
    headers = {key.lower(): value for key, value in (headers or {}).items()}
    if method not in {"GET", "HEAD"}:
        return error_response(405, "method_not_allowed", "only GET and HEAD are supported")
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or "\\" in path:
        return error_response(404, "not_found", "not found")
    decoded = urllib.parse.unquote(path)
    if "\x00" in decoded or "\\" in decoded or ".." in decoded.split("/"):
        return error_response(404, "not_found", "not found")
    if is_private_path(decoded):
        return error_response(404, "not_found", "not found")

    cacheable = True
    cache_control = "no-cache, max-age=0, must-revalidate"
    reader = CatalogReader(conn, now=now)
    try:
        if decoded in {"/healthz", "/livez"}:
            body = {"ok": True, "live": True}
            cacheable = False
            cache_control = "no-store"
        elif decoded == "/readyz":
            status, body = reader.ready()
            cacheable = False
            cache_control = "no-store"
            if status != 200:
                return _finish(
                    status,
                    body,
                    cacheable=False,
                    cache_control=cache_control,
                    method=method,
                )
        elif decoded == "/v1/manifest.json":
            params = _parse_query(query_string, set())
            body = reader.manifest()
        elif decoded == "/v1/index.json":
            params = _parse_query(query_string, INDEX_PARAMS)
            filters = _validate_filters(params)
            filters.pop("q", None)
            limit = _int_param(
                params,
                "limit",
                DEFAULT_INDEX_LIMIT,
                minimum=1,
                maximum=MAX_INDEX_LIMIT,
            )
            offset = _int_param(params, "offset", 0, minimum=0, maximum=MAX_OFFSET)
            body = reader.index(limit=limit, offset=offset, **filters)
        elif decoded == "/v1/search":
            params = _parse_query(query_string, SEARCH_PARAMS)
            filters = _validate_filters(params)
            filter_keys = ("q", "provider", "host", "risk", "status", "outcome", "coverage")
            if not any(filters[key] for key in filter_keys):
                raise ApiError(400, "query_required", "provide q or a filter")
            limit = _int_param(
                params,
                "limit",
                DEFAULT_SEARCH_LIMIT,
                minimum=1,
                maximum=MAX_SEARCH_LIMIT,
            )
            offset = _int_param(params, "offset", 0, minimum=0, maximum=MAX_OFFSET)
            body = reader.search(limit=limit, offset=offset, **filters)
        elif decoded == "/v1/pipeline.json":
            params = _parse_query(query_string, PIPELINE_PARAMS)
            limit = _int_param(
                params,
                "limit",
                DEFAULT_PIPELINE_LIMIT,
                minimum=1,
                maximum=MAX_PIPELINE_LIMIT,
            )
            body = reader.pipeline(limit=limit)
        else:
            latest = re.fullmatch(r"/v1/repos/([^/]+)/([^/]+)/([^/]+)/latest\.json", decoded)
            history = re.fullmatch(
                r"/v1/repos/([^/]+)/([^/]+)/([^/]+)/history/index\.json", decoded
            )
            commit = re.fullmatch(r"/v1/repos/([^/]+)/([^/]+)/([^/]+)/commits/([^/]+)", decoded)
            if latest:
                params = _parse_query(query_string, set())
                body = reader.repo_view(*latest.groups())
            elif history:
                params = _parse_query(query_string, HISTORY_PARAMS)
                page = _int_param(params, "page", 1, minimum=1, maximum=MAX_PAGE)
                limit = _int_param(
                    params,
                    "limit",
                    DEFAULT_HISTORY_LIMIT,
                    minimum=1,
                    maximum=MAX_HISTORY_LIMIT,
                )
                body = reader.history(*history.groups(), page=page, limit=limit)
            elif commit:
                params = _parse_query(query_string, set())
                body = reader.repo_commit(*commit.groups())
            else:
                raise ApiError(404, "not_found", "not found")
    except ApiError as exc:
        return error_response(exc.status, exc.code, exc.message)
    except Exception:
        return error_response(500, "internal_error", "request failed")
    return _finish(
        status if decoded == "/readyz" else 200,
        body,
        cacheable=cacheable,
        cache_control=cache_control,
        method=method,
        reader=reader,
        path=decoded,
        query_string=query_string,
        request_headers=headers,
    )


def _finish(
    status: int,
    body: dict[str, Any],
    *,
    cacheable: bool,
    cache_control: str,
    method: str,
    reader: CatalogReader | None = None,
    path: str = "",
    query_string: str = "",
    request_headers: dict[str, str] | None = None,
) -> Response:
    payload = _canonical(body)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": cache_control,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }
    if cacheable and reader is not None:
        state = reader.state()
        prefix = (
            f"{state['active_generation']}:{state['cache_epoch']}:{path}?{query_string}:"
        ).encode()
        etag = '"' + hashlib.sha256(prefix + payload).hexdigest() + '"'
        headers["ETag"] = etag
        modified = _last_modified(state["updated_at"])
        if modified:
            headers["Last-Modified"] = modified
        if _etag_matches((request_headers or {}).get("if-none-match"), etag):
            return Response(304, headers, None)
    if method == "HEAD":
        return Response(status, headers, None)
    return Response(status, headers, payload)
