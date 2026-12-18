"""Controlled admission decisions and dry-run schedule simulation."""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import math
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable

from .db import State, parse_ts, utcnow
from .providers.base import RepoRef

HIGH_PRIORITY = 80
CODE_CHANGES = {"code_or_loader_change"}
WEIGHT_CHANGES = {"weight_change"}


@dataclass(frozen=True)
class AdmissionConfig:
    priority_incident: int = 100
    priority_trusted_code: int = 100
    priority_watched_high_impact: int = 80
    priority_curated: int = 50
    priority_untracked: int = 10
    aging_interval_seconds: int = 3600
    max_aging_boost: int = 30
    max_popularity_boost: int = 5
    max_queue_jobs: int = 500
    max_queue_bytes: int = 50 * 1024**3
    reserve_priority: int = 80
    reserve_slots: int = 10
    reserve_bytes: int = 5 * 1024**3
    max_per_publisher: int = 3
    max_provider_share: float = 0.4
    curated_reserve_slots: int = 10
    defer_seconds: int = 600
    max_repair_attempts: int = 2
    repair_priority: int = 70

    def digest(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass
class AdmissionView:
    pending_jobs: int = 0
    pending_bytes: float = 0.0
    by_provider: dict[str, int] = field(default_factory=dict)
    by_publisher: dict[str, int] = field(default_factory=dict)
    active_jobs: int = 0
    provider_cooldown: dict[str, float] = field(default_factory=dict)
    provider_budget_remaining: dict[str, float] = field(default_factory=dict)
    storage_hold: bool = False
    active_work: set[tuple[str, str, str]] = field(default_factory=set)
    valid_evidence: set[tuple[str, str, str]] = field(default_factory=set)
    partial_attempts: dict[tuple[str, str, str], int] = field(default_factory=dict)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    if text.lstrip("-").isdigit():
        return float(int(text))
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.timestamp()


def _provider_publisher(repo: str, event: dict[str, Any]) -> tuple[str, str]:
    ref = RepoRef.from_key(repo)
    provider = event.get("provider") or ref.provider
    publisher = event.get("publisher") or ref.owner
    return str(provider), str(publisher)


def compute_priority(
    event: dict[str, Any], config: AdmissionConfig, now: float
) -> tuple[int, dict[str, Any]]:
    if event.get("incident"):
        base = config.priority_incident
    elif event.get("previously_trusted") and (
        event.get("change_class") in CODE_CHANGES or event.get("change_class") == "unknown"
    ):
        base = config.priority_trusted_code
    elif event.get("watched") or event.get("high_impact"):
        base = config.priority_watched_high_impact
    elif event.get("curated"):
        base = config.priority_curated
    else:
        base = config.priority_untracked
    waiting_since = _epoch(event.get("waiting_since") or event.get("observed_at"))
    age_seconds = (
        max(0.0, now - waiting_since) if waiting_since is not None else 0.0
    )
    aging_boost = min(
        config.max_aging_boost,
        int(age_seconds // max(1, config.aging_interval_seconds)),
    )
    stars = event.get("stars") or event.get("popularity") or 0
    try:
        stars = max(0, int(stars))
    except (TypeError, ValueError):
        stars = 0
    popularity_boost = (
        min(config.max_popularity_boost, int(math.log10(stars + 1))) if stars else 0
    )
    priority = min(1000, base + aging_boost + popularity_boost)
    return priority, {
        "base": base,
        "aging_boost": aging_boost,
        "popularity_boost": popularity_boost,
        "trust_granted": False,
    }


def decide(
    event: dict[str, Any],
    view: AdmissionView,
    config: AdmissionConfig | None = None,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Return one deterministic admission decision."""
    config = config or AdmissionConfig()
    now = now if now is not None else datetime.now(UTC).timestamp()
    repo = str(event.get("repo") or "")
    try:
        ref = RepoRef.from_key(repo)
    except ValueError:
        return {
            "decision": "hold",
            "reason": "invalid_repo",
            "priority": 0,
            "earliest_eligible": None,
            "spec": event.get("spec"),
            "action": event.get("action"),
            "estimated_cost": float(event.get("estimated_cost") or event.get("estimated_bytes") or 0),
            "provider": event.get("provider"),
            "publisher": event.get("publisher"),
            "trust_granted": False,
        }
    sha = str(event.get("sha") or "")
    spec = str(event.get("spec") or "")
    action = event.get("action")
    provider, publisher = _provider_publisher(repo, event)
    cost = float(event.get("estimated_cost") or event.get("estimated_bytes") or 0.0)
    priority, priority_detail = compute_priority(event, config, now)
    key = (repo, sha, spec)
    earliest = now
    eligible_at = _epoch(event.get("eligible_at"))
    if eligible_at is not None and eligible_at > now:
        earliest = eligible_at

    base = {
        "priority": priority,
        "priority_detail": priority_detail,
        "spec": spec,
        "action": action,
        "estimated_cost": cost,
        "provider": provider,
        "publisher": publisher,
        "trust_granted": False,
        "assessment_pending": bool(
            event.get("previous_head") not in (None, sha)
            or event.get("previous_spec") not in (None, spec)
        ),
    }

    def result(decision: str, reason: str, earliest_eligible: float | None = None):
        return {
            **base,
            "decision": decision,
            "reason": reason,
            "earliest_eligible": _iso(earliest_eligible)
            if earliest_eligible is not None
            else None,
        }

    if event.get("lookup_failed"):
        return result("hold", "authoritative_lookup_failed")
    if event.get("resolution_conflict"):
        return result("hold", "authoritative_resolution_conflict")
    if event.get("deleted") or event.get("visibility", "public") != "public":
        return result("hold", "unavailable_or_private")
    if not sha or not spec or not action:
        return result("hold", "missing_spec_or_revision")
    if event.get("authoritative") is False:
        return result("hold", "authoritative_head_required")
    if eligible_at is not None and eligible_at > now:
        return result("defer", "not_yet_eligible", eligible_at)
    if key in view.valid_evidence:
        return result("reuse", "valid_current_evidence")
    if key in view.active_work:
        return result("merge", "same_work_active")
    repair_mode = False
    partial = int(view.partial_attempts.get(key, 0))
    if partial:
        if partial >= config.max_repair_attempts:
            return result("defer", "partial_repair_exhausted", now + config.defer_seconds)
        if event.get("repairable", True):
            repair_mode = True
            priority = max(priority, config.repair_priority)
        else:
            return result("defer", "partial_repair_not_eligible", now + config.defer_seconds)
    # Physical and circuit limits apply to repairs as well as new work.
    if view.storage_hold:
        return result("defer", "storage_hold", now + config.defer_seconds)
    cooldown = view.provider_cooldown.get(provider)
    if cooldown is not None and cooldown > now:
        return result("defer", "provider_cooldown", cooldown)
    budget = view.provider_budget_remaining.get(provider)
    if budget is not None and budget <= 0:
        return result("defer", "provider_budget_exhausted", now + config.defer_seconds)
    reserve = priority >= config.reserve_priority
    if not reserve:
        curated_reserved = min(
            max(0, config.curated_reserve_slots), max(0, config.max_queue_jobs // 4)
        )
        if (
            curated_reserved > 0
            and priority < config.priority_curated
            and view.pending_jobs
            >= max(0, config.max_queue_jobs - curated_reserved)
        ):
            return result("defer", "untracked_backfill_cap", now + config.defer_seconds)
        if view.pending_jobs >= config.max_queue_jobs:
            return result("defer", "queue_job_cap", now + config.defer_seconds)
        if view.pending_bytes + cost > config.max_queue_bytes:
            return result("defer", "queue_byte_cap", now + config.defer_seconds)
        if view.by_publisher.get(publisher, 0) >= config.max_per_publisher:
            return result("defer", "publisher_burst_cap", now + config.defer_seconds)
        share_cap = max(
            1, int(math.floor(config.max_provider_share * config.max_queue_jobs))
        )
        if view.by_provider.get(provider, 0) >= share_cap:
            return result("defer", "provider_fair_share", now + config.defer_seconds)
    else:
        if view.pending_jobs >= config.max_queue_jobs + config.reserve_slots:
            return result("defer", "hard_queue_job_cap", now + config.defer_seconds)
        if view.pending_bytes + cost > config.max_queue_bytes + config.reserve_bytes:
            return result("defer", "hard_queue_byte_cap", now + config.defer_seconds)
    if repair_mode:
        return {
            **base,
            "priority": priority,
            "decision": "repair",
            "reason": "bounded_partial_repair",
            "earliest_eligible": _iso(earliest),
        }
    return result("enqueue", "admitted", earliest)


def build_view(state: State, now: float | None = None) -> AdmissionView:
    """Build an admission view from durable state without mutating it."""
    now = now if now is not None else datetime.now(UTC).timestamp()
    now_iso = _iso(now)
    view = AdmissionView()
    rows = state.conn.execute(
        "SELECT * FROM queue WHERE failure IS NULL"
    ).fetchall()
    for row in rows:
        try:
            provider, publisher = _provider_publisher(row["repo"], {})
        except ValueError:
            continue
        view.pending_jobs += 1
        view.pending_bytes += float(row["estimated_cost"] or 0)
        view.by_provider[provider] = view.by_provider.get(provider, 0) + 1
        view.by_publisher[publisher] = view.by_publisher.get(publisher, 0) + 1
        view.active_work.add((row["repo"], row["sha"], row["spec"]))
        if row["lease"] and row["expires"] and row["expires"] > now_iso:
            view.active_jobs += 1
    for row in state.conn.execute(
        "SELECT repo,sha,spec,count(*) AS n FROM scans WHERE complete=0 OR tools_ok=0 "
        "GROUP BY repo,sha,spec"
    ):
        view.partial_attempts[(row["repo"], row["sha"], row["spec"])] = int(row["n"])
    for row in state.conn.execute(
        "SELECT r.canonical_key, r.latest_observed_sha, ca.desired_spec, s.sha, s.spec "
        "FROM current_assessments ca JOIN repositories r ON r.id=ca.repo_id "
        "JOIN scans s ON s.id=ca.chosen_evidence_id "
        "WHERE ca.state='verified' AND ca.head_generation=r.head_generation "
        "AND s.complete=1 AND s.tools_ok=1 "
        "AND s.sha=r.latest_observed_sha "
        "AND (ca.expiry IS NULL OR ca.expiry>?)",
        (now_iso,),
    ):
        view.valid_evidence.add((row["canonical_key"], row["sha"], row["desired_spec"] or row["spec"]))
    if state.get_meta("storage_hold") == "1":
        view.storage_hold = True
    for key, value in state.conn.execute(
        "SELECT key,value FROM meta WHERE key LIKE 'cooldown:%'"
    ):
        provider = key.removeprefix("cooldown:")
        ts = _epoch(value)
        if ts is not None:
            view.provider_cooldown[provider] = ts
    return view


def admit(
    state: State,
    event: dict[str, Any],
    config: AdmissionConfig | None = None,
    *,
    now: float | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Decide, persist the decision and enqueue uniquely in one transaction."""
    config = config or AdmissionConfig()
    now = now if now is not None else datetime.now(UTC).timestamp()
    repo = str(event.get("repo") or "")
    sha = str(event.get("sha") or "")

    def run(apply: bool) -> dict[str, Any]:
        view = build_view(state, now)
        decision = decide(event, view, config, now=now)
        spec = decision["spec"]
        if dry_run or not apply or decision["reason"] == "invalid_repo":
            decision["persisted"] = False
            decision["enqueued"] = False
            return decision
        event_key = event.get("event_key") or hashlib.sha256(
            f"{repo}|{sha}|{spec}|{decision['action']}|{event.get('observed_at')}|{decision['decision']}".encode()
        ).hexdigest()
        result = state.apply_admission(
            repo=repo,
            sha=sha,
            spec=spec,
            action=decision["action"],
            decision=decision["decision"],
            reason=decision["reason"],
            priority=int(decision["priority"]),
            earliest_eligible=decision["earliest_eligible"],
            estimated_cost=decision["estimated_cost"],
            provider=decision["provider"],
            observed_at=event.get("observed_at"),
            event_key=event_key,
            now=_iso(now),
            _in_transaction=True,
        )
        decision["persisted"] = True
        decision["enqueued"] = result["enqueued"]
        decision["decision_id"] = result["decision_id"]
        return decision

    if dry_run:
        return run(False)
    with state._lock:
        state.conn.execute("BEGIN IMMEDIATE")
        try:
            decision = run(True)
            state.conn.commit()
            return decision
        except Exception:
            state.conn.rollback()
            raise


def _nearest_rank(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile / 100.0 * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


def simulate(
    events: Iterable[dict[str, Any]],
    config: AdmissionConfig | None = None,
    *,
    capacity_per_hour: float = 6.0,
    start: float | None = None,
    end: float | None = None,
    initial_backlog: int = 0,
    initial_backlog_bytes: float = 0.0,
    starvation_seconds: float = 3600.0,
    cost_per_gb: float = 0.0,
    max_reconsiderations: int = 5,
) -> dict[str, Any]:
    """Replay an event stream against a bounded single-writer schedule."""
    config = config or AdmissionConfig()
    if capacity_per_hour <= 0:
        raise ValueError("capacity_per_hour must be positive")
    service_interval = 3600.0 / capacity_per_hour
    prepared: list[tuple[float, int, dict[str, Any]]] = []
    for index, event in enumerate(events):
        ts = _epoch(event.get("observed_at") or event.get("at"))
        if ts is None:
            raise ValueError("event missing observed_at")
        prepared.append((ts, index, dict(event)))
    prepared.sort(key=lambda item: (item[0], item[1]))
    if start is None:
        start = prepared[0][0] if prepared else 0.0
    if end is None:
        end = (prepared[-1][0] if prepared else start) + 1.0
    duration_hours = max((end - start) / 3600.0, 1e-9)

    # Waiting heap: (-priority, arrival, seq, event)
    heap: list[tuple[int, float, int, dict[str, Any]]] = []
    # Deferred reconsideration heap: (due, seq, event, reconsiderations)
    deferred_heap: list[tuple[float, int, dict[str, Any], int]] = []
    seq = 0
    waiting_jobs = 0
    waiting_bytes = 0.0
    waiting_provider: Counter[str] = Counter()
    waiting_publisher: Counter[str] = Counter()
    active: dict[str, Any] | None = None
    active_count = 0
    active_bytes = 0.0
    active_provider: Counter[str] = Counter()
    active_publisher: Counter[str] = Counter()
    server_free = float(start)
    peak_backlog = 0
    completed: list[dict[str, Any]] = []
    admitted: list[dict[str, Any]] = []
    deferred: Counter[str] = Counter()
    decisions: Counter[str] = Counter()
    unique_jobs: set[tuple[str, str, str]] = set()
    pending_work: set[tuple[str, str, str]] = set()
    valid_evidence: set[tuple[str, str, str]] = set()
    admitted_curated = 0
    admitted_watched = 0
    changed_weights = 0
    download_bytes = 0.0
    storage_growth = 0.0
    provider_stats: dict[str, Counter[str]] = {}

    def job_key(event: dict[str, Any], decision: dict[str, Any]) -> tuple[str, str, str]:
        return (
            str(event["repo"]),
            str(event.get("sha") or ""),
            str(event.get("spec") or decision.get("spec") or ""),
        )

    def finish_active(until: float) -> None:
        nonlocal active, active_count, active_bytes, server_free
        if active is not None and active["finish"] <= until:
            completed.append(active)
            pending_work.discard(active["key"])
            valid_evidence.add(active["key"])
            active_count -= 1
            active_bytes -= active["bytes"]
            active_provider[active["provider"]] -= 1
            active_publisher[active["publisher"]] -= 1
            server_free = active["finish"]
            active = None

    def drain(until: float) -> None:
        nonlocal active, active_count, active_bytes, server_free, seq
        nonlocal waiting_jobs, waiting_bytes
        finish_active(until)
        if active is None and not heap and server_free < until:
            server_free = until
        while active is None and heap and server_free <= until:
            neg_priority, arrival, seqn, event = heap[0]
            eligible = _epoch(event.get("eligible_at")) or arrival
            start_at = max(server_free, eligible)
            if start_at > until:
                break
            heapq.heappop(heap)
            waiting_jobs -= 1
            cost = float(event.get("estimated_cost") or event.get("estimated_bytes") or 0)
            waiting_bytes -= cost
            provider, publisher = _provider_publisher(event["repo"], event)
            waiting_provider[provider] -= 1
            waiting_publisher[publisher] -= 1
            key = (
                str(event["repo"]),
                str(event.get("sha") or ""),
                str(event.get("spec") or ""),
            )
            active = {
                "event": event,
                "key": key,
                "start": start_at,
                "finish": start_at + service_interval,
                "wait": max(0.0, start_at - arrival),
                "provider": provider,
                "publisher": publisher,
                "bytes": cost,
            }
            active_count += 1
            active_bytes += cost
            active_provider[provider] += 1
            active_publisher[publisher] += 1
            server_free = active["finish"]
            finish_active(until)

    def view_at() -> AdmissionView:
        return AdmissionView(
            pending_jobs=waiting_jobs + active_count,
            pending_bytes=waiting_bytes + active_bytes,
            by_provider=dict(
                (k, waiting_provider[k] + active_provider[k])
                for k in set(waiting_provider) | set(active_provider)
            ),
            by_publisher=dict(
                (k, waiting_publisher[k] + active_publisher[k])
                for k in set(waiting_publisher) | set(active_publisher)
            ),
            active_jobs=active_count,
            active_work=set(pending_work),
            valid_evidence=set(valid_evidence),
        )

    def handle(
        event: dict[str, Any], ts: float, *, reconsiderations: int = 0
    ) -> None:
        nonlocal seq, waiting_jobs, waiting_bytes, peak_backlog
        nonlocal admitted_curated, admitted_watched, changed_weights
        nonlocal download_bytes, storage_growth
        view = view_at()
        partial = event.get("partial_attempts")
        if partial:
            try:
                ref = RepoRef.from_key(str(event.get("repo") or ""))
                key = (ref.key, str(event.get("sha") or ""), str(event.get("spec") or ""))
                view.partial_attempts[key] = int(partial)
            except ValueError:
                pass
        decision = decide(event, view, config, now=ts)
        decisions[decision["decision"]] += 1
        provider, publisher = _provider_publisher(event["repo"], event)
        stats = provider_stats.setdefault(provider, Counter())
        if decision["decision"] in ("enqueue", "repair"):
            seq += 1
            key = job_key(event, decision)
            pending_work.add(key)
            heapq.heappush(heap, (-int(decision["priority"]), ts, seq, event))
            waiting_jobs += 1
            cost = float(event.get("estimated_cost") or event.get("estimated_bytes") or 0)
            waiting_bytes += cost
            waiting_provider[provider] += 1
            waiting_publisher[publisher] += 1
            admitted.append({"event": event, "decision": decision, "arrival": ts})
            unique_jobs.add(key)
            if event.get("curated"):
                admitted_curated += 1
            if event.get("watched") or event.get("incident") or event.get("high_impact"):
                admitted_watched += 1
            if event.get("change_class") in WEIGHT_CHANGES | CODE_CHANGES:
                changed_weights += 1
            download_bytes += cost
            storage_growth += cost
            stats["admitted"] += 1
        elif decision["decision"] == "defer":
            if reconsiderations < max_reconsiderations:
                due = _epoch(decision.get("earliest_eligible"))
                if due is None or due <= ts:
                    due = ts + max(1, config.defer_seconds)
                seq += 1
                heapq.heappush(deferred_heap, (due, seq, event, reconsiderations + 1))
            else:
                deferred[decision["reason"]] += 1
                stats["deferred"] += 1
        else:
            stats[decision["decision"]] += 1
        peak_backlog = max(peak_backlog, waiting_jobs + active_count)

    def process_deferred(until: float) -> None:
        while deferred_heap and deferred_heap[0][0] <= until:
            due, _, event, count = heapq.heappop(deferred_heap)
            drain(due)
            handle(event, due, reconsiderations=count)

    for ts, _, event in prepared:
        process_deferred(ts)
        drain(ts)
        handle(event, ts)

    process_deferred(end)
    drain(end)
    backlog_at_end = waiting_jobs + active_count
    completed_in_window = len(completed)
    # Drain remaining work after the window to measure waits separately.
    guard = 0
    while heap or active is not None:
        guard += 1
        if guard > 10_000_000:
            break
        if active is not None:
            drain(active["finish"])
        elif heap:
            next_arrival = heap[0][1]
            drain(max(server_free, next_arrival))
        else:
            break
    waits = [job["wait"] for job in completed]
    in_window_waits = [job["wait"] for job in completed[:completed_in_window]]
    arrivals = len(prepared)
    arrival_rate = arrivals / duration_hours
    spare = capacity_per_hour - arrival_rate
    projected_catchup = backlog_at_end / spare if spare > 0 else None
    return {
        "schema": "admission-simulation",
        "schema_version": 1,
        "config_digest": config.digest(),
        "capacity_per_hour": capacity_per_hour,
        "duration_hours": round(duration_hours, 4),
        "arrivals": arrivals,
        "admitted": len(admitted),
        "completed": len(completed),
        "completed_in_window": completed_in_window,
        "completed_post_window": len(completed) - completed_in_window,
        "drained_after_window": backlog_at_end,
        "unique_jobs": len(unique_jobs),
        "admitted_curated": admitted_curated,
        "admitted_watched": admitted_watched,
        "changed_weights": changed_weights,
        "decisions": dict(sorted(decisions.items())),
        "deferred": dict(sorted(deferred.items())),
        "deferred_total": sum(deferred.values()),
        "estimated_download_bytes": download_bytes,
        "storage_growth_bytes": storage_growth,
        "estimated_cost": round(download_bytes / 1024**3 * cost_per_gb, 4),
        "peak_backlog": peak_backlog,
        "remaining_backlog": backlog_at_end,
        "wait_seconds": {
            "count": len(waits),
            "median": _nearest_rank(waits, 50),
            "p95": _nearest_rank(waits, 95),
            "max": max(waits) if waits else None,
            "mean": round(sum(waits) / len(waits), 3) if waits else None,
        },
        "in_window_wait_seconds": {
            "count": len(in_window_waits),
            "median": _nearest_rank(in_window_waits, 50),
            "p95": _nearest_rank(in_window_waits, 95),
            "max": max(in_window_waits) if in_window_waits else None,
            "mean": round(sum(in_window_waits) / len(in_window_waits), 3)
            if in_window_waits
            else None,
        },
        "starvation_seconds": starvation_seconds,
        "starved": sum(1 for wait in waits if wait > starvation_seconds),
        "arrival_rate_per_hour": round(arrival_rate, 3),
        "projected_catchup_seconds": (
            round(projected_catchup, 3) if projected_catchup is not None else None
        ),
        "provider_stats": {
            provider: dict(sorted(stats.items()))
            for provider, stats in sorted(provider_stats.items())
        },
    }


def load_events(path: str | Path) -> list[dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list):
            raise ValueError("events JSON must be a list")
        return data
    events = []
    for line in stripped.splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--capacity", type=float, default=6.0)
    parser.add_argument("--max-queue-jobs", type=int, default=500)
    parser.add_argument("--max-per-publisher", type=int, default=3)
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args(argv)
    config = AdmissionConfig(
        max_queue_jobs=args.max_queue_jobs,
        max_per_publisher=args.max_per_publisher,
    )
    result = simulate(
        load_events(args.events),
        config,
        capacity_per_hour=args.capacity,
    )
    if args.format == "markdown":
        print(f"# Admission simulation\n")
        print(f"- Arrivals: {result['arrivals']} · admitted: {result['admitted']} · deferred: {result['deferred_total']}")
        print(f"- Unique jobs: {result['unique_jobs']} · changed weights/code: {result['changed_weights']}")
        print(f"- Peak backlog: {result['peak_backlog']} · p50 wait: {result['wait_seconds']['median']} s · p95 wait: {result['wait_seconds']['p95']} s")
        print(f"- Deferred reasons: {json.dumps(result['deferred'], sort_keys=True)}")
        print(f"- Estimated download bytes: {result['estimated_download_bytes']} · storage growth: {result['storage_growth_bytes']}")
        print(f"- Projected catch-up seconds: {result['projected_catchup_seconds']}")
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
