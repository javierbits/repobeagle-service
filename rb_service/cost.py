"""Configurable hosting cost estimator and quota stops (no paid calls)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

GIB = 1024**3


@dataclass(frozen=True)
class CostModel:
    # Illustrative configurable rates; verify current provider pricing before purchase.
    storage_gb_month: float = 0.02
    class_a_per_10k: float = 0.005
    class_b_per_10k: float = 0.0004
    egress_gb: float = 0.09
    api_per_10k: float = 0.01
    cpu_hour: float = 0.03
    backup_gb_month: float = 0.02
    log_gb_month: float = 0.05
    replica_multiplier: float = 1.0


@dataclass(frozen=True)
class Usage:
    retained_history_gb: float = 0.0
    replicas: int = 1
    backups_gb: float = 0.0
    logs_gb: float = 0.0
    put_requests: int = 0
    get_requests: int = 0
    list_requests: int = 0
    api_requests: int = 0
    egress_gb: float = 0.0
    cpu_hours: float = 0.0
    burst_egress_gb: float = 0.0
    abuse_margin: float = 0.0


def estimate_monthly_cost(usage: Usage, model: CostModel | None = None) -> dict[str, Any]:
    model = model or CostModel()
    storage_gb = usage.retained_history_gb * max(1, usage.replicas) * model.replica_multiplier
    storage_cost = storage_gb * model.storage_gb_month
    put_cost = usage.put_requests / 10_000 * model.class_a_per_10k
    get_cost = (usage.get_requests + usage.list_requests) / 10_000 * model.class_b_per_10k
    api_cost = usage.api_requests / 10_000 * model.api_per_10k
    egress_cost = (usage.egress_gb + usage.burst_egress_gb) * model.egress_gb
    cpu_cost = usage.cpu_hours * model.cpu_hour
    backup_cost = usage.backups_gb * model.backup_gb_month
    log_cost = usage.logs_gb * model.log_gb_month
    subtotal = (
        storage_cost + put_cost + get_cost + api_cost + egress_cost + cpu_cost + backup_cost + log_cost
    )
    abuse = subtotal * max(0.0, usage.abuse_margin)
    total = subtotal + abuse
    return {
        "schema": "cost-estimate",
        "schema_version": 1,
        "usage": asdict(usage),
        "model": asdict(model),
        "breakdown": {
            "storage": round(storage_cost, 6),
            "puts": round(put_cost, 6),
            "gets_and_lists": round(get_cost, 6),
            "api": round(api_cost, 6),
            "egress": round(egress_cost, 6),
            "cpu": round(cpu_cost, 6),
            "backups": round(backup_cost, 6),
            "logs": round(log_cost, 6),
            "abuse_margin": round(abuse, 6),
        },
        "monthly_total": round(total, 6),
        "storage_gb": round(storage_gb, 6),
    }


@dataclass(frozen=True)
class Quota:
    max_storage_gb: float | None = None
    max_egress_gb: float | None = None
    max_cpu_hours: float | None = None
    max_monthly_cost: float | None = None


class QuotaExceeded(RuntimeError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def enforce_quota(usage: Usage, quota: Quota, model: CostModel | None = None) -> None:
    if quota.max_storage_gb is not None:
        used = usage.retained_history_gb * max(1, usage.replicas)
        if used > quota.max_storage_gb:
            raise QuotaExceeded("storage_quota")
    if quota.max_egress_gb is not None and usage.egress_gb + usage.burst_egress_gb > quota.max_egress_gb:
        raise QuotaExceeded("egress_quota")
    if quota.max_cpu_hours is not None and usage.cpu_hours > quota.max_cpu_hours:
        raise QuotaExceeded("cpu_quota")
    if quota.max_monthly_cost is not None:
        cost = estimate_monthly_cost(usage, model)["monthly_total"]
        if cost > quota.max_monthly_cost:
            raise QuotaExceeded("cost_quota")
