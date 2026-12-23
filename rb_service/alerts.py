"""Alert rules, deduplication, recovery and a disabled-by-default sink."""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
import urllib.request
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from .db import parse_ts


@dataclass(frozen=True)
class AlertConfig:
    heartbeat_timeout_seconds: int = 1500
    cadence_seconds: int = 600
    gap_jitter_seconds: int = 120
    goal_queue_seconds: int = 900
    provider_outage_threshold: int = 2
    quiet_period_seconds: int = 3600
    disk_reserve_gib: int = 32


SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_state (
    dedupe_key TEXT PRIMARY KEY,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT,
    first_seen TEXT NOT NULL,
    last_sent TEXT,
    resolved_at TEXT,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS alert_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT NOT NULL,
    event TEXT NOT NULL,
    delivered_at TEXT NOT NULL,
    sink TEXT NOT NULL,
    ok INTEGER,
    error TEXT
);
"""


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    try:
        return parse_ts(str(value)).timestamp()
    except (ValueError, TypeError):
        return None


def _components(status: dict[str, Any]) -> dict[str, Any]:
    return status.get("components") if isinstance(status.get("components"), dict) else {}


def evaluate_alerts(
    status: dict[str, Any],
    config: AlertConfig | None = None,
    *,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Evaluate starting alert rules against health/component status."""
    config = config or AlertConfig()
    now = now if now is not None else time.time()
    comp = _components(status)
    alerts: list[dict[str, Any]] = []

    def add(rule, severity, key, message, *, stop_promotion=False, details=None):
        alerts.append(
            {
                "rule": rule,
                "severity": severity,
                "dedupe_key": f"{rule}:{key}",
                "message": message,
                "stop_promotion": bool(stop_promotion),
                "details": details or {},
                "observed_at": _iso(now),
            }
        )

    # Missing heartbeat.
    updated = _epoch(status.get("updated") or status.get("heartbeat_at"))
    heartbeat = comp.get("heartbeat") if isinstance(comp.get("heartbeat"), dict) else {}
    if heartbeat.get("ok") is False or updated is None:
        add("heartbeat_missing", "critical", "pilot", "Expected heartbeat missing")
    elif now - updated > config.heartbeat_timeout_seconds:
        add(
            "heartbeat_missing",
            "critical",
            "pilot",
            f"Heartbeat is {int(now - updated)}s old",
            details={"age_seconds": int(now - updated)},
        )

    # Unexplained discovery gap over two scheduled intervals plus jitter.
    discovery = comp.get("discovery") if isinstance(comp.get("discovery"), dict) else {}
    gap = discovery.get("age_seconds")
    if gap is None:
        gap = status.get("discovery_gap_seconds")
    threshold = config.cadence_seconds * 2 + config.gap_jitter_seconds
    if gap is not None and gap > threshold:
        add(
            "discovery_gap",
            "warning",
            "recent",
            f"Discovery gap {int(gap)}s exceeds {threshold}s",
            details={"age_seconds": int(gap), "threshold_seconds": threshold},
        )

    # Repeated provider outage.
    providers = discovery.get("providers") or status.get("provider_failures") or {}
    if isinstance(providers, dict):
        failures = int(status.get("provider_failure_count") or 0)
        if failures >= config.provider_outage_threshold:
            add(
                "provider_outage",
                "warning",
                "providers",
                f"{failures} repeated provider failures",
                details={"failures": failures},
            )

    # Oldest ready work beyond goal.
    queue = comp.get("queue") if isinstance(comp.get("queue"), dict) else {}
    oldest = queue.get("oldest_queue_seconds")
    if oldest is None:
        oldest = status.get("oldest_queue_seconds")
    if oldest is not None and oldest > config.goal_queue_seconds:
        add(
            "oldest_ready_exceeded",
            "warning",
            "queue",
            f"Oldest ready work is {int(oldest)}s old",
            details={"age_seconds": int(oldest), "goal_seconds": config.goal_queue_seconds},
        )

    # Exhausted retries / failed jobs.
    failed = int(queue.get("failed") or status.get("failed_jobs") or 0)
    if failed:
        add(
            "retries_exhausted",
            "warning",
            "queue",
            f"{failed} job(s) in visible failure state",
            details={"failed": failed},
        )

    # Missing mandatory tool.
    missing_tools = (
        status.get("missing_tools")
        or (status.get("quality") or {}).get("missing_tools")
        or (heartbeat.get("missing_tools") if isinstance(heartbeat, dict) else None)
        or []
    )
    if missing_tools:
        names = sorted({str(t) for t in missing_tools})
        add(
            "missing_mandatory_tool",
            "warning",
            ",".join(names),
            "Missing mandatory tool(s): " + ", ".join(names),
            details={"tools": names},
        )

    # Disk below reserve.
    storage = comp.get("storage") if isinstance(comp.get("storage"), dict) else {}
    if storage.get("ok") is False or status.get("storage_hold"):
        add(
            "disk_below_reserve",
            "critical",
            "storage",
            "Free disk below configured reserve",
            details={"free_bytes": storage.get("free_bytes")},
        )

    # Failed backup.
    backup = status.get("backup") if isinstance(status.get("backup"), dict) else {}
    if backup.get("ok") is False:
        add(
            "backup_failed",
            "critical",
            "backup",
            "Backup verification failed",
            details={"reason": backup.get("reason")},
        )

    # Expired current evidence / signed generation.
    signed = (
        comp.get("signed_generation") if isinstance(comp.get("signed_generation"), dict) else {}
    )
    if signed.get("status") == "expired" or status.get("expired_evidence"):
        add(
            "evidence_expired",
            "warning",
            "generation",
            "Current evidence or signed generation has expired",
            details={"expires_at": signed.get("expires_at")},
        )

    # Verifier failure stops promotion immediately.
    verifier = status.get("verifier") if isinstance(status.get("verifier"), dict) else {}
    if verifier.get("ok") is False or signed.get("status") == "invalid":
        add(
            "verifier_failure",
            "critical",
            "verifier",
            "Signature/verifier failure",
            stop_promotion=True,
            details={"reason": verifier.get("reason") or signed.get("reason")},
        )

    # Signing failure stops promotion immediately.
    signing = status.get("signing") if isinstance(status.get("signing"), dict) else {}
    if signing.get("ok") is False:
        add(
            "signing_failure",
            "critical",
            "signer",
            "Signing failure",
            stop_promotion=True,
            details={"reason": signing.get("reason")},
        )
    return alerts


def webhook_sink(url: str, *, timeout: float = 10.0):
    """Deliver alert JSON to an operator webhook (Slack/Discord-compatible)."""
    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
        raise ValueError("alert webhook must be an http(s) URL")

    def sink(alert: dict[str, Any], event: str) -> bool:
        text = f"[{alert.get('severity', 'warning')}] {alert.get('rule', 'alert')} ({event}): {alert.get('message', '')}"
        payload = json.dumps(
            {"event": event, "text": text, "content": text, **alert},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        request = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "repobeagle-alerts/1"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= int(response.status) < 300

    return sink


class AlertManager:
    """Persist alert state, deduplicate deliveries and record recovery."""

    def __init__(self, db_path: str | Path, *, state_path: str | Path | None = None):
        self.db = sqlite3.connect(str(db_path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()
        self.state_path = Path(state_path) if state_path else None

    def close(self):
        self.db.close()

    def _deliver(
        self,
        alert: dict[str, Any],
        event: str,
        now_iso: str,
        sink: Callable[[dict[str, Any], str], bool] | None,
    ) -> tuple[str, int | None, str | None]:
        if sink is None:
            return "disabled", None, None
        try:
            ok = bool(sink(alert, event))
            return "sink", int(ok), None if ok else "sink_returned_false"
        except Exception as exc:  # noqa: BLE001 - isolate sink failure
            return "sink", 0, type(exc).__name__

    def process(
        self,
        alerts: list[dict[str, Any]],
        *,
        now: float | None = None,
        config: AlertConfig | None = None,
        sink: Callable[[dict[str, Any], str], bool] | None = None,
    ) -> dict[str, Any]:
        config = config or AlertConfig()
        now = now if now is not None else time.time()
        now_iso = _iso(now)
        current = {a["dedupe_key"]: a for a in alerts}
        existing = {r["dedupe_key"]: dict(r) for r in self.db.execute("SELECT * FROM alert_state")}
        delivered: list[dict[str, Any]] = []
        with self.db:
            for key, alert in current.items():
                row = existing.get(key)
                if row is None or not row["active"]:
                    kind, ok, error = self._deliver(alert, "fired", now_iso, sink)
                    if row is None:
                        self.db.execute(
                            "INSERT INTO alert_state(dedupe_key,rule,severity,message,"
                            "first_seen,last_sent,resolved_at,active) VALUES(?,?,?,?,?,?,NULL,1)",
                            (
                                key,
                                alert["rule"],
                                alert["severity"],
                                alert["message"],
                                now_iso,
                                now_iso if ok else None,
                            ),
                        )
                    else:
                        self.db.execute(
                            "UPDATE alert_state SET active=1,first_seen=?,last_sent=?,"
                            "resolved_at=NULL,message=?,severity=? WHERE dedupe_key=?",
                            (
                                now_iso,
                                now_iso if ok else row["last_sent"],
                                alert["message"],
                                alert["severity"],
                                key,
                            ),
                        )
                    self._record_delivery(key, "fired", now_iso, kind, ok, error)
                    delivered.append({"dedupe_key": key, "event": "fired", "ok": ok})
                else:
                    last_sent = _epoch(row["last_sent"])
                    if last_sent is None or now - last_sent >= config.quiet_period_seconds:
                        kind, ok, error = self._deliver(alert, "reminder", now_iso, sink)
                        if ok:
                            self.db.execute(
                                "UPDATE alert_state SET last_sent=? WHERE dedupe_key=?",
                                (now_iso, key),
                            )
                        self._record_delivery(key, "reminder", now_iso, kind, ok, error)
                        delivered.append({"dedupe_key": key, "event": "reminder", "ok": ok})
            # Recovery for alerts no longer present.
            for key, row in existing.items():
                if row["active"] and key not in current:
                    alert = {
                        "rule": row["rule"],
                        "severity": row["severity"],
                        "dedupe_key": key,
                        "message": f"Recovered: {row['message'] or row['rule']}",
                        "stop_promotion": False,
                        "details": {},
                        "observed_at": now_iso,
                    }
                    kind, ok, error = self._deliver(alert, "resolved", now_iso, sink)
                    self.db.execute(
                        "UPDATE alert_state SET active=0,resolved_at=? WHERE dedupe_key=?",
                        (now_iso, key),
                    )
                    self._record_delivery(key, "resolved", now_iso, kind, ok, error)
                    delivered.append({"dedupe_key": key, "event": "resolved", "ok": ok})
        active = [
            dict(r)
            for r in self.db.execute("SELECT * FROM alert_state WHERE active=1 ORDER BY dedupe_key")
        ]
        failed_deliveries = int(
            self.db.execute("SELECT count(*) FROM alert_deliveries WHERE ok=0").fetchone()[0]
        )
        last_delivery = self.db.execute(
            "SELECT max(delivered_at) FROM alert_deliveries WHERE ok=1"
        ).fetchone()[0]
        summary = {
            "active": active,
            "delivered": delivered,
            "promote_blocked": any(
                a.get("severity") == "critical"
                and a.get("rule") in ("verifier_failure", "signing_failure")
                for a in alerts
            ),
            "delivery_failures": failed_deliveries,
            "last_delivery_at": last_delivery,
            "sink_enabled": sink is not None,
            "updated": now_iso,
        }
        if self.state_path is not None:
            state = {
                "ok": failed_deliveries == 0,
                "status": "active" if sink is not None else "disabled",
                "active_alerts": len(active),
                "promote_blocked": summary["promote_blocked"],
                "last_delivery_at": last_delivery,
                "last_failure": None if failed_deliveries == 0 else "delivery_failed",
                "updated": now_iso,
            }
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(state, sort_keys=True, indent=2))
        return summary

    def _record_delivery(self, key, event, now_iso, kind, ok, error):
        self.db.execute(
            "INSERT INTO alert_deliveries(dedupe_key,event,delivered_at,sink,ok,error) "
            "VALUES(?,?,?,?,?,?)",
            (key, event, now_iso, kind, ok, error),
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--health-json", required=True, type=Path)
    parser.add_argument("--state-db", required=True, type=Path)
    parser.add_argument("--state-json", type=Path)
    parser.add_argument("--no-sink", action="store_true", default=True)
    args = parser.parse_args(argv)
    status = json.loads(args.health_json.read_bytes())
    alerts = evaluate_alerts(status)
    manager = AlertManager(args.state_db, state_path=args.state_json)
    try:
        summary = manager.process(alerts, sink=None)
    finally:
        manager.close()
    print(json.dumps({"alerts": alerts, **summary}, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
