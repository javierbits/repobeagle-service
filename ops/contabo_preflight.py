"""Offline Contabo single-server staging preflight.

Validates an operator-supplied inventory before any provisioning or live
action. Host facts, MySQL separation, loopback API, amd64 Docker
qualification, encrypted off-host backup, monitoring and rollback evidence
must be supplied explicitly; missing, stale or malformed facts fail closed.
No network calls and no live actions.
"""

from __future__ import annotations

import argparse
import json
import math
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from rb_service.isolation import ACTIONS

EXPECTED_PROVIDER = "contabo"
EXPECTED_OS = "ubuntu-24.04"
EXPECTED_ARCH = "amd64"
EXPECTED_KERNEL_ARCH = "x86_64"
EXPECTED_DOCKER_PLATFORM = "linux/amd64"
MIN_VCPUS = 6
MIN_MEMORY_GB = 12
MIN_DISK_GB = 200
MIN_RESERVE_GIB = 32
MAX_FACT_AGE = timedelta(hours=24)
MAX_TEST_AGE = timedelta(days=7)

ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FINGERPRINT_RE = re.compile(r"^[0-9A-F]{40}$")
IMAGE_RE = re.compile(r"^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$")
NETWORK_RE = re.compile(r"^rb-restricted-[a-z0-9-]+$")
DB_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
ACCOUNT_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

REQUIRED_MONITORING_CHECKS = {
    "api_health",
    "mysql_catalog",
    "mysql_history",
    "disk_reserve",
    "backup_freshness",
    "docker_image",
    "queue_age",
    "alert_state",
}

TOP_KEYS = {
    "schema",
    "schema_version",
    "observed_at",
    "target",
    "capacity",
    "estimates",
    "mysql",
    "api",
    "docker",
    "backup",
    "monitoring",
    "rollback",
    "scope",
}
TARGET_KEYS = {
    "provider",
    "vps_id",
    "hostname",
    "alias",
    "os",
    "arch",
    "kernel_arch",
    "vcpus",
    "memory_gb",
    "disk_gb",
}
CAPACITY_KEYS = {
    "existing_usage_gb",
    "os_and_docker_gb",
    "service_data_gb",
    "mysql_history_gb",
    "mysql_public_gb",
    "logs_gb",
    "staging_gb",
    "backup_staging_gb",
    "reserve_gib",
}
ESTIMATE_KEYS = {
    "os_and_docker_gb",
    "service_data_gb",
    "mysql_history_gb",
    "mysql_public_gb",
    "logs_gb",
    "backup_gb",
}
MYSQL_KEYS = {
    "server",
    "version",
    "bind",
    "tls_required",
    "public_database",
    "private_database",
    "api_account",
    "api_select_only",
    "api_no_private_privileges",
    "publisher_write_account",
    "history_import_account",
    "separate_databases",
    "backup_dumps_included",
    "local_only",
}
API_KEYS = {
    "bind",
    "port",
    "isolated_environment",
    "public_ingress",
    "raw_reports_served",
    "private_routes_denied",
    "tls_termination",
}
DOCKER_KEYS = {
    "engine_version",
    "network",
    "network_internal",
    "gateway_isolated",
    "relay_restricted",
    "workers",
    "image_ref",
    "image_platform",
    "spec_platform",
    "provenance_verified",
    "arm64_image_rejected",
    "qualified_at",
    "qualification_report_digest",
    "qualification_action",
}
BACKUP_KEYS = {
    "target",
    "off_host",
    "independent",
    "encrypted",
    "encryption",
    "recipient_fingerprint",
    "private_key_off_host",
    "signing_key_separate",
    "includes_service_state",
    "includes_mysql_dumps",
    "includes_private_history",
    "keep_all_history",
    "restore_tested",
    "restore_tested_at",
    "restore_report_digest",
    "estimated_backup_gb",
    "free_gb",
}
MONITORING_KEYS = {
    "off_host",
    "independent",
    "checks",
    "alert_sink",
    "tested",
    "tested_at",
    "heartbeat_max_age_seconds",
    "backup_max_age_hours",
    "disk_reserve_gib",
    "notify_enabled",
}
ROLLBACK_KEYS = {
    "previous_release_id",
    "previous_projection_generation",
    "backup_inventory_digest",
    "restore_rehearsal_passed",
    "rehearsed_at",
    "single_writer_enforced",
    "projection_rollback_tested",
    "legacy_writer_retained",
    "no_data_deleted",
}
SCOPE_KEYS = {
    "staging_only",
    "production_changes",
    "dns_changes",
    "publishing",
    "paid_services",
    "oracle_changes",
}


class ValidationError(ValueError):
    """Inventory validation failed with one or more actionable paths."""

    def __init__(self, errors: list[dict[str, str]]):
        self.errors = errors
        super().__init__("; ".join(f"{e['path']}: {e['message']}" for e in errors))


def _parse_ts(value: Any, path: str, errors: list[dict[str, str]]) -> datetime | None:
    if not isinstance(value, str) or not ISO_TS_RE.fullmatch(value):
        errors.append({"path": path, "message": "must be an ISO-8601 UTC timestamp ending in Z"})
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        errors.append({"path": path, "message": "invalid UTC timestamp"})
        return None


def _check_freshness(
    ts: datetime | None,
    path: str,
    now: datetime,
    max_age: timedelta,
    label: str,
    errors: list[dict[str, str]],
) -> None:
    if ts is None:
        return
    if ts > now + timedelta(minutes=5):
        errors.append({"path": path, "message": "is in the future; recheck live facts"})
    elif now - ts > max_age:
        hours = max_age.total_seconds() / 3600
        verb = "are" if label == "live facts" else "is"
        errors.append(
            {
                "path": path,
                "message": f"{label} {verb} older than {hours:g} hours; recheck before applying",
            }
        )


def _require_object(
    value: Any, path: str, keys: set[str], errors: list[dict[str, str]]
) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        errors.append({"path": path, "message": "must be an object"})
        return None
    missing = sorted(keys - set(value))
    extra = sorted(set(value) - keys)
    for key in missing:
        errors.append({"path": f"{path}.{key}", "message": "is required"})
    for key in extra:
        errors.append({"path": f"{path}.{key}", "message": "is not a recognized field"})
    return value


def _string(
    obj: dict[str, Any],
    key: str,
    path: str,
    errors: list[dict[str, str]],
    *,
    pattern: re.Pattern[str] | None = None,
    nonempty: bool = True,
) -> str | None:
    value = obj.get(key)
    full = f"{path}.{key}"
    if not isinstance(value, str):
        errors.append({"path": full, "message": "must be a string"})
        return None
    if nonempty and not value.strip():
        errors.append({"path": full, "message": "must not be empty"})
        return None
    if value.strip().casefold() in {"unknown", "unverified", "pending", "tbd", "none", "null"}:
        errors.append({"path": full, "message": "must be a known live value"})
        return None
    if pattern is not None and not pattern.fullmatch(value):
        errors.append({"path": full, "message": f"does not match {pattern.pattern}"})
        return None
    return value


def _boolean(
    obj: dict[str, Any],
    key: str,
    path: str,
    errors: list[dict[str, str]],
    *,
    required_value: bool | None = None,
) -> bool | None:
    value = obj.get(key)
    full = f"{path}.{key}"
    if not isinstance(value, bool):
        errors.append({"path": full, "message": "must be a boolean true/false"})
        return None
    if required_value is not None and value is not required_value:
        errors.append({"path": full, "message": f"must be {str(required_value).lower()}"})
        return None
    return value


def _number(
    obj: dict[str, Any],
    key: str,
    path: str,
    errors: list[dict[str, str]],
    *,
    minimum: float | None = 0,
    maximum: float | None = None,
    integer: bool = False,
) -> float | None:
    value = obj.get(key)
    full = f"{path}.{key}"
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(
            {"path": full, "message": "must be a finite number (booleans are not numbers)"}
        )
        return None
    if not math.isfinite(float(value)):
        errors.append({"path": full, "message": "must be finite"})
        return None
    if integer and float(value) != int(value):
        errors.append({"path": full, "message": "must be an integer"})
        return None
    if minimum is not None and value < minimum:
        errors.append({"path": full, "message": f"must be >= {minimum:g}"})
        return None
    if maximum is not None and value > maximum:
        errors.append({"path": full, "message": f"must be <= {maximum:g}"})
        return None
    return float(value)


def validate_inventory(doc: Any, *, as_of: datetime | None = None) -> dict[str, Any]:
    """Validate an inventory document and return a capacity summary.

    Raises ValidationError with every problem found. Unknown, missing, stale,
    negative, boolean-as-number and over-limit values are rejected.
    """
    errors: list[dict[str, str]] = []
    if not isinstance(doc, dict):
        raise ValidationError([{"path": "$", "message": "inventory must be a JSON object"}])
    _require_object(doc, "$", TOP_KEYS, errors)
    if doc.get("schema") != "contabo-staging-inventory":
        errors.append({"path": "$.schema", "message": "must be 'contabo-staging-inventory'"})
    if doc.get("schema_version") != 1 or isinstance(doc.get("schema_version"), bool):
        errors.append({"path": "$.schema_version", "message": "must be integer 1"})

    now = as_of if as_of is not None else datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    observed_at = _parse_ts(doc.get("observed_at"), "$.observed_at", errors)
    _check_freshness(observed_at, "$.observed_at", now, MAX_FACT_AGE, "live facts", errors)

    target = _require_object(doc.get("target"), "$.target", TARGET_KEYS, errors)
    if target is not None:
        provider = _string(target, "provider", "$.target", errors)
        if provider is not None and provider != EXPECTED_PROVIDER:
            errors.append({"path": "$.target.provider", "message": "must be 'contabo'"})
        for key in ("vps_id", "hostname", "alias"):
            _string(target, key, "$.target", errors)
        os_name = _string(target, "os", "$.target", errors)
        if os_name is not None and os_name != EXPECTED_OS:
            errors.append(
                {"path": "$.target.os", "message": f"must be '{EXPECTED_OS}' for staging"}
            )
        arch = _string(target, "arch", "$.target", errors)
        if arch is not None and arch != EXPECTED_ARCH:
            errors.append({"path": "$.target.arch", "message": f"must be '{EXPECTED_ARCH}'"})
        kernel_arch = _string(target, "kernel_arch", "$.target", errors)
        if kernel_arch is not None and kernel_arch != EXPECTED_KERNEL_ARCH:
            errors.append(
                {"path": "$.target.kernel_arch", "message": f"must be '{EXPECTED_KERNEL_ARCH}'"}
            )
        vcpus = _number(target, "vcpus", "$.target", errors, minimum=0, integer=True)
        if vcpus is not None and vcpus < MIN_VCPUS:
            errors.append({"path": "$.target.vcpus", "message": f"must be >= {MIN_VCPUS} vCPUs"})
        memory = _number(target, "memory_gb", "$.target", errors, minimum=0)
        if memory is not None and memory < MIN_MEMORY_GB:
            errors.append(
                {"path": "$.target.memory_gb", "message": f"must be >= {MIN_MEMORY_GB:g} GB"}
            )
        disk = _number(target, "disk_gb", "$.target", errors, minimum=0)
        if disk is not None and disk < MIN_DISK_GB:
            errors.append({"path": "$.target.disk_gb", "message": f"must be >= {MIN_DISK_GB:g} GB"})

    capacity = _require_object(doc.get("capacity"), "$.capacity", CAPACITY_KEYS, errors)
    estimates = _require_object(doc.get("estimates"), "$.estimates", ESTIMATE_KEYS, errors)
    cap_values: dict[str, float] = {}
    est_values: dict[str, float] = {}
    if capacity is not None:
        for key in sorted(CAPACITY_KEYS):
            value = _number(capacity, key, "$.capacity", errors, minimum=0)
            if value is not None:
                cap_values[key] = value
        reserve = cap_values.get("reserve_gib")
        if reserve is not None and reserve < MIN_RESERVE_GIB:
            errors.append(
                {
                    "path": "$.capacity.reserve_gib",
                    "message": f"must be >= {MIN_RESERVE_GIB} GiB; never lower the reserve to fit",
                }
            )
    if estimates is not None:
        for key in sorted(ESTIMATE_KEYS):
            value = _number(estimates, key, "$.estimates", errors, minimum=0)
            if value is not None:
                est_values[key] = value

    if capacity is not None and estimates is not None:
        pairs = (
            ("os_and_docker_gb", "os_and_docker_gb"),
            ("service_data_gb", "service_data_gb"),
            ("mysql_history_gb", "mysql_history_gb"),
            ("mysql_public_gb", "mysql_public_gb"),
            ("logs_gb", "logs_gb"),
            ("backup_staging_gb", "backup_gb"),
        )
        for cap_key, est_key in pairs:
            if cap_key in cap_values and est_key in est_values:
                if cap_values[cap_key] + 1e-9 < est_values[est_key]:
                    errors.append(
                        {
                            "path": f"$.capacity.{cap_key}",
                            "message": (
                                f"{cap_values[cap_key]:g} GB is below estimate "
                                f"{est_values[est_key]:g} GB in $.estimates.{est_key}"
                            ),
                        }
                    )

    disk_usable_gib = None
    allocated_gib = None
    free_after_allocations_gib = None
    if target is not None and capacity is not None and len(cap_values) == len(CAPACITY_KEYS):
        disk_gb = target.get("disk_gb")
        if (
            isinstance(disk_gb, (int, float))
            and not isinstance(disk_gb, bool)
            and math.isfinite(float(disk_gb))
            and disk_gb > 0
        ):
            # Provider capacity is decimal GB; allocations are GiB.
            disk_usable_gib = float(disk_gb) * 1_000_000_000 / (1024**3)
            allocated_gib = sum(
                cap_values[key]
                for key in (
                    "existing_usage_gb",
                    "os_and_docker_gb",
                    "service_data_gb",
                    "mysql_history_gb",
                    "mysql_public_gb",
                    "logs_gb",
                    "staging_gb",
                    "backup_staging_gb",
                    "reserve_gib",
                )
            )
            free_after_allocations_gib = disk_usable_gib - allocated_gib
            if allocated_gib > disk_usable_gib + 1e-9:
                errors.append(
                    {
                        "path": "$.capacity",
                        "message": (
                            f"allocations and reserve require {allocated_gib:g} GiB but "
                            f"{float(disk_gb):g} GB disk provides {disk_usable_gib:.2f} GiB"
                        ),
                    }
                )

    mysql = _require_object(doc.get("mysql"), "$.mysql", MYSQL_KEYS, errors)
    if mysql is not None:
        server = _string(mysql, "server", "$.mysql", errors)
        if server is not None and server != "local":
            errors.append({"path": "$.mysql.server", "message": "must be 'local'"})
        _string(mysql, "version", "$.mysql", errors)
        bind = _string(mysql, "bind", "$.mysql", errors)
        if bind is not None and bind != "loopback":
            errors.append({"path": "$.mysql.bind", "message": "must be 'loopback'"})
        for key in (
            "tls_required",
            "api_select_only",
            "api_no_private_privileges",
            "separate_databases",
            "backup_dumps_included",
            "local_only",
        ):
            _boolean(mysql, key, "$.mysql", errors, required_value=True)
        public_db = _string(mysql, "public_database", "$.mysql", errors, pattern=DB_RE)
        private_db = _string(mysql, "private_database", "$.mysql", errors, pattern=DB_RE)
        if public_db is not None and private_db is not None and public_db == private_db:
            errors.append(
                {"path": "$.mysql.private_database", "message": "must differ from public_database"}
            )
        api_account = _string(mysql, "api_account", "$.mysql", errors, pattern=ACCOUNT_RE)
        publisher = _string(mysql, "publisher_write_account", "$.mysql", errors, pattern=ACCOUNT_RE)
        history_import = _string(
            mysql, "history_import_account", "$.mysql", errors, pattern=ACCOUNT_RE
        )
        accounts = {
            "$.mysql.api_account": api_account,
            "$.mysql.publisher_write_account": publisher,
            "$.mysql.history_import_account": history_import,
        }
        seen: dict[str, str] = {}
        for path, account in accounts.items():
            if account is None:
                continue
            if account in seen:
                errors.append({"path": path, "message": f"must differ from {seen[account]}"})
            else:
                seen[account] = path

    api = _require_object(doc.get("api"), "$.api", API_KEYS, errors)
    if api is not None:
        bind = _string(api, "bind", "$.api", errors)
        if bind is not None and bind != "loopback":
            errors.append({"path": "$.api.bind", "message": "must be 'loopback'"})
        port = _number(api, "port", "$.api", errors, minimum=1, maximum=65535, integer=True)
        if port is not None:
            pass
        _boolean(api, "isolated_environment", "$.api", errors, required_value=True)
        _boolean(api, "public_ingress", "$.api", errors, required_value=False)
        _boolean(api, "raw_reports_served", "$.api", errors, required_value=False)
        _boolean(api, "private_routes_denied", "$.api", errors, required_value=True)
        termination = _string(api, "tls_termination", "$.api", errors)
        if termination is not None and termination not in ("loopback-only", "outbound-tunnel"):
            errors.append(
                {
                    "path": "$.api.tls_termination",
                    "message": "must be 'loopback-only' or 'outbound-tunnel'",
                }
            )

    docker = _require_object(doc.get("docker"), "$.docker", DOCKER_KEYS, errors)
    if docker is not None:
        _string(docker, "engine_version", "$.docker", errors)
        network = _string(docker, "network", "$.docker", errors, pattern=NETWORK_RE)
        if network is not None and not network.startswith("rb-restricted-"):
            errors.append({"path": "$.docker.network", "message": "must be an isolated network"})
        for key in (
            "network_internal",
            "gateway_isolated",
            "relay_restricted",
            "provenance_verified",
            "arm64_image_rejected",
        ):
            _boolean(docker, key, "$.docker", errors, required_value=True)
        workers = _number(docker, "workers", "$.docker", errors, minimum=1, maximum=1, integer=True)
        if workers is not None:
            pass
        image = _string(docker, "image_ref", "$.docker", errors, pattern=IMAGE_RE)
        if image is not None:
            pass
        for key in ("image_platform", "spec_platform"):
            platform = _string(docker, key, "$.docker", errors)
            if platform is not None and platform != EXPECTED_DOCKER_PLATFORM:
                errors.append(
                    {
                        "path": f"$.docker.{key}",
                        "message": f"must be '{EXPECTED_DOCKER_PLATFORM}' for amd64 staging",
                    }
                )
        qualified_at = _parse_ts(docker.get("qualified_at"), "$.docker.qualified_at", errors)
        _check_freshness(
            qualified_at,
            "$.docker.qualified_at",
            now,
            MAX_TEST_AGE,
            "image qualification",
            errors,
        )
        _string(
            docker,
            "qualification_report_digest",
            "$.docker",
            errors,
            pattern=HEX64_RE,
        )
        action = _string(docker, "qualification_action", "$.docker", errors)
        if action is not None and action not in ACTIONS:
            errors.append(
                {
                    "path": "$.docker.qualification_action",
                    "message": "must be a supported scanner action",
                }
            )

    backup = _require_object(doc.get("backup"), "$.backup", BACKUP_KEYS, errors)
    if backup is not None:
        _string(backup, "target", "$.backup", errors)
        for key in (
            "off_host",
            "independent",
            "encrypted",
            "private_key_off_host",
            "signing_key_separate",
            "includes_service_state",
            "includes_mysql_dumps",
            "includes_private_history",
            "keep_all_history",
            "restore_tested",
        ):
            _boolean(backup, key, "$.backup", errors, required_value=True)
        encryption = _string(backup, "encryption", "$.backup", errors)
        if encryption is not None and encryption != "openpgp":
            errors.append({"path": "$.backup.encryption", "message": "must be 'openpgp'"})
        _string(
            backup,
            "recipient_fingerprint",
            "$.backup",
            errors,
            pattern=FINGERPRINT_RE,
        )
        restore_tested_at = _parse_ts(
            backup.get("restore_tested_at"), "$.backup.restore_tested_at", errors
        )
        _check_freshness(
            restore_tested_at,
            "$.backup.restore_tested_at",
            now,
            MAX_TEST_AGE,
            "restore test",
            errors,
        )
        _string(backup, "restore_report_digest", "$.backup", errors, pattern=HEX64_RE)
        estimated = _number(backup, "estimated_backup_gb", "$.backup", errors, minimum=0)
        free = _number(backup, "free_gb", "$.backup", errors, minimum=0)
        reserve = cap_values.get("reserve_gib")
        if estimated is not None and free is not None and reserve is not None:
            required = estimated + reserve
            if free + 1e-9 < required:
                errors.append(
                    {
                        "path": "$.backup.free_gb",
                        "message": (
                            f"off-host free space {free:g} GB is below backup {estimated:g} GB "
                            f"plus reserve {reserve:g} GiB"
                        ),
                    }
                )

    monitoring = _require_object(doc.get("monitoring"), "$.monitoring", MONITORING_KEYS, errors)
    if monitoring is not None:
        _boolean(monitoring, "off_host", "$.monitoring", errors, required_value=True)
        _boolean(monitoring, "independent", "$.monitoring", errors, required_value=True)
        _boolean(monitoring, "tested", "$.monitoring", errors, required_value=True)
        _boolean(monitoring, "notify_enabled", "$.monitoring", errors, required_value=False)
        _string(monitoring, "alert_sink", "$.monitoring", errors)
        checks = monitoring.get("checks")
        if not isinstance(checks, list) or not all(isinstance(c, str) and c for c in checks):
            errors.append(
                {"path": "$.monitoring.checks", "message": "must be a list of non-empty strings"}
            )
        else:
            missing_checks = sorted(REQUIRED_MONITORING_CHECKS - set(checks))
            if missing_checks:
                errors.append(
                    {
                        "path": "$.monitoring.checks",
                        "message": "missing required checks: " + ", ".join(missing_checks),
                    }
                )
            duplicates = sorted({c for c in checks if checks.count(c) > 1})
            if duplicates:
                errors.append(
                    {
                        "path": "$.monitoring.checks",
                        "message": "duplicate checks: " + ", ".join(duplicates),
                    }
                )
        tested_at = _parse_ts(monitoring.get("tested_at"), "$.monitoring.tested_at", errors)
        _check_freshness(
            tested_at, "$.monitoring.tested_at", now, MAX_TEST_AGE, "monitoring test", errors
        )
        _number(
            monitoring,
            "heartbeat_max_age_seconds",
            "$.monitoring",
            errors,
            minimum=60,
            integer=True,
        )
        _number(monitoring, "backup_max_age_hours", "$.monitoring", errors, minimum=1)
        disk_reserve = _number(monitoring, "disk_reserve_gib", "$.monitoring", errors, minimum=0)
        if disk_reserve is not None and disk_reserve < MIN_RESERVE_GIB:
            errors.append(
                {
                    "path": "$.monitoring.disk_reserve_gib",
                    "message": f"must be >= {MIN_RESERVE_GIB} GiB",
                }
            )

    rollback = _require_object(doc.get("rollback"), "$.rollback", ROLLBACK_KEYS, errors)
    if rollback is not None:
        _string(rollback, "previous_release_id", "$.rollback", errors)
        generation = _number(
            rollback,
            "previous_projection_generation",
            "$.rollback",
            errors,
            minimum=1,
            integer=True,
        )
        if generation is not None:
            pass
        _string(
            rollback,
            "backup_inventory_digest",
            "$.rollback",
            errors,
            pattern=HEX64_RE,
        )
        for key in (
            "restore_rehearsal_passed",
            "single_writer_enforced",
            "projection_rollback_tested",
            "legacy_writer_retained",
            "no_data_deleted",
        ):
            _boolean(rollback, key, "$.rollback", errors, required_value=True)
        rehearsed_at = _parse_ts(rollback.get("rehearsed_at"), "$.rollback.rehearsed_at", errors)
        _check_freshness(
            rehearsed_at,
            "$.rollback.rehearsed_at",
            now,
            MAX_TEST_AGE,
            "rollback rehearsal",
            errors,
        )

    scope = _require_object(doc.get("scope"), "$.scope", SCOPE_KEYS, errors)
    if scope is not None:
        _boolean(scope, "staging_only", "$.scope", errors, required_value=True)
        for key in (
            "production_changes",
            "dns_changes",
            "publishing",
            "paid_services",
            "oracle_changes",
        ):
            _boolean(scope, key, "$.scope", errors, required_value=False)

    if errors:
        raise ValidationError(errors)

    assert target is not None and capacity is not None and estimates is not None
    assert mysql is not None and api is not None and docker is not None
    assert backup is not None and monitoring is not None and rollback is not None

    return {
        "ok": True,
        "summary": {
            "provider": target["provider"],
            "os": target["os"],
            "arch": target["arch"],
            "kernel_arch": target["kernel_arch"],
            "vcpus": int(target["vcpus"]),
            "memory_gb": target["memory_gb"],
            "disk_gb": target["disk_gb"],
            "disk_usable_gib": round(disk_usable_gib or 0.0, 2),
            "allocated_gib": round(allocated_gib or 0.0, 2),
            "reserve_gib": capacity["reserve_gib"],
            "free_after_allocations_gib": round(free_after_allocations_gib or 0.0, 2),
            "mysql_public_database": mysql["public_database"],
            "mysql_private_database": mysql["private_database"],
            "api_bind": api["bind"],
            "api_port": int(api["port"]),
            "docker_platform": docker["image_platform"],
            "workers": int(docker["workers"]),
            "backup_target": backup["target"],
            "backup_encryption": backup["encryption"],
            "backup_required_gb": backup["estimated_backup_gb"],
            "backup_free_gb": backup["free_gb"],
            "monitoring_checks": sorted(monitoring["checks"]),
            "previous_release_id": rollback["previous_release_id"],
            "previous_projection_generation": int(rollback["previous_projection_generation"]),
        },
    }


def run(path: str | Path, *, as_of: datetime | None = None) -> dict[str, Any]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValidationError([{"path": "$", "message": f"unable to read inventory: {exc}"}])
    except ValueError as exc:
        raise ValidationError([{"path": "$", "message": f"invalid JSON: {exc}"}])
    return validate_inventory(doc, as_of=as_of)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--as-of", help="UTC timestamp for staleness checks")
    args = parser.parse_args(argv)
    as_of = None
    if args.as_of:
        try:
            as_of = datetime.fromisoformat(args.as_of.replace("Z", "+00:00")).astimezone(UTC)
        except ValueError:
            print(json.dumps({"ok": False, "error": "invalid --as-of timestamp"}))
            return 1
    try:
        result = run(args.inventory, as_of=as_of)
    except ValidationError as exc:
        print(json.dumps({"ok": False, "errors": exc.errors}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
