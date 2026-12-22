"""Offline Oracle Cloud Always Free capacity preflight.

Validates an operator-supplied inventory before any provisioning. Live facts
(tenancy usage, shape availability, image IDs, cost confirmation) must be
supplied explicitly; missing or stale facts fail closed. No network calls.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

MONTH_HOURS = 31 * 24
A1_OCPU_HOURS_LIMIT = 1500
A1_MEMORY_GB_HOURS_LIMIT = 9000
BLOCK_STORAGE_GB_LIMIT = 200
MYSQL_DATA_GB_LIMIT = 50
MIN_RESERVE_GIB = 32
MAX_FACT_AGE = timedelta(hours=24)
MAX_ELIGIBILITY_AGE = timedelta(days=7)

SCANNER_SHAPE = "VM.Standard.A1.Flex"
API_SHAPE = "VM.Standard.A1.Flex"
MYSQL_SHAPE = "MySQL.Free"
A1_OCPU_LIMIT = 2
A1_MEMORY_GB_LIMIT = 12

REGION_RE = re.compile(r"^[a-z]{2}-[a-z]+-\d+$")
IMAGE_RE = re.compile(r"^ocid1\.image\.[A-Za-z0-9_.-]+$")
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

TOP_KEYS = {
    "schema",
    "schema_version",
    "observed_at",
    "tenancy",
    "existing_usage",
    "proposed",
    "images",
    "reserve",
    "backup",
    "replacements",
    "exposure",
}
TENANCY_KEYS = {
    "home_region",
    "target_region",
    "always_free_confirmed",
    "always_free_checked_on",
    "shape_available",
    "cost_estimate",
}
COST_KEYS = {"monthly_usd", "currency", "confirmed_zero"}
USAGE_KEYS = {
    "a1_ocpus",
    "a1_memory_gb",
    "boot_volume_gb",
    "orphaned_disk_gb",
    "other_block_volume_gb",
    "mysql_data_gb",
}
PROPOSED_KEYS = {"scanner", "api", "mysql"}
SCANNER_KEYS = {"shape", "arch", "ocpus", "memory_gb", "boot_gb", "workers"}
API_KEYS = {"shape", "arch", "ocpus", "memory_gb", "boot_gb", "workers"}
MYSQL_KEYS = {
    "shape",
    "data_and_logs_gb",
    "public",
    "tls",
    "separate_api_select_account",
    "publisher_write_account",
}
IMAGE_KEYS = {"scanner_image_id", "api_image_id", "availability_domain"}
RESERVE_KEYS = {"gib"}
BACKUP_KEYS = {
    "independent",
    "off_host",
    "encrypted",
    "restore_tested",
    "estimated_backup_gb",
    "free_gb",
}
REPLACEMENT_KEYS = {"overlapping"}
EXPOSURE_KEYS = {"public_ingress", "api_bind", "outbound_https", "dns", "time_sync"}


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


def _parse_date(value: Any, path: str, errors: list[dict[str, str]]) -> date | None:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        errors.append({"path": path, "message": "must be an ISO date YYYY-MM-DD"})
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        errors.append({"path": path, "message": "invalid calendar date"})
        return None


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


def _check_over_limit(
    errors: list[dict[str, str]], path: str, value: float, limit: float, unit: str
) -> None:
    if value > limit + 1e-9:
        errors.append(
            {
                "path": path,
                "message": f"{value:g} {unit} exceeds limit {limit:g} {unit}",
            }
        )


def validate_inventory(doc: Any, *, as_of: datetime | None = None) -> dict[str, Any]:
    """Validate an inventory document and return a capacity summary.

    Raises ValidationError with every problem found. Unknown, missing, stale,
    negative, boolean-as-number and over-limit values are rejected.
    """
    errors: list[dict[str, str]] = []
    if not isinstance(doc, dict):
        raise ValidationError([{"path": "$", "message": "inventory must be a JSON object"}])
    _require_object(doc, "$", TOP_KEYS, errors)
    if doc.get("schema") != "oracle-capacity-inventory":
        errors.append({"path": "$.schema", "message": "must be 'oracle-capacity-inventory'"})
    if doc.get("schema_version") != 1 or isinstance(doc.get("schema_version"), bool):
        errors.append({"path": "$.schema_version", "message": "must be integer 1"})

    now = as_of if as_of is not None else datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    observed_at = _parse_ts(doc.get("observed_at"), "$.observed_at", errors)
    if observed_at is not None:
        if observed_at > now + timedelta(minutes=5):
            errors.append(
                {"path": "$.observed_at", "message": "is in the future; recheck live facts"}
            )
        if now - observed_at > MAX_FACT_AGE:
            errors.append(
                {
                    "path": "$.observed_at",
                    "message": "live facts are older than 24 hours; recheck before applying",
                }
            )

    tenancy = _require_object(doc.get("tenancy"), "$.tenancy", TENANCY_KEYS, errors)
    home_region = target_region = None
    if tenancy is not None:
        home_region = _string(tenancy, "home_region", "$.tenancy", errors, pattern=REGION_RE)
        target_region = _string(tenancy, "target_region", "$.tenancy", errors, pattern=REGION_RE)
        if home_region and target_region and home_region != target_region:
            errors.append(
                {
                    "path": "$.tenancy.target_region",
                    "message": f"must equal home_region ({home_region}) for Always Free",
                }
            )
        _boolean(
            tenancy,
            "always_free_confirmed",
            "$.tenancy",
            errors,
            required_value=True,
        )
        checked_on = _parse_date(
            tenancy.get("always_free_checked_on"),
            "$.tenancy.always_free_checked_on",
            errors,
        )
        if checked_on is not None:
            reference_date = observed_at.date() if observed_at else now.date()
            if checked_on > reference_date:
                errors.append(
                    {
                        "path": "$.tenancy.always_free_checked_on",
                        "message": "cannot be later than observed_at",
                    }
                )
            elif reference_date - checked_on > MAX_ELIGIBILITY_AGE:
                errors.append(
                    {
                        "path": "$.tenancy.always_free_checked_on",
                        "message": "eligibility check is older than 7 days; recheck",
                    }
                )
        shapes = _require_object(
            tenancy.get("shape_available"),
            "$.tenancy.shape_available",
            {SCANNER_SHAPE, API_SHAPE, MYSQL_SHAPE},
            errors,
        )
        if shapes is not None:
            for shape in sorted({SCANNER_SHAPE, API_SHAPE, MYSQL_SHAPE}):
                _boolean(
                    shapes,
                    shape,
                    "$.tenancy.shape_available",
                    errors,
                    required_value=True,
                )
        cost = _require_object(
            tenancy.get("cost_estimate"),
            "$.tenancy.cost_estimate",
            COST_KEYS,
            errors,
        )
        if cost is not None:
            monthly = _number(cost, "monthly_usd", "$.tenancy.cost_estimate", errors, minimum=0)
            if monthly is not None and monthly != 0:
                errors.append(
                    {
                        "path": "$.tenancy.cost_estimate.monthly_usd",
                        "message": "must be 0 for the Always Free envelope",
                    }
                )
            _string(cost, "currency", "$.tenancy.cost_estimate", errors)
            _boolean(
                cost,
                "confirmed_zero",
                "$.tenancy.cost_estimate",
                errors,
                required_value=True,
            )

    usage = _require_object(doc.get("existing_usage"), "$.existing_usage", USAGE_KEYS, errors)
    usage_values: dict[str, float] = {}
    if usage is not None:
        for key in sorted(USAGE_KEYS):
            value = _number(usage, key, "$.existing_usage", errors, minimum=0)
            if value is not None:
                usage_values[key] = value

    proposed = _require_object(doc.get("proposed"), "$.proposed", PROPOSED_KEYS, errors)
    scanner: dict[str, Any] | None = None
    api: dict[str, Any] | None = None
    mysql: dict[str, Any] | None = None
    scanner_ocpus = scanner_memory = scanner_boot = None
    api_ocpus = api_memory = api_boot = mysql_gb = None
    if proposed is not None:
        scanner = _require_object(
            proposed.get("scanner"), "$.proposed.scanner", SCANNER_KEYS, errors
        )
        api = _require_object(proposed.get("api"), "$.proposed.api", API_KEYS, errors)
        mysql = _require_object(proposed.get("mysql"), "$.proposed.mysql", MYSQL_KEYS, errors)
    if scanner is not None:
        shape = _string(scanner, "shape", "$.proposed.scanner", errors)
        if shape is not None and shape != SCANNER_SHAPE:
            errors.append(
                {
                    "path": "$.proposed.scanner.shape",
                    "message": f"must be {SCANNER_SHAPE}",
                }
            )
        arch = _string(scanner, "arch", "$.proposed.scanner", errors)
        if arch is not None and arch != "arm64":
            errors.append({"path": "$.proposed.scanner.arch", "message": "must be arm64"})
        scanner_ocpus = _number(
            scanner, "ocpus", "$.proposed.scanner", errors, minimum=1, integer=True
        )
        scanner_memory = _number(scanner, "memory_gb", "$.proposed.scanner", errors, minimum=1)
        scanner_boot = _number(scanner, "boot_gb", "$.proposed.scanner", errors, minimum=1)
        workers = _number(scanner, "workers", "$.proposed.scanner", errors, minimum=1, integer=True)
        if workers is not None and workers != 1:
            errors.append(
                {
                    "path": "$.proposed.scanner.workers",
                    "message": "must be exactly 1 worker",
                }
            )
    if api is not None:
        shape = _string(api, "shape", "$.proposed.api", errors)
        if shape is not None and shape != API_SHAPE:
            errors.append({"path": "$.proposed.api.shape", "message": f"must be {API_SHAPE}"})
        arch = _string(api, "arch", "$.proposed.api", errors)
        if arch is not None and arch != "arm64":
            errors.append({"path": "$.proposed.api.arch", "message": "must be arm64"})
        api_ocpus = _number(api, "ocpus", "$.proposed.api", errors, minimum=1, integer=True)
        api_memory = _number(api, "memory_gb", "$.proposed.api", errors, minimum=1)
        api_boot = _number(api, "boot_gb", "$.proposed.api", errors, minimum=1)
        workers = _number(api, "workers", "$.proposed.api", errors, minimum=1, integer=True)
        if workers is not None and workers != 1:
            errors.append(
                {
                    "path": "$.proposed.api.workers",
                    "message": "must be exactly 1 API worker",
                }
            )
    if mysql is not None:
        shape = _string(mysql, "shape", "$.proposed.mysql", errors)
        if shape is not None and shape != MYSQL_SHAPE:
            errors.append({"path": "$.proposed.mysql.shape", "message": f"must be {MYSQL_SHAPE}"})
        mysql_gb = _number(mysql, "data_and_logs_gb", "$.proposed.mysql", errors, minimum=1)
        _boolean(mysql, "public", "$.proposed.mysql", errors, required_value=False)
        _boolean(mysql, "tls", "$.proposed.mysql", errors, required_value=True)
        _boolean(
            mysql,
            "separate_api_select_account",
            "$.proposed.mysql",
            errors,
            required_value=True,
        )
        _boolean(
            mysql,
            "publisher_write_account",
            "$.proposed.mysql",
            errors,
            required_value=True,
        )

    images = _require_object(doc.get("images"), "$.images", IMAGE_KEYS, errors)
    if images is not None:
        _string(
            images,
            "scanner_image_id",
            "$.images",
            errors,
            pattern=IMAGE_RE,
        )
        _string(images, "api_image_id", "$.images", errors, pattern=IMAGE_RE)
        ad = _string(images, "availability_domain", "$.images", errors)
        if ad is not None and target_region and target_region not in ad:
            errors.append(
                {
                    "path": "$.images.availability_domain",
                    "message": f"must belong to region {target_region}",
                }
            )

    reserve_obj = _require_object(doc.get("reserve"), "$.reserve", RESERVE_KEYS, errors)
    reserve_gib = None
    if reserve_obj is not None:
        reserve_gib = _number(reserve_obj, "gib", "$.reserve", errors, minimum=0)
        if reserve_gib is not None and reserve_gib < MIN_RESERVE_GIB:
            errors.append(
                {
                    "path": "$.reserve.gib",
                    "message": f"must be >= {MIN_RESERVE_GIB} GiB; never lower the reserve",
                }
            )

    backup = _require_object(doc.get("backup"), "$.backup", BACKUP_KEYS, errors)
    backup_free = backup_estimated = None
    if backup is not None:
        _boolean(backup, "independent", "$.backup", errors, required_value=True)
        _boolean(backup, "off_host", "$.backup", errors, required_value=True)
        _boolean(backup, "encrypted", "$.backup", errors, required_value=True)
        _boolean(backup, "restore_tested", "$.backup", errors, required_value=True)
        backup_estimated = _number(backup, "estimated_backup_gb", "$.backup", errors, minimum=0)
        backup_free = _number(backup, "free_gb", "$.backup", errors, minimum=0)

    replacements = _require_object(
        doc.get("replacements"), "$.replacements", REPLACEMENT_KEYS, errors
    )
    if replacements is not None:
        _boolean(
            replacements,
            "overlapping",
            "$.replacements",
            errors,
            required_value=False,
        )

    exposure = _require_object(doc.get("exposure"), "$.exposure", EXPOSURE_KEYS, errors)
    if exposure is not None:
        _boolean(exposure, "public_ingress", "$.exposure", errors, required_value=False)
        bind = _string(exposure, "api_bind", "$.exposure", errors)
        if bind is not None and bind != "loopback":
            errors.append({"path": "$.exposure.api_bind", "message": "must be loopback"})
        _boolean(exposure, "outbound_https", "$.exposure", errors, required_value=True)
        _boolean(exposure, "dns", "$.exposure", errors, required_value=True)
        _boolean(exposure, "time_sync", "$.exposure", errors, required_value=True)

    summary: dict[str, Any] = {}
    if not errors and all(
        v is not None
        for v in (
            scanner_ocpus,
            scanner_memory,
            scanner_boot,
            api_ocpus,
            api_memory,
            api_boot,
            mysql_gb,
            reserve_gib,
            backup_estimated,
            backup_free,
        )
    ):
        a1_ocpus = usage_values["a1_ocpus"] + scanner_ocpus + api_ocpus
        a1_memory = usage_values["a1_memory_gb"] + scanner_memory + api_memory
        ocpu_hours = a1_ocpus * MONTH_HOURS
        memory_gb_hours = a1_memory * MONTH_HOURS
        block_gb = (
            usage_values["boot_volume_gb"]
            + usage_values["orphaned_disk_gb"]
            + usage_values["other_block_volume_gb"]
            + scanner_boot
            + api_boot
        )
        mysql_total = usage_values["mysql_data_gb"] + mysql_gb
        backup_required = backup_estimated + reserve_gib
        _check_over_limit(errors, "$.proposed", a1_ocpus, A1_OCPU_LIMIT, "A1 OCPUs")
        _check_over_limit(errors, "$.proposed", a1_memory, A1_MEMORY_GB_LIMIT, "A1 GB memory")
        _check_over_limit(
            errors,
            "$.existing_usage.a1_ocpus",
            ocpu_hours,
            A1_OCPU_HOURS_LIMIT,
            "A1 OCPU-hours/month",
        )
        _check_over_limit(
            errors,
            "$.existing_usage.a1_memory_gb",
            memory_gb_hours,
            A1_MEMORY_GB_HOURS_LIMIT,
            "A1 GB-hours/month",
        )
        _check_over_limit(
            errors,
            "$.proposed",
            block_gb,
            BLOCK_STORAGE_GB_LIMIT,
            "GB block storage",
        )
        _check_over_limit(
            errors,
            "$.proposed.mysql.data_and_logs_gb",
            mysql_total,
            MYSQL_DATA_GB_LIMIT,
            "GiB MySQL data and logs",
        )
        if backup_free < backup_required - 1e-9:
            errors.append(
                {
                    "path": "$.backup.free_gb",
                    "message": (
                        f"{backup_free:g} GiB free is below {backup_required:g} GiB "
                        f"(estimated backup {backup_estimated:g} + reserve {reserve_gib:g})"
                    ),
                }
            )
        summary = {
            "a1_ocpu_hours": ocpu_hours,
            "a1_ocpu_hours_limit": A1_OCPU_HOURS_LIMIT,
            "a1_memory_gb_hours": memory_gb_hours,
            "a1_memory_gb_hours_limit": A1_MEMORY_GB_HOURS_LIMIT,
            "block_storage_gb": block_gb,
            "block_storage_gb_limit": BLOCK_STORAGE_GB_LIMIT,
            "mysql_data_gb": mysql_total,
            "mysql_data_gb_limit": MYSQL_DATA_GB_LIMIT,
            "reserve_gib": reserve_gib,
            "backup_free_gb": backup_free,
            "backup_required_gb": backup_required,
            "home_region": home_region,
            "target_region": target_region,
            "availability_domain": doc["images"]["availability_domain"],
        }
    if errors:
        raise ValidationError(errors)
    return {"ok": True, "summary": summary}


def run(path: str | Path, *, as_of: datetime | None = None) -> dict[str, Any]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValidationError(
            [{"path": str(path), "message": f"cannot read inventory: {exc}"}]
        ) from exc
    except ValueError as exc:
        raise ValidationError([{"path": str(path), "message": f"invalid JSON: {exc}"}]) from exc
    return validate_inventory(doc, as_of=as_of)


def _parse_as_of(value: str) -> datetime:
    if not ISO_TS_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("expected ISO-8601 UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("invalid timestamp") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path, help="operator inventory JSON")
    parser.add_argument(
        "--as-of",
        type=_parse_as_of,
        help="evaluation time for fact freshness (default: current UTC)",
    )
    args = parser.parse_args(argv)
    try:
        result = run(args.inventory, as_of=args.as_of)
    except ValidationError as exc:
        print(json.dumps({"ok": False, "errors": exc.errors}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
