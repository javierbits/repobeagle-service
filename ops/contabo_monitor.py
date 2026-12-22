"""Contabo staging monitoring for loopback API, MySQL, backups and Docker.

Writes a private status JSON for the existing hardware to pull and evaluate
independently. Alerts use the existing alert rules; delivery remains disabled
unless configured separately by the operator. No credentials are printed.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from ops import contabo_backup
from rb_service import alerts, isolation, specs
from rb_service.sqlcompat import DBError, connect_mysql

GIB = 1024**3
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
IMAGE_RE = re.compile(r"^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$")
NETWORK_RE = re.compile(r"^rb-restricted-[a-z0-9-]+$")
REQUIRED_KEYS = {
    "api_url",
    "data_dir",
    "backup_dir",
    "spec_path",
    "docker_network",
    "docker_image",
    "expected_platform",
    "disk_reserve_gib",
    "backup_max_age_hours",
    "heartbeat_max_age_seconds",
    "signing_key_file",
    "mysql_history_dsn_file",
}
OPTIONAL_KEYS = {"mysql_data_dir", "mysql_history_tables_min", "out"}


class MonitorError(RuntimeError):
    """Monitoring configuration or probe setup failed."""


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_epoch(now: datetime | float | str | None) -> float:
    if now is None:
        return datetime.now(UTC).timestamp()
    if isinstance(now, bool):
        raise MonitorError("now must be a timestamp")
    if isinstance(now, (int, float)):
        if not math.isfinite(float(now)):
            raise MonitorError("now must be finite")
        return float(now)
    if isinstance(now, datetime):
        dt = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
        return dt.astimezone(UTC).timestamp()
    if isinstance(now, str):
        if not ISO_TS_RE.fullmatch(now):
            raise MonitorError("now must be an ISO-8601 UTC timestamp ending in Z")
        try:
            return datetime.fromisoformat(now.replace("Z", "+00:00")).astimezone(UTC).timestamp()
        except ValueError as exc:
            raise MonitorError("invalid now timestamp") from exc
    raise MonitorError("now must be a timestamp")


def _validate_config(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise MonitorError("monitor config must be a JSON object")
    unknown = sorted(set(doc) - REQUIRED_KEYS - OPTIONAL_KEYS)
    if unknown:
        raise MonitorError(f"unknown monitor config field: {unknown[0]}")
    missing = sorted(REQUIRED_KEYS - set(doc))
    if missing:
        raise MonitorError(f"missing monitor config field: {missing[0]}")
    for key in (
        "api_url",
        "data_dir",
        "backup_dir",
        "spec_path",
        "docker_network",
        "docker_image",
        "expected_platform",
        "signing_key_file",
        "mysql_history_dsn_file",
    ):
        if not isinstance(doc[key], str) or not doc[key].strip():
            raise MonitorError(f"{key} must be a non-empty string")
    parsed = urllib.parse.urlsplit(doc["api_url"])
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise MonitorError("api_url must be a loopback http URL without credentials or path")
    try:
        port = parsed.port or 80
    except ValueError as exc:
        raise MonitorError("api_url has an invalid port") from exc
    if not 1 <= port <= 65535:
        raise MonitorError("api_url port must be between 1 and 65535")
    if doc["expected_platform"] != "linux/amd64":
        raise MonitorError("expected_platform must be linux/amd64")
    if not IMAGE_RE.fullmatch(doc["docker_image"]):
        raise MonitorError("docker_image must be digest-pinned")
    if not NETWORK_RE.fullmatch(doc["docker_network"]):
        raise MonitorError("docker_network must be a dedicated rb-restricted-* network")
    for key, minimum in (
        ("disk_reserve_gib", 32),
        ("backup_max_age_hours", 1),
        ("heartbeat_max_age_seconds", 60),
    ):
        value = doc[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise MonitorError(f"{key} must be a number")
        if not math.isfinite(float(value)) or value < minimum:
            raise MonitorError(f"{key} must be >= {minimum}")
    if "mysql_history_tables_min" in doc:
        value = doc["mysql_history_tables_min"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise MonitorError("mysql_history_tables_min must be an integer >= 1")
    for key in ("mysql_data_dir", "out"):
        if key in doc and (not isinstance(doc[key], str) or not doc[key].strip()):
            raise MonitorError(f"{key} must be a non-empty string")
    result = dict(doc)
    result.setdefault("mysql_history_tables_min", 1)
    result["api_url"] = doc["api_url"].rstrip("/")
    return result


def _default_http_get(url: str) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": "repobeagle-contabo-monitor/1"}
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return int(response.status), response.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(1024 * 1024)


def _default_run(cmd: list[str]) -> tuple[int, str, str]:
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} unavailable"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]} timed out"
    return result.returncode, result.stdout, result.stderr


def _default_disk_usage(path: str) -> Any:
    return shutil.disk_usage(path)


def _default_mysql_probe(dsn: str, database: str, min_tables: int) -> dict[str, Any]:
    try:
        conn = connect_mysql(dsn)
    except DBError as exc:
        message = str(exc)
        if "driver unavailable" in message:
            return {"ok": False, "reason": "mysql_driver_unavailable"}
        if "TLS is required" in message or "DSN" in message:
            return {"ok": False, "reason": "mysql_dsn_invalid"}
        return {"ok": False, "reason": "mysql_connection_failed"}
    try:
        row = conn.execute(
            "SELECT count(*) AS n FROM information_schema.tables WHERE table_schema=%s",
            (database,),
        ).fetchone()
        count = int(row["n"] if row else 0)
        if count < min_tables:
            return {"ok": False, "reason": "mysql_schema_missing", "tables": count}
        return {"ok": True, "tables": count}
    except Exception:
        return {"ok": False, "reason": "mysql_query_failed"}
    finally:
        conn.close()


def _read_heartbeat(data_dir: Path) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    path = data_dir / "heartbeat.json"
    if path.is_symlink() or not path.is_file():
        return None, {}, {"ok": False, "reason": "heartbeat_missing"}
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None, {}, {"ok": False, "reason": "heartbeat_invalid"}
    if not isinstance(doc, dict):
        return None, {}, {"ok": False, "reason": "heartbeat_invalid"}
    updated = doc.get("updated") or doc.get("heartbeat_at")
    components = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    if updated is None:
        return None, components, {"ok": False, "reason": "heartbeat_missing"}
    return updated, components, {"ok": True}


def _check_api(api_url: str, http_get: Callable[[str], tuple[int, bytes]]) -> dict[str, Any]:
    result: dict[str, Any] = {"ok": False, "livez": None, "readyz": None}
    for name in ("livez", "readyz"):
        try:
            status, body = http_get(f"{api_url}/{name}")
        except Exception:
            result["reason"] = f"{name}_unreachable"
            return result
        result[name] = status
        if status != 200:
            result["reason"] = f"{name}_status_{status}"
            return result
        try:
            doc = json.loads(body)
        except ValueError:
            result["reason"] = f"{name}_invalid_json"
            return result
        if not isinstance(doc, dict) or doc.get("ok") is not True:
            result["reason"] = f"{name}_not_ok"
            return result
        if name == "livez" and doc.get("live") is False:
            result["reason"] = "livez_not_live"
            return result
        if name == "readyz" and doc.get("ready") is False:
            result["reason"] = "readyz_not_ready"
            return result
        if name == "readyz":
            result["generation"] = doc.get("generation")
            result["cache_epoch"] = doc.get("cache_epoch")
    result["ok"] = True
    return result


def _check_backup(
    backup_dir: Path,
    signing_key_file: Path,
    *,
    max_age_hours: float,
    now_epoch: float,
) -> dict[str, Any]:
    if backup_dir.is_symlink() or not backup_dir.is_dir():
        return {"ok": False, "reason": "backup_dir_missing"}
    try:
        candidates = sorted(
            path
            for path in backup_dir.iterdir()
            if path.name.endswith(".manifest.json") and not path.is_symlink() and path.is_file()
        )
    except OSError:
        return {"ok": False, "reason": "backup_dir_unreadable"}
    if not candidates:
        return {"ok": False, "reason": "backup_missing"}
    manifest_path = candidates[-1]
    base = manifest_path.name[: -len(".manifest.json")]
    artifact_path = backup_dir / (base + ".tar.gz.gpg")
    signature_path = backup_dir / (base + ".manifest.sig")
    try:
        key = contabo_backup._read_signing_key(signing_key_file)
        manifest, _ = contabo_backup.load_signed_manifest(
            manifest_path, signature_path, signing_key=key
        )
        ciphertext = contabo_backup.verify_ciphertext(manifest, artifact_path)
    except contabo_backup.BackupError as exc:
        return {
            "ok": False,
            "reason": "backup_invalid",
            "detail": str(exc),
            "manifest": str(manifest_path),
        }
    try:
        created = (
            datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
            .astimezone(UTC)
            .timestamp()
        )
    except (ValueError, TypeError):
        return {"ok": False, "reason": "backup_timestamp_invalid"}
    if created > now_epoch + 300:
        return {"ok": False, "reason": "backup_timestamp_future"}
    age = now_epoch - created
    if age > float(max_age_hours) * 3600:
        return {
            "ok": False,
            "reason": "backup_stale",
            "age_seconds": int(age),
            "manifest": str(manifest_path),
        }
    return {
        "ok": True,
        "manifest": str(manifest_path),
        "artifact": str(artifact_path),
        "created_at": manifest["created_at"],
        "age_seconds": int(age),
        "ciphertext_sha256": ciphertext["sha256"],
    }


def _check_disk(
    paths: list[str],
    *,
    reserve_gib: float,
    disk_usage: Callable[[str], Any],
) -> dict[str, Any]:
    reserve_bytes = int(reserve_gib * GIB)
    results: dict[str, Any] = {}
    free_values: list[int] = []
    ok = True
    for raw in paths:
        try:
            usage = disk_usage(raw)
            free = int(usage.free)
        except OSError:
            results[raw] = {"ok": False, "reason": "path_unavailable"}
            ok = False
            continue
        path_ok = free >= reserve_bytes
        results[raw] = {"ok": path_ok, "free_bytes": free, "reserve_bytes": reserve_bytes}
        free_values.append(free)
        if not path_ok:
            ok = False
    return {
        "ok": ok,
        "free_bytes": min(free_values) if free_values else 0,
        "reserve_bytes": reserve_bytes,
        "paths": results,
    }


def _check_docker(
    config: dict[str, Any], run: Callable[[list[str]], tuple[int, str, str]]
) -> dict[str, Any]:
    image = config["docker_image"]
    network = config["docker_network"]
    digest = image.rsplit("@", 1)[1]
    rc, stdout, _ = run(
        ["docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image]
    )
    if rc != 0:
        return {"ok": False, "reason": "docker_image_missing"}
    platform = stdout.strip()
    if platform != config["expected_platform"]:
        return {
            "ok": False,
            "reason": "docker_image_platform_mismatch",
            "platform": platform,
            "expected_platform": config["expected_platform"],
        }
    rc, stdout, _ = run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image])
    if rc != 0:
        return {"ok": False, "reason": "docker_image_digest_unavailable"}
    try:
        repo_digests = json.loads(stdout)
    except ValueError:
        return {"ok": False, "reason": "docker_image_digest_invalid"}
    if not isinstance(repo_digests, list) or not any(
        isinstance(entry, str) and entry.endswith("@" + digest) for entry in repo_digests
    ):
        return {"ok": False, "reason": "docker_image_digest_mismatch"}
    rc, stdout, _ = run(
        [
            "docker",
            "network",
            "inspect",
            "--format",
            '{{.Internal}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}',
            network,
        ]
    )
    if rc != 0:
        return {"ok": False, "reason": "docker_network_missing"}
    if stdout.strip() != "true isolated":
        return {"ok": False, "reason": "docker_network_not_isolated"}
    return {"ok": True, "platform": platform, "network": network}


def _check_spec(config: dict[str, Any]) -> dict[str, Any]:
    path = Path(config["spec_path"])
    if path.is_symlink() or not path.is_file():
        return {"ok": False, "reason": "spec_missing"}
    try:
        spec = json.loads(path.read_bytes())
        isolation.validate_spec(spec)
        digest = specs.fingerprint(spec)
    except (OSError, ValueError):
        return {"ok": False, "reason": "spec_invalid"}
    if spec.get("platform") != config["expected_platform"]:
        return {
            "ok": False,
            "reason": "spec_platform_mismatch",
            "platform": spec.get("platform"),
        }
    if spec.get("image") != config["docker_image"]:
        return {"ok": False, "reason": "spec_image_mismatch"}
    if spec.get("network") != config["docker_network"]:
        return {"ok": False, "reason": "spec_network_mismatch"}
    return {
        "ok": True,
        "platform": spec["platform"],
        "image": spec["image"],
        "network": spec["network"],
        "spec_digest": digest,
    }


def _check_mysql_history(
    config: dict[str, Any], probe: Callable[[str, str, int], dict[str, Any]]
) -> dict[str, Any]:
    dsn_path = Path(config["mysql_history_dsn_file"])
    try:
        private = contabo_backup._private_file(dsn_path, "history monitor DSN file")
        dsn = private.read_text(encoding="utf-8").strip()
    except (contabo_backup.BackupError, OSError):
        return {"ok": False, "reason": "mysql_dsn_unavailable"}
    if not dsn:
        return {"ok": False, "reason": "mysql_dsn_unavailable"}
    try:
        result = probe(dsn, "repobeagle_history", int(config["mysql_history_tables_min"]))
    except Exception:
        return {"ok": False, "reason": "mysql_probe_failed"}
    if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
        return {"ok": False, "reason": "mysql_probe_invalid"}
    return {
        "ok": result["ok"],
        "tables": result.get("tables"),
        "reason": result.get("reason"),
    }


def collect(
    config: dict[str, Any],
    *,
    probes: dict[str, Callable[..., Any]] | None = None,
    now: datetime | float | str | None = None,
) -> dict[str, Any]:
    cfg = _validate_config(config)
    probes = probes or {}
    now_epoch = _now_epoch(now)
    now_iso = _iso(now_epoch)
    http_get = probes.get("http_get", _default_http_get)
    run = probes.get("run", _default_run)
    disk_usage = probes.get("disk_usage", _default_disk_usage)
    mysql_probe = probes.get("mysql_probe", _default_mysql_probe)

    heartbeat_updated, heartbeat_components, heartbeat_check = _read_heartbeat(
        Path(cfg["data_dir"])
    )
    api = _check_api(cfg["api_url"], http_get)
    mysql_catalog = {
        "ok": api["ok"],
        "via": "api_readyz",
        "reason": None if api["ok"] else api.get("reason"),
    }
    mysql_history = _check_mysql_history(cfg, mysql_probe)
    paths = [cfg["data_dir"], cfg["backup_dir"]]
    if cfg.get("mysql_data_dir"):
        paths.append(cfg["mysql_data_dir"])
    disk = _check_disk(paths, reserve_gib=cfg["disk_reserve_gib"], disk_usage=disk_usage)
    backup = _check_backup(
        Path(cfg["backup_dir"]),
        Path(cfg["signing_key_file"]),
        max_age_hours=cfg["backup_max_age_hours"],
        now_epoch=now_epoch,
    )
    docker = _check_docker(cfg, run)
    spec = _check_spec(cfg)
    checks = {
        "heartbeat": heartbeat_check,
        "api": api,
        "mysql_catalog": mysql_catalog,
        "mysql_history": mysql_history,
        "disk": disk,
        "backup": backup,
        "docker": docker,
        "spec": spec,
    }
    components = dict(heartbeat_components)
    components["heartbeat"] = {"ok": heartbeat_check["ok"]}
    components["storage"] = {"ok": disk["ok"], "free_bytes": disk["free_bytes"]}
    alert_doc = {
        "updated": heartbeat_updated,
        "components": components,
        "backup": backup,
    }
    alert_list = alerts.evaluate_alerts(
        alert_doc,
        alerts.AlertConfig(
            heartbeat_timeout_seconds=int(cfg["heartbeat_max_age_seconds"]),
            disk_reserve_gib=int(cfg["disk_reserve_gib"]),
        ),
        now=now_epoch,
    )
    reasons: list[str] = []
    for name, check in checks.items():
        if check.get("ok") is not True:
            reasons.append(f"{name}:{check.get('reason') or 'failed'}")
    reasons.extend(f"alert:{item['rule']}" for item in alert_list)
    return {
        "ok": all(check.get("ok") is True for check in checks.values()) and not alert_list,
        "checked_at": now_iso,
        "updated": heartbeat_updated,
        "checks": checks,
        "components": components,
        "alerts": alert_list,
        "reasons": sorted(set(reasons)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        config = json.loads(args.config.read_text(encoding="utf-8"))
        status = collect(config, now=args.now)
        out = (
            args.out
            if args.out is not None
            else (Path(config["out"]) if isinstance(config, dict) and config.get("out") else None)
        )
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            temp = out.with_name(out.name + ".tmp")
            temp.write_text(json.dumps(status, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            temp.chmod(0o600)
            temp.replace(out)
    except (MonitorError, OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(status, sort_keys=True, indent=2))
    return 0 if status["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
