"""Qualify the Contabo scanner image as linux/amd64 on an isolated network.

Read-only Docker inspection only: no pulls, container starts or scans. Live
qualification is performed later after the target is confirmed and the image
is present locally. Failures write no qualification output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from rb_service import isolation, specs

IMAGE_RE = re.compile(r"^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$")
NETWORK_RE = re.compile(r"^rb-restricted-[a-z0-9-]+$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
EXPECTED_PLATFORM = "linux/amd64"


class ImageCheckError(RuntimeError):
    """Image qualification failed with an actionable reason."""


def _default_runner(cmd: list[str]) -> tuple[int, str, str]:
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


def _inspect(
    runner: Callable[[list[str]], tuple[int, str, str]],
    cmd: list[str],
    *,
    label: str,
) -> str:
    rc, stdout, _stderr = runner(cmd)
    if rc != 0:
        raise ImageCheckError(f"{label} failed (exit {rc}); image/network may not be present")
    return stdout.strip()


def check_image(
    image: str,
    *,
    spec: dict[str, Any],
    network: str | None = None,
    expected_platform: str = EXPECTED_PLATFORM,
    runner: Callable[[list[str]], tuple[int, str, str]] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if not isinstance(image, str) or not IMAGE_RE.fullmatch(image):
        raise ImageCheckError("image must be digest-pinned as repo@sha256:<64 hex>")
    if expected_platform != EXPECTED_PLATFORM:
        raise ImageCheckError(f"expected platform must be {EXPECTED_PLATFORM}")
    try:
        isolation.validate_spec(spec)
    except ValueError as exc:
        raise ImageCheckError(f"invalid worker specification: {exc}") from exc
    if spec.get("image") != image:
        raise ImageCheckError("spec image does not match qualified image")
    spec_platform = spec.get("platform")
    if spec_platform != EXPECTED_PLATFORM:
        raise ImageCheckError(
            f"spec platform is {spec_platform!r}; expected {EXPECTED_PLATFORM!r} for amd64 staging"
        )
    spec_network = spec.get("network")
    if network is None:
        network = spec_network
    if not isinstance(network, str) or not NETWORK_RE.fullmatch(network):
        raise ImageCheckError("network must be a dedicated rb-restricted-* network")
    if network != spec_network:
        raise ImageCheckError("network does not match worker specification")
    digest = image.rsplit("@", 1)[1]
    run = runner or _default_runner

    platform = _inspect(
        run,
        ["docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image],
        label="docker image inspect",
    )
    if platform != EXPECTED_PLATFORM:
        raise ImageCheckError(
            f"worker image platform mismatch: expected {EXPECTED_PLATFORM}, found {platform or 'empty'}"
        )
    image_id = _inspect(
        run,
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        label="docker image inspect id",
    )
    if not IMAGE_ID_RE.fullmatch(image_id):
        raise ImageCheckError("docker image inspect returned an invalid image id")
    repo_digests_raw = _inspect(
        run,
        ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image],
        label="docker image inspect digests",
    )
    try:
        repo_digests = json.loads(repo_digests_raw)
    except ValueError as exc:
        raise ImageCheckError("docker image inspect returned invalid RepoDigests") from exc
    if not isinstance(repo_digests, list) or not all(isinstance(x, str) for x in repo_digests):
        raise ImageCheckError("docker image inspect returned invalid RepoDigests")
    if not any(entry.endswith("@" + digest) for entry in repo_digests):
        raise ImageCheckError(
            "image repo digest not recorded; pull and verify the digest before qualification"
        )
    network_state = _inspect(
        run,
        [
            "docker",
            "network",
            "inspect",
            "--format",
            '{{.Internal}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}',
            network,
        ],
        label="docker network inspect",
    )
    if network_state != "true isolated":
        raise ImageCheckError("network must be internal with an isolated gateway")
    checked = now if now is not None else datetime.now(UTC)
    if checked.tzinfo is None:
        checked = checked.replace(tzinfo=UTC)
    doc: dict[str, Any] = {
        "ok": True,
        "checked_at": checked.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image": image,
        "image_id": image_id,
        "repo_digests": repo_digests,
        "platform": platform,
        "expected_platform": expected_platform,
        "network": network,
        "network_internal": True,
        "gateway_isolated": True,
        "spec_digest": specs.fingerprint(spec),
        "qualification_action": spec["args"][2],
        "arm64_image_rejected": True,
    }
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    doc["qualification_digest"] = hashlib.sha256(canonical).hexdigest()
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--network")
    parser.add_argument("--expected-platform", default=EXPECTED_PLATFORM)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        spec = json.loads(args.spec.read_text(encoding="utf-8"))
        now = None
        if args.now:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", args.now):
                raise ImageCheckError("--now must be an ISO-8601 UTC timestamp ending in Z")
            now = datetime.fromisoformat(args.now.replace("Z", "+00:00")).astimezone(UTC)
        result = check_image(
            args.image,
            spec=spec,
            network=args.network,
            expected_platform=args.expected_platform,
            now=now,
        )
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            temp = args.out.with_name(args.out.name + ".tmp")
            temp.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            temp.chmod(0o600)
            temp.replace(args.out)
    except (ImageCheckError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
