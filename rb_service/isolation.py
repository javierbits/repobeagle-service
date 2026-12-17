"""Run an approved image on a dedicated, operator-restricted Docker network."""

import re
import subprocess
import uuid

from .sources import revision, target


def isolated(repo, sha, spec, timeout):
    image = spec["image"]
    network = spec["network"]
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[0-9a-f]{64}", image):
        raise ValueError("digest-pinned worker image required")
    if not re.fullmatch(r"rb-restricted-[a-z0-9-]+", network):
        raise ValueError("dedicated egress-filtered Docker network required")
    if spec["profile"] not in ("strict", "balanced", "relaxed"):
        raise ValueError("invalid profile")
    proxy = spec.get("proxy")
    if not isinstance(proxy, str) or not re.fullmatch(
        r"http://[a-z0-9][a-z0-9.-]*:[0-9]{1,5}", proxy
    ):
        raise ValueError("spec requires an internal egress proxy without credentials")
    info = subprocess.run(
        ["docker", "network", "inspect", "--format", "{{.Internal}}", network],
        check=True,
        capture_output=True,
        timeout=10,
    )
    if info.stdout.strip() != b"true":
        raise ValueError("worker network must be internal")
    action = spec["args"]
    if (
        len(action) != 3
        or action[:2] != ["--consumer", "--action"]
        or action[2]
        not in ("load", "open", "execute", "download", "install", "extract")
    ):
        raise ValueError("expected an explicit consumer action")
    name = "rb-job-" + uuid.uuid4().hex
    script = 'python3 /opt/repobeagle/repobeagle.py scan "$@" --no-docker --json /tmp/result.json >/dev/null 2>&1; rc=$?; head -c 33554433 /tmp/result.json || exit 4; exit "$rc"'
    cmd = [
        "docker",
        "run",
        "--rm",
        "--pull=never",
        "--name",
        name,
        "--network",
        network,
        "--env",
        f"https_proxy={proxy}",
        "--env",
        f"http_proxy={proxy}",
        "--env",
        "NO_PROXY=",
        "--env",
        "no_proxy=",
        "--user",
        "10001",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=2g",
        "--cpus=2",
        "--pids-limit=128",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=1g,mode=1777",
        "--log-driver=none",
        "--env",
        "BEAGLE_NO_UPDATE_CHECK=1",
        "--env",
        "NVIDIA_VISIBLE_DEVICES=void",
        "--entrypoint",
        "/bin/sh",
        image,
        "-c",
        script,
        "worker",
        target(repo),
        "--ref",
        revision(sha),
        *action,
    ]
    if spec["profile"] != "balanced":
        cmd.append("--" + spec["profile"])
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(
            ["docker", "kill", name], timeout=30, check=False, capture_output=True
        )
        raise
    if proc.returncode not in range(4) or len(proc.stdout) > 32 * 1024 * 1024:
        raise ValueError("worker failed or oversized output")
    return proc.returncode, proc.stdout
