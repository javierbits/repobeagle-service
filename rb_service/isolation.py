"""Run an approved image on a dedicated, operator-restricted Docker network."""

from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import time
import uuid

from .sources import revision, target

MAX_OUTPUT_BYTES = 32 * 1024 * 1024
GRACE_SECONDS = 5.0


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def bounded_run(
    cmd: list[str],
    *,
    timeout: float,
    max_bytes: int = MAX_OUTPUT_BYTES + 1,
) -> tuple[int, bytes]:
    """Run a command, reading stdout only up to the cap and stopping at timeout."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    deadline = time.monotonic() + max(0.1, float(timeout))
    selector = selectors.DefaultSelector()
    selector.register(fd, selectors.EVENT_READ)
    chunks: list[bytes] = []
    total = 0

    def read_available() -> bool:
        nonlocal total
        while True:
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                return True
            if not chunk:
                return False
            total += len(chunk)
            if total > max_bytes:
                return False
            chunks.append(chunk)

    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_process_group(proc.pid)
                proc.kill()
                try:
                    proc.wait(timeout=GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
                raise subprocess.TimeoutExpired(cmd, timeout)
            events = selector.select(min(0.5, remaining))
            if events:
                if not read_available():
                    _kill_process_group(proc.pid)
                    proc.kill()
                    try:
                        proc.wait(timeout=GRACE_SECONDS)
                    except subprocess.TimeoutExpired:
                        pass
                    if total > max_bytes:
                        raise ValueError("oversized worker output")
                    break
            if proc.poll() is not None:
                read_available()
                if total > max_bytes:
                    raise ValueError("oversized worker output")
                break
        remaining = max(1.0, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
        if total > max_bytes:
            raise ValueError("oversized worker output")
        return rc, b"".join(chunks)
    finally:
        selector.close()
        try:
            proc.stdout.close()
        except OSError:
            pass


def _kill_container(name: str) -> None:
    subprocess.run(
        ["docker", "kill", name],
        timeout=30,
        check=False,
        capture_output=True,
    )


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
    image_info = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image],
        check=True,
        capture_output=True,
        timeout=10,
    )
    actual_platform = image_info.stdout.decode("utf-8", "replace").strip()
    if spec.get("platform") and actual_platform != spec["platform"]:
        raise ValueError("worker image platform mismatch")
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
        "--label",
        f"repobeagle.job={name}",
        "--label",
        "repobeagle.managed=pilot",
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
        "--ulimit",
        "nofile=256:256",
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
        returncode, output = bounded_run(
            cmd, timeout=timeout, max_bytes=MAX_OUTPUT_BYTES + 1
        )
    except subprocess.TimeoutExpired:
        _kill_container(name)
        raise
    except ValueError:
        _kill_container(name)
        raise
    if returncode not in range(4) or len(output) > MAX_OUTPUT_BYTES:
        raise ValueError("worker failed or oversized output")
    return returncode, output
