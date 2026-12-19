"""Run an approved image on a dedicated, operator-restricted Docker network."""

from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .sources import revision, target

MAX_OUTPUT_BYTES = 32 * 1024 * 1024
GRACE_SECONDS = 5.0
RELAY_PORT = 3128
ACTIONS = ("load", "open", "execute", "download", "install", "extract")
TOKEN_PATTERN = re.compile(r"[^\s\x00-\x1f=]+")


def _read_token_file(path: str | Path | None) -> str | None:
    if path is None:
        return None
    candidate = Path(path).expanduser()
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return None
        raw = candidate.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not raw or len(raw) > 4096 or not TOKEN_PATTERN.fullmatch(raw):
        return None
    return raw


@contextmanager
def _worker_env_file():
    """Pass provider tokens via a private --env-file, never argv or logs."""
    entries: list[tuple[str, str]] = []
    hf_path = os.environ.get("RB_HF_TOKEN_FILE")
    if hf_path is None:
        hf_path = str(Path.home() / ".cache" / "huggingface" / "token")
    hf = _read_token_file(hf_path)
    if hf:
        entries.extend((("HF_TOKEN", hf), ("HUGGING_FACE_HUB_TOKEN", hf)))
    for env_key, names in (
        ("RB_MODELSCOPE_TOKEN_FILE", ("MODELSCOPE_API_TOKEN",)),
        ("RB_GITHUB_TOKEN_FILE", ("GITHUB_TOKEN", "GH_TOKEN")),
    ):
        token = _read_token_file(os.environ.get(env_key))
        if token:
            entries.extend((name, token) for name in names)
    if not entries:
        yield None
        return
    fd, name = tempfile.mkstemp(prefix="rb-worker-env-", suffix=".env")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for key, value in entries:
                handle.write(f"{key}={value}\n")
        yield name
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass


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


def _validate_spec(spec: dict) -> tuple[str, str, str, str, int]:
    image = spec["image"]
    network = spec["network"]
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[0-9a-f]{64}", image):
        raise ValueError("digest-pinned worker image required")
    if not re.fullmatch(r"rb-restricted-[a-z0-9-]+", network):
        raise ValueError("dedicated egress-filtered Docker network required")
    if spec["profile"] not in ("strict", "balanced", "relaxed"):
        raise ValueError("invalid profile")
    proxy = spec.get("proxy")
    match = (
        re.fullmatch(r"http://([a-z0-9][a-z0-9.-]*):([0-9]{1,5})", proxy)
        if isinstance(proxy, str)
        else None
    )
    if not match:
        raise ValueError("spec requires an internal egress proxy without credentials")
    port = int(match.group(2))
    if port != RELAY_PORT:
        raise ValueError(f"spec proxy must use supported relay port {RELAY_PORT}")
    return image, network, str(spec["profile"]), match.group(1), port


def validate_spec(spec: dict) -> dict:
    """Validate a complete isolated worker specification before claiming work."""
    if not isinstance(spec, dict):
        raise ValueError("worker specification must be an object")
    for field in (
        "image",
        "network",
        "profile",
        "proxy",
        "platform",
        "ruleset",
        "policy",
        "selection",
    ):
        if not isinstance(spec.get(field), str) or not spec[field].strip():
            raise ValueError(f"worker specification missing {field}")
    _image, _network, _profile, _host, _port = _validate_spec(spec)
    args = spec.get("args")
    if (
        not isinstance(args, list)
        or len(args) != 3
        or args[:2] != ["--consumer", "--action"]
        or args[2] not in ACTIONS
    ):
        raise ValueError("expected an explicit consumer action")
    if "action" in spec and spec.get("action") != args[2]:
        raise ValueError("spec action must match consumer action")
    from . import specs

    if "schema_version" in spec:
        version = spec.get("schema_version")
        if isinstance(version, bool) or not isinstance(version, int) or version != 2:
            raise ValueError("unsupported worker specification schema_version")
        specs.v2_canonical_document(spec)
    else:
        toolchain = spec.get("toolchain")
        if not isinstance(toolchain, str) or not toolchain.strip():
            raise ValueError("worker specification missing toolchain")
        specs.fingerprint_v1(spec)
    return spec


def _inspect_environment(image: str, network: str, spec: dict) -> None:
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
        [
            "docker",
            "network",
            "inspect",
            "--format",
            '{{.Internal}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}',
            network,
        ],
        check=True,
        capture_output=True,
        timeout=10,
    )
    if info.stdout.strip() != b"true isolated":
        raise ValueError("worker network must be internal with isolated gateway mode")


def _relay_script() -> str:
    path = Path(__file__).resolve().parent.parent / "ops" / "relay.py"
    if not path.is_file():
        raise ValueError("missing relay script")
    return path.read_text(encoding="utf-8")


def start_relay(spec: dict) -> dict:
    """Start a unique relay container with the spec's proxy network alias."""
    image, network, _profile, host, port = _validate_spec(spec)
    _inspect_environment(image, network, spec)
    name = f"rb-pilot-relay-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    script = _relay_script()
    container_id = None
    run_attempted = False
    try:
        run_attempted = True
        started = subprocess.run(
            [
                "docker",
                "run",
                "--pull=never",
                "-d",
                "--name",
                name,
                "--label",
                "repobeagle.pilot=relay",
                "--network",
                network,
                "--network-alias",
                host,
                "--env",
                "NVIDIA_VISIBLE_DEVICES=void",
                "--user",
                "10001",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=64",
                "--memory=256m",
                "--cpus=0.5",
                "--log-driver=none",
                "--entrypoint",
                "python3",
                image,
                "-I",
                "-c",
                "import time;time.sleep(240)",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        container_id = started.stdout.strip()
        if not container_id:
            raise ValueError("relay container did not start")
        bind = subprocess.run(
            [
                "docker",
                "inspect",
                "-f",
                f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}',
                container_id,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        if not bind:
            raise ValueError("relay internal address missing")
        subprocess.run(
            ["docker", "network", "connect", "bridge", container_id],
            check=True,
            capture_output=True,
            timeout=10,
        )
        subprocess.run(
            [
                "docker",
                "exec",
                "-d",
                "-e",
                f"BIND={bind}",
                container_id,
                "python3",
                "-I",
                "-c",
                script,
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
        probe = (
            "import socket,sys,time\n"
            "for _ in range(25):\n"
            "    try:\n"
            "        socket.create_connection((sys.argv[1],int(sys.argv[2])),1).close()\n"
            "        sys.exit(0)\n"
            "    except OSError:\n"
            "        time.sleep(.1)\n"
            "sys.exit(1)\n"
        )
        if (
            subprocess.run(
                ["docker", "exec", container_id, "python3", "-I", "-c", probe, bind, str(port)],
                check=False,
                capture_output=True,
                timeout=10,
            ).returncode
            != 0
        ):
            raise ValueError("relay did not become ready")
        return {"name": name, "id": container_id, "bind": bind, "host": host}
    except Exception as exc:
        cleanup_error = None
        if container_id or run_attempted:
            try:
                relay_ref = {"name": name}
                if container_id:
                    relay_ref["id"] = container_id
                stop_relay(relay_ref)
            except Exception as cleanup_exc:
                cleanup_error = cleanup_exc
        if cleanup_error is not None:
            raise RuntimeError(
                f"relay startup failed: {exc}; cleanup failed: {cleanup_error}"
            ) from exc
        raise


def _relay_absent(ref: str) -> bool:
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.Id}}", ref],
            check=False,
            capture_output=True,
            timeout=10,
        )
    except Exception:
        return False
    if result.returncode == 0 or result.stdout:
        return False
    stderr = (result.stderr or b"").decode("utf-8", "replace")
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    if len(lines) != 1:
        return False
    line = lines[0]
    lower = line.lower()
    for prefix in ("error: ", "error response from daemon: "):
        if lower.startswith(prefix):
            line = line[len(prefix) :].strip()
            lower = line.lower()
            break
    for label in ("no such container: ", "no such object: "):
        if lower.startswith(label):
            return line[len(label) :] == ref
    return False


def stop_relay(relay: dict) -> None:
    container_id = relay.get("id")
    name = relay.get("name")
    ref = name or container_id
    stop_error = None
    if container_id:
        try:
            stopped = subprocess.run(
                ["docker", "stop", "--time", "2", container_id],
                check=False,
                capture_output=True,
                timeout=10,
            )
            if stopped.returncode != 0:
                stop_error = RuntimeError(
                    f"docker stop failed for relay {container_id} (exit {stopped.returncode})"
                )
        except Exception as exc:
            stop_error = exc
    remove_error = None
    if ref:
        try:
            removed = subprocess.run(
                ["docker", "rm", "-f", ref],
                check=False,
                capture_output=True,
                timeout=10,
            )
            if removed.returncode != 0 and not _relay_absent(ref):
                remove_error = RuntimeError(
                    f"docker rm failed for relay {ref} (exit {removed.returncode})"
                )
        except Exception as exc:
            if not _relay_absent(ref):
                remove_error = exc
    if remove_error is not None:
        if stop_error is not None:
            raise RuntimeError(
                f"relay cleanup failed: stop={stop_error}; remove={remove_error}"
            ) from remove_error
        raise RuntimeError(f"relay cleanup failed: {remove_error}") from remove_error


@contextmanager
def relay_for(spec: dict):
    relay = start_relay(spec)
    try:
        yield relay
    finally:
        stop_relay(relay)


def isolated(repo, sha, spec, timeout):
    image, network, _profile, _host, _port = _validate_spec(spec)
    proxy = spec["proxy"]
    _inspect_environment(image, network, spec)
    action = spec["args"]
    if (
        len(action) != 3
        or action[:2] != ["--consumer", "--action"]
        or action[2] not in ("load", "open", "execute", "download", "install", "extract")
    ):
        raise ValueError("expected an explicit consumer action")
    name = "rb-job-" + uuid.uuid4().hex
    script = 'python3 /opt/repobeagle/repobeagle.py scan "$@" --no-docker --json /tmp/result.json >/dev/null 2>&1; rc=$?; head -c 33554433 /tmp/result.json || exit 4; exit "$rc"'
    with _worker_env_file() as env_file:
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
        ]
        if env_file:
            cmd.extend(["--env-file", env_file])
        cmd.extend(
            [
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
        )
        if spec["profile"] != "balanced":
            cmd.append("--" + spec["profile"])
        try:
            returncode, output = bounded_run(cmd, timeout=timeout, max_bytes=MAX_OUTPUT_BYTES + 1)
        except subprocess.TimeoutExpired:
            _kill_container(name)
            raise
        except ValueError:
            _kill_container(name)
            raise
    if returncode not in range(4) or len(output) > MAX_OUTPUT_BYTES:
        raise ValueError("worker failed or oversized output")
    return returncode, output
