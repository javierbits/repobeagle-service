"""Deploy the public main branch to the Contabo service when it advances.

The timer fetches origin/main without credentials, stages an immutable release
with rb_service.deploy, waits for active passes, migrates the state database
with the new release code, atomically switches current, and restarts the API
and previously active timers. It never overwrites uncommitted source files or
touches the data directory's platform-specific spec.json.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rb_service import deploy

DEFAULT_REMOTE = "https://github.com/javierbits/repobeagle-service.git"
DEFAULT_BRANCH = "main"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
RELEASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

TIMER_UNITS = (
    "repobeagle-discovery.timer",
    "repobeagle-admission.timer",
    "repobeagle-scan.timer",
    "repobeagle-staging.timer",
    "repobeagle-health.timer",
    "repobeagle-pipeline.timer",
    "repobeagle-public-projection.timer",
    "repobeagle-public-sync.timer",
    "repobeagle-contabo-monitor.timer",
    "repobeagle-contabo-backup.timer",
)
SERVICE_UNITS = tuple(unit.removesuffix(".timer") + ".service" for unit in TIMER_UNITS)
API_UNIT = "repobeagle-api.service"


class DeployError(RuntimeError):
    """Auto-deploy failed without claiming a successful release."""


def _env(*, extra: dict[str, str] | None = None) -> dict[str, str]:
    uid = os.getuid()
    env = {
        "HOME": str(Path.home()),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "XDG_RUNTIME_DIR": os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{uid}"),
        "DBUS_SESSION_BUS_ADDRESS": os.environ.get(
            "DBUS_SESSION_BUS_ADDRESS", f"unix:path=/run/user/{uid}/bus"
        ),
    }
    if extra:
        env.update(extra)
    return env


def _run(
    cmd: list[str],
    *,
    cwd: str | Path | None = None,
    timeout: float = 300,
    check: bool = True,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            env=_env(extra=extra_env),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DeployError(f"{cmd[0]} could not run: {exc}") from exc
    if check and result.returncode != 0:
        lines = (result.stderr or result.stdout).strip().splitlines()
        detail = lines[-1][:240] if lines else f"exit {result.returncode}"
        raise DeployError(f"{cmd[0]} failed: {detail}")
    return result


def _git(source_dir: Path, *args: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    return _run(
        ["git", "-C", str(source_dir), "-c", f"core.hooksPath={os.devnull}", *args],
        timeout=timeout,
    )


def fetch_main(
    source_dir: str | Path, *, remote: str = DEFAULT_REMOTE, branch: str = DEFAULT_BRANCH
) -> str:
    source = Path(source_dir)
    if source.is_symlink():
        raise DeployError("source directory must not be a symlink")
    if not (source / ".git").is_dir():
        if source.exists() and any(source.iterdir()):
            raise DeployError("source directory is not a git checkout")
        source.mkdir(parents=True, exist_ok=True, mode=0o700)
        _run(["git", "-c", f"core.hooksPath={os.devnull}", "init", "-q", str(source)])
        _git(source, "remote", "add", "origin", remote)
    else:
        _git(source, "remote", "set-url", "origin", remote)
    _git(source, "fetch", "--quiet", "--depth=1", "--no-tags", "origin", f"refs/heads/{branch}")
    commit = _git(source, "rev-parse", "FETCH_HEAD").stdout.strip()
    if not COMMIT_RE.fullmatch(commit):
        raise DeployError("fetched commit is not a full revision")
    _git(source, "checkout", "--quiet", "--force", "--detach", commit)
    _git(source, "clean", "-qffd")
    return commit


def deployed_commit(data_dir: str | Path) -> str | None:
    data = Path(data_dir)
    try:
        release_id = deploy.current_release_id(data)
        if release_id is None:
            return None
        manifest_path = data / "releases" / release_id / "release.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            return None
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(manifest, dict) or manifest.get("schema") != "service-release":
        return None
    commit = manifest.get("commit")
    return commit if isinstance(commit, str) and COMMIT_RE.fullmatch(commit) else None


def stage_release(
    source_dir: str | Path,
    data_dir: str | Path,
    commit: str,
    release_id: str,
) -> tuple[str, str]:
    if not COMMIT_RE.fullmatch(commit):
        raise DeployError("invalid commit")
    if not RELEASE_RE.fullmatch(release_id):
        raise DeployError("invalid release id")
    data = Path(data_dir)
    releases = data / "releases"
    if releases.is_symlink() or (releases.exists() and not releases.is_dir()):
        raise DeployError("releases root is not a managed directory")
    releases.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = releases / release_id
    if target.exists() or target.is_symlink():
        raise DeployError("release already exists: " + release_id)
    staging = Path(tempfile.mkdtemp(prefix=f".stage-{release_id}-", dir=releases))
    try:
        _run(
            [
                sys.executable,
                "-m",
                "rb_service.deploy",
                "stage",
                str(source_dir),
                str(staging),
                "--commit",
                commit,
            ],
            cwd=source_dir,
            extra_env={"PYTHONPATH": str(Path(source_dir).resolve())},
        )
        manifest = (staging / "release.json").read_bytes()
        digest = hashlib.sha256(manifest).hexdigest()
        os.rename(staging, target)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return release_id, digest


def _systemctl(*args: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    return _run(["systemctl", "--user", *args], timeout=timeout, check=False)


def capture_timer_states() -> dict[str, tuple[str, str]]:
    states: dict[str, tuple[str, str]] = {}
    for timer in TIMER_UNITS:
        active = _systemctl("is-active", timer).stdout.strip()
        enabled = _systemctl("is-enabled", timer).stdout.strip()
        if active == "unknown" or enabled == "not-found":
            continue
        states[timer] = (active, enabled)
    return states


def stop_timers(states: dict[str, tuple[str, str]]) -> None:
    for timer in states:
        result = _systemctl("stop", timer)
        if result.returncode != 0:
            raise DeployError(f"could not stop timer: {timer}")


def wait_services_inactive(timeout: float = 900) -> None:
    pending = set(SERVICE_UNITS)
    deadline = time.monotonic() + timeout
    while pending:
        for unit in list(pending):
            active = _systemctl("is-active", unit).stdout.strip()
            if active in ("", "inactive", "failed", "unknown"):
                pending.remove(unit)
        if not pending:
            return
        if time.monotonic() >= deadline:
            raise DeployError("active service passes did not finish before deploy")
        time.sleep(1)


def restore_timers(states: dict[str, tuple[str, str]]) -> list[str]:
    errors: list[str] = []
    for timer, (active, enabled) in states.items():
        if (
            enabled == "enabled"
            and _systemctl("is-enabled", timer).stdout.strip() != "enabled"
            and _systemctl("enable", timer).returncode != 0
        ):
            errors.append("enable " + timer)
        if active == "active" and _systemctl("start", timer).returncode != 0:
            errors.append("start " + timer)
    return errors


def _acquire_writer_lock(data: Path, timeout: float = 120) -> Any:
    handle = open(data / "writer.lock", "a+")  # noqa: SIM115 - held until switch completes
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return handle
        except BlockingIOError:
            if time.monotonic() >= deadline:
                handle.close()
                raise DeployError("writer lock is held by another process")
            time.sleep(0.5)


def migration_needed(data: Path, release_dir: Path) -> dict[str, Any]:
    code = (
        "import json,sqlite3,sys; "
        "from rb_service.db import LATEST_SCHEMA_VERSION; "
        "conn=sqlite3.connect(f'file:{sys.argv[1]}?mode=ro', uri=True); "
        "row=conn.execute(\"SELECT value FROM meta WHERE key='schema_version'\").fetchone(); "
        "print(json.dumps({'current': int(row[0]) if row and str(row[0]).isdigit() else None, "
        "'latest': LATEST_SCHEMA_VERSION}, sort_keys=True))"
    )
    result = _run(
        [sys.executable, "-c", code, str(data / "state.sqlite3")],
        cwd=release_dir,
        timeout=60,
        extra_env={"PYTHONPATH": str(release_dir.resolve())},
    )
    try:
        doc = json.loads(result.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError) as exc:
        raise DeployError("schema check returned invalid output") from exc
    if (
        not isinstance(doc, dict)
        or not isinstance(doc.get("current"), int)
        or not isinstance(doc.get("latest"), int)
    ):
        return {"required": True}
    if doc["current"] > doc["latest"]:
        raise DeployError("database schema is newer than the release")
    return {"required": doc["current"] < doc["latest"], "schema_version": doc["current"]}


def run_migration(data: Path, release_dir: Path) -> dict[str, Any]:
    code = (
        "import json,sys; from rb_service.migrate import migrate; "
        "print(json.dumps(migrate(sys.argv[1], True), sort_keys=True))"
    )
    result = _run(
        [sys.executable, "-c", code, str(data / "state.sqlite3")],
        cwd=release_dir,
        timeout=600,
        extra_env={"PYTHONPATH": str(release_dir.resolve())},
    )
    try:
        doc = json.loads(result.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError) as exc:
        raise DeployError("migration returned invalid output") from exc
    if not isinstance(doc, dict):
        raise DeployError("migration returned invalid output")
    return doc


def _restore_migration_backup(data: Path, migration: dict[str, Any]) -> None:
    backup = migration.get("backup")
    if not isinstance(backup, str) or not backup:
        return
    path = Path(backup)
    if path.is_symlink() or not path.is_file():
        raise DeployError("migration backup is missing")
    state = data / "state.sqlite3"
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(state) + suffix)
        if sidecar.exists():
            sidecar.unlink()
    temp = data / f".state-restore-{os.getpid()}"
    shutil.copyfile(path, temp)
    os.chmod(temp, 0o600)
    os.replace(temp, state)


def _switch_release(data: Path, release_id: str, digest: str, release_dir: Path) -> None:
    _run(
        [
            sys.executable,
            "-m",
            "rb_service.deploy",
            "switch",
            str(data),
            release_id,
            "--expected-manifest-digest",
            digest,
        ],
        cwd=release_dir,
        extra_env={"PYTHONPATH": str(release_dir.resolve())},
    )


def _record_deploy(data: Path, record: dict[str, Any]) -> None:
    path = data / "autodeploy.json"
    raw = json.dumps(record, sort_keys=True, indent=2).encode()
    temp = data / f".autodeploy-{os.getpid()}.tmp"
    temp.write_bytes(raw)
    os.chmod(temp, 0o600)
    os.replace(temp, path)


def _restart_api() -> None:
    active = _systemctl("is-active", API_UNIT).stdout.strip()
    if active in ("active", "activating"):
        _run(["systemctl", "--user", "restart", API_UNIT], timeout=60)


def _release_id(commit: str) -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{commit[:7]}"


def deploy_main(
    *,
    data_dir: str | Path,
    source_dir: str | Path,
    remote: str = DEFAULT_REMOTE,
    branch: str = DEFAULT_BRANCH,
    release_id: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    data = Path(data_dir).resolve()
    if not (data / "state.sqlite3").is_file():
        raise DeployError("state database is missing")
    commit = fetch_main(source_dir, remote=remote, branch=branch)
    current = deployed_commit(data)
    if current == commit:
        return {
            "status": "unchanged",
            "commit": commit,
            "release_id": deploy.current_release_id(data),
        }
    release = release_id or _release_id(commit)
    if dry_run:
        return {
            "status": "would_deploy",
            "commit": commit,
            "release_id": release,
            "current": current,
        }
    staged_id, digest = stage_release(source_dir, data, commit, release)
    release_dir = data / "releases" / staged_id
    previous_release = deploy.current_release_id(data)
    schema = migration_needed(data, release_dir)
    if not schema.get("required"):
        migration = {"current": True, "schema_version": schema.get("schema_version")}
        try:
            _switch_release(data, staged_id, digest, release_dir)
            _record_deploy(
                data,
                {
                    "schema": "contabo-autodeploy",
                    "schema_version": 1,
                    "release_id": staged_id,
                    "commit": commit,
                    "previous_release": previous_release,
                    "deployed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "migration": migration,
                },
            )
        except Exception:
            shutil.rmtree(release_dir, ignore_errors=True)
            raise
        _restart_api()
        return {
            "status": "deployed",
            "commit": commit,
            "release_id": staged_id,
            "previous_release": previous_release,
            "migration": migration,
        }
    states = capture_timer_states()
    lock = None
    switched = False
    migration: dict[str, Any] = {}
    try:
        stop_timers(states)
        wait_services_inactive()
        lock = _acquire_writer_lock(data)
        migration = run_migration(data, release_dir)
        try:
            _switch_release(data, staged_id, digest, release_dir)
            switched = True
        except Exception:
            _restore_migration_backup(data, migration)
            raise
        _record_deploy(
            data,
            {
                "schema": "contabo-autodeploy",
                "schema_version": 1,
                "release_id": staged_id,
                "commit": commit,
                "previous_release": previous_release,
                "deployed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "migration": migration,
            },
        )
    except Exception:
        if lock is not None:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()
            lock = None
        if not switched:
            shutil.rmtree(release_dir, ignore_errors=True)
        restore_errors = restore_timers(states)
        if restore_errors:
            raise DeployError(
                "deploy failed and timers did not restart: " + ", ".join(restore_errors)
            )
        raise
    else:
        if lock is not None:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()
        errors: list[str] = []
        try:
            _restart_api()
        except DeployError as exc:
            errors.append(str(exc))
        errors.extend(restore_timers(states))
        if errors:
            raise DeployError("deployed but restart was incomplete: " + "; ".join(errors))
    return {
        "status": "deployed",
        "commit": commit,
        "release_id": staged_id,
        "previous_release": previous_release,
        "migration": migration,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path.home() / ".local/share/repobeagle-service",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=Path.home() / ".local/share/repobeagle-service-deploy/src",
    )
    parser.add_argument("--remote", default=DEFAULT_REMOTE)
    parser.add_argument("--branch", default=DEFAULT_BRANCH)
    parser.add_argument("--release-id")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = deploy_main(
            data_dir=args.data_dir,
            source_dir=args.source_dir,
            remote=args.remote,
            branch=args.branch,
            release_id=args.release_id,
            dry_run=args.dry_run,
        )
    except DeployError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
