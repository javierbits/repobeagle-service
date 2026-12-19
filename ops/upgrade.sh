#!/bin/bash
# Versioned release upgrade/rollback for the RepoBeagle service.
# Usage: bash ops/upgrade.sh upgrade --backup-dir DIR [--data-dir DIR] [--observer-dir DIR] [--commit SHA] [--release-id ID]
#        bash ops/upgrade.sh rollback --release-id ID [--data-dir DIR] [--restore-backup]
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
repo_root=$(cd "$(dirname "$0")/.." && pwd)
export PYTHONPATH="$repo_root"
cmd=${1:-upgrade}
shift || true
data_dir=$HOME/.local/share/repobeagle-service
backup_dir=""
observer_dir=""
commit=$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || echo unknown)
release_id=""
restore_backup_flag=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --data-dir) data_dir=$2; shift 2 ;;
    --backup-dir) backup_dir=$2; shift 2 ;;
    --observer-dir) observer_dir=$2; shift 2 ;;
    --commit) commit=$2; shift 2 ;;
    --release-id) release_id=$2; shift 2 ;;
    --restore-backup) restore_backup_flag=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
units=$HOME/.config/systemd/user
service_units=(repobeagle-discovery.service repobeagle-admission.service \
  repobeagle-scan.service repobeagle-staging.service repobeagle-deploy.service \
  repobeagle-live.service repobeagle-health.service repobeagle-pilot.service)
timer_units=(repobeagle-discovery.timer repobeagle-admission.timer \
  repobeagle-scan.timer repobeagle-staging.timer repobeagle-deploy.timer \
  repobeagle-live.timer repobeagle-health.timer repobeagle-pilot.timer)
timers_stopped=0
switched=0
migration_done=0
safe_to_restart=1
backup_path=""
backup_inventory_digest=""
schema_before=""
schema_after=""
previous_release=""
rollback_previous_release=""
rollback_dir=""
modes_before=0
timer_state_file=""
units_backup_file=""
staging_name=""
release_root=""
data_real_root=""
data_fd=""
release_fd=""
release_dir_fd=""
created_log=""
curated_was_empty=0
curated_marker_meta=""

has_systemctl() {
  command -v systemctl >/dev/null 2>&1
}

capture_timer_state() {
  timer_state_file=$(mktemp "$data_dir/.timer-state-XXXXXX") || return 1
  if has_systemctl; then
    for timer in "${timer_units[@]}"; do
      active=$(systemctl --user is-active "$timer" 2>/dev/null || true)
      enabled=$(systemctl --user is-enabled "$timer" 2>/dev/null || true)
      printf '%s\t%s\t%s\n' "$timer" "$active" "$enabled" >> "$timer_state_file"
    done
  fi
}

stop_units_tolerate_missing() {
  local unit state rc=0
  for unit in "$@"; do
    if ! systemctl --user stop "$unit" >/dev/null 2>&1; then
      state=$(systemctl --user show "$unit" -p LoadState --value 2>/dev/null || true)
      if [[ "$state" != "not-found" && "$state" != "masked" ]]; then
        rc=1
      fi
    fi
  done
  return "$rc"
}

restore_previous_timers() {
  local rc=0
  if has_systemctl && [[ -n "$timer_state_file" && -f "$timer_state_file" ]]; then
    systemctl --user daemon-reload >/dev/null 2>&1 || rc=1
    while IFS=$'\t' read -r unit active enabled; do
      [[ -n "$unit" ]] || continue
      if [[ "$enabled" == "not-found" || "$active" == "unknown" ]]; then
        continue
      fi
      if [[ "$enabled" == "enabled" ]]; then
        systemctl --user enable "$unit" >/dev/null 2>&1 || rc=1
      else
        systemctl --user disable "$unit" >/dev/null 2>&1 || rc=1
      fi
      if [[ "$active" == "active" ]]; then
        systemctl --user start "$unit" >/dev/null 2>&1 || rc=1
      else
        systemctl --user stop "$unit" >/dev/null 2>&1 || rc=1
      fi
    done < "$timer_state_file"
    if [[ $rc -ne 0 ]]; then
      stop_units_tolerate_missing "${timer_units[@]}" "${service_units[@]}" || true
    fi
  fi
  if [[ -n "$timer_state_file" ]]; then
    rm -f "$timer_state_file"
  fi
  return "$rc"
}

quiesce_for_compensation() {
  local unit status
  if has_systemctl; then
    if ! stop_units_tolerate_missing "${timer_units[@]}" "${service_units[@]}"; then
      return 1
    fi
    for unit in "${service_units[@]}"; do
      status=$(systemctl --user is-active "$unit" 2>/dev/null || true)
      if [[ "$status" != "inactive" ]]; then
        return 1
      fi
    done
  fi
  if ! flock -n 9; then
    return 1
  fi
  return 0
}

resolve_release_root() {
  local mode=${1:-} data_real releases releases_real
  data_real=$(cd "$data_dir" && pwd -P) || return 1
  releases="$data_dir/releases"
  if [[ -L "$releases" ]]; then
    echo "releases root must not be a symlink" >&2
    return 1
  fi
  if [[ -e "$releases" && ! -d "$releases" ]]; then
    echo "releases root is not a directory" >&2
    return 1
  fi
  if [[ ! -d "$releases" ]]; then
    if [[ "$mode" != "create" ]]; then
      echo "releases root missing" >&2
      return 1
    fi
    mkdir -p "$releases"
    if [[ -L "$releases" || ! -d "$releases" ]]; then
      echo "releases root is not a managed directory" >&2
      return 1
    fi
  fi
  releases_real=$(cd "$releases" && pwd -P) || return 1
  if [[ "$releases_real" != "$data_real/releases" ]]; then
    echo "releases root escapes data directory" >&2
    return 1
  fi
  release_root=$releases_real
  data_real_root=$data_real
  return 0
}

verify_dir_fd() {
  python3 - "$1" "$2" "$3" <<'PY'
import os
import sys

root, fd, message = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    path_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
except OSError:
    raise SystemExit(message)
try:
    if not os.path.samestat(os.fstat(fd), os.fstat(path_fd)):
        raise SystemExit(message)
finally:
    os.close(path_fd)
PY
}

verify_release_root_fd() {
  verify_dir_fd "$release_root" "$release_fd" "releases root changed during validation"
}

verify_data_root_fd() {
  verify_dir_fd "$data_real_root" "$data_fd" "data directory changed during validation"
}

open_release_root_fd() {
  exec {release_fd}<"$release_root" || return 1
  verify_release_root_fd
}

verify_named_release_fd() {
  local name=$1 dir_fd=$2
  python3 - "$release_fd" "$name" "$dir_fd" <<'PY'
import os
import sys

root_fd, name, dir_fd = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
try:
    path_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
except OSError:
    raise SystemExit("release directory changed during validation")
try:
    if not os.path.samestat(os.fstat(dir_fd), os.fstat(path_fd)):
        raise SystemExit("release directory changed during validation")
finally:
    os.close(path_fd)
PY
}

rollback_bound() {
  local target=$1 fd digest rc
  exec {fd}<"$release_root/$target" || return 1
  if ! verify_named_release_fd "$target" "$fd"; then
    exec {fd}<&- 2>/dev/null || true
    return 1
  fi
  digest=$(release_manifest_digest "/proc/self/fd/$fd") || {
    exec {fd}<&- 2>/dev/null || true
    return 1
  }
  python3 -m rb_service.deploy rollback "$data_dir" "$target" \
    --expected-manifest-digest "$digest" --expected-fd "$fd" >/dev/null 2>&1
  rc=$?
  exec {fd}<&- 2>/dev/null || true
  return "$rc"
}

verify_release_dir_fd() {
  local name=$1
  python3 - "$release_fd" "$name" "$release_dir_fd" <<'PY'
import os
import sys

root_fd, name, dir_fd = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
try:
    path_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
except OSError:
    raise SystemExit("release directory changed during validation")
try:
    if not os.path.samestat(os.fstat(dir_fd), os.fstat(path_fd)):
        raise SystemExit("release directory changed during validation")
finally:
    os.close(path_fd)
PY
}

open_release_dir_fd() {
  local name=$1
  exec {release_dir_fd}<"$release_root/$name" || return 1
  verify_release_dir_fd "$name"
}

open_data_root_fd() {
  exec {data_fd}<"$data_real_root" || return 1
  verify_data_root_fd
}

create_staging_fd() {
  python3 - "$data_fd" "$release_id" <<'PY'
import os
import secrets
import sys

fd, rid = int(sys.argv[1]), sys.argv[2]
for _ in range(64):
    name = f".release-stage-{rid}-{secrets.token_hex(6)}"
    try:
        os.mkdir(name, 0o700, dir_fd=fd)
    except FileExistsError:
        continue
    print(name)
    break
else:
    raise SystemExit("could not allocate staging directory")
PY
}

remove_staging_fd() {
  if [[ -z "$staging_name" || -z "$data_fd" ]]; then
    return 0
  fi
  python3 - "$data_fd" "$staging_name" <<'PY'
import os
import shutil
import stat
import sys

fd, name = int(sys.argv[1]), sys.argv[2]
try:
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
except FileNotFoundError:
    raise SystemExit(0)
if stat.S_ISDIR(info.st_mode):
    shutil.rmtree(name, dir_fd=fd)
else:
    os.unlink(name, dir_fd=fd)
PY
}

check_release_slot() {
  python3 - "$release_fd" "$1" <<'PY'
import os
import sys

fd, name = int(sys.argv[1]), sys.argv[2]
try:
    os.stat(name, dir_fd=fd, follow_symlinks=False)
except FileNotFoundError:
    raise SystemExit(0)
raise SystemExit("release already exists: " + name)
PY
}

release_exists_fd() {
  python3 - "$release_fd" "$1" <<'PY'
import os
import stat
import sys

fd, name = int(sys.argv[1]), sys.argv[2]
try:
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
except OSError:
    raise SystemExit(1)
raise SystemExit(0 if stat.S_ISDIR(info.st_mode) else 1)
PY
}

move_release_fd() {
  python3 - "$data_fd" "$1" "$release_fd" "$2" <<'PY'
import os
import sys

src_fd, source, dst_fd, destination = (
    int(sys.argv[1]),
    sys.argv[2],
    int(sys.argv[3]),
    sys.argv[4],
)
try:
    os.stat(destination, dir_fd=dst_fd, follow_symlinks=False)
except FileNotFoundError:
    pass
else:
    raise SystemExit("release already exists: " + destination)
os.rename(source, destination, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
PY
}

copy_release_file() {
  python3 - "$release_dir_fd" "$1" "$2" "$created_log" <<'PY'
import os
import shutil
import sys
import tempfile

fd, rel, dest, log = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
src = os.path.join(f"/proc/self/fd/{fd}", rel)
parent = os.path.dirname(os.path.abspath(dest))
if os.path.islink(dest) or (os.path.lexists(dest) and not os.path.isfile(dest)):
    raise SystemExit("unsafe destination: " + dest)
existed = os.path.lexists(dest)
tmp_fd, tmp = tempfile.mkstemp(prefix=".copy-", dir=parent)
try:
    with os.fdopen(tmp_fd, "wb") as out, open(src, "rb") as inp:
        shutil.copyfileobj(inp, out)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
if not existed and log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(os.path.abspath(dest) + "\n")
PY
}

copy_release_glob() {
  python3 - "$release_dir_fd" "$1" "$2" "$created_log" <<'PY'
import glob
import os
import shutil
import sys
import tempfile

fd, pattern, dest_dir, log = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
base = f"/proc/self/fd/{fd}"
matches = sorted(glob.glob(os.path.join(base, pattern)))
if not matches:
    raise SystemExit("missing release files: " + pattern)
for src in matches:
    dest = os.path.join(dest_dir, os.path.basename(src))
    if os.path.islink(dest) or (os.path.lexists(dest) and not os.path.isfile(dest)):
        raise SystemExit("unsafe destination: " + dest)
    if os.path.lexists(dest):
        continue
    tmp_fd, tmp = tempfile.mkstemp(prefix=".copy-", dir=dest_dir)
    try:
        with os.fdopen(tmp_fd, "wb") as out, open(src, "rb") as inp:
            shutil.copyfileobj(inp, out)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    if log:
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(os.path.abspath(dest) + "\n")
PY
}

remove_created_files() {
  if [[ -z "$created_log" || ! -f "$created_log" ]]; then
    return 0
  fi
  python3 - "$data_dir" "$created_log" <<'PY'
import os
import sys

data = os.path.realpath(sys.argv[1])
log = sys.argv[2]
tools = os.path.join(data, "tools") + os.sep
curated = os.path.join(data, "curated.commit")
for line in open(log, encoding="utf-8"):
    raw = line.strip()
    if not raw or os.path.islink(raw):
        continue
    path = os.path.realpath(raw)
    if path != curated and not path.startswith(tools):
        continue
    if not os.path.isfile(path):
        continue
    try:
        os.unlink(path)
    except OSError:
        pass
PY
}

stop_timers() {
  if has_systemctl; then
    timers_stopped=1
    if ! stop_units_tolerate_missing "${timer_units[@]}"; then
      echo "failed to stop service timers" >&2
      return 1
    fi
    if ! stop_units_tolerate_missing "${service_units[@]}"; then
      echo "failed to stop service units" >&2
      return 1
    fi
    for _ in $(seq 1 30); do
      active=$(systemctl --user is-active "${service_units[@]}" 2>/dev/null || true)
      if ! printf '%s\n' "$active" | grep -qx 'active'; then
        break
      fi
      sleep 1
    done
    active=$(systemctl --user is-active "${service_units[@]}" 2>/dev/null || true)
    if printf '%s\n' "$active" | grep -qx 'active'; then
      echo "service units are still active" >&2
      exit 1
    fi
  fi
}

disable_pilot_timer() {
  if has_systemctl; then
    systemctl --user disable --now repobeagle-pilot.timer >/dev/null 2>&1 || true
    systemctl --user stop repobeagle-pilot.service >/dev/null 2>&1 || true
  fi
}

start_timers() {
  if has_systemctl; then
    systemctl --user daemon-reload
    if ! systemctl --user enable --now repobeagle-discovery.timer \
      repobeagle-admission.timer repobeagle-health.timer; then
      echo "failed to start service timers" >&2
      return 1
    fi
    # Restore opt-in scan/staging timers that were active before the upgrade.
    if [[ -n "$timer_state_file" && -f "$timer_state_file" ]]; then
      while IFS=$'\t' read -r unit active enabled; do
        case "$unit" in
          repobeagle-scan.timer|repobeagle-staging.timer|repobeagle-deploy.timer|repobeagle-live.timer)
            if [[ "$active" == "active" || "$enabled" == "enabled" ]]; then
              if ! systemctl --user enable --now "$unit"; then
                echo "failed to restore service timer: $unit" >&2
                return 1
              fi
            fi
            ;;
        esac
      done < "$timer_state_file"
    fi
  fi
}

restore_runtime_from_backup() {
  local args=(--backup "$backup_path" --restore-data --data-dir "$data_dir" \
    --restore-modes --expected-inventory-digest "$backup_inventory_digest")
  if [[ "$schema_before" != "$schema_after" ]]; then
    args+=(--restore-databases)
  fi
  python3 -m ops.restore "${args[@]}" >/dev/null 2>&1 || return 1
  if [[ "$modes_before" -eq 0 && ! -f "$backup_path/modes.json" ]]; then
    rm -f "$data_dir/modes.json"
  fi
}

release_manifest_digest() {
  python3 - "$1" <<'PY'
import hashlib
import pathlib
import sys

print(hashlib.sha256((pathlib.Path(sys.argv[1]) / "release.json").read_bytes()).hexdigest())
PY
}

restore_empty_curated() {
  python3 - "$data_dir/curated.commit" "$curated_marker_meta" <<'PY'
import os
import sys
import tempfile

path, meta = sys.argv[1], sys.argv[2]
if os.path.islink(path):
    raise SystemExit("curated.commit must not be a symlink")
mode, uid, gid, atime_ns, mtime_ns = 0o600, None, None, None, None
if meta:
    parts = meta.split("\t")
    if len(parts) != 5:
        raise SystemExit("invalid curated.commit metadata")
    mode = int(parts[0], 8)
    uid, gid = int(parts[1]), int(parts[2])
    atime_ns, mtime_ns = int(parts[3]), int(parts[4])
parent = os.path.dirname(os.path.abspath(path))
fd, tmp = tempfile.mkstemp(prefix=".curated-", dir=parent)
try:
    os.close(fd)
    if uid is not None and gid is not None:
        os.chown(tmp, uid, gid)
        restored = os.stat(tmp)
        if restored.st_uid != uid or restored.st_gid != gid:
            raise SystemExit("curated.commit ownership restoration failed")
    os.chmod(tmp, mode)
    if os.stat(tmp).st_mode & 0o7777 != mode:
        raise SystemExit("curated.commit mode restoration failed")
    if atime_ns is not None and mtime_ns is not None:
        os.utime(tmp, ns=(atime_ns, mtime_ns))
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
PY
}

cleanup() {
  rc=$?
  trap - EXIT
  if [[ -n "$staging_name" && -n "$data_fd" ]]; then
    if ! remove_staging_fd; then
      echo "failed to clean staging directory" >&2
    fi
  fi
  if [[ $rc -ne 0 && $timers_stopped -eq 1 ]]; then
    if [[ $switched -eq 1 ]]; then
      compensatable=1
      if [[ "$cmd" == "rollback" ]]; then
        if [[ -z "$release_fd" || -z "$rollback_previous_release" ]] || ! release_exists_fd "$rollback_previous_release"; then
          compensatable=0
        fi
      else
        if [[ -z "$release_fd" || -z "$previous_release" ]] || ! release_exists_fd "$previous_release"; then
          compensatable=0
        fi
      fi
      if [[ $compensatable -eq 1 ]] && quiesce_for_compensation; then
        if [[ "$cmd" == "rollback" ]]; then
          if [[ -n "$units_backup_file" && -f "$units_backup_file" ]]; then
            python3 -m rb_service.deploy restore-units "$units_backup_file" "$units" >/dev/null 2>&1 || safe_to_restart=0
          fi
          if [[ -n "$rollback_dir" && -d "$rollback_dir" ]]; then
            python3 -m ops.restore --restore-previous "$rollback_dir" --data-dir "$data_dir" >/dev/null 2>&1 || safe_to_restart=0
          fi
          rollback_bound "$rollback_previous_release" || safe_to_restart=0
        else
          if [[ -n "$units_backup_file" && -f "$units_backup_file" ]]; then
            python3 -m rb_service.deploy restore-units "$units_backup_file" "$units" >/dev/null 2>&1 || safe_to_restart=0
          fi
          rollback_bound "$previous_release" || safe_to_restart=0
          if [[ $safe_to_restart -eq 1 && $migration_done -eq 1 && -n "$backup_path" ]]; then
            restore_runtime_from_backup || safe_to_restart=0
          fi
        fi
        if [[ $safe_to_restart -eq 1 ]]; then
          if [[ -n "$created_log" ]]; then
            remove_created_files || safe_to_restart=0
          fi
          if [[ "$curated_was_empty" -eq 1 ]]; then
            restore_empty_curated || safe_to_restart=0
          fi
        fi
        if [[ $safe_to_restart -eq 1 ]]; then
          restore_previous_timers >/dev/null 2>&1 || safe_to_restart=0
        fi
      else
        if [[ $compensatable -eq 1 ]]; then
          echo "could not confirm writer quiescence; skipping live compensation" >&2
        fi
        safe_to_restart=0
      fi
    else
      if [[ -n "$created_log" || "$curated_was_empty" -eq 1 ]]; then
        if ! quiesce_for_compensation; then
          echo "could not confirm writer quiescence; skipping live compensation" >&2
          safe_to_restart=0
        fi
      fi
      if [[ $safe_to_restart -eq 1 && -n "$units_backup_file" && -f "$units_backup_file" ]]; then
        python3 -m rb_service.deploy restore-units "$units_backup_file" "$units" >/dev/null 2>&1 || safe_to_restart=0
      fi
      if [[ $safe_to_restart -eq 1 && "$cmd" == "rollback" && -n "$rollback_dir" && -d "$rollback_dir" ]]; then
        python3 -m ops.restore --restore-previous "$rollback_dir" --data-dir "$data_dir" >/dev/null 2>&1 || safe_to_restart=0
      fi
      if [[ $safe_to_restart -eq 1 && "$cmd" == "upgrade" && $migration_done -eq 1 && -n "$backup_path" ]]; then
        if restore_runtime_from_backup; then
          echo "restored pre-migration data after failed upgrade" >&2
        else
          safe_to_restart=0
        fi
      fi
      if [[ $safe_to_restart -eq 1 ]]; then
        if [[ -n "$created_log" ]]; then
          remove_created_files || safe_to_restart=0
        fi
        if [[ "$curated_was_empty" -eq 1 ]]; then
          restore_empty_curated || safe_to_restart=0
        fi
      fi
      if [[ $safe_to_restart -eq 1 ]]; then
        restore_previous_timers >/dev/null 2>&1 || safe_to_restart=0
      fi
    fi
    if [[ $safe_to_restart -eq 0 ]]; then
      echo "recovery incomplete; keeping writers stopped" >&2
    fi
  elif [[ $rc -eq 0 ]]; then
    if [[ -n "$timer_state_file" ]]; then rm -f "$timer_state_file"; fi
    if [[ -n "$units_backup_file" ]]; then rm -f "$units_backup_file"; fi
  fi
  if [[ -n "$created_log" ]]; then
    rm -f "$created_log"
  fi
  exit "$rc"
}
trap cleanup EXIT

schema_version() {
  python3 - "$data_dir/state.sqlite3" <<'PY'
import sqlite3
import sys
from rb_service.db import schema_version
conn = sqlite3.connect(sys.argv[1])
try:
    print(schema_version(conn))
finally:
    conn.close()
PY
}

case "$cmd" in
  upgrade)
    [[ -n "$backup_dir" ]] || { echo "upgrade requires --backup-dir" >&2; exit 2; }
    [[ -d "$backup_dir" ]] || { echo "backup directory must exist" >&2; exit 2; }
    [[ -d "$data_dir" ]] || { echo "data directory missing" >&2; exit 2; }
    [[ -s "$data_dir/spec.json" ]] || { echo "missing data spec" >&2; exit 2; }
    [[ -f "$data_dir/state.sqlite3" ]] || { echo "missing state database" >&2; exit 2; }
    [[ -n "${RB_BACKUP_SIGNING_KEY:-}" ]] || {
      echo "upgrade requires RB_BACKUP_SIGNING_KEY for a signed backup" >&2
      exit 1
    }
    if [[ -e "$data_dir/current" && ! -L "$data_dir/current" ]]; then
      echo "current is not a managed symlink" >&2
      exit 1
    fi
    if [[ ! -L "$data_dir/current" && -e "$data_dir/app" ]]; then
      echo "legacy app directory exists; migrate explicitly" >&2
      exit 1
    fi
    if [[ -z "$observer_dir" && -f "$HOME/.local/share/repobeagle-observe/observations.sqlite3" ]]; then
      observer_dir="$HOME/.local/share/repobeagle-observe"
    fi
    release_id=${release_id:-$(date -u +%Y%m%dT%H%M%SZ)}
    [[ "$release_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid release id" >&2; exit 2; }
    resolve_release_root create || exit 1
    open_data_root_fd || exit 1
    open_release_root_fd || exit 1
    check_release_slot "$release_id" || exit 1
    staging_name=$(create_staging_fd) || exit 1
    python3 -m rb_service.deploy stage "$repo_root" "/proc/self/fd/$data_fd/$staging_name" --commit "$commit"
    verify_data_root_fd || exit 1
    verify_release_root_fd || exit 1
    check_release_slot "$release_id" || exit 1
    move_release_fd "$staging_name" "$release_id"
    staging_name=""
    open_release_dir_fd "$release_id" || exit 1
    release="$release_root/$release_id"
    release_fd_path="/proc/self/fd/$release_dir_fd"
    verify_release_dir_fd "$release_id" || exit 1
    python3 -m rb_service.deploy verify "$release"
    verify_release_dir_fd "$release_id" || exit 1
    python3 -m rb_service.deploy check-spec "$release" "$data_dir/spec.json"
    verify_release_dir_fd "$release_id" || exit 1
    python3 -m rb_service.deploy render-units "$release/ops" "$data_dir" >/dev/null
    previous_release=$(python3 -m rb_service.deploy current-release "$data_dir" | \
      python3 -c 'import json,sys; print(json.load(sys.stdin)["release_id"] or "")')
    modes_before=0
    [[ -f "$data_dir/modes.json" ]] && modes_before=1
    for guarded in modes.json tools curated.commit writer.lock; do
      if [[ -L "$data_dir/$guarded" ]]; then
        echo "$guarded must not be a symlink" >&2
        exit 1
      fi
    done
    capture_timer_state
    stop_timers
    exec 9>"$data_dir/writer.lock"
    flock -n 9 || { echo "writer lock is busy" >&2; exit 1; }
    backup_args=(--data-dir "$data_dir" --dest "$backup_dir" --commit "$commit" \
      --lock-held --require-signature)
    if [[ -n "$observer_dir" ]]; then
      backup_args+=(--observer-dir "$observer_dir")
    fi
    backup_json=$(python3 -m ops.backup "${backup_args[@]}")
    backup_fields=$(printf '%s' "$backup_json" | python3 -c \
      'import json,sys; d=json.load(sys.stdin); print(str(d["backup"])+"\t"+str(d.get("inventory_digest") or ""))')
    IFS=$'\t' read -r backup_path backup_inventory_digest <<<"$backup_fields"
    [[ -n "$backup_path" && -n "$backup_inventory_digest" ]] || {
      echo "backup did not return a signed inventory digest" >&2
      exit 1
    }
    schema_before=$(schema_version)
    migration_done=1
    python3 - "$data_dir/state.sqlite3" "$release_fd_path" <<'PY'
import sys

sys.path.insert(0, sys.argv[2])
from rb_service.migrate import migrate

migrate(sys.argv[1], True)
PY
    schema_after=$(schema_version)
    python3 - "$data_dir" "$release_id" "$commit" "$previous_release" "$backup_path" \
      "$schema_before" "$schema_after" "$modes_before" "$backup_inventory_digest" <<'PY'
import sys
from rb_service import deploy

(
    data_dir,
    release_id,
    commit,
    previous,
    backup,
    before,
    after,
    modes_before,
    inventory_digest,
) = sys.argv[1:]
deploy.record_upgrade(
    data_dir,
    release_id,
    {
        "schema": "service-upgrade",
        "schema_version": 1,
        "release_id": release_id,
        "commit": commit,
        "previous_release": previous or None,
        "backup": backup,
        "backup_signed": True,
        "backup_inventory_digest": inventory_digest,
        "schema_before": int(before) if before.isdigit() else before,
        "schema_after": int(after) if after.isdigit() else after,
        "modes_before": modes_before == "1",
    },
)
PY
    units_backup_file="$data_dir/.units-backup-$release_id-$$.json"
    mkdir -p "$units"
    verify_release_dir_fd "$release_id" || exit 1
    python3 -m rb_service.deploy install-units "$release/ops" "$units" "$data_dir" \
      --backup-file "$units_backup_file" >/dev/null
    created_log=$(mktemp "$data_dir/.upgrade-created-XXXXXX") || exit 1
    [[ -f "$data_dir/modes.json" ]] || copy_release_file "ops/modes.example.json" "$data_dir/modes.json"
    mkdir -p "$data_dir/tools"
    copy_release_glob "ops/tools/index-*.txt" "$data_dir/tools"
    if [[ ! -s "$data_dir/curated.commit" ]]; then
      if [[ -e "$data_dir/curated.commit" ]]; then
        curated_was_empty=1
        curated_marker_meta=$(python3 - "$data_dir/curated.commit" <<'PY'
import os
import sys

st = os.stat(sys.argv[1])
print(
    f"{st.st_mode & 0o7777:o}\t{st.st_uid}\t{st.st_gid}\t"
    f"{st.st_atime_ns}\t{st.st_mtime_ns}"
)
PY
) || exit 1
      fi
      python3 - "$data_dir/curated.commit" "$commit" "$created_log" <<'PY'
import os
import sys
import tempfile

path, commit, log = sys.argv[1:]
if os.path.islink(path) or (os.path.lexists(path) and not os.path.isfile(path)):
    raise SystemExit("unsafe curated.commit destination")
existed = os.path.lexists(path)
fd, tmp = tempfile.mkstemp(prefix=".curated-", dir=os.path.dirname(path))
try:
    with os.fdopen(fd, "wb") as handle:
        handle.write(commit.encode() + b"\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
if not existed and log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(path + "\n")
PY
    fi
    expected_manifest_digest=$(release_manifest_digest "$release_fd_path") || exit 1
    python3 -m rb_service.deploy switch "$data_dir" "$release_id" \
      --expected-manifest-digest "$expected_manifest_digest" \
      --expected-fd "$release_dir_fd"
    switched=1
    disable_pilot_timer
    flock -u 9
    start_timers
    timers_stopped=0
    echo "upgraded to $release_id ($commit)"
    ;;
  rollback)
    [[ -n "$release_id" ]] || { echo "rollback requires --release-id" >&2; exit 2; }
    [[ "$release_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid release id" >&2; exit 2; }
    [[ -d "$data_dir" ]] || { echo "data directory missing" >&2; exit 2; }
    resolve_release_root || exit 1
    open_release_root_fd || exit 1
    release_exists_fd "$release_id" || {
      echo "unknown release: $release_id" >&2
      exit 1
    }
    open_release_dir_fd "$release_id" || exit 1
    [[ -n "${RB_BACKUP_SIGNING_KEY:-}" ]] || {
      echo "rollback requires RB_BACKUP_SIGNING_KEY to verify the backup" >&2
      exit 1
    }
    target_release="$release_root/$release_id"
    verify_release_dir_fd "$release_id" || exit 1
    python3 -m rb_service.deploy verify "$target_release" >/dev/null
    verify_release_dir_fd "$release_id" || exit 1
    python3 -m rb_service.deploy check-spec "$target_release" "$data_dir/spec.json"
    verify_release_dir_fd "$release_id" || exit 1
    python3 -m rb_service.deploy render-units "$target_release/ops" "$data_dir" >/dev/null
    current_release=$(python3 -m rb_service.deploy current-release "$data_dir" | \
      python3 -c 'import json,sys; print(json.load(sys.stdin)["release_id"] or "")')
    [[ -n "$current_release" ]] || { echo "current release is not managed" >&2; exit 1; }
    rollback_previous_release="$current_release"
    record_line=$(python3 - "$data_dir" "$current_release" "$release_id" <<'PY'
import sys
from pathlib import Path
from ops.restore import verify_inventory_with_digest
from rb_service import deploy

data_dir, current, target = sys.argv[1:]
record = deploy.read_upgrade_record(data_dir, current)
if record.get("previous_release") != target:
    raise SystemExit(
        f"rollback target {target} is not the recorded previous release for {current}"
    )
backup = Path(str(record.get("backup") or ""))
if not backup.is_dir():
    raise SystemExit("recorded backup missing")
inventory, digest = verify_inventory_with_digest(backup)
if record.get("backup_inventory_digest") != digest:
    raise SystemExit("recorded backup inventory digest mismatch")
if record.get("commit") != inventory.get("source_commit"):
    raise SystemExit("recorded backup source commit mismatch")
print(
    "\t".join(
        [
            str(backup),
            str(record.get("schema_before")),
            str(record.get("schema_after")),
            "1" if record.get("modes_before") else "0",
            digest,
        ]
    )
)
PY
)
    IFS=$'\t' read -r backup_path schema_before schema_after modes_before backup_inventory_digest <<<"$record_line"
    for guarded in modes.json tools curated.commit writer.lock; do
      if [[ -L "$data_dir/$guarded" ]]; then
        echo "$guarded must not be a symlink" >&2
        exit 1
      fi
    done
    capture_timer_state
    stop_timers
    exec 9>"$data_dir/writer.lock"
    flock -n 9 || { echo "writer lock is busy" >&2; exit 1; }
    restore_db=0
    if [[ "$restore_backup_flag" -eq 1 || "$schema_before" != "$schema_after" ]]; then
      restore_db=1
    fi
    restore_args=(--backup "$backup_path" --restore-data --data-dir "$data_dir" \
      --restore-modes --keep-rollback --expected-inventory-digest "$backup_inventory_digest")
    if [[ "$restore_db" -eq 1 ]]; then
      restore_args+=(--restore-databases)
    fi
    if ! restore_json=$(python3 -m ops.restore "${restore_args[@]}"); then
      echo "rollback data restore failed; keeping writers stopped" >&2
      safe_to_restart=0
      exit 1
    fi
    rollback_dir=$(printf '%s' "$restore_json" | python3 -c \
      'import json,sys; print(json.load(sys.stdin).get("rollback_dir") or "")')
    units_backup_file="$data_dir/.units-backup-rollback-$$.json"
    mkdir -p "$units"
    verify_release_dir_fd "$release_id" || exit 1
    release_fd_path="/proc/self/fd/$release_dir_fd"
    expected_manifest_digest=$(release_manifest_digest "$release_fd_path") || exit 1
    python3 -m rb_service.deploy install-units "$target_release/ops" "$units" "$data_dir" \
      --backup-file "$units_backup_file" >/dev/null
    python3 -m rb_service.deploy rollback "$data_dir" "$release_id" \
      --expected-manifest-digest "$expected_manifest_digest" \
      --expected-fd "$release_dir_fd"
    switched=1
    if [[ "$modes_before" -eq 0 && ! -f "$backup_path/modes.json" ]]; then
      rm -f "$data_dir/modes.json"
    fi
    flock -u 9
    start_timers
    timers_stopped=0
    if [[ -n "$rollback_dir" && -d "$rollback_dir" ]]; then
      python3 -m ops.restore --discard-rollback "$rollback_dir" >/dev/null
    fi
    echo "rolled back to $release_id (schema restored: $restore_db)"
    ;;
  *) echo "expected upgrade or rollback" >&2; exit 2 ;;
esac
