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
  repobeagle-scan.service repobeagle-staging.service repobeagle-health.service \
  repobeagle-pilot.service)
timer_units=(repobeagle-discovery.timer repobeagle-admission.timer \
  repobeagle-scan.timer repobeagle-staging.timer repobeagle-health.timer \
  repobeagle-pilot.timer)
timers_stopped=0
switched=0

has_systemctl() {
  command -v systemctl >/dev/null 2>&1
}

stop_timers() {
  if has_systemctl; then
    systemctl --user stop "${timer_units[@]}" 2>/dev/null || true
    systemctl --user stop "${service_units[@]}" 2>/dev/null || true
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
    timers_stopped=1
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
  fi
}

staging=""
cleanup() {
  rc=$?
  trap - EXIT
  if [[ -n "$staging" && -d "$staging" ]]; then
    rm -rf "$staging"
  fi
  if [[ $rc -ne 0 && $timers_stopped -eq 1 && $switched -eq 0 ]]; then
    start_timers >/dev/null 2>&1 || true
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
    if [[ -z "$observer_dir" && -f "$HOME/.local/share/repobeagle-observe/observations.sqlite3" ]]; then
      observer_dir="$HOME/.local/share/repobeagle-observe"
    fi
    release_id=${release_id:-$(date -u +%Y%m%dT%H%M%SZ)}
    [[ "$release_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid release id" >&2; exit 2; }
    mkdir -p "$data_dir/releases"
    [[ ! -e "$data_dir/releases/$release_id" ]] || { echo "release already exists: $release_id" >&2; exit 1; }
    staging="$data_dir/releases/.$release_id.tmp"
    rm -rf "$staging"
    python3 -m rb_service.deploy stage "$repo_root" "$staging" --commit "$commit"
    mv "$staging" "$data_dir/releases/$release_id"
    staging=""
    release="$data_dir/releases/$release_id"
    python3 -m rb_service.deploy verify "$release"
    python3 -m rb_service.deploy check-spec "$release" "$data_dir/spec.json"
    previous_release=$(python3 -m rb_service.deploy current-release "$data_dir" | \
      python3 -c 'import json,sys; print(json.load(sys.stdin)["release_id"] or "")')
    modes_before=0
    [[ -f "$data_dir/modes.json" ]] && modes_before=1
    stop_timers
    disable_pilot_timer
    exec 9>"$data_dir/writer.lock"
    flock -n 9 || { echo "writer lock is busy" >&2; exit 1; }
    backup_args=(--data-dir "$data_dir" --dest "$backup_dir" --commit "$commit" \
      --lock-held --require-signature)
    if [[ -n "$observer_dir" ]]; then
      backup_args+=(--observer-dir "$observer_dir")
    fi
    backup_json=$(python3 -m ops.backup "${backup_args[@]}")
    backup_path=$(printf '%s' "$backup_json" | \
      python3 -c 'import json,sys; print(json.load(sys.stdin)["backup"])')
    schema_before=$(schema_version)
    (cd "$release" && PYTHONPATH="$release" python3 -m rb_service.migrate \
      "$data_dir/state.sqlite3" --apply >/dev/null)
    schema_after=$(schema_version)
    python3 - "$data_dir" "$release_id" "$commit" "$previous_release" "$backup_path" \
      "$schema_before" "$schema_after" "$modes_before" <<'PY'
import json
import sys
from rb_service import deploy

data_dir, release_id, commit, previous, backup, before, after, modes_before = sys.argv[1:]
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
        "schema_before": int(before) if before.isdigit() else before,
        "schema_after": int(after) if after.isdigit() else after,
        "modes_before": modes_before == "1",
    },
)
PY
    python3 -m rb_service.deploy switch "$data_dir" "$release_id"
    switched=1
    mkdir -p "$units"
    python3 -m rb_service.deploy install-units "$release/ops" "$units" "$data_dir" >/dev/null
    [[ -f "$data_dir/modes.json" ]] || install -m600 "$release/ops/modes.example.json" "$data_dir/modes.json"
    mkdir -p "$data_dir/tools"
    if [[ ! -f "$data_dir/tools/index-repos.txt" ]]; then
      install -m600 "$release"/ops/tools/index-*.txt "$data_dir/tools/"
    fi
    if [[ ! -s "$data_dir/curated.commit" ]]; then
      printf '%s\n' "$commit" > "$data_dir/curated.commit"
      chmod 600 "$data_dir/curated.commit"
    fi
    flock -u 9
    start_timers
    timers_stopped=0
    echo "upgraded to $release_id ($commit)"
    ;;
  rollback)
    [[ -n "$release_id" ]] || { echo "rollback requires --release-id" >&2; exit 2; }
    [[ "$release_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid release id" >&2; exit 2; }
    [[ -d "$data_dir" ]] || { echo "data directory missing" >&2; exit 2; }
    [[ -d "$data_dir/releases/$release_id" ]] || { echo "unknown release: $release_id" >&2; exit 1; }
    current_release=$(python3 -m rb_service.deploy current-release "$data_dir" | \
      python3 -c 'import json,sys; print(json.load(sys.stdin)["release_id"] or "")')
    [[ -n "$current_release" ]] || { echo "current release is not managed" >&2; exit 1; }
    record_line=$(python3 - "$data_dir" "$current_release" "$release_id" <<'PY'
import sys
from rb_service import deploy

data_dir, current, target = sys.argv[1:]
record = deploy.read_upgrade_record(data_dir, current)
if record.get("previous_release") != target:
    raise SystemExit(
        f"rollback target {target} is not the recorded previous release for {current}"
    )
print(
    "\t".join(
        [
            str(record.get("backup") or ""),
            str(record.get("schema_before")),
            str(record.get("schema_after")),
            "1" if record.get("modes_before") else "0",
        ]
    )
)
PY
)
    IFS=$'\t' read -r backup_path schema_before schema_after modes_before <<<"$record_line"
    [[ -n "$backup_path" && -d "$backup_path" ]] || { echo "recorded backup missing" >&2; exit 1; }
    stop_timers
    disable_pilot_timer
    exec 9>"$data_dir/writer.lock"
    flock -n 9 || { echo "writer lock is busy" >&2; exit 1; }
    python3 -m ops.restore --backup "$backup_path" --verify-only >/dev/null
    restore_db=0
    if [[ "$restore_backup_flag" -eq 1 || "$schema_before" != "$schema_after" ]]; then
      restore_db=1
    fi
    restore_args=(--backup "$backup_path" --restore-data --data-dir "$data_dir" --restore-modes)
    if [[ "$restore_db" -eq 1 ]]; then
      restore_args+=(--restore-databases)
    fi
    python3 -m ops.restore "${restore_args[@]}" >/dev/null
    if [[ "$modes_before" -eq 0 && ! -f "$backup_path/modes.json" ]]; then
      rm -f "$data_dir/modes.json"
    fi
    python3 -m rb_service.deploy rollback "$data_dir" "$release_id"
    switched=1
    mkdir -p "$units"
    python3 -m rb_service.deploy install-units "$data_dir/releases/$release_id/ops" "$units" "$data_dir" >/dev/null
    flock -u 9
    start_timers
    timers_stopped=0
    echo "rolled back to $release_id (schema restored: $restore_db)"
    ;;
  *) echo "expected upgrade or rollback" >&2; exit 2 ;;
esac
