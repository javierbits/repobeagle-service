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
migration_done=0
safe_to_restart=1
backup_path=""
timer_state_file=""
staging=""

has_systemctl() {
  command -v systemctl >/dev/null 2>&1
}

capture_timer_state() {
  timer_state_file="$data_dir/.timer-state-$$"
  if has_systemctl; then
    : > "$timer_state_file"
    for timer in "${timer_units[@]}"; do
      active=$(systemctl --user is-active "$timer" 2>/dev/null || true)
      enabled=$(systemctl --user is-enabled "$timer" 2>/dev/null || true)
      printf '%s\t%s\t%s\n' "$timer" "$active" "$enabled" >> "$timer_state_file"
    done
  fi
}

restore_previous_timers() {
  if has_systemctl && [[ -n "$timer_state_file" && -f "$timer_state_file" ]]; then
    while IFS=$'\t' read -r unit active enabled; do
      [[ -n "$unit" ]] || continue
      if [[ "$enabled" == "enabled" ]]; then
        systemctl --user enable "$unit" >/dev/null 2>&1 || true
      fi
      if [[ "$active" == "active" ]]; then
        systemctl --user start "$unit" >/dev/null 2>&1 || true
      fi
    done < "$timer_state_file"
  fi
  if [[ -n "$timer_state_file" ]]; then
    rm -f "$timer_state_file"
  fi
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

cleanup() {
  rc=$?
  trap - EXIT
  if [[ -n "$staging" && -d "$staging" ]]; then
    rm -rf "$staging"
  fi
  if [[ $rc -ne 0 && $timers_stopped -eq 1 && $switched -eq 0 ]]; then
    if [[ $migration_done -eq 1 && -n "$backup_path" ]]; then
      if python3 -m ops.restore --backup "$backup_path" --restore-data \
        --data-dir "$data_dir" --restore-databases --restore-modes >/dev/null 2>&1; then
        echo "restored pre-migration data after failed upgrade" >&2
      else
        echo "failed to restore pre-migration data; keeping writers stopped" >&2
        safe_to_restart=0
      fi
    fi
    if [[ $safe_to_restart -eq 1 ]]; then
      restore_previous_timers >/dev/null 2>&1 || true
    fi
  elif [[ $rc -eq 0 && -n "$timer_state_file" ]]; then
    rm -f "$timer_state_file"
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
    [[ -f "$release/ops/repobeagle-discovery.service" ]] || {
      echo "release missing service units" >&2
      exit 1
    }
    previous_release=$(python3 -m rb_service.deploy current-release "$data_dir" | \
      python3 -c 'import json,sys; print(json.load(sys.stdin)["release_id"] or "")')
    modes_before=0
    [[ -f "$data_dir/modes.json" ]] && modes_before=1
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
    (cd "$release" && PYTHONPATH="$release" python3 -m rb_service.migrate \
      "$data_dir/state.sqlite3" --apply >/dev/null)
    migration_done=1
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
    disable_pilot_timer
    flock -u 9
    start_timers
    timers_stopped=0
    rm -f "$timer_state_file"
    echo "upgraded to $release_id ($commit)"
    ;;
  rollback)
    [[ -n "$release_id" ]] || { echo "rollback requires --release-id" >&2; exit 2; }
    [[ "$release_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid release id" >&2; exit 2; }
    [[ -d "$data_dir" ]] || { echo "data directory missing" >&2; exit 2; }
    [[ -d "$data_dir/releases/$release_id" ]] || { echo "unknown release: $release_id" >&2; exit 1; }
    [[ -n "${RB_BACKUP_SIGNING_KEY:-}" ]] || {
      echo "rollback requires RB_BACKUP_SIGNING_KEY to verify the backup" >&2
      exit 1
    }
    target_release="$data_dir/releases/$release_id"
    python3 -m rb_service.deploy verify "$target_release" >/dev/null
    python3 -m rb_service.deploy check-spec "$target_release" "$data_dir/spec.json"
    [[ -f "$target_release/ops/repobeagle-discovery.service" ]] || {
      echo "target release missing service units" >&2
      exit 1
    }
    current_release=$(python3 -m rb_service.deploy current-release "$data_dir" | \
      python3 -c 'import json,sys; print(json.load(sys.stdin)["release_id"] or "")')
    [[ -n "$current_release" ]] || { echo "current release is not managed" >&2; exit 1; }
    record_line=$(python3 - "$data_dir" "$current_release" "$release_id" <<'PY'
import hashlib
import sys
from pathlib import Path
from ops.restore import verify_inventory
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
inventory = verify_inventory(backup)
digest = hashlib.sha256((backup / "inventory.json").read_bytes()).hexdigest()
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
        ]
    )
)
PY
)
    IFS=$'\t' read -r backup_path schema_before schema_after modes_before <<<"$record_line"
    capture_timer_state
    stop_timers
    exec 9>"$data_dir/writer.lock"
    flock -n 9 || { echo "writer lock is busy" >&2; exit 1; }
    restore_db=0
    if [[ "$restore_backup_flag" -eq 1 || "$schema_before" != "$schema_after" ]]; then
      restore_db=1
    fi
    restore_args=(--backup "$backup_path" --restore-data --data-dir "$data_dir" --restore-modes --keep-rollback)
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
    if ! python3 -m rb_service.deploy install-units "$target_release/ops" "$units" "$data_dir" >/dev/null; then
      if [[ -n "$rollback_dir" ]]; then
        python3 -m ops.restore --restore-previous "$rollback_dir" --data-dir "$data_dir" >/dev/null || safe_to_restart=0
      fi
      exit 1
    fi
    if ! python3 -m rb_service.deploy rollback "$data_dir" "$release_id"; then
      if [[ -n "$rollback_dir" ]]; then
        if ! python3 -m ops.restore --restore-previous "$rollback_dir" --data-dir "$data_dir" >/dev/null; then
          echo "rollback failed and previous data could not be restored; rollback preserved at $rollback_dir" >&2
          safe_to_restart=0
          exit 1
        fi
      fi
      python3 -m rb_service.deploy install-units "$data_dir/releases/$current_release/ops" "$units" "$data_dir" >/dev/null 2>&1 || true
      echo "rollback switch failed; previous runtime restored" >&2
      exit 1
    fi
    switched=1
    if [[ -n "$rollback_dir" ]]; then
      python3 -m ops.restore --discard-rollback "$rollback_dir" >/dev/null
    fi
    if [[ "$modes_before" -eq 0 && ! -f "$backup_path/modes.json" ]]; then
      rm -f "$data_dir/modes.json"
    fi
    flock -u 9
    start_timers
    timers_stopped=0
    rm -f "$timer_state_file"
    echo "rolled back to $release_id (schema restored: $restore_db)"
    ;;
  *) echo "expected upgrade or rollback" >&2; exit 2 ;;
esac
