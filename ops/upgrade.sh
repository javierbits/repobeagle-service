#!/bin/bash
# Versioned release upgrade/rollback for the RepoBeagle service.
# Usage: bash ops/upgrade.sh upgrade --backup-dir DIR [--data-dir DIR] [--commit SHA] [--release-id ID]
#        bash ops/upgrade.sh rollback --release-id ID [--data-dir DIR]
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
repo_root=$(cd "$(dirname "$0")/.." && pwd)
export PYTHONPATH="$repo_root"
cmd=${1:-upgrade}
shift || true
data_dir=$HOME/.local/share/repobeagle-service
backup_dir=""
commit=$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || echo unknown)
release_id=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --data-dir) data_dir=$2; shift 2 ;;
    --backup-dir) backup_dir=$2; shift 2 ;;
    --commit) commit=$2; shift 2 ;;
    --release-id) release_id=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
units=$HOME/.config/systemd/user
stop_timers() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user stop repobeagle-discovery.timer repobeagle-admission.timer \
      repobeagle-scan.timer repobeagle-staging.timer repobeagle-health.timer 2>/dev/null || true
    for unit in repobeagle-discovery.service repobeagle-admission.service \
      repobeagle-scan.service repobeagle-staging.service repobeagle-health.service; do
      systemctl --user stop "$unit" 2>/dev/null || true
    done
    for _ in $(seq 1 30); do
      active=$(systemctl --user is-active repobeagle-discovery.service repobeagle-admission.service \
        repobeagle-scan.service repobeagle-staging.service repobeagle-health.service 2>/dev/null || true)
      if ! printf '%s\n' "$active" | grep -q '^active$'; then
        break
      fi
      sleep 1
    done
    active=$(systemctl --user is-active repobeagle-discovery.service repobeagle-admission.service \
      repobeagle-scan.service repobeagle-staging.service repobeagle-health.service 2>/dev/null || true)
    if printf '%s\n' "$active" | grep -q '^active$'; then
      echo "service units are still active" >&2
      exit 1
    fi
  fi
}
start_timers() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload
    systemctl --user enable --now repobeagle-discovery.timer repobeagle-admission.timer \
      repobeagle-health.timer 2>/dev/null || true
  fi
}
case "$cmd" in
  upgrade)
    [[ -n "$backup_dir" ]] || { echo "upgrade requires --backup-dir" >&2; exit 2; }
    [[ -d "$backup_dir" ]] || { echo "backup directory must exist" >&2; exit 2; }
    [[ -d "$data_dir" ]] || { echo "data directory missing" >&2; exit 2; }
    [[ -s "$data_dir/spec.json" ]] || { echo "missing data spec" >&2; exit 2; }
    [[ -f "$data_dir/state.sqlite3" ]] || { echo "missing state database" >&2; exit 2; }
    release_id=${release_id:-$(date -u +%Y%m%dT%H%M%SZ)}
    [[ "$release_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid release id" >&2; exit 2; }
    mkdir -p "$data_dir/releases"
    [[ ! -e "$data_dir/releases/$release_id" ]] || { echo "release already exists: $release_id" >&2; exit 1; }
    staging="$data_dir/releases/.$release_id.tmp"
    rm -rf "$staging"
    trap 'rm -rf "$staging"' ERR
    python3 -m rb_service.deploy stage "$repo_root" "$staging" --commit "$commit"
    mv "$staging" "$data_dir/releases/$release_id"
    trap - ERR
    release="$data_dir/releases/$release_id"
    python3 -m rb_service.deploy verify "$release"
    python3 -m rb_service.deploy check-spec "$release" "$data_dir/spec.json"
    stop_timers
    exec 9>"$data_dir/writer.lock"
    flock -n 9 || { echo "writer lock is busy" >&2; exit 1; }
    python3 -m ops.backup --data-dir "$data_dir" --dest "$backup_dir" --commit "$commit" --lock-held >/dev/null
    (cd "$release" && PYTHONPATH="$release" python3 -m rb_service.migrate "$data_dir/state.sqlite3" --apply >/dev/null)
    python3 -m rb_service.deploy switch "$data_dir" "$release_id"
    mkdir -p "$units"
    install -m600 "$release"/ops/repobeagle-*.service "$release"/ops/repobeagle-*.timer "$units/"
    [[ -f "$data_dir/modes.json" ]] || install -m600 "$release/ops/modes.example.json" "$data_dir/modes.json"
    flock -u 9
    start_timers
    echo "upgraded to $release_id ($commit)"
    ;;
  rollback)
    [[ -n "$release_id" ]] || { echo "rollback requires --release-id" >&2; exit 2; }
    [[ "$release_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid release id" >&2; exit 2; }
    stop_timers
    exec 9>"$data_dir/writer.lock"
    flock -n 9 || { echo "writer lock is busy" >&2; exit 1; }
    python3 -m rb_service.deploy rollback "$data_dir" "$release_id"
    flock -u 9
    start_timers
    echo "rolled back to $release_id"
    ;;
  *) echo "expected upgrade or rollback" >&2; exit 2 ;;
esac
