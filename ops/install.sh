#!/bin/bash
# Run from a reviewed service checkout after importing the historical catalog.
set -euo pipefail
umask 077
repo_root=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_root"
d=$HOME/.local/share/repobeagle-service
units=$HOME/.config/systemd/user
test -s "$d/site/manifest.json"
test -s "$d/vault/publisher.sqlite3"
docker image inspect "$(jq -er .image ops/spec.json)" >/dev/null
if ! docker network inspect rb-restricted-pilot >/dev/null 2>&1; then
    docker network create --internal --opt com.docker.network.bridge.gateway_mode_ipv4=isolated \
        --label repobeagle.private=pilot rb-restricted-pilot
fi
for guarded in writer.lock tools curated.commit app app/ops app/rb_service app/rb_service/providers raw; do
    if [[ -L "$d/$guarded" ]]; then
        echo "$guarded must not be a symlink" >&2
        exit 1
    fi
done
for guarded in tools app app/ops app/rb_service app/rb_service/providers raw; do
    if [[ -e "$d/$guarded" && ! -d "$d/$guarded" ]]; then
        echo "$guarded must be a directory" >&2
        exit 1
    fi
done
mkdir -p "$units" "$d/tools" "$d/app/ops" "$d/app/rb_service/providers" "$d/raw"
exec 9>"$d/writer.lock"
flock -n 9
if [[ -f "$d/spec.json" ]]; then cmp ops/spec.json "$d/spec.json"; fi
install -m600 ops/spec.json "$d/"
for file in ops/tools/index*.txt; do
    dest="$d/tools/${file##*/}"
    if [[ -L "$dest" ]]; then
        echo "$dest must not be a symlink" >&2
        exit 1
    fi
    test -e "$dest" || install -m600 "$file" "$dest"
done
commit=$(git -C "$repo_root" rev-parse HEAD)
if [[ ! -s "$d/curated.commit" ]]; then
    printf '%s\n' "$commit" > "$d/curated.commit"
    chmod 600 "$d/curated.commit"
fi
install -m600 rb_service/*.py "$d/app/rb_service/"
install -m600 rb_service/*.png "$d/app/rb_service/"
install -m600 rb_service/providers/*.py "$d/app/rb_service/providers/"
install -m600 ops/relay.py ops/scan.sh "$d/app/ops/"
install -m600 ops/repobeagle-local.service ops/repobeagle-pilot.{service,timer} "$units/"
systemctl --user daemon-reload
systemctl --user enable repobeagle-local.service repobeagle-pilot.timer
systemctl --user restart repobeagle-local.service
flock -u 9
systemctl --user restart repobeagle-pilot.timer
