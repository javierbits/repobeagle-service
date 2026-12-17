#!/bin/bash
# Offline transfer from the pilot only. Never put secrets in these directories.
set -euo pipefail
umask 077
d=$HOME/.local/share/repobeagle-service
dest=$(realpath "${1:?pass an existing private backup directory}")
[[ "$dest/" != "$d/"* ]]
exec 9>"$d/writer.lock"
flock -n 9
cd "$d"
need=$(du -sb . | cut -f1)
free=$(df --output=avail -B1 "$dest" | tail -1)
((free > need + 32*1024**3))
out=$(mktemp -d "$dest/repobeagle.XXXXXXXX")
tar --exclude='*-shm' -cf "$out/pilot.tar" state.sqlite3* spec.json tools vault raw site snapshot import.json
cd "$out"
sha256sum pilot.tar > SHA256SUMS
echo "$out"
