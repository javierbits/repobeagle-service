#!/bin/bash
# Install an independent, finite user timer. Never reset an existing sample.
set -euo pipefail
umask 077
d=$HOME/.local/share/repobeagle-observe
units=$HOME/.config/systemd/user
mkdir -p "$d/app/rb_service" "$units"
test ! -e "$d/observations.sqlite3"
install -m600 rb_service/{__init__,sources,hub,observe}.py "$d/app/rb_service/"
install -m600 ops/repobeagle-observe.service "$units/"
{
  echo '[Unit]'
  echo 'Description=Seven-day RepoBeagle metadata sample'
  echo '[Timer]'
  for i in {0..7}; do
    echo "OnCalendar=$(date -u -d "+$i days" +%F) *:00/10:00 UTC"
  done
  echo 'Persistent=true'
  echo '[Install]'
  echo 'WantedBy=timers.target'
} > "$units/repobeagle-observe.timer"
systemctl --user daemon-reload
systemctl --user start repobeagle-observe.service
systemctl --user enable --now repobeagle-observe.timer
