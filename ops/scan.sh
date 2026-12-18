#!/bin/bash
set -euo pipefail
d=$1
python3 -m rb_service --db "$d/state.sqlite3" --spec "$d/spec.json" scan \
    --workers 1 --max-scans 1 --timeout 180 --out "$d/raw"
