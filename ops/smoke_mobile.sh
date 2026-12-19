#!/bin/bash
# Capture a 375x800 headless Chromium screenshot for manual mobile inspection.
# Usage: ops/smoke_mobile.sh URL_OR_FILE OUTPUT_PNG
# Index pages fetch search shards over HTTP and need an http:// URL; repository
# report pages also work from file://.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 URL_OR_FILE OUTPUT_PNG" >&2
  exit 2
fi
target=$1
output=$2
case "$target" in
  -*) echo "target must not start with '-': $target" >&2; exit 2 ;;
esac
chrome=${CHROME:-}
if [[ -z "$chrome" ]]; then
  for candidate in chromium chromium-browser google-chrome chrome; do
    if command -v "$candidate" >/dev/null 2>&1; then
      chrome=$(command -v "$candidate")
      break
    fi
  done
fi
if [[ -z "$chrome" ]]; then
  for candidate in \
    "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux*/chrome \
    "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux/chrome; do
    if [[ -x "$candidate" ]]; then
      chrome=$candidate
      break
    fi
  done
fi
if [[ -z "$chrome" || ! -x "$chrome" ]]; then
  echo "chromium binary not found; set CHROME" >&2
  exit 1
fi
args=(
  --headless=new
  --disable-gpu
  --disable-dev-shm-usage
  --hide-scrollbars
  --window-size=375,800
  --virtual-time-budget=5000
)
if [[ "${CHROME_NO_SANDBOX:-1}" == "1" ]]; then
  args+=(--no-sandbox)
fi
if ! timeout 90 "$chrome" "${args[@]}" --screenshot="$output" "$target" >/dev/null 2>&1; then
  echo "screenshot failed (timeout or Chromium error)" >&2
  exit 1
fi
test -s "$output"
echo "screenshot: $output"
