#!/usr/bin/env bash
# Launch a real Chrome with remote-debugging enabled in a dedicated profile.
# You log in to X here (interactively, like normal Chrome), then leave it running.
# scan-and-report.mjs --cdp attaches to it.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE_DIR="${CHROME_CDP_PROFILE:-$SCRIPT_DIR/../chrome-cdp-profile}"
PORT="${CHROME_CDP_PORT:-9222}"

mkdir -p "$PROFILE_DIR"

CHROME_BIN="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if [[ ! -x "$CHROME_BIN" ]]; then
  echo "Chrome not found at $CHROME_BIN" >&2
  exit 1
fi

echo "Launching Chrome with remote-debugging on port $PORT, profile: $PROFILE_DIR"
echo "Log in to https://x.com/ in this window once, then leave it running."
echo "When done with scanning, you can quit this Chrome window."
exec "$CHROME_BIN" \
  --remote-debugging-port="$PORT" \
  --user-data-dir="$PROFILE_DIR" \
  --no-first-run \
  --no-default-browser-check \
  https://x.com/home
