#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GUARDIAN_DB="${GUARDIAN_DB:-/tmp/guardian-server/guardian.db}"
read_config() { sed -n "s/^$1 *= *//p" Config.xcconfig | tail -1; }
export GUARDIAN_DEV_AGENT_ID="$(read_config DEFAULT_AGENT_ID)"
export GUARDIAN_DEV_TOKEN="$(read_config DEFAULT_AGENT_TOKEN)"
SERVER_URL="$(read_config DEFAULT_SERVER_URL)"
export GUARDIAN_DEV_PORT="$(python3 -c 'from urllib.parse import urlsplit; import sys; print(urlsplit(sys.argv[1]).port or 5000)' "$SERVER_URL")"
[[ -n "$GUARDIAN_DEV_AGENT_ID" && -n "$GUARDIAN_DEV_TOKEN" ]] || {
  echo "Set DEFAULT_AGENT_ID and DEFAULT_AGENT_TOKEN in Config.xcconfig" >&2
  exit 1
}
echo "Development-only API: http://127.0.0.1:$GUARDIAN_DEV_PORT"
echo "Agent ID: $GUARDIAN_DEV_AGENT_ID"
echo "Token: $GUARDIAN_DEV_TOKEN"
exec python3 server.py
