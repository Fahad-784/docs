#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -t 0 ]]; then
  echo "setup requires an interactive terminal" >&2
  exit 1
fi

read_config() { sed -n "s/^$1 *= *//p" Config.xcconfig | tail -1; }
default_bundle_id="$(read_config APP_BUNDLE_ID)"
default_server_url="$(read_config DEFAULT_SERVER_URL)"
default_watch_path="$(read_config DEFAULT_WATCH_PATH)"
default_agent_id="$(read_config DEFAULT_AGENT_ID)"
default_agent_token="$(read_config DEFAULT_AGENT_TOKEN)"
default_scan_interval="$(read_config DEFAULT_SCAN_INTERVAL)"
default_marketing_version="$(read_config MARKETING_VERSION)"
default_project_version="$(read_config CURRENT_PROJECT_VERSION)"

read -r -p "Bundle ID [$default_bundle_id]: " bundle_id
bundle_id=${bundle_id:-$default_bundle_id}
if [[ ! "$bundle_id" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; then
  echo "Invalid bundle ID" >&2
  exit 1
fi
read -r -p "Apple Team ID (blank for dev): " team_id
if [[ -n "$team_id" && ! "$team_id" =~ ^[A-Z0-9]{10}$ ]]; then
  echo "Team ID must be ten uppercase letters or digits" >&2
  exit 1
fi
read -r -p "Server URL [$default_server_url]: " server_url
server_url=${server_url:-$default_server_url}
if ! python3 - "$server_url" <<'PY'
from urllib.parse import urlsplit
import sys
try:
    url = urlsplit(sys.argv[1])
    valid_https = url.scheme == "https" and bool(url.hostname)
    valid_local_http = (
        url.scheme == "http"
        and url.hostname in ("127.0.0.1", "localhost")
        and url.port is not None
    )
    valid = (valid_https or valid_local_http) and not (
        url.username or url.password or url.query or url.fragment
    )
except ValueError:
    valid = False
sys.exit(0 if valid else 1)
PY
then
  echo "Use HTTPS, or HTTP on localhost for development" >&2
  exit 1
fi
read -r -p "Path to monitor [$default_watch_path]: " watch_path
watch_path=${watch_path:-$default_watch_path}
if [[ "$watch_path" != /* || "$watch_path" == "/" || "$watch_path" =~ (^|/)\.\.?(/|$) ]]; then
  echo "Watch path must be a normalized absolute path other than /" >&2
  exit 1
fi
spki=""
if [[ "$server_url" == https://* ]]; then
  host_port="$(python3 -c 'from urllib.parse import urlsplit; import sys; u=urlsplit(sys.argv[1]); print(u.hostname or ""); print(u.port or 443)' "$server_url")"
  host="$(printf '%s\n' "$host_port" | sed -n '1p')"
  port="$(printf '%s\n' "$host_port" | sed -n '2p')"
  [[ -n "$host" ]] || { echo "Invalid HTTPS server URL" >&2; exit 1; }
  echo "Fetching a TLS-verified SPKI pin for $host ..."
  spki="$(openssl s_client -connect "$host:$port" -servername "$host" \
      -verify 5 -verify_hostname "$host" -verify_return_error </dev/null 2>/dev/null \
      | openssl x509 -pubkey -noout \
      | openssl pkey -pubin -outform DER \
      | shasum -a 256 | cut -d' ' -f1)"
  [[ "$spki" =~ ^[0-9a-f]{64}$ ]] || { echo "Could not obtain a verified SPKI pin" >&2; exit 1; }
fi

cat > Config.xcconfig <<EOF
APP_BUNDLE_ID = $bundle_id
DAEMON_BUNDLE_ID = $bundle_id.daemon
DAEMON_MACH_SERVICE = $bundle_id.daemon
DEVELOPMENT_TEAM = $team_id
CODE_SIGN_STYLE = Automatic
APP_SIGN_IDENTITY = $(read_config APP_SIGN_IDENTITY)
INSTALLER_SIGN_IDENTITY = $(read_config INSTALLER_SIGN_IDENTITY)
NOTARY_PROFILE = $(read_config NOTARY_PROFILE)
DEFAULT_SERVER_URL = $server_url
DEFAULT_SERVER_SPKI = $spki
DEFAULT_AGENT_ID = $default_agent_id
DEFAULT_AGENT_TOKEN = $default_agent_token
DEFAULT_WATCH_PATH = $watch_path
DEFAULT_SCAN_INTERVAL = $default_scan_interval
MARKETING_VERSION = $default_marketing_version
CURRENT_PROJECT_VERSION = $default_project_version
EOF
echo "Wrote guardian/Config.xcconfig. Set a real server token during onboarding/configuration."
