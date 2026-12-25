#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
DEV_ROOT="$HOME/.guardian-dev"
SERVICE="$(sed -n 's/^DAEMON_MACH_SERVICE *= *//p' Config.xcconfig | tail -1)"
WATCH_PATH="$(sed -n 's/^DEFAULT_WATCH_PATH *= *//p' Config.xcconfig | tail -1)"
SUPPORT="$HOME/Library/Application Support/${SERVICE%.daemon}-Dev"
AGENT="$HOME/Library/LaunchAgents/$SERVICE.plist"
[[ -n "$SERVICE" && -n "$WATCH_PATH" ]] || { echo "Run setup or set service and watch path in Config.xcconfig" >&2; exit 1; }
mkdir -p "$(dirname "$AGENT")" "$SUPPORT" "$WATCH_PATH"

cat > "$AGENT" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$SERVICE</string>
<key>ProgramArguments</key><array><string>$DEV_ROOT/GuardianDaemon</string></array>
<key>MachServices</key><dict><key>$SERVICE</key><true/></dict>
<key>EnvironmentVariables</key><dict><key>GUARDIAN_SUPPORT_DIR</key><string>$SUPPORT</string></dict>
<key>RunAtLoad</key><true/>
</dict></plist>
EOF
chmod 600 "$AGENT"
launchctl bootout "gui/$(id -u)" "$AGENT" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$AGENT"
open "$DEV_ROOT/Guardian.app"
echo "Guardian dev is running. Stop with: launchctl bootout gui/$(id -u) '$AGENT'"
