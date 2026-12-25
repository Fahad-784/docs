#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

value() { sed -n "s/^$1 *= *//p" Config.xcconfig | tail -1; }
TEAM_ID="$(value DEVELOPMENT_TEAM)"
BUNDLE_ID="$(value APP_BUNDLE_ID)"
APP_IDENTITY_PREFIX="$(value APP_SIGN_IDENTITY)"
INSTALLER_IDENTITY_PREFIX="$(value INSTALLER_SIGN_IDENTITY)"
NOTARY_PROFILE="$(value NOTARY_PROFILE)"
SERVER_URL="$(value DEFAULT_SERVER_URL)"
SERVER_PIN="$(value DEFAULT_SERVER_SPKI)"
WATCH_PATH="$(value DEFAULT_WATCH_PATH)"
[[ -n "$TEAM_ID" ]] || { echo "Set DEVELOPMENT_TEAM in Config.xcconfig" >&2; exit 1; }
[[ -n "$BUNDLE_ID" ]] || { echo "Set APP_BUNDLE_ID in Config.xcconfig" >&2; exit 1; }
[[ "$SERVER_URL" == https://* ]] || { echo "Production requires an HTTPS DEFAULT_SERVER_URL" >&2; exit 1; }
[[ "$SERVER_PIN" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "Production requires a 64-character DEFAULT_SERVER_SPKI pin" >&2; exit 1; }
[[ "$WATCH_PATH" == /* && "$WATCH_PATH" != "/" ]] || { echo "Set an absolute DEFAULT_WATCH_PATH other than /" >&2; exit 1; }

resolve_identity() {
  local prefix="$1"
  local policy="$2"
  local matches
  matches="$(security find-identity -v -p "$policy" \
    | sed -nE 's/.*"([^"]+)".*/\1/p' \
    | grep -F "$prefix" \
    | grep -F "($TEAM_ID)" || true)"
  [[ "$(printf '%s\n' "$matches" | sed '/^$/d' | wc -l | tr -d ' ')" == 1 ]] || {
    echo "Expected exactly one valid '$prefix' identity for Team ID $TEAM_ID; found:" >&2
    printf '%s\n' "$matches" >&2
    exit 1
  }
  printf '%s' "$matches"
}
APP_IDENTITY="$(resolve_identity "$APP_IDENTITY_PREFIX" codesigning)"
INSTALLER_IDENTITY="$(resolve_identity "$INSTALLER_IDENTITY_PREFIX" basic)"
[[ -n "$NOTARY_PROFILE" ]] || { echo "Set NOTARY_PROFILE in Config.xcconfig" >&2; exit 1; }

DERIVED="$PWD/build/DerivedData-Prod"
xcodebuild -project Guardian.xcodeproj -scheme Guardian -configuration Release \
  -derivedDataPath "$DERIVED" DEVELOPMENT_TEAM="$TEAM_ID" \
  CODE_SIGN_IDENTITY="$APP_IDENTITY" -quiet
APP="$DERIVED/Build/Products/Release/Guardian.app"
DAEMON="$DERIVED/Build/Products/Release/GuardianDaemon"
codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" "$DAEMON"
codesign --force --options runtime --timestamp --deep --sign "$APP_IDENTITY" "$APP"
codesign --verify --strict --verbose=2 "$DAEMON"
codesign --verify --deep --strict --verbose=2 "$APP"

ROOT="$PWD/build/pkgroot"
rm -rf "$ROOT"
mkdir -p "$ROOT/Applications" "$ROOT/Library/LaunchDaemons" "$ROOT/Library/PrivilegedHelperTools"
ditto "$APP" "$ROOT/Applications/Guardian.app"
install -m 755 "$DAEMON" "$ROOT/Library/PrivilegedHelperTools/$BUNDLE_ID.daemon"
sed "s|@SERVICE@|$BUNDLE_ID.daemon|g; s|@DAEMON@|/Library/PrivilegedHelperTools/$BUNDLE_ID.daemon|g" \
  scripts/guardian-launchdaemon.plist.in > "$ROOT/Library/LaunchDaemons/$BUNDLE_ID.daemon.plist"
mkdir -p build/pkg-scripts
sed "s|@SERVICE@|$BUNDLE_ID.daemon|g" scripts/pkg-scripts/postinstall.in > build/pkg-scripts/postinstall
chmod 755 build/pkg-scripts/postinstall
pkgbuild --root "$ROOT" --scripts build/pkg-scripts \
  --identifier "$BUNDLE_ID.pkg" --version "$(value MARKETING_VERSION)" \
  --install-location / "build/Guardian-$(value MARKETING_VERSION).unsigned.pkg"
productsign --sign "$INSTALLER_IDENTITY" "build/Guardian-$(value MARKETING_VERSION).unsigned.pkg" \
  "build/Guardian-$(value MARKETING_VERSION).pkg"
rm "build/Guardian-$(value MARKETING_VERSION).unsigned.pkg"
if [[ -n "$NOTARY_PROFILE" ]]; then
  xcrun notarytool submit "build/Guardian-$(value MARKETING_VERSION).pkg" \
    --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "build/Guardian-$(value MARKETING_VERSION).pkg"
fi
echo "Created build/Guardian-$(value MARKETING_VERSION).pkg"
