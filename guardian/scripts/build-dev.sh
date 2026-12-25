#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
DERIVED="$PWD/build/DerivedData-Dev"

xcodebuild -project Guardian.xcodeproj -scheme Guardian -configuration Debug \
  -derivedDataPath "$DERIVED" CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO \
  CODE_SIGNING_ALLOWED=NO -quiet

DEV_ROOT="$HOME/.guardian-dev"
mkdir -p "$DEV_ROOT"
codesign --force --deep --sign - "$DERIVED/Build/Products/Debug/Guardian.app"
codesign --force --sign - "$DERIVED/Build/Products/Debug/GuardianDaemon"
cp "$DERIVED/Build/Products/Debug/GuardianDaemon" "$DEV_ROOT/GuardianDaemon"
ditto "$DERIVED/Build/Products/Debug/Guardian.app" "$DEV_ROOT/Guardian.app"
echo "Dev artifacts installed in $DEV_ROOT"
