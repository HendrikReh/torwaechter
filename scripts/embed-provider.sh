#!/bin/bash
set -euo pipefail
: "${APP:?}" "${TEAM_ID:?}" "${APP_PROFILE:?}" "${FLOW_PROFILE:?}" "${SIGN_IDENTITY:?}"
ext="$APP/Contents/Library/SystemExtensions/de.hendrikreh.torwaechter.flow.systemextension"
mkdir -p "$ext/Contents/MacOS"
cp .build/release/FlowProvider "$ext/Contents/MacOS/"
sed "s/\$(TeamIdentifierPrefix)/$TEAM_ID./g" Packaging/FlowInfo.plist > "$ext/Contents/Info.plist"
cp "$FLOW_PROFILE" "$ext/Contents/embedded.provisionprofile"
cp "$APP_PROFILE" "$APP/Contents/embedded.provisionprofile"
codesign --force --timestamp --options runtime --sign "$SIGN_IDENTITY" --entitlements Packaging/provider.entitlements "$ext"
