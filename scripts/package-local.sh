#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=15.0 CARGO_TARGET_DIR="$PWD/target"

release_env="${RELEASE_ENV_FILE:-$HOME/.config/torwaechter/release.env}"
if [[ "${WITH_EXTENSION:-}" != "0" && -f "$release_env" ]]; then
    set -a
    # shellcheck source=/dev/null
    source "$release_env"
    set +a
    : "${WITH_EXTENSION:=1}"
fi

cargo build --release --locked
swift build -c release
mkdir -p target/dist
staging=$(mktemp -d "$PWD/target/dist/stage-XXXXXX")
export APP="$staging/Torwaechter.app"
bin="$APP/Contents/MacOS"
mkdir -p "$bin" "$APP/Contents/Resources"
cp Packaging/AppInfo.plist "$APP/Contents/Info.plist"
if commit=$(git rev-parse HEAD 2>/dev/null); then
    plutil -replace TorwaechterSourceCommit -string "$commit" "$APP/Contents/Info.plist"
fi
cp .build/release/Torwaechter "$bin/"
cp target/release/torwaechter "$bin/torwaechter-cli"
cp LICENSE README.md "$APP/Contents/Resources/"
identity="${SIGN_IDENTITY:--}"
stamp=--timestamp=none
if [[ "$identity" != "-" ]]; then stamp=--timestamp; fi
codesign --force "$stamp" --options runtime --sign "$identity" "$bin/torwaechter-cli"
if [[ "${WITH_EXTENSION:-0}" == 1 ]]; then
    bash scripts/embed-provider.sh
    host_ent=$(mktemp)
    trap 'rm -f "$host_ent"' EXIT
    sed -e "s/\$(TeamIdentifierPrefix)/$TEAM_ID./g" -e "s/\$(TeamIdentifier)/$TEAM_ID/g" Packaging/host.entitlements > "$host_ent"
    codesign --force "$stamp" --options runtime --sign "$identity" --entitlements "$host_ent" "$APP"
else
    codesign --force "$stamp" --options runtime --sign "$identity" "$APP"
fi
codesign --verify --deep --strict --verbose=2 "$APP"
zip="$staging/Torwaechter-$(uname -m).zip"
ditto -c -k --keepParent "$APP" "$zip"
if [[ "${SKIP_NOTARY:-0}" != 1 && -n "${NOTARY_PROFILE:-}" ]]; then
    xcrun notarytool submit "$zip" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"
    xcrun stapler validate "$APP"
    ditto -c -k --keepParent "$APP" "$staging/Torwaechter-notarized.zip"
fi
shasum -a 256 "$staging"/*.zip
echo "$APP"
