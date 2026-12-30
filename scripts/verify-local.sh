#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=15.0 CARGO_TARGET_DIR="$PWD/target"
cargo fmt --check
cargo clippy --release --locked --all-targets -- -D warnings
cargo test --release --locked
swift test
for f in Packaging/*.plist Packaging/*.entitlements; do plutil -lint "$f"; done
cargo build --locked --release
python3 tests/record.py target/release/torwaechter
python3 tests/reports.py target/release/torwaechter
swift build -c release
git diff --check
