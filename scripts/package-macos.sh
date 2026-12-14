#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

if [ -z "${DEVELOPER_DIR:-}" ] && [ -d /Applications/Xcode.app/Contents/Developer ]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

# Use the same directory for the Cargo build and its bundled executable.
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked

app="$CARGO_TARGET_DIR/Monitor CVE.app"
mkdir -p "$app/Contents/MacOS"
cp scripts/Info.plist "$app/Contents/Info.plist"
install -m 755 "$CARGO_TARGET_DIR/debug/monitor-cve" "$app/Contents/MacOS/monitor-cve"
codesign --force --sign - "$app"
printf '\nAplicación creada en %s\n' "$app"
