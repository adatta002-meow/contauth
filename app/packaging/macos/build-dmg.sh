#!/bin/bash
# Build CadenceGuard-macOS.dmg (universal: Apple Silicon + Intel). Run on macOS 12+ with
# Xcode command-line tools, Rust (rustup) and Node 18+.
#
#   packaging/macos/build-dmg.sh
#
# Signing (optional, recommended): export
#   APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)"
# and, for notarization so Gatekeeper opens it without warnings:
#   APPLE_ID=you@example.com APPLE_TEAM_ID=TEAMID APPLE_PASSWORD=<app-specific password>
# Without an identity the app is ad-hoc signed (users right-click › Open the first time).
set -euo pipefail
[[ "$(uname)" == "Darwin" ]] || { echo "build-dmg.sh must run on macOS (Apple's SDK, codesign and hdiutil are required)" >&2; exit 1; }

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
IDENTITY="${APPLE_SIGNING_IDENTITY:--}"
OUT="$ROOT/dist-macos"
rm -rf "$OUT" && mkdir -p "$OUT"

echo "==> Rust targets"
rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null

echo "==> Daemon (universal)"
for T in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release -p cadenced --features vendored-openssl --target "$T"
done
lipo -create -output "$OUT/cadenced" \
  target/aarch64-apple-darwin/release/cadenced target/x86_64-apple-darwin/release/cadenced

echo "==> Dashboard (universal .app)"
(cd ui && npm ci && npx tauri build --target universal-apple-darwin --bundles app)
APP_SRC="$(find target/universal-apple-darwin/release/bundle/macos -maxdepth 1 -name '*.app' | head -1)"
APP="$OUT/Cadence Guard.app"
cp -R "$APP_SRC" "$APP"

echo "==> Embedding daemon + installer into the app bundle"
RES="$APP/Contents/Resources/cadence"
mkdir -p "$RES"
cp "$OUT/cadenced" "$RES/cadenced"
cp packaging/macos/install.sh packaging/macos/uninstall.sh \
   packaging/macos/com.cadenceguard.daemon.plist packaging/macos/com.cadenceguard.agent.plist "$RES/"
[[ -f vendor/libonnxruntime.dylib ]] && cp vendor/libonnxruntime.dylib "$RES/"
chmod 755 "$RES/cadenced" "$RES/install.sh" "$RES/uninstall.sh"

echo "==> Code signing ($([[ "$IDENTITY" == "-" ]] && echo ad-hoc || echo "$IDENTITY"))"
SIGN=(codesign --force --timestamp --options runtime -s "$IDENTITY")
[[ "$IDENTITY" == "-" ]] && SIGN=(codesign --force -s -)
[[ -f "$RES/libonnxruntime.dylib" ]] && "${SIGN[@]}" "$RES/libonnxruntime.dylib"
"${SIGN[@]}" --entitlements packaging/macos/cadenced.entitlements "$RES/cadenced"
"${SIGN[@]}" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

echo "==> Disk image"
STAGE="$OUT/stage"
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
cp "packaging/macos/Install Cadence Guard.command" "packaging/macos/Uninstall Cadence Guard.command" "$STAGE/"
chmod +x "$STAGE/"*.command
cat > "$STAGE/READ ME FIRST.txt" <<TXT
Cadence Guard $VERSION for macOS 11+ (Apple Silicon and Intel)

1. Drag "Cadence Guard" onto "Applications".
2. Double-click "Install Cadence Guard.command" and enter your password.
   (If macOS says it can't be opened: right-click it > Open > Open.)
3. System Settings > Privacy & Security > Input Monitoring: enable "cadenced".
4. In the dashboard, set up "Out-of-band alerts" to receive unlock codes by e-mail.

It learns silently for the first ~2,000 keystrokes and never locks during that time.
Your Mac login password always unlocks the screen.
To verify the installation:  "/Library/Application Support/CadenceGuard/bin/cadenced" selftest
TXT
DMG="$ROOT/CadenceGuard-macOS-$VERSION.dmg"
rm -f "$DMG"
hdiutil create -volname "Cadence Guard $VERSION" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$DMG"
[[ "$IDENTITY" != "-" ]] && codesign --force --timestamp -s "$IDENTITY" "$DMG"

if [[ "$IDENTITY" != "-" && -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_PASSWORD:-}" ]]; then
  echo "==> Notarizing"
  xcrun notarytool submit "$DMG" --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_PASSWORD" --wait
  xcrun stapler staple "$DMG"
fi

echo
echo "Built $DMG"
shasum -a 256 "$DMG"
