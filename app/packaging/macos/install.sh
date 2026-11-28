#!/bin/bash
# Install Cadence Guard on macOS (run with sudo from the repository root after `cargo build --release`).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BIN="${1:-$ROOT/target/release/cadenced}"
DEST="/Library/Application Support/CadenceGuard"

[[ -x "$BIN" ]] || { echo "build first: cargo build --release -p cadenced --features vendored-openssl" >&2; exit 1; }

install -d -o root -g wheel -m 0755 "$DEST" "$DEST/bin" "$DEST/models" /Library/Logs/CadenceGuard
install -d -o root -g wheel -m 0700 "$DEST/private"
install -o root -g wheel -m 0755 "$BIN" "$DEST/bin/cadenced"

# ONNX Runtime for the Stage-3 embedding model (optional; Stage 3 falls back to IF+LOF without it).
for ORT in "$HERE/libonnxruntime.dylib" "$ROOT/vendor/libonnxruntime.dylib"; do
  if [[ -f "$ORT" ]]; then
    install -o root -g wheel -m 0644 "$ORT" "$DEST/bin/libonnxruntime.dylib"
    break
  fi
done

install -o root -g wheel -m 0644 "$HERE/com.cadenceguard.daemon.plist" /Library/LaunchDaemons/
install -o root -g wheel -m 0644 "$HERE/com.cadenceguard.agent.plist" /Library/LaunchAgents/

launchctl bootout system/com.cadenceguard.daemon 2>/dev/null || true
launchctl bootstrap system /Library/LaunchDaemons/com.cadenceguard.daemon.plist

CONSOLE_UID=$(stat -f %u /dev/console)
if [[ "$CONSOLE_UID" != "0" ]]; then
  launchctl bootout "gui/$CONSOLE_UID/com.cadenceguard.agent" 2>/dev/null || true
  launchctl bootstrap "gui/$CONSOLE_UID" /Library/LaunchAgents/com.cadenceguard.agent.plist
fi

cat <<MSG

Cadence Guard installed.

  1. System Settings › Privacy & Security › Input Monitoring → enable "cadenced"
     ($DEST/bin/cadenced). macOS asks the first time the agent starts.
  2. Dashboard: /Applications/Cadence Guard.app (from the .dmg, or \`npm run tauri build\` in ui/).
  3. Open the dashboard › Out-of-band alerts and set your SMTP account so strike alerts and
     one-time codes can reach you.

The first ~2,000 keystrokes are collected silently (no locking). Logs: /Library/Logs/CadenceGuard/
MSG
