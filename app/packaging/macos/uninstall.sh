#!/bin/bash
# Remove Cadence Guard from macOS. Pass --purge to also delete the encrypted vault and its Keychain key.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
CONSOLE_UID=$(stat -f %u /dev/console)
[[ "$CONSOLE_UID" != "0" ]] && launchctl bootout "gui/$CONSOLE_UID/com.cadenceguard.agent" 2>/dev/null || true
launchctl bootout system/com.cadenceguard.daemon 2>/dev/null || true
rm -f /Library/LaunchDaemons/com.cadenceguard.daemon.plist /Library/LaunchAgents/com.cadenceguard.agent.plist
rm -rf "/Library/Application Support/CadenceGuard/bin"
if [[ "${1:-}" == "--purge" ]]; then
  rm -rf "/Library/Application Support/CadenceGuard" /Library/Logs/CadenceGuard
  security delete-generic-password -s com.cadenceguard.vault -a master-key-v1 /Library/Keychains/System.keychain 2>/dev/null || true
  echo "Vault, models and Keychain key removed."
fi
echo "Cadence Guard removed."
