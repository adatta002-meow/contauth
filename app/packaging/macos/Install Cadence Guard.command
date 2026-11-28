#!/bin/bash
# Double-click after dragging "Cadence Guard.app" to Applications.
# Installs the background service (LaunchDaemon) and per-user agent (LaunchAgent).
APP="/Applications/Cadence Guard.app"
RES="$APP/Contents/Resources/cadence"
if [[ ! -x "$RES/cadenced" ]]; then
  osascript -e 'display alert "Cadence Guard" message "Drag Cadence Guard.app into the Applications folder first, then run this installer again."'
  exit 1
fi
echo "Cadence Guard needs your administrator password to install its background service."
sudo /bin/bash "$RES/install.sh" "$RES/cadenced" && open "$APP"
echo
read -r -p "Press Return to close."
