#!/bin/bash
RES="/Applications/Cadence Guard.app/Contents/Resources/cadence"
echo "Removing the Cadence Guard background service (your encrypted profile is kept; add --purge to delete it)."
sudo /bin/bash "$RES/uninstall.sh" "$@"
read -r -p "Press Return to close."
