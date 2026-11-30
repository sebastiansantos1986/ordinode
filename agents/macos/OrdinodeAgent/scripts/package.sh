#!/bin/bash
# Builds the Mac agent daemon and makes a kit to copy to test Macs:
#   dist/Ordinode-Agent-macOS-kit.zip  ->  ordinode-agentd, install-on-mac.sh, uninstall-on-mac.sh
set -euo pipefail
SCRIPT_DIRECTORY="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIRECTORY="$(cd "$SCRIPT_DIRECTORY/.." && pwd)"
DIST="$PROJECT_DIRECTORY/dist"
KIT="$DIST/Ordinode-Agent-macOS-kit"

"$SCRIPT_DIRECTORY/build.sh"
rm -rf "$KIT" "$KIT.zip"
mkdir -p "$KIT"
cp "$DIST/ordinode-agentd" "$SCRIPT_DIRECTORY/install-on-mac.sh" "$SCRIPT_DIRECTORY/uninstall-on-mac.sh" "$KIT/"
chmod +x "$KIT"/*.sh "$KIT/ordinode-agentd"
(cd "$DIST" && ditto -c -k --keepParent "Ordinode-Agent-macOS-kit" "Ordinode-Agent-macOS-kit.zip")
shasum -a 256 "$KIT/ordinode-agentd"
echo "Kit ready: $KIT.zip"
