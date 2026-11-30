#!/bin/sh
# Ordinode Agent for Mac: installer for test Macs.
# Run it as the Mac's normal user (not with sudo), in the folder that also contains Ordinode-Agent-macOS.zip:
#
#   ORDINODE_SERVER_URL=https://mdm.example.com sh install-on-mac.sh
#
# It asks for the enrollment token (input hidden) unless ORDINODE_ENROLLMENT_TOKEN is set. Create the
# token in the Ordinode console (Computers > Agents > Enrollment tokens); it is short-lived and used once.
# The agent is read-only: it reports hardware, macOS version and apps every 15 minutes, runs as a
# hidden per-user background agent, and needs no administrator rights.
set -eu
SCRIPT_DIRECTORY="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ARCHIVE="$SCRIPT_DIRECTORY/Ordinode-Agent-macOS.zip"
INSTALL_DIRECTORY="$HOME/Applications"
INSTALLED_APP="$INSTALL_DIRECTORY/Ordinode Agent.app"
LAUNCH_AGENT="$HOME/Library/LaunchAgents/com.ordinode.agent.plist"
SUPPORT_DIRECTORY="$HOME/Library/Application Support/OrdinodeAgent"
SETTINGS_FILE="$SUPPORT_DIRECTORY/settings.json"

[ "$(id -u)" != "0" ] || { echo "Run this as the Mac's user, not with sudo." >&2; exit 1; }
[ -f "$ARCHIVE" ] || { echo "Keep this installer next to Ordinode-Agent-macOS.zip." >&2; exit 1; }

SERVER_URL="${ORDINODE_SERVER_URL:-}"
if [ -z "$SERVER_URL" ]; then printf "Ordinode server URL (https://…): "; IFS= read -r SERVER_URL; fi
SERVER_URL="${SERVER_URL%/}"
case "$SERVER_URL" in https://*|http://127.0.0.1*|http://localhost*) ;; *) echo "Use an https:// server URL." >&2; exit 1 ;; esac

ENROLLMENT_TOKEN="${ORDINODE_ENROLLMENT_TOKEN:-}"
if [ -z "$ENROLLMENT_TOKEN" ]; then
  printf "Ordinode enrollment token: "; stty -echo; IFS= read -r ENROLLMENT_TOKEN; stty echo; printf "\n"
fi
[ -n "$ENROLLMENT_TOKEN" ] || { echo "An enrollment token is required." >&2; exit 1; }

launchctl bootout "gui/$(id -u)/com.ordinode.agent" 2>/dev/null || true
mkdir -p "$INSTALL_DIRECTORY"
rm -rf "$INSTALLED_APP"
ditto -x -k "$ARCHIVE" "$INSTALL_DIRECTORY"
# This build has a local (ad-hoc) signature, not an Apple Developer ID. A copied or downloaded zip is
# quarantined and macOS would refuse to start it; for these test Macs we clear the flag on this one app.
xattr -dr com.apple.quarantine "$INSTALLED_APP" 2>/dev/null || true
codesign --verify --deep --strict "$INSTALLED_APP"

mkdir -p "$SUPPORT_DIRECTORY"
cat > "$SETTINGS_FILE" <<JSON
{"serverURL":"$SERVER_URL","enrollmentToken":"","agentID":null,"deviceID":null}
JSON
# The enrollment token lives in the user's Keychain (never in the settings file) until the agent has
# exchanged it, with a CSR, for its client certificate; the agent deletes it afterwards.
security add-generic-password -U -s com.ordinode.agent -a enrollment-token -w "$ENROLLMENT_TOKEN" -T "$INSTALLED_APP/Contents/MacOS/OrdinodeAgent" >/dev/null

mkdir -p "$(dirname "$LAUNCH_AGENT")"
cat > "$LAUNCH_AGENT" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.ordinode.agent</string>
  <key>ProgramArguments</key><array><string>$INSTALLED_APP/Contents/MacOS/OrdinodeAgent</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict></plist>
PLIST
launchctl bootstrap "gui/$(id -u)" "$LAUNCH_AGENT"
echo "Ordinode Agent installed for $(id -un). It reports to $SERVER_URL and starts at login."
echo "Remove it with: sh uninstall-on-mac.sh"
