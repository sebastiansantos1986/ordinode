#!/bin/bash
set -euo pipefail
# Development installer: builds the app and installs it for the current user.
# Usage: ORDINODE_SERVER_URL=https://mdm.example.com ORDINODE_ENROLLMENT_TOKEN=<token> scripts/install.sh

SCRIPT_DIRECTORY="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIRECTORY="$(cd "$SCRIPT_DIRECTORY/.." && pwd)"
SOURCE_APP="$PROJECT_DIRECTORY/dist/Ordinode Agent.app"
INSTALL_DIRECTORY="$HOME/Applications"
INSTALLED_APP="$INSTALL_DIRECTORY/Ordinode Agent.app"
LAUNCH_AGENTS_DIRECTORY="$HOME/Library/LaunchAgents"
LAUNCH_AGENT="$LAUNCH_AGENTS_DIRECTORY/com.ordinode.agent.plist"
SUPPORT_DIRECTORY="$HOME/Library/Application Support/OrdinodeAgent"

: "${ORDINODE_SERVER_URL:?set ORDINODE_SERVER_URL to your Ordinode server, e.g. https://mdm.example.com}"
case "$ORDINODE_SERVER_URL" in https://*|http://127.0.0.1*|http://localhost*) ;; *) echo "Use an https:// server URL." >&2; exit 1 ;; esac
"$SCRIPT_DIRECTORY/build.sh"
mkdir -p "$INSTALL_DIRECTORY"

if [ -e "$INSTALLED_APP" ]; then
  BACKUP_APP="$INSTALL_DIRECTORY/Ordinode Agent.previous.$(date +%Y%m%d%H%M%S).app"
  mv "$INSTALLED_APP" "$BACKUP_APP"
  echo "Preserved previous app: $BACKUP_APP"
fi

/usr/bin/ditto "$SOURCE_APP" "$INSTALLED_APP"
codesign --verify --deep --strict "$INSTALLED_APP"
mkdir -p "$SUPPORT_DIRECTORY"
cat > "$SUPPORT_DIRECTORY/settings.json" <<JSON
{"serverURL":"${ORDINODE_SERVER_URL%/}","enrollmentToken":"","agentID":null,"deviceID":null}
JSON
: "${ORDINODE_ENROLLMENT_TOKEN:?set ORDINODE_ENROLLMENT_TOKEN to a token from the Ordinode console}"
security add-generic-password -U -s com.ordinode.agent -a enrollment-token -w "$ORDINODE_ENROLLMENT_TOKEN" -T "$INSTALLED_APP/Contents/MacOS/OrdinodeAgent" >/dev/null
mkdir -p "$LAUNCH_AGENTS_DIRECTORY"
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
launchctl bootout "gui/$(id -u)/com.ordinode.agent" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$LAUNCH_AGENT"
echo "Installed managed background agent: $INSTALLED_APP"
echo "LaunchAgent: $LAUNCH_AGENT"
