#!/bin/sh
# Ordinode Agent for Mac: installer for test Macs. Installs the agent as a root LaunchDaemon.
# Run it with sudo, in the folder that also contains ordinode-agentd:
#
#   sudo ORDINODE_SERVER_URL=https://mdm.example.com sh install-on-mac.sh
#
# It asks for the enrollment token (input hidden). Create the token in the Ordinode console
# (Computers > Agents > Enrollment tokens); it is short-lived and used once.
#
# Trust model: the daemon runs as root; its settings, the enrollment token (until the first
# enrollment) and its state live in /Library/Application Support/Ordinode (root, 0700); its key and
# certificate in the System keychain. Users of this Mac can neither read the token nor use the
# identity, so they cannot report as this Mac. The agent is read-only: it reports hardware, macOS
# version and apps. Notifications are not shown yet (README "Notifications (TODO)").
#
# The previous per-user agent (LaunchAgent in ~/Library/LaunchAgents) of the user running sudo is
# removed. Its identity in that user's login keychain is deleted too; the device re-enrolls with the
# new token.
set -eu
umask 077
SCRIPT_DIRECTORY="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BINARY="${ORDINODE_AGENT_BINARY:-$SCRIPT_DIRECTORY/ordinode-agentd}"
LABEL="com.ordinode.agent"
PROGRAM_DIRECTORY="/Library/Ordinode"
PROGRAM="$PROGRAM_DIRECTORY/ordinode-agentd"
STATE_DIRECTORY="/Library/Application Support/Ordinode"
LOG_DIRECTORY="/Library/Logs/Ordinode"
DAEMON_PLIST="/Library/LaunchDaemons/$LABEL.plist"

[ "$(id -u)" = "0" ] || { echo "Run this with sudo: the agent is a root LaunchDaemon." >&2; exit 1; }
[ -f "$BINARY" ] || { echo "Keep this installer next to ordinode-agentd ($BINARY not found)." >&2; exit 1; }

SERVER_URL="${ORDINODE_SERVER_URL:-}"
if [ -z "$SERVER_URL" ]; then printf "Ordinode server URL (https://...): "; IFS= read -r SERVER_URL; fi
SERVER_URL="${SERVER_URL%/}"
case "$SERVER_URL" in https://*|http://127.0.0.1*|http://localhost*) ;; *) echo "Use an https:// server URL." >&2; exit 1 ;; esac
case "$SERVER_URL" in *\"*|*\\*|*"<"*|*">"*|*"&"*) echo "The server URL contains invalid characters." >&2; exit 1 ;; esac

# Prefer typing the token at the prompt: "sudo ORDINODE_ENROLLMENT_TOKEN=... sh ..." puts it in sudo's
# argument list, which other users of this Mac can see with ps while sudo runs. The variable is still
# accepted for the command the Ordinode console shows.
ENROLLMENT_TOKEN="${ORDINODE_ENROLLMENT_TOKEN:-}"
unset ORDINODE_ENROLLMENT_TOKEN
if [ -z "$ENROLLMENT_TOKEN" ]; then
  printf "Ordinode enrollment token: "; stty -echo; IFS= read -r ENROLLMENT_TOKEN; stty echo; printf "\n"
fi
[ -n "$ENROLLMENT_TOKEN" ] || { echo "An enrollment token is required." >&2; exit 1; }

# Stop the daemon and the previous per-user agent of the invoking user.
launchctl bootout "system/$LABEL" 2>/dev/null || true
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  USER_ID="$(id -u "$SUDO_USER")"
  USER_HOME="$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory | awk '{print $2}')"
  launchctl bootout "gui/$USER_ID/$LABEL" 2>/dev/null || true
  rm -f "$USER_HOME/Library/LaunchAgents/$LABEL.plist"
  rm -rf "$USER_HOME/Applications/Ordinode Agent.app" "$USER_HOME/Library/Application Support/OrdinodeAgent"
  sudo -u "$SUDO_USER" security delete-generic-password -s "$LABEL" -a enrollment-token >/dev/null 2>&1 || true
  for _ in 1 2 3 4 5; do sudo -u "$SUDO_USER" security delete-identity -c "ordinode-agent:" >/dev/null 2>&1 || break; done
fi

# Program: root:wheel, not writable by anyone else.
mkdir -p "$PROGRAM_DIRECTORY"
chown root:wheel "$PROGRAM_DIRECTORY"; chmod 755 "$PROGRAM_DIRECTORY"
rm -f "$PROGRAM"
cp "$BINARY" "$PROGRAM"
chown root:wheel "$PROGRAM"; chmod 755 "$PROGRAM"
# Ad-hoc signed test build: a copied or downloaded file is quarantined; clear the flag on this file only.
xattr -d com.apple.quarantine "$PROGRAM" 2>/dev/null || true
codesign --verify --strict "$PROGRAM"

# State: root only. A reinstall keeps nothing from a previous enrollment: the new token enrolls a new
# identity (the old one is deleted by the daemon after a 401, or below).
if [ -L "$STATE_DIRECTORY" ]; then rm -f "$STATE_DIRECTORY"; fi
mkdir -p "$STATE_DIRECTORY"
chown root:wheel "$STATE_DIRECTORY"; chmod 700 "$STATE_DIRECTORY"
rm -f "$STATE_DIRECTORY/identity.json" "$STATE_DIRECTORY/settings.json" "$STATE_DIRECTORY/enrollment-token"
for _ in 1 2 3 4 5; do security delete-identity -c "ordinode-agent:" /Library/Keychains/System.keychain >/dev/null 2>&1 || break; done
printf '{"serverURL":"%s","enrollmentToken":"","agentID":null,"deviceID":null}\n' "$SERVER_URL" > "$STATE_DIRECTORY/settings.json"
# printf is a shell builtin: the token never appears in a process argument list.
printf '%s\n' "$ENROLLMENT_TOKEN" > "$STATE_DIRECTORY/enrollment-token"
chown root:wheel "$STATE_DIRECTORY/settings.json" "$STATE_DIRECTORY/enrollment-token"
chmod 600 "$STATE_DIRECTORY/settings.json" "$STATE_DIRECTORY/enrollment-token"

mkdir -p "$LOG_DIRECTORY"
chown root:wheel "$LOG_DIRECTORY"; chmod 755 "$LOG_DIRECTORY"

cat > "$DAEMON_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$PROGRAM</string></array>
  <key>UserName</key><string>root</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>60</integer>
  <key>ProcessType</key><string>Background</string>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>$LOG_DIRECTORY/agent.log</string>
  <key>StandardErrorPath</key><string>$LOG_DIRECTORY/agent.log</string>
</dict></plist>
PLIST
chown root:wheel "$DAEMON_PLIST"; chmod 644 "$DAEMON_PLIST"
launchctl bootstrap system "$DAEMON_PLIST"
echo "Ordinode Agent installed as the root LaunchDaemon $LABEL. It reports to $SERVER_URL."
echo "Log: $LOG_DIRECTORY/agent.log. Remove it with: sudo sh uninstall-on-mac.sh"
