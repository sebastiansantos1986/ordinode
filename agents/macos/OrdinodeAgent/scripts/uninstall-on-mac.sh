#!/bin/sh
# Removes the Ordinode Agent daemon (LaunchDaemon, program, state, System keychain identity) and, for
# the user running sudo, the previous per-user agent. Run with sudo.
LABEL="com.ordinode.agent"
[ "$(id -u)" = "0" ] || { echo "Run this with sudo." >&2; exit 1; }
launchctl bootout "system/$LABEL" 2>/dev/null || true
rm -f "/Library/LaunchDaemons/$LABEL.plist"
rm -rf "/Library/Ordinode" "/Library/Application Support/Ordinode" "/Library/Logs/Ordinode"
# The agent identity: certificate(s) CN=ordinode-agent:<id> with their keys (labelled "Ordinode Agent").
for _ in 1 2 3 4 5; do security delete-identity -c "ordinode-agent:" /Library/Keychains/System.keychain >/dev/null 2>&1 || break; done
# A key from an enrollment interrupted before its certificate arrived has no certificate; it is
# labelled "Ordinode Agent" in the System keychain (Keychain Access) and can be deleted there.
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  USER_HOME="$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory | awk '{print $2}')"
  launchctl bootout "gui/$(id -u "$SUDO_USER")/$LABEL" 2>/dev/null || true
  rm -f "$USER_HOME/Library/LaunchAgents/$LABEL.plist"
  rm -rf "$USER_HOME/Applications/Ordinode Agent.app" "$USER_HOME/Library/Application Support/OrdinodeAgent"
  sudo -u "$SUDO_USER" security delete-generic-password -s "$LABEL" -a enrollment-token >/dev/null 2>&1 || true
  for _ in 1 2 3 4 5; do sudo -u "$SUDO_USER" security delete-identity -c "ordinode-agent:" >/dev/null 2>&1 || break; done
fi
# Also revoke or delete the agent in the Ordinode console (Computers > Agents).
echo "Ordinode Agent removed."
