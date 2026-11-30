#!/bin/sh
# Removes the Ordinode Agent for the current Mac user (app, background agent, settings and Keychain items).
launchctl bootout "gui/$(id -u)/com.ordinode.agent" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/com.ordinode.agent.plist"
rm -rf "$HOME/Applications/Ordinode Agent.app" "$HOME/Library/Application Support/OrdinodeAgent"
security delete-generic-password -s com.ordinode.agent -a enrollment-token >/dev/null 2>&1 || true
# The agent identity: certificate(s) CN=ordinode-agent:<id> with their keys (labelled "Ordinode Agent").
for _ in 1 2 3 4 5; do security delete-identity -c "ordinode-agent:" >/dev/null 2>&1 || break; done
# A key from an enrollment interrupted before its certificate arrived has no certificate; it is
# labelled "Ordinode Agent" in Keychain Access and can be deleted there.
# Also revoke or delete the agent in the Ordinode console (Computers > Agents).
echo "Ordinode Agent removed."
