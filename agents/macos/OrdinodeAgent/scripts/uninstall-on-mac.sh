#!/bin/sh
# Removes the Ordinode Agent for the current Mac user (app, background agent, settings and Keychain items).
launchctl bootout "gui/$(id -u)/com.ordinode.agent" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/com.ordinode.agent.plist"
rm -rf "$HOME/Applications/Ordinode Agent.app" "$HOME/Library/Application Support/OrdinodeAgent"
security delete-generic-password -s com.ordinode.agent -a enrollment-token >/dev/null 2>&1 || true
# TODO(M4): also delete the agent identity (key tagged com.ordinode.agent.key and its certificate
# CN=ordinode-agent:<id>) once AgentIdentity stores it; revoke the agent in the console as well.
echo "Ordinode Agent removed."
