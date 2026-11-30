#!/bin/bash
# Development installer: builds the daemon and installs it with install-on-mac.sh (asks for the
# administrator password and for the enrollment token; the token is never put on a command line).
# Usage: ORDINODE_SERVER_URL=https://mdm.example.com scripts/install.sh
set -euo pipefail

SCRIPT_DIRECTORY="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIRECTORY="$(cd "$SCRIPT_DIRECTORY/.." && pwd)"
: "${ORDINODE_SERVER_URL:?set ORDINODE_SERVER_URL to your Ordinode server, e.g. https://mdm.example.com}"
"$SCRIPT_DIRECTORY/build.sh"
sudo env ORDINODE_SERVER_URL="$ORDINODE_SERVER_URL" ORDINODE_AGENT_BINARY="$PROJECT_DIRECTORY/dist/ordinode-agentd" \
  /bin/sh "$SCRIPT_DIRECTORY/install-on-mac.sh"
