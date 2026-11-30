#!/bin/bash
# Builds the Ordinode Agent daemon for macOS 13+: dist/ordinode-agentd (universal, ad-hoc signed).
# The daemon runs as root from the LaunchDaemon com.ordinode.agent (see install-on-mac.sh).
#
# Sources/NotificationHelper/ (the former per-user SwiftUI app) is NOT built: it will become the
# per-user notification helper (README "Notifications (TODO)").
set -euo pipefail

SCRIPT_DIRECTORY="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIRECTORY="$(cd "$SCRIPT_DIRECTORY/.." && pwd)"
BUILD_DIRECTORY="${ORDINODE_BUILD_DIRECTORY:-$PROJECT_DIRECTORY/dist}"
MODULE_CACHE_DIRECTORY="${TMPDIR:-/tmp}/ordinode-swift-module-cache"
OUTPUT="$BUILD_DIRECTORY/ordinode-agentd"

SOURCES=(
  "$PROJECT_DIRECTORY/Sources/AgentPaths.swift"
  "$PROJECT_DIRECTORY/Sources/AgentIdentity.swift"
  "$PROJECT_DIRECTORY/Sources/APIClient.swift"
  "$PROJECT_DIRECTORY/Sources/InventoryCollector.swift"
  "$PROJECT_DIRECTORY/Sources/Models.swift"
  "$PROJECT_DIRECTORY"/Sources/Daemon/*.swift
)

mkdir -p "$BUILD_DIRECTORY" "$MODULE_CACHE_DIRECTORY"
TEMP_DIRECTORY="$(mktemp -d "$BUILD_DIRECTORY/.ordinode-agentd.XXXXXX")"
trap 'rm -rf "$TEMP_DIRECTORY"' EXIT

for ARCHITECTURE in arm64 x86_64; do
  CLANG_MODULE_CACHE_PATH="$MODULE_CACHE_DIRECTORY/$ARCHITECTURE" \
  SWIFT_MODULE_CACHE_PATH="$MODULE_CACHE_DIRECTORY/$ARCHITECTURE" \
  xcrun swiftc \
    -target "$ARCHITECTURE-apple-macos13.0" \
    -swift-version 5 \
    -parse-as-library \
    -O \
    -o "$TEMP_DIRECTORY/ordinode-agentd-$ARCHITECTURE" \
    "${SOURCES[@]}" \
    -framework Security \
    -framework CryptoKit
done

xcrun lipo -create \
  "$TEMP_DIRECTORY/ordinode-agentd-arm64" \
  "$TEMP_DIRECTORY/ordinode-agentd-x86_64" \
  -output "$TEMP_DIRECTORY/ordinode-agentd"
# Ad-hoc signature with a fixed identifier. Production: Developer ID + hardened runtime + notarization,
# so the System keychain access list (which trusts this executable) survives updates.
codesign --force --sign - --identifier com.ordinode.agentd "$TEMP_DIRECTORY/ordinode-agentd"
mv -f "$TEMP_DIRECTORY/ordinode-agentd" "$OUTPUT"

echo "Built: $OUTPUT"
echo "Signature: local ad-hoc test signature"
