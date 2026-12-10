#!/usr/bin/env bash
# demo-data-daily: write today's synthetic demo data (fictional company
# Acme, acme.example) into the directory the Ordinode container reads
# through MDM_DEMO_DATA_DIR. Run once a day from cron or a systemd timer;
# safe to rerun (the files of a given day are always the same).
# docs/DEMO-DATA.md has the full setup.
#
# Environment (all optional):
#   ORDINODE_DEMO_DATA_DIR   host directory mounted into the container    ($HOME/ordinode-demo-data)
#   ORDINODE_REPO_DIR        Ordinode checkout used to build the tool     ($HOME/ordinode)
#   ORDINODE_DEMO_SEED       seed of the fleet (first run only; fixed after) (1)
#   ORDINODE_DEMO_DEVICES    initial fleet size (first run only)          (300)
#   ORDINODE_DEMO_BIN        generator binary (built when missing/stale)  ($HOME/.local/bin/ordinode-demo-data)
#   ORDINODE_URL             e.g. https://ordinode.example.com: ask the server to sync now
#   ORDINODE_TOKEN_FILE      file holding an admin API token (with ORDINODE_URL)
#
# Without ORDINODE_URL the server picks the new files up at its next
# scheduled sync (MDM_POSTURE_SYNC_MINUTES, default 30).
#
# The generator reads nothing but its own previous demo-meta.json: it never
# talks to Jamf, Intune, CrowdStrike or the Ordinode database.
set -euo pipefail

DATA_DIR=${ORDINODE_DEMO_DATA_DIR:-$HOME/ordinode-demo-data}
REPO_DIR=${ORDINODE_REPO_DIR:-$HOME/ordinode}
SEED=${ORDINODE_DEMO_SEED:-1}
DEVICES=${ORDINODE_DEMO_DEVICES:-300}
BIN=${ORDINODE_DEMO_BIN:-$HOME/.local/bin/ordinode-demo-data}
LOCK_FILE=${ORDINODE_DEMO_LOCK:-$HOME/.ordinode-demo-data.lock}
GO_IMAGE=${ORDINODE_GO_IMAGE:-golang:1.24-alpine}

log() { printf '%s demo-data-daily: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*"; exit 1; }

exec 9>"$LOCK_FILE"
flock -w 300 9 || die "another run is still going"

[[ $SEED =~ ^[0-9]+$ ]] || die "ORDINODE_DEMO_SEED must be a number"
[[ $DEVICES =~ ^[0-9]+$ ]] || die "ORDINODE_DEMO_DEVICES must be a number"

# Build the generator when it is missing or the checkout moved on.
build() {
	[ -d "$REPO_DIR/cmd/demo-data" ] || die "$REPO_DIR has no cmd/demo-data (set ORDINODE_REPO_DIR)"
	local rev stamp="$BIN.rev"
	rev=$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
	if [ -x "$BIN" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$rev" ]; then
		return
	fi
	mkdir -p "$(dirname "$BIN")"
	log "building the generator at ${rev:0:12}"
	if command -v go >/dev/null 2>&1; then
		(cd "$REPO_DIR" && CGO_ENABLED=0 go build -trimpath -o "$BIN.new" ./cmd/demo-data)
	elif command -v docker >/dev/null 2>&1; then
		local out
		out=$(mktemp -d)
		# The generator is stdlib-only: no network, no toolchain download.
		sudo -n docker run --rm --network none -e CGO_ENABLED=0 -e GOTOOLCHAIN=local -e GOFLAGS=-buildvcs=false \
			-v "$REPO_DIR:/src:ro" -v "$out:/out" -w /src "$GO_IMAGE" \
			go build -trimpath -o /out/ordinode-demo-data ./cmd/demo-data ||
			{ sudo -n rm -rf "$out"; die "the docker build of the generator failed"; }
		sudo -n chown "$(id -u):$(id -g)" "$out/ordinode-demo-data"
		mv "$out/ordinode-demo-data" "$BIN.new"
		rmdir "$out"
	else
		die "neither go nor docker is available to build the generator"
	fi
	mv "$BIN.new" "$BIN"
	echo "$rev" >"$stamp"
}

build
mkdir -p "$DATA_DIR"
chmod 0755 "$DATA_DIR"

args=(-out "$DATA_DIR" -today -q)
if [ ! -f "$DATA_DIR/demo-meta.json" ]; then
	# First run: day 0 is today; seed and size are kept in demo-meta.json.
	args+=(-seed "$SEED" -devices "$DEVICES")
	log "starting a new demo fleet (seed $SEED, $DEVICES devices) in $DATA_DIR"
fi
"$BIN" "${args[@]}"
log "wrote $(grep -o '"day": [0-9]*' "$DATA_DIR/demo-meta.json" | head -1) to $DATA_DIR"

if [ -n "${ORDINODE_URL:-}" ]; then
	[ -r "${ORDINODE_TOKEN_FILE:-}" ] || die "ORDINODE_URL is set but ORDINODE_TOKEN_FILE is not readable"
	# The token goes in a header read from a file, never on the command line.
	curl -fsS -X POST "${ORDINODE_URL%/}/api/v1/sources/sync" \
		-H "Content-Type: application/json" \
		-H @<(printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$ORDINODE_TOKEN_FILE")") \
		--data '{}' >/dev/null && log "asked the server to sync now"
fi
