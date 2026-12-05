#!/usr/bin/env bash
# ordinode-restore: restore an ordinode-backup dump into the running database.
#
#   sudo ordinode-restore /var/backups/ordinode/ordinode-20261204.sql.gz
#   sudo ordinode-restore --yes <dump>      # no confirmation prompt
#
# Steps: takes a safety dump of the current database first (as
# ordinode-pre-restore-<timestamp>.sql.gz next to the other dumps), stops the
# Ordinode app container, loads the dump in one transaction (any error rolls
# the whole restore back), then starts the app again.
#
# Same settings as ordinode-backup (ORDINODE_PG_CONTAINER, ORDINODE_DB_USER,
# ORDINODE_DB_NAME, ORDINODE_BACKUP_DIR), plus
#   ORDINODE_APP_CONTAINER   app container to stop/start (ordinode-run-ordinode-1)
set -euo pipefail

CONTAINER=${ORDINODE_PG_CONTAINER:-ordinode-run-postgres-1}
APP_CONTAINER=${ORDINODE_APP_CONTAINER:-ordinode-run-ordinode-1}
BACKUP_DIR=${ORDINODE_BACKUP_DIR:-/var/backups/ordinode}
TAG=ordinode-restore

log() { logger -t "$TAG" -- "$*" 2>/dev/null || true; printf '%s: %s\n' "$TAG" "$*" >&2; }
die() { log "FAILED: $*"; exit 1; }

yes=
if [ "${1:-}" = "--yes" ]; then yes=1; shift; fi
[ $# -eq 1 ] || { echo "usage: $0 [--yes] <dump.sql.gz>" >&2; exit 2; }
dump=$1
[ -r "$dump" ] || die "cannot read $dump"
gzip -t "$dump" || die "$dump is not a valid gzip file"
# A dump cut short at a statement boundary would load "successfully" with
# tables or rows missing: require pg_dump's completion marker.
complete() { zcat "$1" | tail -n 5 | grep -q "PostgreSQL database dump complete"; }
complete "$dump" || die "$dump is incomplete (no 'dump complete' marker)"

container_env() { docker exec "$CONTAINER" printenv "$1" 2>/dev/null || true; }
[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = "true" ] ||
	die "container $CONTAINER is not running"
DB_USER=${ORDINODE_DB_USER:-$(container_env POSTGRES_USER)}
DB_USER=${DB_USER:-mdm}
DB_NAME=${ORDINODE_DB_NAME:-$(container_env POSTGRES_DB)}
DB_NAME=${DB_NAME:-$DB_USER}

if [ -z "$yes" ]; then
	printf 'Replace ALL data in database %s (container %s) with %s? Type "restore": ' \
		"$DB_NAME" "$CONTAINER" "$dump"
	read -r answer
	[ "$answer" = "restore" ] || die "aborted"
fi

umask 077
mkdir -p "$BACKUP_DIR"
safety="$BACKUP_DIR/ordinode-pre-restore-$(date +%Y%m%d-%H%M%S).sql.gz"
log "safety dump of the current database -> $safety"
docker exec "$CONTAINER" pg_dump -U "$DB_USER" -d "$DB_NAME" --clean --if-exists --no-owner --no-privileges |
	gzip -9 >"$safety" || die "safety dump failed; nothing was changed"
complete "$safety" || die "safety dump $safety is incomplete; nothing was changed"

restart_app() { docker start "$APP_CONTAINER" >/dev/null && log "started $APP_CONTAINER"; }
log "stopping $APP_CONTAINER"
docker stop "$APP_CONTAINER" >/dev/null || die "could not stop $APP_CONTAINER"
trap restart_app EXIT

log "restoring $dump into $DB_NAME"
zcat "$dump" | docker exec -i "$CONTAINER" psql -q -X -v ON_ERROR_STOP=1 --single-transaction \
	-U "$DB_USER" -d "$DB_NAME" >/dev/null || die "restore failed and was rolled back; the database is unchanged (safety dump: $safety)"
log "restore of $dump finished (previous data saved in $safety)"
