#!/usr/bin/env bash
# ordinode-backup: nightly PostgreSQL dump of the Ordinode database.
#
# Installed as /usr/local/sbin/ordinode-backup by deploy/backup/install.sh and
# run by ordinode-backup.timer (nightly). Writes
#   $BACKUP_DIR/ordinode-YYYYMMDD.sql.gz   (mode 600, root-owned)
# and deletes dumps older than $KEEP_DAYS days. Logs to syslog/journal with
# tag "ordinode-backup":  journalctl -t ordinode-backup
#
# Settings (environment, or /etc/default/ordinode-backup for the timer):
#   ORDINODE_PG_CONTAINER       postgres container   (ordinode-run-postgres-1)
#   ORDINODE_DB_USER            database user        (container's POSTGRES_USER, else mdm)
#   ORDINODE_DB_NAME            database name        (container's POSTGRES_DB, else the user)
#   ORDINODE_BACKUP_DIR         target directory     (/var/backups/ordinode)
#   ORDINODE_BACKUP_KEEP_DAYS   retention in days    (14)
#
# The defaults follow deploy/docker-compose.yml (POSTGRES_USER=mdm,
# POSTGRES_DB=mdm); when not overridden, the values are read from the running
# container's own POSTGRES_USER / POSTGRES_DB environment, so the script also
# matches a compose file with different names.
set -euo pipefail

CONTAINER=${ORDINODE_PG_CONTAINER:-ordinode-run-postgres-1}
BACKUP_DIR=${ORDINODE_BACKUP_DIR:-/var/backups/ordinode}
KEEP_DAYS=${ORDINODE_BACKUP_KEEP_DAYS:-14}
TAG=ordinode-backup

log() { # log <priority> <message>
	logger -t "$TAG" -p "user.$1" -- "$2" 2>/dev/null || true
	if [ -t 2 ]; then printf '%s: %s\n' "$TAG" "$2" >&2; fi
}
die() { log err "FAILED: $*"; exit 1; }

[[ $KEEP_DAYS =~ ^[0-9]+$ ]] && [ "$KEEP_DAYS" -ge 1 ] || die "ORDINODE_BACKUP_KEEP_DAYS must be a positive integer"

container_env() { # value of an environment variable inside the container
	docker exec "$CONTAINER" printenv "$1" 2>/dev/null || true
}

[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = "true" ] ||
	die "container $CONTAINER is not running"

DB_USER=${ORDINODE_DB_USER:-$(container_env POSTGRES_USER)}
DB_USER=${DB_USER:-mdm}
DB_NAME=${ORDINODE_DB_NAME:-$(container_env POSTGRES_DB)}
DB_NAME=${DB_NAME:-$DB_USER}

umask 077
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

target="$BACKUP_DIR/ordinode-$(date +%Y%m%d).sql.gz"
tmp="$target.partial"
trap 'rm -f "$tmp"' EXIT

log info "starting dump of database $DB_NAME (user $DB_USER) from $CONTAINER"
# --clean --if-exists: the dump drops and recreates objects, so it can be
# restored over an existing database (see ordinode-restore).
if ! docker exec "$CONTAINER" pg_dump -U "$DB_USER" -d "$DB_NAME" \
	--clean --if-exists --no-owner --no-privileges | gzip -9 >"$tmp"; then
	die "pg_dump of $DB_NAME failed"
fi
gzip -t "$tmp" || die "dump $tmp is not a valid gzip file"
# A dump without the end marker was cut short.
tail_lines=$(zcat "$tmp" | tail -n 5)
[[ $tail_lines == *"PostgreSQL database dump complete"* ]] || die "dump of $DB_NAME is incomplete"
chmod 600 "$tmp"
mv -f "$tmp" "$target"
trap - EXIT

size=$(du -h "$target" | cut -f1)
log info "wrote $target ($size)"

# Retention: delete dumps last modified more than KEEP_DAYS days ago.
deleted=$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'ordinode-*.sql.gz' \
	-mtime +"$((KEEP_DAYS - 1))" -print -delete | wc -l)
[ "$deleted" -eq 0 ] || log info "deleted $deleted dump(s) older than $KEEP_DAYS days"
