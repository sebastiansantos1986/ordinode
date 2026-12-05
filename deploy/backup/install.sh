#!/usr/bin/env bash
# Install the Ordinode nightly database backup on the server:
#
#   sudo ~/ordinode/deploy/backup/install.sh
#
# Installs /usr/local/sbin/ordinode-backup and /usr/local/sbin/ordinode-restore,
# the systemd units ordinode-backup.service + ordinode-backup.timer, creates
# /var/backups/ordinode (mode 700), enables the timer and runs one backup right
# away to prove it works. Safe to run again (e.g. after the scripts change).
# Pass --no-run to skip the immediate backup.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

install -m 0755 "$here/ordinode-backup.sh" /usr/local/sbin/ordinode-backup
install -m 0755 "$here/ordinode-restore.sh" /usr/local/sbin/ordinode-restore
install -m 0644 "$here/ordinode-backup.service" /etc/systemd/system/ordinode-backup.service
install -m 0644 "$here/ordinode-backup.timer" /etc/systemd/system/ordinode-backup.timer
install -d -m 0700 /var/backups/ordinode

if [ ! -e /etc/default/ordinode-backup ]; then
	cat >/etc/default/ordinode-backup <<'EOF'
# Overrides for ordinode-backup (uncomment to change the defaults).
#ORDINODE_PG_CONTAINER=ordinode-run-postgres-1
#ORDINODE_DB_USER=mdm
#ORDINODE_DB_NAME=mdm
#ORDINODE_BACKUP_DIR=/var/backups/ordinode
#ORDINODE_BACKUP_KEEP_DAYS=14
EOF
	chmod 0644 /etc/default/ordinode-backup
fi

systemctl daemon-reload
systemctl enable --now ordinode-backup.timer

if [ "${1:-}" != "--no-run" ]; then
	echo "Running a first backup now..."
	if systemctl start ordinode-backup.service; then
		ls -l /var/backups/ordinode/
	else
		echo "First backup FAILED; see: journalctl -t ordinode-backup -u ordinode-backup --no-pager -n 50" >&2
		exit 1
	fi
fi

echo
systemctl list-timers ordinode-backup.timer --no-pager
echo "Installed. Logs: journalctl -t ordinode-backup"
