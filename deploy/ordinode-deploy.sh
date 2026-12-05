#!/usr/bin/env bash
# ordinode-deploy: server-side deploy entry point for Ordinode.
#
# Installed on the server as ~/.local/bin/ordinode-deploy (a COPY, so that
# `git pull` never rewrites the script while it runs) and used as the forced
# command of the GitHub Actions deploy key in ~/.ssh/authorized_keys:
#
#   command="/home/ubuntu/.local/bin/ordinode-deploy",restrict ssh-ed25519 AAAA... github-actions-deploy
#
# With a forced command, sshd ignores whatever command the client asked for
# and runs this script; the requested command is in $SSH_ORIGINAL_COMMAND and
# is treated as untrusted input. Only these verbs are accepted:
#
#   deploy [sha]      git pull main in ~/ordinode (fast-forward to <sha> if
#                     given), then docker compose up -d --build
#   rollback <sha>    check out a known commit (detached), rebuild and restart;
#                     the next `deploy` returns to main
#   status            print the deployed commit and container status
#
# Run by hand on the server: ordinode-deploy deploy | rollback <sha> | status
# See docs/OPERATIONS.md.
set -euo pipefail

REPO_DIR=${ORDINODE_REPO_DIR:-$HOME/ordinode}
RUN_DIR=${ORDINODE_RUN_DIR:-$HOME/ordinode-run}
BRANCH=${ORDINODE_BRANCH:-main}
LOCK_FILE=${ORDINODE_DEPLOY_LOCK:-$HOME/.ordinode-deploy.lock}

log() {
	printf '%s ordinode-deploy: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
	logger -t ordinode-deploy -- "$*" 2>/dev/null || true
}
die() { log "ERROR: $*"; exit 1; }

# Arguments come from SSH_ORIGINAL_COMMAND (forced-command use) or from the
# command line (manual use). A leading path to this script is ignored, so
# `ssh host ~/.local/bin/ordinode-deploy deploy` works with or without a
# forced command.
if [ -n "${SSH_ORIGINAL_COMMAND+x}" ]; then
	read -r -a args <<<"$SSH_ORIGINAL_COMMAND"
else
	args=("$@")
fi
if [ "${#args[@]}" -gt 0 ] && [[ ${args[0]} == */ordinode-deploy || ${args[0]} == ordinode-deploy ]]; then
	args=("${args[@]:1}")
fi
verb=${args[0]:-}
arg=${args[1]:-}
[ "${#args[@]}" -le 2 ] || die "too many arguments"

compose_up() {
	cd "$RUN_DIR"
	sudo -n docker compose up -d --build
	sudo -n docker compose ps
}

with_lock() {
	exec 9>"$LOCK_FILE"
	flock -w 600 9 || die "another deploy is still running"
}

case $verb in
deploy)
	# Optional sha: the commit CI tested. It must be on origin/$BRANCH; if a
	# newer commit is already deployed, nothing is downgraded.
	[ -z "$arg" ] || [[ $arg =~ ^[0-9a-f]{7,40}$ ]] || die "deploy takes an optional commit sha"
	with_lock
	cd "$REPO_DIR"
	# Return to the branch if a rollback left the checkout detached.
	if ! git symbolic-ref -q HEAD >/dev/null; then
		log "checkout is detached (rollback); switching back to $BRANCH"
		git checkout -q "$BRANCH"
	fi
	before=$(git rev-parse --short HEAD)
	git fetch -q origin "$BRANCH"
	target=origin/$BRANCH
	if [ -n "$arg" ]; then
		git merge-base --is-ancestor "$arg" "origin/$BRANCH" 2>/dev/null ||
			die "commit $arg is not on origin/$BRANCH"
		if [ "$(git rev-parse HEAD)" != "$(git rev-parse "$arg^{commit}")" ] &&
			git merge-base --is-ancestor "$arg" HEAD; then
			log "a newer commit ($before) is already checked out; rebuilding it instead of $arg"
			target=HEAD
		else
			target=$arg
		fi
	fi
	# Same effect as `git pull --ff-only`, but to the exact tested commit.
	git merge -q --ff-only "$target"
	after=$(git rev-parse --short HEAD)
	log "deploying $BRANCH: $before -> $after ($(git log -1 --format=%s))"
	compose_up
	log "deploy of $after finished"
	;;
rollback)
	[[ $arg =~ ^[0-9a-f]{7,40}$ ]] || die "rollback needs a commit sha (7-40 lowercase hex characters)"
	with_lock
	cd "$REPO_DIR"
	# Only commits already on the deployed branch: never a commit from another
	# (possibly unreviewed) branch.
	git fetch -q origin "$BRANCH"
	git cat-file -e "$arg^{commit}" 2>/dev/null || die "unknown commit $arg"
	git merge-base --is-ancestor "$arg" "origin/$BRANCH" || die "commit $arg is not on $BRANCH"
	before=$(git rev-parse --short HEAD)
	git checkout -q --detach "$arg"
	log "ROLLBACK: $before -> $(git rev-parse --short HEAD) ($(git log -1 --format=%s))"
	compose_up
	log "rollback finished; the next 'deploy' returns to $BRANCH"
	;;
status)
	cd "$REPO_DIR"
	git log -1 --format='deployed commit: %h %s (%cd)' --date=iso
	git symbolic-ref -q --short HEAD || echo "(detached: rolled back)"
	cd "$RUN_DIR"
	sudo -n docker compose ps
	;;
*)
	die "unknown command '${verb}'; allowed: deploy | rollback <sha> | status"
	;;
esac
