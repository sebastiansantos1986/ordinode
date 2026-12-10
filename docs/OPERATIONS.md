# Ordinode operations: CI, deploys, backups

This page is for whoever runs the production server. Commands marked
**Cloud Shell** run in Oracle Cloud Shell (where the existing admin key
`~/.ssh/ordinode` lives); commands marked **server** run on the server after
`ssh -i ~/.ssh/ordinode ubuntu@147.224.166.56`.

Server layout this assumes (as of today):

| What | Where |
| --- | --- |
| git checkout of this repository (branch `main`) | `~/ordinode` (`/home/ubuntu/ordinode`) |
| docker compose project that builds and runs it | `~/ordinode-run` (containers `ordinode-run-ordinode-1`, `ordinode-run-postgres-1`) |
| HTTPS endpoint | `https://<server>/` (port 443) |
| user `ubuntu` | can run `sudo` without a password (Oracle Ubuntu image default) |

## 1. How it works

```
push / PR to main ──> CI (.github/workflows/ci.yml)
                         go vet, go test (failed packages retried once),
                         node --check web/static/*.js, zsh -n agent script
CI succeeded on a push to main ──> Deploy (.github/workflows/deploy.yml)
                         ssh (deploy key) ──> ordinode-deploy deploy <sha>
                             = git pull in ~/ordinode + docker compose up -d --build in ~/ordinode-run
                         smoke test: https://<server>/agent/download/macos.sh must return 200
```

* **CI** runs on every push and pull request to `main`. A pull request shows a
  red cross if it fails. The e2e package has a known flaky test
  (`TestTokenRulesAndSearch`), so when `go test` fails CI reruns *only the
  failed packages* once; a real failure fails twice and stays red.
* **Deploy** runs only when CI succeeded for a push to `main` (merging a PR
  counts), or when started by hand in *Actions > Deploy > Run workflow*. Only
  one deploy runs at a time (later ones queue). It deploys exactly the commit
  CI tested and never moves the server back to an older commit by accident.
  If the smoke test does not get HTTP 200 within two minutes, the run fails
  (GitHub emails you) and the log shows `docker compose ps` from the server.
* The deploy key can do nothing but deploy: on the server it is tied to
  `~/.local/bin/ordinode-deploy` (a copy of `deploy/ordinode-deploy.sh`) as a
  *forced command*, so even a leaked key cannot open a shell. The script only
  accepts `deploy [sha]`, `rollback <sha>` and `status`.

## 2. One-time setup (in this order)

Do this once, after the branch with these files is merged into `main`.
Until it is done, the automatic Deploy run after each merge fails with
`Missing repository secrets` (or waits for the `production` environment); that is harmless.

### 2.1 Get the new files onto the server (the old manual way, one last time)

**Cloud Shell:**

```sh
ssh -i ~/.ssh/ordinode ubuntu@147.224.166.56 'cd ~/ordinode && git pull -q && cd ~/ordinode-run && sudo docker compose up -d --build'
```

### 2.2 Install the deploy script on the server

**server:**

```sh
mkdir -p ~/.local/bin
install -m 0755 ~/ordinode/deploy/ordinode-deploy.sh ~/.local/bin/ordinode-deploy
sudo -n true && echo "passwordless sudo OK"
~/.local/bin/ordinode-deploy status
```

The last command must print the deployed commit and two running containers.
If `sudo -n true` fails, the deploy cannot run `docker compose`; fix sudo first.

Repeat the `install` line whenever `deploy/ordinode-deploy.sh` changes (it is
a copy on purpose: a `git pull` must never rewrite the script while it runs).

### 2.3 Create a NEW dedicated deploy key

Do not reuse `~/.ssh/ordinode` (your admin key). **Cloud Shell:**

```sh
ssh-keygen -t ed25519 -N '' -C 'github-actions-deploy@ordinode' -f ~/ordinode_deploy_key
```

This creates `~/ordinode_deploy_key` (private, goes into GitHub) and
`~/ordinode_deploy_key.pub` (public, goes onto the server). It has no
passphrase because GitHub Actions must use it unattended; the forced command
below is what keeps it harmless.

### 2.4 Authorize the key on the server, restricted to the deploy script

**Cloud Shell** (one command; it appends one line to the server's
`~/.ssh/authorized_keys`):

```sh
printf 'command="/home/ubuntu/.local/bin/ordinode-deploy",restrict %s\n' "$(cat ~/ordinode_deploy_key.pub)" \
  | ssh -i ~/.ssh/ordinode ubuntu@147.224.166.56 'cat >> ~/.ssh/authorized_keys'
```

`restrict` turns off port forwarding, agent forwarding, X11 and terminals;
`command=` makes sshd run the deploy script no matter what command the client
sends. Test it from **Cloud Shell**:

```sh
ssh -i ~/ordinode_deploy_key ubuntu@147.224.166.56 status    # prints commit + containers
ssh -i ~/ordinode_deploy_key ubuntu@147.224.166.56 'ls /'    # must print: unknown command 'ls'
```

To revoke the key later, delete its line (ending in
`github-actions-deploy@ordinode`) from `~/.ssh/authorized_keys` on the server.

### 2.5 Get DEPLOY_KNOWN_HOSTS (and verify it)

The workflow refuses to connect unless the server's host key matches
`DEPLOY_KNOWN_HOSTS` exactly, so a fake server can never receive a deploy.
**Cloud Shell:**

```sh
ssh-keyscan -t ed25519 147.224.166.56 2>/dev/null > ~/ordinode_known_hosts
ssh-keygen -lf ~/ordinode_known_hosts
```

Verify the fingerprint (the `SHA256:...` part) by asking the server itself over
your existing, already-trusted admin connection:

```sh
ssh -i ~/.ssh/ordinode ubuntu@147.224.166.56 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'
```

The two `SHA256:...` values must be identical. If they differ, stop: do not
use the file, and find out why (wrong IP, or someone in between).

### 2.6 Add the four secrets to a protected "production" environment

The deploy secrets live in a GitHub *environment* that only the `main` branch
can use, so a workflow on any other branch can never read the deploy key.

1. On GitHub open **sebastiansantos1986/ordinode > Settings > Environments >
   New environment**, name it exactly `production`, click **Configure
   environment**.
2. Under **Deployment branches and tags** choose **Selected branches and
   tags**, click **Add deployment branch or tag rule**, type `main`, **Add
   rule**. (Optional: tick **Required reviewers** and add yourself to approve
   every deploy by hand.)
3. Under **Environment secrets** click **Add environment secret** once per row
   (Name exactly as written, Value = the value):

| Name | Value |
| --- | --- |
| `DEPLOY_HOST` | `147.224.166.56` |
| `DEPLOY_USER` | `ubuntu` |
| `DEPLOY_SSH_KEY` | the whole output of `cat ~/ordinode_deploy_key` in Cloud Shell, including the `-----BEGIN OPENSSH PRIVATE KEY-----` and `-----END OPENSSH PRIVATE KEY-----` lines |
| `DEPLOY_KNOWN_HOSTS` | the whole output of `cat ~/ordinode_known_hosts` (one line starting with `147.224.166.56 ssh-ed25519`) |

GitHub never shows a secret again after saving and masks it in logs; the
workflows never print them. Once `DEPLOY_SSH_KEY` is saved, delete the private
key from Cloud Shell (if you ever need a new one, repeat 2.3-2.6):

```sh
shred -u ~/ordinode_deploy_key
```

### 2.7 First automated deploy

On GitHub: **Actions > Deploy > Run workflow** (branch `main`, leave
*rollback_to* empty) > **Run workflow**. It should finish green within a few
minutes. From now on every merge to `main` deploys itself after CI passes.

### 2.8 Install nightly database backups

**server** (one command):

```sh
sudo ~/ordinode/deploy/backup/install.sh
```

It installs `ordinode-backup` and `ordinode-restore` in `/usr/local/sbin`,
enables the systemd timer `ordinode-backup.timer` (every night around 03:15
server time), runs a first backup immediately and lists
`/var/backups/ordinode/`. Re-run it after the backup scripts change.

### 2.9 Memory limits (after the Dec 2026 OOM kills)

The server runs from `~/ordinode-run/docker-compose.yml`, **not** from
`deploy/docker-compose.yml`, so the memory limits in the repository's compose
file do not reach it: a deploy does not change them. Add them once by hand to
the app service (`ordinode`) and the `postgres` service there, the same
values as `deploy/docker-compose.yml` (sized for the 12 GB VM):

```yaml
services:
  ordinode:
    mem_limit: 8g
    memswap_limit: 8g          # = mem_limit: no swapping, no thrashing
    environment:
      GOMEMLIMIT: 6GiB         # Go soft limit, ~1-1.5 GiB below mem_limit
  postgres:
    mem_limit: 1536m
```

Then `cd ~/ordinode-run && sudo docker compose up -d` and check the start
log: `sudo docker compose logs ordinode | grep "memory limit"` must show
`soft_limit_mib` 6144 from `GOMEMLIMIT` (text or JSON log format). The warning `no memory limit` means
neither GOMEMLIMIT nor a container limit reached the process. Without
GOMEMLIMIT the server uses 85% of `mem_limit`.

## 3. Backups

* Files: `/var/backups/ordinode/ordinode-YYYYMMDD.sql.gz` (plain SQL `pg_dump`,
  gzip), mode 600, directory mode 700, owned by root. Dumps older than 14 days
  are deleted automatically. A second run on the same day replaces that day's
  file.
* The dump is taken with `docker exec ordinode-run-postgres-1 pg_dump`. The
  database user and name are read from the container's own `POSTGRES_USER` /
  `POSTGRES_DB` (in `deploy/docker-compose.yml` both are `mdm`). Override any
  setting in `/etc/default/ordinode-backup`: `ORDINODE_PG_CONTAINER`,
  `ORDINODE_DB_USER`, `ORDINODE_DB_NAME`, `ORDINODE_BACKUP_DIR`,
  `ORDINODE_BACKUP_KEEP_DAYS`.
* Check it ran: `journalctl -t ordinode-backup -n 20` and
  `systemctl list-timers ordinode-backup.timer`. Back up now:
  `sudo systemctl start ordinode-backup.service`.
* The backups are on the same disk as the database. They protect against bad
  deploys and mistakes, not against losing the server. Copy them off the
  server from time to time, for example from **Cloud Shell**:
  `ssh -i ~/.ssh/ordinode ubuntu@147.224.166.56 'sudo cat /var/backups/ordinode/ordinode-YYYYMMDD.sql.gz' > ordinode-YYYYMMDD.sql.gz`

### Restore

**server:**

```sh
sudo ls -l /var/backups/ordinode/
sudo ordinode-restore /var/backups/ordinode/ordinode-YYYYMMDD.sql.gz
```

It asks you to type `restore`, then: saves the current database as
`ordinode-pre-restore-<time>.sql.gz` (so a restore can itself be undone),
stops `ordinode-run-ordinode-1`, loads the dump in a single transaction (on
any error nothing changes) and starts the app again.

Without the script (same effect, no safety dump):

```sh
cd ~/ordinode-run && sudo docker compose stop ordinode
gunzip -c /var/backups/ordinode/ordinode-YYYYMMDD.sql.gz \
  | sudo docker exec -i ordinode-run-postgres-1 psql -X -v ON_ERROR_STOP=1 --single-transaction -U mdm -d mdm
sudo docker compose start ordinode
```

(replace `ordinode` in `docker compose stop/start` with the app's service
name in `~/ordinode-run/docker-compose.yml` if it differs).

## 4. Rolling back a bad deploy

Find the last good commit sha in GitHub (*Commits* on `main`, or the earlier
successful *Deploy* run). Then, from best to quickest:

1. **Revert on main (preferred).** Revert the bad PR/commit on GitHub
   (*Revert* button on the merged PR) and merge the revert. CI + Deploy ship it
   like any other change, and `main` stays the truth.
2. **Emergency rollback from GitHub.** *Actions > Deploy > Run workflow*, put
   the good sha into **rollback_to**, run. The server checks out that commit,
   rebuilds and restarts, and the smoke test runs. The next normal deploy
   (the next merge to `main`, after CI) returns the server to `main`, so
   revert the bad change on `main` (option 1) before merging anything else.
3. **Emergency rollback on the server**, if GitHub is unavailable:
   `~/.local/bin/ordinode-deploy rollback <good-sha>`
   (`~/.local/bin/ordinode-deploy status` shows what is running).

Code rollbacks do not undo database changes. If the bad release changed or
damaged data, or its migrations make the old code fail, restore the last
backup taken before the bad deploy (section 3) after rolling back the code.

## 5. Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| Deploy: `Missing repository secrets` | a secret from 2.6 is missing or misspelled, or was added as a repository secret instead of in the `production` environment |
| Deploy: `Host key verification failed` | `DEPLOY_KNOWN_HOSTS` is wrong or the server was rebuilt; redo 2.5 and update the secret |
| Deploy: `Permission denied (publickey)` | `DEPLOY_SSH_KEY` incomplete (BEGIN/END lines?) or the key line is missing from `authorized_keys` (2.4) |
| Deploy: `bash: .../ordinode-deploy: No such file` | 2.2 not done |
| Deploy: `sudo: a password is required` | user `ubuntu` lost passwordless sudo |
| Deploy: `Not possible to fast-forward` / `not on origin/main` | someone changed files or committed in `~/ordinode` on the server; inspect with `git status` there |
| Smoke test never 200 | `ordinode-deploy status` in the log; on the server `cd ~/ordinode-run && sudo docker compose logs --tail 100` |
| Container restarts, `docker inspect` says `OOMKilled: true` | the app reached `mem_limit` (2.9): live data above `GOMEMLIMIT`; `sudo docker stats --no-stream` and the "source sync" log lines show which source was syncing |
