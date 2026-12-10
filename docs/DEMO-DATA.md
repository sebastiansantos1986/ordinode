# Demo data: run Ordinode on synthetic data only

Ordinode can read its three external sources (Jamf Pro, Microsoft Intune,
CrowdStrike Falcon) from **local JSON files** instead of the vendor APIs.
`cmd/demo-data` writes those files for a fictional company, **Acme**
(`acme.example`), and evolves the fleet one day at a time so dashboards,
trends and Fix first keep moving.

Nothing in this mode reads, copies or samples real data:

* The generator uses only its own seed and catalog (`internal/demodata`).
  It never talks to Jamf, Intune, CrowdStrike or the Ordinode database.
* In file mode the server builds **no live connector**. Config validation
  refuses to start if any live connector setting is also present (URLs,
  IDs, secrets or secret files, CrowdStrike cloud / base URL, Intune KB
  script ID) or if `MDM_JAMF_DEPLOY`, `MDM_INTUNE_WRITE` or
  `MDM_APP_PATCHING_TOOLS` is set.
* The file connectors are read-only types (`jamf.FileConnector`,
  `intune.FileConnector`, `crowdstrike.FileConnector`) with none of the
  write methods, so Jamf deploys, Intune baselines / remediations and app
  patching through Jamf or Intune cannot be wired to them (tested in
  `internal/server/demodata_test.go`).
* In the console each source is labelled **"… (file)"** and every
  capability shows the scope **"local file"** and a sync mode
  `file <name>, modified <time>`.

## Settings

| Env var | JSON key | Meaning |
|---|---|---|
| `MDM_DEMO_DATA_DIR` | `demo_data_dir` | absolute directory with `jamf.json`, `intune.json`, `crowdstrike.json`; turns on all three file sources |
| `MDM_JAMF_FILE` | `jamf_file` | Jamf source file (overrides `<dir>/jamf.json`; alone it turns on only Jamf) |
| `MDM_INTUNE_FILE` | `intune_file` | Intune source file (overrides `<dir>/intune.json`) |
| `MDM_CROWDSTRIKE_FILE` | `crowdstrike_file` | CrowdStrike source file (overrides `<dir>/crowdstrike.json`) |

Still used in file mode: `MDM_POSTURE_SYNC_MINUTES` (how often the files are
re-read, default 30, minimum 5) and `MDM_CROWDSTRIKE_INCLUDE_SERVERS` (keep
the demo's four servers). Everything else from the connector table in the
README must be unset.

The directory must exist when the server starts. A missing or broken file
is a sync error of that source only (shown on Settings › Integrations &
sources, e.g. "file /demo-data/intune.json does not exist"); the other
sources keep working. Files are re-read on **every** sync (scheduled or
"Sync now"); there is no cache and no connector state.

## File formats

The files hold the **API payloads** the live connectors receive, and each
file connector runs the live connector's own normalization on them, so the
records (`core.SourceRecord`), serial matching, posture and app risk are
exactly what a live sync of the same payloads would produce. Unknown keys
(such as the generator's `_comment`) are ignored.

### `jamf.json`: one Jamf Pro API page of `/api/v1/computers-inventory`

```json
{
  "totalCount": 1,
  "results": [
    {
      "id": "17",
      "general": {"name": "ACME-MB-0017", "lastContactTime": "2026-12-10T05:12:00Z",
                  "lastEnrolledDate": "2025-03-01T00:00:00Z", "remoteManagement": {"managed": true}},
      "hardware": {"model": "MacBook Air (13-inch, M2, 2022)", "modelIdentifier": "Mac14,2",
                   "serialNumber": "ACMK7Q2XZP", "processorArchitecture": "arm64"},
      "operatingSystem": {"version": "26.1", "build": "25B78", "fileVault2Status": "ALL_ENCRYPTED"},
      "security": {"sipStatus": "ENABLED", "gatekeeperStatus": "APP_STORE_AND_IDENTIFIED_DEVELOPERS", "firewallEnabled": true},
      "userAndLocation": {"username": "ava.lee", "realname": "Ava Lee", "email": "ava.lee@acme.example"},
      "applications": [{"name": "Google Chrome.app", "version": "142.0.7444.176", "bundleId": "com.google.Chrome", "path": "/Applications/Google Chrome.app"}],
      "extensionAttributes": [{"name": "Acme Department", "values": ["Engineering"]}]
    }
  ]
}
```

A bare array of computers is accepted too. Sections are the ones the live
connector requests (GENERAL, HARDWARE, OPERATING_SYSTEM, DISK_ENCRYPTION,
SECURITY, USER_AND_LOCATION, APPLICATIONS, EXTENSION_ATTRIBUTES).

### `intune.json`: Microsoft Graph payloads

```json
{
  "managedDevices": [ { "id": "…", "deviceName": "ACME-LT-0042", "serialNumber": "ACM…", "operatingSystem": "Windows",
                        "osVersion": "10.0.26100.7171", "complianceState": "compliant", "isEncrypted": true,
                        "lastSyncDateTime": "…", "userPrincipalName": "ava.lee@acme.example", "model": "Latitude 7450", "…": "…" } ],
  "detectedApps":    { "<managedDevice id>": [ {"displayName": "7-Zip 23.01 (x64)", "version": "23.01", "publisher": "Igor Pavlov"} ] },
  "deviceRunStates": [ {"managedDevice": {"id": "…"}, "preRemediationDetectionScriptOutput": "ORDINODE_KBS: KB…", "lastStateUpdateDateTime": "…"} ],
  "groups":          [ {"displayName": "GRP-Acme-Finance", "members": ["ava.lee@acme.example"]} ]
}
```

* `managedDevices` (or `value`, or a bare array): `/deviceManagement/managedDevices`
  objects with the fields the live connector selects. Only Windows and
  macOS devices are kept, as live.
* `detectedApps` (optional): apps per managed device ID, as the
  `detectedApps` navigation returns them. Devices without an entry have
  "apps not collected", as with Graph; without the member the apps
  capability is disabled.
* `deviceRunStates` (optional): the Detect-InstalledKBs.ps1 Remediation run
  states (exact KB lists). The generator does not write them.
* `groups` (optional): Entra groups and their member UPNs, so queries on
  *Group* work (`=`, starts with, contains; case-insensitive).

### `crowdstrike.json`: Falcon API resources

```json
{
  "hosts":           [ {/devices/entities/devices/v2 resource}, … ],
  "applications":    [ {/discover/combined/applications/v1 resource}, … ],
  "vulnerabilities": [ {/spotlight/combined/vulnerabilities/v1 resource}, … ]
}
```

Same filters as live: Windows and macOS only, servers / domain controllers
only with `MDM_CROWDSTRIKE_INCLUDE_SERVERS=true`, Discover rows that are
browser extensions or packages are skipped, findings other than
`open`/`reopen` are dropped. Apps are matched to hosts by `host.aid`
(or `aid`), findings by `aid`. Without `applications` or `vulnerabilities`
that capability is disabled, as when the API client lacks the scope.

## The generator (`cmd/demo-data`)

Standard library only. Build or run it from the checkout:

```sh
go run ./cmd/demo-data -out /srv/ordinode-demo-data -seed 42            # day 0 (start = today, UTC)
go run ./cmd/demo-data -out /srv/ordinode-demo-data -advance            # the next day of that fleet
go run ./cmd/demo-data -out /srv/ordinode-demo-data -today              # the day matching today's date
go run ./cmd/demo-data -out DIR -seed 42 -start 2026-12-01 -day 30      # any day, reproducibly
```

| Flag | Meaning |
|---|---|
| `-out DIR` | where to write `jamf.json`, `intune.json`, `crowdstrike.json`, `demo-meta.json` (required) |
| `-seed N` | random seed (default 1) |
| `-devices N` | initial fleet size (default 300) |
| `-start YYYY-MM-DD` | day 0 (default: from `demo-meta.json`, else today UTC) |
| `-day N` | generate day N |
| `-advance` | generate the day after the one in `demo-meta.json` |
| `-today` | generate day = whole days between start and now (UTC); safe to rerun, catches up after missed days |
| `-q` | no summary |

**Determinism.** The files are a pure function of (seed, start, devices,
day): day N is day 0 advanced N times, each day with its own seeded
splitmix64 stream (not `math/rand`, whose streams may change between Go
releases). Same inputs, byte-identical files. `-advance` and `-today`
recompute from `demo-meta.json` rather than parsing the previous files, so
a rerun, a missed day or a deleted file never makes the fleet drift. All
timestamps are at or before midnight UTC of the generated day.
`GeneratorVersion` in `internal/demodata` changes if the model changes.

Files are written to a temporary name and renamed, so the server never
reads half a file; they are mode 0644 (the container runs as an
unprivileged user).

### What the fleet looks like

* ~300 devices (about 40 % Macs, 60 % Windows PCs), one per invented person
  (first and last names combined at random from common names; e-mail
  `first.last@acme.example`), ten departments, invented hostnames
  (`ACME-MB-0001`, `ACME-MM-…`, `ACME-LT-…`, `ACME-WS-…`), serial numbers that
  all start with **`ACM`**, and random-looking but derived IDs (Jamf IDs,
  Graph GUIDs, Falcon AIDs, a demo CID `00000000demo0000acme000000000000`).
* Sources: most Macs in Jamf + Falcon (about 30 % of them also registered in
  Intune), most PCs in Intune + Falcon; some devices only in Jamf/Intune
  (sensor missing) or only in Falcon (not enrolled).
* Mismatches and stale records: Falcon serials in another format (still
  match), OEM placeholder serials ("To be filled by O.E.M.", cannot match),
  devices renamed since Falcon saw them, a stale duplicate Falcon record
  after a reimage, devices that stopped checking in weeks ago, sensors that
  stopped reporting, sensors in reduced functionality mode, and four
  servers (filtered unless servers are included).
* Hardware: public Mac models and model identifiers; Dell, Lenovo, HP and
  Microsoft business laptops / desktops. OS: public macOS 13–26 and
  Windows 10 22H2 / 11 23H2 / 24H2 / 25H2 builds.
* Apps: Chrome, Edge, Firefox and Firefox ESR, Zoom, Slack, Teams,
  Microsoft 365 / Word, 7-Zip, PuTTY, Notepad++, VLC, Adobe Acrobat
  Reader, Java 8, VS Code, 1Password, plus the security agents the default
  software rules look for (Okta Verify, BeyondTrust; a few prohibited
  Nessus / CyberArk installs). Versions are public releases, spread from
  current to well outdated; about 30 % of devices are "laggards" that
  rarely update.
* Each day: check-ins move, auto-updating apps update (laggards seldom),
  now and then an app is reinstalled from an old installer, some OS
  updates, a device may be retired (its Falcon record lingers ten days)
  and a new one enrolled from an older golden image, and a few CVE
  findings "appear" (see `reveal` below).

Sample run (`-seed 1 -start 2026-12-10`):

| | day 0 | day 30 |
|---|---|---|
| devices in use (Macs / PCs) | 300 (118 / 182) | 306 (123 / 183), 14 retired |
| Jamf computers / Intune devices / Falcon hosts | 109 / 195 / 282 | 114 / 197 / 295 |
| in all three sources / in only one | 24 / 43 | 25 / 41 |
| app installs / outdated | 2,827 / 1,043 | 2,922 / 531 |
| open findings / distinct CVEs | 301 / 15 | 353 / 21 |
| file sizes (CrowdStrike / Intune / Jamf) | 2.0 MB / 0.4 MB / 0.35 MB | similar |

After the first weeks the fleet settles at roughly 15–20 % outdated
installs and 300–350 open findings.

### Vulnerability findings: which CVEs, and how honest they are

Every CVE ID is a **real, public** CVE, attached only to app versions it
applies to (the version is below the fix). Nothing else about them is
authoritative:

* CVSS scores are approximate (left out where unsure), severities follow
  them; ExPRT ratings and Falcon exploit states are synthetic (KEV CVEs are
  shown as "actively used"). Check NVD / CISA KEV for real values.
* `reveal` days (when a finding first appears in the demo) are invented, to
  make new findings show up over the first month. They are not publication
  dates.
* Version build numbers of some apps (for example Java's
  `8.0.4410.7`, Adobe `24.002.21005`, the security agents' and Falcon
  sensors' versions) are plausible but not checked against vendor release
  lists; no CVE depends on them except as stated below.

| CVE | App (fixed in) | Demo versions flagged | KEV | Reveal day |
|---|---|---|---|---|
| CVE-2024-7971 | Chrome (128.0.6613.84) | 127.0.6533.120 | yes | 0 |
| CVE-2025-2783 | Chrome on Windows (134.0.6998.177) | 127.x, 134.0.6998.165 (Windows only) | yes | 0 |
| CVE-2025-6554 | Chrome (138.0.7204.96) | 127.x, 134.x, 138.0.7204.50 | yes | 0 |
| CVE-2025-10585 | Chrome (140.0.7339.185) | up to 140.0.7339.128 | yes | 0 |
| CVE-2025-13223 | Chrome (142.0.7444.175) | up to 142.0.7444.135 | yes | 4 |
| CVE-2024-9680 | Firefox 131.0.2, ESR 128.3.1, ESR 115.16.1 | Firefox 131.0; ESR 115.15.0, 128.3.0 | yes | 0 |
| CVE-2025-2857 | Firefox on Windows 136.0.4, ESR 128.8.1, 115.21.1 | Firefox 131.0, 136.0.2; ESR 115.15.0, 128.3.0 (Windows only) | no | 9 |
| CVE-2024-11477 | 7-Zip (24.07) | 23.01 | no | 0 |
| CVE-2025-0411 | 7-Zip (24.09) | 23.01, 24.08 | yes | 0 |
| CVE-2024-31497 | PuTTY (0.81) | 0.78, 0.80 | no | 0 |
| CVE-2023-48795 | PuTTY (0.80, Terrapin) | 0.78 | no | 0 |
| CVE-2023-40031 | Notepad++ (8.5.7) | 8.5.6 | no | 0 |
| CVE-2025-49144 | Notepad++ installer (8.8.2) | 8.8.1 | no | 12 |
| CVE-2023-47359 | VLC (3.0.20) | 3.0.18 | no | 0 |
| CVE-2024-46461 | VLC (3.0.21) | 3.0.18, 3.0.20 | no | 17 |
| CVE-2024-24691 | Zoom for Windows (5.16.5) | 5.16.0 | no | 0 |
| CVE-2025-49457 | Zoom for Windows (6.3.10) | 5.16.0, 6.1.11 | no | 2 |
| CVE-2023-26369 | Acrobat Reader (23.006.20320) | 23.003.20284 | yes | 0 |
| CVE-2024-41869 | Acrobat Reader (24.003.20112) | 23.003.20284, 24.002.21005 | no | 0 |
| CVE-2024-21147 | Java SE 8 (July 2024 CPU, 8u421) | 8u411 | no | 0 |
| CVE-2025-21587 | Java SE 8 (April 2025 CPU, 8u451) | 8u411, 8u441 | no | 26 |

The newest version of every app has no finding. Edge, Slack, Teams,
Microsoft 365, VS Code and 1Password have none at all (they are only
"outdated"). With `MDM_INTEL_FEEDS` on, Ordinode's own NVD scanner may add
further real CVEs for the same public versions; that is expected.

## Run it daily

`deploy/demo-data-daily.sh` builds the generator from the checkout (with
`go`, or with the `golang:1.24-alpine` image through `sudo docker` when Go
is not installed), keeps the binary in `~/.local/bin/ordinode-demo-data`
(rebuilt when the checkout moves), and runs it with `-today`. The first run
starts a fleet (`ORDINODE_DEMO_SEED`, default 1; `ORDINODE_DEMO_DEVICES`,
default 300); later runs continue it. It takes a lock, so overlapping runs
wait. With `ORDINODE_URL` and `ORDINODE_TOKEN_FILE` (an admin API token in a
0600 file) it also asks the server to sync now; otherwise the server picks
the files up within `MDM_POSTURE_SYNC_MINUTES`.

Install a copy (so a `git pull` never rewrites it while it runs):

```sh
install -m 0755 ~/ordinode/deploy/demo-data-daily.sh ~/.local/bin/ordinode-demo-data-daily
```

**cron** (`crontab -e`), shortly after midnight UTC:

```cron
CRON_TZ=UTC
17 0 * * * /home/ubuntu/.local/bin/ordinode-demo-data-daily >> /home/ubuntu/ordinode-demo-data.log 2>&1
```

**or a systemd timer** (`/etc/systemd/system/ordinode-demo-data.service` and `.timer`):

```ini
[Unit]
Description=Ordinode synthetic demo data (daily)

[Service]
Type=oneshot
User=ubuntu
Environment=ORDINODE_DEMO_DATA_DIR=/home/ubuntu/ordinode-demo-data
ExecStart=/home/ubuntu/.local/bin/ordinode-demo-data-daily
```

```ini
[Unit]
Description=Run the Ordinode demo data generator daily

[Timer]
OnCalendar=*-*-* 00:17:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
```

`sudo systemctl daemon-reload && sudo systemctl enable --now ordinode-demo-data.timer`

## Docker Compose

Mount the directory read-only and point the server at it; remove every
live connector variable from the service:

```yaml
services:
  ordinode:
    environment:
      MDM_DEMO_DATA_DIR: /demo-data
      # no MDM_INTUNE_*, MDM_JAMF_*, MDM_CROWDSTRIKE_* (except
      # MDM_CROWDSTRIKE_INCLUDE_SERVERS), MDM_JAMF_DEPLOY, MDM_INTUNE_WRITE
      # or MDM_APP_PATCHING_TOOLS
    volumes:
      - /home/ubuntu/ordinode-demo-data:/demo-data:ro
```

The same lines are in `deploy/docker-compose.yml`, commented out.

## Switching a server from live connectors to demo data

1. Generate day 0 on the host: run `deploy/demo-data-daily.sh` once (or
   `go run ./cmd/demo-data -out ~/ordinode-demo-data -seed 1`).
2. In the compose file the server runs from, delete every
   `MDM_INTUNE_*`, `MDM_JAMF_*`, `MDM_CROWDSTRIKE_*` variable (and
   `MDM_JAMF_DEPLOY`, `MDM_INTUNE_WRITE`, `MDM_APP_PATCHING_TOOLS`), any
   `env_file` or config-file key that sets them, and the mounted secret
   files; add the two lines above.
3. Start the demo on an **empty database** (recommended: the old one
   stays untouched as a backup and switching back is one line; see
   "On the production server" below). The server creates the schema on
   an empty database at start. Purging the old database in place
   (`DELETE FROM source_records; DELETE FROM source_states; DELETE FROM
   metric_points;`, then review `settings`, `audit_events`,
   `update_plans` and `remediations`) is possible but not reversible.
4. Restart and check: the start log says "sources read local files; the
   live Jamf, Intune and CrowdStrike connectors are off", the
   `starting ordinode` line shows `config.jamf=false config.intune=false
   config.crowdstrike=false config.file_sources=true` (JSON logs: the same
   keys under `config`),
   and Settings › Integrations & sources shows the three sources as
   "… (file)" with scope "local file".
5. Delete the vendor API clients / secrets on the vendor side when they
   are no longer needed anywhere.

### On the production server

The production server runs the compose project in `~/ordinode-run` (service
`ordinode`, docs/OPERATIONS.md), not `deploy/docker-compose.yml`. Its
settings live in `~/ordinode-run/docker-compose.override.yml`, and `.env`
sets `COMPOSE_FILE` (to add `docker-compose.memory.yml`). With
`COMPOSE_FILE` set, Compose reads **only** the files listed there, so the
override applies only if it is in that list: check before and after every
change with

```sh
cd ~/ordinode-run
grep COMPOSE_FILE .env
sudo docker compose config ordinode | grep -E 'MDM_(JAMF|INTUNE|CROWDSTRIKE|APP_PATCHING|DEMO|POSTGRES|ORG_NAME|APNS)|/data|/demo-data'
```

The second command must show `MDM_DEMO_DATA_DIR` and the `/demo-data`
mount, and no `MDM_JAMF_*`, `MDM_INTUNE_*`, `MDM_CROWDSTRIKE_*` (except
`MDM_CROWDSTRIKE_INCLUDE_SERVERS`) or `MDM_APP_PATCHING_TOOLS` line.
Commented-out lines are fine.

1. Run `ordinode-demo-data-daily` once (day 0) and install the cron line
   or timer above.
2. Keep a copy of the last real database outside the backup rotation
   (`sudo systemctl start ordinode-backup.service`, then copy the newest
   `/var/backups/ordinode/ordinode-YYYYMMDD.sql.gz` somewhere it is not
   deleted after 14 days).
3. Create the empty database next to the old one, in the same Postgres
   container:
   `sudo docker compose exec postgres createdb -U mdm mdm_demo`
   (user `mdm` as in `deploy/docker-compose.yml`; use the user of the
   current `MDM_POSTGRES_DSN`).
4. In `docker-compose.override.yml`, under `services: ordinode:`, add
   `MDM_DEMO_DATA_DIR: /demo-data`, set `MDM_POSTGRES_DSN` to the current
   DSN with the database name `mdm_demo` instead of `mdm`, and add the
   volume `/home/ubuntu/ordinode-demo-data:/demo-data:ro`. Also give the
   server a fresh data volume (for example `mdmdata-demo:/data`, declared
   under the top-level `volumes:`): the data directory is not in the
   database and still holds the old certificate authority (its subject
   carries the `MDM_ORG_NAME` it was created with and is served at
   `/agent/download/ca.pem`), the Setup preview workflows admins wrote
   (`setup/setup.json`) and the auto-TLS certificate. Review
   `MDM_ORG_NAME`, `MDM_APNS_*`, `MDM_PROFILE_SIGNING_*` and
   `MDM_SERVER_URL` for values that name a real organization.
5. `sudo docker compose up -d` and run the checks of step 4 above.
6. Create the first admin account at once: with no console user, the
   console shows *Create the first admin account*, which asks for the
   bootstrap token `MDM_ADMIN_TOKEN` (or use `POST /api/v1/auth/setup`,
   README). Users and API tokens of the old database do not exist in the
   new one: for `ORDINODE_URL` / `ORDINODE_TOKEN_FILE` create a new API
   token (90 days by default, at most 365) or leave them unset.
7. Agents and devices enrolled in the old database are unknown to the new
   one: their requests are refused (401) and they cannot re-enroll
   without an enrollment token created in the new database.

Backups: `ordinode-backup` keeps dumping the database named by the
Postgres container's `POSTGRES_DB` (the old `mdm`). To back up the demo
instead, set `ORDINODE_DB_NAME=mdm_demo` in `/etc/default/ordinode-backup`
(`ordinode-restore` then restores into `mdm_demo` too).

Switching back: remove the lines added in step 4 (and uncomment the live
connector settings), `sudo docker compose up -d`; the old database and
data volume were not changed.
