# App patching through the Ordinode Agent (phase 3 of "3rd-party apps")

Status: **MVP built** on branch `dev/agent-patching` (owner: Pilot). Off by default
(`MDM_APP_PATCHING=false`). Jamf / Intune delivery is built but double-gated and off by default.
Needs a Shield review before it is turned on for real fleets (checklist in §10).

Related: phase 1 `GET /api/v1/posture/apps` (Atlas), phase 2 UI with disabled Patch buttons (Nova),
`internal/posture/NOTES.md` (agent trust model, `AgentActionable`), PushWin (`push-windows`,
the update UX this mirrors), `docs/merge-patchops.md` (the existing simulation-only remediation).

---

## 1. Goal and non-goals

Goal: "Patch now", "Bulk patch" and "Patch policies" for common third-party apps, done by **our own
agent**, with no third-party patch tool (no Installomator, no Patch My PC, no winget dependency).

Non-goals (for now): installing apps that are not installed yet; uninstalling; OS updates (PushWin /
SOFA cover those); Microsoft 365 Apps / Office (Click-to-Run has its own channel management);
per-user installs in user profiles (reported, not touched); Linux.

What changes in the product's security model: until now agents only reported data and nothing was
ever installed on Ordinode's behalf (ARCHITECTURE.md "Agent security model"). With
`MDM_APP_PATCHING=true` the agent **installs vendor-signed updates of catalog apps** when an admin
asks. Everything below is about keeping that narrow.

## 2. Pieces

```
 internal/appcatalog   catalog.json (embedded, SHA-256 pinned) · Load/validate · Match · Discoverer
 internal/apppatch     core.AppPatchService: jobs (preview/create/list/cancel), settings, agent side, Reconcile
 core/types_apppatch   PatchJob, PatchJobStore, requests/results, AgentPatchJob, PatchSettings
 migrations/0010       patch_jobs table (memory + PostgreSQL stores, storetest conformance)
 internal/agentapi     GET /agent/v1/patch-jobs/next · POST /agent/v1/patch-jobs/{id}/report
 internal/api          /api/v1/patching/{apps,jobs,jobs/preview,jobs/{id},jobs/{id}/cancel,settings}
 connectors/jamf       TriggerPatchPolicy (static group addition + blank push)       [gated, off]
 connectors/intune     AddPCsToPatchGroup (Entra group of an admin's Win32 app)     [gated, off]
 agents/windows        OrdinodeAgent.ps1 2.3.0: download, verify, prompt, install, report
 agents/macos          ordinode-agent.sh 2.3.0: pkg / dmg / zip, same rules
```

Flow:

```
admin ─POST /api/v1/patching/jobs {app_id, device_ids|"all_vulnerable", mode}──► apppatch.CreateJobs
        posture snapshot → devices with the app below the vendor's latest (discovery, cached 1 h)
        → only AgentActionable devices with an active, linked agent → one PatchJob each (queued)
        → audit patch_job.created
agent  ─GET /agent/v1/patch-jobs/next (mTLS)──► the oldest due job of THIS agent on THIS device
        (204 nothing; the 2-minute popup tick on Windows / the launchd tick on macOS polls it)
agent   validates the job itself → checks installed version → downloads (built-in hosts only)
        → SHA-256 (when published) → signature (Authenticode signer / Team ID + Gatekeeper)
        → prompt + polite close when needed → silent install → reads the version
agent  ─POST /agent/v1/patch-jobs/{id}/report {status, phase, progress, installed_version, error_code}─►
        running … deferred | succeeded | failed  (audit patch_job.succeeded / .failed)
server  Reconcile (every 5 min): expire unpicked jobs; complete Jamf / Intune jobs from inventory
```

## 3. Catalog format

One **entry** per app per platform (`google-chrome-win`, `google-chrome-mac`); entries of the same app
share an `app` family (`google-chrome`). The API accepts either. File:
`internal/appcatalog/catalog.json`.

```jsonc
{
  "schema": 1,
  "updated": "2026-12-09",
  "allowed_hosts": ["dl.google.com", "versionhistory.googleapis.com", "..."],  // every URL must use one
  "apps": [{
    "id": "google-chrome-win", "app": "google-chrome",
    "name": "Google Chrome", "publisher": "Google LLC", "platform": "windows",
    "homepage": "https://chromeenterprise.google/download/",
    "verified": "",                       // date someone checked endpoint + signer live ("" = from docs)
    "detection": { "display_name": "^Google Chrome$", "publisher": "^Google LLC$" },   // Windows uninstall key
    //  macOS: { "bundle_id": "com.google.Chrome", "app_path": "/Applications/Google Chrome.app" }
    "discovery": { "type": "json", "url": "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions/all/releases?filter=endtime=none&order_by=version%20desc",
                   "version_path": "releases.0.version" },
    "download":  { "url": "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi" },
    "installer": { "type": "msi" },                 // msi | exe (args) | pkg | dmg | zip
    "signer":    { "subjects": ["Google LLC"] },    // macOS: { "team_id": "EQHXZ8M8AV" }
    "arch": ["x64"], "processes": ["chrome"],
    "close": "never",                               // never | prompt
    "per_user": true                                // the vendor also ships per-user installs
  }]
}
```

Field rules (enforced by `appcatalog.Load`; a catalog that breaks one is rejected whole, unknown
fields included):

| Part | Rules |
|---|---|
| detection (Windows) | `display_name` (required) and `publisher` regexes over the uninstall key, in a subset that means the same in RE2 and .NET (`PatternRE`: literals, `^ $ . * + ? ( ) \| [ ] -`, `\.` `\(` `\)` `\+`). Matching is case-insensitive; the publisher must agree when inventory reports one. |
| detection (macOS) | `bundle_id`; `app_path` must be `/Applications/<name>.app`; version key `CFBundleShortVersionString` (or `CFBundleVersion`). |
| discovery | `json` (path syntax `a.0.b`, filters `[Key=Value,Key2=Value2]`, optional `url_path`, `sha256_path`, `regex` on the value), `text` (regex with one group), `redirect` (follow redirects, regex on the final URL; `use_final_url`), `github` (latest release, not draft/prerelease; tag regex; `asset_regex` with `{version}`; asset `digest`). `plus_to_dot` for `21.0.5+11` → `21.0.5.11`. |
| download pin (Shield) | `download.url_pattern` (required): anchored regex in a subset that means the same in RE2, .NET and POSIX ERE; `{version}` = the regex-escaped target version (put it in wherever the vendor versions its URLs). `download.hosts` (required): the hosts the download and its redirects may use, the pattern's host first. `require_sha256`: discovery must find the vendor's hash; **mandatory for GitHub-hosted downloads**. Discovery refuses a URL outside the pattern. |
| URLs | `https`, default port, no user info, host in `allowed_hosts`. Download templates may use only `{version}`, `{version_nodots}`, `{major}`, `{major_minor}`; the discovered version must match `^[0-9][0-9A-Za-z.+_-]{0,63}$` before it is substituted (path-escaped). Discovery-provided URLs are checked the same way. |
| signer | Windows: Authenticode simple names (the certificate CN as `GetNameInfo(SimpleName)` returns it). macOS: Developer ID Team ID (10 chars). **Required for every entry**: unsigned installers cannot be in the catalog. |
| installer | Windows `msi` (`msi_properties` like `ALLUSERS=1`: `^[A-Z][A-Z0-9_]{1,40}=[A-Za-z0-9_.-]{0,60}$`) or `exe` (`args` like `/VERYSILENT`, `--silent`, `/LOG=x.log`: `^[/-][A-Za-z][A-Za-z0-9_-]{0,40}(=[A-Za-z0-9_.,-]{1,60})?$`; no spaces, quotes, paths, shell characters); macOS `pkg`, `dmg` (one .app or one .pkg inside), `zip` (one .app), no arguments. `success_codes` besides 0 (3010/1641 always OK for msi). |
| pre/post | `processes` (names without .exe) and `close` (`never`: the installer copes with a running app; `prompt`: ask the user, close politely, see §7). |
| uninstall-old | Not in the MVP. Rule today: patch only the machine-wide copy; per-user copies are reported (`per_user_install`). Phase 3b: `replaces` (list of detection rules whose copies the vendor's machine installer removes, e.g. Zoom per-user → machine MSI with `zConfig`), only for vendors that document it. |

### Catalog distribution

* **Now**: `catalog.json` is embedded in the server binary; its SHA-256 is pinned in
  `appcatalog.EmbeddedSHA256` and `TestEmbeddedPin` fails when the file changes without the pin, so
  every catalog change is a deliberate, reviewed commit. The server refuses to start app patching if
  the pin does not match. The agents carry their own **download host allow-lists**
  (`$PatchAllowedHosts`, `PATCH_ALLOWED_HOSTS`); `agents/patch_test.go` checks they are a subset of the
  catalog's `allowed_hosts` and cover every download host.
* **Phase 3b (refresh between releases)**: a `catalog.json` + `catalog.json.sig` published from
  Ordinode's repository, signed with an Ed25519 release key kept offline. `appcatalog.LoadSigned`
  (built and tested) accepts it only with a trusted key and only if `updated` is not older than the
  catalog it replaces (no rollback to a withdrawn entry). A refresh can never add a download host the
  agents do not already allow; new hosts need an agent release.
* **Phase 4 (optional)**: the agent verifies the catalog entry itself (the server forwards the signed
  entry), so a compromised server cannot pick a different installer than the signed catalog names.

## 4. Version discovery

`appcatalog.Discoverer` (server side only; agents never contact discovery endpoints): official vendor
endpoints only, HTTPS, allow-listed hosts on every hop (redirects to other hosts are refused), 8 MiB
response cap, 30 s timeout, result cached 1 h per entry, generic User-Agent (no customer name). A
failed discovery fails job creation with a readable 409 ("could not find the latest version of Zoom:
…"). `GET /api/v1/patching/apps?latest=1` shows the latest version or the error per entry.

Fixtures for every entry are in `internal/appcatalog/testdata` (shapes from vendor documentation).
**None of the endpoints could be checked live from the build sandbox**: every entry has
`"verified": ""`. Before production: run discovery once against the real vendors, compare signer
names with a real download, set `verified`, re-pin.

## 5. Matching inventory to the catalog (for Atlas, phase 1)

```go
// internal/appcatalog
func Match(appName, publisher, platform string) *Entry          // embedded catalog
func (c *Catalog) Match(appName, publisher, platform string) *Entry
func (c *Catalog) MatchApp(a core.SourceApp, platform string) *Entry   // bundle ID decides on macOS
func (c *Catalog) Patchable(appName, publisher, platform string) (bool, string /*catalog_id*/)
```

`platform` accepts `windows` / `macos` (also `macOS`, `mac`, `darwin`). `GET /api/v1/posture/apps`
can set `patchable = e != nil` and `catalog_id = e.ID` (platform-specific; `e.App` is the family).
Matching is deliberately strict (`^Google Chrome$` does not match "Google Chrome Beta"; a "Google
Chrome" from another publisher does not match; VS Code's per-user "(User)" install does not match the
system installer entry).

## 6. Job model

`core.PatchJob` (table `patch_jobs`, JSONB `data` + indexed columns; `device_id` NULL only for
Jamf / Intune jobs of computers that are not Ordinode devices):

```
queued ──agent "running"──► running ──► succeeded | failed
   │                          │   └── stale 2 h without a report → offered again (attempt+1, max 3 → failed too_many_attempts)
   │                          └─ user "Later" (policy, deferrals left, before deadline) ──► deferred ──(not_before)──► offered again
   ├─ admin cancel ──► canceled            (a running install finishes on the PC; its report is refused 409)
   └─ not picked up by expires_at (14 d) ──► expired
via jamf / intune:  queued ──tool accepted──► submitted ──inventory shows ≥ target──► succeeded
```

Key fields: `device_id` + `agent_id` (both must match the calling agent), `fleet_device_id`,
`app_id` (entry), `mode` (`now` | `policy`), `via` (`agent` | `jamf` | `intune`), `from_version`,
`target_version`, `installed_version`, `download_url`, `sha256`, `deferrals` / `max_deferrals`,
`deadline`, `not_before`, `attempts`, `phase` (`checking downloading verifying waiting_for_user
closing_app installing`), `progress`, `error_code`, `reboot_required`, `created_by`, `expires_at`.

Creation (`POST /api/v1/patching/jobs`, admin only — bootstrap token or admin user; API tokens and
viewers are refused):

```json
{ "app_id": "google-chrome", "device_ids": ["<FleetDevice.ID or Device.ID>", "..."], "mode": "now" }
{ "app_id": "zoom", "device_ids": "all_vulnerable", "mode": "policy", "confirm": 42 }
```

Per device: the app's entry for the device platform; installed version from posture inventory
(highest matching copy); the vendor's latest; skip reasons `not_found platform not_installed
no_version_data up_to_date already_queued no_agent agent_unconfirmed agent_inactive
agent_pending_link not_in_tool`. `POST /patching/jobs/preview` returns the same without creating
anything; `confirm` makes creation fail (409) if the count changed since the preview (same pattern as
ring deploys). At most 5000 devices per request; one audit event per request
(`patch_job.created`, with mode, via, target and up to 50 device IDs).

Error codes reported by agents: `bad_job host_not_allowed download_failed too_large hash_mismatch
signature_invalid signer_mismatch bad_package not_installed per_user_install unsupported_architecture
app_running busy_other_sessions version_downgrade_refused version_downgraded installer_failed
installer_timeout version_check_failed version_unchanged agent_error`.
"succeeded" with an installed version below the target but above the old one is accepted with a note
(Chrome's "latest" MSI can trail the version feed during a staged rollout); unchanged is `failed
version_unchanged`.

## 7. User experience (mirrors PushWin)

* **Patch now** (`mode: now`): no deferral. If the app must close and is running, the user sees
  "Update <app> — <app> will close while it updates… starts in 5 minutes, or now if you click Update
  now." After 5 minutes (or the click) the app is asked to close the normal way (Windows:
  `CloseMainWindow` in the user's session, from the popup process; macOS: `tell application id … to
  quit`); whatever is still open after 2 minutes is ended.
* **Policy** (`mode: policy`): `max_deferrals` (default 3) postponements of `defer_hours` (4 h) each,
  capped at the `deadline` (`deadline_days`, 3 d); the prompt says how many are left and when it
  installs anyway. After the last deferral or the deadline it behaves like Patch now. No answer within
  15 minutes counts as "Later" while deferrals are left.
* Apps with `close: never` (Chrome, Edge, Git, Temurin) install without asking.
* **Only the prompted session is touched (round 2).** The prompt goes to the console user (Windows:
  the active console session, `WTSGetActiveConsoleSessionId`; macOS: the owner of `/dev/console`), and
  only that session's copy of the app is asked to quit or, for a job that cannot wait, ended. If the
  app is also open in any other session (RDS, fast user switching, a disconnected session, or nobody
  at the console), the agent never closes it there: the job is postponed (`deferred`, message
  `busy_other_sessions: …`) while it can wait, and past the deadline / for Patch now it fails
  `busy_other_sessions` so the admin sees it ("skip and report"; notifying the other sessions is a
  later option). The check runs again after the close, in case the app was opened elsewhere meanwhile.
* Nobody signed in and the app not running: install right away.
* Restart: never forced. `reboot_required` is reported (MSI 3010/1641); the console can show it and a
  popup rule can ask for a restart.

Phase 3b (from PushWin): quiet hours for prompts (never for the deadline); maintenance windows per
policy (installs without a prompt only inside the window); battery ≥ 50 % or plugged in, not on a
metered connection before downloading large installers; "Try again" after a failure.

## 8. Patch policies (auto-update rings) — phase 3b design

```
PatchPolicy { id, app (family), enabled,
  rings: [ { name: "Test", group_id | query, delay_hours: 0 },
           { name: "Pilot", group_id | query, delay_hours: 48 },
           { name: "Broad", group_id | query (empty = everyone else), delay_hours: 120 } ],
  max_deferrals, deadline_days, maintenance_window: { days, start, end, tz }, pause: bool }
```

The evaluator (server, with the popup tick) records when each new vendor version was first seen
(`apppatch.versions` setting). For each ring whose `first_seen + delay` has passed, it creates
`mode: policy` jobs for the ring's devices that are below that version (same rules as Bulk patch),
once per device and version. A failure rate above a threshold in an earlier ring (e.g. > 10 % of
finished jobs failed) pauses the later rings and audits `patch_policy.halted`. Rings reuse computer
groups (popups) and the Ordinode query language (same as update plans). The UI shows the policy as
three columns with counts per state, like update plan rings. The job API already carries everything
the evaluator needs (`mode`, `max_deferrals`, `deadline`).

## 9. Jamf and Intune (built, OFF by default)

For customers who prefer their MDM to do the install. Ordinode never creates or edits policies or
apps in those tools; the admin prepares them and maps them per app.

* **Jamf**: the admin creates a policy that installs the app, scoped to a static computer group, with
  the Recurring Check-in trigger, and enters policy ID + group ID for the catalog entry
  (`PUT /patching/settings` → `jamf_policies`). Patch through Jamf adds the Macs to that group
  (Classic API `computer_additions`, other members untouched) and sends a blank push. API role:
  Update Static Computer Groups + Send Computer Remote Command (Blank Push).
* **Intune**: the admin uploads the app as a Win32 app, assigns it Required to an Entra group, and
  enters the group (`intune_groups`). Patch through Intune adds the PCs' Entra device objects to the
  group (managed device → `azureADDeviceId` → directory object → `members/$ref`). Graph permissions:
  Device.Read.All, GroupMember.ReadWrite.All.
* Jobs `via: jamf|intune` become `submitted`; `Reconcile` marks them succeeded when inventory shows
  the target version, or expired after `expire_days`.
* **Gates (all required)**: (1) the server flags `MDM_APP_PATCHING_TOOLS` **and** `MDM_JAMF_DEPLOY` /
  `MDM_INTUNE_WRITE` — only then does the server pass the connector to apppatch at all (the second
  pair alone also turns on update plan / baseline writes, so it is not enough); (2) the admin setting "Allow Ordinode to
  deploy through Jamf / Intune" (`allow_jamf_deploy` / `allow_intune_deploy`, default **false**,
  turning it on or off is audited `patch_settings.jamf_deploy_on|off`); (3) a mapping for the app.
  `TestToolDeployGates` proves the deployers are never called otherwise. Labels for Nova: "Allow
  Ordinode to deploy through Jamf (off)". Every tool call is audited (`patch_job.tool_deployed` /
  `patch_job.tool_failed`).
* Not tested against a live Jamf Pro or Entra tenant (httptest only).

## 10. Safety (for Shield)

Trust model (after the Shield review): **the server chooses which catalog app, which device and
when; the agent decides everything that runs**. Each agent carries its own copy of every catalog
entry's safety fields (`$PatchRulesJson` in OrdinodeAgent.ps1, `PATCH_RULES` in ordinode-agent.sh;
`TestAgentPatchRulesMatchCatalog` keeps them equal to catalog.json): installer type and arguments,
MSI properties, success codes, signer names / Team ID, detection, app path, processes, close mode,
download URL pattern and hosts, SHA-256 requirement. The job only contributes the app ID, the
target version (must be newer than the installed one), the URL (must match the app's pattern with
that version), the vendor hash and the prompt text. Unknown app IDs are refused, so a catalog
change that adds an app or changes a safety field needs an agent release.

Opt-in (Shield): agent jobs go only to devices on the opt-in list (`opt_in_devices`, static
`opt_in_groups`, or `opt_in_all`), default **none**; checked at creation and at delivery.

1. **Only actionable agents.** Jobs are created only for `FleetDevice.AgentActionable()` devices
   (never a claim join), whose agent is active, has no `PendingLink`, has the device's platform and
   (when the fleet device has an Ordinode device) is bound to that device. At delivery and report
   time the agent's ID **and** current device ID must both match the job, and a pending link or a
   revoked status hides every job (`TestAgentPendingLinkOrRevokedGetsNothing`).
2. **No arbitrary URLs or commands.** The server only sends catalog-derived values; the agent
   re-validates every field (installer type, argument / MSI-property vocabulary, IDs, versions,
   hashes, sizes, process names) and downloads only from hosts **built into the agent**, checking
   every redirect hop. There is no "run this script" field anywhere.
3. **Signature verification is mandatory.** Windows: `Get-AuthenticodeSignature` must be `Valid`
   (WinVerifyTrust, trusted chain) and the signer's simple name one of the catalog's. macOS:
   `pkgutil --check-signature` Developer ID Installer + Team ID + `spctl --assess --type install`;
   apps: `codesign --verify --deep --strict` + Team ID + bundle ID + `spctl --assess --type execute`.
   SHA-256 is checked too when the vendor publishes it (Edge, VS Code, Temurin, GitHub assets).
4. **Private download folder.** Windows: `C:\ProgramData\Ordinode\patches\<job>` inside the
   SYSTEM/Administrators-only data folder (reparse points removed, folder recreated per job, deleted
   after). macOS: `/Library/Application Support/Ordinode/patches/<job>` (root, 0700).
5. **Self-reported results.** A job's "succeeded" is what the agent claims. Posture keeps using
   inventory; jobs never change inventory or findings.
6. **Kill switches.** Server: `MDM_APP_PATCHING` (default off). Agent: `-DisablePatching` /
   `--no-patching`. Admin: cancel jobs.
7. **Audit.** `patch_job.created` (per request), `patch_job.succeeded|failed` (agent reports),
   `patch_job.canceled`, `patch_job.tool_deployed|tool_failed`, `patch_settings.saved`,
   `patch_settings.jamf_deploy_on|off`, `patch_settings.intune_deploy_on|off`. Expiry is not audited
   (it is visible on the job).

Items for Shield to review:

* The change of the documented model ("agents never install") and whether `MDM_APP_PATCHING` should
  additionally require a per-agent opt-in (today: per-agent opt-out).
* A compromised server can still choose *which* catalog app (and version string) a device installs.
  **Downgrades (round 2, done):** URL patterns with `{version}` pin the build. Where a pattern lets the
  server pick among several files without the version in the URL (Windows: Edge's per-build folder,
  Temurin's release path; macOS: VS Code's commit path), the agent reads the installer's own version
  BEFORE it runs and refuses (`version_downgrade_refused`) unless it is known, ≥ the target and newer
  than the installed copy: Windows MSI `ProductVersion` (Windows Installer database opened read-only,
  `SELECT Value FROM Property WHERE Property='ProductVersion'`; Edge's MSI carries the Chromium
  build.patch there (form `B.P.0` expected; to be confirmed on a real MSI: other forms are refused), so its rule has `msi_version:
  chromium_build` and the build.patch is compared with the target's / installed copy's, Shield
  round 2), exe product / file version; macOS app
  bundles (dmg / zip) `CFBundleShortVersionString` of the staged app; macOS pkgs the app's
  `<bundle CFBundleShortVersionString>` in the package's `PackageInfo` / `Distribution`
  (`pkgutil --expand`, metadata only). For a fixed vendor "latest" URL (Chrome, Zoom) the file cannot
  be chosen by the server; Windows then only logs the MSI version (Chrome's MSI ProductVersion is not
  the app version), macOS still refuses a pkg whose listed app version is not newer than the installed
  one. After the install, an older version is reported `version_downgraded`.
* dmg images (round 2): a signed dmg must be signed by the app's Team ID (`codesign --verify`) and
  accepted by Gatekeeper (`spctl -a -t open --context context:primary-signature`) before `hdiutil
  attach` runs as root. Unsigned dmgs (several vendors do not sign theirs) are still attached
  read-only / nobrowse / noautoopen and only their verified app or pkg is used: a residual risk in the
  disk-image parser. Option: refuse unsigned dmgs per app once the vendors are checked.
* Report calls (round 2): `POST /agent/v1/patch-jobs/{id}/report` has a per-agent bucket (burst 40,
  12/min) besides the general 60 calls/min.
* Discovery (round 2): the default transport refuses loopback / private / link-local (cloud
  metadata) / CGNAT addresses after its own DNS resolution and connects to the checked address (no
  rebinding); the environment's HTTPS proxy is exempt (the proxy resolves vendors).
* GitHub-hosted downloads (`github.com`, `objects.githubusercontent.com`,
  `release-assets.githubusercontent.com`) are broad hosts: anyone can publish there, so the signer
  check is the only barrier. Consider requiring a published digest for GitHub entries (Git's assets
  have one).
* Windows `CloseMainWindow` runs from the popup process in the user's session (user rights); the
  SYSTEM agent only ends processes for jobs that cannot wait, after the user was told.
* The prompt text is built by the server from catalog names and versions (no admin free text).
* Jamf / Intune write paths (§9).
* Discovery runs on the server with allow-listed hosts; it is not an SSRF vector (no admin-supplied
  URLs) but it does contact vendors from the server's network.

## 11. API (for Nova)

| Method | Path | Who | Body / query | Answer |
|---|---|---|---|---|
| GET | `/api/v1/patching/apps` | viewers | `?latest=1` | `{items: PatchCatalogApp[]}` |
| GET | `/api/v1/patching/jobs` | viewers | `?app_id=` (entry or family) `&device_id=&status=open\|queued,...&limit=&offset=` | `{items: PatchJob[]}` |
| POST | `/api/v1/patching/jobs/preview` | admin | CreatePatchJobsRequest | `PatchJobsResult` (`would_create`, `skipped`, `skipped_counts`, `target_version`) |
| POST | `/api/v1/patching/jobs` | admin | `{app_id, device_ids:[]\|"all_vulnerable", mode:"now"\|"policy", via?, confirm?}` | 201 `PatchJobsResult` (`created`) |
| GET | `/api/v1/patching/jobs/{id}` | viewers | | `PatchJob` |
| POST | `/api/v1/patching/jobs/{id}/cancel` | admin | | `PatchJob` (409 when finished) |
| GET / PUT | `/api/v1/patching/settings` | admin | `PatchSettings` | `PatchSettings` (`jamf_available` / `intune_available` read-only) |

All answer 501 while `MDM_APP_PATCHING` is off: the UI can keep its buttons disabled on 501.
Agent side: `GET /agent/v1/patch-jobs/next` (200 `AgentPatchJob` | 204), `POST
/agent/v1/patch-jobs/{id}/report` (`PatchJobReport` → `{id, status}`; 404 not this agent's job; 409
finished / no deferral left).

## 12. Rollout

MVP catalog (15 entries, 10 apps; all `verified: ""` until checked live):

| App | Windows | macOS | Notes |
|---|---|---|---|
| Google Chrome | MSI (enterprise) | pkg (gcem) | close: never |
| Microsoft Edge | MSI + SHA-256 | pkg + SHA-256 | edgeupdates API |
| Mozilla Firefox | MSI en-US | pkg en-US | other languages = more entries |
| Firefox ESR | MSI en-US | — | |
| Zoom Workplace | MSI (machine) | pkg (IT) | per-user Zoom not touched |
| Visual Studio Code | system installer exe + SHA-256 | zip + SHA-256 | user installer not matched |
| Git for Windows | exe (GitHub, digest) | — | |
| PuTTY | MSI | — | |
| Slack | — (next) | dmg (redirect discovery) | Windows: machine-wide MSI vs per-user |
| Eclipse Temurin 21 | MSI + SHA-256 | — (next) | macOS JDK lives in /Library/Java |

Next (phase 3b), the rest of the top 25, in this order:

| App | Plan / blocker |
|---|---|
| Adobe Acrobat Reader | Adobe enterprise distribution (ArmManifest feed), exe `/sAll /rs`, signer "Adobe Inc."; large; both platforms |
| Microsoft Teams (new) | MSIX via `teamsbootstrapper.exe -p`; needs an `msix` installer type; macOS pkg |
| Webex | MSI / pkg from Cisco's binaries host; version feed to confirm |
| Python 3.x | python.org signed installers (PSF); one entry per minor line (3.12, 3.13) |
| Wireshark | signed "Wireshark Foundation"; downloads come from mirrors → pin one official mirror host |
| WinSCP | signed (Martin Prikryl); download links are tokenized CDN pages → needs a stable URL first |
| Box Drive | MSI / pkg on e3.boxcdn.net; no public version feed found yet (redirect discovery?) |
| Notepad++ | verify current code-signing status (certificate changes in 2025) before adding |
| VLC | official links redirect to third-party mirrors → only with a pinned mirror list (or our own mirror) |
| 7-Zip | installers are **not Authenticode-signed** → only with per-version SHA-256 pinned in the signed catalog |
| Docker Desktop | signed (Docker Inc), licensing and admin rights; opt-in only |
| Postman, Dropbox, Spotify | per-user installers / consumer apps: out of scope unless a machine-wide installer exists |
| FileZilla | installer carries bundled offers: excluded |

Steps: (1) the maintainer's own Windows PC (below); (2) verify every endpoint live, set `verified`, re-pin;
(3) internal pilot ring (IT team) for two weeks with Patch now only; (4) Shield sign-off; (5) Bulk
patch for everyone; (6) patch policies (§8); (7) signed catalog refresh; (8) more apps.

## 13. Test plan for the maintainer's own Windows PC

Server: run with `MDM_APP_PATCHING=true` (and nothing else new; leave `MDM_APP_PATCHING_TOOLS`
off). Install the agent from this branch's kit (`Install-OrdinodeAgent.ps1 -ServerUrl …
-EnrollmentToken …`; use a token **for this device** so the agent is trusted, not a serial claim).
Opt the PC in: `PUT /api/v1/patching/settings {"opt_in_devices":["<device id>"]}` (everything else
at defaults; a preview before that shows `not_opted_in`). Then:

1. `GET /api/v1/patching/apps?latest=1` — every Windows entry shows a `latest_version` (no
   `latest_error`). Any error = an endpoint to fix before going further.
2. Install an **old** Firefox ESR or PuTTY 0.81 MSI machine-wide (PuTTY is small and has no
   running-app issues). Wait for an inventory upload (or run the "Ordinode Agent" task).
3. `POST /api/v1/patching/jobs/preview {"app_id":"putty","device_ids":["<device id>"]}` → would_create 1.
4. `POST /api/v1/patching/jobs` with the same body → within ~2 minutes the job goes queued → running
   (checking, downloading, verifying, installing) → succeeded with `installed_version` 0.82+.
   `C:\ProgramData\Ordinode\agent.log` shows "downloaded, SHA-256 …, signed by Simon Tatham".
5. Firefox with Firefox open, `mode: policy`: the prompt appears; click Later → job `deferred`,
   `deferrals: 1`; set `not_before` aside by cancelling and creating with `mode: now` → prompt with
   "In 5 minutes"; click Update now → Firefox closes (asks to save if needed) → installs.
6. Negative checks: a job for an app that is not installed → `failed not_installed`; Chrome installed
   per-user only → `per_user_install`; cancel a queued job → never runs.
7. Check `Get-ScheduledTask 'Ordinode Agent'` shows a 2-hour execution limit, and no
   `Ordinode Patch Prompt *` task is left behind.

What could go wrong first: vendor endpoint shapes (all `verified: ""`), the signer simple names
(e.g. Mozilla's MSI signer), `Get-AuthenticodeSignature` on MSI files, the popup task when the PC is
locked, and the HttpWebRequest download behind a corporate proxy (it uses the system proxy).

## 14. Open questions

* Should Patch now also be allowed for API tokens (automation)? Today admin users / bootstrap only.
* Notify the user after a silent update ("Chrome was updated; restart it to finish")?
* Keep jobs forever or prune after 90 days (evidence reports could include them)?
* Should a policy-mode job install without asking inside a maintenance window even if the app runs?
