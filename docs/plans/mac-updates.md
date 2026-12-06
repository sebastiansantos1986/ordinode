# Plan: macOS updates that close vulnerabilities (Ordinode-managed and Jamf-managed Macs)

Author: Atlas (lead backend) · For: Sebastian (owner), Max (manager) · Status: **plan only, later phase** · Date: 2026-12-05

> Scope rule from the owner: *"For now we are only working on a platform that can find
> vulnerabilities and works in both worlds (Ordinode-managed devices and alongside
> Jamf/Intune/CrowdStrike), and more coming."* This plan therefore starts with a
> read-only phase that only **finds and explains** missing macOS updates. Anything that
> installs updates comes later and only after the decisions at the end are made.

---

## One-page summary (plain words)

**The problem.** Most of the security holes (CVEs) Ordinode finds on a Mac are fixed by
one thing: updating macOS. Ordinode already knows, for every Mac it sees (through its own
MDM, the Ordinode Agent, Jamf, Intune or CrowdStrike), which macOS version it runs and
which CVEs Apple fixed in newer versions. What it does not yet do is (1) show this as a
clear "this Mac needs macOS X, which closes N holes" list, or (2) help get the update
installed.

**What we propose, in order.**

1. **Phase 0 – Show it (read-only, now-compatible).** A "macOS updates" view and dashboard
   tile: per Mac, current version, the version that fixes it, how many CVEs (and how many
   actively exploited) that update closes, and whether the Mac can run a supported macOS at
   all. Works for every Mac, whoever manages it. For Jamf Macs: a link to the Mac in Jamf
   and a CSV of serial numbers so the Jamf admin can use Jamf's own update feature. Nothing
   is installed. This directly serves the vulnerability focus.
2. **Path A – Macs managed by Ordinode's own MDM (no passwords).** Apple's built-in way:
   the Mac hands Ordinode a "bootstrap token" (a sealed key that lets the Mac authorize its
   own updates), and Ordinode tells the Mac "be on macOS X by date Y" using Apple's modern
   declarative management. The Mac reports progress; when it reaches the fixed version,
   its CVEs close automatically in Ordinode.
3. **Path B – Macs managed by Jamf (both worlds).** Ordinode cannot be the MDM on those Macs,
   so: (a) read-only guidance first (Phase 0); (b) later, Sebastian's own tool **PUSH**
   (rebranded "Ordinode Updater"), driven by the Ordinode Agent, shows reminders and runs
   the update, authorized by the user's password or – only where it is safe and allowed –
   the Jamf-managed admin (LAPS) account; (c) optionally, Ordinode asks Jamf to do the
   update itself. (b-with-LAPS) and (c) need **permission from Sebastian's employer**,
   because they read secrets from, or write to, the employer's Jamf.

**What PUSH is today.** A capable Mac update helper (reminders, deadlines, Self Service
upgrades, password handling, installer safety checks), about 33,000 lines of Swift and
shell, MIT-licensed, by Sebastian. It is a **pilot**: its own README says the full
download → prepare → restart journey has not yet been validated on a test Mac, and its
packages are not yet signed for production.

**What we will not do now.** No installs of anything until Phase 0 ships and the owner
decides. No wallpaper, Entra reminders, third-party app updating, or PUSH Admin app port.
No changes to anyone's Jamf without written employer permission.

**Effort (rough).** Phase 0: S–M. Path A: L in total (bootstrap token M, declarative
management L). Path B with PUSH: L, mostly testing on real Macs. Jamf write: M, gated.

**Decisions we need from Sebastian** are at the end (8 short items).

---

## 1. Current state

### 1.1 Ordinode's own Apple MDM (macOS), as on `main` (fcdf60f)

| Topic | Today | Where |
|---|---|---|
| Enrollment type | Profile-based enrollment from a token link (`/…/enroll?token=…`), signed `.mobileconfig` with SCEP identity, `SignMessage=true`, `AccessRights 8191`. **No Automated Device Enrollment (ADE/Apple Business Manager).** | `internal/apple/mdmserver/enroll.go`, `internal/apple/enrollprofile` |
| Supervision | Not possible with profile enrollment on current macOS (supervision needs ADE). `IsSupervised` is queried and reported, it will normally be `false`. | `internal/apple/commands/commands.go` (`DefaultDeviceInformationQueries`) |
| ServerCapabilities | **Empty** (omitted from the MDM payload). Apple requires `com.apple.mdm.bootstraptoken` here before a Mac escrows its bootstrap token. | `enrollprofile.go` (`ServerCapabilities []string`, "none for MVP") |
| `SetBootstrapToken` check-in | Recognised, answers 200, **token discarded** ("not stored in MVP"). | `internal/apple/mdmserver/checkin.go` L183 |
| `GetBootstrapToken` check-in | Answers `<dict/>` (no token). | `checkin.go` L189 |
| Declarative Management (DDM) | `DeclarativeManagement` check-in answered **404**; no declarations, no status channel. | `checkin.go` L197 |
| OS update commands | **None**: no `AvailableOSUpdates`, `ScheduleOSUpdate`, `OSUpdateStatus`. Commands today: DeviceInformation, SecurityInfo, InstalledApplicationList, ProfileList, Install/RemoveProfile, DeviceLock, EraseDevice, RestartDevice, agent install. | `internal/apple/commands/platform.go` |
| User channel | Declined (`UserAuthenticate` → 410). Fine for this plan. | `checkin.go` |
| Secret storage | `core.SecretSealer` (AES-256-GCM, key IDs, rotation, AAD binding, `MDM_SECRETS_KEYS`) exists **only on branch `sprint2/pilot`** (remote lock #19, `internal/core/secrets.go`), **not on `main`**. Path A depends on it reaching `main`. | `git show sprint2/pilot:internal/core/secrets.go` |

Naming trap: Ordinode already uses the words "bootstrap token" for the **admin** bearer
secret `MDM_ADMIN_TOKEN` (`internal/api/api.go`, README). Apple's bootstrap token is a
different thing. In code and UI we will always say **"Apple bootstrap token"**
(`AppleBootstrapToken`) to avoid confusion in logs, audit and docs.

### 1.2 Vulnerability side (already strong – this plan builds on it)

- `internal/feeds`: Apple **SOFA** feed (every macOS release, the CVEs it fixes, which are
  actively exploited, latest per major), MSRC, CISA KEV. `OSVulnerabilities(macos, ver)`
  returns the OS CVEs a Mac is missing with fix text "Update to macOS x.y.z".
- `internal/posture`: per-device `OSStatus` (`current | update_available | older_release |
  below_minimum | unsupported | unknown`), risk score, and **Fix first** recommendations
  that already group OS CVEs into one card per macOS major (`recommend.go`, kind `os`).
- `PendingUpdates` from the Ordinode Agent (`softwareupdate --no-scan`, daily) is in the
  posture model and searchable (`updates:>0`) and usable in popup rules.
- Sources: Ordinode MDM, Ordinode Agent, Jamf (inventory), Intune, CrowdStrike (OS version
  as reported by each). Patch Tuesday page compares OS versions across sources.

### 1.3 Patching today (`internal/patching`, `web/static/patching.js`)

- App catalog (approved versions), findings, **simulation-only** remediation drafts,
  update plans with up to 6 rings and deadlines that **only track** progress from inventory,
  evidence exports, Patch Tuesday saved searches, end-user notifications (simulation).
- Real deployments exist only through **other** tools: Intune deploy (Windows) and **Jamf
  App Installers** (`internal/connectors/jamf/deploy.go`, behind `MDM_JAMF_DEPLOY=true`),
  plus Jamf compliance setup (scripts, extension attribute, policies, profiles).
- Design rule D5 (`docs/merge-patchops.md`): "Remediation stays simulation-only…
  nothing executes." `internal/patching/doc.go`: "Nothing in this package enqueues MDM
  commands or agent jobs." **Path A and B both change this rule; that is a decision for
  Sebastian** (see §7). If approved, the executor lives in a new package so `patching`
  stays a read-only planner.
- Update plans today require an *app* clause; there is no OS-version plan.

### 1.4 Ordinode Agent (macOS)

- `agents/macos/ordinode-agent.sh`: zsh, **read-only** ("It never changes settings"),
  hourly inventory, daily pending updates, popups every 2 min through **Ordinode Notifier**
  (formerly Regina Pro), mTLS identity, deployable by Jamf policy.
- The first agent *action* is the Windows remote lock on `sprint2/pilot` (#19), which went
  through five security reviews. Any Mac update action must follow the same pattern
  (explicit job, server-side secret sealing, owner decision, review).

### 1.5 PUSH (Sebastian's tool, read-only reference: `sebastiansantos1986/push` @ 9fac6b3)

Inventory (Client 1.16.7 / Admin 1.16.11, macOS 14+, Apple silicon and Intel; MIT,
"Copyright (c) 2026 Sebastian Santos"):

| Area | What it does | Files |
|---|---|---|
| Required update campaigns | Discover eligible target, hourly toasts, daily reminders, YAML deadlines (ISO 8601), meeting/session rules, enforcement | `AutoCheckCommand.swift`, `CLIConfig.swift`, `NotificationManager.swift` |
| Install engine | Same-major: `softwareupdate --install <label> --restart [--user X --stdinpass]`. Major: full installer (Mist → `softwareupdate --fetch-full-installer` fallback) then `startosinstall [--user X --stdinpass]`. Disk-space preflight, progress, post-reboot verification, recovery state | `InstallCommand.swift`, `InstallRecovery.swift`, `BackgroundPreparation.swift`, `PreflightChecks.swift` |
| Installer safety | Version, protected paths (root-owned chain), Apple code-signature and image checks; narrow handling of one Apple resource-rule error | `InstallSafety.swift`, `Shared/SecureSupport.swift` |
| Authorization | Order: (MDM bootstrap token – disabled path) → Jamf LAPS → System Keychain → **plain-text config password** → "IT needed". Or user mode: reuse password saved in the user's login Keychain (validated), else prompt in the user's session through a helper; password to installer via **stdin**; checks Secure Token (`sysadminctl -secureTokenStatus`). Intel: no credentials requested. | `CLIHelpers.swift` (`selectAuthMethod`), `InstallCommand.swift` (`resolveInstallCredentials`), `UserPasswordKeychain.swift`, `JamfLAPSClient.swift` |
| Jamf LAPS | **On each Mac**: OAuth client credentials (secret in System Keychain or YAML) → `/api/v1/computers-inventory` → `GET /api/v2/local-admin-password/{mgmtId}/account/{user}/password` | `JamfLAPSClient.swift` |
| Jamf managed updates | Calls Jamf `POST /api/v1/managed-software-updates/plans` (fallback legacy `macos-managed-software-updates/send-updates`) from the Mac | `MDMCommand.swift` |
| Self Service | Optional upgrade offers, prerequisite repair policy, publish to Jamf (left disabled, read back) | `PUSH-Admin/`, `docs/SELF-SERVICE.md` |
| Popups / notices | Markdown notices, icons, banners, toasts (`push-ui`) | `PopupCommand.swift`, `push-ui/` |
| Other | Approved app updates via Installomator, Entra registration reminders, restart reminders, compliance wallpaper, hardware readiness (Apple `gdmf.apple.com/v2/pmv`), self-update from GitHub | `AppUpdates.swift`, `EntraNudge.swift`, `UptimeCheck.swift`, `Wallpaper*.swift`, `Shared/AppleHardware*.swift`, `SelfUpdateCommand.swift` |
| Admin app | SwiftUI workflow builder, simulation, Jamf publishing (~13k lines) | `PUSH-Admin/` |
| Third party | Mist CLI 2.3 (Nindi Gill, MIT), pkg pinned by SHA-256 and Team ID `7K3HVCLV7Z` | `PUSH-Admin/Resources/Mist-CLI-*` |

Maturity: 562 + 707 safe unit tests pass, builds for arm64/x86_64, **ad-hoc signed and
unsigned packages**, and per `README.md` / `docs/VERIFICATION-1.16.7.md`: *"The complete
upgrade/preparation/restart journey with the latest nested-resource fix remains pending on
the test Mac."* ROADMAP lists Developer ID signing/notarization, all hardware/generation
combinations and failure recovery as not done. Treat it as a **promising pilot**, not a
fleet tool.

### 1.6 Overlaps between PUSH and Ordinode

| PUSH feature | Ordinode today | Proposal |
|---|---|---|
| Popups / toasts / reminders | Popup rules + Ordinode Notifier (alerts and corner toasts, icons, branding, button answers reported) | **One channel: Ordinode popups/Notifier.** PUSH reminder wording/cadence becomes popup rules driven by the OS update plan. PUSH `push-ui` used only for the install progress / restart screens. |
| Restart reminders | Popup rule "not restarted for N days" | Keep Ordinode's. Do not port. |
| App updates (Installomator) | App update plans + Jamf App Installers / Intune deploy | Not now. Out of scope (OS focus). |
| Compliance wallpaper | none | Not now. |
| Entra registration reminder | Popups can do announcements | Not now (popups cover it). |
| Hardware readiness | OS status `unsupported` from SOFA | **Port the idea in Phase 0** (server side, Go): "this Mac cannot run any macOS that still gets security fixes" = unpatchable → replace. Prefer SOFA's supported-model data (already downloaded); Apple `gdmf.apple.com/v2/pmv` as a second source. |
| Pending update discovery | Agent `PendingUpdates` | Keep agent's; PUSH not needed for discovery. |
| Jamf managed-update API call | none | Server-side only, Path B(c), gated. |

---

## 2. Path A – Ordinode-managed Macs (no passwords)

Goal: a Mac enrolled in Ordinode's MDM updates itself to a target macOS by a deadline,
authorized by its escrowed Apple bootstrap token; no admin or user password is ever
handled by Ordinode.

References (Apple):
- Apple Platform Deployment: *"Use secure token, bootstrap token, and volume ownership in
  deployments"* (support.apple.com/guide/deployment, article dep24dbdcf9e).
- Apple Platform Deployment: *"Install and enforce software updates for Apple devices"* and
  *"Manage software updates for Apple devices"*.
- Apple Developer, Device Management: *"Set Bootstrap Token"*, *"Get Bootstrap Token"*
  (check-in), *"MDM"* payload (`ServerCapabilities`), *"Security Info"* command,
  *"Declarative Management"* check-in and command, *"SoftwareUpdateEnforcementSpecific"*,
  status items *softwareupdate.\**, *"Schedule OS Update"*, *"Available OS Updates"*,
  *"OS Update Status"*. Machine-readable schema: github.com/apple/device-management.
- WWDC25 *"What's new in Apple device management and identity"*: Apple deprecated the
  MDM software-update commands and restrictions in favour of declarative software update
  management. **Consequence: ScheduleOSUpdate is a short-lived fallback only.**

### A1. Apple bootstrap token escrow (M)

1. **Advertise support:** add `com.apple.mdm.bootstraptoken` to `ServerCapabilities` in
   the enrollment profile – **only when a `SecretSealer` is configured**. No sealer → don't
   advertise, and never store a token in the clear. Existing enrollments probably need a
   re-enrollment (or a fresh profile) before they escrow; verify on a test Mac.
2. **SetBootstrapToken:** after `identifyCheckin`, read `BootstrapToken` (data). Seal with
   `SecretSealer.Seal(token, aad)` where `aad = "apple-bootstrap-token|" + deviceID + "|" +
   UDID`. Upsert one row per device (`apple_bootstrap_tokens(device_id PK, sealed jsonb,
   key_id, escrowed_at, updated_at, last_released_at)`). Empty token = device cleared it →
   delete row. Audit `device.bootstrap_token_escrowed` (no token content, no length).
3. **GetBootstrapToken:** only for the identified device's own row; `Open` with the same
   AAD; reply `<dict><key>BootstrapToken</key><data>…</data></dict>`; re-seal if `Open`
   reports an old key. Audit `device.bootstrap_token_released`. Unknown/absent → current
   `<dict/>` behaviour. Store/sealer failure → 500 (never 401, devices unenroll on 401).
4. **Lifecycle:** delete on `CheckOut`, device delete and unenroll. Never in API JSON,
   CSV, logs, metrics, error messages or support bundles.
5. **Visibility:** add `BootstrapTokenAllowedForAuthentication` and
   `BootstrapTokenRequiredOnDevice` from the SecurityInfo response (macOS 11+) to inventory,
   plus a server-side flag "escrowed: yes/no, since". Show it on the Mac's page and as a
   searchable field (`bootstrap:no`), because without it Path A cannot update an Apple
   silicon Mac silently.
6. On the device, admins can check with `profiles status -type bootstraptoken`; if a Mac
   never escrowed (no secure-token user logged in since enrollment), a secure-token admin
   can run `sudo profiles install -type bootstraptoken`. Document this in the KB.

**Dependency:** `core.SecretSealer` must be on `main` (today only on `sprint2/pilot`).
Either merge #19 first or cherry-pick `internal/core/secrets.go` + tests as its own small
PR. Requires `MDM_SECRETS_KEYS` in every deployment that wants Path A.

### A2. Declarative Device Management foundation (L)

Ordinode has no DDM today. Minimum viable DDM, read-only first:

- **Enable:** send MDM command `DeclarativeManagement` (optionally with `Data` = sync
  tokens) to macOS 13+ devices.
- **Check-in `MessageType=DeclarativeManagement`** with `Endpoint`:
  - `tokens` → `{"SyncTokens":{"DeclarationsToken":"…","Timestamp":"…"}}` per device;
  - `declaration-items` → manifest of activations/configurations/assets/management with
    `Identifier` + `ServerToken`;
  - `declaration/<type>/<identifier>` → the declaration JSON;
  - `status` → device status report (`Data`, JSON) → parse and store.
- **Status subscriptions** (`com.apple.management.status-subscriptions`, or a
  configuration of that kind depending on schema version): `device.operating-system.version`,
  `device.operating-system.build-version`, `softwareupdate.install-state`,
  `softwareupdate.pending-version`, `softwareupdate.install-reason`,
  `softwareupdate.failure-reason`.
- New package `internal/apple/ddm` (declaration model, manifest, sync token per device,
  status parser), store tables `ddm_declarations`, `ddm_device_sync`, `ddm_status`.
  Declarations are generated server-side from Ordinode objects, never free-form JSON
  from the browser.

Read-only value even before enforcement: live "update pending / downloading / failed (why)"
per Mac, and the OS version reported immediately after an update instead of at the next
inventory poll.

### A3. Software update enforcement via DDM (M, after A1+A2; macOS 14+)

- Declaration `com.apple.configuration.softwareupdate.enforcement.specific` with
  `TargetOSVersion` (e.g. `15.7.2`), optional `TargetBuildVersion`, `TargetLocalDateTime`
  (deadline, device local time) and `DetailsURL` (Ordinode KB page or the org's page),
  activated by `com.apple.activation.simple` for the devices in a ring.
- The Mac downloads, notifies the user with increasing urgency, and installs at the
  deadline; on Apple silicon it uses the escrowed bootstrap token to authorize. No password.
- Verify against Apple's schema whether the target Mac must be supervised for any key we
  use; profile-enrolled Ordinode Macs are not supervised.
- Later (not first): `com.apple.configuration.softwareupdate.settings` (deferrals,
  notifications, automatic download) on macOS versions that support it.
- **Driving it:** a new *OS update plan* type (target macOS version, rings, ring deadlines)
  re-using the update-plan UI and ring logic. Ring deadline → `TargetLocalDateTime`.
  Default target = latest release of the Mac's **current major** (closes all its OS CVEs
  per SOFA without a major upgrade). Major upgrades only as an explicit choice, or
  suggested when the major is out of support.

### A4. Fallback for macOS 13 and older: ScheduleOSUpdate (S–M)

- `AvailableOSUpdates` → product keys/versions; `ScheduleOSUpdate` with
  `InstallAction` (`DownloadOnly` / `InstallASAP` / `InstallForceRestart` per Apple docs),
  `ProductKey` or `ProductVersion`; poll `OSUpdateStatus`.
- Apple silicon still needs the bootstrap token; check the per-command supervision/ADE
  requirements in Apple's docs before relying on it for profile-enrolled Macs.
- Deprecated by Apple → keep minimal; no new UX built only for it.

### A5. How results flow into vulnerabilities and dashboards

```
DDM status / DeviceInformation  ──► inventory OS version (Ordinode MDM source)
                                     │
                                     ▼
posture engine: OSVulnerabilities(macos, newVersion) via SOFA ──► OS CVEs for that Mac drop
                                     │
           ┌─────────────────────────┼───────────────────────────┐
           ▼                         ▼                           ▼
Fix first card shrinks     OS update plan: device "updated"   Dashboards: OS-current %,
(fewer Macs need it)       (existing rule: version >= target)  open OS CVEs, KEV on Macs
```

- No special "close CVE" code: CVEs close because the reported version is now fixed – the
  same rule for MDM, agent, Jamf, Intune or CrowdStrike sources.
- Add plan evidence: "CVEs closed by this plan" = OS CVEs open at plan start minus open now,
  per device (computed from posture snapshots).
- DDM `softwareupdate.failure-reason` becomes a device issue ("Update to 15.7.2 failed:
  not enough space") and an optional popup rule.

---

## 3. Path B – Jamf-managed Macs (both worlds)

A Mac can only have one MDM. On Jamf Macs, Ordinode is a second opinion (Jamf inventory,
Ordinode Agent, CrowdStrike). Options, in order of preference and risk:

### B(a) Read-only guidance (part of Phase 0, S)

- Same "macOS updates" view as everywhere, with source **Jamf**: current version (Jamf and,
  if present, agent/CrowdStrike – the Patch Tuesday page already compares them), target,
  CVEs closed, exploited count, days since the fixing release.
- **Deep links** to the Mac in Jamf (`<jamf>/computers.html?id=<id>&o=r`; the Jamf ID is
  already stored as the record's `SourceID` by `connectors/jamf/jamf.go`) and to Jamf's *Managed Software Updates* page.
- **CSV export** of serial numbers per target version (CSV neutralisation already in
  `patching/evidence.go`), so a Jamf admin can build a static group / update plan in Jamf.
- Read-only check (optional, needs only read privilege): list Jamf's existing managed
  software update plans (`GET /api/v1/managed-software-updates/plans`) to show "Jamf already
  has a plan for this Mac" and avoid double-driving.

### B(b) PUSH ("Ordinode Updater") driven by Ordinode through the Ordinode Agent (L)

Shape:

1. **Install:** the signed, notarized *Ordinode Updater* package (PUSH client, rebranded,
   reduced) is deployed by a **Jamf policy** (the Jamf admin's normal way) or by the
   Ordinode Agent as an explicit, audited job: download from the Ordinode server, check
   SHA-256 and `pkgutil --check-signature` Team ID, `installer -pkg`. No GitHub
   self-update.
2. **Configure:** Ordinode renders the campaign (target version, deadline, reminder rules,
   wording, auth mode) from an OS update plan ring; the agent writes it root-owned
   (`0644`, root-owned parent chain) into the Updater's managed config. **The config never
   contains a secret.** PUSH's `auth.localPassword` and `jamf.laps.clientSecret` fields
   are removed from the Ordinode edition.
3. **Status back:** agent reads the Updater's state (campaign state, last error, staged /
   restarted / verified) and posts it on a new mTLS endpoint (e.g.
   `POST /agent/v1/os-update/status`). Inventory still decides "updated", so CVEs close
   exactly as in A5.
4. **Reminders:** through Ordinode popups / Notifier (one channel), with the Updater's own
   UI only for progress and the restart notice.

Authorization (Apple silicon; Intel needs no credentials for these tools when run as root):

- **Jamf LAPS account – only if it is a volume owner on that Mac.** The agent reports, per
  local account, Secure Token and Volume Owner status:
  - `diskutil apfs listUsers /` (a.k.a. `listCryptoUsers`): parse each entry's **"Volume
    Owner: Yes/No"** line and match the account's `GeneratedUID` (`dscl . -read
    /Users/<name> GeneratedUID`);
  - `fdesetup list` (FileVault-enabled users) and `sysadminctl -secureTokenStatus <name>`
    as corroboration.
  - Note: PUSH's current `userIsVolumeOwner` only checks that the GUID **appears** in
    `listcryptousers` output, not the owner flag – to be tightened.
  If and only if the LAPS account is a volume owner, the **Ordinode server** (not the Mac)
  fetches the password just in time from Jamf, hands it to that Mac's agent for that one job
  (see §4), and has Jamf rotate it afterwards.
- **Otherwise, the user's password via PUSH's existing flow:** reuse the item the user saved
  in their login Keychain (validated, deleted if wrong), else prompt in the user's session
  through the helper; password to `softwareupdate`/`startosinstall` on stdin; Secure Token
  checked first. If the user is not a volume owner either, the Mac is reported as "needs IT"
  – never escalated.
- Jamf-side privilege for LAPS: "View Local Admin Password" (and its audit) on a dedicated
  API client used only by the Ordinode server. **This reads a secret from the employer's
  Jamf → needs the employer's permission.**

Coexistence: before starting, check Jamf has no managed update plan for the Mac (B(a)
read) and the Mac has no other installer running (PUSH already checks the latter).

### B(c) Optional: Ordinode writes to Jamf (M) – **needs Sebastian's employer's permission**

- Use Jamf's own managed software updates: create/refresh a static group of the ring's
  Macs (same idempotent pattern as `connectors/jamf/deploy.go`), then
  `POST /api/v1/managed-software-updates/plans` (target version, deadline) for it; read
  status back. Jamf uses its own escrowed bootstrap token and DDM → **no passwords at all**.
  Technically the cleanest option for Jamf Macs.
- Behind `MDM_JAMF_DEPLOY=true` like today's App Installers writes, with an extra explicit
  per-plan confirmation. Requires Jamf privileges for managed software updates and groups.
- Must not be enabled against Sebastian's employer's Jamf without written permission.
  Until then: B(a) and B(b) user-password mode only.

Intune-managed Macs: Phase 0 read-only only. Writing Intune macOS update policies is
"not now". CrowdStrike: read-only source of OS version.

---

## 4. Security (Shield's view)

### 4.1 Apple bootstrap token
- Sealed at rest with `SecretSealer` (AES-256-GCM), AAD bound to device ID + UDID; keys
  from `MDM_SECRETS_KEYS`, never in the database; key rotation via re-seal on read and a
  re-seal job. DB backups contain only ciphertext.
- Released **only** to the same device identity over the signed check-in
  (`Mdm-Signature` + CA verify + `Identify`). No admin API, no UI, no export, ever.
- Never logged (no value, no length, no hash). Audit escrow/release/delete events only.
- Not advertised (`ServerCapabilities`) unless a sealer is configured.
- Deleted on CheckOut / unenroll / device delete. Rate-limit releases per device and alert
  on unusual release counts.
- Tests: AAD mismatch fails, wrong key fails, no plaintext in store/logs (log capture test).

### 4.2 Jamf LAPS credentials (Path B(b), only if approved)
- **Never put a Jamf API secret with LAPS rights on Macs** (PUSH today stores one on every
  Mac: one compromised Mac could read every Mac's admin password). Ordinode server holds a
  dedicated, least-privilege Jamf API client, separate from today's inventory client
  (`MDM_JAMF_CLIENT_ID/SECRET`, server config); its secret lives in server config or is
  sealed with `SecretSealer` if stored in the database.
- Just in time: fetch only when a specific job for a specific Mac starts, only if that
  Mac's LAPS account is a volume owner, keep in memory only, deliver once over the agent's
  mTLS channel in the job response, never persisted (server or Mac disk), zeroed after use
  where the language allows.
- On the Mac: password goes to the installer via **stdin** only (never argv, env or files),
  installer output never logged (PUSH already does this).
- **Rotate after use**: rely on Jamf's "rotation after viewing" and also request explicit
  rotation after the job ends (success or failure); record rotation in audit.
- Never logged, never in audit details, never in error messages; audit "laps.viewed for
  device X by job Y".
- Kill switch: server setting to disable LAPS mode instantly.

### 4.3 User password (PUSH flow)
- Keep: prompt in the user's own session through a separate helper; stdin to
  `softwareupdate --stdinpass` / `startosinstall --stdinpass`; size and newline checks;
  local validation before use; delete saved item when wrong.
- Review: the login-Keychain item ACL must be restricted to the signed Updater helper's
  code requirement (Team ID), not "any app"; consent text must be explicit; offer "don't
  save". The password never leaves the Mac and never reaches Ordinode.

### 4.4 PUSH code findings to fix before any pilot (Ordinode edition)
1. `SelfUpdateCommand.swift`: downloads from GitHub with no hash/signature check, writes to
   a fixed `/tmp` path and runs it as root → **remove**; updates only via signed pkg from
   Ordinode/Jamf.
2. `selectAuthMethod` `.config` path (plain-text password in YAML) and System Keychain
   shared admin password → **remove**.
3. `PlatformInfo.swift` builds shell strings with usernames (`dscl … \"\(username)\"`,
   `diskutil …`) → use argv (`runDirect`) everywhere.
4. Volume-owner check (see §3 B(b)) → parse the owner flag.
5. On-device Jamf calls (`JamfLAPSClient`, `MDMCommand` with Jamf credentials on the
   Mac) → removed from the client; server-side only.

### 4.5 Signing, notarization, platform
- Developer ID Application (binaries, helper) + Developer ID Installer (pkg), hardened
  runtime, **notarized and stapled**; Team ID pinned in the agent's install check.
- `com.apple.servicemanagement` (managed login items / background tasks) profile so the
  user can't disable the Updater's daemon (macOS 13+); deliver via Jamf (Path B) or
  Ordinode MDM (Path A doesn't need the Updater).
- Mist pkg: pinned SHA-256 + Team ID `7K3HVCLV7Z`; Apple installer verified (PUSH's
  `InstallSafety`) before `startosinstall`.

### 4.6 Must be reviewed before any pilot (gate)
- [ ] Owner decision recorded on dropping "simulation only" for OS updates (§7).
- [ ] Shield review of A1 (escrow/release code, logging, store schema).
- [ ] Shield review of the agent job protocol for B(b) (same depth as remote lock #19).
- [ ] PUSH findings 4.4 fixed; signed + notarized builds; Keychain ACL verified.
- [ ] Full update journey validated on test Macs (§6), including failure and power loss.
- [ ] Written employer permission before any LAPS read or Jamf write on the employer's Jamf.
- [ ] Rollback: how to stop a campaign (remove declaration / disable plan / Updater pause).

---

## 5. Branding and IP

- **PUSH → "Ordinode Updater"** (name to confirm). Rename bundle IDs (`com.push.*` →
  `com.ordinode.updater.*`), paths (`/Library/Management/PUSH` → e.g.
  `/Library/Management/Ordinode/Updater`), UI strings, icons. Migration like Regina Pro →
  Ordinode Notifier: read old Keychain service names (`com.push.userpassword`) once and
  move them, accept old paths for one release.
- **Keep Sebastian's copyright**: PUSH's `LICENSE` ("Copyright (c) 2026 Sebastian Santos",
  MIT) ships unchanged inside the Updater package and in the repo where the code lands;
  file headers and the attribution ID stay (PUSH has `verify-push-attribution.sh`;
  keep it passing). Ordinode's notifications docs already keep the PUSH MIT attribution
  (`docs/merge-patchops.md`).
- Confirm PUSH is entirely Sebastian's IP (not his employer's) before shipping it in
  Ordinode – a one-line confirmation from Sebastian is enough for us.
- **Mist CLI** (Nindi Gill, MIT, v2.3) is the single third-party component of the Updater:
  ship its license and provenance file; client side only (the Go server's only dependency
  stays pgx). Use it **only for major upgrades** (full installer). Same-major security
  updates use Apple's `softwareupdate --install <label>` – no Mist needed.
  Alternatives to Mist: `softwareupdate --fetch-full-installer --full-installer-version X`
  (Apple tool; already PUSH's fallback; can be blocked by deferral settings), or reading
  Apple's software update catalog directly and verifying `InstallAssistant.pkg`'s Apple
  signature (what Mist does internally; more code for us). Recommendation: keep Mist pinned
  for majors, revisit if it becomes a maintenance burden.

---

## 6. Phases

| Phase | What | Effort | Depends on | Tests |
|---|---|---|---|---|
| **0 – Find (read-only)** | "macOS updates" view under Patching + dashboard tile: per Mac (all sources) current version, target (latest of same major; latest major), OS CVEs closed, exploited/KEV count, days since fixing release, "unpatchable – hardware can't run a supported macOS" (SOFA model data, gdmf as second source), agent pending updates, source/manager (Ordinode MDM / Jamf / Intune / agent only). Jamf deep links + CSV of serials per target. OS update plans **tracking only** (extend update plans with an OS target; still simulation). Optional Jamf read of existing managed-update plans. | S–M | none (uses feeds, posture, Fix first) | Go unit tests (target selection per major, CVE counts vs SOFA testdata, unsupported hardware, CSV neutralisation), UI test on fixture fleet with Jamf + Intune + agent Macs |
| 1 – Apple bootstrap token | A1: capability, sealed escrow/release, SecurityInfo fields, "escrowed" in posture | M | `SecretSealer` on `main` | check-in tests (set/get/clear, AAD mismatch, no sealer = not advertised, 500 not 401), log-capture test; real Mac: enroll Mac mini, confirm `profiles status -type bootstraptoken` says escrowed |
| 2 – DDM read-only | A2: enable DDM, tokens/items/declarations/status, status subscriptions; live update status in UI | L | 1 not required, but planned together | golden JSON tests per endpoint, sync-token change tests, status parser fuzz; real Macs on macOS 14, 15, 26 |
| 3 – Path A enforce | A3 DDM enforcement from OS update plans (owner decision required); A4 ScheduleOSUpdate fallback for ≤13 | M (+S–M) | 1, 2, decision §7.1 | e2e with fake device; real Mac minis: same-major update with deadline, user deferral, failure (low disk), restart; Intel + Apple silicon |
| 4 – Path B(b) pilot | Ordinode Updater (PUSH reduced, rebranded, fixes 4.4, signed/notarized), agent job + status endpoint, user-password mode first; LAPS mode only after employer approval + Shield review | L | Phase 0, agent job framework (from #19 pattern), Apple Developer ID | PUSH safe suites + new ones; Sebastian's Mac minis enrolled in a **test** Jamf (not employer prod): same-major update, major upgrade via Mist, wrong password, no volume owner, cancel, power loss mid-prepare, post-reboot verification |
| 5 – Path B(c) (optional) | Jamf managed software update plans from Ordinode rings | M | employer permission; Phase 0 | fake Jamf server tests (idempotent, read-back), then test Jamf instance only |

Test environment: Sebastian's Mac minis (at least one Apple silicon, one Intel if
available), macOS 14/15/26 (and 13 for the fallback); a throwaway Jamf Pro test instance;
a test Ordinode server with `MDM_SECRETS_KEYS` set. macOS VMs are useful for DDM protocol
work but don't prove real update/restart behaviour – final validation on physical Macs.

**Not now (explicit):** wallpaper; Entra reminders; Installomator app updates; JamfCheckIn;
porting PUSH Admin (SwiftUI) – Ordinode's web console is the admin UI; PUSH self-update;
beta OS enrollment; Intune write; Windows update execution (separate plan); ADE / Apple
Business Manager enrollment (would give supervision – separate plan if wanted); major
upgrades as a default; any install on the employer's fleet before the §4.6 gate.

---

## 7. Open decisions for Sebastian

1. **Execution at all:** OK to lift "simulation only" for macOS updates (Path A via MDM;
   Path B via agent) after Phase 0 ships? Or stay read-only for now?
2. **Employer permission:** will you ask your employer for (a) Ordinode reading Jamf LAPS
   passwords and (b) Ordinode writing Jamf update plans/groups? Without it: read-only +
   user-password mode only.
3. **SecretSealer:** merge the remote-lock work (#19) to `main` first, or cherry-pick just
   `SecretSealer` so Phase 1 can start independently?
4. **Name and home:** "Ordinode Updater" OK? Does PUSH keep living as your separate public
   MIT project, with Ordinode taking a reduced copy?
5. **IP confirmation:** PUSH is entirely your own work and IP (not your employer's)?
6. **Defaults:** same-major security updates by default, major upgrades only when chosen
   or when the major is out of support?
7. **Signing:** whose Apple Developer ID (personal or a company account) signs and
   notarizes the Updater?
8. **Test kit:** which Mac minis / macOS versions, and can we get a test Jamf instance
   separate from your employer's?
