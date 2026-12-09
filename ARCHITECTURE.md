# MDM server — architecture and module contracts

Single Go binary (`cmd/ordinode`, module `mdm`, Go 1.24, **standard library
only**) that manages macOS devices over the Apple MDM protocol and Windows
devices over MS-MDE2 + OMA-DM. A platform-neutral core (devices, enrollment
tokens, command queue, profiles, assignments, inventory, audit) sits behind
protocol front-ends and an admin REST API with an embedded UI.

Since the PatchOps merge the same binary also runs the **Ordinode Agent**
API (`/agent/v1/*`), **fleet posture** across MDM, the agent and read-only
Intune / Jamf / CrowdStrike sources plus public CVE feeds, and **patch
management** (catalog, findings, simulation-only remediation drafts, update
plans, end-user notifications, evidence reports). See "Merged product"
below and [docs/merge-patchops.md](docs/merge-patchops.md).

The Go stubs in the tree are the contract: exported names, signatures and
doc comments are authoritative. This document explains how they fit
together. Where this document and a doc comment disagree, the doc comment in
the code wins (and the implementer notes the discrepancy in `NOTES.md`).

---

## 1. Overview

```
             ┌──────────── admin ────────────┐
 browser ──► /ui/ (web)   /api/v1 (api) ──────┼──► core.Services ──► core.Store
                                              │        ▲   │           (memory | postgres)
 macOS ──► /mdm/apple/enroll  (mdmserver) ────┤        │   └─► core.Notifier ─► apns ─► APNs
       ──► /scep              (scep + pki) ───┤        │
       ──► /mdm/apple/checkin (mdmserver) ────┤        │  core.PlatformCommands
       ──► /mdm/apple/connect (mdmserver) ────┤        ├── apple/commands  (plist builders/parsers)
                                              │        └── windows/omadm   (CSP op builders/parsers)
 Windows ► /EnrollmentServer/*.svc (enroll) ──┤
         ► /ManagementServer/MDM.svc (omadm) ─┤
 Ordinode Agent ► /agent/v1/* (agentapi) ─────┘   core.Services.{Agents,Notifications,AgentDeploy,
                                                  Sources,Feeds,Posture,Patching} ──► core.FleetStore
 Intune / Jamf / CrowdStrike ◄── connectors (read-only)   SOFA / MSRC / KEV ◄── feeds
```

Key decisions

* **IDs**: all entity IDs are app-generated UUIDv4 strings (`core.NewID`),
  stored as `TEXT`. The Apple `CommandUUID` *is* `Command.ID`.
* **Device identity** = identity certificate issued by our CA (SCEP on macOS,
  WSTEP on Windows). Key: `core.CertFingerprint(cert.Raw)` (SHA-256 hex) stored
  as `Device.CertFingerprint`. Every device request: extract cert → `pki.CA.Verify`
  → `DeviceService.Identify(platform, fingerprint, identifier)`, which also
  checks the protocol-level identifier (Apple UDID/EnrollmentID, Windows
  SyncHdr Source LocURI) equals `Device.Identifier`.
* **Device.Identifier**: Apple UDID (EnrollmentID for User Enrollment); Windows
  MDM DeviceID (WSTEP AdditionalContext `DeviceID` == SyncML Source LocURI,
  compared case-insensitively). Unique per platform.
* **Enrollment tokens**: random secret shown once, stored as SHA-256 hash.
  macOS: secret = SCEP challenge inside the downloaded profile. Windows:
  secret = password typed by the user (OnPremise auth). A *use* is consumed
  when a device gets bound (Apple `Authenticate`, Windows WSTEP), not at SCEP
  time, so SCEP retries don't burn single-use tokens.
* **Device status** lifecycle: `pending` (Apple Authenticate done, waiting
  for TokenUpdate) → `enrolled` → `unenrolling` (admin unenroll sent
  `CommandUnenroll`, waiting for the device) → `unenrolled`. Device-reported
  unenrolls (Apple CheckOut, Windows alert 1226) go straight to
  `unenrolled`. Only `enrolled` devices accept new commands.
* **Commands** are built at enqueue time into a platform payload
  (`ApplePayload` plist or `WindowsOps`) by `core.PlatformCommands`, then
  queued. Lifecycle `queued → sent → acknowledged | error | notnow`, plus
  `canceled`. Deliverable = queued, sent, notnow; ordered by `Seq`.
  `DeviceLock` is macOS only: Windows does not support it in this version
  (core rejects it with ErrInvalid → 400).
* **NotNow (Apple)**: the connect handler calls `NextForDevice(skipNotNow =
  report.Status == "NotNow")`; NotNow'd commands are retried after the next
  `Idle` poll.
* **Push**: after enqueue the service calls `core.Notifier` (APNs for macOS,
  none for Windows — Windows polls on the DMClient schedule).
* **Leaf packages** `plist` and `cms` do not import `core`; their stubs return
  `errors.ErrUnsupported`, which equals `core.ErrNotImplemented`.
* **Behind a reverse proxy**: TLS may terminate at the proxy; the client cert
  then arrives in a header (`MDM_CLIENT_CERT_HEADER`, decoded by
  `internal/identity`). Header mode requires a shared proxy secret
  (`MDM_CLIENT_CERT_PROXY_SECRET`, sent in `X-MDM-Proxy-Secret` /
  `MDM_CLIENT_CERT_PROXY_SECRET_HEADER`) and optionally a source allowlist
  (`MDM_TRUSTED_PROXIES`); requests without the secret carry no
  certificate. The proxy must strip client-supplied copies of both headers.
* **Apple identity = `Mdm-Signature`**: every check-in/connect request must
  carry a valid detached CMS signature by the device identity (profile sets
  `SignMessage=true`); requests without it are rejected. mTLS-only identity
  is an explicit opt-in (`MDM_APPLE_ALLOW_MTLS_IDENTITY`, i.e.
  `mdmserver.Config.AllowMTLSIdentity`, off by default). Windows OMA-DM *requires* the client cert (mTLS at the proxy or
  at our server with `tls.RequestClientCert`).
* **Device takeover protection**: an enrollment presenting the identifier
  of a device that is pending/enrolled/unenrolling and still bound to a
  valid (unrevoked, unexpired) certificate is refused unless an admin
  approved it (`ReenrollApprover.AllowReenroll`, one-shot, `Deps.ReenrollWindow`
  default 24h; API `POST /api/v1/devices/{id}/allow-reenroll`).
* **Single replica**: OMA-DM session state and the Apple NotNow marker live
  in process memory, so this version must run as exactly one instance. (The
  sign-in rate limiter and the per-user lock that serializes lockout
  counting are in memory too; console sessions themselves are in the store.)
* **Admin credentials**: people sign in to the console with a username and
  password (`core.User`, roles `admin` / `viewer`) and get a session cookie
  (`core.Session`, only the SHA-256 of its token is stored); scripts use
  bearer API tokens; the bootstrap token (`MDM_ADMIN_TOKEN`) creates the
  first admin and can always manage API tokens and users. See §2.7.

### HTTP surface (constants in `internal/core/paths.go`)

| Path | Methods | Package |
|---|---|---|
| `/scep` | GET, POST | scep |
| `/mdm/apple/enroll?token=` | GET | apple/mdmserver |
| `/mdm/apple/checkin` | PUT, POST | apple/mdmserver |
| `/mdm/apple/connect` | PUT, POST | apple/mdmserver |
| `/EnrollmentServer/Discovery.svc` | GET, POST | windows/enroll |
| `/EnrollmentServer/Policy.svc` | POST | windows/enroll |
| `/EnrollmentServer/Enrollment.svc` | POST | windows/enroll |
| `/ManagementServer/MDM.svc` | POST | windows/omadm |
| `/agent/v1/…` (`core.PathAgent*`) | see `internal/core/paths.go` | agentapi |
| `/api/v1/…` | see `internal/api/doc.go` and `internal/api/fleet_routes.go` | api |
| `/ui/` | GET | web |
| `/healthz` | GET | cmd/ordinode |

Every HTTP package exposes `Register(mux *http.ServeMux)` that mounts its
handlers on these method-less patterns; handlers check methods themselves (405
otherwise).

### Import graph (allowed internal imports)

```
plist, cms, core, config         -> (stdlib only)
identity                         -> stdlib
pki                              -> core
scep                             -> core, pki, cms
apple/apns                       -> core
apple/enrollprofile              -> core, plist, cms
apple/commands                   -> core, plist, cms
apple/mdmserver                  -> core, plist, cms, pki, identity, apple/commands, apple/enrollprofile
windows/enroll                   -> core, pki
windows/omadm                    -> core, pki, identity
store/memory                     -> core
store/postgres                   -> core, migrations
api                              -> core
web                              -> core
cmd/ordinode                    -> everything
*_test.go anywhere               -> additionally testutil (and the package's own allowed imports)

# PatchOps merge (docs/merge-patchops.md)
feeds                            -> core
posture/query                    -> core
posture                          -> core, posture/query
posture/posturetest              -> core               (tests only)
patching                         -> core, posture/query
appcatalog                       -> core
apppatch                         -> core, appcatalog
connectors                       -> core
connectors/{intune,jamf,crowdstrike} -> core, connectors
agentinstall                     -> core, plist
agentapi                         -> core, pki, identity
apple/commands, windows/omadm    -> additionally agentinstall (agent install commands)
server                           -> additionally every package above
```

### Merged product (PatchOps → Ordinode)

The PatchOps merge is complete ([docs/merge-patchops.md](docs/merge-patchops.md)
has the decisions, the feature map and what is left for later). Contract
files: `internal/core/{types_agent,types_fleet,store_fleet,services_fleet,fleet_helpers}.go`,
`internal/api/fleet_routes.go`, `migrations/0004_patchops_merge.sql` and
`0005_agent_links_c_lower.sql`.

**Packages**

| Package | Role |
|---|---|
| `internal/agentapi` | `core.AgentService`, `NotificationService`, `AgentDeployer`, `EnrollmentHook`; the `/agent/v1/*` handler; agent tokens, CSR enrollment, renewal, heartbeat, inventory, serial-spoofing protection and link review (`LinkApprover`), MDM install tickets |
| `internal/agentinstall` | pure builders of the `InstallAgent` / `InstallAgentConfig` MDM payloads (macOS manifest + managed-preferences profile, Windows MSI `DownloadInstall`) |
| `internal/connectors` (+ `intune`, `jamf`, `crowdstrike`) | read-only `SourceConnector`s and `connectors.Service` (`core.SourceService`): scheduled sync, `source_records`/`source_states`, Intune group membership |
| `internal/feeds` | SOFA (Apple), MSRC CVRF, CISA KEV with conditional GET; state in `feed_states` |
| `internal/posture` (+ `query`, `posturetest`) | merge of MDM + agent + external records by serial (hostname fallback) into `FleetDevice`s, checks, risk score, software/OS rules, tracked KBs, dashboards, the Cyclops-style query language; `posture.Service` (`core.PostureService`) with a 5-minute cache and daily history |
| `internal/patching` | catalog, findings (`Assess`), simulation-only remediation drafts, update plans (rings, progress from inventory), evidence reports (JSON/CSV) |
| `internal/appcatalog` | catalog of third-party apps the agent can patch (embedded, SHA-256 pinned `catalog.json`): detection, vendor version discovery on allow-listed HTTPS hosts, download templates, expected signers, installer types; `Match` for inventory apps ([docs/plans/app-patching.md](docs/plans/app-patching.md)) |
| `internal/apppatch` | `core.AppPatchService` (only with `MDM_APP_PATCHING`): patch jobs per device + app (Patch now / Bulk patch), agent next-job / report, deferrals, expiry, gated Jamf / Intune delivery |
| `internal/server` | builds every service from config, mounts `/agent/v1/`, runs the source scheduler, the feeds refresher and posture invalidation (`OnSynced`), adapts `agentapi.LinkApprover` to `api.AgentLinkService` |
| `web/static/{fleet,patching,agents}.js` | the console screens of the merge (posture, explore, dashboards, rules, findings, catalog, plans, notifications, evidence, agents, link review, sources, agent settings) |

**One device record.** MDM devices and agents share `core.Device`. An agent
always reports to one Device: the device its token is bound to; else an
agent-only (`unmanaged`) device with the same serial and no active agent;
else a new agent-only device (identifier `agent:<SERIAL>`). An agent with an
unbound token that claims the serial of a managed device, or of an
agent-only device whose agent is still active, gets a separate placeholder
device (no serial, identifier `agent:<agent ID>`) and a **pending link**
(`Agent.PendingLink`). Its inventory never carries the claimed serial and
the posture merge ignores the serial, so its data cannot reach the real
device until an admin approves it (`POST /api/v1/agents/{id}/link`,
audited `agent.link_approved`) or rejects it (`DELETE
/api/v1/agents/{id}/pending-link`: agent revoked and deleted, placeholder
removed, `agent.link_rejected`). An MDM enrollment adopts an agent-only
device of the same serial in place only when every agent on it used a
token bound to it or an admin approved re-enrollment (`device.adopted`);
otherwise `device.adoption_refused`, and an admin can move the agent with
`POST agents/{id}/link {device_id}` (core `AgentLinker`, `agent.linked`).
Windows MDM enrollment carries no serial, so core merges when the first MDM
inventory reports it.

**Agent security model.**

* No shared secret. Enrollment needs a short-lived `AgentEnrollmentToken`
  (24 h default, 30 days max, optionally single-use and bound to one device;
  only its SHA-256 is stored) plus a PKCS#10 CSR (ECDSA P-256/P-384 or RSA ≥
  2048). The server chooses the subject (`ordinode-agent:<agent ID>`) and
  issues an `agent-identity` certificate (90 days, renewed through
  `/agent/v1/renew` when a third is left). The private key never leaves the
  agent (Windows machine store, non-exportable; macOS keychain).
* Every other `/agent/v1/*` call needs that certificate (mTLS, or the proxy
  header mode with the proxy secret, as for Windows OMA-DM). The handler
  checks `CA.Verify`, the `agent-identity` template, and the fingerprint
  and CN against an **active** agent. MDM identity certificates are refused
  on the agent API, agent certificates never identify an MDM device.
* Enrollment is rate limited (10/min per client IP and per token) and
  compensated: a failure after the token use was consumed deletes the agent
  and a device created for it, revokes the issued certificate and gives the
  token use back (as core's `WindowsEnroll`).
* `POST /api/v1/agent-tokens` returns the secret and ready-to-copy install
  commands that embed it. They are shown once (no-store response, never
  stored, logged or audited). MDM-driven installs carry an **install
  ticket** instead of a token; it can be redeemed only after the device
  acknowledged the install command, once (a replay burns it and revokes the
  agent).
* At most one active agent per device; a new one revokes the old
  (`agent.replaced`). Revocation revokes the certificate.
* Agents report data and fetch policy/notifications. Remediation drafts and
  notifications are **simulation only**. The one exception is app patching
  (`MDM_APP_PATCHING`, off by default; docs/plans/app-patching.md): an
  admin-created patch job makes the agent update an installed catalog app
  with the vendor's installer, downloaded only from hosts built into the
  agent and installed only after the agent verified the vendor signature
  (Authenticode signer / Developer ID Team ID + Gatekeeper). Jobs go only to
  `AgentActionable` devices whose agent is active and linked.

**Flows.**

```
Agent enroll:  agent ─POST /agent/v1/enroll {token, CSR, platform, serial}─► agentapi.Enroll
                 lookup token (or install ticket) → ConsumeAgentToken → resolve device (rules above)
                 → CA.IssueFromCSR → CreateAgent (PendingLink when claimed) → policy
                 ── any failure: rollback (delete agent/device, revoke cert, ReleaseAgentToken)
               ◄─ 201 {agent, device_id, certificate, ca_certificates, policy}; audit agent.enrolled
Inventory:     agent ─mTLS POST /agent/v1/inventory─► InventorySnapshot{Source:"Agent"} on the agent's device
Posture:       GET /api/v1/posture → posture.Service.Snapshot: MDMRecords + AgentRecords + source_records
                 → Merge (serial, hostname) → Compute (checks, rules, KBs, CVEs) → cache (5 min / Invalidate)
Sync:          connectors.Service (every posture_sync_minutes) → ReplaceSourceRecords → OnSynced → Invalidate
Patching:      findings = FleetDevice apps vs catalog; plans evaluate rings from inventory; evidence = plan
                 members + inventory history + notification counts (sent, delivered, acknowledged, actions)
MDM install:   POST devices/{id}/actions/install-agent → AgentDeployer → InstallAgentConfig + InstallAgent
                 commands (ticket inside) → device acknowledges → agent enrolls with the ticket
Link review:   GET agents/pending-links → POST agents/{id}/link | DELETE agents/{id}/pending-link
```

**Storage.** `core.FleetStore` (memory and PostgreSQL) holds agents (with
`PendingLink`), agent tokens, source records/states, feed states, catalog,
remediations, update plans, notifications and actions, settings (JSON) and
daily metric points. Migration 0005 also rebuilds the case-insensitive
unique indexes of 0002/0003/0004 on `lower(x COLLATE "C")`, so uniqueness
and lookups do not depend on the database locale (an ICU `tr-TR` database
lower-cases `I` to `ı`).

**Audit vocabulary added by the merge** (documented on `core.AuditEvent`):
`device.adopted device.adoption_refused agent.enrolled agent.enroll_failed
agent.renewed agent.replaced agent.revoked agent.deleted
agent.policy_updated agent.deployment_updated agent.deploy_queued
agent.link_pending agent.link_approved agent.link_rejected agent.linked
agent_token.created agent_token.revoked notification.queued
notification.settings_updated catalog.saved catalog.deleted
remediation.drafted update_plan.saved update_plan.deleted
posture.rules_saved posture.patches_saved dashboard.saved dashboard.deleted
source.sync_requested feeds.refresh_requested patch_job.created
patch_job.succeeded patch_job.failed patch_job.canceled patch_job.tool_deployed
patch_job.tool_failed patch_settings.saved patch_settings.jamf_deploy_on|off
patch_settings.intune_deploy_on|off`. Notification *actions* are
evidence records, not audit events.

---

## 2. Request flows

### 2.1 macOS enrollment

```
Admin  -> POST /api/v1/enrollment-tokens {platform:"macos", max_uses:1}
API    -> Enrollments.CreateToken -> {token, secret, apple_enroll_url}
User   -> GET /mdm/apple/enroll?token=SECRET            (Safari on the Mac)
mdmsrv -> Enrollments.CheckToken(SECRET, macos)         (403 if invalid)
mdmsrv -> enrollprofile.Generate{SCEP{URL:/scep, Challenge:SECRET}, ServerURL:/mdm/apple/connect,
          CheckInURL:/mdm/apple/checkin, Topic, SignMessage:true, RootCertificates:[CA]}
          -> enrollprofile.Sign (CA key) -> application/x-apple-aspen-config
User installs profile (System Settings › Profiles)
Mac    -> GET /scep?operation=GetCACaps / GetCACert
Mac    -> POST /scep?operation=PKIOperation  (SignedData[self-signed] ⊃ EnvelopedData[CA] ⊃ CSR+challenge)
scep   -> cms.Verify, cms.Decrypt(CA), challengePassword -> Validator.ValidateChallenge
          -> Enrollments.CheckToken(SECRET, macos) -> tokenID
scep   -> CA.IssueFromCSR(Template apple-identity, EnrollmentTokenID) -> Store.CreateCertificate
scep   -> CertRep: SignedData[CA]{pkiStatus=0} ⊃ EnvelopedData[requester] ⊃ degenerate{cert}
Mac    -> PUT /mdm/apple/checkin  MessageType=Authenticate (Mdm-Signature: CMS signed by identity cert)
mdmsrv -> cms.VerifyDetached(sig, body) -> cert -> CA.Verify(cert)
mdmsrv -> Enrollments.AppleAuthenticate(msg, cert)
          (cert row -> tokenID; create/update Device{pending}; consume token if newly bound;
           bind cert; new Enrollment) -> 200 empty
Mac    -> PUT /mdm/apple/checkin  MessageType=TokenUpdate {Token, PushMagic, UnlockToken, Topic}
mdmsrv -> Devices.Identify(macos, fp, UDID) -> Enrollments.AppleTokenUpdate
          (store push creds; first time: status enrolled, enqueue DeviceInformation, SecurityInfo,
           InstalledApplicationList, ProfileList + assigned profiles; Notifier.Notify) -> 200
```

### 2.2 macOS check-in / command loop

```
Service -> Notifier.Notify(device) -> apns POST /3/device/<hex token> {"mdm":"<PushMagic>"}
Mac     -> PUT /mdm/apple/connect {UDID, Status:"Idle"}
mdmsrv  -> verify identity, Identify
mdmsrv  -> Commands.NextForDevice(id, skipNotNow=false) -> cmd (marked sent)
        <- 200 body = cmd.ApplePayload  {CommandUUID:<cmd.ID>, Command:{RequestType:...}}
Mac     -> PUT /mdm/apple/connect {UDID, CommandUUID, Status:"Acknowledged", ...result keys}
mdmsrv  -> Commands.ReportResult{CommandID, Status acknowledged, Raw: body}
           (service: PlatformCommands.ParseResult -> InventorySnapshot; update Device fields;
            InstallProfile -> Assignment installed; audit)
mdmsrv  -> Commands.NextForDevice(id, false) -> next cmd ... or ErrNotFound
        <- 200 EMPTY body  (device ends the session)

NotNow: report Status "NotNow" -> ReportResult(notnow) -> NextForDevice(skipNotNow=true):
        only queued/sent commands are offered; the NotNow one is retried after the next Idle.
Error/CommandFormatError -> ReportResult(error, ErrorMessage = flattened ErrorChain).
CheckOut (profile removed) -> Enrollments.AppleCheckOut -> unenrolled, commands canceled, certs revoked.
```

### 2.2a Certificate renewal

```
Mac  -> POST /scep PKIOperation RenewalReq (signed with the current identity cert)
scep -> CA.IssueFromCSR -> Enrollments.RenewCertificate(macos, oldFingerprint, newCert)
        (device must be enrolled and bound to oldFingerprint; binds newCert, keeps
         EnrollmentTokenID, revokes the old cert; else ErrUnauthorized)
```

Windows WSTEP Renew (internal/windows/enroll/renew.go) is authenticated by the
device's current certificate and also rebinds via `RenewCertificate`.

### 2.3 Windows discovery → policy → enroll → first OMA-DM session

```
Admin   -> POST /api/v1/enrollment-tokens {platform:"windows"} -> {secret, windows_enroll_url}
User    -> Settings › Accounts › Access work or school › "Enroll only in device management"
           (or opens windows_enroll_url = ms-device-enrollment:?mode=mdm&username=..&servername=..)
Win     -> GET  /EnrollmentServer/Discovery.svc                      <- 200
Win     -> POST /EnrollmentServer/Discovery.svc  Discover{EmailAddress, RequestVersion, AuthPolicies}
enroll  <- DiscoverResponse{AuthPolicy:OnPremise, EnrollmentVersion, EnrollmentPolicyServiceUrl,
           EnrollmentServiceUrl}
Win prompts for credentials; user enters any username + SECRET as password.
Win     -> POST /EnrollmentServer/Policy.svc  GetPolicies (wsse UsernameToken)
enroll  -> Enrollments.CheckToken(SECRET, windows) <- GetPoliciesResponse(minimalKeyLength 2048, SHA-256)
Win     -> POST /EnrollmentServer/Enrollment.svc  RequestSecurityToken
           (UsernameToken, BinarySecurityToken=PKCS#10, AdditionalContext{DeviceID, HWDevID,
            EnrollmentType, DeviceType, OSEdition, OSVersion, DeviceName})
enroll  -> CheckToken -> CA.IssueFromCSR(windows-device, tokenID, CN=DeviceID)
enroll  -> Enrollments.WindowsEnroll{..., CertDER}  (consume token; Device{enrolled}; bind cert;
           Enrollment; enqueue DeviceInformation + assigned profiles)
enroll  <- RequestSecurityTokenResponseCollection ⊃ base64(wap-provisioningdoc:
           Root CA, device cert in My/<System|User>, w7 APPLICATION ADDR=/ManagementServer/MDM.svc,
           DMClient Provider poll schedule)
Win     -> POST /ManagementServer/MDM.svc (mTLS with device cert)
           SyncHdr{SessionID:1, MsgID:1, Source:<DeviceID>}  Alert 1201, Alert 1224(LoginStatus),
           Replace ./DevInfo/{DevId,Man,Mod,DmV,Lang}, Final
omadm   -> CA.Verify(cert) -> Devices.Identify(windows, fp, <DeviceID>)
omadm   -> Commands.PendingForDevice(id, 10) -> [DeviceInformation]
        <- SyncHdr{SessionID:1, MsgID:1, Target:<DeviceID>}  Status(SyncHdr 200), Status(Alert 200)x2,
           Status(Replace 200), Get ./DevInfo/Man (CmdID 5) ... Get ./DevDetail/SwV ..., Final
Win     -> MsgID 2: Status for each Get (MsgRef 1, CmdRef n, 200/404), Results (CmdRef n, Data), Final
omadm   -> all ops answered -> Commands.ReportResult{acknowledged, WindowsResults}
           (service: omadm.Platform.ParseResult -> InventorySnapshot)
omadm   -> PendingForDevice -> none
        <- MsgID 2: Status(SyncHdr), Status(Results 200)..., Final       (only Status ⇒ session ends)
```

### 2.4 Admin queues a lock command (macOS only)

```
Admin  -> POST /api/v1/devices/{id}/commands {"type":"DeviceLock","pin":"123456","message":"Lost"}
API    -> Commands.Enqueue -> commands.Platform.BuildCommand -> ApplePayload
          {CommandUUID, Command{RequestType:DeviceLock, PIN, Message}}; Store.CreateCommand(queued);
          audit command.queued; Notifier.Notify -> APNs push
       <- 201 Command{status:"queued"}
Mac    -> connect Idle -> receives DeviceLock -> Acknowledged -> status acknowledged; Mac locks.
```

Windows: lock is not supported in this version. `omadm.Platform` does not
list `DeviceLock` in `SupportedCommands()`, so Enqueue answers ErrInvalid
(400) and the UI hides the Lock button for Windows devices.

### 2.5 Admin unenroll

```
Admin  -> POST /api/v1/devices/{id}/unenroll
API    -> Devices.Unenroll(id, "admin"):
          enrolled + platform supports CommandUnenroll -> cancel deliverable commands,
            enqueue CommandUnenroll (Apple: RemoveProfile of the enrollment profile's
            PayloadIdentifier; Windows: Exec ./Vendor/MSFT/DMClient/Unenroll),
            Status unenrolling, UnenrollRequestedAt; audit device.unenrolling; notify
          otherwise -> finish immediately (unenrolled)
       <- 204
Device -> answers CommandUnenroll / Apple CheckOut / Windows alert 1226
core   -> finish: Status unenrolled, enrollment ended, queue canceled, certs revoked;
          audit device.unenrolled
Sweep  -> unenrolling for longer than Deps.UnenrollTimeout (72h) -> finished with
          reason "admin_timeout"
```

### 2.6 Re-enrollment approval

```
Admin  -> POST /api/v1/devices/{id}/allow-reenroll -> ReenrollApprover.AllowReenroll
          (ReenrollAllowedUntil = now + ReenrollWindow; audit device.reenroll_allowed) <- 200 Device
Device -> enrolls again (Apple Authenticate / Windows WSTEP) with a new cert and the same identifier
core   -> checkRebind: old cert still valid but approval unexpired -> rebind, revoke the old
          cert, clear the approval. Without approval -> ErrUnauthorized (token use released).
```

### 2.7 Console sign-in

```
Browser -> GET  /api/v1/auth/setup                 <- {needs_setup: true while no user exists}
Admin   -> POST /api/v1/auth/setup (Bearer MDM_ADMIN_TOKEN) {username,password,display_name}
API     -> Users.CreateFirstAdmin (only while CountUsers == 0, else 409)
Browser -> POST /api/v1/auth/login {username,password}
API     -> per-IP token bucket (10/min) -> Users.Authenticate (PBKDF2-SHA256 600k; dummy hash for
           unknown users; 5 failures lock 15 min, doubling to 24 h) -> Users.CreateSession
           <- 200 {user} + Set-Cookie __Host-ordinode_session=<token> (Secure; HttpOnly;
              SameSite=Strict; Path=/)   [store keeps HashSecret(token)]
Browser -> any /api/v1 call with the cookie (credentials: same-origin, X-Requested-With: ordinode)
API     -> Users.ValidateSession (12 h absolute, 2 h idle, sliding); non-GET: CSRF check
           (X-Requested-With + same-origin Origin/Referer) -> 403; viewer + non-GET -> 403
           (except /auth/password, /auth/logout); actor user:<id>
Browser -> POST /api/v1/auth/logout -> Users.RevokeSession, cookie cleared
Sweep   -> Users.PurgeExpiredSessions
```

---

## 3. Modules

Each implementer owns the listed paths exclusively. Everything else is
read-only for them. Signatures below are copied from the stubs; the stubs'
doc comments contain the detailed behaviour and are part of the contract.

### Architect-owned (frozen; nobody edits)

`go.mod`, `ARCHITECTURE.md`, `.gitignore`, `internal/core/{doc,types,store,services,platform,errors,ids,clock,context,paths}.go`,
`internal/core/core_test.go`, `internal/identity/**`, `internal/testutil/**`,
`internal/contract/**` (compile-time assertions of every signature in this
document — if it fails, you broke a contract).

Fully implemented helpers you can rely on: `core.NewID`, `RandomSecret`,
`HashSecret`, `CertFingerprint`, `SerialString`, `SystemClock`, `FixedClock`,
`RandomIDs`, `WithActor`/`ActorFromContext`, `Page.Normalize`, `JoinURL`,
`AppleEnrollURL`, `WindowsEnrollURL`, `identity.Extractor`,
`identity.ParseCertHeader`, and all of `testutil`:

```go
func SkipIfNotImplemented(t testing.TB, err error)
func SharedRSAKey(t) *rsa.PrivateKey; func RSAKey(t) *rsa.PrivateKey; func ECKey(t) *ecdsa.PrivateKey
func NewCA(t) *CA          // CA{Cert *x509.Certificate; Key *rsa.PrivateKey}
func (*CA) Pool() *x509.CertPool
func (*CA) Issue(t, tmpl *x509.Certificate, pub crypto.PublicKey) *x509.Certificate
func (*CA) IssueClient(t, cn string, pub crypto.PublicKey) *x509.Certificate
func (*CA) IssueClientRSA(t, cn) (*x509.Certificate, *rsa.PrivateKey)
func (*CA) IssueClientEC(t, cn) (*x509.Certificate, *ecdsa.PrivateKey)
func (*CA) IssueServer(t, hosts ...string) tls.Certificate
func SelfSigned(t, cn string, key crypto.Signer) *x509.Certificate
func CSR(t, cn string, key crypto.Signer, challenge string) ([]byte, *x509.CertificateRequest) // with challengePassword
func CertPEM(*x509.Certificate) []byte; func KeyPEM(t, crypto.PrivateKey) []byte
var OIDChallengePassword asn1.ObjectIdentifier
```

### #1 `internal/plist` — XML property lists

* Files: `internal/plist/**`.
* Imports: stdlib only.
* API:
  ```go
  var ErrBinaryPlist error
  func Marshal(v any) ([]byte, error)
  func Unmarshal(data []byte, v any) error
  ```
  Mapping, tags (`plist:"Name,omitempty"`, `-`), embedded structs, decode
  types for `any` (string, bool, int64/uint64, float64, time.Time, []byte,
  map[string]any, []any): see `doc.go`.
* References: Apple "XML Property List" DTD (`PropertyList-1.0.dtd`), `man plist(5)`.
* Tests: round-trip of every type incl. nested structs/maps/slices/pointers,
  omitempty, `-`, embedded, unknown keys ignored, decode into `any`,
  data with whitespace, dates, escaping (`<`, `&`), real Apple samples
  (Authenticate, TokenUpdate, DeviceInformation response — put fixtures in
  `testdata/`), error on type mismatch, ErrBinaryPlist.

### #2 `internal/cms` — PKCS#7 / CMS

* Files: `internal/cms/**`. Imports: stdlib only.
* API:
  ```go
  var OIDData, OIDSignedData, OIDEnvelopedData, OIDAttributeContentType,
      OIDAttributeMessageDigest, OIDAttributeSigningTime asn1.ObjectIdentifier
  var ErrNoSigner, ErrVerification error
  type Attribute struct{ Type asn1.ObjectIdentifier; Value asn1.RawValue }
  type SignOptions struct{ Detached bool; ExtraCertificates []*x509.Certificate; ExtraSignedAttributes []Attribute }
  func Sign(content []byte, signer *x509.Certificate, key crypto.Signer, opts *SignOptions) ([]byte, error)
  func SignDetached(content []byte, signer *x509.Certificate, key crypto.Signer, extra []*x509.Certificate) ([]byte, error)
  type SignerInfo struct{ Certificate *x509.Certificate; SignedAttributes []Attribute; DigestAlgorithm crypto.Hash }
  type SignedData struct{ ContentType asn1.ObjectIdentifier; Content []byte; Certificates []*x509.Certificate; Signers []SignerInfo }
  func (*SignedData) Signer() *x509.Certificate
  func (*SignedData) Attribute(oid asn1.ObjectIdentifier) (asn1.RawValue, bool)
  func Parse(der []byte) (*SignedData, error)
  func Verify(der []byte) (*SignedData, error)
  func VerifyDetached(der []byte, content []byte) (*SignedData, error)
  func DegenerateCertificates(certs []*x509.Certificate) ([]byte, error)
  type EncryptionAlgorithm int // AES128CBC, AES256CBC, DESEDE3CBC
  func Encrypt(content []byte, recipients []*x509.Certificate, alg EncryptionAlgorithm) ([]byte, error)
  func Decrypt(der []byte, cert *x509.Certificate, key crypto.Decrypter) ([]byte, error)
  ```
* References: RFC 5652, RFC 8894 §3, RFC 3565 (AES in CMS), Apple
  "Mdm-Signature".
* Tests: sign/verify attached+detached with RSA and ECDSA; tamper detection
  (ErrVerification); extra signed attributes round trip (PrintableString and
  OCTET STRING values); degenerate parse returns certs and no signers;
  encrypt/decrypt round trip for all three algorithms; decrypt with wrong
  cert fails; interop fixtures generated with `openssl cms`/`openssl smime`
  checked into `testdata/` (BER indefinite-length, SHA-1 digest).

### #3 `internal/pki` + `internal/scep`

* Files: `internal/pki/**`, `internal/scep/**`.
* Imports: pki → core; scep → core, pki, cms.
* pki API:
  ```go
  type CertStore interface {
      CreateCertificate(ctx context.Context, c *core.Certificate) error
      GetCertificateBySerial(ctx context.Context, serial string) (*core.Certificate, error)
  }
  type IssueOptions struct{ Template core.CertTemplate; EnrollmentTokenID, CommonName string; Validity time.Duration }
  type CA interface {
      Certificate() *x509.Certificate
      PrivateKey() *rsa.PrivateKey
      IssueFromCSR(ctx context.Context, csr *x509.CertificateRequest, opts IssueOptions) (*x509.Certificate, error)
      IssueTLSServer(ctx context.Context, hosts []string) (tls.Certificate, error)
      Verify(ctx context.Context, cert *x509.Certificate) error
  }
  type Config struct{ Dir, CommonName, Organization string; KeyBits int; DeviceValidity time.Duration; Clock core.Clock }
  type LocalCA struct{ /* private */ }
  func LoadOrCreate(cfg Config, store CertStore) (*LocalCA, error)
  func New(cert *x509.Certificate, key *rsa.PrivateKey, store CertStore, cfg Config) *LocalCA
  var ErrCAFilesIncomplete error
  ```
* scep API:
  ```go
  type ChallengeValidator interface {
      ValidateChallenge(ctx context.Context, challenge string, csr *x509.CertificateRequest) (tokenID string, err error)
  }
  type ValidatorFunc func(ctx context.Context, challenge string, csr *x509.CertificateRequest) (string, error)
  type Config struct{ CA pki.CA; Validator ChallengeValidator; Log *slog.Logger }
  func New(cfg Config) (*Server, error)
  func (*Server) Register(mux *http.ServeMux)
  func (*Server) ServeHTTP(http.ResponseWriter, *http.Request)
  ```
* References: RFC 8894 (SCEP), RFC 2986 (PKCS#10), RFC 5280; Apple
  "SCEP payload".
* Tests: pki — create then reload CA from a temp dir; templates produce the
  documented KeyUsage/EKU/validity; IssueFromCSR rejects bad CSR signature;
  serial recorded in a fake CertStore; Verify accepts own cert, rejects
  foreign CA, expired, missing clientAuth EKU, unknown serial, revoked.
  scep — GetCACaps/GetCACert; full PKCSReq round trip using `cms` +
  `testutil.CSR` (skip with `testutil.SkipIfNotImplemented` while cms is a
  stub); bad challenge → pkiStatus FAILURE; RenewalReq signed by a
  previously issued cert.

### #4 `internal/apple/apns` + `internal/apple/enrollprofile`

* Files: `internal/apple/apns/**`, `internal/apple/enrollprofile/**`.
* Imports: apns → core; enrollprofile → core, plist, cms.
* apns API:
  ```go
  const ProductionURL, DevelopmentURL string
  type Notification struct{ Token []byte; PushMagic, Topic string }
  type Pusher interface{ Push(ctx context.Context, n Notification) error }
  type PushError struct{ StatusCode int; Reason, APNsID string }
  type ClientConfig struct{ Certificate tls.Certificate; BaseURL string; HTTPClient *http.Client; Timeout time.Duration }
  func NewClient(cfg ClientConfig) (*Client, error)
  func (*Client) Push(ctx context.Context, n Notification) error
  func TopicFromCertificate(cert *x509.Certificate) (string, error)
  func NewNotifier(p Pusher) core.Notifier
  ```
* enrollprofile API:
  ```go
  type SCEPOptions struct{ URL, Name, Challenge, CommonName string; KeySize int }
  type Options struct{ Identifier, DisplayName, Organization, Description, ServerURL, CheckInURL, Topic string;
      SCEP SCEPOptions; AccessRights int; SignMessage, CheckOutWhenRemoved bool;
      ServerCapabilities []string; RootCertificates []*x509.Certificate }
  func Generate(opts Options) ([]byte, error)
  func Sign(profile []byte, cert *x509.Certificate, key crypto.Signer, chain []*x509.Certificate) ([]byte, error)
  ```
* References: Apple "Sending notification requests to APNs", MDM "Push
  notifications"; Apple Configuration Profile Reference: "MDM", "SCEP",
  "Root certificate" payloads.
* Tests: apns against `httptest.NewUnstartedServer` + `EnableHTTP2` +
  `StartTLS` (path, headers, body, PushError on 410 with reason);
  TopicFromCertificate with a testutil-issued cert carrying the UID
  attribute; Notifier skips devices without token. enrollprofile: Generate
  output parses (with plist; skip if stub) and contains the documented keys
  and the IdentityCertificateUUID == SCEP PayloadUUID; missing required
  options → ErrInvalid; Sign output verifies with cms (skip if stub).

### #5 `internal/apple/mdmserver`

* Files: `internal/apple/mdmserver/**`.
* Imports: core, plist, cms, pki, identity, apple/commands, apple/enrollprofile.
* API:
  ```go
  type Config struct{ Devices core.DeviceService; Enrollments core.EnrollmentService; Commands core.CommandService;
      CA pki.CA; ClientCerts identity.Extractor; ServerURL, Topic, ProfileIdentifier, Organization string;
      SignProfiles, IncludeRootCA bool; Log *slog.Logger }
  func New(cfg Config) (*Server, error)
  func (*Server) Register(mux *http.ServeMux)
  func (*Server) EnrollHandler() http.Handler
  func (*Server) CheckinHandler() http.Handler
  func (*Server) ConnectHandler() http.Handler
  ```
  Exact endpoint behaviour, status codes and identity procedure: `doc.go`.
  Check-in plist key names: `MessageType`, `UDID`, `EnrollmentID`, `Topic`,
  `SerialNumber`, `Model`, `ModelName`, `ProductName`, `OSVersion`,
  `BuildVersion`, `DeviceName`, `IMEI`, `MEID`, `Token` (data), `PushMagic`,
  `UnlockToken` (data), `AwaitingConfiguration`, `UserID`.
* References: Apple Device Management: "Check-in" (Authenticate, TokenUpdate,
  CheckOut, UserAuthenticate), "Connect", "Mdm-Signature".
* Tests (fake core services + `testutil.NewCA`; a fake `pki.CA` is fine):
  Authenticate/TokenUpdate/CheckOut dispatch with mapped fields; 401 on
  missing/invalid signature and on Identify failure; UserAuthenticate → 410;
  connect Idle → returns payload; Acknowledged → ReportResult then next;
  NotNow → skipNotNow=true; empty queue → empty 200; enroll endpoint 403 on
  bad token, 503 without topic. Tests needing real plist/cms use
  `SkipIfNotImplemented`.

### #6 `internal/apple/commands`

* Files: `internal/apple/commands/**`.
* Imports: core, plist, cms.
* API:
  ```go
  const RequestDeviceInformation, ... RequestRestartDevice string
  const StatusAcknowledged, StatusError, StatusCommandFormatError, StatusNotNow, StatusIdle string
  var DefaultDeviceInformationQueries []string
  func DeviceInformation(uuid string, queries []string) ([]byte, error)
  func SecurityInfo(uuid string) ([]byte, error)
  func InstalledApplicationList(uuid string, managedOnly bool) ([]byte, error)
  func ProfileList(uuid string) ([]byte, error)
  func InstallProfile(uuid string, mobileconfig []byte) ([]byte, error)
  func RemoveProfile(uuid string, identifier string) ([]byte, error)
  func DeviceLock(uuid, pin, message, phoneNumber string) ([]byte, error)
  func EraseDevice(uuid, pin string) ([]byte, error)
  func RestartDevice(uuid string) ([]byte, error)
  type ErrorChainItem struct{ ErrorCode int; ErrorDomain, LocalizedDescription, USEnglishDescription string }
  type Response struct{ UDID, EnrollmentID, UserID, CommandUUID, Status string; ErrorChain []ErrorChainItem }
  func (*Response) Identifier() string
  func (*Response) ErrorMessage() string
  func (*Response) CoreStatus() (core.CommandStatus, bool)
  func ParseResponse(body []byte) (*Response, error)
  func ParseDeviceInformation(body []byte) (*core.InventorySnapshot, error)
  func ParseSecurityInfo(body []byte) (*core.InventorySnapshot, error)
  func ParseInstalledApplicationList(body []byte) (*core.InventorySnapshot, error)
  func ParseProfileList(body []byte) (*core.InventorySnapshot, error)
  func ProfileIdentifier(mobileconfig []byte) (string, error)
  type Platform struct{}           // implements core.PlatformCommands
  func NewPlatform() Platform
  ```
* References: Apple Device Management "Commands and Queries" for each
  RequestType, "DeviceInformation queries", "SecurityInfo", "ErrorChain".
* Tests: each builder → parse back (plist) and check RequestType/params;
  PIN validation; Platform.BuildCommand for every supported type and
  ErrInvalid for others; parsers against realistic fixtures in `testdata/`
  (capacity GB→bytes, booleans to *bool); ProfileIdentifier for plain and
  CMS-signed profiles.

### #7 `internal/windows/enroll`

* Files: `internal/windows/enroll/**`.
* Imports: core, pki.
* API:
  ```go
  type Config struct{ Enrollments core.EnrollmentService; CA pki.CA; ServerURL, ProviderID, Organization string;
      PollIntervalMinutes int; Log *slog.Logger }
  func New(cfg Config) (*Server, error)
  func (*Server) Register(mux *http.ServeMux)
  func (*Server) DiscoveryHandler() http.Handler
  func (*Server) PolicyHandler() http.Handler
  func (*Server) EnrollmentHandler() http.Handler
  type ProvisioningOptions struct{ CACert, DeviceCert *x509.Certificate; DeviceID, EnrollmentType, ManagementURL,
      ProviderID, Organization, DeviceName string; PollIntervalMinutes int }
  func BuildProvisioningDoc(opts ProvisioningOptions) ([]byte, error)
  ```
* References: [MS-MDE2] (Discovery §3.1, Enrollment §3.3, provisioning
  document §2.2.8 / examples §4), [MS-XCEP] GetPolicies, [MS-WSTEP]
  RequestSecurityToken/RSTR, Microsoft Learn "MDM enrollment of Windows
  devices", "DMClient CSP", "w7 APPLICATION CSP", "CertificateStore CSP".
* Tests: GET discovery 200; Discover SOAP request fixture (from MS-MDE2
  examples) → response URLs and Action/RelatesTo; GetPolicies with bad token
  → fault; RequestSecurityToken fixture with a `testutil.CSR` → calls a fake
  EnrollmentService with all AdditionalContext fields; BuildProvisioningDoc
  contains thumbprints, ADDR, provider ID and parses as XML; fake pki.CA.

### #8 `internal/windows/omadm`

* Files: `internal/windows/omadm/**`.
* Imports: core, pki, identity.
* API:
  ```go
  type Config struct{ Devices core.DeviceService; Commands core.CommandService; CA pki.CA;
      ClientCerts identity.Extractor; ServerURL string; MaxCommandsPerMessage int;
      SessionTTL time.Duration; Clock core.Clock; Log *slog.Logger }
  func New(cfg Config) (*Server, error)
  func (*Server) Register(mux *http.ServeMux)
  func (*Server) ServeHTTP(http.ResponseWriter, *http.Request)
  const LocURIRebootNow, LocURIRemoteWipe, LocURIDevicePasswordEnabled string
  var DeviceInformationLocURIs []string
  type Platform struct{}           // implements core.PlatformCommands
  func NewPlatform() Platform
  ```
  Session state machine, Status/Results correlation, unenroll alert,
  final-package rule and result→inventory mapping: `doc.go`.
* References: OMA-DM 1.2 (OMA-TS-DM_RepPro, OMA-TS-DM_Protocol, SyncML
  Representation 1.2), [MS-MDM] §2–3, Microsoft Learn "OMA DM protocol
  support", "Policy CSP", "DevDetail CSP", "DevInfo CSP", "Reboot CSP",
  "RemoteWipe CSP".
* Tests: parse/serialize SyncML fixtures (MS-MDM examples); first message
  (Alert 1201 + Replace DevInfo) → response acks + Gets from a fake
  CommandService; second message with Status+Results → ReportResult with
  per-op results in order; message with no pending commands → body only
  Status + Final; Source LocURI mismatch → 401 (via fake Identify); unenroll
  1226 → Unenroll; Platform.BuildCommand for every type; ParseResult mapping.

### #9 `internal/store/memory` + `internal/store/postgres` + `migrations/`

* Files: `internal/store/memory/**`, `internal/store/postgres/**`,
  `internal/store/storetest/**` (new: shared conformance suite, e.g.
  `func Run(t *testing.T, newStore func(t *testing.T) core.Store)`),
  `migrations/**` (`0001_init.sql` provided; add new numbered files if the
  schema needs changes — never edit 0001 after merge).
* Imports: memory → core; postgres → core, migrations; storetest → core.
  `driver_pgx.go` (`//go:build postgres`) is the only third-party import.
* API: every `core.Store` method (see `internal/core/store.go`), plus
  ```go
  func memory.New() *memory.Store
  func postgres.New(db *sql.DB) *postgres.Store
  func postgres.Open(ctx context.Context, dsn string) (*postgres.Store, error)
  func (*postgres.Store) Migrate(ctx context.Context) error
  const postgres.DriverName = "pgx"; var postgres.ErrDriverMissing error
  ```
* Schema: `migrations/0001_init.sql` (columns map 1:1 to core fields; JSONB
  for `WindowsOps`, `WindowsResults`, `WindowsItems`, snapshot data, audit
  details). Device sub-structs: return non-nil `Apple` iff platform macos,
  non-nil `Windows` iff windows.
* Tests: storetest suite run against memory always and against postgres when
  `MDM_TEST_POSTGRES_DSN` is set (skip otherwise): CRUD + ErrNotFound/
  ErrConflict for every entity, case-insensitive Windows identifier, cert
  fingerprint uniqueness, ConsumeEnrollmentToken rules (revoked, expired,
  exhausted, concurrent consumers never exceed MaxUses), Seq monotonic and
  NextCommands ordering/status filter, list ordering + pagination, cascades
  on DeleteDevice/DeleteProfile, deep-copy isolation (memory).

### #10 `internal/core` service layer

* Files: `internal/core/service_*.go` and `internal/core/service_*_test.go`
  only (replace the stubs in `service_new.go`; keep `NewServices` signature).
* Imports: stdlib only (core never imports internal packages).
* API: `func NewServices(deps Deps) (*Services, error)` implementing
  `DeviceService`, `EnrollmentService`, `CommandService`, `ProfileService`,
  `AuditService`, `APITokenService`, `UserService` exactly as documented in
  `internal/core/services.go` (`UserService`: `service_user.go`, password
  hashing in `password.go`).
* Rules: audit every state change (actions listed on `AuditEvent`); initial
  commands per platform (macOS: DeviceInformation, SecurityInfo,
  InstalledApplicationList, ProfileList; Windows: DeviceInformation) — only
  those in `SupportedCommands()`; Notify after Enqueue/initial enqueue with
  `NotifyTimeout`, errors logged only; ReportResult idempotent on terminal
  commands; `PendingForDevice`/`NextForDevice` mark sent (Attempts++, SentAt);
  Unenroll/CheckOut cancel deliverable commands and revoke certificates.
* Tests: in-package fake Store (a small map-based one in `_test.go`; do NOT
  import internal/store/memory — that would be an import cycle) and fake
  PlatformCommands/Notifier; cover the Apple enrollment sequence
  (Authenticate → TokenUpdate → initial commands → notify), re-enrollment
  token consumption rules, Windows enroll, NotNow/skipNotNow, ReportResult
  → inventory + assignment status, profile update/delete fan-out,
  API token authenticate (revoked/expired).

### #11 `internal/api`

* Files: `internal/api/**`. Imports: core.
* API:
  ```go
  type Config struct{ Services *core.Services; BootstrapToken, ServerURL string; Info Info; Log *slog.Logger }
  type Info struct{ Version, ServerURL, APNsTopic string; PushConfigured bool; Platforms []core.Platform }
  type EnrollmentTokenCreated struct{ Token core.EnrollmentToken; Secret, AppleEnrollURL, WindowsEnrollURL string }
  type APITokenCreated struct{ Token core.APIToken; Secret string }
  type ErrorBody struct{ Error ErrorDetail }; type ErrorDetail struct{ Code, Message string }
  type ListResponse[T any] struct{ Items []T; NextOffset *int }
  func New(cfg Config) (*API, error)
  func (*API) Register(mux *http.ServeMux)
  func (*API) ServeHTTP(http.ResponseWriter, *http.Request)
  ```
  Full endpoint table, auth, error and pagination format: `internal/api/doc.go`.
  Audit actors: `api:bootstrap`, `api:token:<APIToken.ID>` (never the
  admin-chosen name), `user:<User.ID>` for console sessions. `/api-tokens`
  and `/users` endpoints need the bootstrap token or an admin user (403
  `forbidden`); tokens default to a 90-day lifetime (max 365 days); the name
  `bootstrap` is reserved. Profile payloads ≤ 1 MiB (413).
* Tests: listed in `internal/api/doc.go`.

### #12 `web/` + `cmd/ordinode` + `internal/config` + `deploy/` + `README.md` + `Makefile`

* Files: `web/**`, `cmd/ordinode/**`, `internal/config/**`, `deploy/**`
  (Dockerfile — multi-stage, `go get github.com/jackc/pgx/v5` + `-tags postgres`;
  docker-compose.yml with postgres), `README.md` (add Running/Configuration/
  Apple push cert/Windows enrollment sections), `Makefile`.
* Imports: cmd → everything; web → core; config → stdlib.
* API: `config.Config`, `config.Load(getenv func(string) string) (*Config, error)`
  (env names in `internal/config/config.go`), `web.FS() fs.FS`,
  `web.Handler() http.Handler`.
* Server: the wiring in `cmd/ordinode/main.go` is the reference; add slog
  level, `MDM_TLS_AUTO` via `CA.IssueTLSServer(host of server_url)`,
  `tls.RequestClientCert`, timeouts, graceful shutdown on SIGINT/SIGTERM,
  `/ui` → `/ui/` redirect and `/` → `/ui/`.
* UI: vanilla JS single page under `web/static/` (index.html, app.js,
  style.css): token login (localStorage), devices list/detail (inventory,
  commands, assignments, send command incl. lock/erase/restart with PIN),
  profiles CRUD (upload .mobileconfig as base64; Windows items editor),
  enrollment tokens (show secret + links once), API tokens, audit log.
* Tests: config precedence (defaults < file < env) and validation; a smoke
  test that builds the mux with memory store + stub services and checks
  `/healthz` and `/ui/` respond.

---

## 4. Rules for implementers

1. **Standard library only.** No new modules, no `go get`, no `go mod tidy`
   (it would try to fetch pgx because of the build-tagged driver file). Do not
   touch `go.mod`/`go.sum`. The module proxy is blocked; don't work around it.
2. **Stay in your directories** (section 3). You may add files (including
   `testdata/`, `NOTES.md`, extra `_test.go`) inside them. Never edit files
   owned by others or the architect, even to fix a typo.
3. **Do not change shared contracts**: exported names/signatures/types in the
   stubs, `internal/core` contract files, JSON tags, path constants, the
   0001 migration. You may ADD unexported code and additional exported
   helpers in your own package. If a contract is truly broken, work around it
   locally and write the problem and your workaround in your package's
   `NOTES.md`.
4. **Other modules are stubs while you work.** They return
   `errors.ErrUnsupported` (== `core.ErrNotImplemented`). Prefer hand-written
   fakes of interfaces (`core.*Service`, `core.Store`, `pki.CA`,
   `apns.Pusher`) in your tests. Where you must call another package's
   concrete function (plist, cms, commands, enrollprofile), wrap the call with
   `testutil.SkipIfNotImplemented(t, err)` so your tests pass now and run
   for real after merge. Never return `ErrUnsupported`/`ErrNotImplemented`
   from functionality you implemented.
5. **Errors**: wrap core sentinels (`fmt.Errorf("...: %w", core.ErrInvalid)`);
   test with `errors.Is`. Log with `log/slog`; never log secrets (token
   secrets, PushMagic, push tokens, private keys).
6. **Concurrency**: everything exported must be safe for concurrent use.
7. **Before committing**: `gofmt -l .` empty, and
   `go build ./... && go vet ./... && go test ./...` pass for the whole repo
   (including `internal/contract`). Commit only to your branch with a clear
   message; don't rebase onto others.
8. Use only `core.CertFingerprint`, `core.SerialString`, `core.HashSecret`,
   `core.NewID` for the corresponding values so stores and lookups agree.

## 5. Known limitations (MVP) / post-MVP

* Apple user channel, DEP/ADE, Declarative Management, bootstrap token
  storage: not supported (handlers decline/ignore as documented).
* SCEP RenewalReq rebinds the device via `EnrollmentService.RenewCertificate`;
  Windows WSTEP Renew does the same, authenticated by the current device cert.
* OMA-DM session state is in memory: this version must run as a single
  replica.
* Windows remote lock is not supported.
* Windows push (WNS) not implemented; Windows devices poll per DMClient schedule.
* Federated / Entra ID enrollment and general MSI app deployment
  (EnterpriseDesktopAppManagement) are future work; only the Ordinode Agent
  installer uses it.
* Merge leftovers (see docs/merge-patchops.md §7 "Later"): signed agent
  packages, a shared Go agent, real remediation execution, an operator
  role, maintenance windows, scheduled reports, redaction of agent install
  payloads for viewers. The source scheduler, feeds refresher, posture
  cache and enroll rate limits are in process (single replica).
