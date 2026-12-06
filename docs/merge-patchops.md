# Merging PatchOps into Ordinode

Status: **complete.** All seven modules landed and were integrated (§9).
The product is one binary, one store, one console and one login, as
decided in §1. What was not ported is listed in §7 ("Dropped" and
"Later"); "Later" items stay open. `ARCHITECTURE.md` ("Merged product")
describes the result; this document stays as the record of the decisions.
**Where this document and a Go doc comment disagree, the Go doc comment
wins** (as in `ARCHITECTURE.md`).

Sources reviewed: PatchOps at `sebastiansantos1986/patchops`. That covers
`services/control-plane/src/**` and its tests, `index.html` (the 7,067-line
console), `agents/windows`, `clients/macos/PatchOpsAgent`, the empty Go agent
under `agents/`, `docs/**`, `poc-scaffold/**`, `scripts/**`, `tools/**`,
`downloads/**`, `render.yaml`, `config.js` and `.env.example`. On the Ordinode
side: HEAD 536036a.

---

## 1. Decisions

| # | Decision |
|---|---|
| D1 | **One product.** There is one Go binary, one store (`core.Store` + `core.FleetStore`, memory or PostgreSQL), one console (`/ui/`) and one login (Ordinode users/sessions/API tokens). Node.js is not kept. |
| D2 | **One Device record.** MDM devices and agents share `core.Device`. An agent always belongs to one Device: (1) the device its token is bound to, else (2) the newest Device with the same platform and `core.NormalizeSerial(serial)`, else (3) a new Device with status **`unmanaged`** and identifier `agent:<SERIAL>`. If MDM later enrolls the same platform+serial, it **adopts** that Device in place (same ID; audit `device.adopted`). Agent inventory is stored as an `InventorySnapshot` with `Source = "Agent"` on the same Device. |
| D3 | **Agent identity = Ordinode CA.** The agent sends a short-lived `AgentEnrollmentToken` (a separate entity from MDM tokens; 24 h by default, 30 days at most, optionally bound to one device and single-use) plus a PKCS#10 CSR. It receives a `agent-identity` client certificate (90 days, renewable). It then uses mTLS, or the existing proxy-header mode, on `/agent/v1/*`. Shared secrets are removed: no global enrollment token, no bearer agent token, no relay token. MDM identity certificates are refused on the agent API, and agent certificates never identify an MDM device. |
| D4 | **External sources are read-only and correlated by serial.** Intune, Jamf and CrowdStrike become `SourceConnector`s. Their records are stored (`source_records`) and merged with the MDM and agent records at posture-compute time, by serial + platform (hostname as fallback). Credentials come from config only and are never stored in the DB. |
| D5 | **Remediation stays simulation-only.** This matches PatchOps exactly: drafts and notification actions are recorded and nothing executes. PatchOps has no safe real path, so none is invented. Update plans track progress from inventory and install nothing. |
| D6 | **MDM can install the agent.** This is a hook plus command types now; the packages come later. The new commands are `InstallAgentConfig` (macOS managed-preferences profile carrying ServerURL and a device-bound single-use token) and `InstallAgent` (macOS `InstallEnterpriseApplication` with an inline manifest; Windows `EnterpriseDesktopAppManagement/MSI/{ProductCode}/DownloadInstall`). They are triggered by `POST /devices/{id}/actions/install-agent`, or automatically by an `EnrollmentHook` when auto-install is on and a package is configured. |
| D7 | **No sample data in the product.** PatchOps' sample fleet becomes a test fixture generator (`internal/posture/posturetest`). |
| D8 | **New services live in their module packages.** Core keeps the types, the `FleetStore` contract and the interfaces (`services_fleet.go`). The server injects the implementations into `core.Services` (`Agents`, `Notifications`, `AgentDeploy`, `Sources`, `Feeds`, `Posture`, `Patching`). A nil service makes its API routes answer 501. |
| D9 | **Roles.** PatchOps owner/administrator/operator map to Ordinode `admin`; reviewer maps to `viewer`. The operator role is listed under *later*. |
| D10 | **The query language is kept verbatim.** The Cyclops-style `e/ f/ r/` syntax is unchanged. `DiscoveredBy` adds "Ordinode MDM" and "Ordinode Agent", and accepts "PatchOps Agent" as an alias. New Device fields: `InMDM` and `MDMStatus`. |

---

## 2. Sensitive items found in PatchOps (not carried over)

| Item | Where | Handling |
|---|---|---|
| Default console credentials `admin` / `patchops-dev` | `server.mjs` (local default), `README.md` | Dropped. Ordinode uses its first-admin setup flow. |
| Default session secret `local-development-session-secret` | `server.mjs` | Dropped. Ordinode sessions are random tokens, stored hashed. |
| Default enrollment tokens `POC-MACOS-ENROLL-TOKEN` and `POC-WINDOWS-ENROLL-TOKEN` (fleet-wide shared secrets) | `server.mjs`, `Models.swift`, `scripts/install.sh`, `poc-scaffold/*`, `downloads/install-windows-agent.ps1`, `index.html` | Dropped. They are replaced by per-token, expiring agent tokens plus CSR (D3). The defaults were removed from the copied Swift and script files. |
| Relay token (a shared secret that can upload fake devices) | `relay.mjs`, `render.yaml` (`generateValue`) | Feature dropped (§3.1). |
| Hosted URLs `patchops-api-sebastiansantos1986.onrender.com` and the dashboard URL | `config.js`, `README.md`, `ContentView.swift` ("Use hosted development API" button), `render.yaml` | Dropped. The button was removed from the copied `ContentView.swift`. |
| Committed archive `patchops-github-upload-v2.zip` (contains an older copy of the repo with the POC tokens) | repository root | Not copied. |
| Ad-hoc-signed binaries `downloads/PatchOps-Agent-macOS-0.{2,3,4,5}.0.zip` with `.sha256`/`.json` manifests, plus sample `evidence-report.{csv,json}` | `downloads/` | Not copied. |
| Test-only literals (`relay-test-token-0123456789abcdef`, `owner-password`, `console-secret`, `graph-token`, …) | `services/control-plane/test/*` | Fake values. Ported Go tests must generate their own. |

No real API keys, client secrets, private keys or customer data were found.
`.env.example` contains only empty placeholders.
`sofa-macos-sample.json` (public Apple data) was copied to
`internal/feeds/testdata/`.

---

## 3. Feature map

Legend: **port** (same behaviour in Go), **adapt** (kept but changed for
Ordinode), **drop** (with reason), **later** (out of scope for this merge).
In the module column, *Mn* refers to §6.

### 3.1 Control-plane source files (`services/control-plane/src`)

| PatchOps file | What it does | Ordinode destination | Mark | Module |
|---|---|---|---|---|
| `server.mjs` | Node HTTP router, CORS `*`, gzip, role checks, agent endpoints | Admin routes go to `internal/api` (`fleet_routes.go`, M6). Agent routes go to `internal/agentapi` `Handler` (`/agent/v1/*`, M4). Wiring is in `internal/server`. | adapt | M6, M4 |
| `auth.mjs` | HMAC-signed session token, scrypt passwords, bootstrap owner | Ordinode `UserService` (PBKDF2, lockout, cookie sessions, API tokens) | drop: Ordinode's login is stronger and is the "one login" | — |
| `env-file.mjs` | `.env` loader | `internal/config` (JSON + `MDM_*` env) | drop: replaced by config.go | — |
| `disk-cache.mjs` | gzip JSON cache in `.patchops-cache/` | `FleetStore` source records, source states, feed states | adapt: persisted in the DB, not on disk | M5, M3, M1 |
| `store.mjs` / `postgres-store.mjs` | In-memory and JSONB stores (devices, catalog, remediations, notifications, settings, users, relay) | `core.FleetStore` in `store/memory` and `store/postgres` + migration `0004` | adapt: typed tables. Users use Ordinode's table. | M5 |
| `patch-engine.mjs` | `softwareIdentity`, `compareVersions`, `assessDevice` | `core.SoftwareIdentity`, `core.CompareVersions` (**implemented by architect**), `patching.Assess` | port | M2 |
| `posture-engine.mjs` | Merge by serial, OS baselines, checks, risk score, aggregates | `internal/posture` (`Merge`, `Compute`, `MDMRecords`, `AgentRecords`, `Summarize`) | port (+ mdm source, + "agent not reporting" check) | M1 |
| `posture-service.mjs` | Sync orchestration, caching, history, dashboards data, CSV, vulnerabilities, rule preview, group refresh, update-plan glue | Split: sync goes to `connectors.Service`; compute, cache, history, dashboards, CSV and vulnerabilities go to `posture.Service`; plans go to `patching.Service` | port | M1, M3, M2 |
| `fleet-query.mjs` | Cyclops query language (parse, evaluate, describe, reference, aliases) | `internal/posture/query` | port (Ordinode fields per D10) | M1 |
| `fleet-config.mjs` | Software/OS rules, tracked KBs, dashboards, default widgets | `internal/posture/rules.go` | port | M1 |
| `update-plans.mjs` | Ring rollouts tracked from inventory | `internal/patching` (`SanitizeUpdatePlan`, `EvaluateUpdatePlan`) | port | M2 |
| `relay.mjs` | Local copy uploads connector data to the hosted copy | — | drop: one server holds the credentials (D4), and the relay token is a shared secret. *Later*, if needed: ingest authenticated by API token. | — |
| `integrations/http.mjs` | Retrying fetch, `mapLimit` | `internal/connectors/http.go` (`HTTP`, `MapLimit`) | port | M3 |
| `integrations/inspect.mjs` | Capability/field statistics, redaction | `internal/connectors/inspect.go` (`Capability`, `Redact`) | port | M3 |
| `integrations/intune.mjs` | Graph devices, discovered apps, KB remediation (beta), Entra groups | `internal/connectors/intune` | port | M3 |
| `integrations/jamf.mjs` | Computers inventory, EAs, FileVault, architecture | `internal/connectors/jamf` | port | M3 |
| `integrations/crowdstrike.mjs` | Hosts, apps, Spotlight CVEs, cloud autodiscovery, incremental sync | `internal/connectors/crowdstrike` | port | M3 |
| `integrations/cve-feeds.mjs` | SOFA, MSRC CVRF, CISA KEV | `internal/feeds` | port (state persisted in DB) | M1 |
| `integrations/sample-fleet.mjs` | Demo fleet | `internal/posture/posturetest.SampleFleet` | adapt: test-only (D7) | M1 |

### 3.2 PatchOps HTTP API → Ordinode

Admin routes are relative to `/api/v1/`; the authoritative list is
`internal/api/fleet_routes.go`. Agent routes are under `/agent/v1/`
(`core.PathAgent*`).

| PatchOps route | Ordinode | Mark |
|---|---|---|
| `GET /api/health` | `GET /healthz`, `GET /api/v1/health` (existing) | drop (exists) |
| `POST /api/relay/snapshot` | — | drop (see relay.mjs) |
| `POST /api/auth/login`, `GET /api/auth/me` | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` (existing) | drop (exists) |
| `GET/POST /api/admin/users`, `PATCH /api/admin/users/{id}` | `/api/v1/users…` (existing) | drop (exists; roles per D9) |
| `GET /api/devices` | `GET /api/v1/devices` (existing; status may be `unmanaged`) + `GET /posture` device list | adapt |
| `GET /api/devices/{id}` (with patch_summary, remediations) | `GET /devices/{id}` + `GET /devices/{id}/patches` + `GET /devices/{id}/agent` | adapt |
| `GET /api/posture` | `GET posture` | port |
| `POST /api/posture/sync` `{full}` | `POST posture/sync` | port |
| `GET /api/posture/export.csv` | `GET posture/export.csv` | port |
| `GET /api/posture/devices/{id}` | `GET posture/devices/{id}` | port |
| `GET /api/fleet/config` | `GET posture/config` | port |
| `GET /api/fleet/sources` | `GET sources`, `GET sources/{source}` | port |
| `GET /api/fleet/vulnerabilities` | `GET posture/vulnerabilities` | port |
| `POST /api/fleet/query` | `GET posture/query?q=&group_by=&limit=` | adapt: GET so viewers can use Explore |
| `POST /api/fleet/query/parse` | `GET posture/query/parse?q=` | adapt: GET |
| `POST /api/fleet/software-rules/preview` | `POST posture/software-rules/preview` | port |
| `POST /api/fleet/software-rules` | `PUT posture/software-rules` | adapt: PUT (replaces the set) |
| `POST /api/fleet/tracked-patches` | `PUT posture/tracked-patches` | adapt: PUT |
| `POST /api/fleet/dashboards` (upsert) | `POST posture/dashboards`, `PUT posture/dashboards/{id}`, `GET posture/dashboards` | adapt |
| `GET/DELETE /api/fleet/dashboards/{id}` | `GET/DELETE posture/dashboards/{id}` | port |
| `GET /api/fleet/update-plans` | `GET update-plans` | port |
| `POST /api/fleet/update-plans/preview` | `POST update-plans/preview` | port |
| `POST /api/fleet/update-plans` (upsert) | `POST update-plans`, `PUT update-plans/{id}` | adapt |
| `GET/DELETE /api/fleet/update-plans/{id}` | `GET/DELETE update-plans/{id}` + `GET update-plans/{id}/devices.csv` (was client-side CSV) | port |
| `GET/POST /api/catalog` | `GET/POST catalog`, `DELETE catalog/{id}` | port |
| `GET/POST /api/remediations` | `GET/POST remediations` | port (simulation only) |
| — | `GET findings` | new (the Findings screen was a mock) |
| `POST /api/campaigns` (free-form draft) | update plans | drop: unstructured, never executed; replaced by update plans |
| `GET/POST /api/settings/notifications` | `GET/PUT notification-settings` | port |
| `GET/POST /api/settings/agent` | `GET/PUT agent-policy` | port |
| `GET/POST /api/notifications` | `GET/POST notifications` | port |
| `GET /api/notifications/actions` | `GET notification-actions` | port |
| `POST /api/notifications/actions` (device or lab) | `POST /agent/v1/notifications/{id}/actions` (mTLS) | adapt: the unauthenticated "lab" path is removed |
| `POST /api/agent/enroll` (`Authorization: Enrollment <global token>`) | `POST /agent/v1/enroll` (token + CSR) | adapt (D3) |
| `POST /api/agent/heartbeat` (bearer, `device_id` in body) | `POST /agent/v1/heartbeat` (mTLS) | adapt |
| `POST /api/agent/inventory` | `POST /agent/v1/inventory` (mTLS) | adapt |
| `GET /api/agent/policy?device_id=` | `GET /agent/v1/policy` (mTLS) | adapt |
| `GET /api/agent/notifications?device_id=` | `GET /agent/v1/notifications` (mTLS) | adapt |
| `POST /api/agent/notifications/ack` | `POST /agent/v1/notifications/{id}/ack` (mTLS) | adapt |
| `POST /api/agent/findings` | — | drop: no agent sends it; findings are computed server-side |
| — | `POST /agent/v1/renew` | new (certificate renewal) |
| — | `GET/POST/DELETE agent-tokens`, `GET agents`, `GET agents/{id}`, `POST agents/{id}/revoke`, `DELETE agents/{id}`, `GET/PUT agent-deployment`, `POST devices/{id}/actions/install-agent`, `POST sources/sync`, `POST feeds/refresh`, `GET reports/evidence` | new |

### 3.3 Console screens (`index.html`) → Ordinode Console

Ordinode keeps its Jamf-style sidebar. The new entries are marked ★.
Hash routes go in `web/static/app.js` (M7).

```
Dashboard                                   #/dashboard            (existing; add a posture score tile + top risks)
Computers
  Inventory                                 #/devices              (existing; status "unmanaged" = agent only; "Seen by" column)
  ★ Agents                                  #/agents               agents list, enrollment tokens, install commands
  Configuration profiles                    #/profiles
  Management commands                       #/commands
  Enrollment invitations                    #/enrollment
★ Security posture
  ★ Posture                                 #/posture              score, trend, sources, top risks, OS, outdated apps, devices, CSV, Sync now
  ★ Dashboards                              #/posture/dashboards[/{id}]   widgets (donut/trend/number/breakdown/table), Add widget, print
  ★ Explore                                 #/posture/explore?q=   builder + query text, results, group by
  ★ Vulnerabilities                         #/posture/vulnerabilities
  ★ Device rules                            #/posture/rules        software/OS rules (preview), tracked KBs
★ Patch management
  ★ Findings                                #/findings             outdated apps vs catalog (filters), → remediation draft
  ★ Patch catalog                           #/catalog              approved versions
  ★ Update plans                            #/update-plans[/{id}]  rings/campaigns, progress, members CSV
  ★ End-user notifications                  #/notifications        compose (simulation), deliveries, actions
Reports
  ★ Evidence reports                        #/reports/evidence     posture / update-plan evidence (JSON, CSV)
  Audit log                                 #/audit
Settings
  Users                                     #/settings/users
  API tokens                                #/settings
  ★ Integrations & sources                  #/settings/sources[/{source}]  Intune/Jamf/CrowdStrike + feeds: status, capabilities, fields, samples, Sync / Full resync
  ★ Agent settings                          #/settings/agent       policy, notification appearance, MDM agent deployment packages
```

Computer record (`#/devices/{id}`), new tabs: **Posture** (issues, sources,
raw redacted records via `GET posture/devices/{id}`), **Patches** (findings,
remediation drafts), **Agent** (`GET devices/{id}/agent`, revoke, *Install
agent* action).

| PatchOps view | Ordinode screen | Mark |
|---|---|---|
| Sign-in / auth overlay | existing login | drop (exists) |
| `posture` | Security posture › Posture | port |
| `fleet-dashboards` | Security posture › Dashboards | port (the PDF button becomes browser print) |
| `fleet-explore` | Security posture › Explore | port |
| `fleet-vulns` | Security posture › Vulnerabilities | port |
| `fleet-rules` | Security posture › Device rules | port |
| `fleet-updates` | Patch management › Update plans | port |
| `notifications` (+ PUSH appearance settings) | Patch management › End-user notifications + Settings › Agent settings | port |
| `fleet-sources` (Data sources) + `integrations` | Settings › Integrations & sources | adapt: one screen; credentials are shown as configured/not configured only |
| `agents` (downloads, copy commands, policy) | Computers › Agents + Settings › Agent settings | adapt: tokens and commands instead of downloads |
| classic `devices`, `device-detail` (patch status, catalog form, remediation drafts) | Computers › Inventory + record tabs; Patch catalog | adapt |
| classic `findings`, `finding-detail` (static mock) | Patch management › Findings (real data) | adapt |
| classic `campaigns`, `campaign-builder` (static mock) | Update plans | adapt (D-campaigns → plans) |
| classic `reports`, `evidence-report` (static mock + sample files) | Reports › Evidence reports (generated) | adapt |
| classic `overview` (static mock) | Dashboard tiles | drop: mock data |
| classic `software` (static mock) | Explore (`e/ Device r/ ( e/ App … )`), Posture › outdated apps | drop: mock data |
| classic `policies` (static mock) | — | later (maintenance windows, deferral policies) |
| classic `audit` (static mock) | Reports › Audit log (existing) | drop (exists) |
| `settings` (accounts, notification appearance) | Settings › Users (existing), Settings › Agent settings | adapt |
| Theme / accent picker | — | later (Ordinode has its own design system) |

### 3.4 Agents

| PatchOps | Ordinode | Mark |
|---|---|---|
| `agents/windows/PatchOpsAgent.ps1` | `agents/windows/OrdinodeAgent.ps1`: rebranded; RSA-2048 key + CSR via .NET `CertificateRequest`; certificate in `Cert:\LocalMachine\My` (key not exportable); `/agent/v1/*` with `-Certificate`; token deleted after enrollment; no 401 loop; renewal | adapt (skeleton, must be validated on Windows) |
| `agents/windows/Install-/Uninstall-PatchOpsAgent.ps1` | `Install-/Uninstall-OrdinodeAgent.ps1` (`-ServerUrl`, no `-TenantId`; uninstall removes the certificate) | adapt |
| `clients/macos/PatchOpsAgent/**` (SwiftUI LaunchAgent) | `agents/macos/OrdinodeAgent/**`: rebranded (`com.ordinode.agent`); `APIClient.swift` rewritten for `/agent/v1/*` + mTLS URLSession delegate + optional CA pinning; managed preferences `com.ordinode.agent`; `AgentIdentity` (key/CSR/certificate storage) is a documented **TODO for M4**; hosted-URL button and POC token removed | adapt (CSR part is later within M4) |
| `agents/` Go scaffold (`cmd/patchops-agent`, `internal/agent`) | — | drop: empty lifecycle stub. A shared Go agent is *later*. |
| macOS `dist`/kit ZIPs in `downloads/` | — | drop (§2). Signed pkg/MSI are *later* (D6). |
| `tools/notification-lab/*` | — | drop: dev harness for the old unauthenticated action endpoint; covered by agentapi tests |
| `scripts/package-windows-agent.mjs`, npm scripts | — | drop (Node). M4 may add a `make agents-kit` target. |
| `scripts/intune/Detect-InstalledKBs.ps1`, `scripts/jamf/EA-Java-Versions.sh` | `contrib/intune/…` (marker `ORDINODE_KBS:`; the parser also accepts `PATCHOPS_KBS:`), `contrib/jamf/…` | port (M3) |

### 3.5 Docs, tests and other files

| PatchOps | Destination | Mark |
|---|---|---|
| `docs/fleet-posture.md` | Content goes to README and docs (M6 writes a `docs/posture.md` user guide: Entra/Jamf/Falcon setup with Ordinode config keys, query syntax, checks table) | adapt |
| `docs/update-plans.md`, `docs/push-integration.md`, `docs/agents.md` | User docs (M6/M4). The PUSH MIT attribution is kept in the notifications docs. | adapt |
| `docs/security-model.md` | Merged into `ARCHITECTURE.md` (agent trust rules: no shared secret, typed jobs, simulation) | adapt |
| `docs/architecture.md`, ADR 0001 (modular monolith), ADR 0002 (MDM boundary for OS updates) | Superseded by Ordinode `ARCHITECTURE.md`. ADR 0002 remains true: OS updates are enforced via MDM. | drop (superseded) |
| `docs/relay.md` | — | drop |
| `docs/roadmap.md`, `docs/poc-plan.md`, `docs/mvp-technical-spec.md`, `docs/patch-management-scope.md` | §7 (later) | drop (planning docs) |
| `poc-scaffold/**` | — | drop: superseded by the real implementation |
| `test/*.test.mjs` (auth, fleet, patch-engine, posture, relay, server, store, update-plans) | Ported as Go tests in each module (required tests below); `fixtures/sofa-macos-sample.json` → `internal/feeds/testdata/` | port (relay and auth tests: drop) |
| `render.yaml`, `.github/workflows/pages.yml`, `config.js`, `package*.json`, `scripts/*.mjs`, `.nojekyll` | — | drop: Node/Render hosting |
| `assets/brand/*` (PatchOps logos), `assets/logos/*` (Intune/Jamf/CrowdStrike/Addigy trademarks) | — | drop: PatchOps branding and third-party trademarks; the UI uses text labels |
| `data/.gitkeep`, `.env.example` | Config keys in §5.4 | drop |

---

## 4. How the merged pieces work together

```
 Windows/macOS agent ─(token+CSR)─► POST /agent/v1/enroll ──► agentapi.Service ──► pki.CA (agent-identity cert)
                     ─(mTLS)──────► /agent/v1/heartbeat|inventory|policy|notifications
                                                │  Agent.Health, InventorySnapshot{Source:"Agent"} on the Device
 MDM (Apple/Windows) ──────────────► existing flows ──► Device + MDM InventorySnapshots
                                       └─ EnrollmentHook ─► AgentDeployer.Deploy ─► InstallAgentConfig/InstallAgent commands
 Intune/Jamf/CrowdStrike (read-only) ◄── connectors.Service (schedule) ──► source_records/source_states
 SOFA / MSRC / KEV ◄── feeds.Service (daily, conditional GET) ──► feed_states
                                                ▼
 posture.Service.Snapshot: MDMRecords + AgentRecords + external records ─Merge(serial)─► FleetDevice[] ─checks─► PostureSnapshot
                                                ▼                                               ▼
                            patching.Service (catalog, findings, drafts, plans, evidence)   API /api/v1/posture… → Console
```

* **Store.** `core.FleetStore` is a separate interface, so existing fakes keep
  compiling. `memory.Store` and `postgres.Store` implement `core.FullStore`.
  Migration `0004_patchops_merge.sql` adds 12 tables, the `unmanaged` status
  and a serial index.
* **Adoption** (M6, `service_enrollment.go`): before creating a device in
  `AppleAuthenticate` or `WindowsEnroll`, if the store implements `FleetStore`
  and an `unmanaged` device with the same platform and serial exists, reuse it.
  See the `EnrollmentService` doc in `services.go`.
* **Enrollment hooks** (M6): call `Deps.EnrollmentHooks` after the device
  becomes enrolled (first TokenUpdate, or Windows enrollment success). The
  calls are best effort and logged.
* **Agent API on the server** (M6 wiring): mount `agentapi.Handler` on the same
  mux, using the same `identity.Extractor`. The TLS config already requests
  client certificates in `tls` mode. In `header` mode the reverse proxy must
  request and forward the client certificate for `/agent/v1/` exactly as it
  does for `/ManagementServer/MDM.svc` (M6 updates `deploy/Caddyfile` and
  `deploy/nginx.conf.example`). `POST /agent/v1/enroll` must work without a
  certificate.
* **Background work** (M6 wiring, single replica): `connectors.Service.Start`,
  a feeds refresher (`Feeds.Due()` → `Refresh`, checked every 10 minutes and
  at start after `Load`), and the posture cache invalidation (`OnSynced` →
  `posture.Service.Invalidate`).

---

## 5. Contract reference

Authoritative files (architect-owned during the module phase; the
integration in §9 changed some of them):

| File | Contents |
|---|---|
| `internal/core/types_agent.go` | Agent, AgentHealth, AgentEnrollmentToken (+TTL constants), agent API wire types and limits, `InventorySourceAgent`, AgentPolicy, AgentPackage, AgentDeploymentSettings, `CommandInstallAgent(Config)`, AgentInstallRequest, `DeviceStatusUnmanaged`, `CertTemplateAgentIdentity`, `AgentCertValidity`, `AgentDeviceIdentifier`, `AgentCertCommonName` |
| `internal/core/types_fleet.go` | SourceKind, SourceRecord (+ OS, user, security, apps, sensor, Vulnerability), SourceCapability/Status/State, SyncRequest, Group types, FeedKind/State/Status, OSBaselines, KEVEntry, FleetDevice (+Summary), Posture* aggregates, SoftwareRule, TrackedPatch, Dashboard/Widget*, Query*, CatalogEntry, Finding*, Remediation*, UpdatePlan* / Ring* / Plan*, Evidence*, Notification*, setting keys, metric series |
| `internal/core/store_fleet.go` | `FleetStore`, `FullStore` |
| `internal/core/services_fleet.go` | `EnrollmentHook`, `AgentService`, `NotificationService`, `AgentDeployer`, `SourceService`, `SourceConnector`, `GroupResolver`, `FeedService`, `PostureService`, `PatchService` |
| `internal/core/services.go` | `Services` (new fields), `Deps.EnrollmentHooks`, the adoption rule |
| `internal/core/paths.go` | `PathAgent*` |
| `internal/core/fleet_helpers.go` | **Implemented:** `CompareVersions`, `NormalizeSerial`, `SoftwareIdentity`, `SeverityWeight`, `ValidSeverity`, `NormalizeKB`, `WindowsBuildParts`, `MacReleaseIndex` |
| `internal/pki/issue.go` (case `CertTemplateAgentIdentity`) | **Implemented:** agent certificate template (with test) |
| `internal/api/fleet_routes.go` | `FleetRoutes` (exact admin routes, incl. the link review routes, `AdminOnly`), `AgentTokenCreated` |
| `internal/contract/*_test.go` | Compile-time assertions of every exported constructor and interface |
| package `doc.go` files of the new packages | Behaviour, allowed imports, required tests |

### 5.1 Audit vocabulary (new)

`agent.enrolled agent.enroll_failed agent.renewed agent.replaced agent.revoked
agent.deleted agent.policy_updated agent.deployment_updated agent.deploy_queued
agent_token.created agent_token.revoked device.adopted notification.queued
notification.settings_updated catalog.saved catalog.deleted remediation.drafted
update_plan.saved update_plan.deleted posture.rules_saved posture.patches_saved
dashboard.saved dashboard.deleted source.sync_requested feeds.refresh_requested`.

Added during implementation and integration (serial-spoofing protection):
`device.adoption_refused` (an MDM enrollment did not adopt an agent-only
device created with an unbound token), `agent.link_pending` (an agent
claimed the serial of an existing device), `agent.link_approved`,
`agent.link_rejected` (admin decision on that claim) and `agent.linked` (an
admin moved an agent to another device).

New target types: `agent agent_token notification catalog_entry remediation
update_plan dashboard source settings`. Notification *actions* are evidence
records, not audit events. Secrets are never put in audit details. The full
list is on `core.AuditEvent`.

### 5.2 Error mapping

New services use the core sentinels: `ErrInvalid` → 400 (query errors keep
their `position`; the API adds `"position"` to the error body), `ErrNotFound`
→ 404, `ErrConflict` → 409, `ErrUnauthorized`/`ErrTokenInvalid` → 401, and
`ErrNotImplemented` → 501.

### 5.3 Device status `unmanaged` (M6 and M7 must handle it)

The status is valid in `DeviceStatus.Valid`. The UI label is "Agent only"
(gray). Commands are refused (Enqueue → 409). `Unenroll` of an unmanaged
device → 409 (delete it instead, or revoke the agent). Device filters accept
`status=unmanaged`.

### 5.4 Config keys (M6 adds them to `internal/config`; JSON key / env)

| Key | Env | Default |
|---|---|---|
| `agent_api` | `MDM_AGENT_API` | `true` |
| `posture_stale_days`, `posture_sync_minutes` | `MDM_POSTURE_STALE_DAYS`, `MDM_POSTURE_SYNC_MINUTES` | 14, 30 (min 5) |
| `posture_min_macos`, `posture_latest_macos`, `posture_min_windows_build`, `posture_latest_windows_build` | `MDM_POSTURE_*` | —, —, 22000, — |
| `posture_timezone` | `MDM_POSTURE_TIMEZONE` | local |
| `cve_feeds`, `cve_msrc_months`, `cve_refresh_hours` | `MDM_CVE_FEEDS`, … | true, 12, 24 |
| `intune_tenant_id`, `intune_client_id`, `intune_client_secret` (or `intune_client_secret_file`), `intune_include_apps`, `intune_app_concurrency`, `intune_kb_script_id` | `MDM_INTUNE_*` | apps true, 4 |
| `jamf_url`, `jamf_client_id`, `jamf_client_secret(_file)`, `jamf_username`, `jamf_password(_file)`, `jamf_page_size` | `MDM_JAMF_*` | 200 |
| `crowdstrike_client_id`, `crowdstrike_client_secret(_file)`, `crowdstrike_cloud`, `crowdstrike_base_url`, `crowdstrike_include_servers`, `crowdstrike_apps`, `crowdstrike_vulnerabilities`, `crowdstrike_full_sync_hours` | `MDM_CROWDSTRIKE_*` | apps/cves true, 24 |

Secrets are redacted wherever config is printed or logged. The `_file`
variants are read once at start (mode 0600 recommended).

---

## 6. Implementer ownership map (7 parallel modules)

Rules for everyone:

1. **Edit only your own directories** (plus your explicit file grants). The
   contract files in §5 are read-only. If a contract is wrong, work around it
   in your package and write it down in your `NOTES.md`; the architect
   resolves it.
2. **Use stubs, not each other.** Calls into another module's package may
   return `core.ErrNotImplemented`. Tests around such calls use
   `testutil.SkipIfNotImplemented`. Prefer hand-written fakes of the core
   interfaces in your `_test.go` files, so your tests pass on their own.
3. **Go standard library only.** No new modules. HTTP clients use `net/http`.
   Tests never touch the network: use `httptest` servers and `testdata/`
   fixtures only.
4. Keep `gofmt -l .` empty and `go build ./... && go vet ./... && go test
   ./...` green after every change. Each package gets a `NOTES.md`
   (behaviour choices, deviations).
5. Port the matching PatchOps tests. Every behaviour listed in a package's
   `doc.go` "Required tests" needs a test.

### M1 — feeds + posture

* **Owns:** `internal/feeds/**`, `internal/posture/**` (including `query/` and
  `posturetest/`).
* **Implements:** `feeds.New/Load` + `core.FeedService`; the pure parsers in
  `feeds/parse.go`; `query.*` (`Parse`, `ParseEntityClause`, `Run`,
  `MatchDevice`, `MatchApp`, `GroupValue`, `Describe`, `Reference`,
  `ReferencedGroups`, `Normalize`); `posture.NewService` +
  `core.PostureService` + `Invalidate`; the engine (`MDMRecords`,
  `AgentRecords`, `DeviceKey`, `AppKey`, `IsMacSystemApp`, `Merge`, `Compute`,
  `Summarize`); the rules (`SanitizeSoftwareRule`, `DefaultSoftwareRules`,
  `EvaluateSoftwareRule`, `DescribeRule`, `SanitizeTrackedPatch`,
  `EvaluateTrackedPatch`, `SanitizeDashboard`, `CoverageWidget`,
  `DefaultDashboards`, `SuggestedWidgets`); `posturetest.SampleFleet`.
* **Allowed imports:** stdlib, `internal/core`. `posture` may also import
  `posture/query`. Tests may also use `testutil` and `posturetest`.
* **Required tests:** see `internal/feeds/doc.go`,
  `internal/posture/doc.go` and `internal/posture/query/doc.go`. These port
  PatchOps `posture.test.mjs`, the query/rules/feeds parts of
  `fleet.test.mjs`, and add a fuzz test for `query.Parse`.
* **Depends on:** M5 (store) only through the `posture.Store` /
  `feeds.StateStore` interfaces; use fakes.

### M2 — patching

* **Owns:** `internal/patching/**`.
* **Implements:** `NewService` + `core.PatchService`, `SanitizeCatalogInput`,
  `Assess`, `SanitizeUpdatePlan`, `EvaluateUpdatePlan`, `NeutralizeCSVCell`,
  the evidence reports.
* **Allowed imports:** stdlib, `internal/core`, `internal/posture/query`.
  Tests also use `testutil` and `posturetest`. Device data comes only through
  `core.PostureService` (fake it in tests).
* **Must not:** enqueue commands, call agents, or execute anything
  (simulation only, D5).
* **Required tests:** see `internal/patching/doc.go` (ports
  `update-plans.test.mjs`, `patch-engine.test.mjs`, and the store "approved
  baselines" test).
* **Depends on:** M1's `query` for plan clauses (skip when not implemented).

### M3 — connectors

* **Owns:** `internal/connectors/**` (`connectors`, `intune`, `jamf`,
  `crowdstrike`) and `contrib/**`.
* **Implements:** `connectors.NewService/Start` + `core.SourceService`;
  `HTTP.Do/GetJSON`, `MapLimit`, `Capability`, `Redact/RedactJSON`;
  `intune.New` (+ `SourceConnector`, `GroupResolver`, `NormalizePlatform`,
  `WindowsName`, `ParseKBOutput`); `jamf.New` (+ `NormalizeComputer`,
  `NormalizeArchitecture`); `crowdstrike.New` (+ `OSVersion`,
  `NormalizeHost`, `AppKind`, `NormalizeVulnerability`). `DarwinToMacMajor`
  is already implemented.
* **Allowed imports:** stdlib, `internal/core`; sub-packages also
  `internal/connectors`.
* **Hard rules:** read-only (GET plus the token POST); credentials never
  logged, stored, returned or embedded in errors; links outside the
  configured host are refused.
* **Required tests:** see `internal/connectors/doc.go` (ports the connector
  tests of `posture.test.mjs` and `fleet.test.mjs`, all against `httptest`).

### M4 — agentapi + agents

* **Owns:** `internal/agentapi/**`, `internal/agentinstall/**`, `agents/**`.
* **File-level grants** (nobody else edits them during the merge):
  `internal/apple/commands/platform.go` + `platform_test.go`, and
  `internal/windows/omadm/platform.go` + `platform_test.go`. Use them to
  route `CommandInstallAgent` / `CommandInstallAgentConfig` to
  `agentinstall` and to add them to `SupportedCommands`; the Apple test's
  count goes from 10 to 12.
* **Implements:** `agentapi.NewService` (`AgentService`,
  `NotificationService`, `AgentDeployer`, `EnrollmentHook`),
  `NewHandler/Register/ServeHTTP`, `ParseCSR`, and the sanitizers;
  `agentinstall.ValidatePackage`, `ApplePayload`, `AgentConfigProfile` and
  `WindowsOps`. On the agents: validate the PowerShell agent on Windows,
  implement `AgentIdentity` in Swift (key, DER CSR, certificate storage,
  SecIdentity lookup) and the uninstall cleanup.
* **Allowed imports:** `agentapi`: stdlib, `core`, `pki`, `identity`.
  `agentinstall`: stdlib, `core`, `plist`. `apple/commands` may additionally
  import `agentinstall`. `omadm` may additionally import `agentinstall`.
* **Required tests:** see `internal/agentapi/doc.go` and
  `internal/agentinstall/doc.go`. Use a real `pki.LocalCA` (testutil keys)
  with an in-test fake `FullStore` or `memory.New()` (skip if the M5 stubs
  are not implemented yet).

### M5 — store + migrations

* **Owns:** `internal/store/**` (`memory`, `postgres`, `storetest`) and
  `migrations/**`.
* **Implements:** every `core.FleetStore` method in
  `internal/store/memory/fleet.go` and `internal/store/postgres/fleet.go`
  (replace the stubs). Also the `DeleteDevice` cascades (agents,
  notifications, actions, remediations with that device ID), deep copies of
  every new slice, map, pointer and `json.RawMessage`, and the clone of the
  new `InstalledApp` fields.
* **Shared suite:** add `storetest/fleet.go` (run it from `storetest.Run`)
  covering every `FleetStore` rule. That includes ordering, conflicts,
  `ErrNotFound`, `ConsumeAgentToken` expiry and limits, `ListDevicesBySerial`
  normalization (placeholders return empty), `ReplaceSourceRecords`
  atomicity and source checks, metric upsert/prune, settings round trip and
  the cascades. Add `check(...)` lines in `postgres_test.go
  TestColumnsMatchSchema` for the 12 new tables.
* **Migrations:** `0004_patchops_merge.sql` is not yet applied anywhere, so M5
  may amend it until the merge ships. Keep the one-column-per-line format.
  `0005+` is for anything later.
* **Allowed imports:** unchanged (memory: `core`; postgres: `core`,
  `migrations`; storetest: `core`).

### M6 — core services wiring + admin API

* **Owns:** `internal/core/service_*.go` (+ their tests and fakes),
  `internal/api/**` except `fleet_routes.go`, `internal/server/**`,
  `internal/config/**`, `cmd/**`, `deploy/**`, `internal/e2e/**`,
  `README.md`, and new user docs under `docs/` (not this file).
* **Implements:**
  * Core: the adoption of `unmanaged` devices and `Deps.EnrollmentHooks` in
    `service_enrollment.go`; refusing commands/unenroll for unmanaged devices.
  * API: every route in `api.FleetRoutes` (`handlers_fleet.go`), with the 501
    rule for nil services. Query errors return `position`. `POST
    /agent-tokens` returns `AgentTokenCreated` with ready install commands.
    The command API body rejects `agent_install` (400). OpenAPI document
    updated.
  * Config: the keys in §5.4.
  * Server: build the stores, `feeds.New` + `Load`, the connectors from config
    + `connectors.NewService` + `Start`, `posture.NewService`,
    `patching.NewService` and `agentapi.NewService`; set them on
    `core.Services`; `agentapi.NewHandler(...).Register(mux)`; background
    feeds refresher; `OnSynced` → `posture.Invalidate`;
    `Deps.EnrollmentHooks = [agentService]`; stop everything in
    `Server.Close`. Update `deploy/` so proxies request client certificates
    on `/agent/v1/`.
* **Allowed imports:** `api`: stdlib, `core` (unchanged). `server` / `cmd`:
  everything.
* **Required tests:** an API test per route against hand-written fakes
  (auth, viewer 403 on writes, 501 when the service is nil, error mapping,
  the query `position`); adoption and hook tests in core; a config parse test
  for every key, including secret redaction in `String()`; and e2e tests
  (agent enroll over real TLS with mTLS using `testutil` keys → heartbeat →
  inventory → device shows `unmanaged` → MDM enroll of the same serial adopts
  it; header mode; the posture endpoint with fake connectors). Skip where
  dependencies are unimplemented.

### M7 — UI

* **Owns:** `web/**`.
* **Implements:** the sidebar and screens of §3.3 in vanilla JS/CSS (no build
  step, no external assets, phone width), using only the routes in
  `api.FleetRoutes` and the existing API. Viewers get read-only screens.
  Every user-supplied string is escaped, and `href`s go through the existing
  safe-href helper. The query builder works from `GET
  posture/query/parse` (`QueryParse.clauses` is the `query.Node` JSON
  documented in `internal/posture/query/query.go`). Charts are SVG; there are
  no third-party logos.
* **Required tests:** extend `web/embed_test.go` and `safehref_test.go` (all
  new routes are reachable in the bundle; no external URLs; escaping
  helpers), plus `internal/e2e/ui_test.go` assertions for the new sidebar
  entries (coordinate with M6, who owns e2e: M7 hands over the expected
  strings in `web/NOTES.md`).

### Dependency order (for integration, not for starting)

All seven modules start at once. M5 unblocks the real-store paths of M1, M2
and M4. M1 unblocks M2's plan evaluation. M6 integrates everyone last; its
own tests use fakes from day one.

---

## 7. Dropped and later

**Dropped** (reasons in §3): Node runtime and hosting (Render, Pages,
`config.js`), PatchOps auth/session/bootstrap owner, `.env` loader, the disk
cache, relay, sample-data mode, mock classic screens (overview, software,
static findings/campaigns/reports/audit), free-form campaigns endpoint,
agent findings endpoint, notification lab, the empty Go agent, POC scaffold,
downloads and zip, brand and third-party logos, `tenant_id`, CORS `*`.

**Later:** signed and notarized macOS pkg and signed MSI (packages for D6); a
shared Go agent; real remediation execution (signed, allowlisted, typed jobs
with hash/publisher validation, as in the PatchOps security model); an
operator role; maintenance windows and deferral policies; dashboard PDF
export (browser print until then); scheduled reports; a theme picker; import
of an existing PatchOps database; ingest authenticated by API token (relay
replacement); NVD or Defender vulnerability feeds; iOS/Android; Windows
Update API integration; redacting `apple_payload`/`windows_ops` of agent
install commands for viewers.

---

## 8. Risks

1. **Behaviour drift in the large ports.** The posture engine, query
   language and connectors are about 3,000 lines of JS. Mitigation: port the
   PatchOps tests first, with the same fixtures and expectations.
2. **Agent identity code is unproven.** The PowerShell CSR and machine-store
   flow needs .NET Framework 4.7.2+ and has not run on Windows yet. The Swift
   `AgentIdentity` (hand-built DER CSR, keychain identity) is written but
   could not be compiled in this environment. Both still need a run on real
   Windows and macOS machines.
3. **mTLS behind proxies.** Header mode requires the proxy to request client
   certificates on `/agent/v1/` while still allowing the enroll call without
   one. A misconfigured proxy silently breaks every agent. Mitigation: deploy
   examples plus an e2e test in header mode.
4. **Token exposure on MDM-driven installs.** The device-bound single-use
   token travels in the MSI command line and in the managed preferences, and
   is stored in the command payload that viewers can read. As built, the
   payload carries an install ticket that is redeemable only after the
   device acknowledged the install, once (see `internal/agentapi/NOTES.md`);
   redaction for viewers is still *later*.
5. **Serial spoofing.** Anyone holding an unbound agent token can enroll a
   fake agent claiming a real serial and attach inventory to that device.
   As built, an unbound token never links an agent to a device that is
   managed or already has an active agent: the claim waits on a placeholder
   device for an admin (Link review, §9 #1), its serial is ignored by the
   posture merge, and MDM adoption of agent-only devices needs a bound token
   or an approval. The agent of an agent-only device joins a Jamf / Intune /
   CrowdStrike record (never an Ordinode MDM device) only when the serial
   matches, exactly one agent claims it and the hostname agrees (with a
   serial-matching token also the hardware model, or nothing
   contradicts). With a serial-matching token the external source wins
   every field and the agent fills gaps; without one ("claim") the device
   is counted once but none of the agent's data is used, it keeps the
   external identity, popups skip it and it is not agent coverage (With /
   Without agent, "No Ordinode Agent", HasAgent, DiscoveredBy, OS updates
   managed_by all use `FleetDevice.AgentActionable`; the agent source is
   listed with `unconfirmed: true`, and the posture CSV says
   "agent (unconfirmed)")
   (`internal/posture/engine.go` joinAgentOnlyDevices). Device-bound tokens are recommended for MDM-managed
   fleets.
6. **Single replica.** The source scheduler, feeds refresh, posture cache and
   enroll rate limit are in-process. This matches Ordinode's existing
   one-replica constraint.
7. **Scale.** Posture is recomputed in memory over every device and record,
   and source records are large JSONB rows (full replace per sync). This is
   fine at PatchOps scale (thousands of devices); very large tenants need
   incremental storage later.
8. **Unstable vendor APIs.** Intune KB reports use the Graph **beta**
   endpoint. CrowdStrike scopes and licensing vary by tenant; a missing scope
   degrades to "no_permission".
9. **Credentials in config.** Connector secrets live in the config file or
   environment. Use `_file` variants and file permissions. The config
   `String()` must redact them.
10. **UI size.** The PatchOps console is 7k lines. Porting it into Ordinode's
    vanilla `app.js` without a build step is the biggest single work item
    (M7).

---

## 9. Integration (done)

After the seven modules landed, the integration resolved the contract
problems they recorded in their `NOTES.md`:

| # | Problem | Resolution |
|---|---|---|
| 1 | No admin routes / console flow for agent link approval | `GET agents/pending-links` (admin only), `POST agents/{id}/link {device_id?}`, `DELETE agents/{id}/pending-link` are in `api.FleetRoutes` (new `AdminOnly` flag) and `openapi.json`. Computers › Agents › *Link review* shows pending claims (approve to a chosen computer / reject, with confirmation), agent-only computers (link / revoke) and recent link decisions from the audit log; the computer record's Agent tab shows the pending state. `internal/e2e/ui_test.go` checks the calls and response shapes. |
| 2 | Pending links stored in a settings document | `core.Agent.PendingLink` (`AgentPendingLink`) and `AgentFilter.PendingLink`; migration `0005` adds the `link_*` columns to `agents`, copies the old `agent.pending_links` document and deletes it. Memory, PostgreSQL and `storetest` cover it. The posture merge ignores the claimed serial of a pending agent. |
| 3 | Evidence reports had no sent/delivered notification counts | `patching.Store` has `ListNotifications`; plan evidence counts sent, delivered and acknowledged notifications of plan members in the plan window, plus `devices_acted`, `deferred` and one count per action. |
| 4 | Legacy rule name patterns lost through the API | `core.SoftwareRule.MacOS/Windows` (`RulePatterns`: list or comma-separated string) are accepted and converted into `detect` conditions by `posture.SanitizeSoftwareRule`. |
| 5 | `detect_source` null vs absent | `core.RuleDetectSource` tri-state: unset (inferred), `crowdstrike`, `off` (null and the old `none` decode as `off`). |
| 6 | `EvaluateSoftwareRule` guessed whether CrowdStrike is connected | `FleetDevice.CrowdStrikeConnected`, set by `posture.Compute`. |
| 7 | Findings filter rejected `status=all` | `core.FindingStatusAll`; the API accepts it (the console's "All statuses" used it). |
| 8 | `lower()` unique indexes depend on the database locale | Migration `0005` rebuilds the Windows identifier, username and update-plan name indexes on `lower(x COLLATE "C")`; the queries use the same expressions, and searches also compare with ASCII folding. 0001–0004 are unchanged. |
| 9 | Agent enroll not atomic | Compensation in `agentapi.Enroll`: until the commit point, a failure deletes the agent and a device created for it, revokes the issued certificate and releases the token use; the policy is read and the install ticket marked before the commit. Tested with failure injection. |
| 10 | `macos_command` embeds the token | Documented on `api.AgentTokenCreated`: shown once, `Cache-Control: no-store`, never stored, logged or audited (API test). |
| 11 | Audit vocabulary | §5.1 and `core.AuditEvent`. |

