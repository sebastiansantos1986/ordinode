# Ordinode

Ordinode is an open-source device management platform for **macOS** (Apple
MDM protocol: SCEP-based enrollment profiles, check-in, command queue, APNs
push) and **Windows** (MS-MDE2 enrollment with Discovery/XCEP/WSTEP and
OMA-DM management over SyncML), written in Go using only the standard
library. It ships as a single binary, `ordinode`, with an admin REST API
(`/api/v1`) and **Ordinode Console**, the embedded admin dashboard (`/ui/`),
backed by an in-memory store for development or PostgreSQL for production.
It also includes the former **PatchOps** product: **Ordinode Agent** (an
optional on-device agent for macOS and Windows), security **Posture** across
MDM, agent and read-only external **Sources** (Microsoft Intune, Jamf Pro,
CrowdStrike Falcon) plus public vulnerability feeds, and **Patching**
(catalog, findings, update plans, evidence reports). Remediation is
simulation-only: Ordinode never executes anything on a device through the
agent.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design, request flows and
module contracts.

## Features

- **macOS**: enrollment profile download per enrollment token, built-in SCEP
  CA for device identities, `Mdm-Signature` verification, check-in
  (Authenticate / TokenUpdate / CheckOut), command queue with NotNow
  handling, APNs push.
- **Windows**: MS-MDE2 discovery, XCEP policy and WSTEP certificate
  enrollment ("Enroll only in device management"), OMA-DM sessions with
  per-operation status/results.
- **Commands** (both platforms): device information, install/remove profile,
  erase, restart, unenroll; macOS also lock, security info, installed apps
  and profile list; Windows raw OMA-DM operations. (Remote lock is not
  supported for Windows in this version.)
- **Profiles**: macOS `.mobileconfig` upload (plain or signed); Windows CSP
  settings (LocURI / format / value). Assign to devices; updates are re-sent
  automatically.
- **Inventory** snapshots, enrollment tokens (single- or multi-use, expiring),
  API tokens, audit log of every change.
- **Console users**: username/password sign-in with `admin` and `viewer`
  (read-only) roles, account lockout and expiring sessions. API tokens stay
  the credential for scripts and automation.
- **Ordinode Console** at `/ui/`: dashboard, computer inventory with
  filters, sorting and mass actions, computer records (inventory categories,
  management commands — lock (macOS) / wipe / restart / unenroll / allow
  re-enrollment — and history), configuration profiles, management commands,
  enrollment invitations, audit log, users and API tokens. No external assets;
  works at phone width.

### Posture, Patching, Agents and Sources

- **Agents** (`agents/windows`, `agents/macos`): a second, optional
  management channel. An agent enrolls once with a short-lived agent
  enrollment token plus a CSR and receives a client certificate from
  Ordinode's CA; every later call (`/agent/v1/heartbeat`, `inventory`,
  `policy`, `notifications`, `renew`) is authenticated with that certificate
  (mTLS). Console: *Computers › Agents* (tokens with ready-to-copy install
  commands, agent list, revoke). MDM can install the agent
  (`POST /api/v1/devices/{id}/actions/install-agent`, or automatically after
  enrollment when *Agent settings › auto install* and a signed package are
  configured). A device seen only by an agent has status `unmanaged`
  ("Agent only"); MDM commands and unenroll are refused for it (409).
- **Posture** (*Security posture*): every device merged by serial number from
  Ordinode MDM, Ordinode Agent and the external sources, with OS currency
  (Apple SOFA, Microsoft MSRC, CISA KEV), encryption, check-in age, software
  rules, tracked Windows KBs, CVEs and a risk score. Dashboards, the Explore
  query language (`e/ Device f/ Platform = "macos"`), vulnerabilities and a
  CSV export.
- **Patching** (*Patch management*): approved versions in the patch catalog,
  findings (installed apps behind the catalog), simulation-only remediation
  drafts and end-user notifications, update plans rolled out in rings and
  tracked from inventory, and **evidence reports** (posture or update plan;
  JSON or CSV, `GET /api/v1/reports/evidence?kind=…&format=csv`).
- **Sources** (*Settings › Integrations & sources*): read-only Intune, Jamf
  Pro and CrowdStrike connectors, configured only through config/env (the
  console shows configured / not configured, never a credential). They sync
  every `posture_sync_minutes`; **Sync now** is `POST /api/v1/sources/sync`
  (background) or `POST /api/v1/posture/sync` (waits and recomputes); the
  feeds refresh daily or on `POST /api/v1/feeds/refresh`. Every change is
  audited.

## Quick start (in-memory store)

Requires Go 1.24.

```sh
make run
# = MDM_SERVER_URL=http://localhost:8080 MDM_ADMIN_TOKEN=dev-admin-token-change-me ./bin/ordinode
```

Open <http://localhost:8080/ui/>. On a fresh server the console asks you to
**create the first admin account**: paste the bootstrap token
(`dev-admin-token-change-me`) once and choose a username and password. After
that you sign in with that username and password (see *Signing in* below).
Everything is lost when the process exits. The CA is created in `./data/ca`.
The session cookie is `Secure`, so use HTTPS — or `localhost`, which
browsers treat as secure — when you sign in with a password.

Real devices need HTTPS with a certificate they trust and, for macOS, an APNs
push certificate — see below. For quick experiments on a LAN you can let the
server issue its own TLS certificate (`MDM_TLS_AUTO=true`), but devices will
then need the CA (`data/ca/ca.crt`) installed as trusted.

```sh
make build          # bin/ordinode (= go build -o bin/ordinode ./cmd/ordinode)
make test vet       # tests and go vet
make check          # vet + test + gofmt check
./bin/ordinode -version
./bin/ordinode -config /etc/ordinode/config.json
```

Health checks: `GET /healthz` (liveness, plain `ok`) and `GET /api/v1/health`
(JSON, pings the store, 503 when degraded). Both are unauthenticated.

## Production setup

### 1. Build with PostgreSQL

The default binary contains only the in-memory store. The PostgreSQL driver
(pgx) is the single third-party dependency and is compiled in with a build
tag:

```sh
make build-postgres      # go get pgx into a private bin/go.postgres.mod, build -tags postgres
```

Starting a binary built without the tag with `MDM_STORE=postgres` fails with
a message saying so. The schema is migrated automatically at startup. (Upgrading from a version without console users applies
`0003_users_sessions.sql`, which only adds the `users` and `sessions`
tables.)

Docker (needs network access during the build to fetch pgx):

```sh
export MDM_SERVER_URL=https://mdm.example.com
export MDM_ADMIN_TOKEN=$(openssl rand -hex 24)
export POSTGRES_PASSWORD=$(openssl rand -hex 24)
export MDM_CLIENT_CERT_PROXY_SECRET=$(openssl rand -hex 32)   # shared with the proxy
docker compose -f deploy/docker-compose.yml up -d --build                 # mdm + postgres
MDM_DOMAIN=mdm.example.com MDM_ENROLL_DOMAIN=enterpriseenrollment.example.com \
  docker compose -f deploy/docker-compose.yml --profile proxy up -d       # + Caddy on :443
```

`deploy/` also contains `config.example.json`, a `Caddyfile` and an
`nginx.conf.example`. The image runs as an unprivileged user (distroless
`nonroot`).

**Memory.** Give the server a container memory limit and a Go soft limit
(`deploy/docker-compose.yml`: `mem_limit` / `memswap_limit` default `8g`,
`GOMEMLIMIT` default `6GiB`; override with `MDM_MEM_LIMIT` and `GOMEMLIMIT`).
Most of the memory goes to the external sources: a CrowdStrike tenant at the
connector caps (500,000 apps, 250,000 Spotlight findings) plus Intune and
Jamf needs 1-2 GiB live, with peaks while a source syncs. Keep `GOMEMLIMIT`
about 1-1.5 GiB below `mem_limit`. Without `GOMEMLIMIT` the server sets its
soft limit to 85% of the container limit and logs it at start ("memory
limit"); with neither it logs a warning. Without a limit the Go heap may
grow to twice its live data, and on a small VM the kernel thrashes before
the OOM killer runs.

**Run exactly one replica.** Windows OMA-DM session state (and the macOS
NotNow bookkeeping) is kept in process memory, so this version must run as a
single instance; do not scale it horizontally or put several instances
behind a load balancer.

### 2. DNS and TLS

- Pick the external base URL, e.g. `https://mdm.example.com`, and set
  `MDM_SERVER_URL`. Every URL given to devices is derived from it.
- Devices must trust the server certificate: use a certificate from a public
  CA (Let's Encrypt via Caddy is easiest). Plain HTTP only works for Ordinode Console
  and API during development.
- **Windows discovery**: when a user types `user@example.com`, Windows looks
  up `https://enterpriseenrollment.example.com/EnrollmentServer/Discovery.svc`.
  Point `enterpriseenrollment.<email domain>` at the server (CNAME) and
  include it in the TLS certificate. Without it, users must type the server
  address by hand.
- **Client certificates**: Windows authenticates every OMA-DM session with
  the device certificate issued at enrollment (macOS normally signs requests
  with `Mdm-Signature` instead). Either
  - terminate TLS in `ordinode` (`MDM_TLS_CERT`/`MDM_TLS_KEY`), which requests
    an optional client certificate (`client_cert_mode=tls`), or
  - terminate TLS at a reverse proxy that *requests* (not verifies) a client
    certificate and forwards it in a header, and set
    `MDM_CLIENT_CERT_HEADER` (`client_cert_mode=header`) plus
    `MDM_CLIENT_CERT_PROXY_SECRET`. Supported encodings: URL-escaped PEM
    (nginx `$ssl_client_escaped_cert`), base64 DER (Caddy
    `{http.request.tls.client.certificate_der_base64}`), Envoy XFCC.
    `ordinode` verifies the certificate against its own CA.
    The proxy must send the shared secret in `X-MDM-Proxy-Secret`
    (`MDM_CLIENT_CERT_PROXY_SECRET_HEADER`) on every request and overwrite
    or strip any client-supplied copy of both headers; requests without the
    correct secret are treated as carrying no client certificate.
    `MDM_TRUSTED_PROXIES` can additionally restrict the source address.
    Header mode cannot be combined with `MDM_TLS_CERT`/`MDM_TLS_AUTO`.
    **Still make `ordinode` reachable only through the proxy** (bind it to
    localhost or a private network). See `deploy/Caddyfile` and
    `deploy/nginx.conf.example`.

### 3. Apple push certificate (APNs)

macOS enrollment is disabled until a push certificate is configured (the
profile download answers 503). Apple issues MDM push certificates only for
a CSR signed by an "MDM vendor" certificate:

1. Generate a key and CSR for the push certificate:
   `openssl req -new -newkey rsa:2048 -nodes -keyout push.key -out push.csr -subj "/CN=mdm-push"`.
2. Have the CSR signed by an MDM vendor certificate. Either use your own
   (Apple Developer Enterprise Program → "MDM CSR" certificate type) and
   produce the `plist` request format that Apple's portal expects (base64
   plist containing the CSR, the vendor signature and the vendor chain), or
   use a vendor CSR-signing service offered by an MDM vendor.
3. Upload the signed request at <https://identity.apple.com> (Apple Push
   Certificates Portal) with a Managed Apple Account or Apple ID owned by
   your organization, and download the resulting certificate.
4. Convert it to PEM (`openssl x509 -inform der -in MDM_*.pem -out push.pem`
   if it is DER) and set `MDM_APNS_CERT=push.pem`, `MDM_APNS_KEY=push.key`.
   The topic (`com.apple.mgmt.External.<uuid>`) is read from the
   certificate.
5. **Renew, don't recreate**, the certificate every year with the same Apple
   account: a new certificate has a new topic and every enrolled Mac would
   have to re-enroll.

`MDM_APNS_SANDBOX=true` switches to the APNs development gateway (only for
development push certificates).

### 4. Enroll devices

In Ordinode Console, open **Computers › Enrollment invitations**, create an
invitation (enrollment token), and copy the secret (shown once).

- **macOS**: open the profile download link (`/mdm/apple/enroll?token=…`) in
  Safari on the Mac, then install it under System Settings › General ›
  Device Management.
- **Windows**: Settings › Accounts › Access work or school › **Enroll only in
  device management**; enter any email address at your domain (or the server
  address when asked), then any user name and the token secret as password.
  The `ms-device-enrollment:` link shown in Ordinode Console does the same.

By default the enrollment profile is signed with the server CA. Set
`MDM_PROFILE_SIGNING_CERT`/`MDM_PROFILE_SIGNING_KEY` to sign it with a
publicly trusted certificate instead, so macOS shows it as verified.

## Signing in

Ordinode Console accepts two kinds of credentials:

- **Username and password** (console users) — the normal way for people.
- **API tokens** — for scripts, CI and other automation, sent as
  `Authorization: Bearer <token>`. The console also has a *Sign in with an
  API token instead* link (the token is then kept only in that browser tab).
  The bootstrap token `MDM_ADMIN_TOKEN` is an API token that always works.

**First admin account.** While no console user exists, the console shows
*Create the first admin account*: it asks for the bootstrap token once, then
for a username, display name and password. The same can be done with the
API, which only works while no user exists (409 afterwards):

```sh
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -X POST -d '{"username":"admin","display_name":"Admin","password":"a long passphrase"}' \
  https://mdm.example.com/api/v1/auth/setup
```

**Users** are managed under **Settings › Users** (admins only): create a user
with an initial password, change the role, reset the password, disable or
enable, delete. Every action asks for confirmation. Nobody can disable or
delete their own account, and the last enabled admin cannot be demoted,
disabled or deleted. Everyone can change their own password from the user
menu (top right › *Change password*).

**Roles.**

| | viewer | admin | API token | bootstrap token |
|---|---|---|---|---|
| Read everything (`GET`) | yes | yes | yes | yes |
| Change devices, profiles, commands, invitations | no | yes | yes | yes |
| Manage API tokens and users | no | yes | no | yes |
| Own password / sign-out | yes | yes | – | – |

Viewers see the console with action buttons disabled ("Viewers have
read-only access"); the API answers 403 to their writes.

**Passwords and sessions.** Usernames are 3–64 characters of
`a–z 0–9 . _ @ -` (case-insensitive). Passwords must be 12–256 characters
and differ from the username; they are stored as PBKDF2-HMAC-SHA256 hashes
(600,000 iterations, 16-byte salt). Five failed sign-ins in a row lock the
account for 15 minutes, each further failure doubles the lock (up to 24
hours); a successful sign-in or an admin password reset clears it. Sign-in
is also limited to 10 attempts per minute per client IP. A session lasts at
most 12 hours and ends after 2 hours without activity. Changing or resetting
a password, or disabling the user, signs that user out everywhere.

## Security model

- **Admin access.** People sign in with username and password (see
  *Signing in*); scripts use API tokens. Creating, listing and revoking API
  tokens (`/api/v1/api-tokens`) and managing users (`/api/v1/users`) needs the
  bootstrap token (`MDM_ADMIN_TOKEN`) or an admin user; API tokens get 403
  `forbidden`, so a leaked API token cannot mint further tokens or accounts.
  API tokens can use every other admin endpoint. They always expire: 90 days
  by default, at most 365 days. The name `bootstrap` is reserved. In the
  audit log the bootstrap token appears as `api:bootstrap`, API tokens as
  `api:token:<token id>` (the name is recorded in the `api_token.created`
  event; Ordinode Console shows it next to the actor) and console users as
  `user:<user id>`. Sign-ins, failed sign-ins, lockouts, sign-outs, user
  changes and password changes are audited.
- **Console sessions** use the cookie `__Host-ordinode_session` (`Secure`,
  `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`). The server stores
  only the SHA-256 of the session token. As defense in depth against CSRF,
  every cookie-authenticated request other than GET/HEAD/OPTIONS must send
  `X-Requested-With: ordinode` and an `Origin` (or `Referer`) equal to the
  server's own origin (`MDM_SERVER_URL` or the request host); otherwise 403.
  Sign-in failures all look the same (401 "invalid username or password",
  similar timing for unknown users); a locked account or an exhausted
  per-IP limit answers 429 with `Retry-After`. Behind a reverse proxy the
  client IP for the limit is the last `X-Forwarded-For` entry, trusted only
  on requests that carry the proxy secret.
- **macOS device requests** must carry a valid `Mdm-Signature` (the
  enrollment profile sets `SignMessage`); check-in and connect requests
  without it are rejected, even when a TLS/proxy client certificate is
  present. Allowing mTLS-only identity is an explicit opt-in
  (`MDM_APPLE_ALLOW_MTLS_IDENTITY=true`, off by default) for setups whose
  devices cannot send `Mdm-Signature`; the client certificate (TLS or proxy
  header) then identifies the Mac. Leave it off unless you know you need it.
- **Windows device requests** are authenticated with the device's client
  certificate, verified against the server CA. Behind a proxy the
  certificate header is honoured only on requests that carry the proxy
  secret (`MDM_CLIENT_CERT_PROXY_SECRET`, see *DNS and TLS*).
- **Re-enrollment needs approval.** A device that is still enrolled (its
  certificate is valid and not revoked) cannot be taken over by a new
  enrollment presenting the same identifier (Apple UDID / Windows DeviceID),
  even with a valid enrollment secret. When you re-enroll such a device
  yourself (reinstall, reset), first click **Allow re-enrollment** on the
  computer record (Management tab) (`POST /api/v1/devices/{id}/allow-reenroll`): the next
  enrollment with that identifier within 24 hours replaces the current
  certificate. The approval is one-shot and audited
  (`device.reenroll_allowed`). Unenrolled and deleted devices can enroll
  again without approval.
- **Unenroll** (Console button or `POST /api/v1/devices/{id}/unenroll`) first
  tells the device to remove management (macOS: removes the enrollment
  profile and with it every managed profile; Windows: DMClient unenroll) and
  sets the status to `unenrolling`. When the device answers (command result,
  macOS CheckOut, Windows unenroll alert) the device becomes `unenrolled`:
  pending commands are canceled and its certificates revoked. A device that
  never answers is finished after 72 hours. **Delete** removes the record
  immediately without contacting the device.
- **Remote lock is not supported for Windows** in this version (the API
  answers 400 and Ordinode Console disables it); use Erase for a lost PC. macOS lock
  requires a 6-digit PIN; erasing a Mac asks you to type the device name.
- **Limits**: request bodies ≤ 32 MiB; profile payloads (decoded
  `.mobileconfig` or Windows settings) ≤ 1 MiB (413 `request_too_large`).

### Ordinode Agent security model

- **No shared secrets.** There is no fleet-wide enrollment token, bearer
  token or relay token. An agent enrollment token is per purpose, expires
  (24 h by default, 30 days at most), can be limited in uses and can be
  bound to one device. Its secret is shown once, stored only as a SHA-256,
  and is separate from MDM enrollment tokens (one can never be used as the
  other).
- **Certificate identity.** `POST /agent/v1/enroll` is the only agent call
  without a client certificate: it takes the token plus a PKCS#10 CSR (ECDSA
  P-256/P-384 or RSA ≥ 2048; the key never leaves the device) and returns an
  `agent-identity` certificate (90 days, renewable via `/agent/v1/renew`).
  Every other call must present that certificate, verified against
  Ordinode's CA *and* the agent template: MDM identity certificates are
  refused on the agent API and agent certificates never identify an MDM
  device. Revoking an agent (`POST /api/v1/agents/{id}/revoke`) revokes its
  certificate; requests then answer 401.
- **mTLS in both deployment modes.** With `tls`/`tls_auto` Ordinode requests
  (does not require) client certificates itself; behind a proxy
  (`MDM_CLIENT_CERT_HEADER`) the proxy must request the client certificate
  at the TLS handshake and forward it for `/agent/v1/` exactly as for the
  Windows MDM endpoints, with the proxy secret (see `deploy/Caddyfile` and
  `deploy/nginx.conf.example`). Never set the proxy to *require* a client
  certificate: enrollment must work without one.
- **Serial-number spoofing.** Whoever holds an unbound token could claim any
  serial number. Therefore an agent is linked to an existing device only
  through a token bound to that device (`device_id` when creating the token;
  MDM-driven installs always use one), and an MDM enrollment adopts an
  agent-only device with the same serial only when every agent on it used a
  token bound to it or an admin approved it (**Allow re-enrollment** on the
  agent-only device). Otherwise both records stay separate (posture still
  shows them side by side by serial) and `device.adoption_refused` is
  audited. An agent that claims the serial of an existing device without a
  bound token reports to a placeholder record and waits for a decision:
  `GET /api/v1/agents/pending-links`, approve with
  `POST /api/v1/agents/{id}/link` (`{"device_id": …}`, also used to link an
  agent-only device after the fact), reject with
  `DELETE /api/v1/agents/{id}/pending-link`. MDM data stays authoritative
  for MDM devices. For MDM-managed
  fleets, deploy the agent through MDM or with device-bound tokens.
- **Simulation only.** Notifications and remediation drafts record what an
  admin or user chose; nothing installs, schedules, defers or restarts
  anything on a device.
- **Agent input is untrusted.** Every string and list an agent sends is
  sanitized and bounded (NUL bytes and invalid UTF-8 removed; ≤ 5,000 apps,
  ≤ 8 MiB per request); `POST /agent/v1/enroll` is rate limited per IP and
  failures are audited without the secret.
- **Connector credentials** (Intune, Jamf, CrowdStrike) come only from config
  or `*_FILE` files, are never stored in the database, never returned by the
  API and redacted in every log line and config dump. Connectors only read.

## Configuration

Configuration is read from defaults, then an optional JSON file
(`-config file.json` or `MDM_CONFIG_FILE`), then environment variables
(highest precedence). Unknown JSON keys and invalid values are rejected at
startup with a message naming the setting.

| Env var | JSON key | Default | Meaning |
|---|---|---|---|
| `MDM_CONFIG_FILE` | – | | JSON config file (the `-config` flag wins) |
| `MDM_LISTEN_ADDR` | `listen_addr` | `:8080` | listen address |
| `MDM_SERVER_URL` | `server_url` | **required** | external base URL, e.g. `https://mdm.example.com` |
| `MDM_DATA_DIR` | `data_dir` | `./data` | state directory |
| `MDM_CA_DIR` | `ca_dir` | `<data_dir>/ca` | CA certificate and key (`ca.crt`, `ca.key`), created on first start — back it up |
| `MDM_STORE` | `store` | `memory` | `memory` or `postgres` |
| `MDM_POSTGRES_DSN` | `postgres_dsn` | | e.g. `postgres://mdm:pw@db:5432/mdm?sslmode=disable` |
| `MDM_TLS_CERT` / `MDM_TLS_KEY` | `tls_cert` / `tls_key` | | serve HTTPS with this PEM certificate/key |
| `MDM_TLS_AUTO` | `tls_auto` | `false` | serve HTTPS with a certificate issued by the server CA for the `server_url` host |
| `MDM_CLIENT_CERT_MODE` | `client_cert_mode` | `header` if a header is set, else `tls` | `tls`: request client certs on our TLS listener; `header`: trust the proxy header |
| `MDM_CLIENT_CERT_HEADER` | `client_cert_header` | | header carrying the client certificate from a trusted proxy |
| `MDM_CLIENT_CERT_PROXY_SECRET` | `client_cert_proxy_secret` | | shared secret the proxy sends on every request; **required in header mode** (≥ 16 chars) |
| `MDM_CLIENT_CERT_PROXY_SECRET_HEADER` | `client_cert_proxy_secret_header` | `X-MDM-Proxy-Secret` | header carrying the proxy secret (must differ from `client_cert_header`) |
| `MDM_TRUSTED_PROXIES` | `trusted_proxies` | | optional comma-separated IPs/CIDRs the proxy connects from; other sources never get header certificates |
| `MDM_ADMIN_TOKEN` | `admin_token` | | bootstrap admin bearer token (≥ 16 chars); creates the first admin account and can always manage API tokens and users |
| `MDM_APNS_CERT` / `MDM_APNS_KEY` | `apns_cert` / `apns_key` | | APNs MDM push certificate and key (PEM) |
| `MDM_APNS_SANDBOX` | `apns_sandbox` | `false` | use the APNs development gateway |
| `MDM_PROFILE_SIGNING_CERT` / `MDM_PROFILE_SIGNING_KEY` | `profile_signing_cert` / `profile_signing_key` | | PEM certificate (+ chain) and key that sign the enrollment profile instead of the CA |
| `MDM_APPLE_ALLOW_MTLS_IDENTITY` | `apple_allow_mtls_identity` | `false` | let macOS check-in/connect requests without `Mdm-Signature` authenticate by their client certificate alone (see *Security model*; leave off) |
| `MDM_SIGN_PROFILES` | `sign_profiles` | `true` | sign the enrollment profile with the CA (when no signing cert is set) |
| `MDM_ORG_NAME` | `org_name` | `MDM` | organization shown in profiles and on Windows |
| `MDM_WINDOWS_PROVIDER_ID` | `windows_provider_id` | `mdm` | DMClient provider ID |
| `MDM_WINDOWS_POLL_MINUTES` | `windows_poll_minutes` | `0` (built-in default) | Windows check-in interval |
| `MDM_LOG_LEVEL` | `log_level` | `info` | `debug`, `info`, `warn`, `error` |
| `MDM_LOG_FORMAT` | `log_format` | `text` | `text` or `json` (log/slog) |

Ordinode Agent, posture, feeds and the read-only connectors (all optional;
each secret also has a `_FILE` / `_file` variant read once at start — use
mode 0600; setting both is an error):

| Env var | JSON key | Default | Meaning |
|---|---|---|---|
| `MDM_AGENT_API` | `agent_api` | `true` | serve the agent API under `/agent/v1/` |
| `MDM_POSTURE_STALE_DAYS` | `posture_stale_days` | `14` | days without check-in before a device is stale (1–365) |
| `MDM_POSTURE_SYNC_MINUTES` | `posture_sync_minutes` | `30` | connector sync interval (5–1440) |
| `MDM_POSTURE_MIN_MACOS` / `MDM_POSTURE_LATEST_MACOS` | `posture_min_macos` / `posture_latest_macos` | | minimum macOS version to flag below / override of the latest version |
| `MDM_POSTURE_MIN_WINDOWS_BUILD` / `MDM_POSTURE_LATEST_WINDOWS_BUILD` | `posture_min_windows_build` / `posture_latest_windows_build` | `22000` / feeds | Windows build thresholds |
| `MDM_POSTURE_TIMEZONE` | `posture_timezone` | local | IANA zone of the daily history |
| `MDM_CVE_FEEDS` | `cve_feeds` | `true` | download Apple SOFA, Microsoft MSRC and CISA KEV (set `false` for air-gapped servers) |
| `MDM_CVE_MSRC_MONTHS` / `MDM_CVE_REFRESH_HOURS` | `cve_msrc_months` / `cve_refresh_hours` | `36` / `24` | MSRC months indexed (1–36) / refresh interval (1–720 h) |
| `MDM_INTUNE_TENANT_ID`, `MDM_INTUNE_CLIENT_ID`, `MDM_INTUNE_CLIENT_SECRET(_FILE)` | `intune_tenant_id`, `intune_client_id`, `intune_client_secret(_file)` | | Entra app (DeviceManagementManagedDevices.Read.All); all three or none |
| `MDM_INTUNE_INCLUDE_APPS` / `MDM_INTUNE_APP_CONCURRENCY` / `MDM_INTUNE_KB_SCRIPT_ID` | `intune_include_apps` / `intune_app_concurrency` / `intune_kb_script_id` | `true` / `4` / | discovered apps / parallel calls (1–10) / Remediation GUID for exact KB lists |
| `MDM_JAMF_URL` | `jamf_url` | | `https://yourcompany.jamfcloud.com` |
| `MDM_JAMF_CLIENT_ID`, `MDM_JAMF_CLIENT_SECRET(_FILE)` | `jamf_client_id`, `jamf_client_secret(_file)` | | API client with "Read Computers" (preferred) |
| `MDM_JAMF_USERNAME`, `MDM_JAMF_PASSWORD(_FILE)` | `jamf_username`, `jamf_password(_file)` | | standard account (fallback) |
| `MDM_JAMF_PAGE_SIZE` | `jamf_page_size` | `200` | 50–1000 |
| `MDM_CROWDSTRIKE_CLIENT_ID`, `MDM_CROWDSTRIKE_CLIENT_SECRET(_FILE)` | `crowdstrike_client_id`, `crowdstrike_client_secret(_file)` | | Falcon API client (Hosts: Read; optional Assets: Read, Vulnerabilities: Read) |
| `MDM_CROWDSTRIKE_CLOUD` / `MDM_CROWDSTRIKE_BASE_URL` | `crowdstrike_cloud` / `crowdstrike_base_url` | autodetect | `us-1`, `us-2`, `eu-1`, `us-gov-1`, `us-gov-2` / explicit https URL |
| `MDM_CROWDSTRIKE_INCLUDE_SERVERS` | `crowdstrike_include_servers` | `false` | also servers and domain controllers |
| `MDM_CROWDSTRIKE_APPS` / `MDM_CROWDSTRIKE_VULNERABILITIES` | `crowdstrike_apps` / `crowdstrike_vulnerabilities` | `true` / `true` | installed apps / Spotlight CVEs |
| `MDM_CROWDSTRIKE_FULL_SYNC_HOURS` | `crowdstrike_full_sync_hours` | `24` | full apps/CVE refresh (1–168 h) |
| `MDM_DEMO_DATA_DIR` | `demo_data_dir` | | read all three sources from `jamf.json`, `intune.json`, `crowdstrike.json` in this directory instead of the vendor APIs (synthetic demo data from `cmd/demo-data`, see [docs/DEMO-DATA.md](docs/DEMO-DATA.md)); refused together with any live connector setting, `MDM_JAMF_DEPLOY`, `MDM_INTUNE_WRITE` or `MDM_APP_PATCHING_TOOLS` |
| `MDM_JAMF_FILE` / `MDM_INTUNE_FILE` / `MDM_CROWDSTRIKE_FILE` | `jamf_file` / `intune_file` / `crowdstrike_file` | | one source from a file (overrides the file in `MDM_DEMO_DATA_DIR`) |

Logs never contain secrets: request logs include the path but not the
query string (the profile download URL carries the token secret), and the
configuration is logged with every secret redacted.

## Admin API

All endpoints under `/api/v1/` except `/health`, `/openapi.json` and the
sign-in endpoints (`POST /auth/login`, `POST /auth/logout`,
`GET /auth/setup`) require authentication. **For scripts and automation use
`Authorization: Bearer <token>`** (the bootstrap token or an API token
created in Ordinode Console under Settings › API tokens); bearer requests
need no CSRF headers. The console itself uses the session cookie from
`POST /api/v1/auth/login`. Request bodies are JSON and need
`Content-Type: application/json` (415 otherwise). The full endpoint list is
in [internal/api/doc.go](internal/api/doc.go); an OpenAPI 3.1 description
is served at `/api/v1/openapi.json`. Examples:

```sh
# List devices
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" http://localhost:8080/api/v1/devices

# Create a single-use macOS enrollment token (the secret is shown once)
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -X POST -d '{"description":"lab","platform":"macos","max_uses":1}' \
  http://localhost:8080/api/v1/enrollment-tokens

# Create an API token for automation (bootstrap token or admin user; expires in 90 days by default)
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -X POST -d '{"name":"ci"}' http://localhost:8080/api/v1/api-tokens

# Queue a restart, then approve a re-enrollment of a device
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -X POST -d '{"type":"RestartDevice"}' http://localhost:8080/api/v1/devices/$DEVICE_ID/commands
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" -X POST \
  http://localhost:8080/api/v1/devices/$DEVICE_ID/allow-reenroll

# Upload a .mobileconfig as is (≤ 1 MiB)
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" -H 'Content-Type: application/x-apple-aspen-config' \
  --data-binary @wifi.mobileconfig 'http://localhost:8080/api/v1/profiles?name=Wi-Fi'

# Audit events of the bootstrap token
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" 'http://localhost:8080/api/v1/audit?actor=api:bootstrap&limit=20'

# Create a read-only console user (bootstrap token or admin user)
curl -H "Authorization: Bearer $MDM_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -X POST -d '{"username":"jane","display_name":"Jane","role":"viewer","password":"initial passphrase"}' \
  http://localhost:8080/api/v1/users
```

## Limitations

- **Single replica only**: Windows OMA-DM session state (and macOS NotNow
  bookkeeping) is kept in process memory. This version must run as exactly
  one instance.
- Remote lock is macOS only (not supported for Windows).
- No Apple Automated Device Enrollment (ADE/DEP), Declarative Device
  Management, user channel or bootstrap tokens; no Windows Autopilot, Entra
  ID (federated) enrollment, WNS push or MSI app deployment yet. Windows
  devices are reached on their next scheduled poll.
- Certificate renewal: macOS SCEP renewal (RenewalReq signed with the
  current identity) rebinds the device to the new certificate. Windows
  WSTEP renewal is not implemented; a Windows device whose certificate
  expires must re-enroll (no approval is needed once the old certificate
  has expired).
- The in-memory store loses everything on restart; it is for development.
- The source scheduler, feed refresher, posture cache and agent enroll rate
  limit are in-process (another reason for one replica). Signed agent
  packages (pkg/MSI) for MDM-driven installs are not shipped yet; real
  remediation execution is out of scope (simulation only).
