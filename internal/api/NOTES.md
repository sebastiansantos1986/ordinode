# internal/api — implementer notes

## Deviations / additions to the contract in doc.go

* **Unauthenticated endpoints**: `GET /api/v1/health` and `GET /api/v1/openapi.json`
  (doc.go says every endpoint requires auth; the task brief asked for an
  unauthenticated health check, and the OpenAPI document contains no secrets).
  Everything else, including unknown paths below `/api/v1/`, answers 401 before
  routing.
* **Device actions** (`POST /devices/{id}/actions/{lock,wipe,restart,refresh-inventory}`)
  are convenience wrappers around `Commands.Enqueue`; the documented
  `POST /devices/{id}/commands` remains the canonical way. `refresh-inventory`
  queues DeviceInformation, SecurityInfo, InstalledApplicationList, ProfileList
  on macOS and DeviceInformation on Windows, returning `{"items":[...]}`.
* **Extra error codes**: `forbidden` (403, API token management by a
  non-bootstrap caller), `request_too_large` (413, body > 32 MiB, or a
  profile payload > 1 MiB: raw upload body, decoded `mobileconfig`, or the
  sum of Windows items' LocURI+data; JSON profile bodies are cut at 2 MiB) and
  `unsupported_media_type` (415, a body that is not `application/json`, or for
  profiles not JSON / `application/x-apple-aspen-config` /
  `application/octet-stream`). doc.go's code list has no entry for these cases.
* **EnrollmentTokenCreated** cannot gain fields (frozen type), so the response
  uses an unexported wrapper that embeds it and adds `windows_discovery_url`
  and `windows_username` (wire format is a strict superset).
* `GET /devices` accepts `?q=` as an alias of `?search=`; `status` for commands
  may be repeated and/or comma separated.
* Unpaginated lists (`/devices/{id}/enrollments`, `.../assignments`) return
  the ListResponse envelope with `"next_offset": null`.
* `GET /devices/{id}/assignments` and `/profiles/{id}/assignments` look the
  parent up first so unknown IDs answer 404 instead of an empty list.
* `POST /enrollment-tokens` accepts an empty body (any platform, unlimited).
* HEAD is accepted wherever GET is.
* `GET /info` returns Info plus `actor` and `can_manage_api_tokens` (wrapper
  type; Info itself is unchanged) so the UI can hide token management.
* `POST /devices/{id}/allow-reenroll` -> 200 with the device (its
  `reenroll_allowed_until` set), via `Services.AllowReenroll`; 501 when
  `Services.Devices` is not a `core.ReenrollApprover`. Optional empty JSON
  body.

## Auth

Audit actor for API tokens is `api:token:<APIToken.ID>` (deviates from the
`"api:<APIToken.Name>"` comment in core/context.go and doc.go's original
text): names are admin-chosen, so a token named "bootstrap" or after another
token could spoof the audit trail. The name stays visible in the
`api_token.created` event details. Creating a token named "bootstrap" (any
case) is rejected (400).

API token management (`GET/POST /api-tokens`, `DELETE /api-tokens/{id}`) is
limited to the bootstrap token and admin console users (403 `forbidden` for
API tokens and viewers). It used to be bootstrap-only; admin users were added
so that a team does not have to share the bootstrap token. Tokens created without `expires_at` get
now+90 days; `expires_at` beyond now+365 days (+1h clock-skew slack) -> 400.

The bootstrap token is compared as SHA-256 digests with
`crypto/subtle.ConstantTimeCompare` (no length leak). API tokens go through
`APITokens.Authenticate` (which hashes/looks up). Authenticate returning
ErrUnauthorized or ErrNotFound -> 401; any other error -> 500 (logged, never
shown). 5xx messages are always "internal error"; 501 is "not implemented".

## OpenAPI

`openapi.json` (OpenAPI 3.1) is hand-maintained and embedded. Tests check it
parses, every `$ref` resolves, every doc.go endpoint is described, and every
described operation is actually routed.

## E2E follow-ups (internal/e2e, not owned by api)

Required by the changes above:

1. `misc_test.go` `TestAPITokens`: the audit query `"/audit?actor=api:ci"`
   must become `"/audit?actor=api:token:"+created.Token.ID` (and the error
   message accordingly). Optionally assert that the API token gets 403 on
   `POST /api-tokens` and `GET /api-tokens`.
2. `ui_test.go` `TestUI`: app.js now calls
   `POST /devices/{param}/allow-reenroll` (resolved to the Windows device,
   answers 200) — no change needed as long as core's AllowReenroll is
   wired; it is ranked with the other POSTs. The UI no longer calls
   `/api-tokens` unless `/info` says `can_manage_api_tokens` (the e2e runs as
   bootstrap, so the call sites are still exercised). New UI query:
   `/devices` with `status=` — add `"status=unenrolling&limit=100"` to
   `uiQueries["/devices"]` if you want it covered.
3. Any e2e that creates API tokens with `"expires_at": nil` now gets a
   90-day expiry (still 201); nothing asserts `expires_at == nil` today.
4. Not caused by api, but seen in the same run: `windows_test.go`
   `TestWindowsFlow/Lock` expects 201 for a Windows DeviceLock (now 400 by
   design: Windows lock unsupported), and `TestBehindProxy` must set
   `MDM_CLIENT_CERT_PROXY_SECRET` and send `X-MDM-Proxy-Secret`.

## Console users (username/password sign-in)

* Users, sessions and the password/lockout policy live in core
  (`core.UserService`, `service_user.go`); the API only does transport:
  cookie, CSRF checks, roles, rate limit. `Services.Users` is optional:
  without it the sign-in endpoints answer 501 and `GET /auth/setup` says
  `needs_setup: false`.
* Session cookie `__Host-ordinode_session`: `Secure`, `HttpOnly`,
  `SameSite=Strict`, `Path=/`, no `Domain`, `Max-Age` = remaining absolute
  lifetime (12 h). The value is a 32-byte random token; the store keeps only
  its SHA-256. Sessions also end after 2 h without a request (sliding;
  `LastSeenAt` is written at most every 30 s).
* Precedence: an `Authorization` header always wins; a bad bearer token is
  401 even if a valid cookie is present.
* CSRF: for cookie-authenticated non-GET/HEAD/OPTIONS requests,
  `X-Requested-With: ordinode` plus `Origin` (or `Referer` if `Origin` is
  absent) equal to the origin of `ServerURL` (default ports normalized) or
  of the request `Host` (https; http too when the request did not arrive
  over TLS, i.e. behind a proxy or in local development). `Origin: null` is
  rejected. Logout with a cookie needs the same headers; login only rejects
  a foreign `Origin`/`Referer` (login CSRF), because it carries no cookie
  and must stay callable without a browser. JSON-only bodies already stop
  HTML form posts (415).
* Roles: a viewer session may only use safe methods, plus
  `POST /auth/password` and `POST /auth/logout`. `/users` and `/api-tokens`
  need the bootstrap token or an admin user (`adminOnly`). API tokens keep
  their previous rights (everything except token/user management).
* `POST /auth/setup` goes through normal authentication and then requires
  the bootstrap token; `GET /auth/setup` is public and only reveals whether
  any user exists.
* Every sign-in failure is a 401 with the message "invalid username or
  password" and the same body. Exceptions by design: 429 when the per-IP
  token bucket (`Config.LoginRateLimit`, default 10/min, burst 10, in
  memory) is empty or when the account is locked. The lockout 429 does tell
  an attacker that the username exists; the per-IP limit bounds how fast
  that can be probed. Lockouts are counted by core (5 failures -> 15 min,
  doubling per further failure, max 24 h; reset on success or admin password
  reset).
* `POST /auth/password` revokes all sessions of the user (core) and then
  issues a new cookie for the calling browser. A wrong current password is
  400 (not 401, so the console does not treat it as a sign-out) and counts
  towards the lockout.
* `POST /users` defaults `role` to `viewer`.
* Client IP: `Config.ClientIP` (internal/server passes one that uses the
  last `X-Forwarded-For` entry only for requests that passed the proxy
  secret check); default is the host of `RemoteAddr`.

## PatchOps merge (module M6)

* Every route of `fleet_routes.go` is served by `handlers_fleet.go`; a nil
  backing service answers 501 `not_implemented` (checked with reflection so
  a typed nil also counts). Viewers get 403 on every non-GET route through
  the existing role check. `TestFleetRoutesServed` / `TestFleetRoutesRoles`
  iterate over `FleetRoutes`, `TestOpenAPIDescribesFleetRoutes` checks the
  OpenAPI document covers them.
* Query syntax errors (`GET posture/query`, and saves/previews that contain
  queries) answer 400 with `error.position` (0-based). The API may only
  import core, so the position is read by reflection from any error in the
  chain that has an int field `Position` (`posture/query.Error`).
* `GET posture/summary` is `Posture.Summary` (overview without devices);
  `GET posture/devices` pages `Posture.Devices` with `parsePage` bounds
  (default 50, max 500) and answers the list envelope plus `count`,
  `total`, `issue_title`, `generated_at`; unknown filter values are 400.
* `POST posture/sync`: audits `source.sync_requested`, runs
  `Sources.Sync{Full, Wait:true}` when Sources is configured (otherwise only
  recomputes), then `Posture.Snapshot(fresh)` and returns the overview.
* `POST sources/sync` and `POST feeds/refresh` are audited by the API
  (`source.sync_requested`, `feeds.refresh_requested`) because the
  connectors / feeds services have no audit dependency. `sources/sync`
  forces `wait=false` and rejects non-external sources (400); feed refresh
  goes through `Config.RefreshFeeds` (the server scheduler) when set.
* **3rd-party apps view** (`handlers_apprisk.go`, posture `apprisk.go`):
  * `GET posture/app-risk` (?platform=all|windows|macos&q=&status=&severity=
    &auto_update=&manageable=&sort=risk|name|devices|cvss|cves&offset=&limit=)
    -> `AppRiskResult` + `scan` (the last scan job). List filters accept
    repeated and comma-separated values (any of); unknown values, a bad
    page or a search over 200 bytes are 400. `limit` default 50, max 500.
    `from` / `to` are accepted and ignored: the snapshot keeps no per-app
    history (only the daily posture series), so trend widgets have nothing
    to read yet.
  * **Path collision.** `GET posture/apps` and `posture/apps.csv` already
    serve the App inventory page and Power BI feed URLs. They switch to the
    new view only when the request has `sort=risk` or one of `q`, `status`,
    `severity`, `auto_update`, `manageable` (none of which the inventory
    uses); otherwise they are unchanged. The console uses the unambiguous
    `posture/app-risk` paths.
  * `GET posture/app-risk.csv` (same filters, every match, formula cells
    neutralized), `GET posture/app-risk/summary?platform=` (donuts and tiles
    without items, for dashboard widgets), `GET posture/app-risk/{id}/devices`
    = `GET posture/apps/{id}/devices` (404 for an unknown app id; the id
    contains `:` and should be URL-encoded).
  * `last_scan_at` = newest of the last finished scan and the configured
    sources' `synced_at`, else the snapshot time (agent inventory is
    evaluated with every snapshot).
  * `POST posture/scan` (admin: viewers get 403 from the role check; write
    API tokens may call it, as `POST posture/sync`) -> 202 job
    `{id, status running|done|failed, started_at, finished_at, steps, error}`.
    The job runs in the background: due source syncs (`Wait:true`), then a
    feed + NVD/EPSS refresh request (`Config.RefreshFeeds`, else
    `Feeds.Refresh(force=false)`), then `Posture.Snapshot(fresh)`. One scan
    per 5 minutes: a request inside that window or while one runs starts
    nothing and gets the current job with `throttled: true`,
    `retry_after` and a `Retry-After` header (still 202). Audited
    `posture.scan_requested`. Error text is generic (the step that failed);
    details go to the server log. `GET posture/scan` returns the job
    (`status: idle` before the first one). The job state is per process.
* `PUT posture/dashboards/{id}` and `PUT update-plans/{id}` never create:
  unknown IDs are 404 (checked before saving); a body `id` that differs
  from the path is 400. POST ignores a body `id`.
* `GET reports/evidence`: `kind` defaults to `posture`; `plan_id` required
  for (and only allowed with) `update_plan`; `format` json (default) or csv.
  CSV downloads (posture, plan members, evidence) are rendered into a
  buffer first so a failure still answers with a JSON error.
* `GET devices/{id}/agent` checks that the device exists (404) and returns
  the first active agent (404 "no active agent" otherwise).
* `POST agent-tokens`: the Windows command carries the token; the Mac
  command is `sudo ORDINODE_SERVER_URL='…' sh install-on-mac.sh` (root
  LaunchDaemon) without the token: the installer prompts for `secret` with
  echo off and stores it in a root-only file, so it is neither in shell
  history nor in `ps` (as the `AgentTokenCreated` comment says). Values are shell / PowerShell
  quoted. The response is `no-store`, nothing logs or audits it
  (`TestAgentTokenCreatedCommands`).
* `POST devices/{id}/commands` rejects `agent_install` and the types
  `InstallAgent` / `InstallAgentConfig` (400).
* Finding `status` accepts outdated | compliant | unmanaged | all
  (`core.FindingStatusAll`; resolved at integration — the console's "All
  statuses" filter sent `all` and got 400 before).

## Contract problems (core)

* Adoption (services.go "Adoption of agent-only devices") says a matching
  unmanaged device IS adopted. That allows serial spoofing (risk 5), and the
  agent rule says no automatic merge unless the token was device-bound or an
  admin approved it. Core therefore adopts only when every agent on the
  unmanaged device enrolled with a token bound to it, or the unmanaged
  device has an unexpired admin approval (`allow-reenroll`, used up);
  otherwise it audits `device.adoption_refused` (new audit action, not in
  §5.1). See core/service_fleet.go.
* Windows enrollment carries no serial number, so in-place adoption at
  WindowsEnroll is impossible. Core merges instead when an MDM inventory
  answer first reports the serial: agents move to the MDM device
  (`UpdateAgent`), the newest agent snapshot is copied and the agent-only
  device is deleted (its notifications/remediations cascade). Audited
  `device.adopted` with `merged_device_id`.
* **Agent link approval** (in `FleetRoutes` since the integration;
  `GET agents/pending-links` has `AdminOnly`):
  * `GET /api/v1/agents/pending-links` -> `{"items":[PendingAgentLink]}`
    (admins only; viewers 403). Served by `Config.AgentLinks`, which the
    server adapts from agentapi's `LinkApprover` (the API may only import
    core); 501 without it.
  * `POST /api/v1/agents/{id}/link` body `{"device_id":"…"}` -> 200 Agent.
    An agent with a pending link goes to `AgentLinks.ApproveLink`
    (device_id optional = the candidate; audited `agent.link_approved` by
    agentapi). Any other agent is moved by `core.AgentLinker` (core
    DeviceService, service_fleet.go; device_id required; audited
    `agent.linked`): 400 platform mismatch, 404 unknown agent/device, 409
    revoked agent or another active agent on the device.
  * `DELETE /api/v1/agents/{id}/pending-link` -> 204: rejects the claim
    (agentapi `RejectLink`: certificate revoked, agent deleted, placeholder
    device removed; audited `agent.link_rejected` and `agent.deleted`); 404
    when the agent has no pending link.
