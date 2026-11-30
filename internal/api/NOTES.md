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
