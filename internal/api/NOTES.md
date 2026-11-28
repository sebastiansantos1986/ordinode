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
* **Extra error codes**: `request_too_large` (413, body > 32 MiB) and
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

## Auth

The bootstrap token is compared as SHA-256 digests with
`crypto/subtle.ConstantTimeCompare` (no length leak). API tokens go through
`APITokens.Authenticate` (which hashes/looks up). Authenticate returning
ErrUnauthorized or ErrNotFound -> 401; any other error -> 500 (logged, never
shown). 5xx messages are always "internal error"; 501 is "not implemented".

## OpenAPI

`openapi.json` (OpenAPI 3.1) is hand-maintained and embedded. Tests check it
parses, every `$ref` resolves, every doc.go endpoint is described, and every
described operation is actually routed.
