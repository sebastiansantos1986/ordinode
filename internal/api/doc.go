// Package api implements the admin REST JSON API under core.PathAPIPrefix
// ("/api/v1/").
//
// OWNER: implementer #11.
// Imports allowed: standard library, mdm/internal/core.
//
// Conventions
//   - Auth: every endpoint requires "Authorization: Bearer <secret>". The
//     secret is either Config.BootstrapToken (constant-time compare; actor
//     "api:bootstrap") or an API token resolved with
//     Services.APITokens.Authenticate (actor "api:token:"+token.ID; the
//     name is not used because it is admin-chosen and could spoof another
//     actor — it is in the api_token.created event details). Missing or
//     invalid -> 401 with WWW-Authenticate: Bearer. The actor is put on the
//     request context with core.WithActor.
//   - Bodies are JSON (Content-Type application/json; max 32 MiB). Unknown
//     fields are rejected (400). Entities are encoded with the json tags of
//     the core types. []byte fields are base64.
//   - Errors: {"error":{"code":"<code>","message":"<text>"}}; codes and
//     statuses: bad_request 400, unauthorized 401, not_found 404,
//     method_not_allowed 405, conflict 409, not_implemented 501, internal 500.
//     Mapping from core sentinels as documented in core/errors.go.
//   - Lists: query ?limit=&offset= -> core.Page; response
//     {"items":[...], "next_offset": <int or null>} where next_offset is
//     offset+len(items) when len(items) == limit, else null. "items" is
//     always an array (never null).
//   - Create -> 201 with the entity; delete/revoke -> 204 no body.
//   - Routing uses Go 1.22 http.ServeMux method patterns internally.
//
// Endpoints
//
//	GET    /api/v1/info                         -> Info
//	GET    /api/v1/devices?platform=&status=&search=&limit=&offset= -> list of core.Device
//	GET    /api/v1/devices/{id}                 -> core.Device
//	DELETE /api/v1/devices/{id}                 -> 204 (Devices.Delete)
//	POST   /api/v1/devices/{id}/unenroll        -> 204 (Devices.Unenroll, reason "admin"; status
//	                                               becomes "unenrolling" until the device confirms)
//	GET    /api/v1/devices/{id}/inventory?limit=&offset= -> list of core.InventorySnapshot
//	GET    /api/v1/devices/{id}/enrollments     -> {"items":[core.Enrollment]}
//	GET    /api/v1/devices/{id}/commands?status=&limit=&offset= -> list of core.Command
//	POST   /api/v1/devices/{id}/commands        body core.CommandRequest -> 201 core.Command
//	GET    /api/v1/devices/{id}/assignments     -> {"items":[core.Assignment]}
//	GET    /api/v1/commands?device_id=&status=&type=&limit=&offset= -> list of core.Command
//	                                               (status may repeat: ?status=queued&status=sent)
//	GET    /api/v1/commands/{id}                -> core.Command
//	POST   /api/v1/commands/{id}/cancel         -> 204
//	GET    /api/v1/profiles?platform=&limit=&offset= -> list of core.Profile
//	POST   /api/v1/profiles                     body core.ProfileInput -> 201 core.Profile
//	GET    /api/v1/profiles/{id}                -> core.Profile
//	PUT    /api/v1/profiles/{id}                body core.ProfileInput -> 200 core.Profile
//	DELETE /api/v1/profiles/{id}                -> 204
//	GET    /api/v1/profiles/{id}/assignments    -> {"items":[core.Assignment]}
//	PUT    /api/v1/profiles/{id}/assignments/{device_id} -> 201 core.Assignment
//	DELETE /api/v1/profiles/{id}/assignments/{device_id} -> 204
//	GET    /api/v1/enrollment-tokens?limit=&offset= -> list of core.EnrollmentToken
//	POST   /api/v1/enrollment-tokens            body core.CreateEnrollmentTokenRequest
//	                                            -> 201 EnrollmentTokenCreated
//	GET    /api/v1/enrollment-tokens/{id}       -> core.EnrollmentToken
//	DELETE /api/v1/enrollment-tokens/{id}       -> 204 (revoke)
//	GET    /api/v1/api-tokens?limit=&offset=    -> list of core.APIToken
//	POST   /api/v1/api-tokens                   body {"name":"..","expires_at":null} -> 201 APITokenCreated
//	DELETE /api/v1/api-tokens/{id}              -> 204 (revoke)
//	  (all three: bootstrap token only, else 403 forbidden; expires_at
//	  null/omitted -> now+90d, max now+365d; name "bootstrap" reserved)
//	GET    /api/v1/audit?target_type=&target_id=&actor=&action=&since=<RFC3339>&limit=&offset=
//	                                            -> list of core.AuditEvent
//
// Additional endpoints (implementer #11; see NOTES.md)
//
//	GET    /api/v1/health                       -> {"status":"ok"}   (no auth)
//	GET    /api/v1/openapi.json                 -> OpenAPI 3 document (no auth)
//	POST   /api/v1/devices/{id}/actions/lock    body {pin,message,phone_number} (optional) -> 201 core.Command
//	POST   /api/v1/devices/{id}/actions/wipe    body {pin} (optional) -> 201 core.Command
//	POST   /api/v1/devices/{id}/actions/restart -> 201 core.Command
//	POST   /api/v1/devices/{id}/actions/refresh-inventory -> 201 {"items":[core.Command]}
//	POST   /api/v1/devices/{id}/allow-reenroll  -> 200 core.Device (Services.AllowReenroll; 501
//	                                               if Devices is not a core.ReenrollApprover)
//
// GET /devices also accepts ?q= as an alias of ?search=. POST/PUT /profiles
// also accept a raw .mobileconfig body (Content-Type
// application/x-apple-aspen-config) with ?name=&description= (platform
// macos). POST /enrollment-tokens additionally returns
// "windows_discovery_url" and "windows_username" for Windows tokens.
// Extra error codes: forbidden 403, request_too_large 413 (body > 32 MiB, or
// a profile payload > 1 MiB), unsupported_media_type 415. GET /info also
// returns "actor" and "can_manage_api_tokens" for the caller.
//
// Required tests: auth (missing/invalid/bootstrap/API token), error format
// and status mapping for each sentinel, pagination next_offset, every route
// against fake core services (hand-written fakes in _test.go).
package api
