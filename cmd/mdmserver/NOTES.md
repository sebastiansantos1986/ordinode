# cmd/mdmserver notes (implementer #12)

- **Wiring lives in `internal/server`** (integration step): `server.New(ctx, cfg, Options)` builds store, CA, APNs, services, handler and TLS config; `main` only parses flags, sets up logging, listens and shuts down. Handler tests moved to `internal/server/server_test.go`.
- **Dedicated profile-signing certificate**: `mdmserver.Config` can only sign
  the enrollment profile with the CA (`SignProfiles`). When
  `profile_signing_cert/key` are configured, `buildHandler` sets
  `SignProfiles=false`, mounts the Apple handlers individually, and wraps
  `EnrollHandler()`: a 200 response with Content-Type
  `application/x-apple-aspen-config` is buffered and signed with
  `enrollprofile.Sign(profile, cert, key, chain)`.
- **`/api/v1/health`**: unauthenticated JSON readiness probe registered here
  (a more specific pattern than the API's `/api/v1/`), because
  `internal/api/doc.go` has no health route. `/healthz` stays plain `ok`.
- **UI token storage**: the brief for #12 asked for `sessionStorage`;
  ARCHITECTURE.md §3 says localStorage. The UI uses sessionStorage (token
  dropped when the tab closes); `web/embed.go`'s comment was updated.
- **client_cert_mode=tls** ignores `client_cert_header` (with a warning) so a
  forged header can never authenticate a device when we terminate TLS.
