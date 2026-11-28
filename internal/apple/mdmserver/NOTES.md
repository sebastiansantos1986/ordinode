# mdmserver implementation notes (implementer #5)

## Behaviour beyond / interpreting doc.go

* **NotNow within a session.** doc.go says `skipNotNow = Status == "NotNow"`.
  That alone would re-offer a NotNow'd command in the same session once the
  device acknowledges a different command (`NextForDevice(false)` returns the
  oldest deliverable, which is the notnow one). The server therefore keeps a
  small in-memory per-device marker: set on a NotNow report, cleared on the
  next `Idle` (and on CheckOut), expiring after 15 min. While it is set,
  `skipNotNow` is true. This is a superset of the documented rule. State is
  per process (like OMA-DM sessions); losing it only means one extra resend.
* **401 vs 500.** doc.go says "CA.Verify ... any failure -> 401" but also "401
  only for identity failures". `pki.CA.Verify` wraps identity failures in
  `core.ErrUnauthorized`; any other Verify/Identify error (store outage,
  `ErrNotImplemented`) is answered 500 so devices do not unenroll on transient
  errors. A cms stub (`ErrUnsupported`) from `VerifyDetached` is also 500.
* Besides `CA.Verify`, the signer must satisfy
  `cert.CheckSignatureFrom(CA.Certificate())` (defense in depth).
* Identity is checked **before** dispatch for every check-in message,
  including UserAuthenticate (410) and DeclarativeManagement (404).
  Set/GetBootstrapToken additionally run `Identify`.
* Device <-> UDID binding: `Devices.Identify(macos, fingerprint, UDID or
  EnrollmentID)`. Authenticate does not call Identify (no device yet);
  `Enrollments.AppleAuthenticate` binds via the certificate row.
* Empty UDID/EnrollmentID -> 400. TokenUpdate (device channel) without Token
  or PushMagic -> 400. Connect: missing Status, unknown Status, or a result
  status without CommandUUID -> 400. `Idle` with a CommandUUID ignores it.
* Service error mapping: ErrUnauthorized (incl. ErrTokenInvalid) 401,
  ErrInvalid 400, ErrNotFound 404, ErrConflict 409, else 500.
* `ReportResult` errors ErrNotFound/ErrInvalid/ErrConflict are logged and the
  next command is still served; anything else -> 500.
* A queued command with an empty `ApplePayload` is reported as error (so it
  cannot block the queue) and the session ends with an empty 200.
* Body limit 32 MiB (413 when exceeded); empty body 400.
* Enroll endpoint also answers HEAD; missing `token` -> 403; CheckToken
  non-auth errors -> 500. Token is checked before the topic (bad token wins
  over 503).
* Inventory parsing is NOT done here: the raw body goes to
  `CommandService.ReportResult`, whose PlatformCommands.ParseResult does it
  (per contract).

## Testing

Unexported seams (`decodePlist`, `parseResponse`, `verifyDetached`,
`generateProfile`, `signProfile`, `now`) let most tests run with JSON + a fake
detached signature; `real_test.go` repeats the flows with the real plist, cms,
commands and enrollprofile packages and skips via `SkipIfNotImplemented`.

## Contract problems found

None blocking.
