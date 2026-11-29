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

## Security fixes (fix agent C)

* **Mdm-Signature required by default.** Check-in and connect requests must
  carry a valid `Mdm-Signature` (the enrollment profile always sets
  `SignMessage=true`). New `Config.AllowMTLSIdentity bool` (default false)
  re-enables the old fallback to `Config.ClientCerts` (mTLS peer cert or
  proxy header) when the header is absent. **For agent D / cmd wiring:**
  expose it as an explicit opt-in (e.g. `MDM_APPLE_ALLOW_MTLS_IDENTITY` /
  `apple_allow_mtls_identity`, default false) and pass it in
  `internal/server/handler.go` (agent B) as `mdmserver.Config{...,
  AllowMTLSIdentity: cfg.AppleAllowMTLSIdentity}`. Document it as "only for
  deployments where a TLS-terminating proxy strips client-supplied cert
  headers and every device is known to send client certs; weaker than
  Mdm-Signature".
* **Binary plists refused** with 415 on check-in and connect (checked right
  after reading the body, before signature verification). Devices only send
  XML. `internal/plist` still decodes binary plists, with a decoded-size
  budget.
* **Push topic.** Authenticate / TokenUpdate (device channel) with a
  non-empty `Topic` different from `Config.Topic` -> 400, services not
  called. (An empty Topic is tolerated; pushes never use the device topic
  anyway: `apns.Client` always pushes with its push-certificate topic.)

## E2E follow-ups

* `internal/e2e/lifecycle_test.go` (TestMacLifecycle, "Admin unenroll"):
  macOS now supports `CommandUnenroll` (RemoveProfile of the enrollment
  profile), so `POST /devices/{id}/unenroll` on an enrolled Mac is graceful:
  status `unenrolling`, an Unenroll command is queued, and the next connect
  `Idle` gets **200 with a RemoveProfile command** instead of 401. Replace
  the 401 assertion with: connect Idle -> 200 and the returned command has
  `RequestType == "RemoveProfile"` and `Identifier == <enrollment
  PayloadIdentifier>` (default `com.github.mdm.enroll`); acknowledge it
  (`Status: Acknowledged`, that CommandUUID) -> device status `unenrolled`;
  then connect Idle -> 401. (Or send CheckOut instead of the ack.) The exact
  outcome depends on core's graceful-unenroll code (agent A); run the suite.
* No e2e test sends unsigned (mTLS-only) Apple requests or binary plists, and
  the e2e device sends the server topic, so nothing else should change.
