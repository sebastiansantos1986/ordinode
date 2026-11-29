# omadm implementation notes (implementer #8)

## Files
- `syncml.go` — SyncML 1.2 types, tolerant decoder (namespace-agnostic, keeps
  body order, Atomic/Sequence children, Item Data as text or embedded XML),
  encoder (`SYNCML:SYNCML1.2` root ns, `syncml:metinf` Meta children).
- `session.go` — in-memory session table keyed by (Device.ID, SessionID) with TTL.
- `omadm.go` — HTTP handler / state machine (see `doc.go`).
- `platform.go` — `core.PlatformCommands` for Windows plus Policy CSP helpers.

## Behaviour beyond doc.go
- Client message without `<Final/>`: answered with Statuses + Alert 1222 (next
  message), no Final, no commands.
- Alert 1223 (session abort): Statuses + Final, no commands.
- Retransmitted client message (same MsgID as the previous one): the cached
  response is replayed, nothing is re-processed.
- Client MsgID 1 on a known session resets it (Windows restarted the session).
- Status with an empty MsgRef is correlated against our previous message.
- SyncHdr Status is 212 when the client sent `<Cred>`, else 200.
- Unknown client commands (Sync, Map, ...) get Status 406.
- MaxMsgSize: announced value is remembered for the session (default 512 KiB,
  floor 4 KiB). Whole commands are added until the next one would exceed the
  limit; the first command is always sent. Deferred commands stay `sent` in
  core and are offered again by PendingForDevice in the next message.
- Commands in flight (or already reported) in the session are never re-sent
  in the same session. When a message carries no new commands the session's
  in-flight state is dropped; unanswered commands stay `sent` and are
  redelivered in the next session.
- A pending command with no WindowsOps is reported as error.
- WBXML content type -> 415; bodies > 4 MiB -> 413.

## Inventory
- `DeviceInformationLocURIs` keeps the architect's 16 entries in order and
  appends: `./DevDetail/Ext/Microsoft/DeviceName`,
  `./DevDetail/Ext/Microsoft/ProcessorArchitecture`,
  `./Vendor/MSFT/DeviceStatus/{Firewall/Status, Antivirus/Status,
  Antivirus/SignatureStatus, Compliance/EncryptionCompliance}`. 404s count as
  success for DeviceInformation, so older builds are fine.
- Extra mappings: DeviceName falls back to Ext/Microsoft/DeviceName;
  Firewall/Status 0/2/3 -> FirewallEnabled true, 1 -> false, 4 -> nil;
  EncryptionCompliance 1/0 -> `DiskEncryptionEnabled` (BitLocker).
  Everything else stays in Extra.
- DevInfo the client sends (Replace/Add of `./DevInfo/*` in any message,
  max 32 nodes) is stored via `core.WindowsDevInfoUpdater` when the
  DeviceService implements it.

## Contract gaps (worked around, nothing changed)
- `CommandRequest` has no field to choose `doWipeProtected` for EraseDevice;
  use `CommandWindowsRaw` with `LocURIRemoteWipeProtected`.

## Hardening (fix agent B)
- Request order: client cert -> `CA.Verify` -> `Devices.Identify(fp, "")`
  (by fingerprint only) BEFORE the body is read or parsed, so an
  orphan/unbound/revoked cert never reaches the XML parser (401, no body).
  After parsing, SyncHdr Source LocURI must EqualFold `Device.Identifier`
  (else 401).
- Parser limits (syncml.go): Atomic/Sequence depth <= `MaxNesting` (8),
  <= `MaxCommands` (1000) commands incl. nested, <= `MaxItems` (10000)
  items per message -> `ErrTooComplex` -> HTTP 413. Body > 4 MiB -> 413,
  other malformed XML -> 400.
- Client MaxMsgSize is capped at 4 MiB. Responses > 128 KiB are not kept
  in the retransmission cache (a retransmit is then re-processed: statuses
  are idempotent and in-flight commands are not re-sent).
- Replay: only when MsgID AND a SHA-256 of the body equal the previous
  message, and never for MsgID 1 of an ended session (a new session that
  reuses the SessionID is processed afresh instead of getting a stale
  answer).
- Sessions: exactly ONE live session per device; all requests of a device
  are serialized (per-device mutex). A message with MsgID 1 and a new
  SessionID replaces (evicts) the old session; its unanswered commands stay
  `sent` in core and are offered to the new session. A follow-up message
  (MsgID != 1) of a session that is not the live one gets a throwaway
  "stale" session: Statuses + Final only, no commands, nothing reported,
  live session untouched. So a command is never in flight in two live
  sessions of one process at the same time.
- DeviceLock is not supported on Windows (BuildCommand -> ErrInvalid
  "device lock is not supported on Windows"; not in SupportedCommands).
- CommandUnenroll -> `Exec ./Vendor/MSFT/DMClient/Unenroll`, Format chr,
  Type text/plain, Data = DMClient ProviderID (`NewPlatformWithProviderID`,
  server passes `windows_provider_id`, which is the PROVIDER-ID of the WAP
  document). In SupportedCommands, so core's admin unenroll sends it.

## Limitation (single replica)
Session state, the per-device serialization and the one-session-per-device
rule are per process: run ONE replica (or sticky routing by client cert).
With several replicas two sessions of a device can be live on different
replicas and both be handed the same `sent` command (core's
PendingForDevice re-offers `sent` commands). Lost state only causes
re-delivery, never data loss.

## E2E follow-ups (for the coordinator; internal/e2e is not ours)
1. helpers_test.go, behind-proxy setup: add
   `vars["MDM_CLIENT_CERT_PROXY_SECRET"] = proxySecret` (>= 16 chars, e.g.
   `const proxySecret = "e2e-proxy-secret-0123456789"`), optionally
   `vars["MDM_TRUSTED_PROXIES"] = "127.0.0.1/32,::1/128"`, and in the
   ReverseProxy Rewrite after `pr.Out.Header.Del(proxyCertHeader)`:
   `pr.Out.Header.Set("X-MDM-Proxy-Secret", proxySecret)`. (Verified:
   TestBehindProxy then passes, incl. the forged-header 401 check.)
2. windows_test.go "Lock" subtest (~line 92): Windows DeviceLock must now
   be rejected: expect 400 from POST /devices/{id}/commands {"type":
   "DeviceLock"} and drop the ops/status assertions.
3. windows_test.go ~line 60: the first-session DevInfo is now stored as a
   DeviceInformation-source snapshot (Extra only). `e.inventory` is newest
   first, so take the FIRST DeviceInformation snapshot (add `break`), or
   skip snapshots with empty Manufacturer.
4. lifecycle_test.go ~line 172 (Windows re-enrollment with a new key while
   the old cert is valid): now needs admin approval (A's takeover
   protection) -> call the AllowReenroll API endpoint (D) before
   `w2.enroll`.
