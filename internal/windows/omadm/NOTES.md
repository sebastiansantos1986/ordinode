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
  EncryptionCompliance 1/0 -> `FileVaultEnabled` (the snapshot has no
  BitLocker field; FileVaultEnabled is documented as "FDE enabled", so it is
  reused for BitLocker). Everything else stays in Extra.

## Contract gaps (worked around, nothing changed)
- `CommandRequest` has no field to choose `doWipeProtected` for EraseDevice;
  use `CommandWindowsRaw` with `LocURIRemoteWipeProtected`.
- No service method lets OMA-DM store the DevInfo values the client sends in
  its first Replace; they are only logged (debug). Inventory comes from the
  DeviceInformation command.

## Limitation
Session state is per process: run one replica or use sticky sessions (see
ARCHITECTURE.md §5). Lost state only causes re-delivery, never data loss.
