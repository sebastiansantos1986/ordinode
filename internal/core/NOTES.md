# internal/core service layer — implementer #10 notes

Files: `service_new.go` (NewServices, shared base, keyed locks, audit/notify
helpers), `service_audit.go`, `service_apitoken.go`, `service_enrollment.go`,
`service_device.go`, `service_command.go`, `service_profile.go`; tests in
`service_fakes_test.go` (fake Store / PlatformCommands / Notifier) and
`service_test.go`.

## Behaviour choices (contract silent or ambiguous)

* **Push**: the service uses `core.Notifier` (macOS: `apns.NewNotifier(pusher)`),
  not `apns.Pusher` directly. Notify runs synchronously after the store write,
  bounded by `NotifyTimeout`, detached from caller cancellation; errors are
  only logged. Windows has no notifier (polls).
* **Concurrency**: read-modify-write sequences on one device (queue delivery,
  results, cancel, assignments, device row) are serialized with an
  in-process per-device lock; enrollment is serialized per identifier. Token
  use counting relies on the atomic `Store.ConsumeEnrollmentToken`. With
  several server replicas, `NextForDevice`/`PendingForDevice` could deliver
  the same command twice (the Store has no compare-and-swap on command status).
  This matches the MVP "one replica" limitation for OMA-DM sessions.
* **Windows ProfileItems** are validated in core more strictly than the
  `ValidateProfile` doc ("LocURI starts with ./"): LocURI must start with
  `./Device/`, `./User/` or `./Vendor/`; Format in {int, chr, bool, b64, xml,
  bin, float, date, time, null, node}; Verb "" -> Replace, or Replace/Add.
  The platform's ValidateProfile runs afterwards.
* **Profile.Update** with empty mobileconfig / windows_items keeps the stored
  content (rename-only updates); Version still increments and InstallProfile
  is still fanned out, as documented.
* **Reconciliation**: before queueing InstallProfile/RemoveProfile for a
  (device, profile), still-*queued* (never delivered) Install/Remove commands
  of that profile are canceled ("superseded"), so repeated updates do not
  pile up. Assignment status follows only the command in
  `Assignment.LastCommandID`; `InstalledVersion` is the profile's current
  Version at acknowledgement (Command does not record the version it was
  built from).
* `Enqueue` with a `profile_id` that does not exist -> `ErrInvalid` (bad
  request body), not `ErrNotFound`. `Enqueue(InstallProfile)` of an assigned
  profile also re-points the assignment (pending, LastCommandID).
* macOS PIN (DeviceLock/EraseDevice) must be 6 digits when given; ignored on
  Windows.
* Audit: Apple Authenticate writes `device.enrolled` (new) or
  `device.reenrolled` (existing) with detail `stage=authenticate`; the first
  TokenUpdate writes `device.enrolled` with `stage=token_update`. Audit write
  failures are logged, not returned.
* Unenroll/CheckOut also clear Apple push credentials (the MDM profile is
  gone). Assignments are kept, so re-enrollment reinstalls assigned profiles.
* Timestamps are truncated to microseconds before being stored.

## Contract problems found

None blocking. Minor: `Command` carries no profile version, see above.
