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
* macOS DeviceLock requires a 6-digit PIN; EraseDevice PIN is optional (6
  digits when given). Windows: DeviceLock is rejected (no real remote lock),
  PIN/Message/PhoneNumber must be empty.
* Audit: Apple Authenticate writes `device.enrolled` (new) or
  `device.reenrolled` (existing) with detail `stage=authenticate`; the first
  TokenUpdate writes `device.enrolled` with `stage=token_update`. Audit write
  failures are logged, not returned.
* Unenroll/CheckOut also clear Apple push credentials (the MDM profile is
  gone). Assignments are kept, so re-enrollment reinstalls assigned profiles.
* Admin unenroll of an enrolled device is graceful: queue canceled,
  CommandUnenroll queued (Apple: ProfileIdentifier =
  Deps.AppleEnrollmentProfileIdentifier), status `unenrolling`; finished on
  the command's ack/error, CheckOut/alert, a second Unenroll, or
  `Services.Sweep` after Deps.UnenrollTimeout (72h). A platform that does not
  list CommandUnenroll falls back to the immediate unenroll.
* Takeover protection: re-enrolling a pending/enrolled/unenrolling device
  bound to another valid (unrevoked, unexpired) certificate is refused
  (`device.takeover_refused`) unless `AllowReenroll` set
  Device.ReenrollAllowedUntil (Deps.ReenrollWindow, 24h; cleared on use). The
  old certificate is revoked on the approved re-enrollment.
* Enrollment failures after the token use was consumed give the use back
  (Store.ReleaseEnrollmentToken), delete a just-created device or restore
  the previous row; WindowsEnroll also revokes the unbound certificate it
  was given.
* APNs errors with `TokenInvalid() == true` clear Token/PushMagic
  (`device.push_token_invalid`); the next TokenUpdate restores push.
* Command status changes use Store.UpdateCommandIfStatus (compare-and-swap);
  a result for a command canceled meanwhile is a no-op.
* Inventory: DiskEncryptionEnabled is the platform-neutral field;
  FileVaultEnabled is kept as a deprecated alias for macOS only (normalized
  in ingestResult).
* Timestamps are truncated to microseconds before being stored.

## Contract problems found

None blocking. Minor: `Command` carries no profile version, see above.

## Console users (UserService)

* `service_user.go` implements `UserService`; hashing and policy helpers are
  in `password.go` (`HashPassword`, `VerifyPassword`, `ValidatePassword`,
  `NormalizeUsername`). Hash format `pbkdf2-sha256$600000$<b64 salt>$<b64 key>`
  (standard base64 without padding; 16-byte salt, 32-byte key); verification
  uses the iteration count stored in the hash, so the cost can be raised
  later without invalidating old hashes. `Deps.PasswordIterations` lowers it
  for tests only.
* Unknown usernames (and syntactically invalid ones) run a PBKDF2 against a
  dummy hash with the same cost, so the response time does not reveal which
  usernames exist. Disabled users are verified too and then refused with the
  same error.
* Lockout: `FailedAttempts` counts consecutive failures; from the 5th on,
  each failure sets `LockedUntil = now + 15 min * 2^(n-5)` capped at 24 h.
  Attempts while locked return `*LockedError` without checking the password
  and without counting. Success, an admin `SetPassword` or re-enabling the
  user resets the counter. A wrong current password in `ChangePassword`
  counts as a failure.
* Read-modify-write of one user is serialized with the in-process keyed
  mutex (`user:<id>`); changes that depend on the set of users (first admin,
  last enabled admin) also take `users`. Single replica, like the rest.
* Sessions: `Session.ID = HashSecret(token)`; `ExpiresAt` = creation + 12 h
  (absolute); idle timeout 2 h measured from `LastSeenAt`, which
  `ValidateSession` updates at most every 30 s. Expired sessions are deleted
  on use and by `Services.Sweep` (`PurgeExpiredSessions`).
* Self-protection uses the audit actor: an actor `user:<id>` cannot disable
  or delete user `<id>`. The last enabled admin cannot be demoted, disabled
  or deleted by anyone (the bootstrap token stays the recovery path).
* Audit actor for sign-in events is the account (`user:<id>`), also for
  failed sign-ins and lockouts of that account; failures for unknown
  usernames use `anonymous` with the attempted username in the details. The
  client IP (`WithClientIP`) is added to the details.
