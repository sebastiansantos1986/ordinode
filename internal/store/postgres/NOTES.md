# Store implementation notes (module #9: memory, postgres, storetest, migrations)

## Testing

- `internal/store/storetest.Run` is the shared conformance suite (120 cases; 47 of them for
  `core.FleetStore`, skipped for stores that do not implement it).
  The semantics it fixes where `core.Store` doc comments say nothing are listed
  in the storetest package doc comment.
- memory: always runs, including under `-race`.
- postgres, production driver: `go test -tags postgres ./internal/store/postgres`
  with `MDM_TEST_POSTGRES_DSN` set. Otherwise the test skips.
- postgres, no pgx: `pgwire_test.go` is a small stdlib-only wire-protocol
  driver used only in tests. Set
  `MDM_TEST_PGWIRE_DSN="host=127.0.0.1 port=5432 user=postgres dbname=mdmtest"`
  (trust or cleartext auth) to run the full suite against a real server.
  This passed against PostgreSQL 16. The test also runs 4 concurrent
  `Migrate` calls on an empty schema.
- **Both DSN tests are destructive.** They DROP/TRUNCATE tables, so use a
  throwaway database.
- `TestColumnsMatchSchema` checks every column list in the store against the
  CREATE TABLE blocks in `migrations/*.sql`. It runs without a database.

## Decisions and contract observations

- `migrations/0001_init.sql` is unchanged. It matched the Store contract.
- `0002_unenrolling_reenroll.sql` replaces the `devices (platform,
  lower(identifier))` index by two partial unique indexes: exact
  `identifier` for macOS, `lower(identifier)` for Windows, matching the
  lookups. The memory store does the same. It also adds the `unenrolling`
  status, `reenroll_allowed_until`, `unenroll_requested_at`,
  `unenroll_reason` and an index for `CommandFilter.ProfileID`.
- `UpdateCommandIfStatus` is `UPDATE ... WHERE id = $1 AND status = $12`.
- `mapErr` returns only the sentinel for constraint errors (driver text is
  logged at debug level) so constraint names never reach API clients.
- `NextCommands` with an empty `statuses` slice returns every status. This
  matches `CommandFilter.Statuses`; the contract does not say.
- `NextCommands` is a plain ordered read with no `FOR UPDATE`. The Store API has
  no transaction spanning "read next" and "mark sent" (`UpdateCommand`), so a
  row lock would be released right away. If two sessions for the same device
  ran at the same moment, both could get the same command. Devices run one
  session at a time, so this is accepted for the MVP.
- `ConsumeEnrollmentToken` is a single conditional `UPDATE ... RETURNING`.
  When no row is returned, a follow-up `SELECT` tells ErrNotFound apart from
  ErrTokenInvalid.
- `UpdateDevice` runs in a transaction with `SELECT ... FOR UPDATE`. It writes
  the sub-struct columns for the *stored* platform. Platform and CreatedAt are
  immutable in `UpdateDevice` and `UpdateProfile`. `UpdateCommand` changes only
  the columns listed in its doc comment.
- Calling Revoke* on an already revoked entity keeps the first timestamp
  (`COALESCE`).
- Calling Delete*, Revoke*, Touch*, Bind* or Update* on a missing key returns
  ErrNotFound. `EndActiveEnrollments` never does.
- JSONB is written as `$n::text::jsonb` and read as `col::text`, and all
  parameters are plain string/int/bool/[]byte/time. Any database/sql
  Postgres driver works. Empty slices and maps are stored as NULL and read
  back as nil.
- `Migrate` runs each file as one parameterless Exec, so a file may contain
  several statements. pgx uses the simple protocol for these. The
  `pg_advisory_lock` is held on one dedicated `*sql.Conn`.
- Text tie-breakers in ORDER BY use `COLLATE "C"`. Ordering then matches the
  memory store (Go byte order) whatever collation the database uses.
- The memory store keeps nanosecond precision. Postgres truncates to
  microseconds, as the contract allows.
- The Store interface has no transactions, so multi-step service operations
  (bind cert, consume token, create enrollment) are not atomic as a whole.
- `0003_users_sessions.sql` adds `users` (unique index on `lower(username)`,
  `role` CHECK admin/viewer) and `sessions` (`user_id` FK `ON DELETE
  CASCADE`, indexes on `user_id`, `expires_at`, `last_seen_at`). It only
  creates tables, so it is safe to apply to a running 0002 database; it runs
  automatically in `Migrate` at startup. `ListUsers` orders by
  `username COLLATE "C"`, then id. The conformance suite (Users, Sessions)
  passed against PostgreSQL 16 through the pgwire test driver.

## PatchOps merge (module M5: core.FleetStore, migration 0004)

- Every `core.FleetStore` method is implemented in `memory/fleet.go` (deep
  copies in `memory/fleet_clone.go`) and `postgres/fleet.go`. The cases are
  in `storetest/fleet.go` and `storetest/fleet_data.go`; the package doc
  comment of storetest lists the semantics they pin down where the contract
  says nothing.
- `0004_patchops_merge.sql` was amended (not yet applied anywhere):
  - The serial index expression is now
    `regexp_replace(translate(serial_number, 'a..z', 'A..Z'), '[^A-Z0-9]', '', 'g')`.
    `upper()` depends on the database locale (with an ICU `tr-TR` locale,
    `upper('i')` is `İ`). `strings.ToUpper` in `core.NormalizeSerial` also maps
    U+0131 and U+017F to ASCII `I`/`S`, so a second partial index
    `devices_serial_nonascii_idx` (`serial_number ~ '[^\x01-\x7f]'`) makes
    non-ASCII serials candidates too. `ListDevicesBySerial` filters the
    candidates with `core.NormalizeSerial` in Go and sorts in Go, so the
    result is exactly the memory store's. An EXPLAIN test checks that both
    indexes are used.
  - `source_states.source` has a CHECK (the five `SourceKind`s), and
    `metric_points.day` has a `YYYY-MM-DD` CHECK.
- The CHECK constraints are mirrored in the memory store (`ErrInvalid`).
  Both stores also validate in Go: the source of `ReplaceSourceRecords` must
  be external, each record must have that source, a SourceID may not be
  duplicated, and JSON input must be valid (setting values, metric values,
  feed data, `Raw`, capability samples). A metric series may not be empty
  and its date must be YYYY-MM-DD. `PruneMetricPoints(keep < 0)` returns
  `ErrInvalid`, and `keep == 0` empties the series.
- `SourceRecord.Raw` larger than 64 KiB is dropped by both stores, as the
  contract allows.
- `ReplaceSourceRecords` is one transaction that takes
  `LOCK TABLE source_records IN SHARE ROW EXCLUSIVE MODE` before it deletes
  and inserts, in batches of 200 rows. Without the lock, two concurrent
  replaces under READ COMMITTED produced a union of both snapshots or a
  primary-key conflict; the conformance case `ConcurrentReplaceIsAtomic`
  caught this. Readers are not blocked.
- JSONB re-formats JSON (key order and whitespace), so `GetSetting`, metric
  values, feed data and `Raw` come back semantically equal, not
  byte-identical. JSONB cannot store U+0000, so the Postgres store rewrites
  every `\u0000` escape to `�` before writing; this applies to struct
  strings inside JSONB columns too. The memory store keeps U+0000. Times
  inside JSONB keep nanoseconds and are converted to UTC on read (a
  reflection walk).
- `agent_notifications`: the `status`, `action`, `delivered_at` and
  `acknowledged_at` columns are authoritative. `data` holds the notification
  as it was created, and those fields are overwritten from the columns on
  read. `UpdateNotification` is one UPDATE.
- `DeleteDevice` (Postgres) now runs in a transaction. It deletes the device
  (agents, notifications and actions cascade by FK), then the remediations
  with that `device_id`, which has no FK. A missing device returns
  ErrNotFound and deletes nothing.
- `ListCatalogEntries` sorts in Go (`strings.ToLower(Name)`, then ID), so
  both stores give the same order under any collation. Update-plan name
  uniqueness uses `lower(name)` (Postgres) and `strings.EqualFold` (memory),
  like usernames.
- `AddNotificationAction` and `CreateNotification` check ErrConflict before
  the device FK (ErrNotFound), which is Postgres' order. The FK on
  `notification_actions.device_id` makes a missing device ErrNotFound; the
  contract only names the ErrConflict case.
- `Migrate` now delegates to `migrate(ctx, list)`. `TestUpgradeWire` uses it
  to build a 0001–0003 database, writes devices, upgrades in place, and
  checks serial lookup, `unmanaged`, agents and the cascade.
- Results with PostgreSQL 16 through the pgwire test driver: all 120 cases,
  `TestUpgradeWire` and the concurrent `Migrate` pass on a C.UTF-8 database
  and on an ICU `en-US` database. On an ICU `tr-TR` database, three
  pre-existing MDM cases fail (`Devices/UpdateUniqueness`,
  `Devices/ListFilters`, `Users/CreateGetRoundTrip`). Their `lower()`-based
  unique indexes and lookups from 0002/0003 depend on the locale: Turkish
  lower-cases `I` to `ı`. All fleet cases pass there. Fixing those cases
  would need new indexes in a 0005 migration (for example `lower(x COLLATE
  "C")`), which is left to the architect.

### Contract observations (core is read-only for M5)

- `FleetStore` gives no transaction across calls. For example, the agent
  service's consume-token / create-device / create-agent sequence is not
  atomic. This is the same limitation as the MDM enrollment flow.
- The contract does not say what happens with a duplicate SourceID inside one
  `ReplaceSourceRecords` call. The stores reject it with ErrInvalid rather
  than letting the last record win.

## Integration: migration 0005 (`0005_agent_links_c_lower.sql`)

- `agents` gains `link_candidate_device_id`, `link_claimed_serial` and
  `link_requested_at` (`core.Agent.PendingLink`; pending iff
  `link_requested_at IS NOT NULL`, partial index), and
  `AgentFilter.PendingLink`. The migration copies the old
  `agent.pending_links` settings document onto the rows of agents that are
  still active, then deletes the document. `TestUpgradeWire` checks this.
- Locale-independent case-insensitive uniqueness: the Windows identifier,
  username and update-plan name indexes are rebuilt on
  `lower(x COLLATE "C")` (ASCII-only folding, like the serial index of
  0004), and `GetDeviceByIdentifier` / `GetUserByUsername` use the same
  expression. Searches (`ListDevices`, `ListAgents`) match when either the
  locale `lower()` or the ASCII `lower(… COLLATE "C")` comparison matches
  (`ciContains`), so ASCII letters fold on every locale and non-ASCII
  letters still fold where the locale folds them. 0001–0004 are unchanged.
- Difference from the memory store, by design: the memory store folds
  non-ASCII letters too (`strings.EqualFold`), the unique indexes fold ASCII
  only. Usernames are ASCII (`core.NormalizeUsername`) and Windows
  identifiers are GUID-like, so only non-ASCII update-plan names can differ
  (the patching service checks plan names case-insensitively itself).

