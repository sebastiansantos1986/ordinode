# Store implementation notes (module #9: memory, postgres, storetest, migrations)

## Testing

- `internal/store/storetest.Run` is the shared conformance suite (about 70 cases).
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
