// Package postgres implements core.Store on PostgreSQL via database/sql.
//
// OWNER: implementer #9 (also owns internal/store/memory and migrations/).
// Imports allowed: standard library, mdm/internal/core, mdm/migrations.
// NO third-party imports except in driver_pgx.go (build tag "postgres").
//
// SQL uses $n placeholders. Unique violations (SQLSTATE 23505) map to
// core.ErrConflict and FK violations (23503) to core.ErrNotFound; detect them
// WITHOUT importing the driver (e.g. errors.As to an interface
// { SQLState() string }, which pgconn.PgError implements). sql.ErrNoRows ->
// core.ErrNotFound. JSONB columns are written/read as JSON text ([]byte).
// Integration tests need a live database: read the DSN from env
// MDM_TEST_POSTGRES_DSN and t.Skip when it is unset (and when the "pgx"
// driver is not registered, i.e. default builds).
//
// Implementation notes:
//   - Parameters are passed only as string, int64/int, bool, []byte,
//     time.Time (UTC) or nil, so any database/sql Postgres driver works.
//   - JSONB is written as `$n::text::jsonb` and read as `col::text`, so the
//     driver only ever sees text.
//   - Text ORDER BY tie breakers use COLLATE "C" (byte order), matching the
//     memory store regardless of the database's default collation.
//   - Returned times are converted to UTC.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Store implements core.Store on PostgreSQL.
type Store struct {
	db *sql.DB
}

var _ core.Store = (*Store)(nil)

// New wraps an open *sql.DB (driver "pgx" in production builds). It does not
// run migrations; call Migrate.
func New(db *sql.DB) *Store { return &Store{db: db} }

// DriverName is the database/sql driver registered by driver_pgx.go.
const DriverName = "pgx"

// ErrDriverMissing is returned by Open when the binary was built without
// the "postgres" build tag.
var ErrDriverMissing = errors.New("postgres: driver not compiled in; rebuild with -tags postgres")

// Open opens a connection pool for dsn (a libpq/pgx URL such as
// "postgres://user:pass@host:5432/mdm?sslmode=disable"), pings it, and runs
// Migrate. Returns ErrDriverMissing when the driver is not registered.
func Open(ctx context.Context, dsn string) (*Store, error) {
	if !driverRegistered() {
		return nil, ErrDriverMissing
	}
	db, err := sql.Open(DriverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: open: %w", err)
	}
	s := New(db)
	if err := s.Ping(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}
	if err := s.Migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func driverRegistered() bool {
	for _, d := range sql.Drivers() {
		if d == DriverName {
			return true
		}
	}
	return false
}

// Ping checks connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Close closes the underlying pool.
func (s *Store) Close() error { return s.db.Close() }

// --- error mapping -----------------------------------------------------------

type sqlStater interface{ SQLState() string }

// SQLSTATE codes we map.
const (
	stateUniqueViolation     = "23505"
	stateForeignKeyViolation = "23503"
	stateCheckViolation      = "23514"
	stateNotNullViolation    = "23502"
	stateInvalidText         = "22P02"
)

// mapErr converts driver errors to core sentinels. what describes the
// operation for the message. Mapped errors (conflict, not found, invalid)
// carry only the sentinel: driver messages (constraint names, values,
// SQL) are logged, never returned, because callers may show error text to
// API clients. Unmapped errors (connection failures, cancellation) are
// wrapped so that errors.Is(err, context.Canceled) etc. keep working.
func mapErr(err error, what string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("postgres: %s: %w", what, core.ErrNotFound)
	}
	var st sqlStater
	if errors.As(err, &st) {
		code := st.SQLState()
		var sentinel error
		switch code {
		case stateUniqueViolation:
			sentinel = core.ErrConflict
		case stateForeignKeyViolation:
			sentinel = core.ErrNotFound
		case stateCheckViolation, stateNotNullViolation, stateInvalidText:
			sentinel = core.ErrInvalid
		}
		if sentinel != nil {
			slog.Debug("postgres: constraint error", "op", what, "sqlstate", code, "err", err)
			return fmt.Errorf("postgres: %s: %w", what, sentinel)
		}
	}
	slog.Warn("postgres: query failed", "op", what, "err", err)
	return fmt.Errorf("postgres: %s: %w", what, err)
}

func notFound(what string) error { return fmt.Errorf("postgres: %s: %w", what, core.ErrNotFound) }

// execOne runs an UPDATE/DELETE and returns ErrNotFound when no row matched.
func (s *Store) execOne(ctx context.Context, what, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return mapErr(err, what)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapErr(err, what)
	}
	if n == 0 {
		return notFound(what)
	}
	return nil
}

// --- value helpers -----------------------------------------------------------

func ts(t time.Time) time.Time { return t.UTC() }

func nullTS(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

func nullBytes(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

func timePtr(n sql.NullTime) *time.Time {
	if !n.Valid {
		return nil
	}
	t := n.Time.UTC()
	return &t
}

// jsonArg encodes v for a `$n::text::jsonb` parameter; empty values are NULL.
func jsonArg(v any, empty bool) (any, error) {
	if empty {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("postgres: encode json: %w", err)
	}
	return string(b), nil
}

func jsonScan(n sql.NullString, v any) error {
	if !n.Valid || n.String == "" || n.String == "null" {
		return nil
	}
	if err := json.Unmarshal([]byte(n.String), v); err != nil {
		return fmt.Errorf("postgres: decode json: %w", err)
	}
	return nil
}

// cols joins column names for a SELECT/INSERT list.
func cols(c []string) string { return strings.Join(c, ", ") }

// placeholders returns "$from, $from+1, ..." for n values.
func placeholders(from, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteByte('$')
		b.WriteString(strconv.Itoa(from + i))
	}
	return b.String()
}

// insertSQL builds INSERT INTO table (cols) VALUES ($1..$n) with jsonb casts
// for the listed JSON columns.
func insertSQL(table string, columns []string, jsonCols ...string) string {
	vals := make([]string, len(columns))
	for i, c := range columns {
		vals[i] = "$" + strconv.Itoa(i+1)
		for _, j := range jsonCols {
			if c == j {
				vals[i] += "::text::jsonb"
			}
		}
	}
	return "INSERT INTO " + table + " (" + cols(columns) + ") VALUES (" + strings.Join(vals, ", ") + ")"
}

// selectList renders columns for SELECT, reading JSON columns as text.
func selectList(columns []string, jsonCols ...string) string {
	out := make([]string, len(columns))
	for i, c := range columns {
		out[i] = c
		for _, j := range jsonCols {
			if c == j {
				out[i] = c + "::text"
			}
		}
	}
	return strings.Join(out, ", ")
}

// where accumulates WHERE conditions and their arguments.
type where struct {
	conds []string
	args  []any
}

// add appends a condition; each "?" in cond is replaced by the next $n.
func (w *where) add(cond string, args ...any) {
	for _, a := range args {
		w.args = append(w.args, a)
		cond = strings.Replace(cond, "?", "$"+strconv.Itoa(len(w.args)), 1)
	}
	w.conds = append(w.conds, cond)
}

// ciContains is a case-insensitive "any of cols contains ?" condition
// (strpos, so no LIKE wildcards). lower() follows the database locale
// (on an ICU tr-TR database lower('I') is 'ı'), so each column is also
// compared with ASCII-only folding (COLLATE "C"): ASCII letters match
// case-insensitively on every locale, like the memory store, and
// non-ASCII letters still fold where the locale folds them. Each column
// takes two arguments (ciArgs).
func ciContains(cols ...string) string {
	parts := make([]string, 0, 2*len(cols))
	for _, c := range cols {
		parts = append(parts,
			"strpos(lower("+c+"), lower(?::text)) > 0",
			"strpos(lower("+c+` COLLATE "C"), lower(?::text COLLATE "C")) > 0`)
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// ciArgs repeats the search term for ciContains over n columns.
func ciArgs(search string, n int) []any {
	out := make([]any, 2*n)
	for i := range out {
		out[i] = search
	}
	return out
}

func (w *where) sql() string {
	if len(w.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.conds, " AND ")
}

// page appends LIMIT/OFFSET for a normalized page.
func (w *where) page(p core.Page) string {
	p = p.Normalize()
	w.args = append(w.args, p.Limit, p.Offset)
	n := len(w.args)
	return " LIMIT $" + strconv.Itoa(n-1) + " OFFSET $" + strconv.Itoa(n)
}

func statusesIn(w *where, column string, statuses []core.CommandStatus) {
	if len(statuses) == 0 {
		return
	}
	ph := make([]string, len(statuses))
	args := make([]any, len(statuses))
	for i, st := range statuses {
		ph[i] = "?"
		args[i] = string(st)
	}
	w.add(column+" IN ("+strings.Join(ph, ", ")+")", args...)
}
