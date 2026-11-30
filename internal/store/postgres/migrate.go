package postgres

import (
	"context"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/sebastiansantos1986/ordinode/migrations"
)

// migrationLockID is the pg_advisory_lock key serializing Migrate across
// replicas (arbitrary constant: "mdm-migr").
const migrationLockID int64 = 0x6d646d2d6d696772

// Migration is one embedded migration file.
type Migration struct {
	Version string // file name, e.g. "0001_init.sql"
	SQL     string
}

// Migrations returns the embedded migrations in the order Migrate applies
// them (lexical file name order).
func Migrations() ([]Migration, error) {
	return loadMigrations(migrations.FS)
}

func loadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("postgres: read migrations: %w", err)
	}
	var out []Migration
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("postgres: read migration %s: %w", e.Name(), err)
		}
		out = append(out, Migration{Version: e.Name(), SQL: string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// Migrate applies every not-yet-applied file of migrations.FS in lexical
// order (each in a transaction), recording it in schema_migrations. Safe to
// call concurrently from several replicas (use pg_advisory_lock).
//
// Each file is executed as one Exec without parameters, so it may contain
// several statements (the pgx driver uses the simple query protocol for
// parameterless Exec).
func (s *Store) Migrate(ctx context.Context) error {
	list, err := Migrations()
	if err != nil {
		return err
	}
	return s.migrate(ctx, list)
}

// migrate applies the not-yet-applied migrations of list, in order. Tests
// call it with a prefix of Migrations() to build an older schema.
func (s *Store) migrate(ctx context.Context, list []Migration) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("postgres: migrate: conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrationLockID); err != nil {
		return fmt.Errorf("postgres: migrate: lock: %w", err)
	}
	defer func() {
		// Use a fresh context so the lock is released even if ctx is done;
		// closing the session would release it anyway.
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", migrationLockID)
	}()

	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
    version    TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`); err != nil {
		return fmt.Errorf("postgres: migrate: create schema_migrations: %w", err)
	}

	applied := map[string]bool{}
	rows, err := conn.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("postgres: migrate: list applied: %w", err)
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return fmt.Errorf("postgres: migrate: list applied: %w", err)
		}
		applied[v] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("postgres: migrate: list applied: %w", err)
	}

	for _, m := range list {
		if applied[m.Version] {
			continue
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("postgres: migrate %s: begin: %w", m.Version, err)
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			tx.Rollback()
			return fmt.Errorf("postgres: migrate %s: %w", m.Version, err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", m.Version); err != nil {
			tx.Rollback()
			return fmt.Errorf("postgres: migrate %s: record: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("postgres: migrate %s: commit: %w", m.Version, err)
		}
	}
	return nil
}
