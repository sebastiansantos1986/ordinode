package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/store/storetest"
	"github.com/sebastiansantos1986/ordinode/migrations"
)

// TestConformance runs the shared suite against a real database through the
// production driver ("pgx", only with -tags postgres) when
// MDM_TEST_POSTGRES_DSN is set. WARNING: it TRUNCATES every table of that
// database; point it at a throwaway database.
func TestConformance(t *testing.T) {
	dsn := os.Getenv("MDM_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("MDM_TEST_POSTGRES_DSN not set")
	}
	if !driverRegistered() {
		t.Skip("pgx driver not compiled in (build with -tags postgres)")
	}
	s, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	runSuite(t, s)
}

// TestConformanceWire runs the same suite through the stdlib-only test
// driver in pgwire_test.go when MDM_TEST_PGWIRE_DSN is set, e.g.
// "host=127.0.0.1 port=5432 user=postgres dbname=mdmtest". This lets the SQL
// be verified against a real server without the pgx module. It TRUNCATES
// every table.
func TestConformanceWire(t *testing.T) {
	dsn := os.Getenv("MDM_TEST_PGWIRE_DSN")
	if dsn == "" {
		t.Skip("MDM_TEST_PGWIRE_DSN not set")
	}
	db, err := sql.Open(wireDriverName, dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(20)
	s := New(db)
	defer s.Close()
	ctx := context.Background()
	// Start from an empty schema and migrate from several "replicas" at
	// once: the advisory lock must serialize them.
	if _, err := db.ExecContext(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() { errs <- s.Migrate(ctx) }()
	}
	for i := 0; i < 4; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent Migrate: %v", err)
		}
	}
	runSuite(t, s)
}

func runSuite(t *testing.T, s *Store) {
	ctx := context.Background()
	// Migrate is idempotent.
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	ms, _ := Migrations()
	if n < len(ms) {
		t.Fatalf("schema_migrations has %d rows, want >= %d", n, len(ms))
	}
	storetest.Run(t, func(t *testing.T) core.Store {
		if _, err := s.db.ExecContext(ctx, `TRUNCATE devices, enrollment_tokens, enrollments, certificates,
commands, profiles, assignments, inventory_snapshots, audit_events, api_tokens, users, sessions,
agent_tokens, agents, source_records, source_states, feed_states, catalog_entries, remediations,
update_plans, agent_notifications, notification_actions, settings, metric_points, patch_jobs CASCADE`); err != nil {
			t.Fatalf("truncate: %v", err)
		}
		return s
	})
}

func TestOpenWithoutDriver(t *testing.T) {
	if driverRegistered() {
		t.Skip("pgx driver registered")
	}
	_, err := Open(context.Background(), "postgres://localhost/x")
	if !errors.Is(err, ErrDriverMissing) {
		t.Fatalf("got %v, want ErrDriverMissing", err)
	}
}

type fakePgErr string

func (e fakePgErr) Error() string    { return "pg error " + string(e) }
func (e fakePgErr) SQLState() string { return string(e) }

func TestMapErr(t *testing.T) {
	if mapErr(nil, "x") != nil {
		t.Fatal("nil")
	}
	cases := []struct {
		in   error
		want error
	}{
		{sql.ErrNoRows, core.ErrNotFound},
		{fmt.Errorf("wrapped: %w", fakePgErr("23505")), core.ErrConflict},
		{fakePgErr("23503"), core.ErrNotFound},
		{fakePgErr("23514"), core.ErrInvalid},
		{fakePgErr("22P02"), core.ErrInvalid},
	}
	for _, c := range cases {
		got := mapErr(c.in, "op")
		if !errors.Is(got, c.want) {
			t.Errorf("mapErr(%v) = %v, want %v", c.in, got, c.want)
		}
		if strings.Contains(got.Error(), "pg error") {
			t.Errorf("mapErr(%v) = %q exposes the driver message", c.in, got)
		}
	}
	other := errors.New("boom")
	got := mapErr(other, "op")
	if !errors.Is(got, other) || errors.Is(got, core.ErrNotFound) || errors.Is(got, core.ErrConflict) {
		t.Fatalf("mapErr(other) = %v", got)
	}
}

func TestMigrationsOrdered(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 || ms[0].Version != "0001_init.sql" {
		t.Fatalf("migrations: %+v", ms)
	}
	re := regexp.MustCompile(`^\d{4}_[a-z0-9_]+\.sql$`)
	for i, m := range ms {
		if !re.MatchString(m.Version) {
			t.Errorf("bad migration name %q", m.Version)
		}
		if i > 0 && ms[i-1].Version >= m.Version {
			t.Errorf("not sorted: %q then %q", ms[i-1].Version, m.Version)
		}
		if strings.TrimSpace(m.SQL) == "" {
			t.Errorf("%s is empty", m.Version)
		}
	}
}

// schemaColumns parses CREATE TABLE blocks of all migrations (simple
// one-column-per-line format) into table -> columns.
func schemaColumns(t *testing.T) map[string][]string {
	t.Helper()
	ms, err := loadMigrations(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	createRe := regexp.MustCompile(`(?i)^CREATE TABLE (?:IF NOT EXISTS )?(\w+) \($`)
	colRe := regexp.MustCompile(`^\s+([a-z_][a-z0-9_]*)\s+[A-Z]`)
	addRe := regexp.MustCompile(`(?i)^ALTER TABLE (\w+) ADD COLUMN (?:IF NOT EXISTS )?(\w+)`)
	for _, m := range ms {
		table := ""
		for _, line := range strings.Split(m.SQL, "\n") {
			if mm := createRe.FindStringSubmatch(line); mm != nil {
				table = mm[1]
				continue
			}
			if mm := addRe.FindStringSubmatch(line); mm != nil {
				out[mm[1]] = append(out[mm[1]], mm[2])
				continue
			}
			if table == "" {
				continue
			}
			if strings.HasPrefix(line, ")") {
				table = ""
				continue
			}
			if mm := colRe.FindStringSubmatch(line); mm != nil {
				switch strings.ToUpper(mm[1]) {
				case "PRIMARY", "UNIQUE", "CHECK", "CONSTRAINT", "FOREIGN":
					continue
				}
				out[table] = append(out[table], mm[1])
			}
		}
	}
	return out
}

// TestColumnsMatchSchema checks, column by column, that every column list
// used by the store is exactly the table's column set in the migrations.
func TestColumnsMatchSchema(t *testing.T) {
	schema := schemaColumns(t)
	check := func(table string, got []string) {
		want := append([]string(nil), schema[table]...)
		g := append([]string(nil), got...)
		sort.Strings(want)
		sort.Strings(g)
		if strings.Join(g, ",") != strings.Join(want, ",") {
			t.Errorf("%s: store columns\n  %v\nschema columns\n  %v", table, g, want)
		}
	}
	check("devices", deviceCols)
	check("enrollment_tokens", enrollmentTokenCols)
	check("enrollments", enrollmentCols)
	check("certificates", certificateCols)
	check("commands", commandCols)
	check("profiles", profileCols)
	check("assignments", assignmentCols)
	check("inventory_snapshots", snapshotCols)
	check("audit_events", auditCols)
	check("api_tokens", apiTokenCols)
	check("users", userCols)
	check("sessions", sessionCols)
	// PatchOps merge (migrations/0004).
	check("agent_tokens", agentTokenCols)
	check("agents", agentCols)
	check("source_records", sourceRecordCols)
	check("source_states", []string{"source", "status", "connector_state", "updated_at"})
	check("feed_states", []string{"kind", "etag", "last_modified", "fetched_at", "capability", "data", "updated_at"})
	check("catalog_entries", catalogCols)
	check("remediations", remediationCols)
	check("update_plans", updatePlanCols)
	check("agent_notifications", notificationCols)
	check("notification_actions", notificationActionCols)
	check("settings", settingCols)
	check("metric_points", metricPointCols)
	check("patch_jobs", patchJobCols) // migrations/0010
	const fleetTables = 13
	if len(schema) != 13+fleetTables { // the 12 above + schema_migrations + fleet tables
		t.Errorf("schema has %d tables: %v", len(schema), schema)
	}
}

func TestSQLBuilders(t *testing.T) {
	if got := insertSQL("t", []string{"a", "b", "c"}, "b"); got != "INSERT INTO t (a, b, c) VALUES ($1, $2::text::jsonb, $3)" {
		t.Fatal(got)
	}
	var w where
	w.add("a = ?", 1)
	w.add("(b = ? OR c = ?)", 2, 3)
	statusesIn(&w, "s", []core.CommandStatus{core.CommandQueued, core.CommandSent})
	got := w.sql() + w.page(core.Page{Limit: 5, Offset: 2})
	want := " WHERE a = $1 AND (b = $2 OR c = $3) AND s IN ($4, $5) LIMIT $6 OFFSET $7"
	if got != want || len(w.args) != 7 {
		t.Fatalf("got %q (%d args)", got, len(w.args))
	}
	if !strings.Contains(sqlUpdateDevice, "updated_at = $30 WHERE id = $1") || strings.Contains(sqlUpdateDevice, "created_at") || strings.Contains(sqlUpdateDevice, "platform =") {
		t.Fatal(sqlUpdateDevice)
	}
	if strings.Contains(sqlInsertCommand, "seq,") || !strings.HasSuffix(sqlInsertCommand, "RETURNING seq") {
		t.Fatal(sqlInsertCommand)
	}
}
