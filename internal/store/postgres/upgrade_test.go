package postgres

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// TestUpgradeWire checks the in-place upgrade of a database that ran the
// migrations up to 0003 (the last release before the PatchOps merge) to the
// current schema: existing devices survive, are found by
// ListDevicesBySerial through the new index, and the fleet tables work.
// Runs with MDM_TEST_PGWIRE_DSN (see TestConformanceWire); it DROPS the
// public schema.
func TestUpgradeWire(t *testing.T) {
	dsn := os.Getenv("MDM_TEST_PGWIRE_DSN")
	if dsn == "" {
		t.Skip("MDM_TEST_PGWIRE_DSN not set")
	}
	db, err := sql.Open(wireDriverName, dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	defer s.Close()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err != nil {
		t.Fatal(err)
	}
	all, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	var old []Migration
	for _, m := range all {
		if m.Version < "0004" {
			old = append(old, m)
		}
	}
	if len(old) != 3 {
		t.Fatalf("expected 3 pre-merge migrations, got %d", len(old))
	}
	if err := s.migrate(ctx, old); err != nil {
		t.Fatalf("migrate to 0003: %v", err)
	}

	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	mk := func(id, serial string, updated time.Duration) *core.Device {
		return &core.Device{ID: id, Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled,
			Identifier: "udid-" + id, SerialNumber: serial, Apple: &core.AppleDeviceState{UDID: "udid-" + id},
			CreatedAt: t0, UpdatedAt: t0.Add(updated)}
	}
	for _, d := range []*core.Device{mk("old1", "c02-abc 123", 0), mk("old2", "C02ABC123", time.Hour), mk("old3", "OTHER99999", 0)} {
		if err := s.CreateDevice(ctx, d); err != nil {
			t.Fatalf("create device on 0003 schema: %v", err)
		}
	}
	unmanaged := mk("um", "UNMANAGED1", 0)
	unmanaged.Status = core.DeviceStatusUnmanaged
	if err := s.CreateDevice(ctx, unmanaged); err == nil {
		t.Fatal("0003 schema accepted status unmanaged")
	}

	// Upgrade in place, as Open does at startup.
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil || n != len(all) {
		t.Fatalf("schema_migrations = %d (%v), want %d", n, err, len(all))
	}
	got, err := s.ListDevicesBySerial(ctx, core.PlatformMacOS, "C02ABC123")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "old2" || got[1].ID != "old1" {
		t.Fatalf("ListDevicesBySerial after upgrade: %+v", got)
	}
	if err := s.CreateDevice(ctx, unmanaged); err != nil {
		t.Fatalf("unmanaged after upgrade: %v", err)
	}
	if err := s.CreateAgent(ctx, &core.Agent{ID: "a1", DeviceID: "old1", Platform: core.PlatformMacOS,
		Status: core.AgentStatusActive, EnrolledAt: t0, CreatedAt: t0, UpdatedAt: t0}); err != nil {
		t.Fatalf("agent on pre-existing device: %v", err)
	}
	if err := s.DeleteDevice(ctx, "old1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAgent(ctx, "a1"); err == nil {
		t.Fatal("agent survived device delete")
	}

	// The lookup must use the serial indexes (expression match). Fill the
	// table so the planner prefers them to scanning a whole partial index.
	if _, err := db.ExecContext(ctx, `INSERT INTO devices (id, platform, status, identifier, serial_number, created_at, updated_at)
SELECT 'bulk' || g, 'macos', 'enrolled', 'bulk-udid-' || g, 'SN' || g, now(), now() FROM generate_series(1, 5000) g;
ANALYZE devices`); err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rows, err := conn.QueryContext(ctx, "EXPLAIN SELECT id FROM devices WHERE platform = $1 AND ("+
		serialKeySQL+" = $2 OR "+serialNonASCIISQL+")", "macos", "C02ABC123")
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	rows.Close()
	p := strings.Join(plan, "\n")
	if !strings.Contains(p, "devices_serial_key_idx") || !strings.Contains(p, "devices_serial_nonascii_idx") {
		t.Fatalf("serial lookup does not use the indexes:\n%s", p)
	}
}

// TestUpgrade0005Wire upgrades a database that ran the migrations up to
// 0004 (the PatchOps merge as shipped by the modules) to 0005: pending
// agent links move from the settings document onto the agents rows, and
// the case-insensitive unique indexes are rebuilt locale-independently.
// Runs with MDM_TEST_PGWIRE_DSN; it DROPS the public schema.
func TestUpgrade0005Wire(t *testing.T) {
	dsn := os.Getenv("MDM_TEST_PGWIRE_DSN")
	if dsn == "" {
		t.Skip("MDM_TEST_PGWIRE_DSN not set")
	}
	db, err := sql.Open(wireDriverName, dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	defer s.Close()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err != nil {
		t.Fatal(err)
	}
	all, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	var old []Migration
	for _, m := range all {
		if m.Version < "0005" {
			old = append(old, m)
		}
	}
	if len(old) != 4 || len(all) < 5 {
		t.Fatalf("expected 4 migrations before 0005, got %d of %d", len(old), len(all))
	}
	if err := s.migrate(ctx, old); err != nil {
		t.Fatalf("migrate to 0004: %v", err)
	}

	t0 := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	for _, d := range []*core.Device{
		{ID: "mdm", Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled, Identifier: "udid-mdm", SerialNumber: "C02CLAIM01",
			Apple: &core.AppleDeviceState{UDID: "udid-mdm"}, CreatedAt: t0, UpdatedAt: t0},
		{ID: "ph", Platform: core.PlatformMacOS, Status: core.DeviceStatusUnmanaged, Identifier: "agent:a1", CreatedAt: t0, UpdatedAt: t0},
		{ID: "win", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, Identifier: "WIN-Device-ID",
			Windows: &core.WindowsDeviceState{}, CreatedAt: t0, UpdatedAt: t0},
	} {
		if err := s.CreateDevice(ctx, d); err != nil {
			t.Fatalf("device %s on 0004: %v", d.ID, err)
		}
	}
	// Agents as the 0004 store wrote them (no link columns yet).
	if _, err := db.ExecContext(ctx, `INSERT INTO agents (id, device_id, platform, status, enrolled_at, created_at, updated_at) VALUES
('a1', 'ph', 'macos', 'active', '2026-05-06T07:08:09Z', '2026-05-06T07:08:09Z', '2026-05-06T07:08:09Z'),
('a2', 'ph', 'macos', 'revoked', '2026-05-06T07:08:09Z', '2026-05-06T07:08:09Z', '2026-05-06T07:08:09Z'),
('a3', 'mdm', 'macos', 'active', '2026-05-06T07:08:09Z', '2026-05-06T07:08:09Z', '2026-05-06T07:08:09Z')`); err != nil {
		t.Fatal(err)
	}
	doc := `{"a1":{"agent_id":"a1","device_id":"ph","candidate_device_id":"mdm","platform":"macos","claimed_serial":"C02CLAIM01","hostname":"h","created_at":"2026-05-06T08:00:00Z"},
"a2":{"agent_id":"a2","candidate_device_id":"mdm","created_at":"2026-05-06T08:00:00Z"},
"gone":{"agent_id":"gone","candidate_device_id":"mdm","created_at":"2026-05-06T08:00:00Z"}}`
	if err := s.PutSetting(ctx, "agent.pending_links", []byte(doc), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, &core.User{ID: "u1", Username: "admin", Role: core.RoleAdmin, PasswordHash: "x", CreatedAt: t0, PasswordChangedAt: t0}); err != nil {
		t.Fatal(err)
	}

	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("upgrade to 0005: %v", err)
	}
	a1, err := s.GetAgent(ctx, "a1")
	if err != nil {
		t.Fatal(err)
	}
	want := &core.AgentPendingLink{CandidateDeviceID: "mdm", ClaimedSerial: "C02CLAIM01", RequestedAt: time.Date(2026, 5, 6, 8, 0, 0, 0, time.UTC)}
	if a1.PendingLink == nil || *a1.PendingLink != *want {
		t.Fatalf("a1 pending link = %+v", a1.PendingLink)
	}
	for _, id := range []string{"a2", "a3"} {
		if a, err := s.GetAgent(ctx, id); err != nil || a.PendingLink != nil {
			t.Fatalf("%s: %v %+v", id, err, a)
		}
	}
	if _, err := s.GetSetting(ctx, "agent.pending_links"); err == nil {
		t.Fatal("legacy pending-links document kept")
	}
	list, err := s.ListAgents(ctx, core.AgentFilter{PendingLink: true})
	if err != nil || len(list) != 1 || list[0].ID != "a1" {
		t.Fatalf("pending filter: %v %+v", err, list)
	}

	// Rebuilt indexes and the matching lookups.
	if d, err := s.GetDeviceByIdentifier(ctx, core.PlatformWindows, "win-device-id"); err != nil || d.ID != "win" {
		t.Fatalf("windows identifier lookup: %v %+v", err, d)
	}
	dup := &core.Device{ID: "win2", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, Identifier: "win-DEVICE-id",
		Windows: &core.WindowsDeviceState{}, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateDevice(ctx, dup); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("windows identifier uniqueness: %v", err)
	}
	if u, err := s.GetUserByUsername(ctx, "ADMIN"); err != nil || u.ID != "u1" {
		t.Fatalf("username lookup: %v %+v", err, u)
	}
	var defs []string
	rows, err := db.QueryContext(ctx, `SELECT indexdef FROM pg_indexes WHERE indexname IN
('devices_windows_identifier_key', 'users_username_key', 'update_plans_name_key', 'agents_pending_link_idx') ORDER BY indexname`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		defs = append(defs, d)
	}
	rows.Close()
	if len(defs) != 4 {
		t.Fatalf("indexes: %v", defs)
	}
	for _, d := range defs[1:] { // agents_pending_link_idx sorts first
		if !strings.Contains(d, `COLLATE "C"`) {
			t.Errorf("index not locale-independent: %s", d)
		}
	}
}
