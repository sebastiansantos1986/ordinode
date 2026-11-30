package postgres

import (
	"context"
	"database/sql"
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
