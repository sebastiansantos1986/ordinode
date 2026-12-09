// Package storetest is the shared behavioural conformance suite for
// core.Store implementations (internal/store/memory, internal/store/postgres).
//
// Usage from an implementation's test:
//
//	func TestConformance(t *testing.T) {
//		storetest.Run(t, func(t *testing.T) core.Store { return memory.New() })
//	}
//
// newStore must return an EMPTY store each time it is called; the suite
// calls it once per subtest. Subtests run sequentially (never in parallel)
// so a factory may reuse one database and truncate it.
//
// Semantics pinned down by this suite where the core.Store doc comments are
// silent (all implementations must agree):
//   - Get*/Update*/Delete*/Revoke*/Touch*/Bind* on a missing key -> ErrNotFound.
//   - Revoke* on an already revoked entity is a no-op (keeps the first time).
//   - Duplicate primary key on any Create/Add -> ErrConflict. Duplicate
//     EnrollmentToken.SecretHash -> ErrConflict.
//   - Create of a child whose device (or profile) is missing -> ErrNotFound
//     (enrollments, commands, assignments, inventory snapshots). Certificates
//     and audit events have no such reference.
//   - GetDeviceByCertFingerprint("") -> ErrNotFound (empty means "none").
//   - Windows device identifiers are unique and looked up
//     case-insensitively; macOS identifiers exactly (case-sensitively).
//   - UpdateCommandIfStatus with a stale `from` -> ErrConflict, row unchanged.
//   - The Apple sub-struct is returned non-nil iff Platform is macOS and the
//     Windows sub-struct non-nil iff Platform is Windows; the other is dropped.
//   - "ordered by X, then ID" means ID ascending as the tie breaker.
//   - nil and empty slices/maps are interchangeable on read back.
//   - CreateCommand overwrites any caller-provided Seq.
//   - UpdateUser leaves Username and CreatedAt untouched; usernames are
//     unique and looked up case-insensitively.
//   - DeleteSession / TouchSession on a missing session -> ErrNotFound;
//     DeleteUserSessions / DeleteExpiredSessions never return ErrNotFound.
//   - UpdateCommand leaves DeviceID, Platform, Type, ProfileID, Seq and
//     CreatedAt untouched; UpdateDevice and UpdateProfile leave Platform and
//     CreatedAt untouched.
//
// core.FleetStore (fleet*.go; run when the store implements core.FullStore):
//   - The CHECK constraints of migrations/0004 hold in every store: invalid
//     Agent platform/status, CatalogEntry platform/severity, UpdatePlan
//     status, notification status, remediation / action mode other than
//     "simulation", unknown FeedKind or SourceState source -> ErrInvalid.
//   - JSON-valued input that is not valid JSON (settings, metric values,
//     feed data, SourceRecord.Raw, capability samples) -> ErrInvalid. JSON
//     values are compared semantically (Postgres JSONB re-formats them).
//   - ReplaceSourceRecords: duplicate SourceID in one call -> ErrInvalid;
//     a Raw larger than 64 KiB is dropped; any error leaves the previous
//     records in place.
//   - AgentNotification / NotificationAction / Agent with a missing device
//     -> ErrNotFound (FK); ErrConflict wins over ErrNotFound.
//   - PutMetricPoint: empty series or a Date that is not YYYY-MM-DD ->
//     ErrInvalid. PruneMetricPoints(keep < 0) -> ErrInvalid; keep 0 empties
//     the series. List* without paging return a non-nil-or-empty slice.
//   - Update* of the fleet entities keep CreatedAt; Delete*/Update*/Touch*/
//     Revoke*/Consume*/Release* on a missing key -> ErrNotFound.
package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Run executes the full conformance suite.
func Run(t *testing.T, newStore func(t *testing.T) core.Store) {
	t.Helper()
	groups := []struct {
		name  string
		tests []test
	}{
		{"Devices", deviceTests},
		{"EnrollmentTokens", tokenTests},
		{"Enrollments", enrollmentTests},
		{"Certificates", certificateTests},
		{"Commands", commandTests},
		{"Profiles", profileTests},
		{"Assignments", assignmentTests},
		{"Inventory", inventoryTests},
		{"Audit", auditTests},
		{"APITokens", apiTokenTests},
		{"Users", userTests},
		{"Sessions", sessionTests},
		{"Lifecycle", lifecycleTests},
		// core.FleetStore (PatchOps merge); skipped for stores without it.
		{"FleetSerial", fleet(serialTests)},
		{"FleetAgentTokens", fleet(agentTokenTests)},
		{"FleetAgents", fleet(agentTests)},
		{"FleetSources", fleet(sourceTests)},
		{"FleetFeeds", fleet(feedTests)},
		{"FleetCatalog", fleet(catalogTests)},
		{"FleetRemediations", fleet(remediationTests)},
		{"FleetUpdatePlans", fleet(planTests)},
		{"FleetNotifications", fleet(notificationTests)},
		{"FleetSettings", fleet(settingTests)},
		{"FleetMetrics", fleet(metricTests)},
		{"FleetCascades", fleet(cascadeTests)},
		{"PatchJobs", patchJobs(patchJobTests)},
	}
	for _, g := range groups {
		t.Run(g.name, func(t *testing.T) {
			for _, tc := range g.tests {
				t.Run(tc.name, func(t *testing.T) {
					s := newStore(t)
					tc.fn(t, s)
				})
			}
		})
	}
}

type test struct {
	name string
	fn   func(t *testing.T, s core.Store)
}

var ctx = context.Background()

// t0 is the suite's base time: microsecond precision (Postgres limit), UTC.
var t0 = time.Date(2026, 3, 4, 5, 6, 7, 123456000, time.UTC)

func at(d time.Duration) time.Time { return t0.Add(d) }

func ptime(t time.Time) *time.Time { return &t }

func pbool(b bool) *bool { return &b }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func wantErr(t *testing.T, err, target error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: got nil error, want %v", what, target)
	}
	if !errors.Is(err, target) {
		t.Fatalf("%s: got error %v, want errors.Is(%v)", what, err, target)
	}
}

func wantEqual(t *testing.T, got, want any, what string) {
	t.Helper()
	if diffs := diff(got, want); len(diffs) > 0 {
		t.Fatalf("%s: mismatch:\n%s", what, joinDiffs(diffs))
	}
}

func wantIDs(t *testing.T, got, want []string, what string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: got %d items %v, want %d %v", what, len(got), got, len(want), want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%s: got order %v, want %v", what, got, want)
		}
	}
}

// --- fixtures ---------------------------------------------------------------

func macDevice(id, udid string) *core.Device {
	return &core.Device{
		ID:                id,
		Platform:          core.PlatformMacOS,
		Status:            core.DeviceStatusEnrolled,
		Identifier:        udid,
		SerialNumber:      "C02" + id,
		DeviceName:        "Mac " + id,
		Model:             "Mac14,2",
		OSVersion:         "14.4",
		EnrollmentTokenID: "tok-" + id,
		CertFingerprint:   "fp-" + id,
		Apple: &core.AppleDeviceState{
			UDID:                  udid,
			Topic:                 "com.apple.mgmt.External.test",
			ProductName:           "Mac14,2",
			BuildVersion:          "23E214",
			Token:                 []byte{0xde, 0xad, 0xbe, 0xef},
			PushMagic:             "magic-" + id,
			UnlockToken:           []byte{1, 2, 3},
			AwaitingConfiguration: true,
			TokenUpdatedAt:        ptime(at(time.Minute)),
		},
		EnrolledAt: ptime(at(2 * time.Minute)),
		LastSeenAt: ptime(at(3 * time.Minute)),
		CreatedAt:  t0,
		UpdatedAt:  at(time.Second),
	}
}

func winDevice(id, deviceID string) *core.Device {
	return &core.Device{
		ID:              id,
		Platform:        core.PlatformWindows,
		Status:          core.DeviceStatusEnrolled,
		Identifier:      deviceID,
		SerialNumber:    "WIN" + id,
		DeviceName:      "DESKTOP-" + id,
		Model:           "Surface",
		OSVersion:       "10.0.22631",
		CertFingerprint: "fp-" + id,
		Windows: &core.WindowsDeviceState{
			HWDevID:        "hw-" + id,
			EnrollmentType: "Device",
			DeviceType:     "CIMClient_Windows",
			OSEdition:      "4",
			EnrolledUser:   "user@example.com",
		},
		EnrolledAt: ptime(t0),
		CreatedAt:  t0,
		UpdatedAt:  t0,
	}
}

func createDevice(t *testing.T, s core.Store, d *core.Device) *core.Device {
	t.Helper()
	must(t, s.CreateDevice(ctx, d))
	return d
}

func enrollmentToken(id string) *core.EnrollmentToken {
	return &core.EnrollmentToken{
		ID:          id,
		SecretHash:  core.HashSecret("secret-" + id),
		Description: "token " + id,
		Platform:    core.PlatformMacOS,
		MaxUses:     0,
		CreatedAt:   t0,
	}
}

func certificate(serial, deviceID string) *core.Certificate {
	return &core.Certificate{
		Serial:            serial,
		Fingerprint:       core.CertFingerprint([]byte("der-" + serial)),
		Template:          core.CertTemplateAppleIdentity,
		Subject:           "CN=" + serial,
		NotBefore:         t0,
		NotAfter:          at(365 * 24 * time.Hour),
		EnrollmentTokenID: "tok",
		DeviceID:          deviceID,
		DER:               []byte("der-" + serial),
		CreatedAt:         t0,
	}
}

func command(id, deviceID string) *core.Command {
	return &core.Command{
		ID:           id,
		DeviceID:     deviceID,
		Platform:     core.PlatformMacOS,
		Type:         core.CommandDeviceInformation,
		Status:       core.CommandQueued,
		ApplePayload: []byte("<plist>" + id + "</plist>"),
		CreatedAt:    t0,
		UpdatedAt:    t0,
	}
}

func winCommand(id, deviceID string) *core.Command {
	return &core.Command{
		ID:       id,
		DeviceID: deviceID,
		Platform: core.PlatformWindows,
		Type:     core.CommandWindowsRaw,
		Status:   core.CommandQueued,
		WindowsOps: []core.WindowsOp{
			{Verb: core.VerbGet, LocURI: "./DevInfo/Man"},
			{Verb: core.VerbReplace, LocURI: "./Device/Vendor/MSFT/Policy/Config/X", Format: "int", Type: "text/plain", Data: "1"},
		},
		CreatedAt: t0,
		UpdatedAt: t0,
	}
}

func macProfile(id, name string) *core.Profile {
	return &core.Profile{
		ID:           id,
		Name:         name,
		Description:  "desc " + name,
		Platform:     core.PlatformMacOS,
		Identifier:   "com.example." + name,
		MobileConfig: []byte("<plist>" + name + "</plist>"),
		Version:      1,
		CreatedAt:    t0,
		UpdatedAt:    t0,
	}
}

func winProfile(id, name string) *core.Profile {
	return &core.Profile{
		ID:          id,
		Name:        name,
		Description: "desc " + name,
		Platform:    core.PlatformWindows,
		WindowsItems: []core.ProfileItem{
			{LocURI: "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength", Format: "int", Data: "8"},
			{LocURI: "./Vendor/MSFT/Thing", Verb: core.VerbAdd, Format: "chr", Type: "text/plain", Data: "x"},
		},
		Version:   1,
		CreatedAt: t0,
		UpdatedAt: t0,
	}
}

func assignment(profileID, deviceID string, created time.Time) *core.Assignment {
	return &core.Assignment{
		ProfileID: profileID,
		DeviceID:  deviceID,
		Status:    core.AssignmentPending,
		CreatedAt: created,
		UpdatedAt: created,
	}
}

func snapshot(id, deviceID string, collected time.Time) *core.InventorySnapshot {
	return &core.InventorySnapshot{
		ID:                    id,
		DeviceID:              deviceID,
		CommandID:             "cmd-" + id,
		Source:                core.CommandDeviceInformation,
		CollectedAt:           collected,
		DeviceName:            "Mac",
		SerialNumber:          "C02",
		Manufacturer:          "Apple",
		Model:                 "Mac14,2",
		ModelName:             "MacBook Air",
		OSName:                "macOS",
		OSVersion:             "14.4",
		BuildVersion:          "23E214",
		StorageTotalBytes:     500_000_000_000,
		StorageFreeBytes:      123_000_000_000,
		MemoryBytes:           16 << 30,
		WiFiMAC:               "aa:bb:cc:dd:ee:ff",
		BluetoothMAC:          "aa:bb:cc:dd:ee:00",
		EthernetMACs:          []string{"11:22:33:44:55:66"},
		IsSupervised:          pbool(false),
		FileVaultEnabled:      pbool(true),
		DiskEncryptionEnabled: pbool(true),
		InstalledApps:         []core.InstalledApp{{Name: "Safari", Identifier: "com.apple.Safari", Version: "17.4", ShortVersion: "17.4", SizeBytes: 1234}},
		Profiles:              []core.InstalledProfile{{Identifier: "com.example.p", DisplayName: "P", UUID: "u", Version: 1, IsManaged: true}},
		Extra:                 map[string]string{"IMEI": "", "Key": "Value"},
	}
}

func auditEvent(id string, tm time.Time) *core.AuditEvent {
	return &core.AuditEvent{
		ID:         id,
		Time:       tm,
		Actor:      "admin",
		Action:     "device.enrolled",
		TargetType: "device",
		TargetID:   "dev-1",
		Details:    map[string]string{"k": "v"},
	}
}

func apiToken(id, name string) *core.APIToken {
	return &core.APIToken{
		ID:        id,
		Name:      name,
		TokenHash: core.HashSecret("api-" + id),
		Prefix:    "abcdef",
		ExpiresAt: ptime(at(24 * time.Hour)),
		CreatedAt: t0,
	}
}
