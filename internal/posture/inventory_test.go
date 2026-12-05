package posture

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
)

// listOnly hides core.PostureInventoryLister: the service reads inventory
// with one ListInventorySnapshots call per device, as before issue #12.
type listOnly struct{ Store }

// snapshotJSON builds a snapshot of st with the given store view.
func snapshotJSON(t *testing.T, st Store, sources core.SourceService) []byte {
	t.Helper()
	svc, err := NewService(Config{Store: st, Sources: sources, Clock: core.NewFixedClock(now), Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := svc.Snapshot(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The one-call inventory read gives the same snapshot as reading each
// device's inventory, on a partial-snapshot case (Echo's review of #12)
// and on a mixed fleet with MDM history and agents.
func TestPostureInventoryMatchesPerDeviceReads(t *testing.T) {
	ctx := context.Background()

	// Windows: a full DeviceInformation command result, then a newer
	// DevInfo-only snapshot (core UpdateWindowsDevInfo: same source, only
	// manufacturer and model). OS, build, encryption and firewall must
	// still come from the older full snapshot.
	st := memory.New()
	t0 := now.Add(-48 * time.Hour)
	seen := now.Add(-time.Hour)
	d := &core.Device{ID: "w1", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, Identifier: "w1", DeviceName: "PC1",
		SerialNumber: "SER12345", OSVersion: "10.0.26100.1", LastSeenAt: &seen, CreatedAt: t0, UpdatedAt: t0}
	if err := st.CreateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	yes := true
	for _, s := range []*core.InventorySnapshot{
		{ID: "s1", DeviceID: "w1", CommandID: "c1", Source: core.CommandDeviceInformation, CollectedAt: t0, OSName: "Windows 11 Pro",
			OSVersion: "10.0.26100.4652", BuildVersion: "26100.4652", DeviceName: "PC1", DiskEncryptionEnabled: &yes, FirewallEnabled: &yes},
		{ID: "s2", DeviceID: "w1", Source: core.CommandDeviceInformation, CollectedAt: t0.Add(time.Hour), Manufacturer: "Dell", Model: "Latitude",
			Extra: map[string]string{"./DevInfo/Man": "Dell"}},
	} {
		if err := st.AddInventorySnapshot(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	src := &storeSources{store: st, at: now}
	one, perDevice := snapshotJSON(t, st, src), snapshotJSON(t, listOnly{st}, src)
	if !bytes.Equal(one, perDevice) {
		t.Fatalf("one-call inventory differs from per-device reads:\n%s\n%s", one, perDevice)
	}
	var snap core.PostureSnapshot
	if err := json.Unmarshal(one, &snap); err != nil {
		t.Fatal(err)
	}
	w := snap.Devices[0]
	if w.OS.Version != "10.0.26100.4652" || w.OS.Build != "26100.4652" || w.Encrypted == nil || !*w.Encrypted || w.Security.Firewall == nil || w.Manufacturer != "Dell" {
		t.Fatalf("fields from the full snapshot lost: os %+v encrypted %v firewall %v manufacturer %q", w.OS, w.Encrypted, w.Security.Firewall, w.Manufacturer)
	}

	// A fleet of ~160 devices: MDM devices with 30 snapshots of three
	// sources, agents with 10, external sources.
	st = memory.New()
	benchFleet(t, ctx, st, 2)
	src = &storeSources{store: st, at: now}
	if one, perDevice := snapshotJSON(t, st, src), snapshotJSON(t, listOnly{st}, src); !bytes.Equal(one, perDevice) {
		t.Fatal("one-call inventory differs from per-device reads on the sample fleet")
	}
}
