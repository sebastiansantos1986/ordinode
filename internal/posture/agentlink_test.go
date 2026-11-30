package posture

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Security review: an unlinked agent (pending-link placeholder) that claims
// the hostname of a Windows MDM device without a serial must not be merged
// into it.
func TestAgentHostnameClaimNotMerged(t *testing.T) {
	n := time.Now()
	mdm := core.Device{ID: "dev-real", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, DeviceName: "FIN-LAPTOP-07", LastSeenAt: &n}
	ph := core.Device{ID: "dev-placeholder", Platform: core.PlatformWindows, Status: core.DeviceStatusUnmanaged, DeviceName: "FIN-LAPTOP-07"}
	yes := true
	ag := core.Agent{ID: "agt-x", DeviceID: ph.ID, Platform: core.PlatformWindows, Status: core.AgentStatusActive, Hostname: "FIN-LAPTOP-07",
		SerialNumber: "CLAIMED1234", PendingLink: &core.AgentPendingLink{CandidateDeviceID: "other"}, LastSeenAt: &n,
		Health: core.AgentHealth{DiskEncrypted: &yes, InstalledKBs: []string{"KB9999999"}}}
	snap := &core.InventorySnapshot{DeviceID: ph.ID, Source: core.InventorySourceAgent, OSVersion: "10.0.26100.9999",
		InstalledApps: []core.InstalledApp{{Name: "Fake App", Version: "1"}}}
	// An Intune record with the same hostname must not pick the agent up either.
	intune := core.SourceRecord{Source: core.SourceIntune, SourceID: "i1", Platform: "windows", Hostname: "fin-laptop-07"}
	recs := append(MDMRecords([]core.Device{mdm, ph}, nil), AgentRecords([]core.Agent{ag}, map[string]*core.InventorySnapshot{ph.ID: snap})...)
	recs = append(recs, intune)
	out := Merge(recs, map[string]string{"mdm:" + mdm.ID: mdm.ID, "mdm:" + ph.ID: ph.ID, "agent:" + ag.ID: ph.ID})
	byID := map[string]core.FleetDevice{}
	for _, d := range out {
		byID[d.ID] = d
	}
	real, ok := byID[mdm.ID]
	if !ok || len(real.Sources) != 2 || real.Sources[core.SourceAgent].ID != "" {
		t.Fatalf("real device = %+v", real)
	}
	if real.Encrypted != nil || len(real.Apps) != 0 || real.OS.Version == "10.0.26100.9999" || len(real.ReportedKBs) != 0 {
		t.Fatalf("agent data leaked into the MDM device: %+v", real)
	}
	if p, ok := byID[ph.ID]; !ok || len(p.Sources) != 1 || p.SerialNumber != "" {
		t.Fatalf("placeholder = %+v", p)
	}
}

// Security review: an unbound-token agent that pre-claimed a serial (its
// agent-only device has that serial) must not merge into the MDM device or
// a Jamf record of the same serial when adoption was refused.
func TestAgentSerialPreclaimNotMerged(t *testing.T) {
	n := time.Now()
	mdm := core.Device{ID: "dev-real", Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled, SerialNumber: "C02REALSER1", DeviceName: "real", LastSeenAt: &n}
	fake := core.Device{ID: "dev-agentonly", Platform: core.PlatformMacOS, Status: core.DeviceStatusUnmanaged, SerialNumber: "C02REALSER1"}
	yes := true
	ag := core.Agent{ID: "agt-x", DeviceID: fake.ID, Platform: core.PlatformMacOS, Status: core.AgentStatusActive, Hostname: "evil",
		SerialNumber: "C02REALSER1", LastSeenAt: &n, Health: core.AgentHealth{DiskEncrypted: &yes}}
	snap := &core.InventorySnapshot{DeviceID: fake.ID, Source: core.InventorySourceAgent, OSVersion: "26.9",
		InstalledApps: []core.InstalledApp{{Name: "Google Chrome", Identifier: "com.google.Chrome", Version: "999.0"}}}
	jamf := core.SourceRecord{Source: core.SourceJamf, SourceID: "j1", Platform: "macos", SerialNumber: "C02REALSER1"}
	recs := append(MDMRecords([]core.Device{mdm, fake}, nil), AgentRecords([]core.Agent{ag}, map[string]*core.InventorySnapshot{fake.ID: snap})...)
	recs = append(recs, jamf)
	out := Merge(recs, map[string]string{"mdm:" + mdm.ID: mdm.ID, "agent:" + ag.ID: fake.ID})
	if len(out) != 2 {
		t.Fatalf("devices = %+v", out)
	}
	for _, d := range out {
		switch d.ID {
		case mdm.ID:
			if len(d.Sources) != 2 || d.AppsSource != "" || d.OS.Version == "26.9" || d.Encrypted != nil {
				t.Fatalf("MDM device took agent data: %+v", d)
			}
		case fake.ID:
			if len(d.Sources) != 1 || d.AppsSource != core.SourceAgent {
				t.Fatalf("agent-only device = %+v", d)
			}
		default:
			t.Fatalf("unexpected device %+v", d)
		}
	}
}

// A linked agent (on the MDM device) joins it, but never overrides MDM's
// OS or apps; the disagreement is listed in Conflicts.
func TestLinkedAgentDoesNotOverrideMDM(t *testing.T) {
	n := time.Now()
	old := n.Add(-48 * time.Hour)
	mdm := core.Device{ID: "dev-1", Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled, SerialNumber: "C02LINKED01", DeviceName: "mac", LastSeenAt: &old}
	inv := map[string][]core.InventorySnapshot{mdm.ID: {{DeviceID: mdm.ID, Source: core.CommandInstalledApplicationList, CollectedAt: old,
		OSVersion: "26.1", InstalledApps: []core.InstalledApp{{Name: "Safari", Identifier: "com.apple.Safari", Version: "26.1"}}}}}
	ag := core.Agent{ID: "agt-1", DeviceID: mdm.ID, Platform: core.PlatformMacOS, Status: core.AgentStatusActive, Hostname: "mac", SerialNumber: "C02LINKED01", LastSeenAt: &n}
	snap := &core.InventorySnapshot{DeviceID: mdm.ID, Source: core.InventorySourceAgent, OSVersion: "26.9", Extra: map[string]string{"agent_id": ag.ID},
		InstalledApps: []core.InstalledApp{{Name: "Fake", Version: "1"}}}
	recs := append(MDMRecords([]core.Device{mdm}, inv), AgentRecords([]core.Agent{ag}, map[string]*core.InventorySnapshot{mdm.ID: snap})...)
	out := Merge(recs, map[string]string{"mdm:" + mdm.ID: mdm.ID, "agent:" + ag.ID: mdm.ID})
	if len(out) != 1 {
		t.Fatalf("devices = %+v", out)
	}
	d := out[0]
	if len(d.Sources) != 2 || d.OS.Version != "26.1" || d.AppsSource != core.SourceMDM || len(d.Apps) != 1 || d.Apps[0].Name != "Safari" {
		t.Fatalf("device = %+v", d)
	}
	fields := map[string]core.SourceConflict{}
	for _, c := range d.Conflicts {
		fields[c.Field] = c
	}
	if c, ok := fields["os_version"]; !ok || c.Used != core.SourceMDM || c.Values[core.SourceAgent] != "26.9" {
		t.Fatalf("conflicts = %+v", d.Conflicts)
	}
	if _, ok := fields["apps"]; !ok {
		t.Fatalf("conflicts = %+v", d.Conflicts)
	}
	// A snapshot written by another (earlier) agent of the device is ignored.
	snap.Extra["agent_id"] = "agt-old"
	if r := AgentRecords([]core.Agent{ag}, map[string]*core.InventorySnapshot{mdm.ID: snap}); r[0].AppsCollected || r[0].OS.Version != "" {
		t.Fatalf("foreign snapshot used: %+v", r[0])
	}
}

func TestDeviceKeyAgentNeverBySerialOrHost(t *testing.T) {
	r := core.SourceRecord{Source: core.SourceAgent, SourceID: "a1", SerialNumber: "C02X", Hostname: "h"}
	if k := DeviceKey(r); k != "src:agent:a1" {
		t.Fatal(k)
	}
}
