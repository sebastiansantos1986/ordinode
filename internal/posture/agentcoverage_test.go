package posture

import (
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// A claim join (unbound token, hostname match only) is not agent coverage
// (Echo review, #27): a spoofed agent reporting a real Mac's serial and
// name must not take that Mac off "No Ordinode Agent". Every "has the
// agent" decision goes through FleetDevice.AgentActionable; the agent row
// stays in Sources, marked Unconfirmed. A serial-matching token
// ("trusted") still counts.
func TestClaimJoinIsNotAgentCoverage(t *testing.T) {
	seen := now.Add(-2 * time.Hour)
	jamf := joinJamf(joinSerial, "Janes-MacBook-Pro", func(r *core.SourceRecord) { r.LastCheckIn = &seen })
	ag := joinAgent("agt-1", joinSerial, "Jane's MacBook Pro", "MacBookPro18,3", nil)
	ids := map[string]string{"agent:agt-1": joinDev}
	connected := map[core.SourceKind]bool{core.SourceJamf: true}

	for _, trusted := range []bool{false, true} {
		ag.TrustSerial = trusted
		snap := compute(t, []core.SourceRecord{jamf, ag}, Input{DeviceIDs: ids, Connected: connected})
		if len(snap.Devices) != 1 {
			t.Fatalf("trusted=%v devices = %+v", trusted, snap.Devices)
		}
		d := &snap.Devices[0]
		want := core.AgentJoinClaim
		if trusted {
			want = core.AgentJoinTrusted
		}
		p, ok := d.Sources[core.SourceAgent]
		if d.AgentJoin != want || !ok || p.Unconfirmed == trusted || d.AgentActionable() != trusted {
			t.Fatalf("trusted=%v join %q presence %+v", trusted, d.AgentJoin, p)
		}
		with, without := 0, 1
		if trusted {
			with, without = 1, 0
		}
		if snap.Coverage.WithAgent != with || snap.Coverage.WithoutAgent != without {
			t.Fatalf("trusted=%v coverage %+v", trusted, snap.Coverage)
		}
		if n := FilterDevices(snap, core.FleetDeviceFilter{Source: "no-agent"}).Count; n != without {
			t.Fatalf("trusted=%v no-agent filter = %d", trusted, n)
		}
		if n := FilterDevices(snap, core.FleetDeviceFilter{Source: "agent"}).Count; n != with {
			t.Fatalf("trusted=%v agent filter = %d", trusted, n)
		}
		if n := FilterDevices(snap, core.FleetDeviceFilter{Source: "jamf"}).Count; n != 1 {
			t.Fatalf("trusted=%v jamf filter = %d", trusted, n)
		}
		for src, n := range map[string]int{"e/ Device f/ HasAgent = true": with, "e/ Device f/ HasAgent = false": without, `e/ Device f/ DiscoveredBy = "Ordinode Agent"`: with, `e/ Device f/ DiscoveredBy != "Ordinode Agent"`: without, "e/ Device f/ DiscoveredBy = Jamf": 1} {
			q, err := query.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(query.Run(q, snap.Devices, now)); got != n {
				t.Fatalf("trusted=%v %s = %d, want %d", trusted, src, got, n)
			}
		}
		upd, err := OSUpdates(snap.Devices, OSUpdatesQuery{}, OSUpdatesOptions{})
		if err != nil || len(upd.Rows) != 1 {
			t.Fatalf("os updates %+v %v", upd, err)
		}
		managed := upd.Rows[0].ManagedBy
		if hasAgent := len(managed) == 2 && managed[1] == core.SourceAgent; hasAgent != trusted || managed[0] != core.SourceJamf ||
			(upd.BySource[core.SourceAgent] != nil) != trusted {
			t.Fatalf("trusted=%v managed_by %v by source %v", trusted, managed, upd.BySource)
		}
		agentOnly, err := OSUpdates(snap.Devices, OSUpdatesQuery{Source: "agent"}, OSUpdatesOptions{})
		if err != nil || len(agentOnly.Rows) != with {
			t.Fatalf("trusted=%v os updates source=agent %+v %v", trusted, agentOnly, err)
		}
		diag := diagnose(snap, d, core.VulnDiagnoseRequest{}, nil, nil)
		found := false
		for _, s := range diag.OS.Sources {
			if s.Source == core.SourceAgent {
				found = true
				if s.Unconfirmed == trusted {
					t.Fatalf("trusted=%v diagnose agent row %+v", trusted, s)
				}
			}
		}
		if !found {
			t.Fatalf("trusted=%v diagnose lists no agent row: %+v", trusted, diag.OS.Sources)
		}
		// Same name as the join saw it (hostToken): no "Names differ".
		if c, ok := conflictFields(*d)["hostname"]; ok {
			t.Fatalf("trusted=%v hostname conflict next to a name match: %+v", trusted, c)
		}
	}
}

// The agent's name is checked against every external record, as the join
// does: when Intune has the agent's name but Jamf (used, higher priority)
// has another, the join matched the name, so no "Names differ". A trusted
// join by model with no name match still shows it.
func TestAgentHostnameConflictUsesJoinComparison(t *testing.T) {
	jamf := joinJamf(joinSerial, "IT-MAC-0042", nil)
	in := core.SourceRecord{Source: core.SourceIntune, SourceID: "i-mac", Platform: "macos", SerialNumber: joinSerial, Hostname: "janes-macbook-pro.local"}
	ag := joinAgent("agt-1", joinSerial, "Jane's MacBook Pro", "MacBookPro18,3", nil)
	out := Merge([]core.SourceRecord{jamf, in, ag}, map[string]string{"agent:agt-1": joinDev})
	if len(out) != 1 || out[0].AgentJoin != core.AgentJoinClaim || out[0].Hostname != "IT-MAC-0042" {
		t.Fatalf("devices = %+v", out)
	}
	if c, ok := conflictFields(out[0])["hostname"]; ok {
		t.Fatalf("hostname conflict = %+v", c)
	}

	ag.TrustSerial = true
	out = Merge([]core.SourceRecord{jamf, ag}, map[string]string{"agent:agt-1": joinDev})
	if c, ok := conflictFields(out[0])["hostname"]; len(out) != 1 || !ok || c.Used != core.SourceJamf || c.Values[core.SourceAgent] != "Jane's MacBook Pro" {
		t.Fatalf("model join: %+v", out)
	}
}

// On an Ordinode MDM device (agent linked to it) the hostname conflict is
// unchanged: the name used vs the agent's, lower case without domain, so
// "Jane's MacBook Pro" and "Janes-MacBook-Pro" still differ there (MDM's
// DeviceName vs the local host name is worth showing on a managed Mac).
func TestMDMHostnameConflictUnchanged(t *testing.T) {
	seen := now.Add(-time.Hour)
	mdm := core.SourceRecord{Source: core.SourceMDM, SourceID: "dev-mdm", Platform: "macos", SerialNumber: joinSerial, Hostname: "Jane's MacBook Pro",
		OS: core.SourceOS{Version: "26.9"}, LastCheckIn: &seen}
	ids := map[string]string{"mdm:dev-mdm": "dev-mdm", "agent:agt-1": "dev-mdm"}
	for host, want := range map[string]bool{"Janes-MacBook-Pro": true, "jane's macbook pro.local": false, "JANE'S MACBOOK PRO": false} {
		ag := joinAgent("agt-1", joinSerial, host, "MacBookPro18,3", nil)
		out := Merge([]core.SourceRecord{mdm, ag}, ids)
		if len(out) != 1 || out[0].AgentJoin != "" || !out[0].AgentActionable() || out[0].Sources[core.SourceAgent].Unconfirmed {
			t.Fatalf("%s: devices = %+v", host, out)
		}
		c, ok := conflictFields(out[0])["hostname"]
		if ok != want || ok && (c.Used != core.SourceMDM || !strings.EqualFold(c.Values[core.SourceAgent], host)) {
			t.Fatalf("%s: hostname conflict %v %+v", host, ok, c)
		}
	}
}
