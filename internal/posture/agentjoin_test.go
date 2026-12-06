package posture

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// "Both worlds" (Nova, #27): the Ordinode Agent of an agent-only device
// (no Ordinode MDM) beside Jamf / Intune / CrowdStrike. joinAgentOnlyDevices
// joins it to the external record only on a corroborated serial match; the
// external source then wins every field and the agent only fills gaps.

const (
	joinSerial = "C02JOIN0001"
	joinDev    = "dev-agentonly"
)

// joinAgent is the record of an agent-only device's agent (as AgentRecords
// builds it) on a Mac: OS 26.9, one app, security values Jamf lacks.
func joinAgent(id, serial, host, model string, mod func(r *core.SourceRecord)) core.SourceRecord {
	seen := now.Add(-10 * time.Minute)
	reboot := now.Add(-48 * time.Hour)
	r := core.SourceRecord{Source: core.SourceAgent, SourceID: id, Platform: "macos", SerialNumber: serial, Hostname: host, Model: model,
		OS: core.SourceOS{Name: "macOS", Version: "26.9"}, LastCheckIn: &seen, Managed: bp(true), Compliance: "unknown",
		Encrypted: bp(true), Security: core.SourceSecurity{Firewall: bp(true), Gatekeeper: bp(true)}, LastRebootAt: &reboot,
		AppsCollected: true, Apps: []core.SourceApp{{Name: "Agent Only App", Version: "1.0"}}}
	if mod != nil {
		mod(&r)
	}
	return r
}

// joinJamf is a Jamf Mac: OS 26.1, not encrypted, Safari inventory, no
// firewall / Gatekeeper values.
func joinJamf(serial, host string, mod func(r *core.SourceRecord)) core.SourceRecord {
	seen := now.Add(-6 * time.Hour)
	r := core.SourceRecord{Source: core.SourceJamf, SourceID: "j-" + serial, Platform: "macos", SerialNumber: serial, Hostname: host,
		Model: "MacBook Pro (14-inch, 2021)", ModelIdentifier: "MacBookPro18,3", Manufacturer: "Apple",
		OS: core.SourceOS{Name: "macOS", Version: "26.1"}, LastCheckIn: &seen, Managed: bp(true), Encrypted: bp(false),
		AppsCollected: true, Apps: []core.SourceApp{{Name: "Safari", BundleID: "com.apple.Safari", Version: "26.1"}}}
	if mod != nil {
		mod(&r)
	}
	return r
}

func byDeviceID(out []core.FleetDevice) map[string]core.FleetDevice {
	m := map[string]core.FleetDevice{}
	for _, d := range out {
		m[d.ID] = d
	}
	return m
}

func serialClaim(d core.FleetDevice) *core.SourceConflict {
	for i := range d.Conflicts {
		if d.Conflicts[i].Field == "serial_claim" {
			return &d.Conflicts[i]
		}
	}
	return nil
}

func conflictFields(d core.FleetDevice) map[string]core.SourceConflict {
	m := map[string]core.SourceConflict{}
	for _, c := range d.Conflicts {
		m[c.Field] = c
	}
	return m
}

// Agent (serial-matching token) + Jamf, same serial and hostname: one
// device, Jamf wins every field, the agent fills gaps; every count sees
// one Mac.
func TestAgentOnlyJoinsJamfBySerialAndHostname(t *testing.T) {
	recs := []core.SourceRecord{
		joinJamf(joinSerial, "Janes-MacBook-Pro", nil),
		// other model: the hostname alone corroborates ("Jane's MacBook
		// Pro" is the computer name macOS derives Janes-MacBook-Pro from)
		joinAgent("agt-1", "c02-join0001", "Jane's MacBook Pro", "Mac14,2", func(r *core.SourceRecord) { r.TrustSerial = true }),
	}
	ids := map[string]string{"agent:agt-1": joinDev}
	out := Merge(recs, ids)
	if len(out) != 1 {
		t.Fatalf("devices = %d: %+v", len(out), out)
	}
	d := out[0]
	if d.ID != joinDev || d.DeviceID != joinDev || d.Key != "sn:"+joinSerial || len(d.Sources) != 2 || d.AgentJoin != core.AgentJoinTrusted ||
		!d.AgentActionable() {
		t.Fatalf("ids/sources: %q %q %q %v", d.ID, d.DeviceID, d.Key, d.Sources)
	}
	// Jamf wins: OS, apps, hostname, model, encryption, last check-in.
	if d.OS.Version != "26.1" || d.OSSource != core.SourceJamf || d.AppsSource != core.SourceJamf || d.Apps[0].Name != "Safari" ||
		d.Hostname != "Janes-MacBook-Pro" || d.ModelIdentifier != "MacBookPro18,3" || d.Model != "MacBook Pro (14-inch, 2021)" ||
		d.Encrypted == nil || *d.Encrypted || d.SerialNumber != joinSerial || !d.LastCheckIn.Equal(*recs[0].LastCheckIn) {
		t.Fatalf("Jamf must win every field: %+v", d)
	}
	// The agent fills what Jamf lacks.
	if d.Security.Firewall == nil || !*d.Security.Firewall || d.Security.Gatekeeper == nil || d.LastRebootAt == nil {
		t.Fatalf("agent gaps not filled: %+v", d)
	}
	f := conflictFields(d)
	for _, k := range []string{"os_version", "encrypted", "apps"} {
		if c, ok := f[k]; !ok || c.Used != core.SourceJamf {
			t.Fatalf("conflict %s missing: %+v", k, d.Conflicts)
		}
	}
	if serialClaim(d) != nil {
		t.Fatalf("joined device flagged: %+v", d.Conflicts)
	}

	// Counts: devices, coverage (not "missing from Jamf"), macOS updates.
	snap := compute(t, recs, Input{DeviceIDs: ids, Connected: map[core.SourceKind]bool{core.SourceJamf: true}})
	if snap.Summary.Devices != 1 || snap.Summary.MacOS != 1 || snap.Coverage.InJamf != 1 || snap.Coverage.WithAgent != 1 ||
		snap.Coverage.MacsMissingJamf != 0 || snap.Coverage.WithoutAgent != 0 {
		t.Fatalf("summary %+v coverage %+v", snap.Summary, snap.Coverage)
	}
	upd, err := OSUpdates(snap.Devices, OSUpdatesQuery{}, OSUpdatesOptions{})
	if err != nil || upd.All.Total != 1 || upd.BySource[core.SourceJamf] == nil || upd.BySource[core.SourceJamf].Total != 1 ||
		upd.BySource[core.SourceAgent] == nil || upd.BySource[core.SourceAgent].Total != 1 {
		t.Fatalf("os updates %+v %v", upd, err)
	}
	if v := BuildSummary(snap); v.OSStatus["macos"] == nil {
		t.Fatalf("summary view %+v", v)
	}
}

// Renamed Mac: hostname differs, the hardware model agrees -> joined only
// with a serial-matching token (model identifiers are shared fleet-wide),
// the hostname disagreement is a conflict. A Windows agent's
// "<manufacturer> <model>" matches Intune's / CrowdStrike's model.
func TestAgentOnlyJoinsByModel(t *testing.T) {
	recs := []core.SourceRecord{
		joinJamf(joinSerial, "IT-MAC-0042", nil),
		joinAgent("agt-1", joinSerial, "Jane's MacBook Pro", "MacBookPro18,3", nil),
	}
	if out := Merge(recs, map[string]string{"agent:agt-1": joinDev}); len(out) != 2 || serialClaim(out[0]) == nil ||
		serialClaim(out[0]).Reason != "uncorroborated" {
		t.Fatalf("model-only join without TrustSerial: %+v", out)
	}
	recs[1].TrustSerial = true
	out := Merge(recs, map[string]string{"agent:agt-1": joinDev})
	if len(out) != 1 || out[0].Hostname != "IT-MAC-0042" || out[0].AgentJoin != core.AgentJoinTrusted {
		t.Fatalf("devices = %+v", out)
	}
	if c, ok := conflictFields(out[0])["hostname"]; !ok || c.Values[core.SourceAgent] != "Jane's MacBook Pro" {
		t.Fatalf("conflicts = %+v", out[0].Conflicts)
	}

	cs := core.SourceRecord{Source: core.SourceCrowdStrike, SourceID: "cs1", Platform: "windows", SerialNumber: "5CG1234XYZ",
		Hostname: "DESKTOP-OTHER", Model: "Latitude 7440", OS: core.SourceOS{Version: "10.0.26100"}, OSApproximate: true}
	in := core.SourceRecord{Source: core.SourceIntune, SourceID: "i1", Platform: "windows", SerialNumber: "5CG1234XYZ",
		Hostname: "FIN-07", Model: "Latitude 7440", OS: core.SourceOS{Version: "10.0.26100.7171"}, Encrypted: bp(true)}
	ag := joinAgent("agt-w", "5CG1234XYZ", "fin-laptop", "Dell Inc. Latitude 7440", func(r *core.SourceRecord) {
		r.Platform, r.OS = "windows", core.SourceOS{Name: "Windows", Version: "10.0.26100.9999"}
		r.KBsCollected, r.ReportedKBs = true, []string{"KB5000001"}
		r.TrustSerial = true
	})
	out = Merge([]core.SourceRecord{cs, in, ag}, map[string]string{"agent:agt-w": "dev-win"})
	if len(out) != 1 {
		t.Fatalf("devices = %+v", out)
	}
	d := out[0]
	// Intune's precise version wins over the agent's higher one; no other
	// source collected apps or KBs, so the agent's fill the gap.
	if d.ID != "dev-win" || d.OS.Version != "10.0.26100.7171" || d.Hostname != "FIN-07" || d.AppsSource != core.SourceAgent ||
		len(d.ReportedKBs) != 1 {
		t.Fatalf("device = %+v", d)
	}

	// Scanner comparison (#13): the PC is compared once (CrowdStrike
	// findings + the agent's app inventory on one device); before, the
	// CrowdStrike half had no apps and the agent half no CrowdStrike.
	cs.VulnerabilitiesCollected = true
	cs.Vulnerabilities = []core.Vulnerability{{CVE: "CVE-2026-0001", Source: core.VulnSourceCrowdStrike,
		Sources: []string{core.VulnSourceCrowdStrike}, Severity: "high"}}
	out = Merge([]core.SourceRecord{cs, in, ag}, map[string]string{"agent:agt-w": "dev-win"})
	if c := compareScanners(out); c == nil || c.Devices != 1 {
		t.Fatalf("comparison = %+v", c)
	}
}

// Same serial, different hostname AND model: not joined, even with a
// serial-matching token. Decision: a genuine agent on the same hardware
// reports the model the MDM/EDR sees (hw.model = Jamf model identifier,
// WMI model = Intune / CrowdStrike model); when both disagree it is
// another machine, a mistyped serial or a spoof, so both devices stay and
// carry a serial_claim conflict for the admin.
func TestAgentOnlySerialOnlyNotJoined(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		recs := []core.SourceRecord{
			joinJamf(joinSerial, "IT-MAC-0042", nil),
			joinAgent("agt-1", joinSerial, "other-mac", "Mac14,2", func(r *core.SourceRecord) { r.TrustSerial = trusted }),
		}
		out := Merge(recs, map[string]string{"agent:agt-1": joinDev})
		if len(out) != 2 {
			t.Fatalf("trusted=%v devices = %+v", trusted, out)
		}
		m := byDeviceID(out)
		for _, id := range []string{joinDev, "ext:sn:" + joinSerial} {
			c := serialClaim(m[id])
			if c == nil || c.Reason != "uncorroborated" || c.Used != core.SourceJamf || c.Values[core.SourceAgent] != joinSerial {
				t.Fatalf("trusted=%v %s conflicts = %+v", trusted, id, m[id].Conflicts)
			}
		}
	}
}

// Spoof: an agent claims a Jamf Mac's serial with nothing else matching,
// reporting a newer macOS, a clean app list and encryption. The Jamf
// Mac's record is untouched (OS, apps, findings, ID) and still counted.
// Even when the spoofer also copies the hostname (and is joined), it
// cannot override anything Jamf reports.
func TestSpoofedAgentClaimingJamfSerial(t *testing.T) {
	jamf := joinJamf(joinSerial, "IT-MAC-0042", nil)
	spoof := joinAgent("agt-evil", joinSerial, "evil", "VirtualMac2,1", func(r *core.SourceRecord) {
		r.OS.Version = "99.0"
	})
	out := Merge([]core.SourceRecord{jamf, spoof}, map[string]string{"agent:agt-evil": "dev-evil"})
	m := byDeviceID(out)
	real, ok := m["ext:sn:"+joinSerial]
	if len(out) != 2 || !ok || len(real.Sources) != 1 || real.OS.Version != "26.1" || real.AppsSource != core.SourceJamf ||
		real.Encrypted == nil || *real.Encrypted || real.DeviceID != "" {
		t.Fatalf("Jamf Mac changed: %+v", out)
	}
	if c := serialClaim(real); c == nil || c.Reason != "uncorroborated" {
		t.Fatalf("no claim flagged on the Jamf Mac: %+v", real.Conflicts)
	}

	spoof.Hostname = "IT-MAC-0042" // hostname copied too: joined by claim only
	out = Merge([]core.SourceRecord{jamf, spoof}, map[string]string{"agent:agt-evil": "dev-evil"})
	if len(out) != 1 {
		t.Fatalf("devices = %+v", out)
	}
	d := out[0]
	if d.OS.Version != "26.1" || d.AppsSource != core.SourceJamf || d.Encrypted == nil || *d.Encrypted ||
		!d.LastCheckIn.Equal(*jamf.LastCheckIn) || d.Model != jamf.Model || d.AgentJoin != core.AgentJoinClaim ||
		d.ID != "ext:sn:"+joinSerial || d.DeviceID != "" || d.Security.Firewall != nil || d.AgentActionable() {
		t.Fatalf("spoofed agent overrode Jamf: %+v", d)
	}
}

// Echo's probe: an Intune Mac without app inventory or encryption data
// and an unbound-token agent reporting its serial, another hostname and
// the fleet's common model identifier. Not joined (the model corroborates
// nothing without a serial-matching token); flagged uncorroborated; the
// Intune Mac keeps its gaps.
func TestEchoProbeCommonModelNotJoined(t *testing.T) {
	seen := now.Add(-2 * time.Hour)
	intune := core.SourceRecord{Source: core.SourceIntune, SourceID: "i-mac", Platform: "macos", SerialNumber: joinSerial,
		Hostname: "FIN-MAC-07", Model: "MacBook Pro", ModelIdentifier: "MacBookPro18,3", OS: core.SourceOS{Version: "26.1"},
		LastCheckIn: &seen, Compliance: "compliant"}
	ag := joinAgent("agt-evil", joinSerial, "attacker-box", "MacBookPro18,3", nil)
	out := Merge([]core.SourceRecord{intune, ag}, map[string]string{"agent:agt-evil": "dev-evil"})
	m := byDeviceID(out)
	real := m["ext:sn:"+joinSerial]
	if len(out) != 2 || len(real.Sources) != 1 || real.AppsSource != "" || real.Encrypted != nil || real.Security.Firewall != nil ||
		real.AgentJoin != "" {
		t.Fatalf("devices = %+v", out)
	}
	for _, d := range out {
		if c := serialClaim(d); c == nil || c.Reason != "uncorroborated" {
			t.Fatalf("%s conflicts = %+v", d.ID, d.Conflicts)
		}
	}
}

// Unbound-token agent whose hostname matches: joined by claim. Counted
// once, but none of its security data fills the Intune Mac's gaps (apps
// and their CVEs, KBs, encryption, firewall, Gatekeeper, compliance,
// pending updates, OS), the device keeps the Intune identity, agent
// actions skip it; the last reboot (neutral) is used.
func TestAgentOnlyClaimJoinFillsNoSecurityGaps(t *testing.T) {
	seen := now.Add(-2 * time.Hour)
	intune := core.SourceRecord{Source: core.SourceIntune, SourceID: "i-mac", Platform: "macos", SerialNumber: joinSerial,
		Hostname: "Janes-MacBook-Pro", LastCheckIn: &seen, Compliance: "compliant"} // no OS, apps, encryption
	ag := joinAgent("agt-1", joinSerial, "Jane's MacBook Pro", "MacBookPro18,3", func(r *core.SourceRecord) {
		r.KBsCollected, r.ReportedKBs = true, []string{"KB1"}
		r.PendingUpdates = []core.AgentPendingUpdate{{Name: "macOS 26.9", Security: true}}
		r.AgentCompliance = &core.AgentCompliance{Baseline: "cis_lvl1", Checked: 10}
		r.ExtensionAttributes = []core.ExtensionAttribute{{Name: core.ComplianceEAName, Value: "pass"}}
		r.Security.SIP = bp(true)
	})
	ids := map[string]string{"agent:agt-1": joinDev}
	out := Merge([]core.SourceRecord{intune, ag}, ids)
	if len(out) != 1 {
		t.Fatalf("devices = %+v", out)
	}
	d := out[0]
	if d.AgentJoin != core.AgentJoinClaim || d.AgentActionable() || d.ID != "ext:sn:"+joinSerial || d.DeviceID != "" || len(d.Sources) != 2 {
		t.Fatalf("identity: %+v", d)
	}
	if d.AppsSource != "" || len(d.Apps) != 0 || d.Encrypted != nil || d.Security != (core.SourceSecurity{}) || len(d.ReportedKBs) != 0 ||
		d.AgentCompliance != nil || len(d.PendingUpdates) != 0 || len(d.ExtensionAttributes) != 0 || d.OS.Version != "" ||
		d.Model != "" || d.Sources[core.SourceAgent].Encrypted != nil {
		t.Fatalf("agent filled a gap: %+v", d)
	}
	if d.LastRebootAt == nil || !d.LastCheckIn.Equal(seen) {
		t.Fatalf("neutral facts: %+v", d)
	}
	if c := serialClaim(d); c == nil || c.Reason != "unconfirmed" || c.Used != core.SourceIntune {
		t.Fatalf("conflicts = %+v", d.Conflicts)
	}
	snap := compute(t, []core.SourceRecord{intune, ag}, Input{DeviceIDs: ids})
	if snap.Summary.Devices != 1 || snap.Coverage.WithAgent != 0 || snap.Coverage.WithoutAgent != 1 { // a claim is not agent coverage
		t.Fatalf("summary %+v coverage %+v", snap.Summary, snap.Coverage)
	}
}

// Two agents (two agent-only devices) report the same serial: neither
// joins (a second agent must not take over, or push out, the real one);
// all three devices carry an "ambiguous" serial_claim.
func TestTwoAgentsSameSerialNotJoined(t *testing.T) {
	recs := []core.SourceRecord{
		joinJamf(joinSerial, "IT-MAC-0042", nil),
		joinAgent("agt-1", joinSerial, "IT-MAC-0042", "MacBookPro18,3", nil),
		joinAgent("agt-2", joinSerial, "IT-MAC-0042", "MacBookPro18,3", func(r *core.SourceRecord) { r.TrustSerial = true }),
	}
	out := Merge(recs, map[string]string{"agent:agt-1": "dev-a", "agent:agt-2": "dev-b"})
	if len(out) != 3 {
		t.Fatalf("devices = %+v", out)
	}
	for _, d := range out {
		c := serialClaim(d)
		if c == nil || c.Reason != "ambiguous" {
			t.Fatalf("%s conflicts = %+v", d.ID, d.Conflicts)
		}
		if len(d.Sources) != 1 {
			t.Fatalf("%s sources = %v", d.ID, d.Sources)
		}
	}
	if j := byDeviceID(out)["ext:sn:"+joinSerial]; len(j.Conflicts) != 1 {
		t.Fatalf("ambiguous listed once on the Jamf Mac: %+v", j.Conflicts)
	}
}

// Serial-matching token (TrustSerial) and an external record with neither
// hostname nor model to compare: joined (the admin opted in, nothing
// contradicts). Without the token: not joined. Another platform: never.
func TestAgentOnlyTrustSerialWithoutSignals(t *testing.T) {
	bare := core.SourceRecord{Source: core.SourceIntune, SourceID: "i1", Platform: "macos", SerialNumber: joinSerial,
		OS: core.SourceOS{Version: "26.1"}}
	for _, trusted := range []bool{false, true} {
		ag := joinAgent("agt-1", joinSerial, "mac", "MacBookPro18,3", func(r *core.SourceRecord) { r.TrustSerial = trusted })
		out := Merge([]core.SourceRecord{bare, ag}, map[string]string{"agent:agt-1": joinDev})
		if want := map[bool]int{false: 2, true: 1}[trusted]; len(out) != want {
			t.Fatalf("trusted=%v devices = %+v", trusted, out)
		}
	}
	win := bare
	win.Platform, win.Hostname = "windows", "mac"
	ag := joinAgent("agt-1", joinSerial, "mac", "", func(r *core.SourceRecord) { r.TrustSerial = true })
	if out := Merge([]core.SourceRecord{win, ag}, map[string]string{"agent:agt-1": joinDev}); len(out) != 2 {
		t.Fatalf("cross-platform join: %+v", out)
	}
}

// An agent-only device without an external match stays exactly as before:
// its own device, the agent's data, no conflicts. An agent without any
// Ordinode device never joins.
func TestAgentOnlyDeviceUnchanged(t *testing.T) {
	ag := joinAgent("agt-1", joinSerial, "solo", "MacBookPro18,3", nil)
	other := joinJamf("C02OTHER001", "solo", nil) // same hostname, other serial: never by hostname
	out := Merge([]core.SourceRecord{ag, other}, map[string]string{"agent:agt-1": joinDev})
	m := byDeviceID(out)
	d, ok := m[joinDev]
	if len(out) != 2 || !ok || d.Key != "dev:"+joinDev || len(d.Sources) != 1 || d.OS.Version != "26.9" ||
		d.AppsSource != core.SourceAgent || len(d.Conflicts) != 0 || !d.LastCheckIn.Equal(*ag.LastCheckIn) {
		t.Fatalf("agent-only device = %+v", d)
	}
	out = Merge([]core.SourceRecord{joinJamf(joinSerial, "solo", nil), ag}, nil)
	if len(out) != 2 {
		t.Fatalf("agent without a device joined: %+v", out)
	}
}

// Ordinode MDM devices keep their rules: the agent linked to the MDM device
// joins it (MDM > Jamf > agent for fields, MDM apps first), and an
// agent-only device claiming the serial of an MDM device that is also in
// Jamf never joins (link review / adoption decide), not even with
// matching hostname and model.
func TestMDMDeviceUnchangedByAgentJoin(t *testing.T) {
	seen := now.Add(-time.Hour)
	mdm := core.SourceRecord{Source: core.SourceMDM, SourceID: "dev-mdm", Platform: "macos", SerialNumber: joinSerial, Hostname: "mdm-name",
		ModelIdentifier: "MacBookPro18,3", OS: core.SourceOS{Version: "26.2"}, LastCheckIn: &seen,
		AppsCollected: true, Apps: []core.SourceApp{{Name: "Safari", BundleID: "com.apple.Safari", Version: "26.2"}}}
	jamf := joinJamf(joinSerial, "IT-MAC-0042", nil)
	linked := joinAgent("agt-linked", joinSerial, "IT-MAC-0042", "MacBookPro18,3", nil)
	out := Merge([]core.SourceRecord{mdm, jamf, linked}, map[string]string{"mdm:dev-mdm": "dev-mdm", "agent:agt-linked": "dev-mdm"})
	if len(out) != 1 {
		t.Fatalf("devices = %+v", out)
	}
	d := out[0]
	if d.ID != "dev-mdm" || len(d.Sources) != 3 || d.Hostname != "mdm-name" || d.OS.Version != "26.2" || d.AppsSource != core.SourceMDM ||
		!d.LastCheckIn.Equal(*linked.LastCheckIn) || serialClaim(d) != nil {
		t.Fatalf("MDM device = %+v", d)
	}

	claim := joinAgent("agt-claim", joinSerial, "IT-MAC-0042", "MacBookPro18,3", nil)
	out = Merge([]core.SourceRecord{mdm, jamf, claim}, map[string]string{"mdm:dev-mdm": "dev-mdm", "agent:agt-claim": joinDev})
	m := byDeviceID(out)
	if len(out) != 2 || len(m["dev-mdm"].Sources) != 2 || m["dev-mdm"].OS.Version != "26.2" || len(m[joinDev].Sources) != 1 {
		t.Fatalf("agent-only device joined an MDM device: %+v", out)
	}
}

// Host names in other scripts keep their letters (Echo review): two
// different Cyrillic names disagree, so a serial-matching token does not
// join on "nothing contradicts"; the same name corroborates. Punctuation
// only ("-", "") is no host name.
func TestAgentOnlyJoinNonLatinHostnames(t *testing.T) {
	if hostToken("ПК-Иван.local") != "пкиван" || hostToken("-") != "" || hostToken("") != "" {
		t.Fatalf("hostToken: %q %q", hostToken("ПК-Иван.local"), hostToken("-"))
	}
	ext := core.SourceRecord{Source: core.SourceIntune, SourceID: "i1", Platform: "macos", SerialNumber: joinSerial, Hostname: "ПК-Петр"}
	for host, want := range map[string]int{"ПК-Иван": 2, "пк петр": 1} {
		ag := joinAgent("agt-1", joinSerial, host, "", func(r *core.SourceRecord) { r.TrustSerial = true })
		if out := Merge([]core.SourceRecord{ext, ag}, map[string]string{"agent:agt-1": joinDev}); len(out) != want {
			t.Fatalf("%s: devices = %d, want %d", host, len(out), want)
		}
	}
}
