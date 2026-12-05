package posture

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/posturetest"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// NOW matches PatchOps' tests (2026-11-19T18:00:00Z).
var now = time.Date(2026, 11, 19, 18, 0, 0, 0, time.UTC)

func daysAgo(d float64) *time.Time {
	t := now.Add(-time.Duration(d * float64(24*time.Hour)))
	return &t
}

func bp(b bool) *bool { return &b }

// record is PatchOps' posture.test.mjs record() fixture: an Intune Windows
// PC, compliant and encrypted, without app inventory.
func record(mod func(r *core.SourceRecord)) core.SourceRecord {
	r := core.SourceRecord{Source: core.SourceIntune, SourceID: "x", Hostname: "HOST", SerialNumber: "SERIAL12345", Platform: "windows",
		OS: core.SourceOS{Name: "Windows 11", Version: "10.0.26100.7171"}, LastCheckIn: daysAgo(1), Managed: bp(true),
		Compliance: "compliant", Encrypted: bp(true)}
	if mod != nil {
		mod(&r)
	}
	return r
}

func apps(list ...string) []core.SourceApp {
	var out []core.SourceApp
	for i := 0; i+1 < len(list); i += 2 {
		out = append(out, core.SourceApp{Name: list[i], Version: list[i+1]})
	}
	return out
}

func withApps(r *core.SourceRecord, a []core.SourceApp) {
	r.AppsCollected = true
	r.Apps = a
}

// win / mac are fleet.test.mjs's fixtures.
func win(serial, version string, mod func(r *core.SourceRecord)) core.SourceRecord {
	r := core.SourceRecord{Source: core.SourceIntune, SourceID: serial, Hostname: serial, SerialNumber: serial, Platform: "windows",
		OS: core.SourceOS{Name: "Windows", Version: version}, LastCheckIn: daysAgo(1), Managed: bp(true), Compliance: "compliant",
		Encrypted: bp(true), AppsCollected: true, Apps: []core.SourceApp{}}
	if mod != nil {
		mod(&r)
	}
	return r
}

func mac(serial, version string, a []core.SourceApp, mod func(r *core.SourceRecord)) core.SourceRecord {
	if a == nil {
		a = []core.SourceApp{}
	}
	r := core.SourceRecord{Source: core.SourceJamf, SourceID: serial, Hostname: serial, SerialNumber: serial, Platform: "macos",
		OS: core.SourceOS{Name: "macOS", Version: version}, LastCheckIn: daysAgo(1), Managed: bp(true), Compliance: "unknown",
		Encrypted: bp(true), AppsCollected: true, Apps: a}
	if mod != nil {
		mod(&r)
	}
	return r
}

func compute(t *testing.T, records []core.SourceRecord, in Input) *core.PostureSnapshot {
	t.Helper()
	if in.Now.IsZero() {
		in.Now = now
	}
	snap, err := Compute(records, in)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func byHost(snap *core.PostureSnapshot) map[string]*core.FleetDevice {
	out := map[string]*core.FleetDevice{}
	for i := range snap.Devices {
		out[snap.Devices[i].Hostname] = &snap.Devices[i]
	}
	return out
}

func issueIDs(d *core.FleetDevice) []string {
	var out []string
	for _, i := range d.Issues {
		out = append(out, i.ID)
	}
	sort.Strings(out)
	return out
}

func hasIssue(d *core.FleetDevice, id string) *core.PostureIssue {
	for i := range d.Issues {
		if d.Issues[i].ID == id {
			return &d.Issues[i]
		}
	}
	return nil
}

func connected(kinds ...core.SourceKind) map[core.SourceKind]bool {
	out := map[core.SourceKind]bool{}
	for _, k := range kinds {
		out[k] = true
	}
	return out
}

func run(t *testing.T, src string, devices []core.FleetDevice) []string {
	t.Helper()
	q, err := query.Parse(src)
	if err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	out := []string{}
	for _, i := range query.Run(q, devices, now) {
		out = append(out, devices[i].Hostname)
	}
	sort.Strings(out)
	return out
}

// posture.test.mjs "devices are correlated across sources by serial number".
func TestCorrelatedAcrossSourcesBySerial(t *testing.T) {
	merged := Merge([]core.SourceRecord{
		record(func(r *core.SourceRecord) {
			r.Source, r.Platform, r.SerialNumber, r.Hostname = core.SourceJamf, "macos", "c02abc123xyz", "MAC-1"
			r.OS, r.Compliance, r.Security = core.SourceOS{Name: "macOS", Version: "26.1"}, "unknown", core.SourceSecurity{SIP: bp(true)}
		}),
		record(func(r *core.SourceRecord) {
			r.Platform, r.SerialNumber, r.Hostname = "macos", "C02ABC123XYZ", "mac-1"
			r.OS, r.Compliance = core.SourceOS{Name: "macOS", Version: "26.1"}, "noncompliant"
		}),
		record(func(r *core.SourceRecord) {
			r.Source, r.Platform, r.SerialNumber, r.Hostname = core.SourceAgent, "macos", "C02-ABC123XYZ", "mac-1"
			withApps(r, apps("Slack", "4.47.59"))
		}),
	}, nil)
	// The agent is linked to no Ordinode device: it never correlates by the
	// serial it reports (serial spoofing), it stays a device of its own.
	if len(merged) != 2 {
		t.Fatalf("merged = %d", len(merged))
	}
	d := merged[0]
	var srcs []string
	for k := range d.Sources {
		srcs = append(srcs, string(k))
	}
	sort.Strings(srcs)
	if !reflect.DeepEqual(srcs, []string{"intune", "jamf"}) || d.Compliance != "noncompliant" {
		t.Fatalf("device = %+v", d)
	}
	if a := merged[1]; len(a.Sources) != 1 || a.AppsSource != core.SourceAgent || !strings.HasPrefix(a.ID, "ext:src:agent:") {
		t.Fatalf("agent device = %+v", a)
	}
	if d.ID != "ext:sn:C02ABC123XYZ" || d.DeviceID != "" || d.Hostname != "MAC-1" {
		t.Fatalf("ids = %q %q %q", d.ID, d.DeviceID, d.Hostname)
	}
}

// Ordinode: mdm + agent + intune + jamf + crowdstrike in one device; the
// agent's placeholder serial still lands on its Ordinode Device.
func TestCorrelationWithOrdinodeMDMAndAgent(t *testing.T) {
	seen := now.Add(-time.Hour)
	mdmRaw, _ := json.Marshal(map[string]any{"id": "dev-1", "status": "enrolled"})
	recs := []core.SourceRecord{
		{Source: core.SourceMDM, SourceID: "dev-1", SerialNumber: "C02XG2JHJG5H", Platform: "macos", Hostname: "mdm-name", OS: core.SourceOS{Version: "26.1"}, LastCheckIn: &seen, Raw: mdmRaw},
		{Source: core.SourceAgent, SourceID: "agt-1", SerialNumber: "To be filled by O.E.M.", Hostname: "agent-host", Platform: "macos", LastCheckIn: &seen, AppsCollected: true},
		{Source: core.SourceJamf, SourceID: "17", SerialNumber: "C02XG2JHJG5H", Platform: "macos", Hostname: "jamf-name"},
		{Source: core.SourceIntune, SourceID: "i1", SerialNumber: "c02xg2jhjg5h", Platform: "macos", Compliance: "compliant"},
		{Source: core.SourceCrowdStrike, SourceID: "cs1", SerialNumber: "C02XG2JHJG5H", Platform: "macos", OS: core.SourceOS{Version: "26"}, OSApproximate: true, Sensor: &core.SensorInfo{Version: "7.30"}},
		{Source: core.SourceIntune, SourceID: "phone", SerialNumber: "PHONE12345", Platform: "ios"},
	}
	snap := compute(t, recs, Input{DeviceIDs: map[string]string{"mdm:dev-1": "dev-1", "agent:agt-1": "dev-1"}})
	if len(snap.Devices) != 1 {
		t.Fatalf("devices = %+v (mobile devices are dropped)", snap.Devices)
	}
	d := snap.Devices[0]
	if d.ID != "dev-1" || d.DeviceID != "dev-1" || len(d.Sources) != 5 || d.MDMStatus != core.DeviceStatusEnrolled {
		t.Fatalf("device = %+v", d)
	}
	if d.Hostname != "mdm-name" || d.OS.Version != "26.1" || d.CrowdStrike == nil || d.AppsSource != core.SourceAgent {
		t.Fatalf("precedence: %+v", d)
	}
	if snap.Coverage.InMDM != 1 || snap.Coverage.WithAgent != 1 || snap.Coverage.JamfAndIntune != 1 {
		t.Fatalf("coverage = %+v", snap.Coverage)
	}
	// Status from Input overrides the record.
	snap = compute(t, recs[:2], Input{DeviceIDs: map[string]string{"mdm:dev-1": "dev-1", "agent:agt-1": "dev-1"}, DeviceStatuses: map[string]core.DeviceStatus{"dev-1": core.DeviceStatusPending}})
	if snap.Devices[0].MDMStatus != core.DeviceStatusPending {
		t.Fatal(snap.Devices[0].MDMStatus)
	}
	// Windows precedence: intune > mdm.
	w := Merge([]core.SourceRecord{
		{Source: core.SourceMDM, SourceID: "d", SerialNumber: "WINAAAAA1", Platform: "windows", Hostname: "from-mdm"},
		{Source: core.SourceIntune, SourceID: "i", SerialNumber: "WINAAAAA1", Platform: "windows", Hostname: "from-intune"},
	}, nil)
	if w[0].Hostname != "from-intune" {
		t.Fatal(w[0].Hostname)
	}
}

// posture.test.mjs "placeholder serial numbers fall back to hostname matching".
func TestPlaceholderSerialsFallBackToHostname(t *testing.T) {
	cases := []struct {
		r    core.SourceRecord
		want string
	}{
		{core.SourceRecord{SerialNumber: "To be filled by O.E.M.", Hostname: "WIN-01.corp.example.com"}, "host:win-01"},
		{core.SourceRecord{SerialNumber: "0", Source: core.SourceIntune, SourceID: "abc"}, "src:intune:abc"},
		{core.SourceRecord{SerialNumber: "abc", Hostname: "Mac.local"}, "host:mac"},
		{core.SourceRecord{SerialNumber: "c02-abc 123"}, "sn:C02ABC123"},
	}
	for _, c := range cases {
		if got := DeviceKey(c.r); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}

// posture.test.mjs "macOS release ordering handles the jump from 15 to 26".
func TestMacOSReleaseOrdering15To26(t *testing.T) {
	if core.MacReleaseIndex(26)-core.MacReleaseIndex(15) != 1 {
		t.Fatal("release index")
	}
	jamf := func(serial, v string) core.SourceRecord {
		return record(func(r *core.SourceRecord) {
			r.Source, r.SerialNumber, r.Platform, r.OS, r.Compliance = core.SourceJamf, serial, "macos", core.SourceOS{Name: "macOS", Version: v}, "unknown"
		})
	}
	snap := compute(t, []core.SourceRecord{jamf("MACA00001", "26.1"), jamf("MACA00002", "14.8.2"), jamf("MACA00003", "13.7.8")}, Input{Connected: connected(core.SourceJamf)})
	status := map[string]string{}
	for _, d := range snap.Devices {
		status[d.OS.Version] = d.OSStatus
	}
	if status["26.1"] != "current" || status["14.8.2"] != "older_release" || status["13.7.8"] != "unsupported" {
		t.Fatal(status)
	}
}

// posture.test.mjs "risk checks flag encryption, Windows 10, compliance,
// stale devices and lagging apps".
func TestRiskChecks(t *testing.T) {
	snap := compute(t, []core.SourceRecord{
		record(func(r *core.SourceRecord) {
			r.SerialNumber, r.Hostname = "WINA00001", "GOOD"
			withApps(r, apps("Google Chrome", "142.0.7444.135"))
		}),
		record(func(r *core.SourceRecord) {
			r.SerialNumber, r.Hostname, r.Encrypted, r.Compliance, r.LastCheckIn = "WINA00002", "BAD", bp(false), "noncompliant", daysAgo(40)
			r.OS = core.SourceOS{Name: "Windows 10", Version: "10.0.19045.6456"}
			withApps(r, apps("Google Chrome", "138.0.7204.184"))
		}),
	}, Input{Connected: connected(core.SourceIntune)})
	h := byHost(snap)
	bad, good := h["BAD"], h["GOOD"]
	if got := issueIDs(bad); !reflect.DeepEqual(got, []string{"apps_outdated", "noncompliant", "not_encrypted", "os_unsupported", "stale"}) {
		t.Fatal(got)
	}
	if bad.AppsBehind[0].Severity != "high" || bad.RiskScore != 100 || bad.RiskLevel != "critical" || good.RiskLevel != "healthy" {
		t.Fatalf("bad = %+v / good %+v", bad, good)
	}
	if *snap.Summary.EncryptedPct != 50 || *snap.Summary.HealthyPct != 50 || *snap.Summary.Score != 50 {
		t.Fatalf("summary = %+v", snap.Summary)
	}
	if snap.Devices[0].Hostname != "BAD" {
		t.Fatal("devices sorted by risk")
	}
	if snap.TopRisks[0].Severity != "critical" || snap.TopRisks[0].Platforms["windows"] != 1 {
		t.Fatalf("top risks = %+v", snap.TopRisks)
	}
	if snap.Apps[0].Name != "Google Chrome" || snap.Apps[0].Behind != 1 || *snap.Apps[0].CurrentPct != 50 || !snap.Apps[0].Watchlisted || snap.Apps[0].Severity != "high" {
		t.Fatalf("apps = %+v", snap.Apps[0])
	}
	if snap.OS["windows"][0].Version != "10.0.26100.7171" || len(snap.OS["macos"]) != 0 {
		t.Fatalf("os = %+v", snap.OS)
	}
}

// posture.test.mjs "approved PatchOps baselines override fleet-newest app targets".
func TestApprovedBaselinesOverrideFleetNewest(t *testing.T) {
	catalog := []core.CatalogEntry{{Identity: "windows:google chrome", Platform: core.PlatformWindows, Name: "Google Chrome", ApprovedVersion: "143.0.0.0", Severity: "critical"}}
	snap := compute(t, []core.SourceRecord{record(func(r *core.SourceRecord) {
		r.SerialNumber = "WINA00009"
		withApps(r, apps("Google Chrome", "142.0.7444.135"))
	})}, Input{Catalog: catalog})
	b := snap.Devices[0].AppsBehind[0]
	if b.TargetSource != "approved_baseline" || b.Severity != "critical" || b.TargetVersion != "143.0.0.0" {
		t.Fatal(b)
	}
	for in, want := range map[string]string{"7-Zip 25.01 (x64)": "7-zip", "Slack.app": "slack", "Java 8 Update 471": "java 8 update",
		"Zoom Workplace (64-bit)": "zoom workplace", "Microsoft 365 Apps": "microsoft 365 apps", "Foo 2 (beta)": "foo (beta)"} {
		if got := AppKey(in); got != want {
			t.Errorf("AppKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// posture.test.mjs "missing MDM enrollment is reported only once that MDM is connected".
func TestMissingMDMOnlyWhenConnected(t *testing.T) {
	orphan := record(func(r *core.SourceRecord) { r.Source, r.SerialNumber = core.SourceAgent, "WINA00042" })
	if hasIssue(&compute(t, []core.SourceRecord{orphan}, Input{}).Devices[0], "missing_mdm") != nil {
		t.Fatal("not connected")
	}
	if hasIssue(&compute(t, []core.SourceRecord{orphan}, Input{Connected: connected(core.SourceIntune)}).Devices[0], "missing_mdm") == nil {
		t.Fatal("connected")
	}
	m := mac("MACORPHAN1", "26.1", nil, func(r *core.SourceRecord) { r.Source = core.SourceAgent })
	if hasIssue(&compute(t, []core.SourceRecord{m}, Input{Connected: connected(core.SourceJamf)}).Devices[0], "missing_mdm") == nil {
		t.Fatal("mac not in jamf")
	}
}

// fleet.test.mjs "built-in Apple apps are not compared across Macs, Safari still is".
func TestBuiltInAppleAppsSkipped(t *testing.T) {
	a1 := []core.SourceApp{{Name: "Contacts", Version: "14.0", BundleID: "com.apple.AddressBook"}, {Name: "Safari", Version: "18.0", BundleID: "com.apple.Safari"}, {Name: "Forcepoint DLP Endpoint", Version: "30.8.136", BundleID: "com.forcepoint.dlp"}}
	a2 := []core.SourceApp{{Name: "Contacts", Version: "2539.13", BundleID: "com.apple.AddressBook"}, {Name: "Safari", Version: "19.1", BundleID: "com.apple.Safari"}, {Name: "Forcepoint DLP Endpoint", Version: "30.9.208", BundleID: "com.forcepoint.dlp"}}
	snap := compute(t, []core.SourceRecord{mac("MACAPPLE01", "26.1", a1, nil), mac("MACAPPLE02", "26.1", a2, nil)}, Input{})
	var behind []string
	for _, a := range byHost(snap)["MACAPPLE01"].AppsBehind {
		behind = append(behind, a.Name)
	}
	sort.Strings(behind)
	if !reflect.DeepEqual(behind, []string{"Forcepoint DLP Endpoint", "Safari"}) {
		t.Fatal(behind)
	}
	if !IsMacSystemApp(core.SourceApp{Name: "Find My"}) || IsMacSystemApp(core.SourceApp{Name: "Find My", BundleID: "com.x.y"}) || IsMacSystemApp(core.SourceApp{Name: "Safari", BundleID: "com.apple.Safari"}) {
		t.Fatal("IsMacSystemApp")
	}
}

func falcon(serial, platform string, seenDays float64, mod func(s *core.SensorInfo)) core.SourceRecord {
	v := "10.0.26100"
	if platform == "macos" {
		v = "26"
	}
	s := &core.SensorInfo{Version: "7.30", Status: "normal"}
	if mod != nil {
		mod(s)
	}
	return core.SourceRecord{Source: core.SourceCrowdStrike, SourceID: "cs-" + serial, Hostname: serial, SerialNumber: serial, Platform: platform,
		OS: core.SourceOS{Version: v}, OSApproximate: true, LastCheckIn: daysAgo(seenDays), Managed: bp(true), Compliance: "unknown", Sensor: s}
}

// fleet.test.mjs "CrowdStrike coverage issues and query fields".
func TestCrowdStrikeCoverageIssuesAndQueryFields(t *testing.T) {
	snap := compute(t, []core.SourceRecord{
		mac("MACCS00001", "26.1", nil, nil), falcon("MACCS00001", "macos", 1, nil),
		mac("MACCS00002", "26.1", nil, nil), falcon("MACCS00002", "macos", 12, nil),
		mac("MACCS00003", "26.1", nil, nil),
		win("WINCS00001", "10.0.26100.7171", nil), falcon("WINCS00001", "windows", 0, func(s *core.SensorInfo) { s.RFM = true; s.Contained = true; s.Status = "contained" }),
	}, Input{Connected: connected(core.SourceCrowdStrike, core.SourceJamf)})
	h := byHost(snap)
	if h["MACCS00001"].OS.Version != "26.1" {
		t.Fatal("precise Jamf version wins over Falcon's partial one")
	}
	if hasIssue(h["MACCS00002"], "crowdstrike_not_reporting") == nil || hasIssue(h["MACCS00003"], "crowdstrike_missing") == nil ||
		hasIssue(h["WINCS00001"], "crowdstrike_rfm") == nil || hasIssue(h["WINCS00001"], "crowdstrike_contained") == nil {
		t.Fatal("issues")
	}
	if got := run(t, "e/ Device f/ LastSeenAt < 7d f/ CrowdStrikeReporting = false", snap.Devices); !reflect.DeepEqual(got, []string{"MACCS00002", "MACCS00003"}) {
		t.Fatal(got)
	}
	if got := run(t, "e/ Device f/ CrowdStrikeRFM = true", snap.Devices); !reflect.DeepEqual(got, []string{"WINCS00001"}) {
		t.Fatal(got)
	}
	if got := run(t, "e/ Device f/ FalconLastSeen > 7d", snap.Devices); !reflect.DeepEqual(got, []string{"MACCS00002"}) {
		t.Fatal(got)
	}
	if snap.Coverage.InCrowdStrike != 3 || snap.Coverage.CrowdStrikeReporting != 2 {
		t.Fatalf("coverage %+v", snap.Coverage)
	}
}

// fleet.test.mjs "CrowdStrike apps and CVEs are optional..." (engine half).
func TestSpotlightCVEsAndMissingPatches(t *testing.T) {
	score := 9.8
	host := core.SourceRecord{Source: core.SourceCrowdStrike, SourceID: "aid-1", Hostname: "WIN-9", SerialNumber: "S9AAAAA", Platform: "windows",
		OS: core.SourceOS{Version: "10.0.26100.7171"}, LastCheckIn: daysAgo(0), Sensor: &core.SensorInfo{Version: "7.30"},
		AppsCollected: true, Apps: apps("Forcepoint DLP Endpoint", "30.8.136"), VulnerabilitiesCollected: true,
		Vulnerabilities: []core.Vulnerability{{CVE: "CVE-2025-1111", Source: "crowdstrike", Severity: "critical", Score: &score, ExPRT: "HIGH",
			Exploit: "Actively used", Product: "Windows 11", Remediation: []string{"Install KB5099701 for Windows 11"}, KBs: []string{"KB5099701"}}}}
	snap := compute(t, []core.SourceRecord{host}, Input{})
	for q, want := range map[string]int{
		"e/ Device r/ ( e/ Vulnerability f/ CVE = CVE-2025-1111 f/ Score >= 9 )":                  1,
		"e/ Device r/ ( e/ MissingPatch f/ UniquePatchId = KB5099701 f/ Method = spotlight )":     1,
		"e/ Device f/ ExploitedCVEs > 0":                                                          1,
		"e/ Device f/ HighestCVSS = 9.8":                                                          1,
		"e/ Device r/ ( e/ Vulnerability f/ Source = crowdstrike )":                               1,
		"e/ Device r/ ( e/ SecurityPatch )":                                                       0,
		"e/ Device r/ ( e/ MissingPatch f/ Title contains CVE-2025-1111 f/ Severity = critical )": 1,
	} {
		if got := len(run(t, q, snap.Devices)); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
	d := snap.Devices[0]
	if d.Issues[0].Severity != "critical" || d.Issues[0].ID != "cves" || snap.Vulnerabilities.List[0].Devices != 1 || snap.Vulnerabilities.DevicesReporting != 1 {
		t.Fatalf("issues = %+v vulns %+v", d.Issues, snap.Vulnerabilities)
	}
	if d.VulnSummary.Exploited != 1 || d.VulnSummary.Critical != 1 || *d.VulnSummary.MaxScore != 9.8 {
		t.Fatal(d.VulnSummary)
	}
	// Collected but none -> summary zero, not nil; not collected -> nil.
	host.Vulnerabilities = nil
	if s := compute(t, []core.SourceRecord{host}, Input{}).Devices[0].VulnSummary; s == nil || s.Total != 0 {
		t.Fatal("collected, empty")
	}
	host.VulnerabilitiesCollected = false
	if s := compute(t, []core.SourceRecord{host}, Input{}).Devices[0].VulnSummary; s != nil {
		t.Fatal("not collected")
	}
	// Severity ladder: critical CVEs -> high, high CVEs -> medium.
	for sev, want := range map[string]string{"critical": "high", "high": "medium"} {
		host.VulnerabilitiesCollected = true
		host.Vulnerabilities = []core.Vulnerability{{CVE: "CVE-1", Severity: sev}}
		if is := hasIssue(&compute(t, []core.SourceRecord{host}, Input{}).Devices[0], "cves"); is == nil || is.Severity != want {
			t.Fatalf("%s -> %+v", sev, is)
		}
	}
	host.Vulnerabilities = []core.Vulnerability{{CVE: "CVE-1", Severity: "medium"}}
	if hasIssue(&compute(t, []core.SourceRecord{host}, Input{}).Devices[0], "cves") != nil {
		t.Fatal("medium CVEs raise no issue")
	}
}

// feedFake is a core.FeedService answering like internal/feeds with the
// PatchOps fixture data (SOFA sample + the CVRF document of the feed test).
type ctxT = context.Context

type feedFake struct{ kev map[string]bool }

func (feedFake) Refresh(_ ctxT, _ bool) error               { return nil }
func (feedFake) Due() bool                                  { return false }
func (feedFake) Refreshing() bool                           { return false }
func (feedFake) Progress() string                           { return "" }
func (feedFake) Statuses(_ ctxT) ([]core.FeedStatus, error) { return nil, nil }
func (feedFake) Ready() bool                                { return true }
func (feedFake) Baselines() core.OSBaselines                { return fixtureBaselines }
func (f feedFake) KEV(cve string) (core.KEVEntry, bool)     { return core.KEVEntry{CVE: cve}, f.kev[cve] }
func (f feedFake) OSVulnerabilities(platform, osName, v string) []core.Vulnerability {
	switch {
	case platform == "macos" && strings.HasPrefix(v, "26."):
		if core.CompareVersions(v, "26.7.3") >= 0 {
			return []core.Vulnerability{}
		}
		return []core.Vulnerability{
			{CVE: "CVE-2026-111497", Source: "ordinode", Feed: "apple", Severity: "critical", Exploit: "Actively used", KEV: true, Product: "macOS " + v, Status: "open", FixedIn: "26.7.3"},
			{CVE: "CVE-2026-113960", Source: "ordinode", Feed: "apple", Severity: "medium", Product: "macOS " + v, Status: "open", FixedIn: "26.7.3"},
		}
	case platform == "macos" && strings.HasPrefix(v, "27."):
		return []core.Vulnerability{}
	case platform == "windows" && strings.HasPrefix(v, "10.0.26200."):
		_, ubr := core.WindowsBuildParts(v)
		if ubr >= 9974 {
			return []core.Vulnerability{}
		}
		return []core.Vulnerability{{CVE: "CVE-2026-50001", Source: "ordinode", Feed: "microsoft", Severity: "critical", Exploit: "Actively used",
			Product: osName + " " + v, KBs: []string{"KB5070001"}, FixedIn: "10.0.26200.9974", Remediation: []string{"Install KB5070001 (build 26200.9974)"}}}
	}
	return nil
}

var fixtureBaselines = core.OSBaselines{MacLatestByMajor: map[int]string{15: "15.8.3", 26: "26.7.3", 27: "27.2.1"}, WinLatestUBRByBuild: map[int]int{26200: 9974}}

// fleet.test.mjs "Apple (SOFA), Microsoft (MSRC) and CISA KEV feeds produce
// OS CVEs and real baselines" (posture half, feeds faked).
func TestFeedCVEsMergeWithKEV(t *testing.T) {
	feeds := feedFake{kev: map[string]bool{"CVE-2026-111497": true, "CVE-2025-7777": true}}
	snap := compute(t, []core.SourceRecord{
		mac("MACFEED001", "26.7.1", nil, nil),
		mac("MACFEED002", "27.2.1", nil, nil),
		win("WINFEED001", "10.0.26200.9711", nil),
		win("WINFEED002", "10.0.26200.9974", nil),
	}, Input{Feeds: feeds, Published: feeds.Baselines()})
	h := byHost(snap)
	var macVuln *core.Vulnerability
	for i, v := range h["MACFEED001"].Vulnerabilities {
		if v.CVE == "CVE-2026-111497" {
			macVuln = &h["MACFEED001"].Vulnerabilities[i]
		}
	}
	if macVuln == nil || !macVuln.KEV || macVuln.Severity != "critical" || !reflect.DeepEqual(macVuln.Sources, []string{"ordinode"}) || macVuln.Feed != "apple" {
		t.Fatalf("mac vuln = %+v", macVuln)
	}
	if h["MACFEED001"].OSStatus != "update_available" || !strings.Contains(hasIssue(h["MACFEED001"], "os_update_available").Detail, "latest Apple release") {
		t.Fatal("26.7.3 is Apple's latest Tahoe even if no Mac runs it")
	}
	if h["MACFEED002"].Vulnerabilities == nil || len(h["MACFEED002"].Vulnerabilities) != 0 || h["MACFEED002"].OSStatus != "current" {
		t.Fatal("current Mac: zero CVEs")
	}
	w := h["WINFEED001"]
	if len(w.Vulnerabilities) != 1 || w.Vulnerabilities[0].CVE != "CVE-2026-50001" || w.Vulnerabilities[0].KBs[0] != "KB5070001" {
		t.Fatal(w.Vulnerabilities)
	}
	if is := hasIssue(w, "cves"); is == nil || is.Severity != "critical" {
		t.Fatal("exploited per Microsoft")
	}
	if w.OSStatus != "update_available" || h["WINFEED002"].OSStatus != "current" || !snap.Baselines.Published {
		t.Fatal("windows baselines")
	}
	if got := run(t, "e/ Device r/ ( e/ Vulnerability f/ Source contains microsoft )", snap.Devices); !reflect.DeepEqual(got, []string{"WINFEED001"}) {
		t.Fatal(got)
	}
	if got := run(t, "e/ Device r/ ( e/ Vulnerability f/ CVE = CVE-2026-111497 )", snap.Devices); !reflect.DeepEqual(got, []string{"MACFEED001"}) {
		t.Fatal(got)
	}
	// Vendor + feed CVE merge: sources combined, KEV from CISA marks the vendor CVE.
	cs := win("WINFEED001", "10.0.26200.9711", func(r *core.SourceRecord) {
		r.Source, r.SourceID = core.SourceCrowdStrike, "cs"
		r.AppsCollected, r.VulnerabilitiesCollected = false, true
		r.Vulnerabilities = []core.Vulnerability{{CVE: "CVE-2026-50001", Source: "crowdstrike", Severity: "high"}, {CVE: "CVE-2025-7777", Severity: "low"}}
	})
	snap = compute(t, []core.SourceRecord{win("WINFEED001", "10.0.26200.9711", nil), cs}, Input{Feeds: feeds, Published: feeds.Baselines()})
	vulns := snap.Devices[0].Vulnerabilities
	if len(vulns) != 2 || !reflect.DeepEqual(vulns[0].Sources, []string{"crowdstrike", "ordinode"}) || vulns[0].Feed != "microsoft" || vulns[0].FixedIn != "10.0.26200.9974" {
		t.Fatalf("merged = %+v", vulns)
	}
	if !vulns[1].KEV || vulns[1].Exploit != "Actively used" || !reflect.DeepEqual(vulns[1].Sources, []string{"crowdstrike"}) {
		t.Fatalf("kev enrichment = %+v", vulns[1])
	}
	agg := snap.Vulnerabilities
	if agg.Unique != 2 || agg.Total != 2 || !reflect.DeepEqual(agg.List[1].Sources, []string{"crowdstrike", "ordinode"}) || !reflect.DeepEqual(agg.List[1].Feeds, []string{"microsoft"}) {
		t.Fatalf("aggregate = %+v", agg)
	}
}

// fleet.test.mjs "... macOS 26.5.0 shown as 26.5".
func TestMacPointZeroVersion(t *testing.T) {
	if v := compute(t, []core.SourceRecord{mac("MACZERO001", "26.5.0", nil, nil)}, Input{}).Devices[0].OS.Version; v != "26.5" {
		t.Fatal(v)
	}
}

// fleet.test.mjs "Cyclops-style queries, including CrowdStrike field aliases and relations".
func TestCyclopsQueriesOnComputedPosture(t *testing.T) {
	okta, _ := UpgradeLegacyRule(json.RawMessage(`{"id":"rule_okta","name":"Okta Verify","mode":"required","severity":"high","macos":["Okta Verify"],"windows":["Okta Verify"]}`))
	okta, err := SanitizeSoftwareRule(okta)
	if err != nil {
		t.Fatal(err)
	}
	patch, _ := SanitizeTrackedPatch(core.TrackedPatch{KB: "KB5099701", Builds: []string{"26100.7171"}})
	snap := compute(t, []core.SourceRecord{
		win("WIN11OK001", "10.0.26100.7171", func(r *core.SourceRecord) { r.Apps = apps("Okta Verify", "6.6") }),
		win("WIN11OLD01", "10.0.26100.6899", func(r *core.SourceRecord) { r.LastCheckIn = daysAgo(10) }),
		win("WIN10OLD01", "10.0.19045.6456", nil),
		mac("MACOK00001", "26.1", apps("Okta Verify", "9"), nil),
		mac("MACNO00001", "15.7.2", apps("Slack", "4"), nil),
	}, Input{Rules: []core.SoftwareRule{okta}, Patches: []core.TrackedPatch{patch}})
	cases := map[string][]string{
		"e/ Device f/ CrowdstrikeFalconOSDistribution = 11 f/ FalconSpotlightOSType = windows f/  LastSeenAt  < 7d":                                                                            {"WIN11OK001"},
		"e/ Device f/ CrowdstrikeFalconOSDistribution = 11 f/ FalconSpotlightOSType = windows r/ ( e/ SecurityPatch f/ UniquePatchId contains_any (KB5099701,KB5132059)) f/  LastSeenAt  < 7d": {"WIN11OK001"},
		"e/ Device f/ Platform = windows r/ ( e/ MissingPatch )":                                                                                                                               {"WIN11OLD01"},
		`e/ Device not r/ ( e/ SoftwareRule f/ Name = "Okta Verify" f/ Status = installed )`:                                                                                                   {"MACNO00001", "WIN10OLD01", "WIN11OLD01"},
		"e/ Device f/ Platform = mac f/ OSVersion < 26":                                                                                                                                        {"MACNO00001"},
		"e/ Device f/ LastSeenAt > 7d or e/ Device f/ OSRelease = 10":                                                                                                                          {"WIN10OLD01", "WIN11OLD01"},
		"e/ Device f/ Hostname in (WIN11OK001, MACOK00001)":                                                                                                                                    {"MACOK00001", "WIN11OK001"},
		"e/ Device r/ ( e/ App f/ Name contains slack )":                                                                                                                                       {"MACNO00001"},
		"e/ Device f/ Encrypted = yes f/ RiskScore >= 0 f/ Email not_exists":                                                                                                                   {"MACNO00001", "MACOK00001", "WIN10OLD01", "WIN11OK001", "WIN11OLD01"},
		"e/ Device r/ ( e/ Issue f/ Id = patches_missing )":                                                                                                                                    {"WIN11OLD01"},
	}
	for q, want := range cases {
		if got := run(t, q, snap.Devices); !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v", q, got, want)
		}
	}
	if snap.Rules[0].Tally["windows"]["installed"] != 1 || snap.Rules[0].Tally["windows"]["missing"] != 2 || snap.Rules[0].DetectText["macos"] == "" {
		t.Fatalf("rule view = %+v", snap.Rules[0])
	}
	if snap.Patches[0].Tally["installed"] != 1 || snap.Patches[0].Tally["missing"] != 1 {
		t.Fatal(snap.Patches[0].Tally)
	}
}

// Every check of doc.go, one device each.
func TestEveryCheck(t *testing.T) {
	cases := []struct {
		name     string
		recs     []core.SourceRecord
		in       Input
		id, sev  string
		absentOK bool
	}{
		{"jailbroken", []core.SourceRecord{record(func(r *core.SourceRecord) { r.Security.Jailbroken = bp(true) })}, Input{}, "jailbroken", "critical", false},
		{"grace", []core.SourceRecord{record(func(r *core.SourceRecord) { r.Compliance = "ingraceperiod" })}, Input{}, "compliance_grace", "medium", false},
		{"conflict", []core.SourceRecord{record(func(r *core.SourceRecord) { r.Compliance = "conflict" })}, Input{}, "noncompliant", "high", false},
		{"stale medium", []core.SourceRecord{record(func(r *core.SourceRecord) { r.LastCheckIn = daysAgo(20) })}, Input{}, "stale", "medium", false},
		{"stale custom", []core.SourceRecord{record(func(r *core.SourceRecord) { r.LastCheckIn = daysAgo(5) })}, Input{Settings: core.PostureSettings{StaleDays: 2}}, "stale", "high", false},
		{"sip", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, func(r *core.SourceRecord) { r.Security.SIP = bp(false) })}, Input{}, "sip_disabled", "high", false},
		{"gatekeeper", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, func(r *core.SourceRecord) { r.Security.Gatekeeper = bp(false) })}, Input{}, "gatekeeper_disabled", "medium", false},
		{"firewall", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, func(r *core.SourceRecord) { r.Security.Firewall = bp(false) })}, Input{}, "firewall_disabled", "low", false},
		{"filevault", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, func(r *core.SourceRecord) { r.Encrypted = bp(false) })}, Input{}, "not_encrypted", "critical", false},
		{"jamf unmanaged", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, func(r *core.SourceRecord) { r.Managed = bp(false) })}, Input{}, "jamf_unmanaged", "medium", false},
		{"no compliance signal", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, nil)}, Input{Connected: connected(core.SourceIntune, core.SourceJamf)}, "no_compliance_signal", "low", false},
		{"mac below minimum", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, nil)}, Input{Settings: core.PostureSettings{MinMacOS: "26.2"}}, "os_below_minimum", "high", false},
		{"mac update pending", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, nil), mac("MACCHK0002", "26.2", nil, nil)}, Input{}, "os_update_available", "medium", false},
		{"mac latest configured", []core.SourceRecord{mac("MACCHK0001", "26.1", nil, nil)}, Input{Settings: core.PostureSettings{LatestMacOS: "27.1"}}, "os_older_release", "low", false},
		{"win below minimum", []core.SourceRecord{record(func(r *core.SourceRecord) { r.OS.Version = "10.0.22631.1" })}, Input{Settings: core.PostureSettings{MinWindowsBuild: 26100}}, "os_below_minimum", "high", false},
		{"win older release", []core.SourceRecord{record(func(r *core.SourceRecord) { r.OS.Version = "10.0.22631.1" })}, Input{Settings: core.PostureSettings{LatestWindowsBuild: 26100}}, "os_older_release", "low", false},
		{"win cumulative pending", []core.SourceRecord{record(nil), record(func(r *core.SourceRecord) { r.SerialNumber, r.OS.Version = "SERIAL99999", "10.0.26100.7200" })}, Input{}, "os_update_available", "medium", false},
		{"crowdstrike stale", []core.SourceRecord{record(nil), falcon("SERIAL12345", "windows", 9, nil)}, Input{}, "crowdstrike_not_reporting", "high", false},
	}
	for _, c := range cases {
		snap := compute(t, c.recs, c.in)
		d := &snap.Devices[len(snap.Devices)-1]
		for i := range snap.Devices {
			if hasIssue(&snap.Devices[i], c.id) != nil {
				d = &snap.Devices[i]
			}
		}
		is := hasIssue(d, c.id)
		if is == nil || is.Severity != c.sev || is.Key == "" || is.Detail == "" {
			t.Errorf("%s: issue %s = %+v (issues %v)", c.name, c.id, is, issueIDs(d))
		}
	}
}

func TestAgentNotReporting(t *testing.T) {
	seenMDM := daysAgo(1)
	recs := []core.SourceRecord{
		{Source: core.SourceMDM, SourceID: "d1", SerialNumber: "AGENTDEV01", Platform: "windows", OS: core.SourceOS{Version: "10.0.26100.7171"}, LastCheckIn: seenMDM},
		{Source: core.SourceAgent, SourceID: "a1", SerialNumber: "AGENTDEV01", Platform: "windows", LastCheckIn: daysAgo(0.5)},
	}
	ids := map[string]string{"mdm:d1": "d1", "agent:a1": "d1"}
	snap := compute(t, recs, Input{DeviceIDs: ids})
	if is := hasIssue(&snap.Devices[0], "agent_not_reporting"); is == nil || is.Severity != "medium" {
		t.Fatal("12h > 3 x 15 min")
	}
	if hasIssue(&compute(t, recs, Input{DeviceIDs: ids, AgentStaleAfter: 24 * time.Hour}).Devices[0], "agent_not_reporting") != nil {
		t.Fatal("within threshold")
	}
	recs[0].LastCheckIn = daysAgo(8)
	if hasIssue(&compute(t, recs, Input{DeviceIDs: ids}).Devices[0], "agent_not_reporting") != nil {
		t.Fatal("MDM not seen in 7 days")
	}
	// No agent at all is not an issue.
	if hasIssue(&compute(t, recs[:1], Input{DeviceIDs: ids}).Devices[0], "agent_not_reporting") != nil {
		t.Fatal("agent is optional")
	}
}

func TestRuleAndPatchIssues(t *testing.T) {
	req, _ := SanitizeSoftwareRule(core.SoftwareRule{Name: "Okta Verify", Severity: "high", Detect: map[string]string{"windows": PatternsToCondition([]string{"Okta Verify"})}})
	pro, _ := SanitizeSoftwareRule(core.SoftwareRule{Name: "Nessus", Mode: "prohibited", Detect: map[string]string{"windows": PatternsToCondition([]string{"Nessus"})}})
	osr, _ := SanitizeSoftwareRule(core.SoftwareRule{Kind: "os", Name: "Supported OS", Detect: map[string]string{"windows": "e/ Device f/ OSBuild >= 26200"}})
	fal, _ := SanitizeSoftwareRule(core.SoftwareRule{Name: "CrowdStrike Falcon", Severity: "critical"})
	patch, _ := SanitizeTrackedPatch(core.TrackedPatch{KB: "5099701", Builds: []string{"26100.7300"}, Severity: "critical"})
	snap := compute(t, []core.SourceRecord{win("WINRULE001", "10.0.26100.7171", func(r *core.SourceRecord) { r.Apps = apps("Nessus Agent (x64)", "11") })},
		Input{Rules: []core.SoftwareRule{req, pro, osr, fal}, Patches: []core.TrackedPatch{patch}, Connected: connected(core.SourceCrowdStrike)})
	d := &snap.Devices[0]
	for id, sev := range map[string]string{"software_missing": "critical", "software_prohibited": "medium", "os_rule": "high", "patches_missing": "critical"} {
		var found bool
		for _, is := range d.Issues {
			if is.ID == id && is.Severity == sev {
				found = true
			}
		}
		if !found {
			t.Errorf("%s/%s missing in %+v", id, sev, d.Issues)
		}
	}
	if is := hasIssue(d, "os_rule"); !strings.Contains(is.Detail, "Windows 10.0.26100.7171") || !strings.Contains(is.Title, "Supported OS") {
		t.Fatal(is)
	}
	if is := hasIssue(d, "patches_missing"); is.Detail != "KB5099701 (needs build 26100.7300)" || is.Title != "1 tracked Windows update missing" {
		t.Fatal(is)
	}
	if is := hasIssue(d, "software_prohibited"); is.Detail != "Nessus is scheduled for removal but is still installed (Nessus Agent (x64) 11)." {
		t.Fatal(is.Detail)
	}
	if d.RiskScore != 100 {
		t.Fatal(d.RiskScore)
	}
	if len(d.Rules) != 4 {
		t.Fatalf("rules = %+v", d.Rules)
	}
}

func TestMDMAndAgentRecords(t *testing.T) {
	seen := now.Add(-time.Hour)
	enrolled := now.Add(-48 * time.Hour)
	devices := []core.Device{
		{ID: "d1", Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled, SerialNumber: "C02MDM0001", DeviceName: "Ana's Mac", Model: "Mac14,2", OSVersion: "26.0", LastSeenAt: &seen, EnrolledAt: &enrolled},
		{ID: "d2", Platform: core.PlatformWindows, Status: core.DeviceStatusUnmanaged, SerialNumber: "WINAGENT01"},
		{ID: "d3", Platform: core.PlatformWindows, Status: core.DeviceStatusUnenrolled},
		{ID: "d4", Platform: core.PlatformWindows, Status: core.DeviceStatusPending, SerialNumber: "WINPEND001"},
	}
	inventory := map[string][]core.InventorySnapshot{"d1": {
		{Source: core.InventorySourceAgent, OSVersion: "99"},
		{Source: core.CommandSecurityInfo, DiskEncryptionEnabled: bp(true), FirewallEnabled: bp(false), SystemIntegrityProtectionEnabled: bp(true)},
		{Source: core.CommandInstalledApplicationList, InstalledApps: []core.InstalledApp{{Name: "Slack", Identifier: "com.tinyspeck.slackmacgap", Version: "447059", ShortVersion: "4.47.59"}, {Name: "Tool", Version: "1.2"}, {Name: ""}}},
		{Source: core.CommandDeviceInformation, OSVersion: "26.1", BuildVersion: "25B78", ModelName: "MacBook Pro", OSName: "macOS"},
	}}
	recs := MDMRecords(devices, inventory)
	if len(recs) != 2 || recs[0].SourceID != "d1" || recs[1].SourceID != "d4" {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	if r.Source != core.SourceMDM || r.Hostname != "Ana's Mac" || r.Model != "MacBook Pro" || r.OS.Version != "26.1" || r.OS.Build != "25B78" ||
		r.Manufacturer != "Apple" || *r.Encrypted != true || *r.Security.Firewall || !*r.Security.SIP || !*r.Managed || r.LastCheckIn == nil {
		t.Fatalf("mdm record = %+v", r)
	}
	if !r.AppsCollected || len(r.Apps) != 2 || r.Apps[0].Version != "4.47.59" || r.Apps[0].BundleID != "com.tinyspeck.slackmacgap" || r.Apps[1].Version != "1.2" {
		t.Fatalf("apps = %+v (ShortVersion first)", r.Apps)
	}
	if *recs[1].Managed || recs[1].AppsCollected || recs[1].OS.Name != "Windows" {
		t.Fatalf("pending = %+v", recs[1])
	}
	var raw map[string]any
	if json.Unmarshal(r.Raw, &raw) != nil || raw["status"] != "enrolled" {
		t.Fatal(string(r.Raw))
	}

	kbAt := now.Add(-2 * time.Hour)
	agents := []core.Agent{
		{ID: "a1", DeviceID: "d2", Platform: core.PlatformWindows, SerialNumber: "WINAGENT01", Hostname: "PC1", Status: core.AgentStatusActive, LastSeenAt: &seen,
			Health: core.AgentHealth{AssignedUser: "Bo", DiskEncrypted: bp(false), InstalledKBs: []string{"KB5068861"}, InstalledKBsAt: &kbAt, Architecture: "x86_64"}},
		{ID: "a2", DeviceID: "d1", Platform: core.PlatformMacOS, Status: core.AgentStatusRevoked},
		{ID: "a3", DeviceID: "d1", Platform: core.PlatformMacOS, Status: core.AgentStatusActive, LastSeenAt: &seen},
	}
	agentInv := map[string]*core.InventorySnapshot{"d2": {Source: core.InventorySourceAgent, OSName: "Windows 11", OSVersion: "10.0.26100.7171", Manufacturer: "Dell",
		InstalledApps: []core.InstalledApp{{Name: "Forcepoint Agent", Version: "30.9.750", Publisher: "Forcepoint", InstallSource: "machine"}}}}
	ar := AgentRecords(agents, agentInv)
	if len(ar) != 2 {
		t.Fatalf("agent records = %+v", ar)
	}
	a := ar[0]
	if a.Source != core.SourceAgent || a.SourceID != "a1" || a.User.Name != "Bo" || *a.Encrypted || !a.KBsCollected || a.ReportedKBs[0] != "KB5068861" ||
		!a.ReportedKBsAt.Equal(kbAt) || a.OS.Version != "10.0.26100.7171" || a.Manufacturer != "Dell" || !a.AppsCollected || a.Apps[0].Publisher != "Forcepoint" || a.Architecture != "x86_64" {
		t.Fatalf("agent record = %+v", a)
	}
	if ar[1].AppsCollected || ar[1].KBsCollected || ar[1].Manufacturer != "Apple" {
		t.Fatalf("agent without inventory = %+v", ar[1])
	}
	// End to end: the agent-only device keeps its Device.ID, reported KBs feed patches.
	ids := map[string]string{"mdm:d1": "d1", "mdm:d4": "d4", "agent:a1": "d2", "agent:a3": "d1"}
	patch, _ := SanitizeTrackedPatch(core.TrackedPatch{KB: "KB5068861"})
	snap := compute(t, append(recs, ar...), Input{DeviceIDs: ids, Patches: []core.TrackedPatch{patch},
		DeviceStatuses: map[string]core.DeviceStatus{"d1": "enrolled", "d2": "unmanaged", "d4": "pending"}})
	got := map[string]*core.FleetDevice{}
	for i := range snap.Devices {
		got[snap.Devices[i].ID] = &snap.Devices[i]
	}
	if len(got) != 3 || got["d2"].MDMStatus != core.DeviceStatusUnmanaged || got["d2"].Patches[0].Status != "installed" || got["d1"].AppsSource != core.SourceMDM {
		t.Fatalf("snapshot = %+v", got)
	}
	if got["d1"].Hostname != "Ana's Mac" || len(got["d1"].Sources) != 2 {
		t.Fatal(got["d1"])
	}

	// An agent with a pending link claims d1's serial from its placeholder
	// device d9: it must not merge into d1 before an admin approves it.
	spoof := core.Agent{ID: "a9", DeviceID: "d9", Platform: core.PlatformMacOS, SerialNumber: "C02MDM0001", Hostname: "spoof", Status: core.AgentStatusActive,
		LastSeenAt: &seen, PendingLink: &core.AgentPendingLink{CandidateDeviceID: "d1", ClaimedSerial: "C02MDM0001", RequestedAt: seen}}
	sr := AgentRecords([]core.Agent{spoof}, nil)
	if len(sr) != 1 || sr[0].SerialNumber != "" {
		t.Fatalf("pending agent record = %+v", sr)
	}
	ids["agent:a9"] = "d9"
	snap = compute(t, append(append(recs, ar...), sr...), Input{DeviceIDs: ids})
	got = map[string]*core.FleetDevice{}
	for i := range snap.Devices {
		got[snap.Devices[i].ID] = &snap.Devices[i]
	}
	if got["d9"] == nil || len(got["d1"].Sources) != 2 || got["d1"].Hostname != "Ana's Mac" {
		t.Fatalf("pending agent merged: %+v", got)
	}
}

func TestSummarize(t *testing.T) {
	snap := compute(t, []core.SourceRecord{
		win("WINSUM0001", "10.0.26100.7171", func(r *core.SourceRecord) {
			r.Apps = apps("Google Chrome", "141", "Google Chrome", "140")
			r.Raw = json.RawMessage(`{"x":1}`)
		}),
		win("WINSUM0002", "10.0.26100.7171", func(r *core.SourceRecord) { r.Apps = apps("Google Chrome", "142") }),
	}, Input{})
	d := byHost(snap)["WINSUM0001"]
	s := Summarize(d)
	if s.AppCount != 2 || s.AppsBehindCount != 2 || !reflect.DeepEqual(s.AppsBehindNames, []string{"Google Chrome"}) || s.Issues[0].Detail != "" || s.Issues[0].Key == "" {
		t.Fatalf("summary = %+v", s)
	}
	if s.ID != d.ID || s.RiskScore != d.RiskScore {
		t.Fatal("ids")
	}
}

func TestSampleFleet(t *testing.T) {
	a, b := posturetest.SampleFleet(now), posturetest.SampleFleet(now)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("sample fleet must be deterministic")
	}
	snap := compute(t, a, Input{DeviceIDs: posturetest.SampleDeviceIDs(a), Rules: DefaultSoftwareRules(), Patches: posturetest.SampleTrackedPatches(),
		Connected: connected(core.SourceIntune, core.SourceJamf, core.SourceCrowdStrike)})
	if snap.Summary.Devices < 70 || snap.Summary.Devices > 82 || snap.Coverage.InMDM == 0 || snap.Coverage.WithAgent == 0 || snap.Coverage.InCrowdStrike == 0 {
		t.Fatalf("summary = %+v coverage %+v", snap.Summary, snap.Coverage)
	}
	if snap.Vulnerabilities.Unique == 0 || len(snap.Apps) == 0 || len(snap.TopRisks) == 0 || snap.Summary.Score == nil {
		t.Fatal("sample fleet exercises every aggregate")
	}
	for _, p := range posturetest.SampleTrackedPatches() {
		if _, err := SanitizeTrackedPatch(p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEmptyFleet(t *testing.T) {
	snap := compute(t, nil, Input{})
	if snap.Summary.Score != nil || snap.Summary.HealthyPct != nil || snap.Devices == nil && len(snap.Devices) != 0 || snap.Summary.ByRisk["healthy"] != 0 {
		t.Fatalf("summary = %+v", snap.Summary)
	}
	b, err := json.Marshal(snap)
	if err != nil || !strings.Contains(string(b), `"score":null`) {
		t.Fatal(string(b))
	}
}
