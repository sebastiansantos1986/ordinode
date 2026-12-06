package posture

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/feeds"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
)

// Issue #15: scanner accuracy against CrowdStrike, Windows end to end
// with recorded-shape MSRC CVRF documents (internal/feeds/testdata).

func msrcMonths(t *testing.T) map[string]any {
	t.Helper()
	out := map[string]any{}
	for id, file := range map[string]string{"2026-Nov": "msrc-cvrf-2026-nov-sample.json", "2026-Mar": "msrc-cvrf-2026-mar-revised-sample.json"} {
		data, err := os.ReadFile("../feeds/testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := feeds.ParseCVRF(data)
		if err != nil {
			t.Fatal(err)
		}
		out[id] = map[string]any{"revision": "r1", "rows": rows, "parser": 2}
	}
	return out
}

func timeAgo(d time.Duration) *time.Time {
	t := now.Add(-d)
	return &t
}

// winPC: an Intune record whose osVersion lags (synced just now) and a
// CrowdStrike record with the precise kernel version seen 2 hours ago
// and Spotlight findings.
func winPC(serial, intuneVersion, csVersion string, vulns []core.Vulnerability, apps []core.SourceApp) []core.SourceRecord {
	in := record(func(r *core.SourceRecord) {
		r.SourceID, r.Hostname, r.SerialNumber = "in-"+serial, serial, serial
		r.OS = core.SourceOS{Name: "Windows 11", Version: intuneVersion}
		r.LastCheckIn = timeAgo(time.Minute)
	})
	cs := record(func(r *core.SourceRecord) {
		r.Source, r.SourceID, r.Hostname, r.SerialNumber = core.SourceCrowdStrike, "cs-"+serial, serial, serial
		r.OS = core.SourceOS{Name: "Windows 11", Version: csVersion}
		r.LastCheckIn = timeAgo(2 * time.Hour)
		r.Compliance = "unknown"
		r.Sensor = &core.SensorInfo{Version: "7.30", Status: "normal"}
		r.AppsCollected, r.Apps = true, apps
		r.VulnerabilitiesCollected, r.Vulnerabilities = true, vulns
	})
	return []core.SourceRecord{in, cs}
}

func TestWindowsAccuracyEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	putFeedState(t, ctx, st, core.FeedMicrosoft, msrcMonths(t))
	putFeedState(t, ctx, st, core.FeedApple, feeds.SOFAData{})
	putFeedState(t, ctx, st, core.FeedKEV, []core.KEVEntry{})
	putFeedState(t, ctx, st, core.FeedNVD, map[string]any{"schema": 2, "products": map[string]any{
		"chrome": map[string]any{
			"CVE-2025-13223": map[string]any{"id": "CVE-2025-13223", "s": 8.8, "v": "high", "b": map[string]any{"google:chrome": []map[string]any{{"ee": "142.0.7444.175"}}}},
		}}, "synced": map[string]time.Time{}})
	putFeedState(t, ctx, st, core.FeedEPSS, map[string]any{"scores": map[string][2]float64{}})
	clock := core.NewFixedClock(now)
	f, err := feeds.New(feeds.Config{Enabled: true, Store: st, Clock: clock})
	if err != nil || f.Load(ctx) != nil {
		t.Fatal(err)
	}
	in := intel.New(intel.Config{Enabled: true, Store: st, Clock: clock})
	if err := in.Load(ctx); err != nil {
		t.Fatal(err)
	}
	cs := func(cve, product string) core.Vulnerability {
		return core.Vulnerability{CVE: cve, Source: core.VulnSourceCrowdStrike, Severity: core.SeverityHigh, Product: product, Status: "open"}
	}
	chrome := []core.SourceApp{{Name: "Google Chrome", Version: "142.0.7444.162", Publisher: "Google LLC"}}
	var records []core.SourceRecord
	// PC1: Intune still says 26200.8457, CrowdStrike sees 26200.9711
	// (current). CrowdStrike reports one OS CVE MSRC does not list.
	records = append(records, winPC("PC1SERIAL01", "10.0.26200.8457", "10.0.26200.9711",
		[]core.Vulnerability{cs("CVE-2025-21298", "Windows 11 25H2"), cs("CVE-2025-13223", "Chrome 142.0.7444.162")}, chrome)...)
	// PC2: 26200.9500, one update behind; CrowdStrike agrees on one CVE.
	records = append(records, winPC("PC2SERIAL02", "10.0.26200.9500", "10.0.26200.9500",
		[]core.Vulnerability{cs("CVE-2026-60001", "Windows 11 25H2")}, chrome)...)
	// PC3: Windows 10 22H2 one update behind.
	records = append(records, winPC("PC3SERIAL03", "10.0.19045.7400", "10.0.19045.7400",
		[]core.Vulnerability{cs("CVE-2026-60001", "Windows 10 22H2")}, nil)...)
	svc, err := NewService(Config{Store: st, Sources: &fakeSources{records: records}, Feeds: f, Intel: in, Clock: clock, Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := svc.Snapshot(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[string]core.FleetDevice{}
	for _, d := range snap.Devices {
		byHost[d.Hostname] = d
	}
	// 1c: the highest recent precise version wins over Intune's lagging one.
	if d := byHost["PC1SERIAL01"]; d.OS.Version != "10.0.26200.9711" || d.OSSource != core.SourceCrowdStrike {
		t.Fatalf("PC1 OS %s from %s", d.OS.Version, d.OSSource)
	}
	for _, v := range byHost["PC1SERIAL01"].Vulnerabilities {
		if v.Feed == string(core.FeedMicrosoft) {
			t.Fatalf("current PC1 has an MSRC finding: %+v", v)
		}
	}
	rep, err := svc.Vulnerabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := rep.Comparison
	prod := map[string]core.ScannerProductCompare{}
	for _, p := range c.Products {
		prod[p.Product] = p
	}
	// 1d: CrowdStrike "Windows 11 25H2" findings land on the device's build row.
	if p := prod["Windows build 26200"]; p.Both != 1 || p.CrowdStrikeOnly != 1 || p.OrdinodeOnly != 3 {
		t.Fatalf("26200 row %+v (all %+v)", p, c.Products)
	}
	if p := prod["Windows build 19045"]; p.Both != 1 || p.OrdinodeOnly != 3 {
		t.Fatalf("19045 row %+v", p)
	}
	if _, ok := prod["Windows 11"]; ok {
		t.Fatal("vendor OS findings in a separate \"Windows 11\" row")
	}
	// Summary: one CVE, one fix per branch.
	for _, s := range rep.Summary.List {
		if s.CVE == "CVE-2026-60001" && s.FixedIn != "10.0.19045.7417, 10.0.26200.9711" {
			t.Fatalf("fixed_in %q", s.FixedIn)
		}
	}

	// Diagnostic: PC1 (by hostname), CrowdStrike-only OS CVE and Chrome.
	dg, err := svc.DiagnoseVulnerabilities(ctx, core.VulnDiagnoseRequest{Device: "pc1serial01"})
	if err != nil {
		t.Fatal(err)
	}
	if !dg.Compared || dg.OS.Version != "10.0.26200.9711" || dg.OS.Source != core.SourceCrowdStrike || dg.OS.Feed == nil || !dg.OS.Feed.Known || dg.OS.Feed.Open != 0 {
		t.Fatalf("diagnosis OS %+v feed %+v", dg.OS, dg.OS.Feed)
	}
	var intune *core.VulnDiagnosisOSSource
	for i := range dg.OS.Sources {
		if dg.OS.Sources[i].Source == core.SourceIntune {
			intune = &dg.OS.Sources[i]
		}
	}
	if intune == nil || intune.Version != "10.0.26200.8457" || intune.Used {
		t.Fatalf("sources %+v", dg.OS.Sources)
	}
	if len(dg.Findings) != 1 || dg.Total != 1 {
		t.Fatalf("findings %+v", dg.Findings)
	}
	fd := dg.Findings[0]
	if fd.CVE != "CVE-2025-21298" || fd.Bucket != core.VulnBucketCrowdStrikeOnly || fd.Product != "Windows build 26200" || fd.OS == nil ||
		fd.OS.Matched || !strings.Contains(fd.OS.Reason, "lists no fix") || fd.CrowdStrike == nil || fd.CrowdStrike.Product != "Windows 11 25H2" {
		t.Fatalf("finding %+v / %+v", fd, fd.OS)
	}
	// Both bucket for Chrome on request, with the app evidence.
	dg, err = svc.DiagnoseVulnerabilities(ctx, core.VulnDiagnoseRequest{Device: "PC1SERIAL01", Product: "chrome", Bucket: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(dg.Findings) != 1 || dg.Findings[0].Bucket != core.VulnBucketBoth || dg.Findings[0].App == nil || !dg.Findings[0].App.Matched ||
		len(dg.Apps) != 1 || dg.Apps[0].Compared != "142.0.7444.162" || len(dg.Apps[0].CrowdStrike) != 1 || dg.Apps[0].CrowdStrike[0] != "142.0.7444.162" {
		t.Fatalf("chrome %+v apps %+v", dg.Findings, dg.Apps)
	}
	// PC2: Ordinode-only OS CVEs with the matched MSRC row.
	dg, err = svc.DiagnoseVulnerabilities(ctx, core.VulnDiagnoseRequest{Device: "PC2SERIAL02", Product: "windows build", Bucket: core.VulnBucketOrdinodeOnly, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if dg.Total != 3 || !dg.Truncated || len(dg.Findings) != 2 {
		t.Fatalf("PC2 %d %v %+v", dg.Total, dg.Truncated, dg.Findings)
	}
	e := dg.Findings[0].OS
	if e == nil || !e.Matched || e.KB != "KB5072001" || e.Month != "2026-Nov" || e.FixedIn != "10.0.26200.9711" || e.Product != "Windows 11 Version 25H2 for x64-based Systems" {
		t.Fatalf("evidence %+v", e)
	}
	if g := dg.OS.Feed.Fixes; len(g) != 1 || g[0].CVEs != 4 {
		t.Fatalf("fix groups %+v", g)
	}
	for _, bad := range []core.VulnDiagnoseRequest{{}, {Device: "PC2SERIAL02", Bucket: "x"}, {Device: "PC2SERIAL02", Limit: 5000}} {
		if _, err := svc.DiagnoseVulnerabilities(ctx, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := svc.DiagnoseVulnerabilities(ctx, core.VulnDiagnoseRequest{Device: "nope"}); err == nil {
		t.Error("unknown device")
	}
}

func TestPickOSSource(t *testing.T) {
	rec := func(src core.SourceKind, v string, ago time.Duration, approx bool) *core.SourceRecord {
		return &core.SourceRecord{Source: src, OS: core.SourceOS{Version: v}, LastCheckIn: timeAgo(ago), OSApproximate: approx}
	}
	intune := rec(core.SourceIntune, "10.0.26200.8457", time.Minute, false)
	agent := rec(core.SourceAgent, "10.0.26200.9711", time.Hour, false)
	csApprox := rec(core.SourceCrowdStrike, "10.0.26200", 0, true)
	old := rec(core.SourceMDM, "10.0.26200.9900", 30*24*time.Hour, false)
	cases := []struct {
		name string
		list []*core.SourceRecord
		mdm  bool
		want *core.SourceRecord
	}{
		{"highest recent precise", []*core.SourceRecord{csApprox, intune, agent}, false, agent},
		{"a month old record never wins", []*core.SourceRecord{intune, agent, old}, false, agent},
		{"agent only a fallback on an MDM device", []*core.SourceRecord{intune, agent}, true, intune},
		{"agent when nothing else is precise", []*core.SourceRecord{csApprox, agent}, true, agent},
		{"approximate only", []*core.SourceRecord{csApprox}, false, csApprox},
		// Echo review: a reimaged PC (older base image) keeps its pre-wipe
		// Intune record for days; the same source's newer record wins.
		{"reimaged: a source's newest record supersedes its older one",
			[]*core.SourceRecord{rec(core.SourceIntune, "10.0.26100.1742", time.Hour, false), rec(core.SourceIntune, "10.0.26200.8457", 3*24*time.Hour, false)}, false, nil},
	}
	cases[len(cases)-1].want = cases[len(cases)-1].list[0]
	// A Windows version without UBR never beats one with a UBR.
	noUBR := rec(core.SourceAgent, "10.0.26200", 0, false)
	intune26100 := rec(core.SourceIntune, "10.0.26100.7171", time.Hour, false)
	cases = append(cases, struct {
		name string
		list []*core.SourceRecord
		mdm  bool
		want *core.SourceRecord
	}{"UBR-less 10.0.26200 does not beat 10.0.26100.7171", []*core.SourceRecord{noUBR, intune26100}, false, intune26100},
		struct {
			name string
			list []*core.SourceRecord
			mdm  bool
			want *core.SourceRecord
		}{"UBR-less alone is used", []*core.SourceRecord{noUBR}, false, noUBR},
		// 7-day window: a higher version reported 10 days before the
		// newest report no longer wins.
		struct {
			name string
			list []*core.SourceRecord
			mdm  bool
			want *core.SourceRecord
		}{"10 days old record no longer wins", []*core.SourceRecord{intune, rec(core.SourceMDM, "10.0.26200.9900", 10*24*time.Hour, false)}, false, intune})
	for _, c := range cases {
		if got := pickOSSource(c.list[0], c.list, c.mdm); got != c.want {
			t.Errorf("%s: got %s %s", c.name, got.Source, got.OS.Version)
		}
	}
}

func TestOSBaselinePrefersPublished(t *testing.T) {
	devs := []core.FleetDevice{
		{Platform: "windows", OS: core.SourceOS{Version: "10.0.26200.9711"}},
		{Platform: "windows", OS: core.SourceOS{Version: "10.0.26200.9790"}},  // optional preview update
		{Platform: "windows", OS: core.SourceOS{Version: "10.0.26300.10068"}}, // Insider build, not published
	}
	b := osBaselines(devs, core.PostureSettings{}, core.OSBaselines{WinLatestUBRByBuild: map[int]int{26100: 9711, 26200: 9711}})
	if st, _ := osStatus(&devs[0], b); st != "current" {
		t.Fatalf("security-current PC = %s (baseline %+v)", st, b)
	}
	// Without published data the fleet decides, as before.
	b = osBaselines(devs, core.PostureSettings{}, core.OSBaselines{})
	if st, _ := osStatus(&devs[0], b); st != "update_available" {
		t.Fatalf("no feed: %s", st)
	}
}

func TestRecKeyVendorOSOnDeviceBuild(t *testing.T) {
	win := &core.FleetDevice{Platform: "windows", OS: core.SourceOS{Version: "10.0.26200.9711"}}
	mac := &core.FleetDevice{Platform: "macos", OS: core.SourceOS{Version: "26.1"}}
	for _, c := range []struct {
		d       *core.FleetDevice
		product string
		want    string
	}{
		{win, "Windows 11 24H2", "Windows build 26200"},
		{win, "Windows 10 1809", "Windows build 26200"},
		{win, "Windows", "Windows build 26200"},
		{win, "Windows Server 2022", "Windows Server"},
		{win, "Windows Defender 4.18", "Windows Defender"},
		{mac, "macOS Tahoe 26.1", "macOS 26"},
		{mac, "macOS 26.0.1", "macOS 26"},
		{mac, "Chrome 142.0.7444.162", "Google Chrome"},
	} {
		_, got, _ := recKey(c.d, core.Vulnerability{Product: c.product, Sources: []string{core.VulnSourceCrowdStrike}})
		if got != c.want {
			t.Errorf("%q: %q, want %q", c.product, got, c.want)
		}
	}
}

// Echo review (#15): when a higher, older report wins (reimage, restore,
// stale source), the device's most recent lower report shows as an
// os_version conflict.
func TestOSRollbackConflict(t *testing.T) {
	base := func(src core.SourceKind, id, v string, ago time.Duration) core.SourceRecord {
		return core.SourceRecord{Source: src, SourceID: id, Hostname: "PC9", SerialNumber: "PC9SERIAL", Platform: "windows",
			OS: core.SourceOS{Name: "Windows 11", Version: v}, LastCheckIn: timeAgo(ago)}
	}
	devs := Merge([]core.SourceRecord{
		base(core.SourceIntune, "in-9", "10.0.26200.9711", 3*24*time.Hour),
		base(core.SourceJamf, "x", "", 0), // no OS: ignored
		base(core.SourceMDM, "mdm-9", "10.0.26100.1742", time.Hour),
	}, nil)
	if len(devs) != 1 {
		t.Fatalf("%d devices", len(devs))
	}
	d := devs[0]
	if d.OS.Version != "10.0.26200.9711" || len(d.Conflicts) != 1 {
		t.Fatalf("os %s conflicts %+v", d.OS.Version, d.Conflicts)
	}
	c := d.Conflicts[0]
	if c.Field != "os_version" || c.Used != core.SourceIntune || c.Note != "rollback" || c.Values[core.SourceMDM] != "10.0.26100.1742" || c.Values[core.SourceIntune] != "10.0.26200.9711" {
		t.Fatalf("conflict %+v", c)
	}
	// Fresher and higher, a UBR-less fresher report, or the same version:
	// no conflict.
	for name, recs := range map[string][]core.SourceRecord{
		"freshest is used": {base(core.SourceIntune, "in-9", "10.0.26200.9711", time.Hour), base(core.SourceMDM, "mdm-9", "10.0.26200.9000", 3*time.Hour)},
		"UBR-less fresher": {base(core.SourceIntune, "in-9", "10.0.26200.9711", 3*time.Hour), base(core.SourceMDM, "mdm-9", "10.0.26100", time.Hour)},
		"same version":     {base(core.SourceIntune, "in-9", "10.0.26200.9711", 3*time.Hour), base(core.SourceMDM, "mdm-9", "10.0.26200.9711", time.Hour)},
	} {
		if d := Merge(recs, nil)[0]; len(d.Conflicts) != 0 {
			t.Errorf("%s: %+v", name, d.Conflicts)
		}
	}
	// The agent's OS conflict already covers the agent's lower report.
	ag := base(core.SourceAgent, "ag-9", "10.0.26100.1742", time.Hour)
	ag.TrustSerial = true
	// The agent belongs to an agent-only Ordinode device that joins the
	// Intune record (same serial and hostname; posture.Merge, Shield).
	out := Merge([]core.SourceRecord{base(core.SourceIntune, "in-9", "10.0.26200.9711", 3*24*time.Hour), ag}, map[string]string{"agent:ag-9": "dev-9"})
	if len(out) != 1 {
		t.Fatalf("agent not joined: %d devices", len(out))
	}
	d = out[0]
	if len(d.Conflicts) != 1 || d.Conflicts[0].Note != "" {
		t.Fatalf("agent conflict once: %+v", d.Conflicts)
	}
}
