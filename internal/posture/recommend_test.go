package posture

import (
	"context"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

type fakeIntel struct{}

func (fakeIntel) Refresh(context.Context, bool) error                 { return nil }
func (fakeIntel) Due() bool                                           { return false }
func (fakeIntel) Refreshing() bool                                    { return false }
func (fakeIntel) Progress() string                                    { return "" }
func (fakeIntel) Statuses(context.Context) ([]core.FeedStatus, error) { return nil, nil }
func (fakeIntel) Ready() bool                                         { return true }
func (fakeIntel) Products() []core.IntelProduct                       { return nil }
func (fakeIntel) EPSS(cve string) (core.EPSSScore, bool) {
	if cve == "CVE-OS-1" {
		return core.EPSSScore{Score: 0.25, Percentile: 0.97}, true
	}
	return core.EPSSScore{}, false
}
func (fakeIntel) AppVulnerabilities(_ string, a core.SourceApp) []core.Vulnerability {
	if a.Name != "Google Chrome" || core.CompareVersions(a.Version, "140") >= 0 {
		return nil
	}
	f := func(x float64) *float64 { return &x }
	fix := "139.0.1"
	if core.CompareVersions(a.Version, "130") < 0 {
		fix = "130.0.5"
	}
	return []core.Vulnerability{
		{CVE: "CVE-APP-1", Source: "ordinode", Feed: "nvd", Severity: core.SeverityCritical, Score: f(9.8), EPSS: f(0.6), App: "Google Chrome", AppName: a.Name, FixedIn: "139.0.1", Product: "Google Chrome " + a.Version,
			Remediation: []string{"Update Google Chrome to 139.0.1 or later"}},
		{CVE: "CVE-APP-2", Source: "ordinode", Feed: "nvd", Severity: core.SeverityMedium, Score: f(5.0), App: "Google Chrome", AppName: a.Name, FixedIn: fix, Product: "Google Chrome " + a.Version},
	}
}

func TestMergeAppVulnerabilities(t *testing.T) {
	d := &core.FleetDevice{ID: "m1", Platform: "macos", AppsSource: core.SourceJamf, Apps: []core.SourceApp{{Name: "Google Chrome", Version: "125.0"}, {Name: "Notes", Version: "1"}},
		Vulnerabilities: []core.Vulnerability{{CVE: "CVE-APP-1", Source: "crowdstrike", Severity: core.SeverityHigh, Product: "Chrome 125.0"}, {CVE: "CVE-OS-1", Source: "crowdstrike", Severity: core.SeverityHigh}}}
	vs := mergeVulnerabilities(d, nil, fakeIntel{})
	if len(vs) != 3 {
		t.Fatalf("%+v", vs)
	}
	if vs[0].CVE != "CVE-APP-1" || strings.Join(vs[0].Sources, ",") != "crowdstrike,ordinode" || vs[0].Feed != "nvd" || vs[0].App != "Google Chrome" || vs[0].FixedIn != "139.0.1" {
		t.Fatalf("merged %+v", vs[0])
	}
	if vs[1].EPSS == nil || *vs[1].EPSS != 0.25 {
		t.Fatalf("EPSS not added to vendor CVE: %+v", vs[1])
	}
	// No source at all: nil (device not reporting vulnerabilities).
	if got := mergeVulnerabilities(&core.FleetDevice{Platform: "macos"}, nil, fakeIntel{}); got != nil {
		t.Fatal("device without apps is not reporting")
	}
	// Apps known but nothing found: reporting, empty.
	if got := mergeVulnerabilities(&core.FleetDevice{Platform: "macos", AppsSource: core.SourceJamf}, nil, fakeIntel{}); got == nil || len(got) != 0 {
		t.Fatal("device with apps and no CVEs is reporting")
	}
}

func TestVulnRisk(t *testing.T) {
	f := func(x float64) *float64 { return &x }
	cases := []struct {
		risk int
		want string
	}{
		{core.VulnRisk(core.SeverityCritical, f(9.8), nil, false, ""), core.PriorityThisWeek},
		{core.VulnRisk(core.SeverityCritical, f(9.8), f(0.5), false, ""), core.PriorityFixNow},
		{core.VulnRisk(core.SeverityMedium, f(5.5), nil, true, ""), core.PriorityFixNow},
		{core.VulnRisk(core.SeverityMedium, f(5.5), nil, false, ""), core.PriorityThisMonth},
		{core.VulnRisk(core.SeverityLow, nil, nil, false, ""), core.PriorityWatch},
	}
	for i, c := range cases {
		if got := core.VulnPriority(c.risk); got != c.want {
			t.Errorf("case %d: risk %d -> %s, want %s", i, c.risk, got, c.want)
		}
	}
}

func TestRecommend(t *testing.T) {
	var devs []core.FleetDevice
	for i, v := range []string{"125.0", "135.0", "138.0", "141.0"} {
		d := core.FleetDevice{ID: string(rune('a' + i)), Platform: "macos", AppsSource: core.SourceJamf, OS: core.SourceOS{Version: "15.3"},
			Apps: []core.SourceApp{{Name: "Google Chrome", Version: v}}}
		d.Vulnerabilities = mergeVulnerabilities(&d, nil, fakeIntel{})
		devs = append(devs, d)
	}
	// One Mac with a macOS CVE (feed source "apple"), actively exploited.
	devs[0].Vulnerabilities = append(devs[0].Vulnerabilities, core.Vulnerability{CVE: "CVE-OS-9", Source: "apple", Sources: []string{"apple"},
		Severity: core.SeverityCritical, KEV: true, Exploit: "Actively used", FixedIn: "15.3.2"})
	recs := recommend(devs)
	if len(recs) != 2 {
		t.Fatalf("%+v", recs)
	}
	os, app := recs[0], recs[1] // the actively exploited fix comes first
	if os.Kind != "os" || os.Product != "macOS 15" || os.Priority != core.PriorityFixNow || os.Exploited != 1 || os.Title != "Update macOS 15 to 15.3.2 on 1 Mac" {
		t.Fatalf("os rec %+v", os)
	}
	if app.Priority != core.PriorityThisWeek || app.WorstDevices[0].Hostname != "a" || app.WorstDevices[0].Version != "125.0" || app.WorstDevices[0].CVEs != 2 {
		t.Fatalf("worst devices %+v", app)
	}
	if app.Kind != "app" || app.Devices != 3 || app.CVEs != 2 || app.Target != "139.0.1" || app.Title != "Update Google Chrome to 139.0.1 on 3 Macs" ||
		app.PlanApp != `e/ Software f/ Name = "Google Chrome"` || app.TopCVEs[0] != "CVE-APP-1" || app.MaxEPSS == nil || app.ID != "app-macos-google-chrome" ||
		!strings.Contains(app.Why, "2 vulnerabilities") || !strings.Contains(app.Why, "60% chance") {
		t.Fatalf("app rec %+v", app)
	}
	agg := aggregateVulnerabilities(devs)
	if agg.List[0].Risk < agg.List[len(agg.List)-1].Risk || agg.List[0].Priority == "" {
		t.Fatalf("aggregate not risk-ordered: %+v", agg.List)
	}
}

// CrowdStrike's "Chrome 120.0" and NVD's "Google Chrome" are one fix; very
// old installs are flagged.
func TestRecommendMergesVendorNames(t *testing.T) {
	d1 := core.FleetDevice{ID: "x", Hostname: "mac-x", Platform: "macos", Vulnerabilities: []core.Vulnerability{
		{CVE: "CVE-CS-1", Source: "crowdstrike", Severity: core.SeverityHigh, Product: "Chrome 120.0.6099.71", KEV: true}}}
	d2 := core.FleetDevice{ID: "y", Hostname: "mac-y", Platform: "macos", Vulnerabilities: []core.Vulnerability{
		{CVE: "CVE-NVD-1", Source: "nvd", Sources: []string{"nvd"}, Severity: core.SeverityHigh, App: "Google Chrome", Product: "Google Chrome 138.0", FixedIn: "139.0"}}}
	recs := recommend([]core.FleetDevice{d1, d2})
	if len(recs) != 1 || recs[0].Product != "Google Chrome" || recs[0].Devices != 2 || recs[0].Priority != core.PriorityFixNow {
		t.Fatalf("%+v", recs)
	}
	if recs[0].Outdated != 1 || !recs[0].WorstDevices[0].Outdated && !recs[0].WorstDevices[1].Outdated {
		t.Fatalf("Chrome 120 is 3+ majors behind 139: %+v", recs[0].WorstDevices)
	}
}
