package posture

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/feeds"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
)

func TestCompareScanners(t *testing.T) {
	cs, od := core.VulnSourceCrowdStrike, core.VulnSourceOrdinode
	v := func(cve string, sources []string, feed, app, product string) core.Vulnerability {
		return core.Vulnerability{CVE: cve, Sources: sources, Feed: feed, App: app, Product: product}
	}
	both := map[core.SourceKind]core.SourcePresence{core.SourceCrowdStrike: {}, core.SourceAgent: {}}
	devices := []core.FleetDevice{
		{ID: "a", Platform: "windows", OS: core.SourceOS{Version: "10.0.26100.7171"}, AppsSource: core.SourceAgent, Sources: both, Vulnerabilities: []core.Vulnerability{
			v("CVE-1", []string{cs, od}, "nvd", "Google Chrome", "Chrome 141"),          // both
			v("CVE-2", []string{od}, "nvd", "Google Chrome", "Google Chrome 141.0"),     // Ordinode only
			v("CVE-3", []string{cs}, "", "", "Chrome 141"),                              // CrowdStrike only, Chrome is scanned
			v("CVE-4", []string{cs}, "", "", "Contoso Widget 2.1"),                      // CrowdStrike only, not covered
			v("CVE-5", []string{cs, od}, "microsoft", "", "Windows 11 10.0.26100.7171"), // OS, both
			v("CVE-6", []string{cs}, "", "", "Java 8 Update 471"),                       // Java: identified, not scanned
		}},
		// No CrowdStrike sensor: not compared.
		{ID: "b", Platform: "macos", AppsSource: core.SourceAgent, Sources: map[core.SourceKind]core.SourcePresence{core.SourceAgent: {}},
			Vulnerabilities: []core.Vulnerability{v("CVE-7", []string{od}, "apple", "", "macOS 15.1")}},
		// CrowdStrike without an app inventory: not compared.
		{ID: "c", Platform: "macos", Sources: map[core.SourceKind]core.SourcePresence{core.SourceCrowdStrike: {}},
			Vulnerabilities: []core.Vulnerability{v("CVE-8", []string{cs}, "", "", "Chrome 141")}},
	}
	c := compareScanners(devices)
	if c == nil || c.Devices != 1 || c.Both != 2 || c.OrdinodeOnly != 1 || c.CrowdStrikeOnly != 1 || c.NotCovered != 2 {
		t.Fatalf("%+v", c)
	}
	if len(c.Products) != 2 || c.Products[0].Product != "Google Chrome" || c.Products[0].Both != 1 || c.Products[0].OrdinodeOnly != 1 || c.Products[0].CrowdStrikeOnly != 1 ||
		c.Products[1].Product != "Windows build 26100" {
		t.Fatalf("products %+v", c.Products)
	}
	if compareScanners(devices[1:2]) != nil {
		t.Fatal("no CrowdStrike data: no comparison")
	}
}

// Issue #13 end to end: Ordinode's scanner (intel loaded from stored NVD
// state, feeds from stored SOFA/KEV state) finds app and OS CVEs on a
// device with an agent app inventory; the CVE CrowdStrike also reports is
// one finding with both sources; Vulnerabilities and Fix first show the
// "ordinode" source.
func TestOrdinodeScannerReport(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	putFeedState(t, ctx, st, core.FeedNVD, map[string]any{"products": map[string]any{
		"chrome": map[string]any{
			"CVE-2026-1001": map[string]any{"id": "CVE-2026-1001", "s": 8.8, "v": "high", "d": "Use after free in V8.", "r": []map[string]any{{"ee": "142.0.7444.162"}}},
			"CVE-2026-1002": map[string]any{"id": "CVE-2026-1002", "s": 6.5, "v": "medium", "r": []map[string]any{{"ee": "142.0.7444.162", "p": []string{"windows"}}}},
			"CVE-2026-1003": map[string]any{"id": "CVE-2026-1003", "s": 9.8, "v": "critical", "r": []map[string]any{{"ee": "141.0"}}},
		}}, "synced": map[string]time.Time{}})
	putFeedState(t, ctx, st, core.FeedEPSS, map[string]any{"date": "2026-11-19", "scores": map[string][2]float64{"CVE-2026-1001": {0.42, 0.99}}})
	putFeedState(t, ctx, st, core.FeedApple, feeds.SOFAData{15: {Name: "macOS Sequoia 15", Latest: "15.7.3", Releases: []feeds.SOFARelease{
		{Version: "15.7.3", Name: "macOS Sequoia 15.7.3", CVEs: []string{"CVE-2026-2001", "CVE-2026-2002"}, Exploited: []string{"CVE-2026-2002"}}}}})
	putFeedState(t, ctx, st, core.FeedMicrosoft, map[string]any{})
	putFeedState(t, ctx, st, core.FeedKEV, []core.KEVEntry{{CVE: "CVE-2026-1001"}})
	clock := core.NewFixedClock(now)
	f, err := feeds.New(feeds.Config{Enabled: true, Store: st, Clock: clock})
	if err != nil || f.Load(ctx) != nil {
		t.Fatal(err)
	}
	in := intel.New(intel.Config{Enabled: true, Store: st, Clock: clock})
	if err := in.Load(ctx); err != nil {
		t.Fatal(err)
	}
	chrome := []core.SourceApp{{Name: "Google Chrome", Version: "142.0.7444.60", BundleID: "com.google.Chrome"}}
	jamf := mac("MACSCAN001", "15.7.2", chrome, nil)
	cs := mac("MACSCAN001", "15.7.2", nil, func(r *core.SourceRecord) {
		r.Source, r.SourceID, r.AppsCollected, r.Apps = core.SourceCrowdStrike, "cs1", false, nil
		r.VulnerabilitiesCollected = true
		r.Vulnerabilities = []core.Vulnerability{
			{CVE: "CVE-2026-1001", Source: core.VulnSourceCrowdStrike, Severity: core.SeverityHigh, Product: "Chrome 142.0.7444.60", ExPRT: "HIGH"},
			{CVE: "CVE-2025-9999", Source: core.VulnSourceCrowdStrike, Severity: core.SeverityMedium, Product: "Contoso Widget 1.0"}}
	})
	svc, err := NewService(Config{Store: st, Sources: &fakeSources{records: []core.SourceRecord{jamf, cs}}, Feeds: f, Intel: in, Clock: clock, Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := svc.Vulnerabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]core.CVESummary{}
	for _, c := range rep.Summary.List {
		got[c.CVE] = c
	}
	if len(got) != 4 {
		t.Fatalf("CVEs %+v", rep.Summary.List)
	}
	if c := got["CVE-2026-1001"]; strings.Join(c.Sources, ",") != "crowdstrike,ordinode" || strings.Join(c.Feeds, ",") != "nvd" || !c.KEV || c.EPSS == nil || c.FixedIn != "142.0.7444.162" || c.Devices != 1 {
		t.Fatalf("shared CVE: %+v", c)
	}
	if _, ok := got["CVE-2026-1002"]; ok {
		t.Fatal("a Windows-only CVE on a Mac")
	}
	if _, ok := got["CVE-2026-1003"]; ok {
		t.Fatal("fixed before the installed version")
	}
	if c := got["CVE-2026-2002"]; strings.Join(c.Sources, ",") != "ordinode" || strings.Join(c.Feeds, ",") != "apple" || c.Severity != core.SeverityCritical {
		t.Fatalf("macOS CVE: %+v", c)
	}
	var app, osRec *core.Recommendation
	for i := range rep.Recommendations {
		switch r := &rep.Recommendations[i]; r.Product {
		case "Google Chrome":
			app = r
		case "macOS 15":
			osRec = r
		}
	}
	if app == nil || app.Target != "142.0.7444.162" || strings.Join(app.Sources, ",") != "crowdstrike,ordinode" || osRec == nil || strings.Join(osRec.Feeds, ",") != "apple" {
		t.Fatalf("fix first: %+v", rep.Recommendations)
	}
	if c := rep.Comparison; c == nil || c.Devices != 1 || c.Both != 1 || c.OrdinodeOnly != 2 || c.CrowdStrikeOnly != 0 || c.NotCovered != 1 {
		t.Fatalf("comparison %+v", rep.Comparison)
	}
}
