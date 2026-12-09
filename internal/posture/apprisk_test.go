package posture

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func fp(f float64) *float64 { return &f }

// appRiskFleet: four Windows PCs and two Macs (fictitious names).
//
//	Example Browser (windows): w1 131.0.1 + CVE-2026-0001 (9.8, KEV, NVD
//	  fixed 131.0.9), w2 131.0.5 (no CVE), w3 131.0.1 + CVE-2026-0001 and
//	  CVE-2026-0002 (5.0) -> vulnerable, critical, top CVE-2026-0001.
//	Example Editor (windows): w1 2.0, w2 2.1 -> outdated (fleet newest 2.1).
//	Example Zip (windows): w1..w4 9.0 -> compliant.
//	Example Driver (windows): w4 without version -> unknown.
//	Falcon-only product "Example Viewer" (windows) on w4 -> vulnerable
//	  row of its own, version 3.2 from the product name.
//	Example Notes (macos): m1 5.0, m2 5.0 -> compliant; Mac system apps
//	  (Calculator, com.apple.*) are skipped, Safari is kept.
//	=cmd|' /C calc'!A0 (macos) on m1 -> CSV injection probe.
func appRiskFleet() *core.PostureSnapshot {
	src := func(kinds ...core.SourceKind) map[core.SourceKind]core.SourcePresence {
		m := map[core.SourceKind]core.SourcePresence{}
		for _, k := range kinds {
			m[k] = core.SourcePresence{ID: string(k)}
		}
		return m
	}
	browser := func(v string) core.SourceApp {
		return core.SourceApp{Name: "Example Browser", Version: v, Publisher: "Example Corp"}
	}
	cve1 := core.Vulnerability{CVE: "CVE-2026-0001", Source: "ordinode", Sources: []string{"ordinode"}, Feed: "nvd", Severity: "critical",
		Score: fp(9.8), KEV: true, App: "Example Browser", AppName: "Example Browser", FixedIn: "131.0.9"}
	cve2 := core.Vulnerability{CVE: "CVE-2026-0002", Source: "ordinode", Sources: []string{"ordinode"}, Feed: "nvd", Severity: "medium",
		Score: fp(5.0), App: "Example Browser", AppName: "Example Browser"}
	osCVE := core.Vulnerability{CVE: "CVE-2026-0900", Source: "ordinode", Feed: "microsoft", Severity: "high", Score: fp(8.8)}
	return &core.PostureSnapshot{GeneratedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		Apps: []core.AppSummary{{Name: "Example Zip", Platform: "windows", TargetVersion: "9.0", TargetSource: "approved_baseline"}},
		Devices: []core.FleetDevice{
			{ID: "w1", Hostname: "PC-0001", Platform: "windows", AppsSource: core.SourceAgent, Sources: src(core.SourceAgent, core.SourceIntune),
				User:            core.SourceUser{Name: "User One"},
				Apps:            []core.SourceApp{browser("131.0.1"), {Name: "Example Editor", Version: "2.0"}, {Name: "Example Zip", Version: "9.0"}},
				Vulnerabilities: []core.Vulnerability{cve1, osCVE}},
			{ID: "w2", Hostname: "PC-0002", Platform: "windows", AppsSource: core.SourceIntune, Sources: src(core.SourceIntune),
				Apps: []core.SourceApp{browser("131.0.5"), {Name: "Example Editor", Version: "2.1"}, {Name: "Example Zip", Version: "9.0"}}},
			{ID: "w3", Hostname: "PC-0003", Platform: "windows", AppsSource: core.SourceAgent, Sources: src(core.SourceAgent),
				Apps:            []core.SourceApp{browser("131.0.1"), {Name: "Example Zip", Version: "9.0"}},
				Vulnerabilities: []core.Vulnerability{cve1, cve2}},
			{ID: "w4", Hostname: "PC-0004", Platform: "windows", AppsSource: core.SourceCrowdStrike, Sources: src(core.SourceCrowdStrike),
				Apps: []core.SourceApp{{Name: "Example Zip", Version: "9.0"}, {Name: "Example Driver"}},
				Vulnerabilities: []core.Vulnerability{{CVE: "CVE-2026-0003", Source: "crowdstrike", Severity: "high", Score: fp(7.5),
					Product: "Example Viewer 3.2", FixedIn: "3.4"}}},
			{ID: "w5", Hostname: "PC-0005", Platform: "windows"}, // no app inventory
			{ID: "m1", Hostname: "MAC-0001", Platform: "macos", AppsSource: core.SourceJamf, Sources: src(core.SourceJamf),
				Apps: []core.SourceApp{{Name: "Example Notes", Version: "5.0"}, {Name: "Calculator", Version: "11.0", BundleID: "com.apple.calculator"},
					{Name: "Safari", Version: "26.1", BundleID: "com.apple.Safari"}, {Name: "=cmd|' /C calc'!A0", Version: "-1+1", Publisher: "@evil"}}},
			{ID: "m2", Hostname: "MAC-0002", Platform: "macos", AppsSource: core.SourceAgent, Sources: src(core.SourceAgent),
				Apps: []core.SourceApp{{Name: "Example Notes", Version: "5.0"}, {Name: "Safari", Version: "26.2", BundleID: "com.apple.Safari"}}},
			{ID: "l1", Hostname: "LNX-0001", Platform: "linux", Apps: []core.SourceApp{{Name: "Example Browser", Version: "1"}}},
		}}
}

func itemByName(t *testing.T, items []AppRiskItem, name string) AppRiskItem {
	t.Helper()
	for _, it := range items {
		if it.Name == name {
			return it
		}
	}
	t.Fatalf("no item %q in %+v", name, items)
	return AppRiskItem{}
}

func TestAppRiskAggregation(t *testing.T) {
	snap := appRiskFleet()
	res, err := AppRisk(snap, AppRiskQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if res.Devices != 7 || res.CoveragePct != 85.7 || !res.GeneratedAt.Equal(snap.GeneratedAt) {
		t.Fatalf("devices %d coverage %v", res.Devices, res.CoveragePct)
	}
	if strings.Join(res.Sources, ",") != "agent,jamf,intune,crowdstrike" {
		t.Fatalf("sources %v", res.Sources)
	}
	b := itemByName(t, res.Items, "Example Browser")
	if b.Status != AppStatusVulnerable || b.Hint != "Patch urgently" || b.Severity != "critical" || !b.KEV || b.CVEs != 2 ||
		b.TopCVE != "CVE-2026-0001" || b.TopCVSS == nil || *b.TopCVSS != 9.8 || b.TopCVEDevices != 2 ||
		b.Devices != 3 || b.DevicesVulnerable != 2 || b.DevicesOutdated != 3 || b.Publisher != "Example Corp" ||
		b.LatestVersion != "131.0.9" || b.LatestSource != "nvd" || strings.Join(b.InstalledVersions, ",") != "131.0.5,131.0.1" ||
		b.Manageable != "agent" || b.AutoUpdate != "unknown" || b.Patchable || b.Risk < 90 {
		t.Fatalf("browser %+v", b)
	}
	if !strings.HasPrefix(b.ID, "app:windows:example-browser.") || b.ID != AppRiskID("windows", "Example Browser") {
		t.Fatalf("id %q", b.ID)
	}
	e := itemByName(t, res.Items, "Example Editor")
	if e.Status != AppStatusOutdated || e.Hint != "Patch available" || e.LatestVersion != "2.1" || e.LatestSource != "fleet" ||
		e.DevicesOutdated != 1 || e.Severity != "none" || e.TopCVSS != nil || e.Risk != 15 {
		t.Fatalf("editor %+v", e)
	}
	z := itemByName(t, res.Items, "Example Zip")
	if z.Status != AppStatusCompliant || z.Hint != "Up to date" || z.LatestSource != "catalog" || z.Devices != 4 || z.Risk != 0 {
		t.Fatalf("zip %+v", z)
	}
	d := itemByName(t, res.Items, "Example Driver")
	if d.Status != AppStatusUnknown || d.Hint != "No version data" || len(d.InstalledVersions) != 0 {
		t.Fatalf("driver %+v", d)
	}
	v := itemByName(t, res.Items, "Example Viewer")
	if v.Status != AppStatusVulnerable || v.Hint != "Patch available" || strings.Join(v.InstalledVersions, ",") != "3.2" ||
		v.LatestVersion != "3.4" || v.LatestSource != "vendor" || v.Severity != "high" {
		t.Fatalf("viewer %+v", v)
	}
	for _, it := range res.Items {
		if it.Name == "Calculator" || it.Platform == "linux" {
			t.Fatalf("unexpected %+v", it)
		}
	}
	if s := itemByName(t, res.Items, "Safari"); s.Status != AppStatusOutdated || s.LatestVersion != "26.2" {
		t.Fatalf("safari %+v", s)
	}
	// Risk order: vulnerable (KEV first), then outdated, then the rest.
	if res.Items[0].Name != "Example Browser" || res.Items[1].Name != "Example Viewer" {
		t.Fatalf("order %s, %s", res.Items[0].Name, res.Items[1].Name)
	}
	for i := 1; i < len(res.Items); i++ {
		if res.Items[i].Risk > res.Items[i-1].Risk {
			t.Fatalf("not risk-sorted at %d", i)
		}
	}

	s := res.Summary
	// 8 apps: browser, viewer (vulnerable); editor, safari (outdated);
	// zip, notes, =cmd (compliant); driver (unknown).
	if s.TotalApps != 8 || s.Compliance != (AppCompliance{Compliant: 3, NotCompliant: 2, Vulnerable: 2, Unknown: 1}) ||
		s.Outdated != 2 || s.Vulnerable != 2 || s.KEVApps != 1 {
		t.Fatalf("summary %+v", s)
	}
	// w1 (browser, editor), w3 (browser), w2 (browser behind 131.0.9),
	// w4 (viewer), m1 (Safari behind) -> 5.
	if s.DevicesAffected != 5 {
		t.Fatalf("devices affected %d", s.DevicesAffected)
	}
	if s.Severity != (SeverityCounts{Critical: 1, High: 1}) || s.CVESeverity != (SeverityCounts{Critical: 1, High: 1, Medium: 1}) {
		t.Fatalf("severity %+v / %+v", s.Severity, s.CVESeverity)
	}
	if len(s.CVSS) != 4 || s.CVSS[0] != (CVSSBucket{"9.0-10.0", 1}) || s.CVSS[1] != (CVSSBucket{"7.0-8.9", 1}) || s.CVSS[2].Count != 0 ||
		s.CVECVSS[2] != (CVSSBucket{"4.0-6.9", 1}) || s.CVSS[3].Range != "0.1-3.9" {
		t.Fatalf("cvss %+v / %+v", s.CVSS, s.CVECVSS)
	}
	if res.Total != 8 || res.Limit != 100 || len(res.Items) != 8 {
		t.Fatalf("page %d %d %d", res.Total, res.Limit, len(res.Items))
	}

	// Platform scope changes the summary and the device count.
	mac, err := AppRisk(snap, AppRiskQuery{Platform: "macos"})
	if err != nil {
		t.Fatal(err)
	}
	if mac.Devices != 2 || mac.CoveragePct != 100 || mac.Summary.TotalApps != 3 || mac.Total != 3 || mac.Summary.Vulnerable != 0 ||
		strings.Join(mac.Sources, ",") != "agent,jamf" {
		t.Fatalf("macos %+v", mac)
	}
}

func TestAppRiskFilters(t *testing.T) {
	snap := appRiskFleet()
	names := func(q AppRiskQuery) string {
		t.Helper()
		res, err := AppRisk(snap, q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, it := range res.Items {
			out = append(out, it.Name)
		}
		// Filters never change the donuts.
		if res.Summary.TotalApps != 8 && q.Platform == "" {
			t.Fatalf("summary changed: %+v", res.Summary)
		}
		return strings.Join(out, "|")
	}
	for _, tc := range []struct {
		q    AppRiskQuery
		want string
	}{
		{AppRiskQuery{Q: "cve-2026-0002"}, "Example Browser"},
		{AppRiskQuery{Q: "CVE-2026-000"}, "Example Browser|Example Viewer"},
		{AppRiskQuery{Q: "example corp"}, "Example Browser"},
		{AppRiskQuery{Q: "  EDITOR "}, "Example Editor"},
		{AppRiskQuery{Status: []string{"outdated,unknown"}}, "Example Editor|Safari|Example Driver"},
		{AppRiskQuery{Status: []string{"vulnerable"}, Severity: []string{"high"}}, "Example Viewer"},
		{AppRiskQuery{Severity: []string{"critical", "high"}}, "Example Browser|Example Viewer"},
		{AppRiskQuery{Manageable: []string{"jamf"}}, "=cmd|' /C calc'!A0"},
		{AppRiskQuery{Manageable: []string{"none"}}, "Example Viewer|Example Driver"},
		{AppRiskQuery{AutoUpdate: []string{"on"}}, ""},
		{AppRiskQuery{Platform: "windows", Status: []string{"compliant"}}, "Example Zip"},
		{AppRiskQuery{Sort: "name", Platform: "macos"}, "=cmd|' /C calc'!A0|Example Notes|Safari"},
		{AppRiskQuery{Sort: "devices", Platform: "windows", Status: []string{"compliant", "outdated"}}, "Example Zip|Example Editor"},
		{AppRiskQuery{Sort: "cvss", Status: []string{"vulnerable"}}, "Example Browser|Example Viewer"},
		{AppRiskQuery{Sort: "cves", Status: []string{"vulnerable"}}, "Example Browser|Example Viewer"},
		{AppRiskQuery{Offset: 1, Limit: 1}, "Example Viewer"},
		{AppRiskQuery{Offset: 100}, ""},
	} {
		if got := names(tc.q); got != tc.want {
			t.Errorf("%+v: got %q want %q", tc.q, got, tc.want)
		}
	}
	for _, bad := range []AppRiskQuery{{Platform: "linux"}, {Status: []string{"broken"}}, {Severity: []string{"severe"}},
		{AutoUpdate: []string{"yes"}}, {Manageable: []string{"sccm"}}, {Sort: "random"}, {Q: strings.Repeat("x", 201)}} {
		if _, err := AppRisk(snap, bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if res, _ := AppRisk(snap, AppRiskQuery{Limit: 100000}); res.Limit != 500 {
		t.Fatalf("limit %d", res.Limit)
	}
	if res, _ := AppRisk(snap, AppRiskQuery{}); res.Limit != 50 {
		t.Fatalf("default limit %d", res.Limit)
	}
}

func TestAppRiskDevices(t *testing.T) {
	snap := appRiskFleet()
	res, err := AppRiskDevices(snap, AppRiskID("windows", "Example Browser"), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 3 || res.Limit != 50 || res.App.Name != "Example Browser" {
		t.Fatalf("%+v", res)
	}
	got := []string{}
	for _, d := range res.Items {
		got = append(got, d.ID+":"+d.Status+":"+d.InstalledVersion+":"+string(d.Source)+":"+d.TopCVE)
	}
	want := "w3:vulnerable:131.0.1:agent:CVE-2026-0001 w1:vulnerable:131.0.1:agent:CVE-2026-0001 w2:outdated:131.0.5:intune:"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
	if res.Items[1].User != "User One" || res.Items[1].Name != "PC-0001" || res.Items[0].CVEs != 2 {
		t.Fatalf("%+v", res.Items[1])
	}
	page, _ := AppRiskDevices(snap, AppRiskID("windows", "Example Browser"), 2, 1)
	if len(page.Items) != 1 || page.Items[0].ID != "w2" {
		t.Fatalf("page %+v", page.Items)
	}
	if _, err := AppRiskDevices(snap, "app:windows:nope.00000000", 0, 10); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	if res, _ := AppRiskDevices(snap, AppRiskID("windows", "Example Driver"), 0, 10); res.Items[0].Status != AppStatusUnknown {
		t.Fatalf("driver %+v", res.Items)
	}
}

func TestAppRiskCSVNeutralizesFormulas(t *testing.T) {
	snap := appRiskFleet()
	var buf bytes.Buffer
	if err := WriteAppRiskCSV(snap, AppRiskQuery{Platform: "macos", Offset: 5, Limit: 1}, &buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || rows[0][0] != "App" || rows[0][8] != "Top CVE" { // offset/limit ignored
		t.Fatalf("rows %v", rows)
	}
	found := false
	for _, r := range rows[1:] {
		for _, c := range r {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				t.Fatalf("formula cell %q in %v", c, r)
			}
		}
		if r[0] == "'=cmd|' /C calc'!A0" {
			found = true
			if r[1] != "'@evil" || r[5] != "'-1+1" {
				t.Fatalf("row %v", r)
			}
		}
	}
	if !found {
		t.Fatalf("probe row missing: %v", rows)
	}
	buf.Reset()
	if err := WriteAppRiskCSV(snap, AppRiskQuery{Status: []string{"vulnerable"}}, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Example Browser,Example Corp,windows,vulnerable,Patch urgently,131.0.5; 131.0.1,131.0.9,nvd,CVE-2026-0001,9.8,critical,2,yes,3,2,3,unknown,agent,no,") {
		t.Fatalf("csv %q", buf.String())
	}
	if err := WriteAppRiskCSV(snap, AppRiskQuery{Status: []string{"x"}}, &buf); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad filter: %v", err)
	}
}

// The index is built once per snapshot, also under concurrent readers.
func TestAppRiskIndexCachedPerSnapshot(t *testing.T) {
	a, b := appRiskFleet(), appRiskFleet()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := a
			if i%2 == 1 {
				s = b
			}
			if _, err := AppRisk(s, AppRiskQuery{Q: "example"}); err != nil {
				t.Error(err)
			}
			if _, err := AppRiskSummaryOf(s, "windows"); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if appRiskFor(a) != appRiskFor(a) {
		t.Fatal("index rebuilt for the same snapshot")
	}
	sum, err := AppRiskSummaryOf(a, "")
	if err != nil || sum.Summary.TotalApps != 8 || len(sum.Items) != 0 || sum.Total != 8 {
		t.Fatalf("%+v %v", sum, err)
	}
	if _, err := AppRiskSummaryOf(a, "ios"); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	// Empty snapshot: zero counts, four CVSS buckets, no NaN.
	empty, err := AppRisk(&core.PostureSnapshot{}, AppRiskQuery{})
	if err != nil || empty.Total != 0 || len(empty.Summary.CVSS) != 4 || empty.CoveragePct != 0 || empty.Items == nil || empty.Sources == nil {
		t.Fatalf("%+v %v", empty, err)
	}
}

// TestAppRiskLiveSizedFleet times the index on the issue #12 fleet
// (~1,600 devices with live-size feeds): the first request after a build
// pays for the index, later ones only filter.
func TestAppRiskLiveSizedFleet(t *testing.T) {
	if testing.Short() {
		t.Skip("large fleet")
	}
	svc := benchService(t, 20)
	snap, err := svc.Snapshot(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := AppRisk(snap, AppRiskQuery{})
	if err != nil {
		t.Fatal(err)
	}
	first := time.Since(start)
	start = time.Now()
	if _, err := AppRisk(snap, AppRiskQuery{Q: "cve-2", Status: []string{"vulnerable"}, Sort: "name"}); err != nil {
		t.Fatal(err)
	}
	again := time.Since(start)
	var buf bytes.Buffer
	start = time.Now()
	if err := WriteAppRiskCSV(snap, AppRiskQuery{}, &buf); err != nil {
		t.Fatal(err)
	}
	csvTook := time.Since(start)
	t.Logf("%d devices, %d apps (%d vulnerable, %d outdated): index %v, filtered request %v, CSV %v (%d KB)",
		res.Devices, res.Summary.TotalApps, res.Summary.Vulnerable, res.Summary.Outdated, first, again, csvTook, buf.Len()/1024)
	if res.Summary.Vulnerable == 0 || res.Summary.TotalApps == 0 {
		t.Fatalf("summary %+v", res.Summary)
	}
	if first > 5*time.Second || again > time.Second {
		t.Fatalf("too slow: %v / %v", first, again)
	}
}

// bigInventory is a synthetic fleet with large, varied inventories:
// devices x apps installs over distinct app names (versions spread so many
// apps are outdated) and a CVE on every 10th app.
func bigInventory(devices, apps, distinct int) *core.PostureSnapshot {
	snap := &core.PostureSnapshot{GeneratedAt: time.Now()}
	for i := 0; i < devices; i++ {
		d := core.FleetDevice{ID: fmt.Sprintf("d%d", i), Hostname: fmt.Sprintf("PC-%04d", i), Platform: "windows", AppsSource: core.SourceAgent,
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceAgent: {ID: "a"}}}
		if i%3 == 0 {
			d.Platform = "macos"
		}
		for j := 0; j < apps; j++ {
			n := (i*7 + j*13) % distinct
			name := fmt.Sprintf("Vendor%d Tool%c%c", n, 'a'+n%26, 'a'+(n/26)%26)
			d.Apps = append(d.Apps, core.SourceApp{Name: name, Version: fmt.Sprintf("%d.%d", 1+n%5, i%4), Publisher: fmt.Sprintf("Vendor%d", n)})
			if n%10 == 0 {
				d.Vulnerabilities = append(d.Vulnerabilities, core.Vulnerability{CVE: fmt.Sprintf("CVE-2026-%05d", n), Source: "ordinode",
					Feed: "nvd", Severity: "high", Score: fp(7.5), App: name, AppName: name, FixedIn: fmt.Sprintf("%d.9", 1+n%5)})
			}
		}
		snap.Devices = append(snap.Devices, d)
	}
	return snap
}

func TestAppRiskBigInventory(t *testing.T) {
	if testing.Short() {
		t.Skip("large fleet")
	}
	snap := bigInventory(1500, 300, 6000)
	start := time.Now()
	res, err := AppRisk(snap, AppRiskQuery{})
	if err != nil {
		t.Fatal(err)
	}
	first := time.Since(start)
	start = time.Now()
	if _, err := AppRisk(snap, AppRiskQuery{Q: "tool", Status: []string{"outdated", "vulnerable"}, Sort: "name", Offset: 500}); err != nil {
		t.Fatal(err)
	}
	again := time.Since(start)
	var buf bytes.Buffer
	start = time.Now()
	if err := WriteAppRiskCSV(snap, AppRiskQuery{}, &buf); err != nil {
		t.Fatal(err)
	}
	csvTook := time.Since(start)
	start = time.Now()
	if _, err := AppRiskDevices(snap, res.Items[0].ID, 0, 50); err != nil {
		t.Fatal(err)
	}
	devs := time.Since(start)
	t.Logf("%d devices x 300 apps, %d app rows (%d vulnerable, %d outdated): index %v, filtered request %v, CSV %v (%d KB), devices %v",
		res.Devices, res.Summary.TotalApps, res.Summary.Vulnerable, res.Summary.Outdated, first, again, csvTook, buf.Len()/1024, devs)
	if first > 10*time.Second || again > time.Second {
		t.Fatalf("too slow: %v / %v", first, again)
	}
}

func BenchmarkAppRiskIndex(b *testing.B) {
	svc := benchService(b, 20)
	snap, err := svc.Snapshot(context.Background(), true)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buildAppRisk(snap)
	}
}

func BenchmarkAppRiskBigInventory(b *testing.B) {
	snap := bigInventory(1500, 300, 6000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buildAppRisk(snap)
	}
}

// A reader still holding the previous snapshot (it read it just before a
// rebuild published the next one) must not evict the newer index.
func TestAppRiskCacheKeepsNewest(t *testing.T) {
	now := time.Now()
	older := &core.PostureSnapshot{GeneratedAt: now.Add(-time.Minute)}
	newer := &core.PostureSnapshot{GeneratedAt: now}
	n := appRiskFor(newer)
	if o := appRiskFor(older); o == n || o.snap != older {
		t.Fatal("older snapshot served the newer index")
	}
	if appRiskFor(newer) != n {
		t.Fatal("older snapshot evicted the newer index")
	}
}
