package posture

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/posturetest"
)

// externalSample is the sample fleet's Intune, Jamf and CrowdStrike records
// (what the fake SourceService may return).
func externalSample() []core.SourceRecord {
	var out []core.SourceRecord
	for _, r := range posturetest.SampleFleet(now) {
		if r.Source.External() {
			out = append(out, r)
		}
	}
	return out
}

func TestSummaryMatchesOverview(t *testing.T) {
	e := newEnv(t, externalSample()...)
	e.sources.statuses = []core.SourceStatus{{Source: core.SourceIntune, Label: "Microsoft Intune", Configured: true, State: "ok"}}
	o, err := e.svc.Overview(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.Summary(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Devices) < 50 || len(o.TopRisks) <= summaryTopRisks {
		t.Fatalf("fixture too small: %d devices, %d risks", len(o.Devices), len(o.TopRisks))
	}
	if !reflect.DeepEqual(v.Summary, o.Summary) || !reflect.DeepEqual(v.Coverage, o.Coverage) || !reflect.DeepEqual(v.Baselines, o.Baselines) ||
		!reflect.DeepEqual(v.OS, o.OS) || !reflect.DeepEqual(v.TopRisks, o.TopRisks[:summaryTopRisks]) || !reflect.DeepEqual(v.Trend, o.Trend) ||
		!reflect.DeepEqual(v.Sources, o.Sources) || v.Settings != o.Settings || v.Syncing != o.Syncing || !v.GeneratedAt.Equal(o.GeneratedAt) {
		t.Fatalf("summary differs from overview:\n%+v\n%+v", v, o)
	}
	// The counts the Posture page used to derive from the device list.
	var unenc, noncompliant, unsupported int
	osStatus := map[string]map[string]int{"macos": {}, "windows": {}}
	for _, d := range o.Devices {
		if d.Encrypted != nil && !*d.Encrypted {
			unenc++
		}
		if d.Compliance == "noncompliant" || d.Compliance == "conflict" || d.Compliance == "error" {
			noncompliant++
		}
		if d.OSStatus == "unsupported" {
			unsupported++
		}
		osStatus[d.Platform][d.OSStatus]++
	}
	if v.Unencrypted != unenc || v.NonCompliant != noncompliant || v.OSUnsupported != unsupported || !reflect.DeepEqual(v.OSStatus, osStatus) {
		t.Fatalf("counts %d/%d/%d %v, want %d/%d/%d %v", v.Unencrypted, v.NonCompliant, v.OSUnsupported, v.OSStatus, unenc, noncompliant, unsupported, osStatus)
	}
	if unenc == 0 || noncompliant == 0 {
		t.Fatal("fixture exercises the counts")
	}
	// Outdated apps and app names, as the page built them from overview.apps.
	var behind []core.AppBehindRow
	var names []string
	seen := map[string]bool{}
	sum := 0
	for _, a := range o.Apps {
		sum += a.Behind
		if !seen[a.Name] {
			seen[a.Name] = true
			names = append(names, a.Name)
		}
		if a.Behind > 0 {
			behind = append(behind, core.AppBehindRow{Name: a.Name, Platform: a.Platform, Installs: a.Installs, Behind: a.Behind,
				TargetVersion: a.TargetVersion, TargetSource: a.TargetSource, Watchlisted: a.Watchlisted, Severity: a.Severity})
		}
	}
	sort.Strings(names)
	if len(behind) == 0 || !reflect.DeepEqual(v.AppsBehind, behind) || !reflect.DeepEqual(v.AppNames, names) || v.BehindInstalls != sum {
		t.Fatalf("apps: %+v %v %d", v.AppsBehind, v.AppNames, v.BehindInstalls)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), `"devices":[`) || strings.Contains(string(b), `"versions"`) {
		t.Fatal("summary carries no device list and no version breakdown")
	}
}

func TestSummaryCache(t *testing.T) {
	seen := now.Add(-time.Hour)
	e := newEnv(t, externalSample()...)
	e.store.devices = []core.Device{{ID: "d1", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, SerialNumber: "WINMDM0001", LastSeenAt: &seen}}
	a, _ := e.svc.Summary(e.ctx)
	snap := e.svc.summaryOf
	b, _ := e.svc.Summary(e.ctx)
	if e.svc.summaryOf != snap || &a.TopRisks[0] != &b.TopRisks[0] {
		t.Fatal("the summary is built once per snapshot")
	}
	if a.Sources == nil || &a.Sources == &b.Sources {
		t.Fatal("sources are live")
	}
	// A check-in recomputes Snapshot but not the summary (until cacheTTL).
	later := seen.Add(time.Minute)
	e.store.mu.Lock()
	e.store.devices[0].LastSeenAt = &later
	e.store.mu.Unlock()
	if _, _ = e.svc.Summary(e.ctx); e.svc.summaryOf != snap {
		t.Fatal("a check-in alone does not recompute the summary")
	}
	if p, _ := e.svc.Devices(e.ctx, core.FleetDeviceFilter{}); !p.GeneratedAt.Equal(snap.GeneratedAt) || e.svc.snap != snap {
		t.Fatal("devices read the same snapshot")
	}
	// Expiry, a catalog change and Invalidate serve the cached summary
	// while one background rebuild runs, then the new one.
	e.clock.Advance(cacheTTL)
	if _, _ = e.svc.Summary(e.ctx); e.svc.summaryOf != snap {
		t.Fatal("an expired snapshot is served while it rebuilds")
	}
	waitIdle(e.svc)
	if _, _ = e.svc.Summary(e.ctx); e.svc.summaryOf == snap {
		t.Fatal("cacheTTL expires the summary")
	}
	snap = e.svc.summaryOf
	e.store.mu.Lock()
	e.store.catalog = []core.CatalogEntry{{Identity: "windows:x", ApprovedVersion: "1"}}
	e.store.mu.Unlock()
	e.svc.Summary(e.ctx)
	waitIdle(e.svc)
	if _, _ = e.svc.Summary(e.ctx); e.svc.summaryOf == snap {
		t.Fatal("a catalog change recomputes")
	}
	snap = e.svc.summaryOf
	e.svc.Invalidate()
	waitIdle(e.svc)
	if _, _ = e.svc.Summary(e.ctx); e.svc.summaryOf == snap {
		t.Fatal("Invalidate recomputes")
	}
	snap = e.svc.summaryOf
	if _, err := e.svc.SaveTrackedPatches(e.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, _ = e.svc.Summary(e.ctx); e.svc.summaryOf == snap {
		t.Fatal("a configuration save recomputes")
	}
	// A Snapshot(fresh) (Sync now) is picked up at once.
	fresh, _ := e.svc.Snapshot(e.ctx, true)
	if _, _ = e.svc.Summary(e.ctx); e.svc.summaryOf != fresh {
		t.Fatal("Sync now is picked up")
	}
	// Concurrent page loads (go test -race).
	e.svc.Invalidate()
	defer waitIdle(e.svc)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.svc.Summary(e.ctx); err != nil {
				t.Error(err)
			}
			if _, err := e.svc.Devices(e.ctx, core.FleetDeviceFilter{Search: "mac"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

// pageFilter is the Posture page's former client-side filter (fleet.js
// filtered()) over the overview's device list.
func pageFilter(devs []core.FleetDeviceSummary, f core.FleetDeviceFilter) []string {
	text := strings.ToLower(f.Search)
	out := []string{}
	for _, d := range devs {
		if f.Platform != "" && d.Platform != f.Platform || f.Risk != "" && d.RiskLevel != f.Risk {
			continue
		}
		_, agent := d.Sources[core.SourceAgent]
		if f.Source == "no-agent" && agent {
			continue
		}
		if _, ok := d.Sources[core.SourceKind(f.Source)]; f.Source != "" && f.Source != "no-agent" && !ok {
			continue
		}
		if f.Issue != "" && !slicesAny(d.Issues, func(i core.PostureIssue) bool { return i.Key == f.Issue || i.ID == f.Issue }) {
			continue
		}
		if f.App != "" && !((f.AppPlatform == "" || d.Platform == f.AppPlatform) && slicesAny(d.AppsBehindNames, func(n string) bool { return n == f.App })) {
			continue
		}
		fields := append([]string{d.Hostname, d.SerialNumber, d.User.Name, d.User.Email, d.Model, d.OS.Version}, d.AppsBehindNames...)
		for _, i := range d.Issues {
			fields = append(fields, i.Title)
		}
		if text != "" && !slicesAny(fields, func(v string) bool { return strings.Contains(strings.ToLower(v), text) }) {
			continue
		}
		out = append(out, d.ID)
	}
	return out
}

func slicesAny[T any](list []T, f func(T) bool) bool {
	for _, x := range list {
		if f(x) {
			return true
		}
	}
	return false
}

func TestDevicesFilterAndPage(t *testing.T) {
	e := newEnv(t, externalSample()...)
	o, err := e.svc.Overview(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	risk := o.TopRisks[0]
	var app core.AppSummary
	for _, a := range o.Apps {
		if a.Behind > 0 {
			app = a
			break
		}
	}
	user := strings.ToUpper(strings.SplitN(o.Devices[0].User.Name, " ", 2)[0])
	filters := []core.FleetDeviceFilter{
		{}, {Platform: "macos"}, {Platform: "windows", Risk: "high"}, {Risk: "healthy"}, {Source: "no-agent"}, {Source: "jamf"},
		{Source: "crowdstrike", Platform: "windows"}, {Issue: risk.ID}, {App: app.Name, AppPlatform: app.Platform}, {App: app.Name},
		{Search: user}, {Search: "  " + strings.ToLower(risk.Title[:6]) + " "}, {Search: "no-such-device"}, {Search: "mac-", Risk: "critical"},
	}
	for _, f := range filters {
		want := pageFilter(o.Devices, core.FleetDeviceFilter{Search: strings.TrimSpace(f.Search), Platform: f.Platform, Risk: f.Risk,
			Source: f.Source, Issue: f.Issue, App: f.App, AppPlatform: f.AppPlatform})
		// Walk every page of 7.
		got := []string{}
		f.Page = core.Page{Limit: 7}
		for pages := 0; ; pages++ {
			p, err := e.svc.Devices(e.ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			if p.Count != len(want) || p.Total != len(o.Devices) || len(p.Items) > 7 {
				t.Fatalf("%+v: count %d total %d, want %d %d", f, p.Count, p.Total, len(want), len(o.Devices))
			}
			for _, d := range p.Items {
				got = append(got, d.ID)
			}
			if p.NextOffset == nil {
				break
			}
			if *p.NextOffset != f.Page.Offset+7 || pages > 100 {
				t.Fatalf("%+v: next_offset %d", f, *p.NextOffset)
			}
			f.Page.Offset = *p.NextOffset
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%+v:\n got %v\nwant %v", f, got, want)
		}
	}
	if len(pageFilter(o.Devices, core.FleetDeviceFilter{Issue: risk.ID})) != risk.Count {
		t.Fatal("issue filter matches the risk count")
	}
	p, _ := e.svc.Devices(e.ctx, core.FleetDeviceFilter{Issue: risk.ID, Page: core.Page{Limit: 1}})
	if p.IssueTitle != risk.Title || len(p.Items) != 1 || !reflect.DeepEqual(p.Items[0], o.Devices[indexOf(o.Devices, p.Items[0].ID)]) {
		t.Fatalf("issue page = %+v", p)
	}
	// Past the end: empty items, no next_offset.
	if p, _ := e.svc.Devices(e.ctx, core.FleetDeviceFilter{Page: core.Page{Offset: 10000}}); len(p.Items) != 0 || p.Items == nil || p.NextOffset != nil || p.Count != len(o.Devices) {
		t.Fatalf("past the end = %+v", p)
	}
	for _, f := range []core.FleetDeviceFilter{{Risk: "extreme"}, {Platform: "linux"}, {AppPlatform: "ios"}, {Source: "sccm"},
		{Search: strings.Repeat("x", maxDeviceSearch+1)}, {App: strings.Repeat("x", maxDeviceSearch+1)}} {
		if _, err := e.svc.Devices(e.ctx, f); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", f, err)
		}
	}
}

func indexOf(devs []core.FleetDeviceSummary, id string) int {
	for i := range devs {
		if devs[i].ID == id {
			return i
		}
	}
	return -1
}

// largeFleet replicates the sample fleet (80 devices) n times with
// distinct serial numbers, hostnames and source IDs.
func largeFleet(n int) ([]core.SourceRecord, Input) {
	var records []core.SourceRecord
	base := posturetest.SampleFleet(now)
	for k := 0; k < n; k++ {
		sfx := fmt.Sprintf("%02d", k)
		for _, r := range base {
			r.SourceID += "-" + sfx
			r.Hostname += "-" + sfx
			if r.SerialNumber != "" {
				r.SerialNumber += "K" + sfx
			}
			if r.Apps != nil {
				r.Apps = append([]core.SourceApp(nil), r.Apps...)
			}
			records = append(records, r)
		}
	}
	return records, Input{Now: now, DeviceIDs: posturetest.SampleDeviceIDs(records), Rules: DefaultSoftwareRules(),
		Patches: posturetest.SampleTrackedPatches(), Connected: connected(core.SourceIntune, core.SourceJamf, core.SourceCrowdStrike)}
}

// overviewOf is what Service.Overview returns for snap (no sources/trend).
func overviewOf(snap *core.PostureSnapshot) *core.PostureOverview {
	o := &core.PostureOverview{GeneratedAt: snap.GeneratedAt, Summary: snap.Summary, Coverage: snap.Coverage, Baselines: snap.Baselines,
		TopRisks: snap.TopRisks, OS: snap.OS, Apps: snap.Apps[:min(overviewApps, len(snap.Apps))], Trend: []core.PostureHistoryPoint{}}
	for i := range snap.Devices {
		o.Devices = append(o.Devices, Summarize(&snap.Devices[i]))
	}
	return o
}

func jsonSize(t testing.TB, v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

// TestSummaryPayloadSize measures GET /posture/summary and one page of GET
// /posture/devices against GET /posture and the full snapshot for a fleet
// of about 1,600 devices (go test -run PayloadSize -v ./internal/posture).
func TestSummaryPayloadSize(t *testing.T) {
	if testing.Short() {
		t.Skip("large fleet")
	}
	records, in := largeFleet(20)
	snap := compute(t, records, in)
	if n := len(snap.Devices); n < 1500 || n > 1700 {
		t.Fatalf("%d devices", n)
	}
	start := time.Now()
	sum := BuildSummary(snap)
	build := time.Since(start)
	start = time.Now()
	page := FilterDevices(snap, core.FleetDeviceFilter{Page: core.Page{Limit: 100}})
	filter := time.Since(start)
	full, overview, summary, devices := jsonSize(t, snap), jsonSize(t, overviewOf(snap)), jsonSize(t, sum), jsonSize(t, page)
	t.Logf("%d devices: full snapshot %d B, GET /posture %d B, GET /posture/summary %d B (built in %v), GET /posture/devices?limit=100 %d B (filtered in %v)",
		len(snap.Devices), full, overview, summary, build, devices, filter)
	t.Logf("Posture page: %d B before, %d B after (%.1f%%); Home: %d B before, %d B after",
		overview, summary+devices, 100*float64(summary+devices)/float64(overview), overview, summary)
	if summary > 64<<10 || summary*20 > overview || devices*5 > overview {
		t.Fatalf("summary %d B / page %d B not small next to the overview %d B", summary, devices, overview)
	}
}

func BenchmarkBuildSummary(b *testing.B) {
	records, in := largeFleet(20)
	snap, err := Compute(records, in)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		BuildSummary(snap)
	}
}

func BenchmarkFilterDevicesSearch(b *testing.B) {
	records, in := largeFleet(20)
	snap, err := Compute(records, in)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		FilterDevices(snap, core.FleetDeviceFilter{Search: "zoom", Page: core.Page{Limit: 100}})
	}
}
