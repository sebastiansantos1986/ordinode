package posture

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/feeds"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
)

// This file builds a fleet shaped like the live server of issue #12 (about
// 1,600 devices from Intune, Jamf and CrowdStrike, Ordinode MDM devices
// with their inventory history, agents with app inventory) on the memory
// store, with the public feeds and NVD intel loaded from synthetic state of
// realistic size (12 MSRC months, four macOS majors, ~1,400 KEV entries,
// a few hundred NVD CVEs per catalog app, 250,000 EPSS scores). It is what
// BenchmarkServiceSnapshot and TestSnapshotBuildTime measure:
//
//	go test -run BuildTime -v ./internal/posture
//	go test -run xxx -bench ServiceSnapshot -cpuprofile cpu.out ./internal/posture

// storeSources is a core.SourceService over the store's source records, as
// connectors.Service.Records is.
type storeSources struct {
	store *memory.Store
	at    time.Time
}

func (s *storeSources) Statuses(context.Context) ([]core.SourceStatus, error) {
	var out []core.SourceStatus
	for _, k := range core.ExternalSourceKinds {
		at := s.at
		out = append(out, core.SourceStatus{Source: k, Configured: true, State: core.SourceStateOK, SyncedAt: &at})
	}
	return out, nil
}
func (s *storeSources) Status(ctx context.Context, k core.SourceKind) (*core.SourceStatus, error) {
	list, _ := s.Statuses(ctx)
	for i := range list {
		if list[i].Source == k {
			return &list[i], nil
		}
	}
	return nil, core.ErrNotFound
}
func (s *storeSources) Sync(context.Context, core.SyncRequest) error { return nil }
func (s *storeSources) Syncing() bool                                { return false }
func (s *storeSources) Records(ctx context.Context) ([]core.SourceRecord, error) {
	return s.store.ListSourceRecords(ctx, "")
}
func (s *storeSources) UserGroups(context.Context, []core.GroupCondition) (core.UserGroups, error) {
	return nil, nil
}

// fillerApps pads an inventory to a realistic size (runtimes, drivers,
// helpers: most installed software is not in any catalog).
func fillerApps(platform string, n int) []core.SourceApp {
	out := make([]core.SourceApp, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("Microsoft Visual C++ 2015-2022 Redistributable component %d", i)
		if platform == "macos" {
			name = fmt.Sprintf("Helper Utility %d", i)
		}
		out = append(out, core.SourceApp{Name: name, Version: fmt.Sprintf("14.%d.%d", 30+i%10, 30000+i), Publisher: "Vendor " + strconv.Itoa(i%17)})
	}
	return out
}

func installed(apps []core.SourceApp) []core.InstalledApp {
	out := make([]core.InstalledApp, len(apps))
	for i, a := range apps {
		out[i] = core.InstalledApp{Name: a.Name, Identifier: a.BundleID, Version: a.Version, Publisher: a.Publisher}
	}
	return out
}

// benchFleet loads the store; returns the number of devices it holds.
func benchFleet(tb testing.TB, ctx context.Context, st *memory.Store, copies int) {
	tb.Helper()
	records, _ := largeFleet(copies)
	ext := map[core.SourceKind][]core.SourceRecord{}
	devices := map[string]bool{}
	mkDevice := func(id string, r core.SourceRecord, status core.DeviceStatus) {
		if devices[id] {
			return
		}
		devices[id] = true
		d := &core.Device{ID: id, Platform: core.Platform(r.Platform), Status: status, Identifier: "id-" + id, SerialNumber: r.SerialNumber,
			DeviceName: r.Hostname, Model: r.Model, OSVersion: r.OS.Version, LastSeenAt: r.LastCheckIn, EnrolledAt: r.LastCheckIn, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateDevice(ctx, d); err != nil {
			tb.Fatal(err)
		}
	}
	snapN := 0
	addSnap := func(dev string, src core.CommandType, at time.Time, s core.InventorySnapshot) {
		snapN++
		s.ID, s.DeviceID, s.Source, s.CollectedAt = fmt.Sprintf("snap%07d", snapN), dev, src, at
		if err := st.AddInventorySnapshot(ctx, &s); err != nil {
			tb.Fatal(err)
		}
	}
	// MDM devices first: an agent on an MDM-enrolled Mac reports to that
	// device; the others get an agent-only (unmanaged) device.
	for _, r := range records {
		if r.Source == core.SourceMDM {
			mkDevice(r.SourceID, r, core.DeviceStatusEnrolled)
		}
	}
	for _, r := range records {
		apps := append(append([]core.SourceApp(nil), r.Apps...), fillerApps(r.Platform, 120)...)
		switch r.Source {
		case core.SourceMDM:
			// MDM inventory history: device information, security info
			// and app lists every few hours.
			for k := 0; k < 30; k++ {
				at := now.Add(-time.Duration(k) * 3 * time.Hour)
				switch k % 3 {
				case 0:
					addSnap(r.SourceID, core.CommandDeviceInformation, at, core.InventorySnapshot{DeviceName: r.Hostname, SerialNumber: r.SerialNumber,
						OSName: r.OS.Name, OSVersion: r.OS.Version, BuildVersion: r.OS.Build, Model: r.Model})
				case 1:
					addSnap(r.SourceID, core.CommandSecurityInfo, at, core.InventorySnapshot{FirewallEnabled: r.Security.Firewall, SystemIntegrityProtectionEnabled: r.Security.SIP, DiskEncryptionEnabled: r.Encrypted})
				default:
					addSnap(r.SourceID, core.CommandInstalledApplicationList, at, core.InventorySnapshot{InstalledApps: installed(apps)})
				}
			}
		case core.SourceAgent:
			dev := "dev_sample_" + strings.TrimPrefix(r.SourceID, "agt_sample_")
			mkDevice(dev, r, core.DeviceStatusUnmanaged)
			a := &core.Agent{ID: r.SourceID, DeviceID: dev, Platform: core.Platform(r.Platform), SerialNumber: r.SerialNumber, Hostname: r.Hostname,
				AgentVersion: "1.4.0", Status: core.AgentStatusActive, TrustSerial: true, EnrolledAt: now, LastSeenAt: r.LastCheckIn, CreatedAt: now, UpdatedAt: now}
			if err := st.CreateAgent(ctx, a); err != nil {
				tb.Fatal(err)
			}
			for k := 0; k < core.AgentSnapshotsRetained; k++ {
				addSnap(dev, core.InventorySourceAgent, now.Add(-time.Duration(k)*15*time.Minute), core.InventorySnapshot{DeviceName: r.Hostname,
					SerialNumber: r.SerialNumber, OSName: r.OS.Name, OSVersion: r.OS.Version, BuildVersion: r.OS.Build, Model: r.Model, InstalledApps: installed(apps)})
			}
		default:
			if r.AppsCollected {
				r.Apps = apps
			}
			ext[r.Source] = append(ext[r.Source], r)
		}
	}
	for k, list := range ext {
		if err := st.ReplaceSourceRecords(ctx, k, list); err != nil {
			tb.Fatal(err)
		}
	}
}

func putFeedState(tb testing.TB, ctx context.Context, st *memory.Store, kind core.FeedKind, data any) {
	tb.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		tb.Fatal(err)
	}
	at := now
	if err := st.PutFeedState(ctx, &core.FeedState{Kind: kind, FetchedAt: &at, Data: b, UpdatedAt: now,
		Capability: core.SourceCapability{Name: string(kind), State: core.SourceStateOK}}); err != nil {
		tb.Fatal(err)
	}
}

// benchFeeds stores synthetic feed state of realistic size and loads the
// real feeds and intel services from it.
func benchFeeds(tb testing.TB, ctx context.Context, st *memory.Store) (*feeds.Service, *intel.Service) {
	tb.Helper()
	cve := 0
	next := func() string { cve++; return fmt.Sprintf("CVE-2026-%05d", cve) }
	// SOFA: four majors, one release per minor/patch up to just past the
	// sample fleet's versions, ~50 CVEs per release.
	sofa := feeds.SOFAData{}
	for _, line := range []struct {
		major, minors, patches int
	}{{13, 7, 9}, {14, 8, 4}, {15, 7, 4}, {26, 2, 2}} {
		m := feeds.SOFAMajor{Name: "macOS " + strconv.Itoa(line.major)}
		for minor := line.minors; minor >= 0; minor-- {
			for patch := line.patches - 1; patch >= 0; patch-- {
				v := fmt.Sprintf("%d.%d.%d", line.major, minor, patch)
				r := feeds.SOFARelease{Version: v, Name: "macOS " + v, URL: "https://support.apple.com/x"}
				for i := 0; i < 50; i++ {
					r.CVEs = append(r.CVEs, next())
				}
				r.Exploited = r.CVEs[:1]
				m.Releases = append(m.Releases, r)
			}
		}
		m.Latest = m.Releases[0].Version
		sofa[line.major] = m
	}
	putFeedState(tb, ctx, st, core.FeedApple, sofa)
	// MSRC: 12 months, four client builds, ~110 CVEs per build and month.
	type month struct {
		Revision string          `json:"revision"`
		Rows     []feeds.MSRCRow `json:"rows"`
	}
	msrc := map[string]month{}
	score := 7.8
	for m := 0; m < 12; m++ {
		id := fmt.Sprintf("2026-M%02d", m)
		var rows []feeds.MSRCRow
		var ids []string
		for i := 0; i < 110; i++ {
			ids = append(ids, next())
		}
		for _, b := range []struct{ build, ubr int }{{19045, 5000}, {22631, 4800}, {26100, 5800}, {26200, 5800}} {
			for i, c := range ids {
				rows = append(rows, feeds.MSRCRow{Build: b.build, CVE: c, UBR: b.ubr + m*130, KB: fmt.Sprintf("KB50%05d", m*10+b.build%7),
					Severity: []string{"critical", "high", "high", "medium"}[i%4], Score: &score, Exploited: i == 0, Title: "Windows component " + strconv.Itoa(i)})
			}
		}
		msrc[id] = month{Revision: "1", Rows: rows}
	}
	putFeedState(tb, ctx, st, core.FeedMicrosoft, msrc)
	var kev []core.KEVEntry
	for i := 1; i <= cve; i += 37 {
		kev = append(kev, core.KEVEntry{CVE: fmt.Sprintf("CVE-2026-%05d", i), Vendor: "Vendor", Product: "Product"})
	}
	for i := 0; i < 1400-len(kev); i++ {
		kev = append(kev, core.KEVEntry{CVE: fmt.Sprintf("CVE-2019-%05d", i)})
	}
	putFeedState(tb, ctx, st, core.FeedKEV, kev)

	// NVD: ~300 CVEs per catalog app with version ranges; EPSS for
	// 250,000 CVEs.
	type vr struct {
		SI string `json:"si,omitempty"`
		EE string `json:"ee,omitempty"`
	}
	type appCVE struct {
		ID       string  `json:"id"`
		Score    float64 `json:"s"`
		Severity string  `json:"v"`
		Desc     string  `json:"d"`
		Ranges   []vr    `json:"r"`
	}
	products := map[string]map[string]appCVE{}
	// 300 CVEs per app: 20 fixed in the newest sample version, 30 in the
	// one before, the rest in older versions (a device on the oldest
	// sample version matches about 50, an up-to-date one none).
	for _, p := range []struct {
		id       string
		versions []string
	}{{"chrome", []string{"142.0.7444.135", "142.0.7444.60", "141.0.7390.123", "138.0.7204.184"}},
		{"edge", []string{"142.0.3595.80", "142.0.3595.53", "141.0.3537.99"}}, {"firefox", []string{"145.0", "144.0.2", "140.4.0"}},
		{"zoom", []string{"6.6.6", "6.6.2", "6.4.10", "6.1.11"}}, {"slack", []string{"4.47.59", "4.46.101", "4.43.51"}},
		{"acrobat-reader", []string{"25.001.20844", "25.001.20693", "24.005.20421"}}, {"7zip", []string{"25.01", "24.09", "23.01"}},
		{"vscode", []string{"1.106.2", "1.105.1", "1.101.2"}}, {"docker", []string{"4.51.0", "4.49.0", "4.42.1"}}} {
		m := map[string]appCVE{}
		for i := 0; i < 300; i++ {
			id := next()
			fix := "1.0"
			switch {
			case i < 20:
				fix = p.versions[0]
			case i < 50:
				fix = p.versions[1]
			}
			m[id] = appCVE{ID: id, Score: 8.8, Severity: "high", Desc: "Use after free in a component.", Ranges: []vr{{EE: fix}}}
		}
		products[p.id] = m
	}
	putFeedState(tb, ctx, st, core.FeedNVD, map[string]any{"products": products, "synced": map[string]time.Time{}})
	scores := map[string][2]float64{}
	for i := 1; i <= 250000; i++ {
		scores[fmt.Sprintf("CVE-%d-%05d", 2000+i/10000, i%100000)] = [2]float64{0.01, 0.5}
	}
	for i := 1; i <= cve; i++ {
		scores[fmt.Sprintf("CVE-2026-%05d", i)] = [2]float64{float64(i%100) / 100, 0.9}
	}
	putFeedState(tb, ctx, st, core.FeedEPSS, map[string]any{"date": "2026-11-19", "scores": scores})

	clock := core.NewFixedClock(now)
	f, err := feeds.New(feeds.Config{Enabled: true, Store: st, Clock: clock})
	if err != nil {
		tb.Fatal(err)
	}
	if err := f.Load(ctx); err != nil {
		tb.Fatal(err)
	}
	in := intel.New(intel.Config{Enabled: true, Store: st, Clock: clock})
	if err := in.Load(ctx); err != nil {
		tb.Fatal(err)
	}
	if !f.Ready() || !in.Ready() {
		tb.Fatal("feeds not loaded")
	}
	return f, in
}

// benchService is a Service over a live-sized fleet (copies x ~80 devices).
func benchService(tb testing.TB, copies int) *Service {
	tb.Helper()
	ctx := context.Background()
	st := memory.New()
	benchFleet(tb, ctx, st, copies)
	f, in := benchFeeds(tb, ctx, st)
	svc, err := NewService(Config{Store: st, Sources: &storeSources{store: st, at: now}, Feeds: f, Intel: in,
		Clock: core.NewFixedClock(now), Location: time.UTC})
	if err != nil {
		tb.Fatal(err)
	}
	return svc
}

// TestSnapshotBuildTime reports how long one full snapshot build takes on
// the live-sized fleet (issue #12). It only fails when a build takes
// longer than 10 s, so a slow CI machine does not make it flaky; the
// numbers are in the log (-v).
func TestSnapshotBuildTime(t *testing.T) {
	if testing.Short() {
		t.Skip("large fleet")
	}
	svc := benchService(t, 20)
	ctx := context.Background()
	var took []time.Duration
	var snap *core.PostureSnapshot
	for i := 0; i < 2; i++ {
		start := time.Now()
		var err error
		if snap, err = svc.Snapshot(ctx, true); err != nil {
			t.Fatal(err)
		}
		took = append(took, time.Since(start))
	}
	vulns := 0
	for i := range snap.Devices {
		vulns += len(snap.Devices[i].Vulnerabilities)
	}
	t.Logf("%d devices, %d device vulnerabilities: builds took %v", len(snap.Devices), vulns, took)
	if n := len(snap.Devices); n < 1500 || n > 1700 {
		t.Fatalf("%d devices", n)
	}
	if took[len(took)-1] > 10*time.Second {
		t.Fatalf("a snapshot build took %v", took[len(took)-1])
	}
	// Page loads while a rebuild runs get the cached snapshot.
	svc.Invalidate()
	start := time.Now()
	if _, err := svc.Summary(ctx); err != nil {
		t.Fatal(err)
	}
	summary := time.Since(start)
	start = time.Now()
	if _, err := svc.Devices(ctx, core.FleetDeviceFilter{Page: core.Page{Limit: 50}}); err != nil {
		t.Fatal(err)
	}
	devices := time.Since(start)
	waitIdle(svc)
	t.Logf("during a rebuild: GET posture/summary %v, GET posture/devices %v", summary, devices)
	if summary > time.Second || devices > time.Second {
		t.Fatal("a page load waited for the rebuild")
	}
}

func BenchmarkServiceSnapshot(b *testing.B) {
	svc := benchService(b, 20)
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.Snapshot(ctx, true); err != nil {
			b.Fatal(err)
		}
	}
}
