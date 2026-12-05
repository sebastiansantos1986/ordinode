package posture

import (
	"bytes"
	"context"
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
)

// fakeStore implements Store in memory.
type fakeStore struct {
	mu        sync.Mutex
	devices   []core.Device
	inventory map[string][]core.InventorySnapshot
	agents    []core.Agent
	catalog   []core.CatalogEntry
	settings  map[string][]byte
	metrics   map[string]map[string][]byte
	puts      int
	// settingErr fails GetSetting (a store outage during a build).
	settingErr error
}

func newFakeStore() *fakeStore {
	return &fakeStore{inventory: map[string][]core.InventorySnapshot{}, settings: map[string][]byte{}, metrics: map[string]map[string][]byte{}}
}

func page[T any](list []T, p core.Page) []T {
	p = p.Normalize()
	if p.Offset >= len(list) {
		return nil
	}
	return append([]T(nil), list[p.Offset:min(len(list), p.Offset+p.Limit)]...)
}

func (s *fakeStore) ListDevices(_ context.Context, f core.DeviceFilter) ([]core.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return page(s.devices, f.Page), nil
}
func (s *fakeStore) ListInventorySnapshots(_ context.Context, id string, p core.Page) ([]core.InventorySnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return page(s.inventory[id], p), nil
}
func (s *fakeStore) ListAgents(_ context.Context, f core.AgentFilter) ([]core.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.Agent
	for _, a := range s.agents {
		if f.Status == "" || a.Status == f.Status {
			out = append(out, a)
		}
	}
	return page(out, f.Page), nil
}
func (s *fakeStore) ListCatalogEntries(context.Context) ([]core.CatalogEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.CatalogEntry(nil), s.catalog...), nil
}
func (s *fakeStore) GetSetting(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settingErr != nil {
		return nil, s.settingErr
	}
	b, ok := s.settings[key]
	if !ok {
		return nil, core.ErrNotFound
	}
	return b, nil
}
func (s *fakeStore) PutSetting(_ context.Context, key string, v []byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings[key] = v
	return nil
}
func (s *fakeStore) PutMetricPoint(_ context.Context, p core.MetricPoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.metrics[p.Series] == nil {
		s.metrics[p.Series] = map[string][]byte{}
	}
	s.metrics[p.Series][p.Date] = p.Value
	s.puts++
	return nil
}
func (s *fakeStore) ListMetricPoints(_ context.Context, series, since string) ([]core.MetricPoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.MetricPoint
	for d, v := range s.metrics[series] {
		if since == "" || d >= since {
			out = append(out, core.MetricPoint{Series: series, Date: d, Value: v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out, nil
}
func (s *fakeStore) PruneMetricPoints(_ context.Context, series string, keep int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var dates []string
	for d := range s.metrics[series] {
		dates = append(dates, d)
	}
	sort.Strings(dates)
	for len(dates) > keep {
		delete(s.metrics[series], dates[0])
		dates = dates[1:]
	}
	return nil
}

// fakeSources implements core.SourceService.
type fakeSources struct {
	records  []core.SourceRecord
	statuses []core.SourceStatus
	groups   core.UserGroups
	asked    [][]core.GroupCondition
}

func (f *fakeSources) Statuses(context.Context) ([]core.SourceStatus, error) { return f.statuses, nil }
func (f *fakeSources) Status(_ context.Context, k core.SourceKind) (*core.SourceStatus, error) {
	for i := range f.statuses {
		if f.statuses[i].Source == k {
			return &f.statuses[i], nil
		}
	}
	return nil, core.ErrNotFound
}
func (f *fakeSources) Sync(context.Context, core.SyncRequest) error         { return nil }
func (f *fakeSources) Syncing() bool                                        { return true }
func (f *fakeSources) Records(context.Context) ([]core.SourceRecord, error) { return f.records, nil }
func (f *fakeSources) UserGroups(_ context.Context, w []core.GroupCondition) (core.UserGroups, error) {
	f.asked = append(f.asked, w)
	return f.groups, nil
}

type fakeAudit struct{ events []core.AuditEvent }

func (a *fakeAudit) Record(_ context.Context, e core.AuditEvent) error {
	a.events = append(a.events, e)
	return nil
}
func (a *fakeAudit) List(context.Context, core.AuditFilter) ([]core.AuditEvent, error) {
	return a.events, nil
}

type env struct {
	svc     *Service
	store   *fakeStore
	sources *fakeSources
	audit   *fakeAudit
	clock   *core.FixedClock
	ctx     context.Context
}

func newEnv(t *testing.T, records ...core.SourceRecord) *env {
	t.Helper()
	e := &env{store: newFakeStore(), sources: &fakeSources{records: records}, audit: &fakeAudit{}, clock: core.NewFixedClock(now), ctx: context.Background()}
	svc, err := NewService(Config{Store: e.store, Sources: e.sources, Audit: e.audit, Clock: e.clock, Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

func TestNewServiceRequiresStore(t *testing.T) {
	if _, err := NewService(Config{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	s, _ := NewService(Config{Store: newFakeStore(), Settings: core.PostureSettings{SyncMinutes: 1}})
	if s.cfg.Settings.StaleDays != 14 || s.cfg.Settings.SyncMinutes != 5 || s.cfg.Settings.MinWindowsBuild != 22000 {
		t.Fatal(s.cfg.Settings)
	}
}

// fleet.test.mjs "service: default dashboards, saved rules and invalid queries".
func TestServiceDashboardsRulesAndInvalidQueries(t *testing.T) {
	e := newEnv(t, mac("MACSVC0001", "26.1", nil, nil), win("WINSVC0001", "10.0.26100.7171", nil))
	cfg, err := e.svc.Config(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range cfg.Dashboards {
		names = append(names, d.Name)
	}
	if !strings.Contains(strings.Join(names, ","), "IT - Security Agents Status") || len(cfg.Reference) != 10 || len(cfg.SoftwareRules) != 5 {
		t.Fatalf("config = %+v", names)
	}
	agents, err := e.svc.DashboardData(e.ctx, "dash_security_agents")
	if err != nil {
		t.Fatal(err)
	}
	var falconW, removal *core.WidgetData
	for i := range agents.Widgets {
		w := &agents.Widgets[i]
		if strings.HasPrefix(w.Title, "CrowdStrike") {
			falconW = w
		}
		if w.Type == "trend" && removal == nil {
			removal = w
		}
	}
	if falconW == nil || falconW.Type != "donut" || len(falconW.Series) != 6 || falconW.Error != "" {
		t.Fatalf("falcon = %+v", falconW)
	}
	if len(removal.Series[0].Trend) != 1 || removal.Series[0].Trend[0].Count != removal.Series[0].Count || removal.Series[0].Trend[0].Date != "2026-11-19" {
		t.Fatalf("trend = %+v (one point per day recorded at compute)", removal.Series[0].Trend)
	}

	_, err = e.svc.SaveDashboard(e.ctx, core.Dashboard{Name: "Bad", Widgets: []core.Widget{{Title: "x", Series: []core.WidgetSeries{{Label: "y", Query: "e/ Device f/ Nope = 1"}}}}})
	if !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "Unknown field") || !strings.Contains(err.Error(), `Widget "x", series "y"`) {
		t.Fatal(err)
	}
	if _, err := e.svc.SaveDashboard(e.ctx, core.Dashboard{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	saved, err := e.svc.SaveDashboard(e.ctx, core.Dashboard{Name: "Exec", Widgets: []core.Widget{{Title: "Macs", Type: "number", Series: []core.WidgetSeries{{Label: "Macs", Query: "e/ Device f/ Platform = macos"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := e.svc.DashboardData(e.ctx, saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := e.svc.Query(e.ctx, core.QueryRequest{Query: "e/ Device f/ Platform = macos"})
	if data.Widgets[0].Series[0].Count != q.Count || q.Count != 1 || data.Dashboard.Name != "Exec" {
		t.Fatalf("data = %+v", data)
	}
	refs, _ := e.svc.ListDashboards(e.ctx)
	if len(refs) != 4 {
		t.Fatal(refs)
	}
	saved.Name = "Exec 2"
	if again, err := e.svc.SaveDashboard(e.ctx, *saved); err != nil || again.ID != saved.ID {
		t.Fatal(err)
	}
	if refs, _ = e.svc.ListDashboards(e.ctx); len(refs) != 4 || refs[3].Name != "Exec 2" {
		t.Fatal(refs)
	}

	patches, err := e.svc.SaveTrackedPatches(e.ctx, []core.TrackedPatch{{KB: "KB5099701", Builds: []string{"26100.7171"}}, {KB: "not-a-kb"}, {KB: "5099701", Title: "later"}})
	if err != nil || len(patches) != 1 || patches[0].Title != "later" {
		t.Fatal(patches, err)
	}
	if cfg, _ = e.svc.Config(e.ctx); len(cfg.TrackedPatches) != 1 || cfg.TrackedPatches[0].Tally["unknown"] != 1 {
		t.Fatalf("tracked = %+v", cfg.TrackedPatches)
	}
	rules, err := e.svc.SaveSoftwareRules(e.ctx, []core.SoftwareRule{{Name: "Zoom", Detect: map[string]string{"macos": PatternsToCondition([]string{"zoom.us"}), "windows": PatternsToCondition([]string{"Zoom"})}}, {Name: ""}})
	if err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	if cfg, _ = e.svc.Config(e.ctx); len(cfg.SoftwareRules) != 1 || cfg.SoftwareRules[0].Name != "Zoom" || cfg.SoftwareRules[0].Tally["macos"]["missing"] != 1 {
		t.Fatalf("rules = %+v", cfg.SoftwareRules)
	}
	if _, err := e.svc.SaveSoftwareRules(e.ctx, []core.SoftwareRule{rules[0], {Name: "zoom", Detect: rules[0].Detect}}); !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "Two rules") {
		t.Fatal(err)
	}
	if _, err := e.svc.SaveSoftwareRules(e.ctx, []core.SoftwareRule{{Name: "x", Detect: map[string]string{"macos": "e/ App f/ Nope = 1"}}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDashboard(e.ctx, saved.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDashboard(e.ctx, saved.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := e.svc.DashboardData(e.ctx, "dash_nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	var actions []string
	for _, ev := range e.audit.events {
		actions = append(actions, ev.Action+"/"+ev.TargetType)
	}
	want := []string{"dashboard.saved/dashboard", "dashboard.saved/dashboard", "posture.patches_saved/settings", "posture.rules_saved/settings", "dashboard.deleted/dashboard"}
	if !reflect.DeepEqual(actions, want) {
		t.Fatal(actions)
	}
}

func TestDashboardLimit(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < maxDashboards-3; i++ {
		if _, err := e.svc.SaveDashboard(e.ctx, core.Dashboard{Name: "d"}); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := e.svc.SaveDashboard(e.ctx, core.Dashboard{Name: "one too many"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}

// fleet.test.mjs "widgets warn when a query names a software rule that does not exist".
func TestUnknownRuleWidgetWarning(t *testing.T) {
	e := newEnv(t, mac("MACWARN001", "26.1", nil, nil))
	saved, err := e.svc.SaveDashboard(e.ctx, core.Dashboard{Name: "Rules", Widgets: []core.Widget{{Title: "Forcepoint", Type: "donut", Series: []core.WidgetSeries{
		{Label: "a", Query: `e/ Device r/ ( e/ SoftwareRule f/ Name = "Forcepoint DLP Endpoint" f/ Status = installed )`},
		{Label: "b", Query: `e/ Device r/ ( e/ SoftwareRule f/ Name = "Okta Verify" f/ Status = missing )`}}}}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := e.svc.DashboardData(e.ctx, saved.ID)
	if !strings.Contains(data.Widgets[0].Warning, `No software rule named "Forcepoint DLP Endpoint"`) || strings.Contains(data.Widgets[0].Warning, "Okta") {
		t.Fatal(data.Widgets[0].Warning)
	}
	cfg, _ := e.svc.Config(e.ctx)
	var rules []core.SoftwareRule
	for _, r := range cfg.SoftwareRules {
		rules = append(rules, r.SoftwareRule)
	}
	rules = append(rules, core.SoftwareRule{Name: "Forcepoint DLP Endpoint", Detect: map[string]string{"macos": PatternsToCondition([]string{"Forcepoint DLP Endpoint"})}})
	if _, err := e.svc.SaveSoftwareRules(e.ctx, rules); err != nil {
		t.Fatal(err)
	}
	if data, _ = e.svc.DashboardData(e.ctx, saved.ID); data.Widgets[0].Warning != "" {
		t.Fatal(data.Widgets[0].Warning)
	}
}

// posture.test.mjs "CSV export neutralises spreadsheet formulas".
func TestCSVNeutralisesFormulas(t *testing.T) {
	e := newEnv(t, record(func(r *core.SourceRecord) { r.Hostname, r.SerialNumber = `=HYPERLINK("x")`, "WINC00001" }))
	var buf bytes.Buffer
	if err := e.svc.ExportCSV(e.ctx, &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `"'=HYPERLINK(""x"")"`) || !strings.HasPrefix(out, "hostname,serial_number,platform,os_version,user,email,sources,last_check_in,encrypted,intune_compliance,risk_level,risk_score,issues\n") {
		t.Fatal(out)
	}
	for in, want := range map[string]string{"+1": "'+1", "-x": "'-x", "@a": "'@a", "\tq": "'\tq", "ok": "ok", "": ""} {
		if NeutralizeCSVCell(in) != want {
			t.Errorf("%q", in)
		}
	}
}

// waitIdle waits until no background build runs.
func waitIdle(s *Service) {
	for {
		s.mu.Lock()
		ch := s.building
		s.mu.Unlock()
		if ch == nil {
			return
		}
		<-ch
	}
}

func TestCacheInvalidation(t *testing.T) {
	seen := now.Add(-time.Hour)
	e := newEnv(t, win("WINCACHE01", "10.0.26100.7171", nil))
	e.store.devices = []core.Device{{ID: "d1", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, SerialNumber: "WINMDM0001", LastSeenAt: &seen}}
	a, _ := e.svc.Snapshot(e.ctx, false)
	b, _ := e.svc.Snapshot(e.ctx, false)
	if a == nil || a != b {
		t.Fatal("cached snapshot expected")
	}
	if c, _ := e.svc.Snapshot(e.ctx, true); c == a {
		t.Fatal("fresh forces a recomputation")
	}
	a, _ = e.svc.Snapshot(e.ctx, false)
	later := seen.Add(time.Minute)
	e.store.mu.Lock()
	e.store.devices[0].LastSeenAt = &later
	e.store.mu.Unlock()
	if b, _ = e.svc.Snapshot(e.ctx, false); b != a {
		t.Fatal("a check-in alone does not rebuild (Run rebuilds every refreshEvery)")
	}
	waitIdle(e.svc)
	e.store.mu.Lock()
	e.store.catalog = []core.CatalogEntry{{Identity: "windows:x", ApprovedVersion: "1"}}
	e.store.mu.Unlock()
	if b, _ = e.svc.Snapshot(e.ctx, false); b != a {
		t.Fatal("a catalog change serves the cached snapshot while it rebuilds")
	}
	waitIdle(e.svc)
	if b, _ = e.svc.Snapshot(e.ctx, false); b == a {
		t.Fatal("catalog change rebuilds")
	}
	e.sources.records = append(e.sources.records, win("WINCACHE02", "10.0.26100.7171", nil))
	if a, _ = e.svc.Snapshot(e.ctx, false); a != b || len(a.Devices) != 2 {
		t.Fatal("a source sync is only seen after Invalidate")
	}
	e.svc.Invalidate()
	waitIdle(e.svc)
	if b, _ = e.svc.Snapshot(e.ctx, false); b == a || len(b.Devices) != 3 {
		t.Fatalf("Invalidate: %d devices", len(b.Devices))
	}
	e.clock.Advance(6 * time.Minute)
	e.svc.Snapshot(e.ctx, false)
	waitIdle(e.svc)
	if a, _ = e.svc.Snapshot(e.ctx, false); a == b {
		t.Fatal("5 minutes expire the cache")
	}
	if _, err := e.svc.SaveTrackedPatches(e.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ = e.svc.Snapshot(e.ctx, false); b == a {
		t.Fatal("a configuration save waits for its rebuild")
	}
}

// gatedStore blocks ListDevices (the first store read of a build) while
// gate is set, and counts builds.
type gatedStore struct {
	*fakeStore
	gate   chan struct{}
	builds int
	panics bool // ListDevices panics (a bug in a build)
}

func (g *gatedStore) ListDevices(ctx context.Context, f core.DeviceFilter) ([]core.Device, error) {
	g.mu.Lock()
	gate, boom := g.gate, g.panics
	g.builds++
	g.mu.Unlock()
	if boom {
		panic("posture test: store bug")
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return g.fakeStore.ListDevices(ctx, f)
}

func (g *gatedStore) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.builds
}

// Issue #12: readers never wait for a rebuild once a snapshot exists;
// concurrent readers share one rebuild; Invalidate is honoured by the
// next rebuild, also when it comes during a rebuild.
func TestStaleWhileRevalidate(t *testing.T) {
	seen := now.Add(-time.Hour)
	g := &gatedStore{fakeStore: newFakeStore()}
	g.devices = []core.Device{{ID: "d1", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, SerialNumber: "WINMDM0001", LastSeenAt: &seen},
		{ID: "d2", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, SerialNumber: "WINMDM0002", LastSeenAt: &seen}}
	clock := core.NewFixedClock(now)
	svc, err := NewService(Config{Store: g, Clock: clock, Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// The very first build is waited for.
	first, err := svc.Summary(ctx)
	if err != nil || first.Summary.Devices != 2 || g.count() != 1 {
		t.Fatalf("first build: %v %+v, %d builds", err, first, g.count())
	}
	old := svc.snap

	// The cache expires; a rebuild blocks in the store. Readers get the
	// old snapshot at once, and all of them share the one rebuild.
	g.mu.Lock()
	g.gate = make(chan struct{})
	g.devices = g.devices[:1] // d2 deleted
	g.mu.Unlock()
	clock.Advance(cacheTTL)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := make(chan struct{})
			go func() {
				defer close(done)
				if snap, err := svc.Snapshot(ctx, false); err != nil || snap != old {
					t.Errorf("reader got %p (%v), want the cached %p", snap, err, old)
				}
				if p, err := svc.Devices(ctx, core.FleetDeviceFilter{}); err != nil || p.Total != 2 {
					t.Errorf("devices while rebuilding: %v %+v", err, p)
				}
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("a reader waited for the rebuild")
			}
		}()
	}
	wg.Wait()
	// The rebuild runs in its own goroutine: wait until it reached the
	// store, then check that no second one started.
	for deadline := time.Now().Add(5 * time.Second); g.count() < 2 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if n := g.count(); n != 2 {
		t.Fatalf("%d builds started, want 2 (concurrent readers share one)", n)
	}
	// Invalidate during the rebuild: that rebuild read the store before
	// the invalidation, so another one follows.
	svc.Invalidate()
	g.mu.Lock()
	close(g.gate)
	g.gate = nil
	g.mu.Unlock()
	waitIdle(svc)
	if n := g.count(); n != 3 {
		t.Fatalf("%d builds, want 3 (one more after an Invalidate during a build)", n)
	}
	snap, _ := svc.Snapshot(ctx, false)
	if snap == old || len(snap.Devices) != 1 || snap.Devices[0].DeviceID != "d1" {
		t.Fatalf("after the rebuild: %+v", snap.Devices)
	}
	sum, _ := svc.Summary(ctx)
	if sum.Summary.Devices != 1 {
		t.Fatal("the summary follows the new snapshot")
	}

	// A failed rebuild keeps serving the previous snapshot.
	g.mu.Lock()
	g.settingErr = errors.New("store down")
	g.mu.Unlock()
	svc.Invalidate()
	waitIdle(svc)
	if again, err := svc.Snapshot(ctx, false); err != nil || again != snap {
		t.Fatalf("after a failed rebuild: %v", err)
	}
}

// Run warms the snapshot at once and stops with its context.
func TestRunWarmsSnapshot(t *testing.T) {
	e := newEnv(t, win("WINWARM001", "10.0.26100.7171", nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.svc.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.svc.mu.Lock()
		warm := e.svc.snap != nil
		e.svc.mu.Unlock()
		if warm {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run did not build a snapshot")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
}

func TestHistoryPoints(t *testing.T) {
	e := newEnv(t, win("WINHIST001", "10.0.26100.7171", nil))
	if _, err := e.svc.Snapshot(e.ctx, true); err != nil {
		t.Fatal(err)
	}
	puts := e.store.puts
	if _, err := e.svc.Snapshot(e.ctx, true); err != nil {
		t.Fatal(err)
	}
	if e.store.puts != puts {
		t.Fatal("unchanged points are not written again")
	}
	e.clock.Advance(24 * time.Hour)
	e.sources.records = append(e.sources.records, win("WINHIST002", "10.0.19045.1", nil))
	if _, err := e.svc.Snapshot(e.ctx, true); err != nil {
		t.Fatal(err)
	}
	o, err := e.svc.Overview(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Trend) != 2 || o.Trend[0].Date != "2026-11-19" || o.Trend[1].Date != "2026-11-20" || o.Trend[1].Devices != 2 || o.Trend[1].Critical != 2 {
		t.Fatalf("trend = %+v", o.Trend)
	}
	series := QuerySeries("e/ Device  f/ LastSeenAt > 14d")
	if series != QuerySeries(" e/ Device f/ LastSeenAt > 14d") || !strings.HasPrefix(series, "query:") || len(series) != len("query:")+64 {
		t.Fatal(series)
	}
	if pts := e.store.metrics[series]; len(pts) != 2 {
		t.Fatalf("query history = %v", pts)
	}
	for d := 0; d < historyKeep+5; d++ {
		e.clock.Advance(24 * time.Hour)
		e.svc.recordHistory(e.ctx, &core.PostureSnapshot{GeneratedAt: e.clock.Now(), Summary: core.PostureSummary{Devices: 1, Score: new(int)}})
	}
	if n := len(e.store.metrics[core.MetricSeriesPosture]); n != historyKeep {
		t.Fatal(n)
	}
	// An empty fleet records nothing.
	e2 := newEnv(t)
	_, _ = e2.svc.Snapshot(e2.ctx, true)
	if len(e2.store.metrics[core.MetricSeriesPosture]) != 0 {
		t.Fatal("empty fleet")
	}
}

func TestOverviewDeviceAndVulnerabilities(t *testing.T) {
	score := 9.1
	cs := falcon("WINOVER001", "windows", 0, nil)
	cs.VulnerabilitiesCollected = true
	cs.Vulnerabilities = []core.Vulnerability{{CVE: "CVE-2099-2", Severity: "critical", Score: &score}}
	cs.Raw = json.RawMessage(`{"device_id":"cs","client_secret":"s3cr3t","nested":{"api_token":"t"}}`)
	e := newEnv(t, win("WINOVER001", "10.0.26100.7171", nil), cs)
	e.sources.statuses = []core.SourceStatus{
		{Source: core.SourceCrowdStrike, Label: "CrowdStrike Falcon", Configured: true, State: "ok", Capabilities: []core.SourceCapability{{Name: "vulnerabilities", State: "no_permission", Error: "denied"}}},
		{Source: core.SourceJamf, Label: "Jamf Pro", State: core.SourceStateNotConfigured},
		{Source: core.SourceIntune, Label: "Microsoft Intune", State: core.SourceStateNotConfigured},
	}
	seen := now.Add(-time.Hour)
	e.store.devices = []core.Device{{ID: "dev-9", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, SerialNumber: "WINOVER001", LastSeenAt: &seen}}
	o, err := e.svc.Overview(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Sources) != 5 || o.Sources[3].Source != core.SourceMDM || o.Sources[3].DeviceCount != 1 || !o.Syncing || len(o.Devices) != 1 || o.Devices[0].ID != "dev-9" {
		t.Fatalf("overview = %+v", o)
	}
	if o.Settings.StaleDays != 14 || o.Summary.Devices != 1 {
		t.Fatal(o.Settings)
	}
	d, err := e.svc.Device(e.ctx, "dev-9")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(d.Raw[core.SourceCrowdStrike])
	if strings.Contains(raw, "s3cr3t") || !strings.Contains(raw, `"client_secret":"[redacted]"`) || !strings.Contains(raw, `"api_token":"[redacted]"`) || d.Raw[core.SourceMDM] == nil {
		t.Fatal(raw)
	}
	if snap, _ := e.svc.Snapshot(e.ctx, false); strings.Contains(string(snap.Devices[0].Raw[core.SourceCrowdStrike]), "[redacted]") {
		t.Fatal("redaction must not modify the cached snapshot")
	}
	if _, err := e.svc.Device(e.ctx, "nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	v, err := e.svc.Vulnerabilities(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Source.State != "no_permission" || v.Source.Scope != "Vulnerabilities: Read" || v.Summary.Unique != 1 || v.Summary.List[0].CVE != "CVE-2099-2" {
		t.Fatalf("vulns = %+v", v)
	}
	cfg, _ := e.svc.Config(e.ctx)
	if len(cfg.SuggestedWidgets) != 10 || len(cfg.AppNames["windows"]) != 0 {
		t.Fatalf("suggested = %d", len(cfg.SuggestedWidgets))
	}
}

func TestQueryAndParse(t *testing.T) {
	e := newEnv(t, win("WINQ000001", "10.0.26100.7171", nil), win("WINQ000002", "10.0.22631.1", nil), mac("MACQ000001", "26.1", nil, nil))
	res, err := e.svc.Query(e.ctx, core.QueryRequest{Query: "e/ Device f/ Platform = windows", GroupBy: "OSRelease", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 2 || res.Total != 3 || len(res.Devices) != 1 || !reflect.DeepEqual(res.Groups, []core.GroupCount{{Label: "11", Count: 2}}) || res.Description != "Windows devices." {
		t.Fatalf("result = %+v", res)
	}
	_, err = e.svc.Query(e.ctx, core.QueryRequest{Query: "e/ Device f/"})
	if !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "field name") || !strings.Contains(err.Error(), "character 13") {
		t.Fatal(err)
	}
	if _, err := e.svc.Query(e.ctx, core.QueryRequest{Query: "e/ Device", GroupBy: "Nope"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	p, _ := e.svc.Parse(e.ctx, "e/ Device f/ Nope = 1")
	if p.OK || p.Position == nil || *p.Position != 13 || !strings.Contains(p.Error, "Unknown field") {
		t.Fatalf("parse = %+v", p)
	}
	p, _ = e.svc.Parse(e.ctx, "e/ Device f/ Platform = mac")
	if !p.OK || p.Description != "macOS devices." || !strings.Contains(string(p.Clauses), `"field":"Platform"`) {
		t.Fatalf("parse = %+v", p)
	}
}

// fleet.test.mjs "group conditions fetch only the referenced Entra groups"
// (service half): ad-hoc group queries fetch membership before answering.
func TestGroupQueries(t *testing.T) {
	e := newEnv(t, win("WINGRP0001", "10.0.26100.7171", func(r *core.SourceRecord) { r.User.Email = "Ana@X.com" }),
		win("WINGRP0002", "10.0.26100.7171", func(r *core.SourceRecord) { r.User.Email = "bo@x.com" }))
	e.sources.groups = core.UserGroups{"ana@x.com": {"GRP-A"}}
	src := `e/ Device !r/ ( e/ User r/ ( e/ Group f/ EntityName = "GRP-A" ) )`
	res, err := e.svc.Query(e.ctx, core.QueryRequest{Query: src})
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || res.Devices[0].Hostname != "WINGRP0002" {
		t.Fatalf("result = %+v", res)
	}
	if res.Warning == "" || !strings.Contains(res.Warning, "Intune") {
		t.Fatal("Intune is not configured: warn")
	}
	if len(e.sources.asked) != 1 || !reflect.DeepEqual(e.sources.asked[0], []core.GroupCondition{{Op: "=", Value: "GRP-A"}}) {
		t.Fatalf("asked = %+v", e.sources.asked)
	}
	e.sources.statuses = []core.SourceStatus{{Source: core.SourceIntune, Configured: true, Capabilities: []core.SourceCapability{{Name: "groups", State: core.SourceStateNoPermission}}}}
	res, _ = e.svc.Query(e.ctx, core.QueryRequest{Query: src})
	if !strings.Contains(res.Warning, "GroupMember.Read.All") || len(e.sources.asked) != 1 {
		t.Fatalf("warning = %q asked %d (known groups reuse the cache)", res.Warning, len(e.sources.asked))
	}
	e.sources.statuses[0].Capabilities[0].State = "ok"
	if res, _ = e.svc.Query(e.ctx, core.QueryRequest{Query: src}); res.Warning != "" {
		t.Fatal(res.Warning)
	}
}

func TestPreviewSoftwareRule(t *testing.T) {
	e := newEnv(t, win("WINPRE0001", "10.0.26100.7171", func(r *core.SourceRecord) { r.Apps = apps("Zoom Workplace", "6.6") }),
		win("WINPRE0002", "10.0.26100.7171", nil), mac("MACPRE0001", "26.1", nil, func(r *core.SourceRecord) { r.AppsCollected = false }))
	p, err := e.svc.PreviewSoftwareRule(e.ctx, core.SoftwareRule{Name: "Zoom", Detect: map[string]string{"windows": `e/ App f/ Name contains zoom`, "macos": `e/ App f/ Name = zoom.us`}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Tally["windows"]["installed"] != 1 || p.Tally["windows"]["missing"] != 1 || p.Tally["macos"]["unknown"] != 1 || p.Examples["installed"][0].Match.Name != "Zoom Workplace" {
		t.Fatalf("preview = %+v", p)
	}
	if _, err := e.svc.PreviewSoftwareRule(e.ctx, core.SoftwareRule{Name: "x"}); !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "say how to detect it") {
		t.Fatal(err)
	}
}

// Settings stored by PatchOps-era clients (legacy rule patterns) are upgraded on load.
func TestLegacyStoredRules(t *testing.T) {
	e := newEnv(t, win("WINLEG0001", "10.0.26100.7171", func(r *core.SourceRecord) { r.Apps = apps("Okta Verify", "6") }))
	e.store.settings[core.SettingSoftwareRules] = []byte(`[{"id":"rule_okta_verify","name":"Okta Verify","mode":"required","severity":"high","macos":["Okta Verify"],"windows":["Okta Verify"]}]`)
	snap, err := e.svc.Snapshot(e.ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Rules) != 1 || snap.Rules[0].Tally["windows"]["installed"] != 1 {
		t.Fatalf("rules = %+v", snap.Rules)
	}
}

// Review F2-2: a viewer's ad-hoc query naming 25 groups pushed the "Finance"
// group of a configured dashboard past Intune's 25-condition limit (the
// combined list was sorted alphabetically), recomputed on every GET and
// wrote metric history.
func TestAdhocGroupsCannotCrowdOutConfigured(t *testing.T) {
	e := newEnv(t, win("WINGRPB001", "10.0.26100.7171", func(r *core.SourceRecord) { r.User.Email = "ana@x.com" }))
	e.sources.groups = core.UserGroups{"ana@x.com": {"Finance"}}
	e.sources.statuses = []core.SourceStatus{{Source: core.SourceIntune, Configured: true, Capabilities: []core.SourceCapability{{Name: "groups", State: "ok"}}}}
	admin := `e/ Device r/ ( e/ User r/ ( e/ Group f/ Name = "Finance" ) )`
	if _, err := e.svc.SaveDashboard(e.ctx, core.Dashboard{Name: "Fin", Widgets: []core.Widget{{Title: "F", Type: "number",
		Series: []core.WidgetSeries{{Label: "F", Query: admin}}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Snapshot(e.ctx, false); err != nil {
		t.Fatal(err)
	}
	list := ""
	for i := 0; i < 25; i++ {
		if i > 0 {
			list += ","
		}
		list += fmt.Sprintf("A%02d", i)
	}
	viewer := `e/ Device r/ ( e/ User r/ ( e/ Group f/ Name in (` + list + `) ) )`
	e.sources.records = append(e.sources.records, win("WINGRPB002", "10.0.26100.7171", nil)) // a fresh compute would write new points
	puts := e.store.puts
	asked := len(e.sources.asked)
	res, err := e.svc.Query(e.ctx, core.QueryRequest{Query: viewer})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.sources.asked) != asked+1 {
		t.Fatalf("ad-hoc groups not resolved: %d calls", len(e.sources.asked)-asked)
	}
	last := e.sources.asked[len(e.sources.asked)-1]
	if len(last) > 25 || len(last) == 0 || last[0].Value != "Finance" {
		t.Fatalf("configured group must come first within the 25-condition budget: %+v", last)
	}
	if !strings.Contains(res.Warning, "couldn't be resolved") {
		t.Fatalf("warning = %q (one ad-hoc group is over budget)", res.Warning)
	}
	if e.store.puts != puts {
		t.Fatalf("ad-hoc recompute wrote %d metric points", e.store.puts-puts)
	}
	// Fresh recomputes from GETs are rate-limited.
	if _, err := e.svc.Query(e.ctx, core.QueryRequest{Query: `e/ Device r/ ( e/ User r/ ( e/ Group f/ Name = "B01" ) )`}); err != nil {
		t.Fatal(err)
	}
	if len(e.sources.asked) != asked+1 {
		t.Fatal("second fresh recompute within the window")
	}
	e.clock.Advance(adhocFreshEvery)
	if _, err := e.svc.Query(e.ctx, core.QueryRequest{Query: `e/ Device r/ ( e/ User r/ ( e/ Group f/ Name = "B02" ) )`}); err != nil {
		t.Fatal(err)
	}
	if len(e.sources.asked) != asked+2 || e.sources.asked[asked+1][0].Value != "Finance" {
		t.Fatalf("asked = %+v", e.sources.asked[asked+1:])
	}
	// The configured group is still known and answered from the cache.
	res, err = e.svc.Query(e.ctx, core.QueryRequest{Query: admin})
	if err != nil || res.Count != 1 || res.Warning != "" {
		t.Fatalf("admin query = %+v %v", res, err)
	}
}

// Review F2-6: Jamf extension-attribute values sit under name/value(s), so
// key-name redaction left a "LAPS Password" attribute's value readable.
func TestDeviceRedactsSecretExtensionAttributes(t *testing.T) {
	m := mac("MACEA00001", "26.1", nil, func(r *core.SourceRecord) {
		r.Raw = json.RawMessage(`{"general":{"name":"MACEA00001"},"extensionAttributes":[
			{"definitionId":"1","name":"LAPS Password","values":["hunter2"]},
			{"definitionId":"2","name":"FileVault Recovery Key","value":"ABCD-EFGH"},
			{"definitionId":"3","name":"Department","values":["Finance"]},
			{"name":"Admin PIN","value":"1234"}]}`)
		r.ExtensionAttributes = []core.ExtensionAttribute{{Name: "LAPS Password", Value: "hunter2"}, {Name: "Department", Value: "Finance"}}
	})
	e := newEnv(t, m)
	snap, err := e.svc.Snapshot(e.ctx, false)
	if err != nil || len(snap.Devices) != 1 {
		t.Fatal(err)
	}
	d, err := e.svc.Device(e.ctx, snap.Devices[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(d.Raw[core.SourceJamf])
	for _, secret := range []string{"hunter2", "ABCD-EFGH", "1234"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("secret %q in raw record: %s", secret, raw)
		}
	}
	if !strings.Contains(raw, "Finance") || !strings.Contains(raw, "LAPS Password") {
		t.Fatalf("non-secret data removed: %s", raw)
	}
	for _, a := range d.ExtensionAttributes {
		if a.Value == "hunter2" {
			t.Fatal("secret extension attribute value returned")
		}
	}
	if snap.Devices[0].ExtensionAttributes[0].Value != "hunter2" && snap.Devices[0].ExtensionAttributes[1].Value != "hunter2" {
		t.Fatal("redaction must not modify the cached snapshot")
	}
}

func newGated(t *testing.T) (*gatedStore, *Service, *core.FixedClock) {
	t.Helper()
	seen := now.Add(-time.Hour)
	g := &gatedStore{fakeStore: newFakeStore()}
	g.devices = []core.Device{{ID: "d1", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled, SerialNumber: "WINMDM0001", LastSeenAt: &seen}}
	clock := core.NewFixedClock(now)
	svc, err := NewService(Config{Store: g, Clock: clock, Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	return g, svc, clock
}

// A panic in a background build is logged and reported as an error; it
// does not crash the server, and the next build after buildRetry works.
// Failed builds are retried at most every buildRetry, not on every read.
func TestBackgroundBuildPanicAndRetry(t *testing.T) {
	g, svc, clock := newGated(t)
	ctx := context.Background()
	g.mu.Lock()
	g.panics = true
	g.mu.Unlock()
	if _, err := svc.Summary(ctx); err == nil || !strings.Contains(err.Error(), "internal error") {
		t.Fatalf("first build panicked: %v", err)
	}
	waitIdle(svc)
	g.mu.Lock()
	g.panics = false
	g.mu.Unlock()
	if _, err := svc.Summary(ctx); err == nil || g.count() != 1 {
		t.Fatalf("within buildRetry: no new build (%d builds), the error is returned (%v)", g.count(), err)
	}
	clock.Advance(buildRetry)
	first, err := svc.Snapshot(ctx, false)
	if err != nil || first == nil || g.count() != 2 {
		t.Fatalf("after buildRetry: %v, %d builds", err, g.count())
	}
	// With a snapshot: a panicking rebuild keeps serving it, and reads
	// within buildRetry start no further builds.
	g.mu.Lock()
	g.panics = true
	g.mu.Unlock()
	svc.Invalidate()
	waitIdle(svc)
	for i := 0; i < 5; i++ {
		if snap, err := svc.Snapshot(ctx, false); err != nil || snap != first {
			t.Fatalf("read %d after a failed rebuild: %v", i, err)
		}
		svc.Invalidate()
		waitIdle(svc)
	}
	if n := g.count(); n != 3 {
		t.Fatalf("%d builds, want 3 (no retry within buildRetry)", n)
	}
	g.mu.Lock()
	g.panics = false
	g.mu.Unlock()
	clock.Advance(buildRetry)
	svc.Snapshot(ctx, false)
	waitIdle(svc)
	if snap, _ := svc.Snapshot(ctx, false); snap == first {
		t.Fatal("rebuilt after buildRetry")
	}
}

// Run's end cancels and waits for every background build, also one a
// reader started before Run, and no build starts afterwards.
func TestRunStopsAllBuilds(t *testing.T) {
	g, svc, _ := newGated(t)
	g.mu.Lock()
	g.gate = make(chan struct{}) // never opened: builds only end when cancelled
	g.mu.Unlock()
	readerDone := make(chan error, 1)
	go func() {
		_, err := svc.Summary(context.Background())
		readerDone <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); g.count() < 1 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		svc.Run(ctx)
		close(runDone)
	}()
	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop the reader's build")
	}
	if err := <-readerDone; err == nil {
		t.Fatal("the cancelled first build reports an error")
	}
	svc.Invalidate()
	svc.mu.Lock()
	building := svc.building
	svc.mu.Unlock()
	if building != nil || g.count() != 1 {
		t.Fatalf("a build started after Run ended (%d builds)", g.count())
	}
}
