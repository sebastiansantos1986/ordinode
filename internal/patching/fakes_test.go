package patching

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// memStore is a hand-written in-memory patching.Store.
type memStore struct {
	mu            sync.Mutex
	catalog       map[string]core.CatalogEntry
	rems          []core.Remediation
	plans         map[string]core.UpdatePlan
	actions       []core.NotificationAction // newest first
	notifications []core.AgentNotification
	snapshots     map[string][]core.InventorySnapshot
	metrics       map[string]map[string]core.MetricPoint
	puts          int
}

func newMemStore() *memStore {
	return &memStore{catalog: map[string]core.CatalogEntry{}, plans: map[string]core.UpdatePlan{},
		snapshots: map[string][]core.InventorySnapshot{}, metrics: map[string]map[string]core.MetricPoint{}}
}

func (m *memStore) CreateCatalogEntry(_ context.Context, e *core.CatalogEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.catalog {
		if x.ID == e.ID || x.Identity == e.Identity {
			return core.ErrConflict
		}
	}
	m.catalog[e.ID] = *e
	return nil
}
func (m *memStore) GetCatalogEntry(_ context.Context, id string) (*core.CatalogEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.catalog[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return &e, nil
}
func (m *memStore) GetCatalogEntryByIdentity(_ context.Context, identity string) (*core.CatalogEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.catalog {
		if e.Identity == identity {
			return &e, nil
		}
	}
	return nil, core.ErrNotFound
}
func (m *memStore) UpdateCatalogEntry(_ context.Context, e *core.CatalogEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.catalog[e.ID]
	if !ok {
		return core.ErrNotFound
	}
	n := *e
	n.CreatedAt = old.CreatedAt
	m.catalog[e.ID] = n
	return nil
}
func (m *memStore) DeleteCatalogEntry(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.catalog[id]; !ok {
		return core.ErrNotFound
	}
	delete(m.catalog, id)
	return nil
}
func (m *memStore) ListCatalogEntries(context.Context) ([]core.CatalogEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.CatalogEntry{}
	for _, e := range m.catalog {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}
func (m *memStore) CreateRemediation(_ context.Context, r *core.Remediation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rems = append([]core.Remediation{*r}, m.rems...)
	return nil
}
func (m *memStore) ListRemediations(_ context.Context, f core.RemediationFilter) ([]core.Remediation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.Remediation{}
	for _, r := range m.rems {
		if f.DeviceID == "" || r.DeviceID == f.DeviceID {
			out = append(out, r)
		}
	}
	return out, nil
}
func (m *memStore) CreateUpdatePlan(_ context.Context, p *core.UpdatePlan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.plans {
		if x.ID == p.ID || strings.EqualFold(x.Name, p.Name) {
			return core.ErrConflict
		}
	}
	m.plans[p.ID] = *p
	return nil
}
func (m *memStore) GetUpdatePlan(_ context.Context, id string) (*core.UpdatePlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.plans[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return &p, nil
}
func (m *memStore) UpdateUpdatePlan(_ context.Context, p *core.UpdatePlan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.plans[p.ID]
	if !ok {
		return core.ErrNotFound
	}
	n := *p
	n.CreatedAt = old.CreatedAt
	m.plans[p.ID] = n
	return nil
}
func (m *memStore) DeleteUpdatePlan(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.plans[id]; !ok {
		return core.ErrNotFound
	}
	delete(m.plans, id)
	return nil
}
func (m *memStore) ListUpdatePlans(context.Context) ([]core.UpdatePlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.UpdatePlan{}
	for _, p := range m.plans {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}
func (m *memStore) ListNotifications(_ context.Context, f core.NotificationFilter) ([]core.AgentNotification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.AgentNotification{}
	for _, n := range m.notifications {
		if f.DeviceID == "" || n.DeviceID == f.DeviceID {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return page(out, f.Page), nil
}
func (m *memStore) ListNotificationActions(_ context.Context, f core.NotificationActionFilter) ([]core.NotificationAction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.NotificationAction{}
	for _, a := range m.actions {
		if f.DeviceID == "" || a.DeviceID == f.DeviceID {
			out = append(out, a)
		}
	}
	return out, nil
}
func (m *memStore) ListInventorySnapshots(_ context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := append([]core.InventorySnapshot(nil), m.snapshots[deviceID]...)
	sort.Slice(all, func(i, j int) bool { return all[i].CollectedAt.After(all[j].CollectedAt) })
	return page(all, p), nil
}
func (m *memStore) PutMetricPoint(_ context.Context, p core.MetricPoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.metrics[p.Series] == nil {
		m.metrics[p.Series] = map[string]core.MetricPoint{}
	}
	m.metrics[p.Series][p.Date] = p
	m.puts++
	return nil
}
func (m *memStore) ListMetricPoints(_ context.Context, series, since string) ([]core.MetricPoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.MetricPoint{}
	for _, p := range m.metrics[series] {
		if p.Date >= since {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out, nil
}
func (m *memStore) PruneMetricPoints(_ context.Context, series string, keep int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var dates []string
	for d := range m.metrics[series] {
		dates = append(dates, d)
	}
	sort.Strings(dates)
	for len(dates) > keep {
		delete(m.metrics[series], dates[0])
		dates = dates[1:]
	}
	return nil
}
func (m *memStore) DeleteMetricSeries(_ context.Context, series string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.metrics, series)
	return nil
}

// fakePosture serves a fixed snapshot.
type fakePosture struct {
	core.PostureService
	snap core.PostureSnapshot
}

func (f *fakePosture) Snapshot(context.Context, bool) (*core.PostureSnapshot, error) {
	s := f.snap
	return &s, nil
}

func (f *fakePosture) Device(_ context.Context, id string) (*core.FleetDevice, error) {
	for i := range f.snap.Devices {
		if d := f.snap.Devices[i]; d.ID == id || (d.DeviceID != "" && d.DeviceID == id) {
			return &d, nil
		}
	}
	return nil, core.ErrNotFound
}

// fakeAudit records events.
type fakeAudit struct {
	mu     sync.Mutex
	events []core.AuditEvent
}

func (a *fakeAudit) Record(ctx context.Context, e core.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e.Actor == "" {
		e.Actor = core.ActorFromContext(ctx)
	}
	a.events = append(a.events, e)
	return nil
}
func (a *fakeAudit) List(context.Context, core.AuditFilter) ([]core.AuditEvent, error) {
	return nil, nil
}

func (a *fakeAudit) actions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, e := range a.events {
		out = append(out, e.Action)
	}
	return out
}

type seqIDs struct {
	mu sync.Mutex
	n  int
}

func (s *seqIDs) NewID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return fmt.Sprintf("id%04d", s.n)
}

type testEnv struct {
	svc     *Service
	store   *memStore
	posture *fakePosture
	audit   *fakeAudit
	clock   *core.FixedClock
}

func newEnv(t *testing.T, now time.Time, devices []core.FleetDevice, loc *time.Location) *testEnv {
	t.Helper()
	env := &testEnv{store: newMemStore(), posture: &fakePosture{snap: core.PostureSnapshot{GeneratedAt: now, Devices: devices}},
		audit: &fakeAudit{}, clock: core.NewFixedClock(now)}
	if loc == nil {
		loc = time.UTC
	}
	svc, err := NewService(Config{Store: env.store, Posture: env.posture, Audit: env.audit, Organization: "Example Org",
		Location: loc, Clock: env.clock, IDs: &seqIDs{}})
	if err != nil {
		t.Fatal(err)
	}
	env.svc = svc
	return env
}

// fakeEngine is a tiny stand-in for internal/posture/query supporting the
// forms the plan tests use:
//
//	e/ Software f/ Name = "X" | contains "X"
//	e/ Device f/ Hostname starts_with x | = x
//
// Anything else is a syntax error.
var (
	fakeAppRe = regexp.MustCompile(`^e/\s*(?:Software|App)\s+f/\s*Name\s+(=|contains)\s+"?([^"]*)"?$`)
	fakeDevRe = regexp.MustCompile(`^e/\s*Device\s+f/\s*Hostname\s+(=|starts_with)\s+"?([^"]*)"?$`)
	fakeBare  = regexp.MustCompile(`^e/\s*(?:Software|App)$`)
)

type fakeErr struct{ msg string }

func (e *fakeErr) Error() string { return e.msg }
func (e *fakeErr) Unwrap() error { return core.ErrInvalid }

func strMatch(op, have, want string) bool {
	have, want = strings.ToLower(have), strings.ToLower(want)
	switch op {
	case "=":
		return have == want
	case "contains":
		return strings.Contains(have, want)
	case "starts_with":
		return strings.HasPrefix(have, want)
	}
	return false
}

var fakeEngine = queryEngine{
	validate: func(src, entity string) error {
		if entity == "Device" {
			if !fakeDevRe.MatchString(src) {
				return &fakeErr{"Unknown field (at character 13)"}
			}
			return nil
		}
		if !fakeAppRe.MatchString(src) && !fakeBare.MatchString(src) {
			return &fakeErr{"Unknown field"}
		}
		return nil
	},
	app: func(src string, _ time.Time) (func(core.SourceApp) bool, error) {
		m := fakeAppRe.FindStringSubmatch(src)
		if m == nil {
			return nil, &fakeErr{"bad app clause"}
		}
		return func(a core.SourceApp) bool { return strMatch(m[1], a.Name, m[2]) }, nil
	},
	device: func(src string, _ time.Time) (func(*core.FleetDevice) bool, error) {
		m := fakeDevRe.FindStringSubmatch(src)
		if m == nil {
			return nil, &fakeErr{"bad device query"}
		}
		return func(d *core.FleetDevice) bool { return strMatch(m[1], d.Hostname, m[2]) }, nil
	},
}

// withEngine runs the test body with the fake query engine ("fake") and
// with the real one ("query"; skipped while M1's query package is a stub).
func withEngine(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	t.Run("fake", func(t *testing.T) {
		engine = fakeEngine
		defer func() { engine = realEngine }()
		body(t)
	})
	t.Run("query", func(t *testing.T) {
		engine = realEngine
		body(t)
	})
}
