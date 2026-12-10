package connectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// memStore is an in-test Store.
type memStore struct {
	mu      sync.Mutex
	records map[core.SourceKind][]core.SourceRecord
	states  map[core.SourceKind]core.SourceState
	failPut bool
}

func newMemStore() *memStore {
	return &memStore{records: map[core.SourceKind][]core.SourceRecord{}, states: map[core.SourceKind]core.SourceState{}}
}

func (m *memStore) ReplaceSourceRecords(ctx context.Context, source core.SourceKind, records []core.SourceRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !source.External() {
		return core.ErrInvalid
	}
	for _, r := range records {
		if r.Source != source {
			return core.ErrInvalid
		}
	}
	if m.failPut {
		return errors.New("disk full")
	}
	m.records[source] = append([]core.SourceRecord(nil), records...)
	return nil
}

func (m *memStore) ListSourceRecords(ctx context.Context, source core.SourceKind) ([]core.SourceRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.SourceRecord
	for k, recs := range m.records {
		if source == "" || k == source {
			out = append(out, recs...)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].SourceID < out[j].SourceID
	})
	return out, nil
}

func (m *memStore) GetSourceState(ctx context.Context, source core.SourceKind) (*core.SourceState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[source]
	if !ok {
		return nil, core.ErrNotFound
	}
	return &st, nil
}

func (m *memStore) PutSourceState(ctx context.Context, s *core.SourceState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[s.Source] = *s
	return nil
}

// fakeConnector is an in-test SourceConnector.
type fakeConnector struct {
	kind core.SourceKind

	mu       sync.Mutex
	calls    int
	fulls    []bool
	fail     error
	records  []core.SourceRecord
	imported []byte
	block    chan struct{} // when set, Collect waits on it (or ctx)
	panicMsg string
	cap      *Capability
	groups   core.UserGroups
}

func newFake(kind core.SourceKind, serials ...string) *fakeConnector {
	f := &fakeConnector{kind: kind, cap: NewCapability("devices", "Devices", "Read")}
	for _, s := range serials {
		f.records = append(f.records, core.SourceRecord{SourceID: s, SerialNumber: s, Platform: "macos"})
	}
	return f
}

func (f *fakeConnector) Kind() core.SourceKind { return f.kind }
func (f *fakeConnector) Label() string         { return "Fake " + string(f.kind) }
func (f *fakeConnector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	f.mu.Lock()
	f.calls++
	f.fulls = append(f.fulls, full)
	block, fail, recs, pm := f.block, f.fail, f.records, f.panicMsg
	f.mu.Unlock()
	if progress != nil {
		progress("Devices 1")
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if pm != "" {
		panic(pm)
	}
	f.cap.Begin()
	if fail != nil {
		f.cap.Finish(core.SourceStateError, fail.Error(), time.Now())
		return nil, fail
	}
	for _, r := range recs {
		f.cap.Observe(r)
	}
	f.cap.Finish(core.SourceStateOK, "", time.Now())
	return append([]core.SourceRecord(nil), recs...), nil
}
func (f *fakeConnector) Capabilities() []core.SourceCapability {
	return []core.SourceCapability{f.cap.Snapshot()}
}
func (f *fakeConnector) ExportState() ([]byte, error) { return []byte(`{"cursor":"x"}`), nil }
func (f *fakeConnector) ImportState(b []byte) error {
	f.mu.Lock()
	f.imported = append([]byte(nil), b...)
	f.mu.Unlock()
	return nil
}
func (f *fakeConnector) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}
func (f *fakeConnector) set(fn func(f *fakeConnector)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

type groupFake struct {
	*fakeConnector
	asked [][]core.GroupCondition
}

func (g *groupFake) ResolveGroups(ctx context.Context, wanted []core.GroupCondition) (core.UserGroups, error) {
	g.asked = append(g.asked, wanted)
	return core.UserGroups{"a@example.com": {"GRP"}}, nil
}

var t0 = time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)

func newSvc(t *testing.T, store *memStore, clock *core.FixedClock, conns ...core.SourceConnector) *Service {
	t.Helper()
	s, err := NewService(Config{Store: store, Connectors: conns, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func status(t *testing.T, s *Service, k core.SourceKind) core.SourceStatus {
	t.Helper()
	st, err := s.Status(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	return *st
}

func TestNewServiceValidation(t *testing.T) {
	store := newMemStore()
	if _, err := NewService(Config{Store: store, Connectors: []core.SourceConnector{newFake(core.SourceJamf), newFake(core.SourceJamf)}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("duplicate kinds: %v", err)
	}
	if _, err := NewService(Config{Store: store, Connectors: []core.SourceConnector{newFake(core.SourceMDM)}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("non-external kind: %v", err)
	}
	s, err := NewService(Config{Store: store, Interval: time.Minute})
	if err != nil || s.cfg.Interval != 5*time.Minute || s.cfg.RetryAfter != 5*time.Minute {
		t.Fatalf("err=%v interval=%v", err, s.cfg.Interval)
	}
}

func TestStatusesOrderAndNotConfigured(t *testing.T) {
	s := newSvc(t, newMemStore(), core.NewFixedClock(t0), newFake(core.SourceJamf))
	sts, err := s.Statuses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, st := range sts {
		got = append(got, string(st.Source)+"="+st.State)
	}
	if strings.Join(got, ",") != "crowdstrike=not_configured,jamf=pending,intune=not_configured" {
		t.Fatal(got)
	}
	if sts[0].Label != "CrowdStrike Falcon" || sts[1].Label != "Fake jamf" || !sts[1].Configured || sts[0].Configured {
		t.Fatalf("%+v", sts)
	}
	if _, err := s.Status(context.Background(), core.SourceMDM); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.Status(context.Background(), "nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSyncStoresRecordsStateAndNotifies(t *testing.T) {
	store := newMemStore()
	clock := core.NewFixedClock(t0)
	jamf := newFake(core.SourceJamf, "MACA00001", "MACA00002")
	var synced []core.SourceKind
	var mu sync.Mutex
	s, _ := NewService(Config{Store: store, Connectors: []core.SourceConnector{jamf}, Clock: clock,
		OnSynced: func(k core.SourceKind) { mu.Lock(); synced = append(synced, k); mu.Unlock() }})
	if err := s.Sync(context.Background(), core.SyncRequest{Wait: true, Full: true}); err != nil {
		t.Fatal(err)
	}
	st := status(t, s, core.SourceJamf)
	if st.State != core.SourceStateOK || st.DeviceCount != 2 || st.SyncedAt == nil || !st.SyncedAt.Equal(t0) || st.Progress != "" {
		t.Fatalf("%+v", st)
	}
	if len(st.Capabilities) != 1 || st.Capabilities[0].Count != 2 {
		t.Fatalf("caps %+v", st.Capabilities)
	}
	recs, _ := s.Records(context.Background())
	if len(recs) != 2 || recs[0].Source != core.SourceJamf {
		t.Fatalf("records %+v", recs)
	}
	saved, err := store.GetSourceState(context.Background(), core.SourceJamf)
	if err != nil || string(saved.ConnectorState) != `{"cursor":"x"}` || saved.Status.State != "ok" || len(saved.Status.Capabilities) != 1 {
		t.Fatalf("saved %+v err %v", saved, err)
	}
	if len(synced) != 1 || synced[0] != core.SourceJamf || !jamf.fulls[0] {
		t.Fatalf("synced %v fulls %v", synced, jamf.fulls)
	}
	if s.Syncing() {
		t.Fatal("still syncing")
	}
}

func TestSyncFailureKeepsRecordsAsStale(t *testing.T) {
	store := newMemStore()
	clock := core.NewFixedClock(t0)
	jamf := newFake(core.SourceJamf, "MACB00001")
	intune := newFake(core.SourceIntune, "WINB00001")
	intune.fail = &Error{Source: "Intune", Status: 401, Msg: "credentials were rejected"}
	var notified []core.SourceKind
	s, _ := NewService(Config{Store: store, Connectors: []core.SourceConnector{jamf, intune}, Clock: clock,
		OnSynced: func(k core.SourceKind) { notified = append(notified, k) }})
	ctx := context.Background()
	if err := s.Sync(ctx, core.SyncRequest{Wait: true}); err != nil {
		t.Fatal(err)
	}
	if st := status(t, s, core.SourceIntune); st.State != core.SourceStateError || !strings.Contains(st.Error, "rejected") || st.AttemptedAt == nil {
		t.Fatalf("intune %+v", st)
	}
	jamf.set(func(f *fakeConnector) { f.fail = errors.New("Jamf: credentials were rejected") })
	clock.Set(t0.Add(time.Hour))
	if err := s.Sync(ctx, core.SyncRequest{Source: core.SourceJamf, Wait: true}); err != nil {
		t.Fatal(err)
	}
	st := status(t, s, core.SourceJamf)
	if st.State != core.SourceStateStale || !strings.Contains(st.Error, "rejected") || st.DeviceCount != 1 || !st.SyncedAt.Equal(t0) {
		t.Fatalf("jamf %+v", st)
	}
	recs, _ := s.Records(ctx)
	if len(recs) != 1 || recs[0].SerialNumber != "MACB00001" {
		t.Fatalf("previous records must be kept: %+v", recs)
	}
	if fmt.Sprint(notified) != "[jamf]" {
		t.Fatalf("OnSynced only after success: %v", notified)
	}
	// A store failure counts as a failed sync too.
	jamf.set(func(f *fakeConnector) { f.fail = nil })
	store.failPut = true
	_ = s.Sync(ctx, core.SyncRequest{Source: core.SourceJamf, Wait: true})
	if st := status(t, s, core.SourceJamf); st.State != core.SourceStateStale || !strings.Contains(st.Error, "disk full") {
		t.Fatalf("%+v", st)
	}
}

func TestSyncRequestValidation(t *testing.T) {
	s := newSvc(t, newMemStore(), core.NewFixedClock(t0), newFake(core.SourceJamf))
	ctx := context.Background()
	for _, src := range []core.SourceKind{"nope", core.SourceMDM, core.SourceIntune} {
		if err := s.Sync(ctx, core.SyncRequest{Source: src}); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %v", src, err)
		}
	}
	empty := newSvc(t, newMemStore(), core.NewFixedClock(t0))
	if err := empty.Sync(ctx, core.SyncRequest{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	if g, err := empty.UserGroups(ctx, []core.GroupCondition{{Op: "=", Value: "x"}}); g != nil || err != nil {
		t.Fatal("UserGroups without Intune must be nil, nil")
	}
}

func TestSyncInBackgroundAndNoDoubleRun(t *testing.T) {
	store := newMemStore()
	jamf := newFake(core.SourceJamf, "MACC00001")
	jamf.block = make(chan struct{})
	s := newSvc(t, store, core.NewFixedClock(t0), jamf)
	ctx := context.Background()
	if err := s.Sync(ctx, core.SyncRequest{}); err != nil {
		t.Fatal(err)
	}
	if !s.Syncing() {
		t.Fatal("must be syncing")
	}
	waitFor(t, func() bool { return status(t, s, core.SourceJamf).Progress == "Devices 1" })
	if st := status(t, s, core.SourceJamf); st.State != core.SourceStateSyncing {
		t.Fatalf("%+v", st)
	}
	_ = s.Sync(ctx, core.SyncRequest{}) // already running: not started twice
	waitCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := s.Sync(waitCtx, core.SyncRequest{Wait: true}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait honours ctx: %v", err)
	}
	close(jamf.block)
	waitFor(t, func() bool { return !s.Syncing() })
	if err := s.Sync(ctx, core.SyncRequest{Wait: true}); err != nil {
		t.Fatal(err)
	}
	if jamf.count() != 2 { // the first run, then one more after it finished
		t.Fatalf("calls = %d", jamf.count())
	}
}

func TestConnectorPanicBecomesError(t *testing.T) {
	jamf := newFake(core.SourceJamf)
	jamf.panicMsg = "boom"
	s := newSvc(t, newMemStore(), core.NewFixedClock(t0), jamf)
	_ = s.Sync(context.Background(), core.SyncRequest{Wait: true})
	if st := status(t, s, core.SourceJamf); st.State != core.SourceStateError || !strings.Contains(st.Error, "internal error") {
		t.Fatalf("%+v", st)
	}
}

func TestSchedulerDueAndRetryBackoff(t *testing.T) {
	store := newMemStore()
	clock := core.NewFixedClock(t0)
	jamf := newFake(core.SourceJamf, "MACD00001")
	s, _ := NewService(Config{Store: store, Connectors: []core.SourceConnector{jamf}, Clock: clock, Interval: 30 * time.Minute})
	wait := func(chs []chan struct{}) {
		for _, ch := range chs {
			<-ch
		}
	}
	wait(s.runDue(false)) // never synced: due
	wait(s.runDue(false)) // just synced: not due
	if jamf.count() != 1 {
		t.Fatalf("calls %d", jamf.count())
	}
	clock.Set(t0.Add(31 * time.Minute))
	jamf.set(func(f *fakeConnector) { f.fail = errors.New("down") })
	wait(s.runDue(false))
	if jamf.count() != 2 || status(t, s, core.SourceJamf).State != core.SourceStateStale {
		t.Fatal("interval elapsed: due, then stale")
	}
	clock.Set(t0.Add(34 * time.Minute)) // 3 min after failure: back off
	wait(s.runDue(false))
	if jamf.count() != 2 {
		t.Fatal("must back off 5 minutes after a failure")
	}
	clock.Set(t0.Add(36*time.Minute + time.Second))
	wait(s.runDue(false))
	if jamf.count() != 3 {
		t.Fatal("retry after the back-off")
	}
}

func TestStartLoadsStateAndStops(t *testing.T) {
	store := newMemStore()
	clock := core.NewFixedClock(t0)
	ctx := context.Background()

	// First process: sync once and persist.
	first := newFake(core.SourceJamf, "MACE00001")
	s1 := newSvc(t, store, clock, first)
	if err := s1.Sync(ctx, core.SyncRequest{Wait: true}); err != nil {
		t.Fatal(err)
	}

	// Restart within the interval: data is served from the store without
	// re-downloading; connector state is imported; capabilities restored.
	clock.Set(t0.Add(time.Minute))
	second := newFake(core.SourceJamf, "MACE00001")
	var logs bytes.Buffer
	s2, _ := NewService(Config{Store: store, Connectors: []core.SourceConnector{second}, Clock: clock,
		Log: slog.New(slog.NewTextHandler(&logs, nil))})
	s2.tick = 5 * time.Millisecond
	stop := s2.Start(ctx)
	st := status(t, s2, core.SourceJamf)
	if st.State != core.SourceStateOK || st.DeviceCount != 1 || !st.SyncedAt.Equal(t0) {
		t.Fatalf("loaded %+v", st)
	}
	if len(st.Capabilities) != 1 || st.Capabilities[0].Count != 1 || st.Capabilities[0].State != "ok" {
		t.Fatalf("restored capabilities %+v", st.Capabilities)
	}
	second.mu.Lock()
	imported := string(second.imported)
	second.mu.Unlock()
	if imported != `{"cursor":"x"}` {
		t.Fatalf("imported %q", imported)
	}
	time.Sleep(30 * time.Millisecond)
	if second.count() != 0 {
		t.Fatal("restart within the interval must not re-download")
	}
	// Once due, the scheduler syncs by itself.
	clock.Set(t0.Add(time.Hour))
	waitFor(t, func() bool { return second.count() >= 1 && !s2.Syncing() })
	stop()
	stop() // idempotent

	// stop cancels a running sync and waits for it.
	third := newFake(core.SourceJamf)
	third.block = make(chan struct{})
	clock.Set(t0.Add(3 * time.Hour))
	s3 := newSvc(t, store, clock, third)
	stop3 := s3.Start(ctx)
	waitFor(t, func() bool { return s3.Syncing() })
	stop3()
	if s3.Syncing() {
		t.Fatal("stop must wait for running syncs")
	}
	if err := s3.Sync(ctx, core.SyncRequest{}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("sync after stop: %v", err)
	}
	if !strings.Contains(logs.String(), "source sync") {
		t.Fatalf("logs: %s", logs.String())
	}
}

func TestUserGroupsDelegatesToIntune(t *testing.T) {
	g := &groupFake{fakeConnector: newFake(core.SourceIntune)}
	s := newSvc(t, newMemStore(), core.NewFixedClock(t0), g)
	got, err := s.UserGroups(context.Background(), []core.GroupCondition{{Op: "=", Value: "GRP"}})
	if err != nil || got["a@example.com"][0] != "GRP" || len(g.asked) != 1 {
		t.Fatalf("got %v err %v", got, err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Source syncs run one at a time: each holds a whole tenant's records and
// connector state in memory (the live server was OOM-killed with three
// large tenants syncing at once after a restart).
func TestSyncsRunOneAtATime(t *testing.T) {
	store := newMemStore()
	clock := core.NewFixedClock(t0)
	jamf, intune := newFake(core.SourceJamf, "J1"), newFake(core.SourceIntune, "I1")
	block := make(chan struct{})
	jamf.set(func(f *fakeConnector) { f.block = block })
	intune.set(func(f *fakeConnector) { f.block = block })
	s := newSvc(t, store, clock, jamf, intune)
	if err := s.Sync(context.Background(), core.SyncRequest{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for jamf.count()+intune.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := jamf.count() + intune.count(); n != 1 {
		t.Fatalf("%d collects running at once, want 1", n)
	}
	waiting := status(t, s, core.SourceJamf)
	if jamf.count() == 1 {
		waiting = status(t, s, core.SourceIntune)
	}
	if waiting.State != core.SourceStateSyncing || waiting.Progress != "Waiting for another source to finish syncing…" {
		t.Fatalf("waiting source: %+v", waiting)
	}
	close(block)
	if err := s.Sync(context.Background(), core.SyncRequest{Wait: true}); err != nil {
		t.Fatal(err)
	}
	if jamf.count() < 1 || intune.count() < 1 {
		t.Fatalf("collects: jamf %d, intune %d", jamf.count(), intune.count())
	}
	if st := status(t, s, core.SourceIntune); st.State != core.SourceStateOK {
		t.Fatalf("intune: %+v", st)
	}
}

// A sync waiting for the slot when the service stops ends without
// collecting or saving anything.
func TestSyncWaitingAtShutdown(t *testing.T) {
	store := newMemStore()
	jamf, intune := newFake(core.SourceJamf, "J1"), newFake(core.SourceIntune, "I1")
	block := make(chan struct{})
	jamf.set(func(f *fakeConnector) { f.block = block })
	intune.set(func(f *fakeConnector) { f.block = block })
	s := newSvc(t, store, core.NewFixedClock(t0), jamf, intune)
	stop := s.Start(context.Background())
	deadline := time.Now().Add(5 * time.Second)
	for jamf.count()+intune.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	stop() // cancels the running collect and the waiting sync
	if n := jamf.count() + intune.count(); n != 1 {
		t.Fatalf("%d collects ran", n)
	}
	waiting := core.SourceIntune
	if intune.count() == 1 {
		waiting = core.SourceJamf
	}
	if st := status(t, s, waiting); st.State != core.SourceStatePending || st.Progress != "" {
		t.Fatalf("waiting source after stop: %+v", st)
	}
}
