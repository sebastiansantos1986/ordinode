package posture

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// Store is the subset of core.FullStore the posture service reads/writes.
type Store interface {
	ListDevices(ctx context.Context, f core.DeviceFilter) ([]core.Device, error)
	ListInventorySnapshots(ctx context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error)
	ListAgents(ctx context.Context, f core.AgentFilter) ([]core.Agent, error)
	ListCatalogEntries(ctx context.Context) ([]core.CatalogEntry, error)
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
	PutMetricPoint(ctx context.Context, p core.MetricPoint) error
	ListMetricPoints(ctx context.Context, series, since string) ([]core.MetricPoint, error)
	PruneMetricPoints(ctx context.Context, series string, keep int) error
}

// Config configures NewService.
type Config struct {
	Store    Store                // required
	Sources  core.SourceService   // nil = no external sources
	Feeds    core.FeedService     // nil = no public feeds
	Intel    core.IntelService    // nil = no NVD app CVEs / EPSS
	Audit    core.AuditService    // nil = not audited (tests)
	Settings core.PostureSettings // zero fields -> defaults (14 days, 30 min, build 22000)
	// Location is the calendar of daily history points (nil -> time.Local).
	Location *time.Location
	Clock    core.Clock // nil -> core.SystemClock{}
	IDs      core.IDGenerator
	Log      *slog.Logger
}

// Limits and cache tuning.
const (
	cacheTTL = 5 * time.Minute
	// refreshEvery: Run rebuilds the snapshot this often (agents check in
	// every 2 minutes), so check-ins show up within about refreshEvery
	// and readers rarely find the snapshot older than cacheTTL. A build
	// of 1,600 devices takes ~1.5 s (BenchmarkServiceSnapshot).
	refreshEvery = 2 * time.Minute
	// saveWait bounds how long a configuration save waits for the
	// rebuild it triggers (see putSetting).
	saveWait = 10 * time.Second
	// buildRetry: after a failed background build, readers and
	// Invalidate start the next one only this much later (each build
	// reads the whole fleet; a store outage must not start one per page
	// load).
	buildRetry       = 30 * time.Second
	historyKeep      = 180
	maxRules         = 50
	maxPatches       = 100
	maxDashboards    = 50
	maxQueryLimit    = 1000
	defaultLimit     = 100
	maxVulnList      = 5000
	overviewApps     = 200
	appNamesPerOS    = 1500
	inventoryPerDev  = 100
	listPageSize     = core.MaxPageLimit
	maxAdhocGroupSrc = 20
	// maxGroupConds mirrors the Intune connector's 25-condition limit:
	// conditions from rules and dashboards always take the first slots,
	// ad-hoc queries only get what is left.
	maxGroupConds = 25
	// adhocFreshEvery rate-limits recomputes forced by ad-hoc GET queries.
	adhocFreshEvery = 30 * time.Second
)

// Service implements core.PostureService.
type Service struct {
	cfg Config

	computeMu sync.Mutex // one computation at a time

	mu          sync.Mutex
	snap        *core.PostureSnapshot
	snapAt      time.Time
	generation  int // bumped by Invalidate and every save
	connected   map[core.SourceKind]bool
	adhocGroups []string
	adhocFresh  time.Time // last recompute forced by an ad-hoc query
	missFresh   time.Time // last recompute forced by Device (device not in the snapshot)
	knownGroups map[string]bool
	snapStatic  string // staticKey of s.snap (see readSnapshot)
	// building is closed when the running background build ends (nil =
	// none runs); buildErr is the error of the last one, failedAt when
	// it failed (see buildRetry).
	building chan struct{}
	buildErr error
	failedAt time.Time
	// Background builds run with bgCtx (cancelled when Run ends) and are
	// counted in builds, so Run returns only after they stopped; stopped
	// is set then and no new background build starts.
	bgCtx    context.Context
	bgCancel context.CancelFunc
	builds   sync.WaitGroup
	stopped  bool
	// summary caches the snapshot-derived part of Summary for summaryOf.
	summary   *core.PostureSummaryView
	summaryOf *core.PostureSnapshot
	// compare caches compareScanners for compareOf.
	compare   *core.ScannerComparison
	compareOf *core.PostureSnapshot
}

var _ core.PostureService = (*Service)(nil)

// NewService validates cfg (Store required -> ErrInvalid).
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: posture: store is required", core.ErrInvalid)
	}
	if cfg.Settings.StaleDays <= 0 {
		cfg.Settings.StaleDays = 14
	}
	if cfg.Settings.SyncMinutes <= 0 {
		cfg.Settings.SyncMinutes = 30
	}
	if cfg.Settings.SyncMinutes < 5 {
		cfg.Settings.SyncMinutes = 5
	}
	if cfg.Settings.MinWindowsBuild <= 0 {
		cfg.Settings.MinWindowsBuild = 22000
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.IDs == nil {
		cfg.IDs = core.RandomIDs{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Service{cfg: cfg, knownGroups: map[string]bool{}}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	return s, nil
}

// Invalidate marks the cached snapshot out of date (called by the server
// after a source sync or feed refresh finishes and after a device is
// deleted or unenrolled, and by every configuration save) and starts a
// background rebuild. Readers keep getting the previous snapshot until
// that rebuild ends: a deleted device can be listed for one more rebuild
// (about 1.5 s on 1,600 devices), never longer. A rebuild that was
// already running when Invalidate was called read the old data, so it is
// followed by another one (see runBuilds).
func (s *Service) Invalidate() {
	s.mu.Lock()
	s.generation++
	if s.snap != nil {
		s.rebuildLocked()
	}
	s.mu.Unlock()
}

// Run keeps the snapshot warm until ctx ends: it starts a build at once,
// so the first page load after a restart finds one (or waits only for
// that build), then rebuilds every refreshEvery, before readers would find
// the snapshot older than cacheTTL. When ctx ends it cancels every
// background build (also those readers and Invalidate started), waits for
// them and starts no more; call it once.
func (s *Service) Run(ctx context.Context) {
	s.mu.Lock()
	s.rebuildLocked()
	s.mu.Unlock()
	t := time.NewTicker(refreshEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			s.stopped = true
			s.mu.Unlock()
			s.bgCancel()
			s.builds.Wait()
			return
		case <-t.C:
			s.mu.Lock()
			s.rebuildLocked()
			s.mu.Unlock()
		}
	}
}

// rebuildLocked starts a background build unless one is running and
// returns the channel closed when the build ends (s.mu held). This is the
// single flight of readers: however many find the snapshot stale, one
// build runs. It returns nil (no build) within buildRetry of a failed
// build and after Run ended.
func (s *Service) rebuildLocked() chan struct{} {
	if s.building != nil {
		return s.building
	}
	if s.stopped || s.buildErr != nil && s.now().Sub(s.failedAt) < buildRetry {
		return nil
	}
	ch := make(chan struct{})
	s.building = ch
	s.builds.Add(1)
	go s.runBuilds(s.bgCtx, ch)
	return ch
}

// build is snapshot(ctx, true) for background builds, with a panic
// turned into an error: a bug in one build must not take the server
// down; readers keep the previous snapshot.
func (s *Service) build(ctx context.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("posture: snapshot build failed: internal error")
			s.cfg.Log.Error("posture: snapshot build panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	snap, err := s.snapshot(ctx, true)
	if err == nil && snap != nil {
		// Warm the 3rd-party apps index (apprisk.go), so the first page
		// load after a build does not pay for it.
		appRiskFor(snap)
	}
	return err
}

// runBuilds builds snapshots until one finishes with no Invalidate (or
// save) during its run, so an invalidation is always followed by a build
// that started after it.
func (s *Service) runBuilds(ctx context.Context, done chan struct{}) {
	defer s.builds.Done()
	for {
		s.mu.Lock()
		gen := s.generation
		s.mu.Unlock()
		start := time.Now()
		err := s.build(ctx)
		if err != nil && ctx.Err() == nil {
			s.cfg.Log.Warn("posture: snapshot build failed; serving the previous one", "err", err)
		}
		s.mu.Lock()
		s.buildErr = err
		if err != nil {
			s.failedAt = s.now()
		}
		if err == nil && s.generation != gen && ctx.Err() == nil {
			s.mu.Unlock()
			continue
		}
		s.building = nil
		s.mu.Unlock()
		close(done)
		s.cfg.Log.Debug("posture: snapshot built", "took", time.Since(start), "err", err)
		return
	}
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now() }

func (s *Service) day(t time.Time) string { return t.In(s.cfg.Location).Format("2006-01-02") }

func (s *Service) audit(ctx context.Context, action, targetType, targetID string, details map[string]string) {
	if s.cfg.Audit == nil {
		return
	}
	if err := s.cfg.Audit.Record(ctx, core.AuditEvent{Action: action, TargetType: targetType, TargetID: targetID, Details: details}); err != nil {
		s.cfg.Log.Warn("posture: audit failed", "action", action, "err", err)
	}
}

// ---------------------------------------------------------------------------
// Configuration (rules, tracked patches, dashboards)

type fleetConfig struct {
	rules      []core.SoftwareRule
	patches    []core.TrackedPatch
	dashboards []core.Dashboard
}

func (s *Service) getSetting(ctx context.Context, key string) ([]byte, bool, error) {
	b, err := s.cfg.Store.GetSetting(ctx, key)
	if errors.Is(err, core.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

func (s *Service) loadConfig(ctx context.Context) (*fleetConfig, error) {
	c := &fleetConfig{}
	b, ok, err := s.getSetting(ctx, core.SettingSoftwareRules)
	if err != nil {
		return nil, err
	}
	if ok {
		if c.rules, err = DecodeSoftwareRules(b); err != nil {
			s.cfg.Log.Warn("posture: stored software rules unreadable, using defaults", "err", err)
			c.rules = DefaultSoftwareRules()
		}
	} else {
		c.rules = DefaultSoftwareRules()
	}
	c.patches = []core.TrackedPatch{}
	if b, ok, err = s.getSetting(ctx, core.SettingTrackedPatches); err != nil {
		return nil, err
	} else if ok {
		var list []core.TrackedPatch
		if json.Unmarshal(b, &list) == nil {
			for _, p := range list {
				if p, err := SanitizeTrackedPatch(p); err == nil {
					c.patches = append(c.patches, p)
				}
			}
		}
	}
	if b, ok, err = s.getSetting(ctx, core.SettingDashboards); err != nil {
		return nil, err
	} else if ok && json.Unmarshal(b, &c.dashboards) == nil {
		if c.dashboards == nil {
			c.dashboards = []core.Dashboard{}
		}
	} else {
		c.dashboards = DefaultDashboards(c.rules)
	}
	return c, nil
}

func (s *Service) putSetting(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.PutSetting(ctx, key, b, s.now()); err != nil {
		return err
	}
	s.Invalidate()
	// The saving admin's next page (Device rules, Dashboards) should show
	// the change, so a save waits for the rebuild it started, up to
	// saveWait; readers get the previous snapshot meanwhile.
	s.mu.Lock()
	ch := s.building
	s.mu.Unlock()
	if ch != nil {
		t := time.NewTimer(saveWait)
		defer t.Stop()
		select {
		case <-ch:
		case <-t.C:
		case <-ctx.Done():
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Snapshot

func (s *Service) listDevices(ctx context.Context) ([]core.Device, error) {
	var out []core.Device
	for offset := 0; ; offset += listPageSize {
		page, err := s.cfg.Store.ListDevices(ctx, core.DeviceFilter{Page: core.Page{Limit: listPageSize, Offset: offset}})
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < listPageSize {
			return out, nil
		}
	}
}

func (s *Service) listAgents(ctx context.Context) ([]core.Agent, error) {
	var out []core.Agent
	for offset := 0; ; offset += listPageSize {
		page, err := s.cfg.Store.ListAgents(ctx, core.AgentFilter{Status: core.AgentStatusActive, Page: core.Page{Limit: listPageSize, Offset: offset}})
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < listPageSize {
			return out, nil
		}
	}
}

// latestInventory returns every device's inventory window in one store
// call (core.PostureInventoryLister: the same snapshots as one
// ListInventorySnapshots(id, inventoryPerDev) per device, app lists only
// where MDMRecords / AgentRecords read them), or nil when the store
// cannot (then the caller lists each device's snapshots). MDMRecords
// takes each field from the newest snapshot that has it, so it needs the
// whole window, not only the newest snapshot per source: DeviceInformation
// snapshots can be partial (Windows DevInfo-only, macOS custom queries).
func (s *Service) latestInventory(ctx context.Context) (map[string][]core.InventorySnapshot, error) {
	l, ok := s.cfg.Store.(core.PostureInventoryLister)
	if !ok {
		return nil, nil
	}
	m, err := l.PostureInventory(ctx, inventoryPerDev)
	if m == nil && err == nil {
		m = map[string][]core.InventorySnapshot{}
	}
	return m, err
}

// Snapshot implements core.PostureService. fresh (Sync now) builds a new
// snapshot and waits for it; otherwise it is readSnapshot: the cached
// snapshot, never waiting for a rebuild once one exists (issue #12).
func (s *Service) Snapshot(ctx context.Context, fresh bool) (*core.PostureSnapshot, error) {
	if fresh {
		return s.snapshot(ctx, true)
	}
	return s.readSnapshot(ctx)
}

// snapshot computes a snapshot and caches it; history=false skips the
// metric history writes (recomputes forced by ad-hoc queries). Builds are
// serialized, and each reads the store after the previous one ended, so
// the last one cached is the newest.
func (s *Service) snapshot(ctx context.Context, history bool) (*core.PostureSnapshot, error) {
	s.computeMu.Lock()
	defer s.computeMu.Unlock()

	devices, err := s.listDevices(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := s.listAgents(ctx)
	if err != nil {
		return nil, err
	}
	catalog, err := s.cfg.Store.ListCatalogEntries(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	s.mu.Lock()
	static := staticKey(catalog, s.generation)
	adhoc := append([]string(nil), s.adhocGroups...)
	s.mu.Unlock()

	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	in := Input{Now: now, Settings: s.cfg.Settings, Catalog: catalog, Rules: cfg.rules, Patches: cfg.patches,
		DeviceIDs: map[string]string{}, DeviceStatuses: map[string]core.DeviceStatus{}, Connected: map[core.SourceKind]bool{}}

	latest, err := s.latestInventory(ctx)
	if err != nil {
		return nil, err
	}
	inventory := map[string][]core.InventorySnapshot{}
	agentInv := map[string]*core.InventorySnapshot{}
	for _, d := range devices {
		in.DeviceStatuses[d.ID] = d.Status
		if d.Status == core.DeviceStatusUnenrolled {
			continue
		}
		snaps := latest[d.ID]
		if latest == nil {
			if snaps, err = s.cfg.Store.ListInventorySnapshots(ctx, d.ID, core.Page{Limit: inventoryPerDev}); err != nil {
				return nil, err
			}
		}
		inventory[d.ID] = snaps
		in.DeviceIDs["mdm:"+d.ID] = d.ID
	}
	for _, a := range agents {
		in.DeviceIDs["agent:"+a.ID] = a.DeviceID
		if _, done := agentInv[a.DeviceID]; done {
			continue
		}
		snaps, ok := inventory[a.DeviceID]
		if !ok && latest != nil {
			snaps = latest[a.DeviceID]
		} else if !ok {
			if snaps, err = s.cfg.Store.ListInventorySnapshots(ctx, a.DeviceID, core.Page{Limit: inventoryPerDev}); err != nil {
				return nil, err
			}
		}
		for i := range snaps {
			if snaps[i].Source == core.InventorySourceAgent {
				snap := snaps[i]
				agentInv[a.DeviceID] = &snap
				break
			}
		}
	}
	records := append(MDMRecords(devices, inventory), AgentRecords(agents, agentInv)...)

	if s.cfg.Sources != nil {
		ext, err := s.cfg.Sources.Records(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range ext {
			if r.Source.External() {
				records = append(records, r)
				in.Connected[r.Source] = true
			}
		}
		if statuses, err := s.cfg.Sources.Statuses(ctx); err == nil {
			for _, st := range statuses {
				if st.SyncedAt != nil {
					in.Connected[st.Source] = true
				}
			}
		}
		var sources []string
		for _, d := range cfg.dashboards {
			for _, w := range d.Widgets {
				for _, se := range w.Series {
					sources = append(sources, se.Query)
				}
			}
		}
		for _, r := range cfg.rules {
			sources = append(sources, r.Scope)
		}
		wanted := query.PrioritizedGroups(sources, adhoc, maxGroupConds)
		if len(wanted) > 0 {
			groups, err := s.cfg.Sources.UserGroups(ctx, wanted)
			if err != nil {
				s.cfg.Log.Warn("posture: group membership unavailable", "err", err)
			}
			in.UserGroups = groups
		}
		s.mu.Lock()
		s.knownGroups = map[string]bool{}
		for _, w := range wanted[:min(len(wanted), maxGroupConds)] {
			s.knownGroups[w.Op+"|"+strings.ToLower(w.Value)] = true
		}
		s.mu.Unlock()
	}
	if s.cfg.Feeds != nil && s.cfg.Feeds.Ready() {
		in.Feeds = s.cfg.Feeds
		in.Published = s.cfg.Feeds.Baselines()
	}
	if s.cfg.Intel != nil && s.cfg.Intel.Ready() {
		in.Intel = s.cfg.Intel
	}
	in.AgentStaleAfter = 3 * 900 * time.Second
	if b, ok, err := s.getSetting(ctx, core.SettingAgentPolicy); err == nil && ok {
		var p core.AgentPolicy
		if json.Unmarshal(b, &p) == nil && p.InventoryIntervalSeconds > 0 {
			in.AgentStaleAfter = 3 * time.Duration(p.InventoryIntervalSeconds) * time.Second
		}
	}

	snap, err := Compute(records, in)
	if err != nil {
		return nil, err
	}
	if history {
		s.recordHistory(ctx, snap)
		s.recordQueryHistory(ctx, snap, cfg)
	}

	s.mu.Lock()
	s.snap, s.snapAt, s.snapStatic, s.connected = snap, now, static, in.Connected
	// Any successful build (also a synchronous one from Sync now) ends the
	// retry wait after a failed background build.
	s.buildErr, s.failedAt = nil, time.Time{}
	s.mu.Unlock()
	return snap, nil
}

func (s *Service) recordHistory(ctx context.Context, snap *core.PostureSnapshot) {
	if snap.Summary.Devices == 0 || snap.Summary.Score == nil {
		return
	}
	day := s.day(snap.GeneratedAt)
	point := core.PostureHistoryPoint{Date: day, Score: *snap.Summary.Score, Devices: snap.Summary.Devices,
		Critical: snap.Summary.ByRisk["critical"], High: snap.Summary.ByRisk["high"]}
	value, _ := json.Marshal(point)
	s.putPoint(ctx, core.MetricSeriesPosture, day, value)
}

// putPoint upserts today's point unless it is unchanged, then prunes.
func (s *Service) putPoint(ctx context.Context, series, day string, value []byte) {
	existing, err := s.cfg.Store.ListMetricPoints(ctx, series, day)
	if err == nil {
		for _, p := range existing {
			if p.Date == day && jsonEqual(p.Value, value) {
				return
			}
		}
	}
	if err := s.cfg.Store.PutMetricPoint(ctx, core.MetricPoint{Series: series, Date: day, Value: value}); err != nil {
		s.cfg.Log.Warn("posture: history write failed", "series", series, "err", err)
		return
	}
	if err := s.cfg.Store.PruneMetricPoints(ctx, series, historyKeep); err != nil {
		s.cfg.Log.Warn("posture: history prune failed", "series", series, "err", err)
	}
}

func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return string(xb) == string(yb)
}

// QuerySeries is the metric series name of a dashboard query.
func QuerySeries(q string) string {
	sum := sha256.Sum256([]byte(query.Normalize(q)))
	return core.MetricSeriesQueryPrefix + hex.EncodeToString(sum[:])
}

func (s *Service) recordQueryHistory(ctx context.Context, snap *core.PostureSnapshot, cfg *fleetConfig) {
	day := s.day(snap.GeneratedAt)
	done := map[string]bool{}
	for _, d := range cfg.dashboards {
		for _, w := range d.Widgets {
			for _, se := range w.Series {
				key := query.Normalize(se.Query)
				if done[key] {
					continue
				}
				done[key] = true
				q, err := query.Parse(key)
				if err != nil {
					continue // shown as an error on its widget
				}
				value, _ := json.Marshal(map[string]int{"count": len(query.Run(q, snap.Devices, snap.GeneratedAt))})
				s.putPoint(ctx, QuerySeries(key), day, value)
			}
		}
	}
}

func (s *Service) trend(ctx context.Context, q string) []core.TrendPoint {
	points, err := s.cfg.Store.ListMetricPoints(ctx, QuerySeries(q), "")
	if err != nil {
		return nil
	}
	out := []core.TrendPoint{}
	for _, p := range points {
		var v struct {
			Count int `json:"count"`
		}
		if json.Unmarshal(p.Value, &v) == nil {
			out = append(out, core.TrendPoint{Date: p.Date, Count: v.Count})
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Overview, device, CSV, vulnerabilities

func (s *Service) history(ctx context.Context) []core.PostureHistoryPoint {
	out := []core.PostureHistoryPoint{}
	points, err := s.cfg.Store.ListMetricPoints(ctx, core.MetricSeriesPosture, "")
	if err != nil {
		return out
	}
	for _, p := range points {
		var h core.PostureHistoryPoint
		if json.Unmarshal(p.Value, &h) == nil {
			out = append(out, h)
		}
	}
	return out
}

// Overview implements core.PostureService.
func (s *Service) Overview(ctx context.Context) (*core.PostureOverview, error) {
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	o := &core.PostureOverview{GeneratedAt: snap.GeneratedAt, Settings: s.cfg.Settings, Summary: snap.Summary, Coverage: snap.Coverage,
		Baselines: snap.Baselines, TopRisks: snap.TopRisks, OS: snap.OS, Trend: s.history(ctx)}
	o.Apps = snap.Apps[:min(overviewApps, len(snap.Apps))]
	o.Syncing, o.FeedsProgress, o.Sources = s.liveStatus(ctx, snap)
	o.Devices = make([]core.FleetDeviceSummary, len(snap.Devices))
	for i := range snap.Devices {
		o.Devices[i] = Summarize(&snap.Devices[i])
	}
	return o, nil
}

// liveStatus is the part of Overview and Summary that is not cached with
// the snapshot: sync state, feed progress and source statuses (the
// configured sources, then Ordinode MDM and Agent).
func (s *Service) liveStatus(ctx context.Context, snap *core.PostureSnapshot) (syncing bool, progress string, sources []core.SourceStatus) {
	sources = []core.SourceStatus{}
	if s.cfg.Sources != nil {
		syncing = s.cfg.Sources.Syncing()
		if st, err := s.cfg.Sources.Statuses(ctx); err == nil {
			sources = append(sources, st...)
		}
	}
	if s.cfg.Feeds != nil && s.cfg.Feeds.Refreshing() {
		progress = s.cfg.Feeds.Progress()
	}
	generated := snap.GeneratedAt
	sources = append(sources,
		core.SourceStatus{Source: core.SourceMDM, Label: "Ordinode MDM", Configured: true, State: core.SourceStateOK, DeviceCount: snap.Coverage.InMDM, SyncedAt: &generated},
		core.SourceStatus{Source: core.SourceAgent, Label: "Ordinode Agent", Configured: true, State: core.SourceStateOK, DeviceCount: snap.Coverage.WithAgent, SyncedAt: &generated})
	return syncing, progress, sources
}

// Device implements core.PostureService. A device missing from the
// cached snapshot (enrolled since it was built) triggers one synchronous
// build, at most once per adhocFreshEvery, so its page does not answer
// 404 until the next background rebuild.
func (s *Service) Device(ctx context.Context, id string) (*core.FleetDevice, error) {
	snap, err := s.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	d := findDevice(snap, id)
	if d == nil {
		s.mu.Lock()
		fresh := false
		if now := s.now(); s.missFresh.IsZero() || now.Sub(s.missFresh) >= adhocFreshEvery {
			s.missFresh, fresh = now, true
		}
		s.mu.Unlock()
		if fresh {
			if snap, err = s.snapshot(ctx, false); err != nil {
				return nil, err
			}
			d = findDevice(snap, id)
		}
	}
	if d != nil {
		if len(d.ExtensionAttributes) > 0 {
			attrs := make([]core.ExtensionAttribute, len(d.ExtensionAttributes))
			for i, a := range d.ExtensionAttributes {
				if reSecretAttr.MatchString(a.Name) && a.Value != "" {
					a.Value = "[redacted]"
				}
				attrs[i] = a
			}
			d.ExtensionAttributes = attrs
		}
		if d.Raw != nil {
			raw := make(map[core.SourceKind]json.RawMessage, len(d.Raw))
			for k, v := range d.Raw {
				raw[k] = RedactJSON(v)
			}
			d.Raw = raw
		}
		return d, nil
	}
	return nil, fmt.Errorf("%w: posture device %q", core.ErrNotFound, id)
}

// findDevice returns a copy of the snapshot device with FleetDevice.ID or
// Ordinode Device.ID id (nil when absent).
func findDevice(snap *core.PostureSnapshot, id string) *core.FleetDevice {
	for i := range snap.Devices {
		if d := snap.Devices[i]; d.ID == id || d.DeviceID != "" && d.DeviceID == id {
			return &d
		}
	}
	return nil
}

var reSecretKey = regexp.MustCompile(`(?i)secret|password|token|recovery_?key|private`)

// reSecretAttr matches extension-attribute names whose value is a secret
// (same pattern as connectors.SecretAttributeName).
var reSecretAttr = regexp.MustCompile(`(?i)passw|passcode|secret|token|key|laps|recovery|pin(\b|_)`)

// secretAttribute reports whether m is a {name, value|values} attribute
// (Jamf extension attributes) whose name looks secret.
func secretAttribute(m map[string]any) bool {
	name, _ := m["name"].(string)
	if name == "" {
		name, _ = m["displayName"].(string)
	}
	if name == "" || !reSecretAttr.MatchString(name) {
		return false
	}
	_, v := m["value"]
	_, vs := m["values"]
	return v || vs
}

func redact(v any) any {
	switch x := v.(type) {
	case []any:
		if len(x) > 15 {
			out := make([]any, 0, 16)
			for _, item := range x[:15] {
				out = append(out, redact(item))
			}
			return append(out, fmt.Sprintf("… %d more", len(x)-15))
		}
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redact(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		secretAttr := secretAttribute(x)
		for k, child := range x {
			if reSecretKey.MatchString(k) || secretAttr && (k == "value" || k == "values") {
				out[k] = "[redacted]"
			} else {
				out[k] = redact(child)
			}
		}
		return out
	}
	return v
}

// RedactJSON removes values whose key looks like a secret and shortens long
// lists (PatchOps redact()); invalid JSON is dropped.
func RedactJSON(raw json.RawMessage) json.RawMessage {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	b, _ := json.Marshal(redact(v))
	return b
}

// NeutralizeCSVCell prefixes cells that a spreadsheet would run as a
// formula (= + - @ TAB CR) with '.
func NeutralizeCSVCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// ExportCSV implements core.PostureService.
func (s *Service) ExportCSV(ctx context.Context, w io.Writer) error {
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"hostname", "serial_number", "platform", "os_version", "user", "email", "sources", "last_check_in",
		"encrypted", "intune_compliance", "risk_level", "risk_score", "issues"}); err != nil {
		return err
	}
	order := []core.SourceKind{core.SourceMDM, core.SourceAgent, core.SourceIntune, core.SourceJamf, core.SourceCrowdStrike}
	for _, d := range snap.Devices {
		var srcs, issues []string
		for _, k := range order {
			if p, ok := d.Sources[k]; ok {
				if p.Unconfirmed { // claim-joined agent: seen, not coverage
					srcs = append(srcs, string(k)+" (unconfirmed)")
				} else {
					srcs = append(srcs, string(k))
				}
			}
		}
		for _, is := range d.Issues {
			issues = append(issues, is.Title)
		}
		seen, enc := "", "unknown"
		if d.LastCheckIn != nil {
			seen = d.LastCheckIn.UTC().Format(time.RFC3339)
		}
		if d.Encrypted != nil {
			enc = strconv.FormatBool(*d.Encrypted)
		}
		row := []string{d.Hostname, d.SerialNumber, d.Platform, d.OS.Version, d.User.Name, d.User.Email, strings.Join(srcs, " + "), seen,
			enc, d.Compliance, d.RiskLevel, strconv.Itoa(d.RiskScore), strings.Join(issues, "; ")}
		for i := range row {
			row[i] = NeutralizeCSVCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func capabilityOf(st *core.SourceStatus, name string) *core.SourceCapability {
	if st == nil {
		return nil
	}
	for i := range st.Capabilities {
		if st.Capabilities[i].Name == name {
			return &st.Capabilities[i]
		}
	}
	return nil
}

func (s *Service) sourceStatus(ctx context.Context, kind core.SourceKind) *core.SourceStatus {
	if s.cfg.Sources == nil {
		return nil
	}
	st, err := s.cfg.Sources.Status(ctx, kind)
	if err != nil {
		return nil
	}
	return st
}

// Vulnerabilities implements core.PostureService.
func (s *Service) Vulnerabilities(ctx context.Context) (*core.VulnerabilityReport, error) {
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	r := &core.VulnerabilityReport{GeneratedAt: snap.GeneratedAt, Summary: snap.Vulnerabilities, Feeds: []core.FeedStatus{}}
	r.Summary.List = r.Summary.List[:min(maxVulnList, len(r.Summary.List))]
	r.Source = core.SourceCapability{Name: "vulnerabilities", Label: "CrowdStrike Spotlight", State: core.SourceStateNotConfigured}
	if c := capabilityOf(s.sourceStatus(ctx, core.SourceCrowdStrike), "vulnerabilities"); c != nil {
		r.Source = *c
	}
	r.Source.Scope = "Vulnerabilities: Read"
	if s.cfg.Feeds != nil {
		if st, err := s.cfg.Feeds.Statuses(ctx); err == nil {
			r.Feeds = st
		}
		r.FeedsLoading = s.cfg.Feeds.Refreshing()
	}
	r.Intel = []core.FeedStatus{}
	if s.cfg.Intel != nil {
		if st, err := s.cfg.Intel.Statuses(ctx); err == nil {
			r.Intel = st
		}
		r.IntelLoading = s.cfg.Intel.Refreshing()
		r.IntelProgress = s.cfg.Intel.Progress()
	}
	r.Recommendations = snap.Recommendations
	if r.Recommendations == nil {
		r.Recommendations = []core.Recommendation{}
	}
	s.mu.Lock()
	cmp, ok := s.compare, s.compareOf == snap
	s.mu.Unlock()
	if !ok {
		cmp = compareScanners(snap.Devices)
		s.mu.Lock()
		s.compare, s.compareOf = cmp, snap
		s.mu.Unlock()
	}
	r.Comparison = cmp
	return r, nil
}

// ---------------------------------------------------------------------------
// Explore

func groupCounts(devices []*core.FleetDevice, field string, now time.Time) ([]core.GroupCount, error) {
	var order []string
	counts := map[string]int{}
	for _, d := range devices {
		v, err := query.GroupValue(d, field, now)
		if err != nil {
			return nil, err
		}
		if _, ok := counts[v]; !ok {
			order = append(order, v)
		}
		counts[v]++
	}
	out := make([]core.GroupCount, 0, len(order))
	for _, l := range order {
		out = append(out, core.GroupCount{Label: l, Count: counts[l]})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out, nil
}

// groupWarning explains why group conditions cannot be evaluated.
func (s *Service) groupWarning(ctx context.Context, wanted []core.GroupCondition) string {
	if len(wanted) == 0 {
		return ""
	}
	const needIntune = "Group conditions need Microsoft Intune connected (group membership comes from Entra ID)."
	st := s.sourceStatus(ctx, core.SourceIntune)
	if st == nil || !st.Configured {
		return needIntune
	}
	if c := capabilityOf(st, "groups"); c != nil && c.State == core.SourceStateNoPermission {
		return "Group membership can't be read: grant the Intune app GroupMember.Read.All and User.Read.All (application permissions), then resync."
	}
	return ""
}

// Query implements core.PostureService.
func (s *Service) Query(ctx context.Context, req core.QueryRequest) (*core.QueryResult, error) {
	q, err := query.ParseContext(ctx, req.Query)
	if err != nil {
		return nil, err
	}
	if req.GroupBy != "" {
		if _, err := query.GroupValue(&core.FleetDevice{}, req.GroupBy, s.now()); err != nil {
			return nil, err
		}
	}
	wanted := query.ReferencedGroups([]string{req.Query})
	fresh := false
	if len(wanted) > 0 && s.cfg.Sources != nil {
		s.mu.Lock()
		if s.unknownGroups(wanted) {
			// Remember the query (resolved at the next recompute, within
			// what configured groups leave of the budget) and force a
			// recompute at most once per adhocFreshEvery.
			list := []string{}
			for _, src := range s.adhocGroups {
				if src != req.Query {
					list = append(list, src)
				}
			}
			s.adhocGroups = append(list, req.Query)
			if len(s.adhocGroups) > maxAdhocGroupSrc {
				s.adhocGroups = s.adhocGroups[len(s.adhocGroups)-maxAdhocGroupSrc:]
			}
			if now := s.now(); s.adhocFresh.IsZero() || now.Sub(s.adhocFresh) >= adhocFreshEvery {
				s.adhocFresh, fresh = now, true
			}
		}
		s.mu.Unlock()
	}
	var snap *core.PostureSnapshot
	if fresh {
		snap, err = s.snapshot(ctx, false)
	} else {
		snap, err = s.readSnapshot(ctx)
	}
	if err != nil {
		return nil, err
	}
	limit := req.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, maxQueryLimit)
	idx, err := query.RunContext(ctx, q, snap.Devices, snap.GeneratedAt)
	if err != nil {
		return nil, err
	}
	var matches []*core.FleetDevice
	for _, i := range idx {
		matches = append(matches, &snap.Devices[i])
	}
	warning := s.groupWarning(ctx, wanted)
	if warning == "" && len(wanted) > 0 && s.cfg.Sources != nil {
		s.mu.Lock()
		pending := s.unknownGroups(wanted)
		s.mu.Unlock()
		if pending {
			warning = fmt.Sprintf("Some group conditions couldn't be resolved yet: group membership is looked up for at most %d conditions (rules and dashboards first) and ad-hoc lookups refresh at most every %d seconds. Try again shortly.", maxGroupConds, int(adhocFreshEvery/time.Second))
		}
	}
	res := &core.QueryResult{Count: len(matches), Total: len(snap.Devices), Devices: []core.FleetDeviceSummary{},
		Description: query.Describe(q), Warning: warning}
	for _, d := range matches[:min(limit, len(matches))] {
		res.Devices = append(res.Devices, Summarize(d))
	}
	if req.GroupBy != "" {
		if res.Groups, err = groupCounts(matches, req.GroupBy, snap.GeneratedAt); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// unknownGroups reports whether any condition is not resolved (s.mu held).
func (s *Service) unknownGroups(wanted []core.GroupCondition) bool {
	for _, w := range wanted {
		if !s.knownGroups[w.Op+"|"+strings.ToLower(w.Value)] {
			return true
		}
	}
	return false
}

// Parse implements core.PostureService.
func (s *Service) Parse(ctx context.Context, src string) (*core.QueryParse, error) {
	q, err := query.ParseContext(ctx, src)
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return nil, err
	}
	if err != nil {
		var qe *query.Error
		out := &core.QueryParse{OK: false, Error: err.Error()}
		if errors.As(err, &qe) && qe.Position >= 0 {
			p := qe.Position
			out.Position = &p
		}
		return out, nil
	}
	b, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	expanded, _ := query.Translate(src)
	return &core.QueryParse{OK: true, Clauses: b, Description: query.Describe(q), Expanded: expanded}, nil
}

// ---------------------------------------------------------------------------
// Device rules

func (s *Service) appNames(snap *core.PostureSnapshot) map[string][]core.AppNameCount {
	out := map[string][]core.AppNameCount{"windows": {}, "macos": {}}
	for _, platform := range []string{"windows", "macos"} {
		counts := map[string]int{}
		for _, d := range snap.Devices {
			if d.Platform != platform {
				continue
			}
			seen := map[string]bool{}
			for _, a := range d.Apps {
				if a.Name != "" && !seen[a.Name] {
					seen[a.Name] = true
					counts[a.Name]++
				}
			}
		}
		list := make([]core.AppNameCount, 0, len(counts))
		for n, c := range counts {
			list = append(list, core.AppNameCount{Name: n, Devices: c})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Devices != list[j].Devices {
				return list[i].Devices > list[j].Devices
			}
			return localeLess(list[i].Name, list[j].Name)
		})
		out[platform] = list[:min(appNamesPerOS, len(list))]
	}
	return out
}

// Config implements core.PostureService.
func (s *Service) Config(ctx context.Context) (*core.FleetConfigSummary, error) {
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	out := &core.FleetConfigSummary{SoftwareRules: snap.Rules, AppNames: s.appNames(snap), TrackedPatches: snap.Patches,
		KBReporting: core.KBReporting{Devices: snap.KBReportingDevices}, Dashboards: refs(cfg.dashboards), Reference: query.Reference(), SearchFields: query.SearchFields()}
	if c := capabilityOf(s.sourceStatus(ctx, core.SourceIntune), "kb_reports"); c != nil {
		out.KBReporting.Configured = c.State != core.SourceStateNotConfigured && c.State != core.SourceStateDisabled && c.State != ""
		out.KBReporting.Error = c.Error
	}
	cs := false
	if st := s.sourceStatus(ctx, core.SourceCrowdStrike); st != nil {
		cs = st.Configured
	}
	out.SuggestedWidgets = SuggestedWidgets(cfg.rules, cs)
	return out, nil
}

func refs(ds []core.Dashboard) []core.DashboardRef {
	out := make([]core.DashboardRef, 0, len(ds))
	for _, d := range ds {
		out = append(out, core.DashboardRef{ID: d.ID, Name: d.Name, WidgetCount: len(d.Widgets)})
	}
	return out
}

// SaveSoftwareRules implements core.PostureService. Rules without a name or
// detection are skipped (as in PatchOps); invalid conditions and duplicate
// names are ErrInvalid.
func (s *Service) SaveSoftwareRules(ctx context.Context, rules []core.SoftwareRule) ([]core.SoftwareRule, error) {
	if len(rules) > maxRules {
		rules = rules[:maxRules]
	}
	out := []core.SoftwareRule{}
	names := map[string]bool{}
	for _, in := range rules {
		r, err := SanitizeSoftwareRule(in)
		if isIncomplete(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if names[strings.ToLower(r.Name)] {
			return nil, invalidf("Two rules are named %q", r.Name)
		}
		names[strings.ToLower(r.Name)] = true
		out = append(out, r)
	}
	if err := s.putSetting(ctx, core.SettingSoftwareRules, out); err != nil {
		return nil, err
	}
	s.audit(ctx, "posture.rules_saved", "settings", core.SettingSoftwareRules, map[string]string{"count": strconv.Itoa(len(out))})
	return out, nil
}

// PreviewSoftwareRule implements core.PostureService.
func (s *Service) PreviewSoftwareRule(ctx context.Context, rule core.SoftwareRule) (*core.RulePreview, error) {
	r, err := SanitizeSoftwareRule(rule)
	if isIncomplete(err) {
		return nil, invalidf("Give the rule a name and say how to detect it")
	}
	if err != nil {
		return nil, err
	}
	cr, err := compileRule(r)
	if err != nil {
		return nil, invalidf("%s", err.Error())
	}
	snap, err := s.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	p := &core.RulePreview{Rule: r,
		Tally:    core.RuleTally{"macos": {"installed": 0, "missing": 0, "unknown": 0}, "windows": {"installed": 0, "missing": 0, "unknown": 0}},
		Examples: map[string][]core.RulePreviewExample{"installed": {}, "missing": {}, "unknown": {}}}
	for i := range snap.Devices {
		d := &snap.Devices[i]
		res := evalRule(cr, d, snap.GeneratedAt)
		if p.Tally[d.Platform] == nil || res.Status == "not_applicable" {
			continue
		}
		p.Tally[d.Platform][res.Status]++
		if len(p.Examples[res.Status]) < 5 {
			p.Examples[res.Status] = append(p.Examples[res.Status], core.RulePreviewExample{ID: d.ID, Hostname: d.Hostname, Platform: d.Platform, Match: res.Match})
		}
	}
	return p, nil
}

// SaveTrackedPatches implements core.PostureService. Invalid KBs are
// skipped (as in PatchOps); a repeated KB keeps the last definition.
func (s *Service) SaveTrackedPatches(ctx context.Context, patches []core.TrackedPatch) ([]core.TrackedPatch, error) {
	if len(patches) > maxPatches {
		patches = patches[:maxPatches]
	}
	out := []core.TrackedPatch{}
	index := map[string]int{}
	for _, in := range patches {
		p, err := SanitizeTrackedPatch(in)
		if err != nil {
			continue
		}
		if i, ok := index[p.KB]; ok {
			out[i] = p
			continue
		}
		index[p.KB] = len(out)
		out = append(out, p)
	}
	if err := s.putSetting(ctx, core.SettingTrackedPatches, out); err != nil {
		return nil, err
	}
	s.audit(ctx, "posture.patches_saved", "settings", core.SettingTrackedPatches, map[string]string{"count": strconv.Itoa(len(out))})
	return out, nil
}

// ---------------------------------------------------------------------------
// Dashboards

// ListDashboards implements core.PostureService.
func (s *Service) ListDashboards(ctx context.Context) ([]core.DashboardRef, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	return refs(cfg.dashboards), nil
}

// SaveDashboard implements core.PostureService.
func (s *Service) SaveDashboard(ctx context.Context, in core.Dashboard) (*core.Dashboard, error) {
	d, err := SanitizeDashboard(in)
	if err != nil {
		return nil, err
	}
	for _, w := range d.Widgets {
		for _, se := range w.Series {
			if _, err := query.Parse(se.Query); err != nil {
				return nil, invalidf("Widget %q, series %q: %s", w.Title, se.Label, err.Error())
			}
		}
	}
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	next := append([]core.Dashboard(nil), cfg.dashboards...)
	replaced := false
	for i := range next {
		if next[i].ID == d.ID {
			next[i], replaced = d, true
		}
	}
	if !replaced {
		if len(next) >= maxDashboards {
			return nil, invalidf("At most %d dashboards can be saved", maxDashboards)
		}
		next = append(next, d)
	}
	if err := s.putSetting(ctx, core.SettingDashboards, next); err != nil {
		return nil, err
	}
	s.audit(ctx, "dashboard.saved", "dashboard", d.ID, map[string]string{"name": d.Name})
	return &d, nil
}

// DeleteDashboard implements core.PostureService.
func (s *Service) DeleteDashboard(ctx context.Context, id string) error {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return err
	}
	next := []core.Dashboard{}
	found := false
	for _, d := range cfg.dashboards {
		if d.ID == id {
			found = true
			continue
		}
		next = append(next, d)
	}
	if !found {
		return fmt.Errorf("%w: dashboard %q", core.ErrNotFound, id)
	}
	if err := s.putSetting(ctx, core.SettingDashboards, next); err != nil {
		return err
	}
	s.audit(ctx, "dashboard.deleted", "dashboard", id, nil)
	return nil
}

var reRuleRef = regexp.MustCompile(`(?i)SoftwareRule\s+f/\s*(?:Name|Rule)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s)]+))`)

// unknownRuleWarning calls out queries that name a software rule that does
// not exist (they would silently match nothing).
func unknownRuleWarning(w core.Widget, rules []core.SoftwareRule) string {
	names := map[string]bool{}
	for _, r := range rules {
		names[strings.ToLower(r.Name)] = true
	}
	var missing []string
	seen := map[string]bool{}
	for _, se := range w.Series {
		for _, m := range reRuleRef.FindAllStringSubmatch(se.Query, -1) {
			name := strings.TrimSpace(firstNonEmpty(m[1], m[2], m[3]))
			if !names[strings.ToLower(name)] && !seen[name] {
				seen[name] = true
				missing = append(missing, `"`+name+`"`)
			}
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return "No software rule named " + strings.Join(missing, ", ") + ". Create it in Device rules (same spelling) or fix the name in this widget's queries."
}

// DashboardData implements core.PostureService.
func (s *Service) DashboardData(ctx context.Context, id string) (*core.DashboardData, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	var dash *core.Dashboard
	for i := range cfg.dashboards {
		if cfg.dashboards[i].ID == id {
			dash = &cfg.dashboards[i]
		}
	}
	if dash == nil {
		return nil, fmt.Errorf("%w: dashboard %q", core.ErrNotFound, id)
	}
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	now := snap.GeneratedAt
	today, weekAgo := s.day(now), s.day(now.Add(-7*day))
	out := &core.DashboardData{GeneratedAt: snap.GeneratedAt, Dashboard: core.DashboardRef{ID: dash.ID, Name: dash.Name, WidgetCount: len(dash.Widgets)},
		Widgets: []core.WidgetData{}}
	for _, w := range dash.Widgets {
		wd := core.WidgetData{Widget: w, Series: []core.SeriesData{}}
		for i, se := range w.Series {
			q, err := query.Parse(se.Query)
			if err != nil {
				wd.Error = err.Error()
				break
			}
			var matches []*core.FleetDevice
			for _, k := range query.Run(q, snap.Devices, now) {
				matches = append(matches, &snap.Devices[k])
			}
			sd := core.SeriesData{WidgetSeries: se, Count: len(matches), Description: query.Describe(q)}
			history := s.trend(ctx, se.Query)
			if w.Type == "trend" {
				sd.Trend = history
			}
			for _, p := range history {
				if p.Date >= weekAgo && p.Date < today {
					change := len(matches) - p.Count
					sd.Change, sd.ChangeSince = &change, p.Date
					break
				}
			}
			if i == 0 && w.Type == "table" {
				sd.Devices = []core.FleetDeviceSummary{}
				for _, d := range matches[:min(50, len(matches))] {
					sd.Devices = append(sd.Devices, Summarize(d))
				}
			}
			if i == 0 && w.Type == "breakdown" {
				if sd.Groups, err = groupCounts(matches, w.GroupBy, now); err != nil {
					wd.Error = err.Error()
					break
				}
			}
			wd.Series = append(wd.Series, sd)
		}
		if wd.Error != "" {
			wd.Series = []core.SeriesData{}
		} else {
			wd.Warning = unknownRuleWarning(w, cfg.rules)
		}
		out.Widgets = append(out.Widgets, wd)
	}
	return out, nil
}
