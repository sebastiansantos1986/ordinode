package connectors

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Store is the subset of core.FleetStore the source service uses.
type Store interface {
	ReplaceSourceRecords(ctx context.Context, source core.SourceKind, records []core.SourceRecord) error
	ListSourceRecords(ctx context.Context, source core.SourceKind) ([]core.SourceRecord, error)
	GetSourceState(ctx context.Context, source core.SourceKind) (*core.SourceState, error)
	PutSourceState(ctx context.Context, s *core.SourceState) error
}

// Config configures NewService.
type Config struct {
	Store Store // required
	// Connectors are the configured sources (at most one per kind).
	// Unconfigured kinds are reported as not_configured.
	Connectors []core.SourceConnector
	Interval   time.Duration // 0 -> 30m; minimum 5m
	RetryAfter time.Duration // after a failure; 0 -> 5m
	// OnSynced is called after a source stored new records (may be nil).
	OnSynced func(source core.SourceKind)
	Clock    core.Clock
	Log      *slog.Logger
}

const (
	defaultInterval   = 30 * time.Minute
	minInterval       = 5 * time.Minute
	defaultRetryAfter = 5 * time.Minute
	schedulerTick     = 30 * time.Second
)

// defaultLabels names sources that are not configured.
var defaultLabels = map[core.SourceKind]string{
	core.SourceIntune:      "Microsoft Intune",
	core.SourceJamf:        "Jamf Pro",
	core.SourceCrowdStrike: "CrowdStrike Falcon",
}

// Service implements core.SourceService.
type Service struct {
	cfg     Config
	sources map[core.SourceKind]*source
	running atomic.Int32

	// syncSlot lets one source sync (collect, store, persist) run at a
	// time. Each holds the whole tenant's records, its connector state and
	// their JSON encodings at once (CrowdStrike at its caps: ~750,000
	// app and vulnerability rows); three at once at startup pushed the
	// live server into the OOM killer.
	syncSlot chan struct{}

	tick       time.Duration // scheduler period (tests shorten it)
	baseCtx    context.Context
	baseCancel context.CancelFunc
	wg         sync.WaitGroup
}

// source is one configured connector and its live status.
type source struct {
	kind core.SourceKind
	conn core.SourceConnector

	mu         sync.Mutex
	status     core.SourceStatus
	hasRecords bool
	savedCaps  map[string]core.SourceCapability // persisted capabilities shown until the first run
	done       chan struct{}                    // non-nil while a sync runs
	loaded     bool
}

var _ core.SourceService = (*Service)(nil)

// NewService validates cfg (Store required; duplicate kinds -> ErrInvalid).
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: connectors: store is required", core.ErrInvalid)
	}
	if cfg.Interval == 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.Interval < minInterval {
		cfg.Interval = minInterval
	}
	if cfg.RetryAfter <= 0 {
		cfg.RetryAfter = defaultRetryAfter
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	s := &Service{cfg: cfg, sources: map[core.SourceKind]*source{}, tick: schedulerTick, syncSlot: make(chan struct{}, 1)}
	for _, c := range cfg.Connectors {
		if c == nil {
			return nil, fmt.Errorf("%w: connectors: nil connector", core.ErrInvalid)
		}
		k := c.Kind()
		if !k.External() {
			return nil, fmt.Errorf("%w: connectors: %q is not an external source", core.ErrInvalid, k)
		}
		if _, dup := s.sources[k]; dup {
			return nil, fmt.Errorf("%w: connectors: duplicate source %q", core.ErrInvalid, k)
		}
		s.sources[k] = &source{kind: k, conn: c, status: core.SourceStatus{
			Source: k, Label: c.Label(), Configured: true, State: core.SourceStatePending,
		}}
	}
	s.baseCtx, s.baseCancel = context.WithCancel(context.Background())
	return s, nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// Start loads stored records/states and runs the background scheduler
// until ctx is canceled or the returned stop function is called (stop waits
// for running syncs to observe cancellation).
func (s *Service) Start(ctx context.Context) (stop func()) {
	s.load(ctx)
	loopCtx, cancel := context.WithCancel(ctx)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.runDue(false)
		t := time.NewTicker(s.tick)
		defer t.Stop()
		for {
			select {
			case <-loopCtx.Done():
				s.baseCancel()
				return
			case <-t.C:
				s.runDue(false)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			s.baseCancel()
			s.wg.Wait()
		})
	}
}

// load restores the persisted status, capabilities and connector state of
// every configured source (once).
func (s *Service) load(ctx context.Context) {
	for _, k := range core.ExternalSourceKinds {
		src := s.sources[k]
		if src == nil {
			continue
		}
		src.mu.Lock()
		if src.loaded || src.done != nil {
			src.mu.Unlock()
			continue
		}
		src.loaded = true
		src.mu.Unlock()

		count, err := s.countRecords(ctx, k)
		if err != nil {
			s.cfg.Log.Warn("source records could not be loaded", "source", k, "error", err)
		}
		st, err := s.cfg.Store.GetSourceState(ctx, k)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			s.cfg.Log.Warn("source state could not be loaded", "source", k, "error", err)
		}
		if st != nil && len(st.ConnectorState) > 0 {
			if err := src.conn.ImportState(st.ConnectorState); err != nil {
				s.cfg.Log.Warn("connector state ignored", "source", k, "error", err)
			}
		}
		src.mu.Lock()
		src.hasRecords = count > 0
		if st != nil {
			saved := st.Status
			src.status.State = saved.State
			src.status.SyncedAt = saved.SyncedAt
			src.status.AttemptedAt = saved.AttemptedAt
			src.status.Error = saved.Error
			src.savedCaps = map[string]core.SourceCapability{}
			for _, c := range saved.Capabilities {
				src.savedCaps[c.Name] = c
			}
		}
		src.status.DeviceCount = count
		switch src.status.State {
		case core.SourceStateOK, core.SourceStateStale, core.SourceStateError:
		default: // pending, or a sync interrupted by a restart
			if src.hasRecords {
				src.status.State = core.SourceStateOK
			} else {
				src.status.State = core.SourceStatePending
			}
		}
		src.status.Progress = ""
		src.mu.Unlock()
	}
}

// due reports whether src should sync now (scheduler rule).
// countRecords returns the number of stored records of k, without
// loading them when the store can count (core.SourceRecordCounter).
func (s *Service) countRecords(ctx context.Context, k core.SourceKind) (int, error) {
	if c, ok := s.cfg.Store.(core.SourceRecordCounter); ok {
		return c.CountSourceRecords(ctx, k)
	}
	records, err := s.cfg.Store.ListSourceRecords(ctx, k)
	return len(records), err
}

func (s *Service) due(src *source, now time.Time) bool {
	src.mu.Lock()
	defer src.mu.Unlock()
	if src.done != nil {
		return false
	}
	st := src.status
	if st.State == core.SourceStateError || st.State == core.SourceStateStale {
		return st.AttemptedAt == nil || now.Sub(*st.AttemptedAt) >= s.cfg.RetryAfter
	}
	return st.SyncedAt == nil || now.Sub(*st.SyncedAt) >= s.cfg.Interval
}

// runDue starts the syncs that are due and returns their done channels.
func (s *Service) runDue(full bool) []chan struct{} {
	now := s.cfg.Clock.Now()
	var waits []chan struct{}
	for _, k := range core.ExternalSourceKinds {
		if src := s.sources[k]; src != nil && s.due(src, now) {
			if ch, _ := s.start(src, full); ch != nil {
				waits = append(waits, ch)
			}
		}
	}
	return waits
}

// start launches a sync of src unless one is running; it returns the done
// channel of the (new or running) sync and whether it started a new one.
func (s *Service) start(src *source, full bool) (chan struct{}, bool) {
	src.mu.Lock()
	if src.done != nil {
		ch := src.done
		src.mu.Unlock()
		return ch, false
	}
	if s.baseCtx.Err() != nil {
		src.mu.Unlock()
		return nil, false
	}
	ch := make(chan struct{})
	src.done = ch
	now := s.cfg.Clock.Now()
	src.status.State = core.SourceStateSyncing
	src.status.Progress = "Starting…"
	src.status.AttemptedAt = &now
	s.running.Add(1)
	s.wg.Add(1)
	src.mu.Unlock()

	go func() {
		defer func() {
			src.mu.Lock()
			src.done = nil
			src.mu.Unlock()
			s.running.Add(-1)
			close(ch)
			s.wg.Done()
		}()
		s.sync(s.baseCtx, src, full)
	}()
	return ch, true
}

// sync runs one source: collect, store, persist state, notify.
func (s *Service) sync(ctx context.Context, src *source, full bool) {
	started := time.Now()
	s.cfg.Log.Info("source sync started", "source", src.kind, "full", full)
	progress := func(text string) {
		src.mu.Lock()
		src.status.Progress = text
		src.mu.Unlock()
	}
	select {
	case s.syncSlot <- struct{}{}:
	default:
		progress("Waiting for another source to finish syncing…")
		select {
		case s.syncSlot <- struct{}{}:
		case <-ctx.Done():
			// Shut down while waiting: nothing ran and nothing is saved.
			src.mu.Lock()
			src.status.Progress = ""
			if src.hasRecords {
				src.status.State = core.SourceStateOK
			} else {
				src.status.State = core.SourceStatePending
			}
			src.mu.Unlock()
			return
		}
	}
	defer func() { <-s.syncSlot }()
	progress("Starting…")
	records, err := s.collect(ctx, src, full, progress)
	if err == nil {
		for i := range records {
			records[i].Source = src.kind
		}
		err = s.cfg.Store.ReplaceSourceRecords(ctx, src.kind, records)
		if err != nil {
			err = fmt.Errorf("storing records: %w", err)
		}
	}
	now := s.cfg.Clock.Now()
	src.mu.Lock()
	src.status.Progress = ""
	src.savedCaps = nil
	if err != nil {
		if src.hasRecords {
			src.status.State = core.SourceStateStale
		} else {
			src.status.State = core.SourceStateError
		}
		src.status.Error = err.Error()
		src.status.AttemptedAt = &now
	} else {
		src.hasRecords = len(records) > 0 || src.hasRecords
		src.status.State = core.SourceStateOK
		src.status.Error = ""
		src.status.DeviceCount = len(records)
		src.status.SyncedAt = &now
		src.status.AttemptedAt = &now
	}
	src.mu.Unlock()

	if err != nil {
		s.cfg.Log.Warn("source sync failed", "source", src.kind, "error", err.Error(), "duration", time.Since(started).Round(time.Second))
	} else {
		s.cfg.Log.Info("source sync done", "source", src.kind, "devices", len(records), "duration", time.Since(started).Round(time.Second))
	}
	s.persist(src)
	if err == nil && s.cfg.OnSynced != nil {
		s.cfg.OnSynced(src.kind)
	}
}

// collect calls the connector, turning a panic into an error.
func (s *Service) collect(ctx context.Context, src *source, full bool, progress func(string)) (records []core.SourceRecord, err error) {
	defer func() {
		if r := recover(); r != nil {
			records, err = nil, fmt.Errorf("%s: internal error", src.status.Label)
			s.cfg.Log.Error("connector panic", "source", src.kind, "panic", fmt.Sprint(r))
		}
	}()
	return src.conn.Collect(ctx, full, progress)
}

// persist stores the status (with capabilities) and the connector state.
func (s *Service) persist(src *source) {
	state, err := src.conn.ExportState()
	if err != nil {
		s.cfg.Log.Warn("connector state not exported", "source", src.kind, "error", err)
		state = nil
	}
	st := &core.SourceState{Source: src.kind, Status: s.snapshot(src), ConnectorState: state, UpdatedAt: s.cfg.Clock.Now()}
	// Persisting must survive a canceled sync context (shutdown mid-sync).
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.cfg.Store.PutSourceState(ctx, st); err != nil {
		s.cfg.Log.Warn("source state not saved", "source", src.kind, "error", err)
	}
}

// snapshot returns the live status of src with its capabilities.
func (s *Service) snapshot(src *source) core.SourceStatus {
	caps := src.conn.Capabilities()
	src.mu.Lock()
	defer src.mu.Unlock()
	out := src.status
	if out.SyncedAt != nil {
		t := *out.SyncedAt
		out.SyncedAt = &t
	}
	if out.AttemptedAt != nil {
		t := *out.AttemptedAt
		out.AttemptedAt = &t
	}
	out.Capabilities = make([]core.SourceCapability, 0, len(caps))
	for _, c := range caps {
		if saved, ok := src.savedCaps[c.Name]; ok && c.State == core.SourceStateNotRun {
			saved.Label, saved.Scope = c.Label, c.Scope
			c = saved
		}
		out.Capabilities = append(out.Capabilities, c)
	}
	return out
}

func notConfigured(k core.SourceKind) core.SourceStatus {
	return core.SourceStatus{Source: k, Label: defaultLabels[k], State: core.SourceStateNotConfigured}
}

// Statuses implements core.SourceService.
func (s *Service) Statuses(ctx context.Context) ([]core.SourceStatus, error) {
	out := make([]core.SourceStatus, 0, len(core.ExternalSourceKinds))
	for _, k := range core.ExternalSourceKinds {
		if src := s.sources[k]; src != nil {
			out = append(out, s.snapshot(src))
		} else {
			out = append(out, notConfigured(k))
		}
	}
	return out, nil
}

// Status implements core.SourceService.
func (s *Service) Status(ctx context.Context, kind core.SourceKind) (*core.SourceStatus, error) {
	if !kind.External() {
		return nil, fmt.Errorf("%w: source %q", core.ErrNotFound, kind)
	}
	var st core.SourceStatus
	if src := s.sources[kind]; src != nil {
		st = s.snapshot(src)
	} else {
		st = notConfigured(kind)
	}
	return &st, nil
}

// Sync implements core.SourceService. An explicit Sync ("Sync now") runs
// the selected sources at once, whether or not they are due; a source that
// is already syncing is not started twice (Wait then waits for that run).
func (s *Service) Sync(ctx context.Context, req core.SyncRequest) error {
	var targets []*source
	if req.Source != "" {
		if !req.Source.External() {
			return fmt.Errorf("%w: unknown source %q", core.ErrInvalid, req.Source)
		}
		src := s.sources[req.Source]
		if src == nil {
			return fmt.Errorf("%w: source %q is not configured", core.ErrInvalid, req.Source)
		}
		targets = []*source{src}
	} else {
		for _, k := range core.ExternalSourceKinds {
			if src := s.sources[k]; src != nil {
				targets = append(targets, src)
			}
		}
		if len(targets) == 0 {
			return fmt.Errorf("%w: no external source is configured", core.ErrInvalid)
		}
	}
	s.load(ctx)
	var waits []chan struct{}
	for _, src := range targets {
		if ch, _ := s.start(src, req.Full); ch != nil {
			waits = append(waits, ch)
		}
	}
	if len(waits) == 0 && s.baseCtx.Err() != nil {
		return fmt.Errorf("%w: the source service is stopped", core.ErrConflict)
	}
	if !req.Wait {
		return nil
	}
	for _, ch := range waits {
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Syncing implements core.SourceService.
func (s *Service) Syncing() bool { return s.running.Load() > 0 }

// Records implements core.SourceService.
func (s *Service) Records(ctx context.Context) ([]core.SourceRecord, error) {
	return s.cfg.Store.ListSourceRecords(ctx, "")
}

// UserGroups implements core.SourceService. Caching, the 25-condition /
// 50-group limits and the retry back-off live in the Intune connector.
func (s *Service) UserGroups(ctx context.Context, wanted []core.GroupCondition) (core.UserGroups, error) {
	src := s.sources[core.SourceIntune]
	if src == nil {
		return nil, nil
	}
	r, ok := src.conn.(core.GroupResolver)
	if !ok {
		return nil, nil
	}
	return r.ResolveGroups(ctx, wanted)
}
