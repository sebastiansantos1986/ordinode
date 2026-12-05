package posture

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// summaryTopRisks is how many top risks GET /posture/summary returns (the
// Posture page shows 8, the Home dashboard 5).
const summaryTopRisks = 8

// maxDeviceSearch bounds FleetDeviceFilter.Search.
const maxDeviceSearch = 200

// Summary implements core.PostureService: Overview without the device list.
// It reads the snapshot with readSnapshot. The snapshot-derived part (and
// the trend, which only changes when a snapshot is computed) is built once
// per snapshot; sync state and source statuses are read on every call, as
// Overview does.
func (s *Service) Summary(ctx context.Context) (*core.PostureSummaryView, error) {
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	cached := s.summary
	if s.summaryOf != snap {
		cached = nil
	}
	s.mu.Unlock()
	if cached == nil {
		cached = BuildSummary(snap)
		cached.Trend = s.history(ctx)
		s.mu.Lock()
		// Keep the newest: another call may have cached a newer snapshot.
		if s.summaryOf == nil || !s.summaryOf.GeneratedAt.After(snap.GeneratedAt) {
			s.summary, s.summaryOf = cached, snap
		}
		s.mu.Unlock()
	}
	out := *cached // shallow copy: the cached slices and maps are read-only
	out.Settings = s.cfg.Settings
	out.Syncing, out.FeedsProgress, out.Sources = s.liveStatus(ctx, snap)
	return &out, nil
}

// BuildSummary derives the snapshot part of a PostureSummaryView (no
// Settings, Sources, Syncing or Trend).
func BuildSummary(snap *core.PostureSnapshot) *core.PostureSummaryView {
	v := &core.PostureSummaryView{GeneratedAt: snap.GeneratedAt, Summary: snap.Summary, Coverage: snap.Coverage, Baselines: snap.Baselines,
		TopRisks: snap.TopRisks[:min(summaryTopRisks, len(snap.TopRisks))], OS: snap.OS,
		OSStatus:   map[string]map[string]int{"macos": {}, "windows": {}},
		AppsBehind: []core.AppBehindRow{}, AppNames: []string{}}
	if v.TopRisks == nil {
		v.TopRisks = []core.RiskType{}
	}
	if v.OS == nil {
		v.OS = map[string][]core.OSVersionCount{}
	}
	for i := range snap.Devices {
		d := &snap.Devices[i]
		if m := v.OSStatus[d.Platform]; m != nil {
			m[d.OSStatus]++
		}
		if d.Encrypted != nil && !*d.Encrypted {
			v.Unencrypted++
		}
		switch d.Compliance {
		case "noncompliant", "conflict", "error":
			v.NonCompliant++
		}
		if d.OSStatus == "unsupported" {
			v.OSUnsupported++
		}
	}
	for _, a := range snap.Apps {
		v.BehindInstalls += a.Behind
	}
	names := map[string]bool{}
	for _, a := range snap.Apps[:min(overviewApps, len(snap.Apps))] {
		if !names[a.Name] {
			names[a.Name] = true
			v.AppNames = append(v.AppNames, a.Name)
		}
		if a.Behind > 0 {
			v.AppsBehind = append(v.AppsBehind, core.AppBehindRow{Name: a.Name, Platform: a.Platform, Installs: a.Installs, Behind: a.Behind,
				TargetVersion: a.TargetVersion, TargetSource: a.TargetSource, Watchlisted: a.Watchlisted, Severity: a.Severity})
		}
	}
	sort.Strings(v.AppNames)
	return v
}

// Devices implements core.PostureService.
func (s *Service) Devices(ctx context.Context, f core.FleetDeviceFilter) (*core.FleetDevicePage, error) {
	if err := validateDeviceFilter(f); err != nil {
		return nil, err
	}
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return FilterDevices(snap, f), nil
}

func validateDeviceFilter(f core.FleetDeviceFilter) error {
	oneOf := func(v string, allowed ...string) bool {
		if v == "" {
			return true
		}
		for _, a := range allowed {
			if v == a {
				return true
			}
		}
		return false
	}
	switch {
	case len(f.Search) > maxDeviceSearch:
		return fmt.Errorf("%w: search is longer than %d bytes", core.ErrInvalid, maxDeviceSearch)
	case len(f.App) > maxDeviceSearch || len(f.Issue) > maxDeviceSearch:
		return fmt.Errorf("%w: app or issue is longer than %d bytes", core.ErrInvalid, maxDeviceSearch)
	case !oneOf(f.Platform, "macos", "windows") || !oneOf(f.AppPlatform, "macos", "windows"):
		return fmt.Errorf("%w: platform must be macos or windows", core.ErrInvalid)
	case !oneOf(f.Risk, "critical", "high", "medium", "low", "healthy"):
		return fmt.Errorf("%w: risk must be critical, high, medium, low or healthy", core.ErrInvalid)
	case !oneOf(f.Source, "mdm", "agent", "no-agent", "intune", "jamf", "crowdstrike"):
		return fmt.Errorf("%w: source must be mdm, agent, no-agent, intune, jamf or crowdstrike", core.ErrInvalid)
	}
	return nil
}

// FilterDevices pages the snapshot's devices matching f, in snapshot order
// (the filters of the Posture page's device table).
func FilterDevices(snap *core.PostureSnapshot, f core.FleetDeviceFilter) *core.FleetDevicePage {
	p := f.Page.Normalize()
	text := strings.ToLower(strings.TrimSpace(f.Search))
	out := &core.FleetDevicePage{Items: []core.FleetDeviceSummary{}, Total: len(snap.Devices), GeneratedAt: snap.GeneratedAt}
	if f.Issue != "" {
		for _, r := range snap.TopRisks {
			if r.ID == f.Issue {
				out.IssueTitle = r.Title
				break
			}
		}
	}
	for i := range snap.Devices {
		d := &snap.Devices[i]
		if !deviceMatches(d, f, text) {
			continue
		}
		if out.Count >= p.Offset && len(out.Items) < p.Limit {
			out.Items = append(out.Items, Summarize(d))
		}
		out.Count++
	}
	if next := p.Offset + len(out.Items); len(out.Items) > 0 && next < out.Count {
		out.NextOffset = &next
	}
	return out
}

func deviceMatches(d *core.FleetDevice, f core.FleetDeviceFilter, text string) bool {
	if f.Platform != "" && d.Platform != f.Platform {
		return false
	}
	if f.Risk != "" && d.RiskLevel != f.Risk {
		return false
	}
	switch f.Source {
	case "":
	case "no-agent":
		if _, ok := d.Sources[core.SourceAgent]; ok {
			return false
		}
	default:
		if _, ok := d.Sources[core.SourceKind(f.Source)]; !ok {
			return false
		}
	}
	if f.Issue != "" {
		found := false
		for _, is := range d.Issues {
			if is.Key == f.Issue || is.ID == f.Issue {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.App != "" {
		if f.AppPlatform != "" && d.Platform != f.AppPlatform {
			return false
		}
		found := false
		for _, a := range d.AppsBehind {
			if a.Name == f.App {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if text == "" {
		return true
	}
	has := func(v string) bool { return v != "" && strings.Contains(strings.ToLower(v), text) }
	if has(d.Hostname) || has(d.SerialNumber) || has(d.User.Name) || has(d.User.Email) || has(d.Model) || has(d.OS.Version) {
		return true
	}
	for _, a := range d.AppsBehind {
		if has(a.Name) {
			return true
		}
	}
	for _, is := range d.Issues {
		if has(is.Title) {
			return true
		}
	}
	return false
}

// staticKey is the part of the snapshot fingerprint that check-ins do not
// change: the patch catalog and the configuration generation.
func staticKey(catalog []core.CatalogEntry, generation int) string {
	var cat []string
	for _, e := range catalog {
		cat = append(cat, e.Identity+"="+e.ApprovedVersion+"/"+e.Severity)
	}
	return fmt.Sprintf("%s|%d", strings.Join(cat, ","), generation)
}

// readSnapshot is Snapshot(ctx, false) for the high-traffic read endpoints
// (Summary, Devices). Snapshot recomputes whenever any device or agent
// checked in since the last computation, which on a large fleet is nearly
// every call; readSnapshot instead keeps serving the cached snapshot until
// it is cacheTTL old, the patch catalog changes, a configuration save or
// Invalidate (source sync, feed refresh). New check-ins are therefore seen
// within cacheTTL. Concurrent callers share one recomputation.
func (s *Service) readSnapshot(ctx context.Context) (*core.PostureSnapshot, error) {
	if snap, err := s.recentSnapshot(ctx); snap != nil || err != nil {
		return snap, err
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if snap, err := s.recentSnapshot(ctx); snap != nil || err != nil {
		return snap, err
	}
	return s.Snapshot(ctx, false)
}

// recentSnapshot returns the cached snapshot when readSnapshot may serve it
// (nil, nil when it must be recomputed).
func (s *Service) recentSnapshot(ctx context.Context) (*core.PostureSnapshot, error) {
	s.mu.Lock()
	cached := s.snap != nil && s.now().Sub(s.snapAt) < cacheTTL
	s.mu.Unlock()
	if !cached {
		return nil, nil
	}
	catalog, err := s.cfg.Store.ListCatalogEntries(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap != nil && s.now().Sub(s.snapAt) < cacheTTL && s.snapStatic == staticKey(catalog, s.generation) {
		return s.snap, nil
	}
	return nil, nil
}
