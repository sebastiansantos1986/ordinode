// Package intel provides the threat-intel feeds of the vulnerability
// engine: CVEs of common third-party apps from NIST NVD (CVE API 2.0,
// queried per CPE of the curated product table in internal/vulnscan, so
// Ordinode does not depend on CrowdStrike for app vulnerabilities) and
// FIRST EPSS exploit probabilities (daily CSV). It implements
// core.IntelService.
//
// NVD: the first sync downloads every CVE of each catalog CPE (paged, 500
// per request, CVEs published in the last LookbackYears); later syncs ask
// only for CVEs modified since the last sync (NVD allows 120-day windows).
// Requests are paced to NVD's public rate limit (5 per 30 s; with an API
// key 50 per 30 s). State is persisted after each product, so a restart
// resumes where it stopped.
package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/vulnscan"
)

// URLs are the feed endpoints (tests point them at httptest servers).
type URLs struct {
	NVD  string // CVE API 2.0 base
	EPSS string // daily gzipped CSV
}

// DefaultURLs returns the production endpoints.
func DefaultURLs() URLs {
	return URLs{
		NVD:  "https://services.nvd.nist.gov/rest/json/cves/2.0",
		EPSS: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
	}
}

// StateStore persists feed state (core.FleetStore subset).
type StateStore interface {
	GetFeedState(ctx context.Context, kind core.FeedKind) (*core.FeedState, error)
	PutFeedState(ctx context.Context, s *core.FeedState) error
}

// Config configures New.
type Config struct {
	Enabled bool
	Store   StateStore
	HTTP    *http.Client
	URLs    URLs
	// NVDAPIKey (optional) raises the NVD rate limit tenfold.
	NVDAPIKey string
	// RefreshInterval: 0 -> 24h, minimum 1h.
	RefreshInterval time.Duration
	// LookbackYears: CVEs published earlier are ignored (0 -> 3).
	LookbackYears int
	UserAgent     string
	Clock         core.Clock
	Log           *slog.Logger
	// Sleep paces NVD requests (nil -> context-aware time.Sleep).
	Sleep func(context.Context, time.Duration) error
}

// nvdSchema: 2 = ranges carry the CPE's target_sw platform and Adobe's
// sw_edition track (issue #15).
const nvdSchema = 2

const (
	nvdPageSize     = 500
	nvdMaxWindow    = 119 * 24 * time.Hour
	maxNVDBytes     = 48 << 20
	maxEPSSBytes    = 64 << 20
	requestTimeout  = 120 * time.Second
	retryFailedAge  = time.Hour
	nvdPaceNoKey    = 6500 * time.Millisecond
	nvdPaceWithKey  = 800 * time.Millisecond
	nvdRetryBackoff = 30 * time.Second
)

type nvdState struct {
	// Schema is nvdSchema of the code that parsed the ranges; older
	// state is kept and served but every CPE is downloaded again in
	// full (Synced cleared) so ranges gain the newer fields.
	Schema int `json:"schema,omitempty"`
	// Products: product ID -> CVE ID -> entry.
	Products map[string]map[string]*appCVE `json:"products"`
	// Synced: CPE -> time of its last complete sync.
	Synced map[string]time.Time `json:"synced"`
}

type epssState struct {
	Date   string                `json:"date,omitempty"`
	Scores map[string][2]float64 `json:"scores"`
}

type status struct {
	label, scope string
	state, err   string
	count        int
	syncedAt     *time.Time
	syncMode     string
}

func (st *status) snapshot(kind core.FeedKind) core.FeedStatus {
	c := core.SourceCapability{Name: string(kind), Label: st.label, Scope: st.scope, State: st.state, Count: st.count,
		Error: st.err, SyncMode: st.syncMode}
	if st.syncedAt != nil {
		t := *st.syncedAt
		c.SyncedAt = &t
	}
	return core.FeedStatus{Kind: kind, SourceCapability: c}
}

// Service implements core.IntelService.
type Service struct {
	cfg  Config
	urls URLs
	http *http.Client
	log  *slog.Logger

	mu          sync.Mutex
	nvd         nvdState
	epss        map[string]core.EPSSScore
	epssDate    string
	epssETag    string
	epssMod     string
	status      map[core.FeedKind]*status
	refreshedAt *time.Time
	refreshing  chan struct{}
	progress    string
	// matchCache: product ID | platform | version -> matching CVEs.
	matchCache map[string][]matched
	// idCache: app name, bundle ID and publisher -> product ID and
	// version rule result ("" = not a curated product).
	idCache map[appIdentity]string
}

// appIdentity is what vulnscan.Identify reads from an app besides the
// version.
type appIdentity struct{ name, bundle, publisher string }

type matched struct {
	cve   *appCVE
	fixed string
}

var _ core.IntelService = (*Service)(nil)

// New builds the service.
func New(cfg Config) *Service {
	switch {
	case cfg.RefreshInterval == 0:
		cfg.RefreshInterval = 24 * time.Hour
	case cfg.RefreshInterval < time.Hour:
		cfg.RefreshInterval = time.Hour
	}
	if cfg.LookbackYears <= 0 {
		cfg.LookbackYears = 3
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "Ordinode (+https://github.com/sebastiansantos1986/ordinode)"
	}
	if cfg.Sleep == nil {
		cfg.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	s := &Service{cfg: cfg, urls: cfg.URLs, http: cfg.HTTP, log: cfg.Log}
	if s.urls.NVD == "" && s.urls.EPSS == "" {
		s.urls = DefaultURLs()
	}
	if s.http == nil {
		s.http = &http.Client{Timeout: 3 * time.Minute}
	}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s.nvd = nvdState{Schema: nvdSchema, Products: map[string]map[string]*appCVE{}, Synced: map[string]time.Time{}}
	s.status = map[core.FeedKind]*status{
		core.FeedNVD:  {label: "NIST NVD: third-party app vulnerabilities", scope: "Public API: services.nvd.nist.gov", state: core.SourceStateNotRun},
		core.FeedEPSS: {label: "FIRST EPSS: exploit likelihood", scope: "Public feed: epss.empiricalsecurity.com", state: core.SourceStateNotRun},
	}
	if !cfg.Enabled {
		for _, st := range s.status {
			st.state = core.SourceStateDisabled
		}
	}
	s.resetCaches()
	return s
}

func (s *Service) resetCaches() {
	s.matchCache = map[string][]matched{}
	s.idCache = map[appIdentity]string{}
}

// Load restores persisted state (call once before the first Refresh).
func (s *Service) Load(ctx context.Context) error {
	if !s.cfg.Enabled || s.cfg.Store == nil {
		return nil
	}
	var oldest *time.Time
	loaded := 0
	for _, kind := range core.IntelFeedKinds {
		st, err := s.cfg.Store.GetFeedState(ctx, kind)
		if errors.Is(err, core.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("intel: load %s state: %w", kind, err)
		}
		if err := s.restore(st); err != nil {
			s.log.Warn("intel: ignoring unreadable saved state", "feed", kind, "err", err)
			continue
		}
		loaded++
		if st.FetchedAt != nil && (oldest == nil || st.FetchedAt.Before(*oldest)) {
			t := *st.FetchedAt
			oldest = &t
		}
	}
	s.mu.Lock()
	if loaded == len(core.IntelFeedKinds) && s.nvdCompleteLocked() {
		s.refreshedAt = oldest
	}
	s.mu.Unlock()
	return nil
}

func (s *Service) restore(st *core.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch st.Kind {
	case core.FeedNVD:
		var n nvdState
		if err := json.Unmarshal(st.Data, &n); err != nil {
			return err
		}
		if n.Products == nil {
			n.Products = map[string]map[string]*appCVE{}
		}
		if n.Synced == nil || n.Schema < nvdSchema {
			n.Synced = map[string]time.Time{}
		}
		n.Schema = nvdSchema
		s.nvd = n
	case core.FeedEPSS:
		var e epssState
		if err := json.Unmarshal(st.Data, &e); err != nil {
			return err
		}
		s.epss = make(map[string]core.EPSSScore, len(e.Scores))
		for k, v := range e.Scores {
			s.epss[k] = core.EPSSScore{Score: v[0], Percentile: v[1]}
		}
		s.epssDate, s.epssETag, s.epssMod = e.Date, st.ETag, st.LastModified
	default:
		return fmt.Errorf("unknown feed %q", st.Kind)
	}
	if c := s.status[st.Kind]; c != nil {
		c.state, c.err, c.count, c.syncMode = st.Capability.State, st.Capability.Error, st.Capability.Count, st.Capability.SyncMode
		c.syncedAt = st.Capability.SyncedAt
	}
	s.resetCaches()
	return nil
}

// nvdCompleteLocked: every catalog CPE has been synced at least once.
func (s *Service) nvdCompleteLocked() bool {
	for _, p := range catalog {
		for _, c := range p.CPEs {
			if _, ok := s.nvd.Synced[c]; !ok {
				return false
			}
		}
	}
	return true
}

func (s *Service) dueLocked(now time.Time) bool {
	if !s.cfg.Enabled || s.refreshing != nil {
		return false
	}
	if s.refreshedAt == nil {
		return true
	}
	age := now.Sub(*s.refreshedAt)
	failed := false
	for _, st := range s.status {
		if st.state == core.SourceStateError {
			failed = true
		}
	}
	return age > s.cfg.RefreshInterval || (failed && age > retryFailedAge)
}

// Due implements core.IntelService.
func (s *Service) Due() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dueLocked(s.cfg.Clock.Now())
}

// Refreshing implements core.IntelService.
func (s *Service) Refreshing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshing != nil
}

// Progress implements core.IntelService.
func (s *Service) Progress() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshing == nil {
		return ""
	}
	if s.progress == "" {
		return "Loading vulnerability intelligence…"
	}
	return s.progress
}

func (s *Service) setProgress(p string) {
	s.mu.Lock()
	s.progress = p
	s.mu.Unlock()
}

// Ready implements core.IntelService.
func (s *Service) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.nvd.Products) > 0 || s.epss != nil
}

// Statuses implements core.IntelService.
func (s *Service) Statuses(context.Context) ([]core.FeedStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.FeedStatus, 0, len(core.IntelFeedKinds))
	for _, k := range core.IntelFeedKinds {
		out = append(out, s.status[k].snapshot(k))
	}
	return out, nil
}

// Products implements core.IntelService.
func (s *Service) Products() []core.IntelProduct {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.IntelProduct, 0, len(catalog))
	for _, p := range catalog {
		out = append(out, core.IntelProduct{ID: p.ID, Name: p.Name, CPEs: append([]string{}, p.CPEs...), CVEs: len(s.nvd.Products[p.ID])})
	}
	return out
}

// EPSS implements core.IntelService.
func (s *Service) EPSS(cve string) (core.EPSSScore, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.epss[strings.ToUpper(strings.TrimSpace(cve))]
	return e, ok
}

// AppVulnerabilities implements core.IntelService.
func (s *Service) AppVulnerabilities(platform string, app core.SourceApp) []core.Vulnerability {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Identify is cached per name/bundle/publisher (the version only
	// changes which ranges match); the version rule runs per app.
	idk := appIdentity{app.Name, app.BundleID, app.Publisher}
	pid, ok := s.idCache[idk]
	var ver string
	if !ok {
		var p *vulnscan.Product
		if p, ver = vulnscan.Identify(app); p != nil && len(p.CPEs) > 0 {
			pid = p.ID
		}
		if len(s.idCache) > 50000 {
			s.idCache = map[appIdentity]string{}
		}
		s.idCache[idk] = pid
	} else if pid != "" {
		_, ver = vulnscan.Identify(app)
	}
	if pid == "" || ver == "" {
		return nil
	}
	key := pid + "|" + platform + "|" + ver
	list, ok := s.matchCache[key]
	if !ok {
		track := ""
		if p := vulnscan.ByID(pid); p != nil && p.Track != nil {
			track = p.Track(ver)
		}
		for _, c := range s.nvd.Products[pid] {
			hit, fixed := false, ""
			for _, r := range c.ranges() {
				if r.AppliesTo(platform) && r.InTrack(track) && r.Contains(ver) {
					hit = true
					if r.EE != "" && (fixed == "" || vulnscan.Compare(r.EE, fixed) > 0) {
						fixed = vulnscan.Normalize(r.EE)
					}
				}
			}
			if hit {
				list = append(list, matched{cve: c, fixed: fixed})
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].cve.ID < list[j].cve.ID })
		s.matchCache[key] = list
	}
	if len(list) == 0 {
		return nil
	}
	p := vulnscan.ByID(pid)
	out := make([]core.Vulnerability, 0, len(list))
	for _, m := range list {
		v := core.Vulnerability{CVE: m.cve.ID, Source: core.VulnSourceOrdinode, Feed: string(core.FeedNVD), Severity: m.cve.Severity, Product: p.Name + " " + ver, App: p.Name, AppName: app.Name,
			Status: "open", FixedIn: m.fixed, KBs: []string{}, Description: m.cve.Desc,
			URL: "https://nvd.nist.gov/vuln/detail/" + m.cve.ID}
		if m.cve.Score > 0 {
			sc := m.cve.Score
			v.Score = &sc
		}
		if m.fixed != "" {
			v.Remediation = []string{"Update " + p.Name + " to " + m.fixed + " or later"}
		} else {
			v.Remediation = []string{"Update " + p.Name + " to the latest version"}
		}
		if e, ok := s.epss[m.cve.ID]; ok {
			sc, pc := e.Score, e.Percentile
			v.EPSS, v.EPSSPercentile = &sc, &pc
		}
		out = append(out, v)
	}
	return out
}

// Refresh implements core.IntelService: EPSS first (one download), then
// NVD per catalog CPE. Without force it does nothing unless Due().
func (s *Service) Refresh(ctx context.Context, force bool) error {
	if !s.cfg.Enabled {
		return nil
	}
	s.mu.Lock()
	if ch := s.refreshing; ch != nil {
		s.mu.Unlock()
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !force && !s.dueLocked(s.cfg.Clock.Now()) {
		s.mu.Unlock()
		return nil
	}
	done := make(chan struct{})
	s.refreshing, s.progress = done, ""
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.refreshing, s.progress = nil, ""
		s.mu.Unlock()
		close(done)
	}()

	var errs []error
	if err := s.refreshEPSS(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := s.refreshNVD(ctx); err != nil {
		errs = append(errs, err)
	}
	now := s.cfg.Clock.Now()
	s.mu.Lock()
	s.refreshedAt = &now
	s.mu.Unlock()
	return errors.Join(errs...)
}

func (s *Service) save(ctx context.Context, kind core.FeedKind, data any, etag, mod string) error {
	if s.cfg.Store == nil {
		return nil
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	now := s.cfg.Clock.Now()
	s.mu.Lock()
	capab := s.status[kind].snapshot(kind).SourceCapability
	s.mu.Unlock()
	st := &core.FeedState{Kind: kind, ETag: etag, LastModified: mod, FetchedAt: &now, Capability: capab, Data: b, UpdatedAt: now}
	if err := s.cfg.Store.PutFeedState(context.WithoutCancel(ctx), st); err != nil {
		s.log.Error("intel: saving state failed", "feed", kind, "err", err)
		return fmt.Errorf("intel: saving %s: %w", kind, err)
	}
	return nil
}

func (s *Service) begin(kind core.FeedKind) {
	s.mu.Lock()
	st := s.status[kind]
	st.state, st.err = core.SourceStateSyncing, ""
	s.mu.Unlock()
}

func (s *Service) finish(kind core.FeedKind, err error, mode string, count int) {
	now := s.cfg.Clock.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status[kind]
	st.syncedAt = &now
	if err != nil {
		st.state, st.err = core.SourceStateError, err.Error()
		return
	}
	st.state, st.err, st.syncMode, st.count = core.SourceStateOK, "", mode, count
}

func (s *Service) do(ctx context.Context, rawURL string, limit int64, hdr map[string]string) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", s.cfg.UserAgent)
	for k, v := range hdr {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if int64(len(body)) > limit {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("response larger than %d MB", limit>>20)
	}
	return resp.StatusCode, resp.Header, body, nil
}

func (s *Service) refreshEPSS(ctx context.Context) error {
	s.begin(core.FeedEPSS)
	s.setProgress("Downloading EPSS exploit scores…")
	s.mu.Lock()
	etag, mod := s.epssETag, s.epssMod
	if s.epss == nil {
		etag, mod = "", ""
	}
	s.mu.Unlock()
	code, h, body, err := s.do(ctx, s.urls.EPSS, maxEPSSBytes, map[string]string{"If-None-Match": etag, "If-Modified-Since": mod})
	if err == nil && code != http.StatusOK && code != http.StatusNotModified {
		err = fmt.Errorf("HTTP %d", code)
	}
	if err != nil {
		err = fmt.Errorf("EPSS unavailable: %w", err)
		s.finish(core.FeedEPSS, err, "", 0)
		return err
	}
	if code == http.StatusNotModified {
		s.mu.Lock()
		n := len(s.epss)
		s.mu.Unlock()
		s.finish(core.FeedEPSS, nil, "unchanged (not downloaded)", n)
		return nil
	}
	scores, date, err := parseEPSS(bytes.NewReader(body))
	if err != nil {
		s.finish(core.FeedEPSS, err, "", 0)
		return err
	}
	s.mu.Lock()
	s.epss, s.epssDate, s.epssETag, s.epssMod = scores, date, h.Get("ETag"), h.Get("Last-Modified")
	s.resetCaches()
	s.mu.Unlock()
	mode := "downloaded"
	if date != "" {
		mode = "scores of " + date
	}
	s.finish(core.FeedEPSS, nil, mode, len(scores))
	st := epssState{Date: date, Scores: make(map[string][2]float64, len(scores))}
	for k, v := range scores {
		st.Scores[k] = [2]float64{v.Score, v.Percentile}
	}
	return s.save(ctx, core.FeedEPSS, st, h.Get("ETag"), h.Get("Last-Modified"))
}

func (s *Service) pace() time.Duration {
	if s.cfg.NVDAPIKey != "" {
		return nvdPaceWithKey
	}
	return nvdPaceNoKey
}

// nvdGet fetches one NVD page with pacing and up to 3 retries on rate
// limiting / server errors.
func (s *Service) nvdGet(ctx context.Context, q url.Values) ([]byte, error) {
	u := s.urls.NVD + "?" + q.Encode()
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if err := s.cfg.Sleep(ctx, s.pace()); err != nil {
			return nil, err
		}
		code, _, body, err := s.do(ctx, u, maxNVDBytes, map[string]string{"apiKey": s.cfg.NVDAPIKey})
		switch {
		case err != nil:
			lastErr = err
		case code == http.StatusOK:
			return body, nil
		case code == http.StatusNotFound:
			return nil, fmt.Errorf("HTTP 404 (unknown CPE?)")
		default:
			lastErr = fmt.Errorf("HTTP %d", code)
			if code != http.StatusForbidden && code != http.StatusTooManyRequests && code < 500 {
				return nil, lastErr
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err := s.cfg.Sleep(ctx, nvdRetryBackoff); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

// mergeCPE applies one CPE's query results to a product's CVEs: a
// dropped CVE (rejected, too old) goes; a CVE without ranges for this CPE
// loses this CPE's ranges and goes when no other CPE has ranges; a CVE
// with ranges replaces this CPE's ranges and its details.
func mergeCPE(m map[string]*appCVE, cpe string, got map[string]*appCVE, drop map[string]bool) {
	for id, e := range got {
		old := m[id]
		switch {
		case drop[id]:
			delete(m, id)
		case e == nil:
			if old == nil {
				continue
			}
			if old.ByCPE == nil {
				// Saved before ByCPE: the ranges' CPE is unknown, keep
				// them until a query that has data replaces them.
				continue
			}
			delete(old.ByCPE, cpe)
			if len(old.ByCPE) == 0 {
				delete(m, id)
			}
		default:
			by := map[string][]vrange{}
			if old != nil && old.ByCPE != nil {
				by = old.ByCPE
			}
			by[cpe] = e.Ranges
			e.Ranges, e.ByCPE = nil, by
			m[id] = e
		}
	}
}

// refreshRecent runs one recentQueries query over the last nvdMaxWindow
// of publication dates and merges the description ranges.
func (s *Service) refreshRecent(ctx context.Context, rq recentQuery, cutoff time.Time) error {
	now := s.cfg.Clock.Now().UTC()
	derived := map[string]map[string]*appCVE{}
	settled := map[string]bool{}
	for start, pages := 0, 0; pages < maxRecentPages; pages++ {
		q := url.Values{}
		q.Set("keywordSearch", rq.keyword)
		q.Set("pubStartDate", now.Add(-nvdMaxWindow).Format("2006-01-02T15:04:05.000Z"))
		q.Set("pubEndDate", now.Format("2006-01-02T15:04:05.000Z"))
		q.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		q.Set("startIndex", strconv.Itoa(start))
		body, err := s.nvdGet(ctx, q)
		if err != nil {
			return err
		}
		page, d, st, err := parseNVDRecent(body, cutoff)
		if err != nil {
			return err
		}
		for pid, m := range d {
			if derived[pid] == nil {
				derived[pid] = map[string]*appCVE{}
			}
			for id, e := range m {
				derived[pid][id] = e
			}
		}
		for id := range st {
			settled[id] = true
		}
		start = page.StartIndex + len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			break
		}
	}
	s.mu.Lock()
	mergeDerived(s.nvd.Products, derived, settled)
	s.resetCaches()
	s.mu.Unlock()
	return nil
}

func (s *Service) refreshNVD(ctx context.Context) error {
	s.begin(core.FeedNVD)
	cutoff := s.cfg.Clock.Now().AddDate(-s.cfg.LookbackYears, 0, 0)
	var failed []string
	full, incr := 0, 0
	total := len(recentQueries)
	for _, p := range catalog {
		total += len(p.CPEs)
	}
	step := 0
	for pi := range catalog {
		p := catalog[pi]
		for _, cpe := range p.CPEs {
			step++
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.setProgress(fmt.Sprintf("NVD: %s (%d of %d)", p.Name, step, total))
			now := s.cfg.Clock.Now().UTC()
			s.mu.Lock()
			last, synced := s.nvd.Synced[cpe]
			s.mu.Unlock()
			incremental := synced && now.Sub(last) < nvdMaxWindow
			base := url.Values{}
			base.Set("virtualMatchString", "cpe:2.3:a:"+cpe)
			base.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
			if incremental {
				base.Set("lastModStartDate", last.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z"))
				base.Set("lastModEndDate", now.Format("2006-01-02T15:04:05.000Z"))
			}
			got := map[string]*appCVE{}
			drop := map[string]bool{}
			ok := true
			for start := 0; ; {
				q := url.Values{}
				for k, v := range base {
					q[k] = v
				}
				q.Set("startIndex", strconv.Itoa(start))
				body, err := s.nvdGet(ctx, q)
				if err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					failed = append(failed, p.Name+" ("+cpe+"): "+err.Error())
					ok = false
					break
				}
				page, entries, dropped, err := parseNVD(body, cpe, cutoff)
				if err != nil {
					failed = append(failed, p.Name+": "+err.Error())
					ok = false
					break
				}
				for k, v := range entries {
					got[k] = v
				}
				for k := range dropped {
					drop[k] = true
				}
				start = page.StartIndex + len(page.Vulnerabilities)
				if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
					break
				}
			}
			if !ok {
				continue
			}
			s.mu.Lock()
			m := s.nvd.Products[p.ID]
			if m == nil {
				m = map[string]*appCVE{}
			}
			mergeCPE(m, cpe, got, drop)
			// Drop CVEs that aged past the lookback.
			cut := cutoff.Format("2006-01-02")
			for id, e := range m {
				if e.Published != "" && e.Published < cut {
					delete(m, id)
				}
			}
			s.nvd.Products[p.ID] = m
			s.nvd.Synced[cpe] = now
			s.resetCaches()
			snapshot := nvdState{Schema: nvdSchema, Products: s.nvd.Products, Synced: s.nvd.Synced}
			data, _ := json.Marshal(snapshot)
			s.mu.Unlock()
			if incremental {
				incr++
			} else {
				full++
			}
			if s.cfg.Store != nil {
				now := s.cfg.Clock.Now()
				st := &core.FeedState{Kind: core.FeedNVD, FetchedAt: &now, UpdatedAt: now, Data: data,
					Capability: core.SourceCapability{Name: string(core.FeedNVD), State: core.SourceStateSyncing}}
				if err := s.cfg.Store.PutFeedState(context.WithoutCancel(ctx), st); err != nil {
					s.log.Error("intel: saving NVD state failed", "err", err)
				}
			}
		}
	}
	// CVEs NVD has not analyzed yet: ranges from their descriptions
	// (Chrome, Firefox; derive.go). After the CPE queries, so NVD's own
	// ranges are in place and win.
	for _, rq := range recentQueries {
		step++
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.setProgress(fmt.Sprintf("NVD: %s (%d of %d)", rq.label, step, total))
		if err := s.refreshRecent(ctx, rq, cutoff); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed = append(failed, rq.label+": "+err.Error())
		}
	}
	s.mu.Lock()
	count := 0
	for _, m := range s.nvd.Products {
		count += len(m)
	}
	s.mu.Unlock()
	mode := fmt.Sprintf("%d apps updated", full+incr)
	if full > 0 && incr == 0 {
		mode = fmt.Sprintf("full download of %d app sources", full)
	}
	var err error
	if len(failed) > 0 {
		err = fmt.Errorf("NVD: %d of %d app sources failed: %s", len(failed), total, strings.Join(failed[:min(3, len(failed))], "; "))
		if len(failed) < total {
			// Partial data is still served; report the failure.
			s.log.Warn("intel: some NVD queries failed", "failed", len(failed), "of", total)
		}
	}
	s.finish(core.FeedNVD, err, mode, count)
	s.mu.Lock()
	data, _ := json.Marshal(s.nvd)
	s.mu.Unlock()
	if serr := s.save(ctx, core.FeedNVD, json.RawMessage(data), "", ""); serr != nil && err == nil {
		err = serr
	}
	return err
}
