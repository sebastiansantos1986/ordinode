package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// URLs are the feed endpoints. Tests point them at an httptest server.
type URLs struct {
	SOFA        []string // tried in order
	MSRCUpdates string
	KEV         string
}

// DefaultURLs returns the production endpoints.
func DefaultURLs() URLs {
	return URLs{
		SOFA: []string{
			"https://sofafeed.macadmins.io/v1/macos_data_feed.json",
			"https://raw.githubusercontent.com/macadmins/sofa/main/v1/macos_data_feed.json",
		},
		MSRCUpdates: "https://api.msrc.microsoft.com/cvrf/v3.0/updates",
		KEV:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	}
}

// StateStore is the subset of core.FleetStore the feeds use.
type StateStore interface {
	GetFeedState(ctx context.Context, kind core.FeedKind) (*core.FeedState, error)
	PutFeedState(ctx context.Context, s *core.FeedState) error
}

// Config configures New.
type Config struct {
	// Enabled false: every capability is "disabled", Refresh is a no-op and
	// nothing ever touches the network (config posture_cve_feeds=false).
	Enabled bool
	Store   StateStore   // nil -> state kept in memory only
	HTTP    *http.Client // nil -> client with a 180s timeout
	URLs    URLs         // zero -> DefaultURLs()
	// MSRCMonths: monthly MSRC documents indexed (1..36, 0 -> 12).
	MSRCMonths int
	// RefreshInterval: 0 -> 24h, minimum 1h.
	RefreshInterval time.Duration
	UserAgent       string     // "" -> "Ordinode (+https://github.com/sebastiansantos1986/ordinode)"
	Clock           core.Clock // nil -> core.SystemClock{}
	Log             *slog.Logger
}

// Request timeouts and response size limits.
const (
	requestTimeout = 120 * time.Second
	cvrfTimeout    = 180 * time.Second
	maxFeedBytes   = 32 << 20 // SOFA, KEV
	maxListBytes   = 8 << 20  // MSRC updates list
	maxCVRFBytes   = 96 << 20 // one monthly CVRF document
	retryFailedAge = 30 * time.Minute
	kevSamples     = 25
)

type msrcMonthState struct {
	Revision string    `json:"revision"`
	Rows     []MSRCRow `json:"rows"`
	// Parser is msrcParserVersion of the code that parsed Rows: a month
	// parsed by an older parser is downloaded again on the next refresh
	// even when MSRC did not revise it.
	Parser int `json:"parser,omitempty"`
}

// msrcParserVersion: 2 = product-checked builds, hotpatch rows, product
// names on rows (issue #15).
const msrcParserVersion = 2

// Service implements core.FeedService.
type Service struct {
	cfg  Config
	urls URLs
	http *http.Client
	ua   string
	log  *slog.Logger

	mu          sync.Mutex
	sofa        SOFAData
	sofaETag    string
	sofaMod     string
	msrcMonths  map[string]msrcMonthState
	msrc        MSRCIndex // nil = no Microsoft data
	kev         map[string]core.KEVEntry
	kevETag     string
	kevMod      string
	caps        map[core.FeedKind]*capability
	refreshedAt *time.Time
	refreshing  chan struct{}
	progress    string
	// osCache memoizes OSVulnerabilities per platform, OS name and
	// version: a posture build asks once per device, and most devices
	// share a handful of versions (issue #12). Reset whenever SOFA, MSRC
	// or KEV data change.
	osCache map[string][]core.Vulnerability
}

var _ core.FeedService = (*Service)(nil)

// New validates cfg (ErrInvalid for MSRCMonths outside 0..36).
func New(cfg Config) (*Service, error) {
	if cfg.MSRCMonths < 0 || cfg.MSRCMonths > 36 {
		return nil, invalid("cve_msrc_months must be between 1 and 36")
	}
	if cfg.MSRCMonths == 0 {
		cfg.MSRCMonths = 12
	}
	switch {
	case cfg.RefreshInterval == 0:
		cfg.RefreshInterval = 24 * time.Hour
	case cfg.RefreshInterval < time.Hour:
		cfg.RefreshInterval = time.Hour
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	s := &Service{cfg: cfg, urls: cfg.URLs, http: cfg.HTTP, ua: cfg.UserAgent, log: cfg.Log}
	if len(s.urls.SOFA) == 0 && s.urls.MSRCUpdates == "" && s.urls.KEV == "" {
		s.urls = DefaultURLs()
	}
	if s.http == nil {
		s.http = &http.Client{Timeout: 180 * time.Second}
	}
	if s.ua == "" {
		s.ua = "Ordinode (+https://github.com/sebastiansantos1986/ordinode)"
	}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s.caps = map[core.FeedKind]*capability{
		core.FeedApple:     newCapability(string(core.FeedApple), "Apple macOS security releases (SOFA)", "Public feed: sofafeed.macadmins.io"),
		core.FeedMicrosoft: newCapability(string(core.FeedMicrosoft), "Microsoft security updates (MSRC)", "Public API: api.msrc.microsoft.com"),
		core.FeedKEV:       newCapability(string(core.FeedKEV), "CISA Known Exploited Vulnerabilities", "Public feed: cisa.gov"),
	}
	if !cfg.Enabled {
		for _, c := range s.caps {
			c.state = core.SourceStateDisabled
		}
	}
	return s, nil
}

// Load restores persisted state from Config.Store (call once at startup,
// before the first Refresh). Missing state is not an error.
func (s *Service) Load(ctx context.Context) error {
	if !s.cfg.Enabled || s.cfg.Store == nil {
		return nil
	}
	var oldest *time.Time
	loaded := 0
	for _, kind := range core.FeedKinds {
		st, err := s.cfg.Store.GetFeedState(ctx, kind)
		if errors.Is(err, core.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("feeds: load %s state: %w", kind, err)
		}
		if err := s.restore(st); err != nil {
			s.log.Warn("feeds: ignoring unreadable saved state", "feed", kind, "err", err)
			continue
		}
		if kind == core.FeedApple && !s.sofaLoadedWithModels() {
			// Served, but due now: re-parse for the model lists.
			continue
		}
		loaded++
		if st.FetchedAt != nil && (oldest == nil || st.FetchedAt.Before(*oldest)) {
			t := *st.FetchedAt
			oldest = &t
		}
	}
	s.mu.Lock()
	if loaded == len(core.FeedKinds) {
		s.refreshedAt = oldest
	}
	s.mu.Unlock()
	return nil
}

func (s *Service) restore(st *core.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch st.Kind {
	case core.FeedApple:
		var d SOFAData
		if err := json.Unmarshal(st.Data, &d); err != nil {
			return err
		}
		s.sofa, s.sofaETag, s.sofaMod = d, st.ETag, st.LastModified
		if !sofaHasModels(d) {
			// Saved by a version that did not read SupportedModels (or
			// from a feed without them): forget the validators so the
			// next refresh downloads and parses the feed again instead
			// of getting "304 Not Modified" and keeping no model list.
			s.sofaETag, s.sofaMod = "", ""
		}
		s.osCache = nil
	case core.FeedMicrosoft:
		var m map[string]msrcMonthState
		if err := json.Unmarshal(st.Data, &m); err != nil {
			return err
		}
		s.msrcMonths = m
		if len(m) > 0 {
			s.msrc = indexMonths(m)
			s.osCache = nil
		}
	case core.FeedKEV:
		var list []core.KEVEntry
		if err := json.Unmarshal(st.Data, &list); err != nil {
			return err
		}
		s.kev = map[string]core.KEVEntry{}
		s.osCache = nil
		for _, e := range list {
			s.kev[e.CVE] = e
		}
		s.kevETag, s.kevMod = st.ETag, st.LastModified
	default:
		return fmt.Errorf("unknown feed %q", st.Kind)
	}
	if c := s.caps[st.Kind]; c != nil {
		c.restore(st.Capability)
	}
	return nil
}

func (s *Service) sofaLoadedWithModels() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sofaHasModels(s.sofa)
}

// sofaHasModels reports whether any major of d has a supported-model list.
func sofaHasModels(d SOFAData) bool {
	for _, line := range d {
		if len(line.Models) > 0 {
			return true
		}
	}
	return false
}

func indexMonths(m map[string]msrcMonthState) MSRCIndex {
	rows := make(map[string][]MSRCRow, len(m))
	for id, month := range m {
		rows[id] = month.Rows
	}
	return IndexMSRCMonths(rows)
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
	for _, c := range s.caps {
		if c.state == core.SourceStateError {
			failed = true
		}
	}
	return age > s.cfg.RefreshInterval || (failed && age > retryFailedAge)
}

// Due implements core.FeedService.
func (s *Service) Due() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dueLocked(s.cfg.Clock.Now())
}

// Refreshing implements core.FeedService.
func (s *Service) Refreshing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshing != nil
}

// Progress implements core.FeedService.
func (s *Service) Progress() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshing == nil {
		return ""
	}
	if s.progress == "" {
		return "Loading vulnerability feeds…"
	}
	return s.progress
}

// Refresh implements core.FeedService. Without force it does nothing unless
// Due(); a call while a refresh runs waits for that refresh.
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
	s.refreshing = done
	s.progress = ""
	s.mu.Unlock()

	var wg sync.WaitGroup
	states := make([]*core.FeedState, 3)
	for i, load := range []func(context.Context) *core.FeedState{s.loadSOFA, s.loadMSRC, s.loadKEV} {
		wg.Add(1)
		go func(i int, load func(context.Context) *core.FeedState) {
			defer wg.Done()
			states[i] = load(ctx)
		}(i, load)
	}
	wg.Wait()

	now := s.cfg.Clock.Now()
	s.mu.Lock()
	s.refreshedAt = &now
	s.refreshing = nil
	s.progress = ""
	for _, st := range states {
		if st != nil {
			st.FetchedAt = &now
			st.UpdatedAt = now
			st.Capability = s.caps[st.Kind].snapshot()
		}
	}
	summary := make([]string, 0, 3)
	for _, kind := range core.FeedKinds {
		c := s.caps[kind]
		if c.state == core.SourceStateOK {
			summary = append(summary, string(kind)+": "+c.syncMode)
		} else {
			summary = append(summary, string(kind)+": "+c.err)
		}
	}
	s.mu.Unlock()
	close(done)
	s.log.Info("feeds: refreshed", "result", strings.Join(summary, " | "))

	if s.cfg.Store != nil {
		var errs []error
		for _, st := range states {
			if st == nil {
				continue
			}
			if err := s.cfg.Store.PutFeedState(context.WithoutCancel(ctx), st); err != nil {
				s.log.Error("feeds: saving state failed", "feed", st.Kind, "err", err)
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("feeds: saving state: %w", errors.Join(errs...))
		}
	}
	return nil
}

type fetchResult struct {
	body         []byte
	etag         string
	lastModified string
	notModified  bool
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// msrcHosts may serve CVRF documents.
var msrcHosts = map[string]bool{"api.msrc.microsoft.com": true, "msrc.microsoft.com": true}

// allowedCVRF reports whether a CvrfUrl taken from the MSRC updates list may
// be fetched: https on an MSRC host (default port), or the same scheme and
// host as the configured updates URL (a test server or a mirror).
func (s *Service) allowedCVRF(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" || u.Opaque != "" {
		return false
	}
	if u.Scheme == "https" && msrcHosts[strings.ToLower(u.Hostname())] && (u.Port() == "" || u.Port() == "443") {
		return true
	}
	base, err := url.Parse(s.urls.MSRCUpdates)
	return err == nil && base.Host != "" && (u.Scheme == "https" || u.Scheme == "http") &&
		strings.EqualFold(u.Scheme, base.Scheme) && strings.EqualFold(u.Host, base.Host)
}

// getNoRedirect is get without following redirects (a 3xx is an error).
func (s *Service) getNoRedirect(ctx context.Context, rawURL string, timeout time.Duration, limit int64) (*fetchResult, error) {
	c := *s.http
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return s.fetch(ctx, &c, rawURL, timeout, limit, "", "")
}

// get performs a (conditional) GET with a timeout and a size limit.
func (s *Service) get(ctx context.Context, rawURL string, timeout time.Duration, limit int64, etag, lastModified string) (*fetchResult, error) {
	return s.fetch(ctx, s.http, rawURL, timeout, limit, etag, lastModified)
}

func (s *Service) fetch(ctx context.Context, client *http.Client, rawURL string, timeout time.Duration, limit int64, etag, lastModified string) (*fetchResult, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", hostOf(rawURL), err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", s.ua)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s: %v", hostOf(rawURL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return &fetchResult{notModified: true}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("%s: HTTP %d", hostOf(rawURL), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", hostOf(rawURL), err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s: response larger than %d MiB", hostOf(rawURL), limit>>20)
	}
	return &fetchResult{body: body, etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified")}, nil
}

func (s *Service) loadSOFA(ctx context.Context) *core.FeedState {
	s.mu.Lock()
	c := s.caps[core.FeedApple]
	c.begin()
	have := s.sofa != nil
	etag, mod := s.sofaETag, s.sofaMod
	s.mu.Unlock()

	var lastErr error
	for i, u := range s.urls.SOFA {
		var res *fetchResult
		var err error
		if i == 0 && have {
			res, err = s.get(ctx, u, requestTimeout, maxFeedBytes, etag, mod)
		} else {
			res, err = s.get(ctx, u, requestTimeout, maxFeedBytes, "", "")
		}
		if err != nil {
			lastErr = err
			continue
		}
		var parsed SOFAData
		if !res.notModified {
			if parsed, err = ParseSOFA(res.body); err != nil {
				lastErr = fmt.Errorf("%s: %v", hostOf(u), err)
				continue
			}
		}
		s.mu.Lock()
		if !res.notModified {
			s.sofa = parsed
			s.osCache = nil
			if i == 0 {
				s.sofaETag, s.sofaMod = res.etag, res.lastModified
			}
			c.syncMode = "downloaded"
		} else {
			c.syncMode = "unchanged (not downloaded)"
		}
		majors := make([]int, 0, len(s.sofa))
		for m := range s.sofa {
			majors = append(majors, m)
		}
		sort.Ints(majors)
		for _, m := range majors {
			line := s.sofa[m]
			cves := map[string]bool{}
			for _, r := range line.Releases {
				for _, cve := range r.CVEs {
					cves[cve] = true
				}
			}
			obs := map[string]any{"macOS": line.Name, "major": m, "latest": line.Latest, "security_releases": len(line.Releases), "cves_tracked": len(cves)}
			if len(line.Releases) > 0 {
				r := line.Releases[0]
				obs["newest_release"] = map[string]any{"version": r.Version, "date": r.Date, "cves": len(r.CVEs), "exploited": r.Exploited}
			}
			c.observe(obs)
		}
		c.finish(core.SourceStateOK, "", s.cfg.Clock.Now())
		data, _ := json.Marshal(s.sofa)
		st := &core.FeedState{Kind: core.FeedApple, ETag: s.sofaETag, LastModified: s.sofaMod, Data: data}
		s.mu.Unlock()
		return st
	}
	msg := "no feed URL configured"
	if lastErr != nil {
		msg = lastErr.Error()
	}
	s.mu.Lock()
	c.finish(core.SourceStateError, "Apple feed unavailable: "+msg, s.cfg.Clock.Now())
	s.mu.Unlock()
	return nil
}

func (s *Service) setProgress(p string) {
	s.mu.Lock()
	s.progress = p
	s.mu.Unlock()
}

func (s *Service) loadMSRC(ctx context.Context) *core.FeedState {
	s.mu.Lock()
	c := s.caps[core.FeedMicrosoft]
	c.begin()
	cached := s.msrcMonths
	s.mu.Unlock()

	fail := func(msg string) *core.FeedState {
		s.mu.Lock()
		c.finish(core.SourceStateError, "Microsoft feed unavailable: "+msg, s.cfg.Clock.Now())
		s.mu.Unlock()
		return nil
	}
	res, err := s.get(ctx, s.urls.MSRCUpdates, requestTimeout, maxListBytes, "", "")
	if err != nil {
		return fail(err.Error())
	}
	if res.notModified {
		return fail("unexpected 304 for the updates list")
	}
	months, err := ParseMSRCUpdates(res.body, s.cfg.Clock.Now(), s.cfg.MSRCMonths)
	if err != nil {
		return fail(err.Error())
	}
	next := map[string]msrcMonthState{}
	var failures []string
	downloaded := 0
	for i, m := range months {
		s.setProgress(fmt.Sprintf("Microsoft security data: month %d of %d (%s)", i+1, len(months), m.ID))
		obs := map[string]any{"month": m.ID, "title": m.Title, "released": m.Released.Format(time.RFC3339), "revised": m.Revision}
		if old, ok := cached[m.ID]; ok && old.Revision == m.Revision && old.Parser == msrcParserVersion {
			next[m.ID] = old
			obs["cached"], obs["windows_fixes"] = true, len(old.Rows)
			s.mu.Lock()
			c.observe(obs)
			s.mu.Unlock()
			continue
		}
		var doc *fetchResult
		var err error
		if s.allowedCVRF(m.CvrfURL) {
			doc, err = s.getNoRedirect(ctx, m.CvrfURL, cvrfTimeout, maxCVRFBytes)
		} else {
			err = errors.New("CvrfUrl is not an MSRC URL")
		}
		var rows []MSRCRow
		if err == nil && doc.notModified {
			err = fmt.Errorf("%s: unexpected 304", hostOf(m.CvrfURL))
		}
		if err == nil {
			rows, err = ParseCVRF(doc.body)
		}
		if err != nil {
			if old, ok := cached[m.ID]; ok {
				next[m.ID] = old // keep the older copy
			}
			failures = append(failures, m.ID+": "+err.Error())
			continue
		}
		next[m.ID] = msrcMonthState{Revision: m.Revision, Rows: rows, Parser: msrcParserVersion}
		downloaded++
		obs["cached"], obs["windows_fixes"] = false, len(rows)
		s.mu.Lock()
		c.observe(obs)
		s.mu.Unlock()
	}
	idx := indexMonths(next)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msrcMonths, s.msrc = next, idx
	s.osCache = nil
	c.syncMode = fmt.Sprintf("%d of %d months downloaded, others unchanged", downloaded, len(months))
	state, msg := core.SourceStateOK, ""
	if len(failures) > 0 {
		msg = "Some months could not be loaded: " + strings.Join(failures[:min(3, len(failures))], "; ")
		if len(idx) == 0 {
			state = core.SourceStateError
		}
	}
	c.finish(state, msg, s.cfg.Clock.Now())
	if state != core.SourceStateOK {
		return nil
	}
	data, _ := json.Marshal(next)
	return &core.FeedState{Kind: core.FeedMicrosoft, Data: data}
}

func sortedKEV(m map[string]core.KEVEntry) []core.KEVEntry {
	out := make([]core.KEVEntry, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out
}

func (s *Service) loadKEV(ctx context.Context) *core.FeedState {
	s.mu.Lock()
	c := s.caps[core.FeedKEV]
	c.begin()
	have := s.kev != nil
	etag, mod := s.kevETag, s.kevMod
	s.mu.Unlock()
	if !have {
		etag, mod = "", ""
	}
	res, err := s.get(ctx, s.urls.KEV, requestTimeout, maxFeedBytes, etag, mod)
	var parsed map[string]core.KEVEntry
	if err == nil && !res.notModified {
		parsed, err = ParseKEV(res.body)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		c.finish(core.SourceStateError, "CISA KEV unavailable: "+err.Error(), s.cfg.Clock.Now())
		return nil
	}
	if res.notModified {
		c.syncMode = "unchanged (not downloaded)"
	} else {
		s.kev, s.kevETag, s.kevMod = parsed, res.etag, res.lastModified
		s.osCache = nil
		c.syncMode = "downloaded"
	}
	list := sortedKEV(s.kev)
	for _, e := range list[:min(kevSamples, len(list))] {
		c.observe(e)
	}
	c.count = len(s.kev)
	c.finish(core.SourceStateOK, "", s.cfg.Clock.Now())
	data, _ := json.Marshal(list)
	return &core.FeedState{Kind: core.FeedKEV, ETag: s.kevETag, LastModified: s.kevMod, Data: data}
}

// Statuses implements core.FeedService.
func (s *Service) Statuses(ctx context.Context) ([]core.FeedStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.FeedStatus, 0, len(core.FeedKinds))
	for _, kind := range core.FeedKinds {
		out = append(out, core.FeedStatus{Kind: kind, SourceCapability: s.caps[kind].snapshot()})
	}
	return out, nil
}

// Ready implements core.FeedService.
func (s *Service) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sofa != nil || s.msrc != nil || s.kev != nil
}

// Baselines implements core.FeedService.
func (s *Service) Baselines() core.OSBaselines {
	s.mu.Lock()
	defer s.mu.Unlock()
	return core.OSBaselines{MacLatestByMajor: LatestMacByMajor(s.sofa), WinLatestUBRByBuild: LatestUBRByBuild(s.msrc), MacModelMajors: MacModelMajors(s.sofa)}
}

// OSVulnerabilities implements core.FeedService. The result is a copy the
// caller may change (the Remediation and KBs slices are shared and must
// not be modified in place).
func (s *Service) OSVulnerabilities(platform, osName, osVersion string) []core.Vulnerability {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := platform + "\x00" + osName + "\x00" + osVersion
	list, ok := s.osCache[key]
	if !ok {
		list = s.osVulnerabilitiesLocked(platform, osName, osVersion)
		if s.osCache == nil || len(s.osCache) >= 5000 {
			s.osCache = map[string][]core.Vulnerability{}
		}
		s.osCache[key] = list
	}
	if list == nil {
		return nil
	}
	return append(make([]core.Vulnerability, 0, len(list)), list...)
}

func (s *Service) osVulnerabilitiesLocked(platform, osName, osVersion string) []core.Vulnerability {
	var out []core.Vulnerability
	switch {
	case platform == string(core.PlatformMacOS) && s.sofa != nil:
		list := MacCVEsFor(osVersion, s.sofa)
		if list == nil {
			return nil
		}
		out = make([]core.Vulnerability, 0, len(list))
		for _, e := range list {
			sev := core.SeverityMedium
			if e.Exploited {
				sev = core.SeverityCritical
			}
			out = append(out, s.enrich(core.Vulnerability{CVE: e.CVE, Source: core.VulnSourceOrdinode, Feed: string(core.FeedApple), Severity: sev, Product: "macOS " + osVersion,
				Status: "open", Remediation: []string{e.Fix}, KBs: []string{}, FixedIn: e.FixedIn, URL: e.URL}, e.Exploited))
		}
	case platform == string(core.PlatformWindows) && s.msrc != nil:
		list := WindowsCVEsFor(osVersion, s.msrc)
		if list == nil {
			return nil
		}
		name := osName
		if name == "" {
			name = "Windows"
		}
		out = make([]core.Vulnerability, 0, len(list))
		for _, e := range list {
			kbs := []string{}
			if e.KB != "" {
				kbs = []string{e.KB}
			}
			out = append(out, s.enrich(core.Vulnerability{CVE: e.CVE, Source: core.VulnSourceOrdinode, Feed: string(core.FeedMicrosoft), Severity: e.Severity, Score: e.Score,
				Product: name + " " + osVersion, Status: "open", Remediation: []string{e.Fix}, KBs: kbs, FixedIn: e.FixedIn,
				Description: e.Title}, e.Exploited))
		}
	}
	return out
}

func (s *Service) enrich(v core.Vulnerability, exploited bool) core.Vulnerability {
	_, kev := s.kev[strings.ToUpper(v.CVE)]
	if kev || exploited {
		v.Severity = core.SeverityCritical
		v.Exploit = "Actively used"
	}
	v.KEV = kev
	return v
}

// KEV implements core.FeedService.
func (s *Service) KEV(cve string) (core.KEVEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.kev[strings.ToUpper(strings.TrimSpace(cve))]
	return e, ok
}
