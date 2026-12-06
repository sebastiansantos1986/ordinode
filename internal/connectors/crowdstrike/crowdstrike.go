// Package crowdstrike is the read-only CrowdStrike Falcon connector, ported
// from PatchOps integrations/crowdstrike.mjs: hosts
// (/devices/combined/devices/v1, scope Hosts: Read, required), installed
// applications (/discover/combined/applications/v1, Assets: Read,
// optional) and open vulnerabilities (/spotlight/combined/vulnerabilities/v1,
// Vulnerabilities: Read, optional). Each optional capability is tried
// independently; a missing scope is reported (no_permission), not fatal.
// The cloud (US-1, US-2, EU-1, GovCloud) is auto-detected from the
// x-cs-region header of the token response unless Cloud/BaseURL is set.
// Workstations only unless IncludeServers.
//
// OWNER: module M3 "connectors". Imports allowed: standard library,
// internal/core, internal/connectors.
package crowdstrike

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Clouds maps cloud names to API base URLs.
var Clouds = map[string]string{
	"us-1":     "https://api.crowdstrike.com",
	"us-2":     "https://api.us-2.crowdstrike.com",
	"eu-1":     "https://api.eu-1.crowdstrike.com",
	"us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
	"us-gov-2": "https://api.us-gov-2.crowdstrike.mil",
}

// Config holds the connector settings (ClientSecret is a credential).
type Config struct {
	ClientID               string
	ClientSecret           string
	Cloud                  string // "" = autodetect
	BaseURL                string // overrides Cloud (tests)
	IncludeServers         bool
	CollectApps            bool          // default true in config
	CollectVulnerabilities bool          // default true in config
	MaxApps                int           // 0 -> 500000
	MaxVulnerabilities     int           // 0 -> 250000
	FullSyncInterval       time.Duration // apps/CVEs full refresh; 0 -> 24h
	PageSize               int           // 100..10000, 0 -> 1000
	HTTP                   *http.Client
}

// Configured reports whether client ID and secret are set.
func (c Config) Configured() bool { return c.ClientID != "" && c.ClientSecret != "" }

// String never prints the secret.
func (c Config) String() string {
	return "crowdstrike.Config{ClientID:" + c.ClientID + " Cloud:" + c.Cloud + " ClientSecret:[redacted]}"
}

// GoString never prints the secret.
func (c Config) GoString() string { return c.String() }

const incrementalOverlap = 15 * time.Minute

var exploitStatus = map[int]string{0: "Unproven", 30: "Available", 60: "Easily accessible", 90: "Actively used"}

// Connector implements core.SourceConnector.
type Connector struct {
	cfg          Config
	http         *connectors.HTTP
	token        connectors.TokenCache
	now          func() time.Time
	clouds       map[string]string
	autodiscover bool

	mu      sync.Mutex // guards baseURL
	baseURL string

	hostsCap, appsCap, vulnsCap *connectors.Capability

	// Incremental state. The apps* fields are only touched by the apps
	// collection and the vuln* fields by the vulnerability collection, which
	// run concurrently inside Collect.
	appIndex  map[string]appEntry
	vulnIndex map[string]vulnEntry
	appsSync  appsSync
	vulnsSync vulnsSync
	vulnQuery query
}

type appEntry struct {
	AID string         `json:"aid"`
	App core.SourceApp `json:"app"`
}

type vulnEntry struct {
	AID  string             `json:"aid"`
	Vuln core.Vulnerability `json:"vuln"`
}

type appsPlan struct {
	ExcludePackages bool `json:"exclude_packages"`
	Facet           bool `json:"facet"`
	// V is bumped when planning rules change; older plans are discarded
	// and the next run is a full refresh.
	V int `json:"v,omitempty"`
}

// appsPlanVersion 2: host.id (Discover's "<cid>_<host>" key) is not the
// Falcon AID, so a plan that skipped the host_info facet because host.id
// was present must be redone.
const appsPlanVersion = 3 // 3: refetch to pick up installation paths

type appsSync struct {
	At     string    `json:"apps_at,omitempty"`
	FullAt string    `json:"apps_full_at,omitempty"`
	Plan   *appsPlan `json:"apps_plan,omitempty"`
}

type vulnsSync struct {
	At     string   `json:"vulns_at,omitempty"`
	FullAt string   `json:"vulns_full_at,omitempty"`
	Facets []string `json:"vuln_facets,omitempty"`
}

type query struct {
	Filter string
	Facets []string
}

type exportedState struct {
	BaseURL string               `json:"base_url,omitempty"`
	Apps    map[string]appEntry  `json:"apps,omitempty"`
	Vulns   map[string]vulnEntry `json:"vulns,omitempty"`
	AppSync appsSync             `json:"apps_sync"`
	VulSync vulnsSync            `json:"vulns_sync"`
}

var _ core.SourceConnector = (*Connector)(nil)

// New validates cfg.
func New(cfg Config) (*Connector, error) {
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.Cloud = strings.ToLower(strings.TrimSpace(cfg.Cloud))
	if !cfg.Configured() {
		return nil, fmt.Errorf("%w: crowdstrike: client ID and client secret are required", core.ErrInvalid)
	}
	clouds := make(map[string]string, len(Clouds))
	for k, v := range Clouds {
		clouds[k] = v
	}
	c := &Connector{cfg: cfg, now: time.Now, clouds: clouds}
	switch {
	case strings.TrimSpace(cfg.BaseURL) != "":
		u, err := connectors.CheckBaseURL(cfg.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("crowdstrike: base URL: %w", err)
		}
		c.baseURL = u
	case cfg.Cloud != "":
		u, ok := clouds[cfg.Cloud]
		if !ok {
			return nil, fmt.Errorf("%w: crowdstrike: unknown cloud %q (us-1, us-2, eu-1, us-gov-1, us-gov-2)", core.ErrInvalid, cfg.Cloud)
		}
		c.baseURL = u
	default:
		c.baseURL = clouds["us-1"]
		c.autodiscover = true
	}
	if c.cfg.MaxApps <= 0 {
		c.cfg.MaxApps = 500000
	}
	c.cfg.MaxApps = max(1000, c.cfg.MaxApps)
	if c.cfg.MaxVulnerabilities <= 0 {
		c.cfg.MaxVulnerabilities = 250000
	}
	c.cfg.MaxVulnerabilities = max(1000, c.cfg.MaxVulnerabilities)
	if c.cfg.FullSyncInterval <= 0 {
		c.cfg.FullSyncInterval = 24 * time.Hour
	}
	c.cfg.FullSyncInterval = max(time.Hour, c.cfg.FullSyncInterval)
	if c.cfg.PageSize == 0 {
		c.cfg.PageSize = 1000
	}
	c.cfg.PageSize = max(100, min(c.cfg.PageSize, 10000))
	c.http = &connectors.HTTP{Client: cfg.HTTP, Source: "CrowdStrike"}
	c.hostsCap = connectors.NewCapability("hosts", "Hosts", "Hosts: Read")
	c.appsCap = connectors.NewCapability("apps", "Installed applications", "Assets: Read")
	c.vulnsCap = connectors.NewCapability("vulnerabilities", "Vulnerabilities (Spotlight)", "Vulnerabilities: Read")
	if !cfg.CollectApps {
		c.appsCap.Finish(core.SourceStateDisabled, "", c.now())
	}
	if !cfg.CollectVulnerabilities {
		c.vulnsCap.Finish(core.SourceStateDisabled, "", c.now())
	}
	return c, nil
}

// String never prints credentials or tokens.
func (c *Connector) String() string { return "crowdstrike.Connector{" + c.cfg.String() + "}" }

// GoString never prints credentials or tokens.
func (c *Connector) GoString() string { return c.String() }

// Kind implements core.SourceConnector.
func (c *Connector) Kind() core.SourceKind { return core.SourceCrowdStrike }

// Label implements core.SourceConnector.
func (c *Connector) Label() string { return "CrowdStrike Falcon" }

func (c *Connector) scrub(err error) error { return connectors.Scrub(err, c.cfg.ClientSecret) }

func (c *Connector) base() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.baseURL
}

func (c *Connector) knownCloud(u string) bool {
	for _, v := range c.clouds {
		if v == u {
			return true
		}
	}
	return false
}

func (c *Connector) accessToken(ctx context.Context) (string, error) {
	return c.token.Get(ctx, c.now(), func(ctx context.Context) (string, time.Duration, error) {
		signin := &connectors.HTTP{Client: c.cfg.HTTP, Source: "CrowdStrike sign-in", Retries: 2, Sleep: c.http.Sleep}
		type tokenRes struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   any    `json:"expires_in"`
		}
		request := func(base string) (*http.Response, tokenRes, error) {
			var res tokenRes
			form := url.Values{"client_id": {c.cfg.ClientID}, "client_secret": {c.cfg.ClientSecret}}
			resp, err := signin.PostForm(ctx, base+"/oauth2/token", form, nil, &res)
			return resp, res, err
		}
		base := c.base()
		resp, res, err := request(base)
		// Falcon reports the tenant's cloud in X-Cs-Region; switch to it
		// when the default was wrong (tokens are issued per cloud).
		if resp != nil && c.autodiscover {
			region := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Cs-Region")))
			if u, ok := c.clouds[region]; ok && u != base {
				c.mu.Lock()
				c.baseURL = u
				c.mu.Unlock()
				base = u
				resp, res, err = request(base)
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return "", 0, ctx.Err()
			}
			switch st := connectors.StatusOf(err); {
			case st == http.StatusUnauthorized || st == http.StatusForbidden:
				return "", 0, &connectors.Error{Source: "CrowdStrike sign-in", Status: st, Msg: "credentials were rejected — check the client ID and secret"}
			case st > 0:
				return "", 0, &connectors.Error{Source: "CrowdStrike sign-in", Status: st, Msg: fmt.Sprintf("HTTP %d. If your tenant is not on US-1, set crowdstrike_cloud (us-2, eu-1, us-gov-1, us-gov-2)", st)}
			default:
				host := base
				if u, perr := url.Parse(base); perr == nil {
					host = u.Host
				}
				return "", 0, &connectors.Error{Source: "CrowdStrike sign-in", Msg: "no response from " + host + " (" + strings.TrimPrefix(err.Error(), "CrowdStrike sign-in: ") + ")"}
			}
		}
		if res.AccessToken == "" {
			return "", 0, &connectors.Error{Source: "CrowdStrike sign-in", Msg: "no access token returned"}
		}
		secs, ok := connectors.Number(res.ExpiresIn)
		if !ok || secs <= 0 {
			secs = 1799
		}
		return res.AccessToken, time.Duration(secs) * time.Second, nil
	})
}

type pagination struct {
	Total  any `json:"total"`
	Next   any `json:"next"`
	Offset any `json:"offset"`
	After  any `json:"after"`
}

type page struct {
	Meta struct {
		Pagination pagination `json:"pagination"`
	} `json:"meta"`
	Resources []json.RawMessage `json:"resources"`
}

func (c *Connector) get(ctx context.Context, path string, params url.Values, v any) error {
	tok, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	err = c.http.GetJSON(ctx, c.base()+path+"?"+params.Encode(), connectors.Bearer(tok), v)
	if connectors.StatusOf(err) == http.StatusUnauthorized {
		c.token.Reset()
	}
	return err
}

func (c *Connector) listHosts(ctx context.Context, prog *connectors.Progress) ([]json.RawMessage, error) {
	var hosts []json.RawMessage
	seen := map[string]bool{}
	cursor := ""
	for {
		params := url.Values{"limit": {strconv.Itoa(c.cfg.PageSize)}, "sort": {"device_id.asc"}, "filter": {"platform_name:['Windows','Mac']"}}
		if cursor != "" {
			params.Set("offset", cursor)
		}
		var p page
		if err := c.get(ctx, "/devices/combined/devices/v1", params, &p); err != nil {
			return nil, err
		}
		hosts = append(hosts, p.Resources...)
		pg := p.Meta.Pagination
		total, _ := connectors.Number(pg.Total)
		text := "Hosts " + connectors.FormatCount(len(hosts))
		if total > 0 {
			text += " of " + connectors.FormatCount(int(total))
		}
		prog.Set("hosts", text)
		next := connectors.Str(pg.Next)
		if next == "" {
			if s, ok := pg.Offset.(string); ok {
				next = s
			}
		}
		if len(p.Resources) == 0 || next == "" || seen[next] || (total > 0 && float64(len(hosts)) >= total) {
			return hosts, nil
		}
		seen[next] = true
		cursor = next
	}
}

// pages follows the "after" cursor of the Discover and Spotlight endpoints.
func (c *Connector) pages(ctx context.Context, path string, params url.Values, maxRecords int, each func([]json.RawMessage)) error {
	seen := map[string]bool{}
	fetched := 0
	after := ""
	for {
		q := url.Values{}
		for k, v := range params {
			q[k] = append([]string(nil), v...)
		}
		if after != "" {
			q.Set("after", after)
		}
		var p page
		if err := c.get(ctx, path, q, &p); err != nil {
			return err
		}
		fetched += len(p.Resources)
		each(p.Resources)
		next := connectors.Str(p.Meta.Pagination.After)
		if next == "" {
			next = connectors.Str(p.Meta.Pagination.Next)
		}
		if len(p.Resources) == 0 || next == "" || seen[next] || fetched >= maxRecords {
			return nil
		}
		seen[next] = true
		after = next
	}
}

// Capabilities implements core.SourceConnector (hosts, apps, vulnerabilities).
func (c *Connector) Capabilities() []core.SourceCapability {
	return []core.SourceCapability{c.hostsCap.Snapshot(), c.appsCap.Snapshot(), c.vulnsCap.Snapshot()}
}

// ExportState implements core.SourceConnector (detected base URL, per-host
// app/CVE caches, last full refresh time, "changed since" cursors).
func (c *Connector) ExportState() ([]byte, error) {
	st := exportedState{Apps: c.appIndex, Vulns: c.vulnIndex, AppSync: c.appsSync, VulSync: c.vulnsSync}
	if c.autodiscover {
		st.BaseURL = c.base()
	}
	return json.Marshal(st)
}

// ImportState implements core.SourceConnector. A saved base URL is used
// only when the cloud is auto-detected and it is one of the known clouds.
func (c *Connector) ImportState(state []byte) error {
	if len(state) == 0 {
		return nil
	}
	var st exportedState
	if err := json.Unmarshal(state, &st); err != nil {
		return fmt.Errorf("%w: crowdstrike: connector state: %v", core.ErrInvalid, err)
	}
	c.appIndex, c.vulnIndex = st.Apps, st.Vulns
	c.appsSync, c.vulnsSync = st.AppSync, st.VulSync
	if c.autodiscover && st.BaseURL != "" && c.knownCloud(st.BaseURL) {
		c.mu.Lock()
		c.baseURL = st.BaseURL
		c.mu.Unlock()
	}
	return nil
}

var serverRE = regexp.MustCompile(`(?i)server|domain controller`)

// Collect implements core.SourceConnector.
func (c *Connector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	prog := connectors.NewProgress(progress)
	c.hostsCap.Begin()
	raws, err := c.listHosts(ctx, prog)
	if err != nil {
		err = c.scrub(err)
		if ctx.Err() == nil {
			c.hostsCap.Finish(core.SourceStateError, err.Error(), c.now())
		}
		return nil, err
	}
	var records []core.SourceRecord
	for _, raw := range raws {
		v, err := connectors.DecodeJSON(raw)
		if err != nil {
			continue
		}
		c.hostsCap.Observe(v)
		rec := normalizeHost(v)
		if rec.Platform != "windows" && rec.Platform != "macos" {
			continue
		}
		// Servers and domain controllers are out of scope unless included.
		if !c.cfg.IncludeServers && serverRE.MatchString(rec.Sensor.ProductType) {
			continue
		}
		records = append(records, rec)
	}
	c.hostsCap.SetSyncMode("full")
	c.hostsCap.Finish(core.SourceStateOK, "", c.now())

	var apps map[string][]core.SourceApp
	var vulns map[string][]core.Vulnerability
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); apps = c.collectApps(ctx, full, prog, true) }()
	go func() { defer wg.Done(); vulns = c.collectVulns(ctx, full, prog) }()
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	vulnsOK := c.vulnsCap.State() == core.SourceStateOK
	for i := range records {
		// No Discover rows for a host means "unknown", not "nothing installed".
		if a, ok := apps[records[i].SourceID]; ok {
			records[i].AppsCollected = true
			records[i].Apps = a
		}
		if vulnsOK {
			records[i].VulnerabilitiesCollected = true
			records[i].Vulnerabilities = vulns[records[i].SourceID]
			if records[i].Vulnerabilities == nil {
				records[i].Vulnerabilities = []core.Vulnerability{}
			}
		}
	}
	return records, nil
}

func (c *Connector) capabilityError(capab *connectors.Capability, err error) {
	if connectors.StatusOf(err) == http.StatusForbidden {
		extra := ""
		switch capab.Scope {
		case "Assets: Read":
			extra = " (and a Falcon Discover / Exposure Management license)"
		case "Vulnerabilities: Read":
			extra = " (and a Falcon Spotlight license)"
		}
		capab.Finish(core.SourceStateNoPermission, `The API client needs the "`+capab.Scope+`" scope`+extra+".", c.now())
		return
	}
	capab.Finish(core.SourceStateError, c.scrub(err).Error(), c.now())
}

// incrementalSince returns the "changed since" timestamp, or "" when a full
// download is due (forced, never done, or older than FullSyncInterval).
func (c *Connector) incrementalSince(last, lastFull string, full bool) string {
	if full {
		return ""
	}
	lf, err1 := time.Parse(time.RFC3339, lastFull)
	l, err2 := time.Parse(time.RFC3339, last)
	if err1 != nil || err2 != nil || c.now().Sub(lf) > c.cfg.FullSyncInterval {
		return ""
	}
	return l.Add(-incrementalOverlap).UTC().Format("2006-01-02T15:04:05Z")
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// planApps probes once for the lightest query this tenant supports.
func (c *Connector) planApps(ctx context.Context) (appsPlan, error) {
	plan := appsPlan{ExcludePackages: true, V: appsPlanVersion}
	var p page
	err := c.get(ctx, "/discover/combined/applications/v1", url.Values{"limit": {"5"}, "filter": {"category:!'Software Packages'"}}, &p)
	if err != nil {
		if connectors.StatusOf(err) != http.StatusBadRequest {
			return plan, err
		}
		plan.ExcludePackages = false
		p = page{}
		if err := c.get(ctx, "/discover/combined/applications/v1", url.Values{"limit": {"5"}}, &p); err != nil {
			return plan, err
		}
	}
	hasHost := false
	for _, raw := range p.Resources {
		if v, err := connectors.DecodeJSON(raw); err == nil && appHostID(v) != "" {
			hasHost = true
		}
	}
	plan.Facet = !hasHost && len(p.Resources) > 0
	return plan, nil
}

func (c *Connector) collectApps(ctx context.Context, full bool, prog *connectors.Progress, allowReplan bool) map[string][]core.SourceApp {
	if !c.cfg.CollectApps {
		return nil
	}
	capab := c.appsCap
	started := c.now()
	if c.appsSync.Plan != nil && c.appsSync.Plan.V < appsPlanVersion {
		c.appsSync.Plan = nil
		full = true
	}
	since := c.incrementalSince(c.appsSync.At, c.appsSync.FullAt, full)
	if c.appIndex == nil {
		c.appIndex = map[string]appEntry{}
	}
	byHostName := map[string]string{}
	for k, e := range c.appIndex {
		byHostName[e.AID+"|"+e.App.Name] = k
	}
	skipped := 0
	plan := c.appsSync.Plan
	run := func(filter string) error {
		var parts []string
		if filter != "" {
			parts = append(parts, filter)
		}
		if plan.ExcludePackages {
			parts = append(parts, "category:!'Software Packages'")
		}
		params := url.Values{"limit": {"1000"}}
		if plan.Facet {
			params.Set("facet", "host_info")
		}
		if len(parts) > 0 {
			params.Set("filter", strings.Join(parts, "+"))
		}
		seen := 0
		return c.pages(ctx, "/discover/combined/applications/v1", params, c.cfg.MaxApps, func(res []json.RawMessage) {
			seen += len(res)
			suffix := ""
			if filter != "" {
				suffix = " changed"
			}
			prog.Set("apps", "Installed apps "+connectors.FormatCount(seen)+" records"+suffix)
			for _, raw := range res {
				v, err := connectors.DecodeJSON(raw)
				if err != nil {
					skipped++
					continue
				}
				capab.Observe(v)
				aid := appHostID(v)
				app := normalizeApp(v)
				if aid == "" || app.Name == "" || appKind(v) != "application" {
					skipped++
					continue
				}
				key := connectors.StrAt(v, "id")
				if key == "" {
					key = aid + "|" + app.Name + "|" + app.Version
				}
				// An upgraded app replaces its older record on the same host.
				hn := aid + "|" + app.Name
				if prev, ok := byHostName[hn]; ok && prev != key {
					delete(c.appIndex, prev)
				}
				byHostName[hn] = key
				c.appIndex[key] = appEntry{AID: aid, App: app}
			}
		})
	}
	reset := func() {
		c.appIndex = map[string]appEntry{}
		byHostName = map[string]string{}
	}
	err := func() error {
		capab.Begin()
		if plan == nil {
			p, err := c.planApps(ctx)
			if err != nil {
				return err
			}
			plan = &p
			c.appsSync.Plan = plan
		}
		mode := "full"
		if since != "" {
			if err := run("last_updated_timestamp:>'" + since + "'"); err == nil {
				mode = "incremental"
			} else {
				if connectors.StatusOf(err) != http.StatusBadRequest {
					return err
				}
				capab.Begin()
				reset()
				if err := run(""); err != nil {
					return err
				}
				mode = "full (incremental filter not supported)"
			}
		} else {
			reset()
			if err := run(""); err != nil {
				return err
			}
		}
		c.appsSync.At = stamp(started)
		if mode != "incremental" {
			c.appsSync.FullAt = stamp(started)
		}
		desc := mode + "; " + connectors.FormatCount(skipped) + " libraries/extensions skipped"
		if plan.ExcludePackages {
			desc += ", software packages filtered out by CrowdStrike"
		}
		if !plan.Facet {
			desc += ", compact records"
		}
		capab.SetCount(len(c.appIndex))
		capab.SetSyncMode(desc)
		capab.Finish(core.SourceStateOK, "", c.now())
		return nil
	}()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if connectors.StatusOf(err) == http.StatusBadRequest && plan != nil && plan.ExcludePackages && allowReplan {
			// The package filter isn't accepted by this tenant: plan again without it.
			c.appsSync.Plan = &appsPlan{ExcludePackages: false, Facet: plan.Facet, V: appsPlanVersion}
			return c.collectApps(ctx, true, prog, false)
		}
		c.capabilityError(capab, err)
	}
	byHost := map[string][]core.SourceApp{}
	for _, e := range c.appIndex {
		byHost[e.AID] = append(byHost[e.AID], e.App)
	}
	for _, list := range byHost {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Name != list[j].Name {
				return list[i].Name < list[j].Name
			}
			return list[i].Version < list[j].Version
		})
	}
	return byHost
}

// vulnSyncMode notes when the vulnerability download stopped at the
// configured maximum: findings beyond it are missing, and the scanner
// comparison then counts their CVEs as Ordinode-only (issue #15).
func vulnSyncMode(mode string, n, maxRecords int) string {
	if maxRecords > 0 && n >= maxRecords {
		return fmt.Sprintf("%s; stopped at the limit of %d findings: some are missing", mode, maxRecords)
	}
	return mode
}

func (c *Connector) collectVulns(ctx context.Context, full bool, prog *connectors.Progress) map[string][]core.Vulnerability {
	if !c.cfg.CollectVulnerabilities {
		return nil
	}
	capab := c.vulnsCap
	started := c.now()
	if c.vulnIndex == nil {
		c.vulnIndex = map[string]vulnEntry{}
	}
	run := func(q query, incremental bool) error {
		params := url.Values{"limit": {"1000"}, "filter": {q.Filter}}
		for _, f := range q.Facets {
			params.Add("facet", f)
		}
		seen := 0
		return c.pages(ctx, "/spotlight/combined/vulnerabilities/v1", params, c.cfg.MaxVulnerabilities, func(res []json.RawMessage) {
			seen += len(res)
			suffix := ""
			if incremental {
				suffix = " changed"
			}
			prog.Set("vulns", "Vulnerabilities "+connectors.FormatCount(seen)+" records"+suffix)
			for _, raw := range res {
				v, err := connectors.DecodeJSON(raw)
				if err != nil {
					continue
				}
				capab.Observe(v)
				aid, vuln := normalizeVulnerability(v)
				if aid == "" || vuln.CVE == "" {
					continue
				}
				key := connectors.StrAt(v, "id")
				if key == "" {
					key = aid + "|" + vuln.CVE
				}
				// In incremental mode closed / expired findings are removed.
				if incremental && vuln.Status != "open" && vuln.Status != "reopen" {
					delete(c.vulnIndex, key)
				} else {
					c.vulnIndex[key] = vulnEntry{AID: aid, Vuln: vuln}
				}
			}
		})
	}
	fullRun := func() error {
		// Tenants differ in the filters/facets they accept: fall back step
		// by step on 400 and keep the most detailed query that works.
		// host_info is left out: records already carry the host id.
		attempts := []query{
			{Filter: "status:['open','reopen']", Facets: []string{"cve", "remediation"}},
			{Filter: "status:'open'", Facets: []string{"cve", "remediation"}},
			{Filter: "status:'open'", Facets: []string{"cve"}},
		}
		var last error
		for _, q := range attempts {
			capab.Begin()
			c.vulnIndex = map[string]vulnEntry{}
			err := run(q, false)
			if err == nil {
				c.vulnQuery = q
				c.vulnsSync.Facets = q.Facets
				return nil
			}
			if connectors.StatusOf(err) != http.StatusBadRequest {
				return err
			}
			last = err
		}
		return last
	}
	since := c.incrementalSince(c.vulnsSync.At, c.vulnsSync.FullAt, full)
	mode := "full"
	var err error
	if since != "" {
		capab.Begin()
		facets := []string{"cve", "remediation"}
		if len(c.vulnsSync.Facets) > 0 {
			facets = nil
			for _, f := range c.vulnsSync.Facets {
				if f != "host_info" {
					facets = append(facets, f)
				}
			}
		}
		q := query{Filter: "updated_timestamp:>'" + since + "'", Facets: facets}
		if err = run(q, true); err == nil {
			c.vulnQuery = q
			mode = "incremental"
		} else if connectors.StatusOf(err) == http.StatusBadRequest {
			err = fullRun()
			mode = "full (incremental filter not supported)"
		}
	} else {
		err = fullRun()
	}
	if err != nil {
		if ctx.Err() == nil {
			c.capabilityError(capab, err)
		}
	} else {
		c.vulnsSync.At = stamp(started)
		if mode != "incremental" {
			c.vulnsSync.FullAt = stamp(started)
		}
		capab.SetSyncMode(vulnSyncMode(mode, len(c.vulnIndex), c.cfg.MaxVulnerabilities))
		capab.SetCount(len(c.vulnIndex))
		capab.Finish(core.SourceStateOK, "", c.now())
	}
	byHost := map[string][]core.Vulnerability{}
	for _, e := range c.vulnIndex {
		byHost[e.AID] = append(byHost[e.AID], e.Vuln)
	}
	for _, list := range byHost {
		sort.Slice(list, func(i, j int) bool { return list[i].CVE < list[j].CVE })
	}
	return byHost
}

// DarwinToMacMajor maps a Darwin major to the macOS major (Darwin 25 ->
// macOS 26; Darwin 20..24 -> 11..15).
func DarwinToMacMajor(darwin int) int {
	if darwin >= 25 {
		return darwin + 1
	}
	return darwin - 9
}

func platformOf(name string) string {
	switch strings.ToLower(name) {
	case "windows":
		return "windows"
	case "mac":
		return "macos"
	case "linux":
		return "linux"
	}
	return "other"
}

var (
	winKernelRE = regexp.MustCompile(`^10\.0\.\d{5}\.\d+$`)
	winBuildRE  = regexp.MustCompile(`^\d{5}\.\d+$`)
	winBuild5RE = regexp.MustCompile(`^\d{5}$`)
	macNameRE   = regexp.MustCompile(`\((\d+(?:\.\d+)*)\)`)
	digitsRE    = regexp.MustCompile(`^\d+$`)
	darwinRE    = regexp.MustCompile(`^(\d+)\.(\d+)`)
	kbAnyRE     = regexp.MustCompile(`(?i)KB\d{6,8}`)
	dotAppRE    = regexp.MustCompile(`(?i)\.app$`)
	extRE       = regexp.MustCompile(`(?i)extension`)
	pkgCatRE    = regexp.MustCompile(`(?i)software package|librar|package`)
	pkgTypeRE   = regexp.MustCompile(`(?i)package|librar`)
)

// OSVersion derives the OS version of a Falcon host record; approximate is
// true when only a partial version is known (precise sources then win).
func OSVersion(host json.RawMessage) (version string, approximate bool) {
	v, err := connectors.DecodeJSON(host)
	if err != nil {
		return "", true
	}
	return osVersion(v)
}

func osVersion(h any) (string, bool) {
	switch platformOf(connectors.StrAt(h, "platform_name")) {
	case "windows":
		kernel := connectors.StrAt(h, "kernel_version")
		if winKernelRE.MatchString(kernel) {
			return kernel, false
		}
		build := connectors.StrAt(h, "os_build")
		if winBuildRE.MatchString(build) {
			return "10.0." + build, false
		}
		if winBuild5RE.MatchString(build) {
			return "10.0." + build, true
		}
		return "", true
	case "macos":
		// Falcon's major/minor_version and kernel_version on Macs are Darwin
		// numbers (Darwin 25.x = macOS 26.x), not macOS versions.
		fromName := ""
		if m := macNameRE.FindStringSubmatch(connectors.StrAt(h, "os_version")); m != nil {
			fromName = m[1]
		}
		maj := strings.TrimSpace(connectors.StrAt(h, "major_version"))
		mnr := strings.TrimSpace(connectors.StrAt(h, "minor_version"))
		var darwin []int
		if digitsRE.MatchString(maj) && digitsRE.MatchString(mnr) {
			a, _ := strconv.Atoi(maj)
			b, _ := strconv.Atoi(mnr)
			darwin = []int{a, b}
		} else if m := darwinRE.FindStringSubmatch(connectors.StrAt(h, "kernel_version")); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			darwin = []int{a, b}
		}
		if darwin != nil && darwin[0] >= 20 {
			macMajor := DarwinToMacMajor(darwin[0])
			nameMajor := -1
			if fromName != "" {
				nameMajor, _ = strconv.Atoi(strings.SplitN(fromName, ".", 2)[0])
			}
			if fromName == "" || nameMajor == macMajor {
				return fmt.Sprintf("%d.%d", macMajor, darwin[1]), true
			}
		} else if darwin != nil && darwin[0] >= 11 && fromName == "" {
			return fmt.Sprintf("%d.%d", darwin[0], darwin[1]), true // already a macOS version
		}
		return fromName, true
	}
	return "", true
}

// NormalizeHost converts one Falcon host record.
func NormalizeHost(host json.RawMessage) (core.SourceRecord, error) {
	v, err := connectors.DecodeJSON(host)
	if err != nil {
		return core.SourceRecord{}, fmt.Errorf("%w: crowdstrike: host record is not valid JSON", core.ErrInvalid)
	}
	if _, ok := v.(map[string]any); !ok {
		return core.SourceRecord{}, fmt.Errorf("%w: crowdstrike: host record is not an object", core.ErrInvalid)
	}
	return normalizeHost(v), nil
}

func normalizeHost(h any) core.SourceRecord {
	str := func(k string) string { return connectors.StrAt(h, k) }
	platform := platformOf(str("platform_name"))
	version, approx := osVersion(h)
	name := connectors.Str(connectors.Get(h, "os_version"))
	build := ""
	switch platform {
	case "windows":
		b, _ := core.WindowsBuildParts(version)
		switch {
		case b >= 22000:
			name = "Windows 11"
		case b > 0:
			name = "Windows 10"
		case name == "":
			name = "Windows"
		}
	case "macos":
		name = "macOS"
		build = str("os_build")
	}
	serial := str("serial_number")
	if connectors.Get(h, "serial_number") == nil {
		serial = str("system_serial_number")
	}
	status := str("status")
	var tags []string
	if arr, ok := connectors.Get(h, "tags").([]any); ok {
		for _, t := range arr {
			if s := connectors.Str(t); s != "" {
				tags = append(tags, s)
			}
		}
	}
	managed := true
	rec := core.SourceRecord{
		Source:        core.SourceCrowdStrike,
		SourceID:      str("device_id"),
		Hostname:      str("hostname"),
		SerialNumber:  core.NormalizeSerial(serial),
		Platform:      platform,
		Model:         str("system_product_name"),
		Manufacturer:  str("system_manufacturer"),
		OS:            core.SourceOS{Name: name, Version: version, Build: build},
		OSApproximate: approx,
		User:          core.SourceUser{Name: str("last_login_user")},
		LastCheckIn:   connectors.Time(connectors.Get(h, "last_seen")),
		EnrolledAt:    connectors.Time(connectors.Get(h, "first_seen")),
		Managed:       &managed,
		Compliance:    "unknown",
		Sensor: &core.SensorInfo{
			Version:     str("agent_version"),
			RFM:         strings.EqualFold(str("reduced_functionality_mode"), "yes"),
			Status:      status,
			Contained:   strings.EqualFold(status, "contained") || strings.EqualFold(status, "containment_pending"),
			ProductType: str("product_type_desc"),
			Tags:        tags,
		},
	}
	if platform == "macos" && reMacModelIdentifier.MatchString(rec.Model) {
		// Falcon's system_product_name of a Mac is Apple's model
		// identifier ("MacBookPro14,1"): hardware support (issue #27).
		rec.ModelIdentifier = rec.Model
	}
	if b, err := json.Marshal(connectors.Redact(h)); err == nil {
		rec.Raw = b
	}
	return rec
}

// reMacModelIdentifier matches an Apple model identifier ("Mac14,2").
var reMacModelIdentifier = regexp.MustCompile(`^[A-Za-z]+\d+,\d+$`)

// AppKind classifies a Falcon asset: "application", "package" (libraries,
// dev packages) or "browser_extension". Only applications are kept.
func AppKind(app json.RawMessage) string {
	v, err := connectors.DecodeJSON(app)
	if err != nil {
		return "application"
	}
	return appKind(v)
}

func appKind(a any) string {
	swType := connectors.StrAt(a, "software_type")
	if connectors.Truthy(connectors.Get(a, "browser_extension")) || extRE.MatchString(swType) {
		return "browser_extension"
	}
	if connectors.Truthy(connectors.Get(a, "dev_package")) || pkgCatRE.MatchString(connectors.StrAt(a, "category")) || pkgTypeRE.MatchString(swType) {
		return "package"
	}
	return "application"
}

// appHostID returns the Falcon AID (the hosts' device_id) of a Discover
// application. host.id is Discover's own "<cid>_<host>" key and never
// matches a device_id, so it is deliberately not used.
func appHostID(a any) string {
	return connectors.Str(connectors.Coalesce(
		connectors.Get(a, "host", "aid"), connectors.Get(a, "host", "device_id"), connectors.Get(a, "aid")))
}

func normalizeApp(a any) core.SourceApp {
	return core.SourceApp{
		Name:      dotAppRE.ReplaceAllString(connectors.StrAt(a, "name"), ""),
		Version:   connectors.StrAt(a, "version"),
		Publisher: connectors.StrAt(a, "vendor"),
		Path:      appPath(a),
	}
}

// appPath reads Discover's installation_paths (or a single path field).
func appPath(a any) string {
	var out []string
	seen := map[string]bool{}
	add := func(v any) {
		if s := strings.TrimSpace(connectors.Str(v)); s != "" && !seen[s] && len(out) < 5 {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, k := range []string{"installation_paths", "installation_path", "install_path", "path"} {
		switch v := connectors.Get(a, k).(type) {
		case []any:
			for _, x := range v {
				add(x)
			}
		case nil:
		default:
			add(v)
		}
		if len(out) > 0 {
			break
		}
	}
	return strings.Join(out, "; ")
}

// NormalizeVulnerability converts one Spotlight vulnerability (exploit
// status codes 0/30/60/90 -> Unproven/Available/Easily accessible/Actively
// used; KBs extracted from the remediation entities).
func NormalizeVulnerability(v json.RawMessage) (aid string, out core.Vulnerability, err error) {
	g, err := connectors.DecodeJSON(v)
	if err != nil {
		return "", core.Vulnerability{}, fmt.Errorf("%w: crowdstrike: vulnerability record is not valid JSON", core.ErrInvalid)
	}
	aid, out = normalizeVulnerability(g)
	return aid, out, nil
}

func normalizeVulnerability(v any) (string, core.Vulnerability) {
	cve := connectors.Get(v, "cve")
	id := strings.ToUpper(connectors.Str(connectors.Coalesce(connectors.Get(cve, "id"), connectors.Get(v, "cve_id"), connectors.Get(v, "vulnerability_id"))))
	sev := strings.ToLower(connectors.Str(connectors.Coalesce(connectors.Get(cve, "severity"), connectors.Get(v, "severity"))))
	if !core.ValidSeverity(sev) {
		sev = core.SeverityLow
	}
	out := core.Vulnerability{
		CVE:      id,
		Source:   string(core.SourceCrowdStrike),
		Severity: sev,
		ExPRT:    strings.ToLower(connectors.StrAt(cve, "exprt_rating")),
		KEV:      connectors.Truthy(connectors.Coalesce(connectors.Get(cve, "cisa_info", "is_cisa_kev"), connectors.Get(cve, "is_cisa_kev"))),
	}
	if f, ok := connectors.Number(connectors.Coalesce(connectors.Get(cve, "base_score"), connectors.Get(cve, "cvss_base_score"))); ok && f != 0 {
		out.Score = &f
	}
	if es := connectors.Get(cve, "exploit_status"); es != nil {
		if f, ok := connectors.Number(es); ok {
			if label, ok := exploitStatus[int(f)]; ok && float64(int(f)) == f {
				out.Exploit = label
			} else {
				out.Exploit = connectors.Str(es)
			}
		} else {
			out.Exploit = connectors.Str(es)
		}
	}
	app := connectors.Get(v, "app")
	if arr, ok := connectors.Get(v, "apps").([]any); ok && len(arr) > 0 {
		app = arr[0]
	}
	out.Product = connectors.StrAt(app, "product_name_version")
	if out.Product == "" {
		var parts []string
		if p := connectors.Str(connectors.Coalesce(connectors.Get(app, "product_name_normalized"), connectors.Get(app, "product_name"))); p != "" {
			parts = append(parts, p)
		}
		if ver := connectors.StrAt(app, "version"); ver != "" {
			parts = append(parts, ver)
		}
		out.Product = strings.Join(parts, " ")
	}
	out.Status = strings.ToLower(connectors.StrAt(v, "status"))
	if out.Status == "" {
		out.Status = "open"
	}
	if ents, ok := connectors.Get(v, "remediation", "entities").([]any); ok {
		for _, e := range ents {
			t := connectors.StrAt(e, "title")
			if t == "" {
				t = connectors.StrAt(e, "action")
			}
			if t == "" {
				t = connectors.StrAt(e, "reference")
			}
			if t != "" && len(out.Remediation) < 3 {
				out.Remediation = append(out.Remediation, t)
			}
		}
	}
	if rem := connectors.Get(v, "remediation"); rem != nil {
		b, _ := json.Marshal(rem)
		seen := map[string]bool{}
		for _, m := range kbAnyRE.FindAllString(string(b), -1) {
			if kb := core.NormalizeKB(m); kb != "" && !seen[kb] {
				seen[kb] = true
				out.KBs = append(out.KBs, kb)
			}
		}
	}
	out.FirstSeen = connectors.Time(connectors.Get(v, "created_timestamp"))
	desc := connectors.StrAt(cve, "description")
	if r := []rune(desc); len(r) > 400 {
		desc = string(r[:400])
	}
	out.Description = desc
	aid := connectors.Str(connectors.Coalesce(connectors.Get(v, "aid"), connectors.Get(v, "host_info", "aid")))
	return aid, out
}
