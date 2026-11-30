// Package intune is the read-only Microsoft Intune connector (Microsoft
// Graph v1.0, app-only client credentials), ported from PatchOps
// integrations/intune.mjs. It implements core.SourceConnector and
// core.GroupResolver.
//
// Entra app permissions (application, admin consent): required
// DeviceManagementManagedDevices.Read.All; optional
// DeviceManagementConfiguration.Read.All (exact installed-KB lists from the
// contrib/intune/Detect-InstalledKBs.ps1 Remediation, read from the Graph
// BETA deviceHealthScripts/{id}/deviceRunStates endpoint) and
// GroupMember.Read.All + User.Read.All (group conditions).
//
// OWNER: module M3 "connectors". Imports allowed: standard library,
// internal/core, internal/connectors.
//
// Required tests: see internal/connectors/doc.go (Intune items).
package intune

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Config holds the connector settings. ClientSecret is a credential: it is
// never logged, persisted or returned (String/GoString redact it).
type Config struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	// IncludeApps fetches discovered apps per device (one Graph call per
	// PC whose lastSyncDateTime changed). Default true in config.
	IncludeApps bool
	// AppConcurrency: parallel app calls (1..10, 0 -> 4).
	AppConcurrency int
	// KBScriptID is the Remediation GUID (empty = exact KB lists off).
	KBScriptID string
	// GraphURL / GraphBetaURL / LoginURL override endpoints in tests
	// ("" -> https://graph.microsoft.com/v1.0, .../beta,
	// https://login.microsoftonline.com).
	GraphURL, GraphBetaURL, LoginURL string
	HTTP                             *http.Client
}

// Configured reports whether tenant, client ID and secret are all set.
func (c Config) Configured() bool {
	return c.TenantID != "" && c.ClientID != "" && c.ClientSecret != ""
}

// String never prints the secret.
func (c Config) String() string {
	return "intune.Config{TenantID:" + c.TenantID + " ClientID:" + c.ClientID + " ClientSecret:[redacted]}"
}

// GoString never prints the secret.
func (c Config) GoString() string { return c.String() }

const (
	defaultGraph     = "https://graph.microsoft.com/v1.0"
	defaultGraphBeta = "https://graph.microsoft.com/beta"
	defaultLogin     = "https://login.microsoftonline.com"

	maxGroupConditions = 25
	maxGroups          = 50
	groupRetryAfter    = 5 * time.Minute
)

var deviceFields = strings.Join([]string{
	"id", "deviceName", "serialNumber", "operatingSystem", "osVersion", "complianceState", "isEncrypted",
	"lastSyncDateTime", "enrolledDateTime", "userPrincipalName", "userDisplayName", "emailAddress", "model",
	"manufacturer", "managementAgent", "jailBroken", "managedDeviceOwnerType", "azureADDeviceId",
}, ",")

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Connector implements core.SourceConnector and core.GroupResolver.
type Connector struct {
	cfg   Config
	http  *connectors.HTTP
	token connectors.TokenCache
	now   func() time.Time

	devices, kbReports, groupsCap, appsCap *connectors.Capability

	mu       sync.Mutex // guards appCache and groups
	appCache map[string]appCacheEntry
	groups   groupState

	groupsMu sync.Mutex // serializes group fetches
}

type appCacheEntry struct {
	LastSync string           `json:"last_sync"`
	Apps     []core.SourceApp `json:"apps"`
}

type groupState struct {
	Wanted     []core.GroupCondition `json:"wanted,omitempty"`
	Members    core.UserGroups       `json:"members,omitempty"`
	GroupNames []string              `json:"group_names,omitempty"`
	FetchedAt  *time.Time            `json:"fetched_at,omitempty"`
	// not persisted: failure back-off
	failedAt  time.Time
	failedKey string
	failedErr error
}

type exportedState struct {
	Apps   map[string]appCacheEntry `json:"apps,omitempty"`
	Groups *groupState              `json:"groups,omitempty"`
}

var (
	_ core.SourceConnector = (*Connector)(nil)
	_ core.GroupResolver   = (*Connector)(nil)
)

// New validates cfg (ErrInvalid when not Configured or KBScriptID is not a GUID).
func New(cfg Config) (*Connector, error) {
	cfg.TenantID = strings.TrimSpace(cfg.TenantID)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.KBScriptID = strings.TrimSpace(cfg.KBScriptID)
	if !cfg.Configured() {
		return nil, fmt.Errorf("%w: intune: tenant ID, client ID and client secret are required", core.ErrInvalid)
	}
	if cfg.KBScriptID != "" && !guidRE.MatchString(cfg.KBScriptID) {
		return nil, fmt.Errorf("%w: intune: the KB script ID must be a GUID", core.ErrInvalid)
	}
	if cfg.AppConcurrency == 0 {
		cfg.AppConcurrency = 4
	}
	cfg.AppConcurrency = max(1, min(cfg.AppConcurrency, 10))
	var err error
	for _, u := range []struct {
		v   *string
		def string
	}{{&cfg.GraphURL, defaultGraph}, {&cfg.GraphBetaURL, defaultGraphBeta}, {&cfg.LoginURL, defaultLogin}} {
		if *u.v == "" {
			*u.v = u.def
		}
		if *u.v, err = connectors.CheckBaseURL(*u.v); err != nil {
			return nil, fmt.Errorf("intune: endpoint: %w", err)
		}
	}
	c := &Connector{
		cfg:       cfg,
		http:      &connectors.HTTP{Client: cfg.HTTP, Source: "Intune"},
		now:       time.Now,
		devices:   connectors.NewCapability("devices", "Managed devices", "DeviceManagementManagedDevices.Read.All"),
		kbReports: connectors.NewCapability("kb_reports", "Installed KB reports (Remediation)", "DeviceManagementConfiguration.Read.All"),
		groupsCap: connectors.NewCapability("groups", "Group membership (for queries on Group)", "GroupMember.Read.All, User.Read.All"),
		appsCap:   connectors.NewCapability("apps", "Installed apps (discovered)", "DeviceManagementManagedDevices.Read.All"),
		appCache:  map[string]appCacheEntry{},
	}
	if !cfg.IncludeApps {
		c.appsCap.Finish(core.SourceStateDisabled, "", c.now())
	}
	c.groupsCap.Finish(core.SourceStateDisabled, "", c.now())
	if cfg.KBScriptID == "" {
		c.kbReports.Finish(core.SourceStateDisabled, "", c.now())
	}
	return c, nil
}

// String never prints credentials or tokens.
func (c *Connector) String() string { return "intune.Connector{" + c.cfg.String() + "}" }

// GoString never prints credentials or tokens.
func (c *Connector) GoString() string { return c.String() }

// Kind implements core.SourceConnector.
func (c *Connector) Kind() core.SourceKind { return core.SourceIntune }

// Label implements core.SourceConnector.
func (c *Connector) Label() string { return "Microsoft Intune" }

func (c *Connector) scrub(err error) error { return connectors.Scrub(err, c.cfg.ClientSecret) }

func (c *Connector) accessToken(ctx context.Context) (string, error) {
	return c.token.Get(ctx, c.now(), func(ctx context.Context) (string, time.Duration, error) {
		form := url.Values{
			"client_id":     {c.cfg.ClientID},
			"client_secret": {c.cfg.ClientSecret},
			"grant_type":    {"client_credentials"},
			"scope":         {"https://graph.microsoft.com/.default"},
		}
		var res struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   any    `json:"expires_in"`
		}
		signin := &connectors.HTTP{Client: c.cfg.HTTP, Source: "Intune sign-in", Sleep: c.http.Sleep}
		u := c.cfg.LoginURL + "/" + url.PathEscape(c.cfg.TenantID) + "/oauth2/v2.0/token"
		if _, err := signin.PostForm(ctx, u, form, nil, &res); err != nil {
			return "", 0, err
		}
		if res.AccessToken == "" {
			return "", 0, &connectors.Error{Source: "Intune sign-in", Msg: "no access token returned"}
		}
		secs, ok := connectors.Number(res.ExpiresIn)
		if !ok || secs <= 0 {
			secs = 3600
		}
		return res.AccessToken, time.Duration(secs) * time.Second, nil
	})
}

// graph GETs a Graph path (relative to v1.0) or an absolute Graph link.
func (c *Connector) graph(ctx context.Context, pathOrURL string, headers http.Header, v any) error {
	u := pathOrURL
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = c.cfg.GraphURL + pathOrURL
	}
	if !strings.HasPrefix(u, c.cfg.GraphURL+"/") && !strings.HasPrefix(u, c.cfg.GraphBetaURL+"/") {
		return &connectors.Error{Source: "Intune", Msg: "refused to follow a non-Graph link"}
	}
	tok, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	h := connectors.Bearer(tok)
	for k, vals := range headers {
		h[k] = vals
	}
	err = c.http.GetJSON(ctx, u, h, v)
	if connectors.StatusOf(err) == http.StatusUnauthorized {
		c.token.Reset()
	}
	return err
}

type page struct {
	Value    []json.RawMessage `json:"value"`
	NextLink string            `json:"@odata.nextLink"`
}

// pages follows @odata.nextLink until no link or limit items.
func (c *Connector) pages(ctx context.Context, first string, headers http.Header, limit int, each func(n int, more bool)) ([]json.RawMessage, error) {
	var items []json.RawMessage
	next := first
	for next != "" && len(items) < limit {
		var p page
		if err := c.graph(ctx, next, headers, &p); err != nil {
			return nil, err
		}
		items = append(items, p.Value...)
		next = p.NextLink
		if each != nil {
			each(len(items), next != "")
		}
	}
	return items, nil
}

// Capabilities implements core.SourceConnector (devices, kb_reports, groups).
func (c *Connector) Capabilities() []core.SourceCapability {
	return []core.SourceCapability{c.devices.Snapshot(), c.kbReports.Snapshot(), c.groupsCap.Snapshot(), c.appsCap.Snapshot()}
}

// ExportState implements core.SourceConnector (per-device app cache keyed
// by lastSyncDateTime, last group membership).
func (c *Connector) ExportState() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := exportedState{Apps: c.appCache}
	if len(c.groups.Wanted) > 0 {
		g := c.groups
		st.Groups = &g
	}
	return json.Marshal(st)
}

// ImportState implements core.SourceConnector.
func (c *Connector) ImportState(state []byte) error {
	if len(state) == 0 {
		return nil
	}
	var st exportedState
	if err := json.Unmarshal(state, &st); err != nil {
		return fmt.Errorf("%w: intune: connector state: %v", core.ErrInvalid, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.appCache = st.Apps
	if c.appCache == nil {
		c.appCache = map[string]appCacheEntry{}
	}
	if st.Groups != nil && st.Groups.Members != nil {
		c.groups = groupState{Wanted: st.Groups.Wanted, Members: st.Groups.Members, GroupNames: st.Groups.GroupNames, FetchedAt: st.Groups.FetchedAt}
	}
	return nil
}

// Collect implements core.SourceConnector.
func (c *Connector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	recs, err := c.collect(ctx, full, connectors.NewProgress(progress))
	return recs, c.scrub(err)
}

type kbReport struct {
	kbs []string
	at  *time.Time
}

func (c *Connector) collect(ctx context.Context, full bool, prog *connectors.Progress) ([]core.SourceRecord, error) {
	var reports map[string]kbReport
	if c.cfg.KBScriptID != "" {
		c.kbReports.Begin()
		var err error
		reports, err = c.fetchKBReports(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			state := core.SourceStateError
			if connectors.StatusOf(err) == http.StatusForbidden {
				state = core.SourceStateNoPermission
			}
			c.kbReports.Finish(state, c.scrub(err).Error(), c.now())
		} else {
			c.kbReports.SetCount(len(reports))
			c.kbReports.Finish(core.SourceStateOK, "", c.now())
		}
	}

	c.devices.Begin()
	all, err := c.pages(ctx, "/deviceManagement/managedDevices?$select="+deviceFields+"&$top=500", nil, 1<<30, func(n int, more bool) {
		ell := ""
		if more {
			ell = "…"
		}
		prog.Set("devices", "Devices "+connectors.FormatCount(n)+ell)
	})
	if err != nil {
		c.devices.Finish(core.SourceStateError, c.scrub(err).Error(), c.now())
		return nil, err
	}
	type dev struct {
		raw      json.RawMessage
		v        any
		id       string
		lastSync string
	}
	var devs []dev
	for _, raw := range all {
		v, err := connectors.DecodeJSON(raw)
		if err != nil {
			continue
		}
		p := NormalizePlatform(connectors.StrAt(v, "operatingSystem"))
		if p != "windows" && p != "macos" {
			continue
		}
		devs = append(devs, dev{raw: raw, v: v, id: connectors.StrAt(v, "id"), lastSync: connectors.StrAt(v, "lastSyncDateTime")})
	}

	apps := make([][]core.SourceApp, len(devs))
	fetched := 0
	var appErrs, appOK, appDevices int
	var firstAppErr error
	if c.cfg.IncludeApps {
		c.appsCap.Begin()
		c.mu.Lock()
		toFetch := 0
		for _, d := range devs {
			if e, ok := c.appCache[d.id]; full || !ok || e.LastSync != d.lastSync || e.Apps == nil {
				toFetch++
			}
		}
		c.mu.Unlock()
		if toFetch > 0 {
			prog.Set("apps", "Installed apps 0 of "+connectors.FormatCount(toFetch)+" PCs")
		} else {
			prog.Set("apps", "Installed apps unchanged")
		}
		var fmu sync.Mutex
		err := connectors.MapLimit(ctx, len(devs), c.cfg.AppConcurrency, func(ctx context.Context, i int) error {
			d := devs[i]
			c.mu.Lock()
			cached, ok := c.appCache[d.id]
			c.mu.Unlock()
			if !full && ok && cached.LastSync == d.lastSync && cached.Apps != nil {
				apps[i] = cached.Apps
				return nil
			}
			fmu.Lock()
			fetched++
			n := fetched
			fmu.Unlock()
			if n%10 == 0 || n == toFetch {
				prog.Set("apps", "Installed apps "+connectors.FormatCount(n)+" of "+connectors.FormatCount(toFetch)+" PCs")
			}
			res, err := c.detectedApps(ctx, d.id)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// App inventory is best effort; keep the previous list,
				// but report the failure on the apps capability.
				fmu.Lock()
				appErrs++
				if firstAppErr == nil {
					firstAppErr = err
				}
				fmu.Unlock()
				if ok {
					apps[i] = cached.Apps
				}
				return nil
			}
			c.mu.Lock()
			c.appCache[d.id] = appCacheEntry{LastSync: d.lastSync, Apps: res}
			c.mu.Unlock()
			apps[i] = res
			fmu.Lock()
			appOK++
			fmu.Unlock()
			return nil
		})
		if err != nil {
			c.devices.Finish(core.SourceStateError, c.scrub(err).Error(), c.now())
			c.appsCap.Finish(core.SourceStateError, c.scrub(err).Error(), c.now())
			return nil, err
		}
		for _, a := range apps {
			if a != nil {
				appDevices++
			}
		}
		c.appsCap.SetCount(appDevices)
		switch {
		case appErrs == 0:
			c.appsCap.Finish(core.SourceStateOK, "", c.now())
		case appOK == 0 && connectors.StatusOf(firstAppErr) == http.StatusForbidden:
			c.appsCap.Finish(core.SourceStateNoPermission, c.scrub(firstAppErr).Error(), c.now())
		case appOK == 0:
			c.appsCap.Finish(core.SourceStateError, c.scrub(firstAppErr).Error(), c.now())
		default:
			c.appsCap.Finish(core.SourceStateOK, fmt.Sprintf("%d of %d devices failed: %s", appErrs, appErrs+appOK, c.scrub(firstAppErr).Error()), c.now())
		}
		c.appsCap.SetSyncMode(fmt.Sprintf("apps fetched for %d devices, %d failed", appOK, appErrs))
	}
	present := map[string]bool{}
	for _, d := range devs {
		present[d.id] = true
	}
	c.mu.Lock()
	for id := range c.appCache {
		if !present[id] {
			delete(c.appCache, id)
		}
	}
	c.mu.Unlock()

	records := make([]core.SourceRecord, 0, len(devs))
	for i, d := range devs {
		c.devices.Observe(d.v)
		rec := normalizeDevice(d.v, apps[i], c.cfg.IncludeApps && apps[i] != nil)
		rec.Raw = connectors.RedactJSON(d.raw)
		if r, ok := reports[d.id]; ok {
			rec.KBsCollected = true
			rec.ReportedKBs = r.kbs
			rec.ReportedKBsAt = r.at
		}
		records = append(records, rec)
	}
	if full || !c.cfg.IncludeApps {
		c.devices.SetSyncMode("full")
	} else {
		c.devices.SetSyncMode(fmt.Sprintf("apps refreshed for %d of %d devices", fetched, len(devs)))
	}
	c.devices.Finish(core.SourceStateOK, "", c.now())

	// Group membership follows each sync for the groups queries reference.
	c.mu.Lock()
	wanted := append([]core.GroupCondition(nil), c.groups.Wanted...)
	c.mu.Unlock()
	if len(wanted) > 0 {
		prog.Set("groups", "Group members…")
		_, _ = c.fetchGroups(ctx, wanted, prog)
		prog.Set("groups", "")
	}
	return records, nil
}

func (c *Connector) detectedApps(ctx context.Context, id string) ([]core.SourceApp, error) {
	type app struct {
		DisplayName string `json:"displayName"`
		Version     string `json:"version"`
		Publisher   string `json:"publisher"`
	}
	conv := func(list []app) []core.SourceApp {
		out := make([]core.SourceApp, 0, len(list))
		for _, a := range list {
			if a.DisplayName == "" {
				continue
			}
			out = append(out, core.SourceApp{Name: a.DisplayName, Version: a.Version, Publisher: a.Publisher})
		}
		return out
	}
	// The per-device detectedApps navigation is served reliably on beta;
	// v1.0 $expand often returns nothing for Windows PCs.
	items, err := c.pages(ctx, c.cfg.GraphBetaURL+"/deviceManagement/managedDevices/"+url.PathEscape(id)+"/detectedApps?$top=999", nil, 20000, nil)
	if err == nil {
		list := make([]app, 0, len(items))
		for _, raw := range items {
			var a app
			if json.Unmarshal(raw, &a) == nil {
				list = append(list, a)
			}
		}
		return conv(list), nil
	}
	if st := connectors.StatusOf(err); st == http.StatusForbidden || st == http.StatusTooManyRequests || st == http.StatusUnauthorized {
		return nil, err
	}
	var res struct {
		DetectedApps []app `json:"detectedApps"`
	}
	if err2 := c.graph(ctx, "/deviceManagement/managedDevices/"+url.PathEscape(id)+"?$select=id&$expand=detectedApps", nil, &res); err2 != nil {
		return nil, err
	}
	return conv(res.DetectedApps), nil
}

// fetchKBReports reads the Remediation results (Graph beta only).
func (c *Connector) fetchKBReports(ctx context.Context) (map[string]kbReport, error) {
	first := c.cfg.GraphBetaURL + "/deviceManagement/deviceHealthScripts/" + c.cfg.KBScriptID +
		"/deviceRunStates?$expand=managedDevice($select=id)&$top=500"
	items, err := c.pages(ctx, first, nil, 1<<30, nil)
	if err != nil {
		return nil, err
	}
	out := map[string]kbReport{}
	for _, raw := range items {
		v, err := connectors.DecodeJSON(raw)
		if err != nil {
			continue
		}
		c.kbReports.Observe(v)
		kbs := ParseKBOutput(connectors.StrAt(v, "preRemediationDetectionScriptOutput"))
		id := connectors.StrAt(v, "managedDevice", "id")
		if kbs != nil && id != "" {
			out[id] = kbReport{kbs: kbs, at: connectors.Time(connectors.Get(v, "lastStateUpdateDateTime"))}
		}
	}
	return out, nil
}

// normalizeDevice converts one Graph managedDevice (generic JSON).
func normalizeDevice(v any, apps []core.SourceApp, appsCollected bool) core.SourceRecord {
	osName := connectors.StrAt(v, "operatingSystem")
	osVersion := connectors.StrAt(v, "osVersion")
	platform := NormalizePlatform(osName)
	name := osName
	switch platform {
	case "windows":
		name = WindowsName(osVersion)
	case "macos":
		name = "macOS"
	}
	email := connectors.StrAt(v, "userPrincipalName")
	if email == "" {
		email = connectors.StrAt(v, "emailAddress")
	}
	compliance := strings.ToLower(connectors.StrAt(v, "complianceState"))
	if compliance == "" {
		compliance = "unknown"
	}
	managed := true
	rec := core.SourceRecord{
		Source:       core.SourceIntune,
		SourceID:     connectors.StrAt(v, "id"),
		Hostname:     connectors.StrAt(v, "deviceName"),
		SerialNumber: core.NormalizeSerial(connectors.StrAt(v, "serialNumber")),
		Platform:     platform,
		Model:        connectors.StrAt(v, "model"),
		Manufacturer: connectors.StrAt(v, "manufacturer"),
		OS:           core.SourceOS{Name: name, Version: osVersion},
		User:         core.SourceUser{Name: connectors.StrAt(v, "userDisplayName"), Email: strings.ToLower(email)},
		LastCheckIn:  connectors.Time(connectors.Get(v, "lastSyncDateTime")),
		EnrolledAt:   connectors.Time(connectors.Get(v, "enrolledDateTime")),
		Managed:      &managed,
		Compliance:   compliance,
		Encrypted:    connectors.Bool(connectors.Get(v, "isEncrypted")),
		Ownership:    connectors.StrAt(v, "managedDeviceOwnerType"),
	}
	switch connectors.StrAt(v, "jailBroken") {
	case "True":
		t := true
		rec.Security.Jailbroken = &t
	case "False":
		f := false
		rec.Security.Jailbroken = &f
	}
	if appsCollected {
		rec.AppsCollected = true
		rec.Apps = append([]core.SourceApp(nil), apps...)
	}
	return rec
}

// ResolveGroups implements core.GroupResolver. Members are fetched only for
// the wanted conditions (max 25 conditions, 50 groups, nested membership)
// and cached; later calls whose conditions are all known are answered from
// the cache (refreshed after each Collect). After a failure the same
// request is not retried for 5 minutes.
func (c *Connector) ResolveGroups(ctx context.Context, wanted []core.GroupCondition) (core.UserGroups, error) {
	wanted = normalizeConditions(wanted)
	if len(wanted) == 0 {
		c.mu.Lock()
		c.groups = groupState{}
		c.mu.Unlock()
		c.groupsCap.Finish(core.SourceStateDisabled, "", c.now())
		return core.UserGroups{}, nil
	}
	c.groupsMu.Lock()
	defer c.groupsMu.Unlock()
	c.mu.Lock()
	known := map[string]bool{}
	for _, w := range c.groups.Wanted {
		known[conditionKey(w)] = true
	}
	missing := false
	for _, w := range wanted {
		if !known[conditionKey(w)] {
			missing = true
		}
	}
	if !missing && c.groups.FetchedAt != nil {
		out := copyMembers(c.groups.Members)
		c.mu.Unlock()
		return out, nil
	}
	union := normalizeConditions(append(append([]core.GroupCondition(nil), wanted...), c.groups.Wanted...))
	key := conditionsKey(union)
	if c.groups.failedErr != nil && c.groups.failedKey == key && c.now().Sub(c.groups.failedAt) < groupRetryAfter {
		out, ferr := copyMembers(c.groups.Members), c.groups.failedErr
		c.mu.Unlock()
		return out, ferr
	}
	c.mu.Unlock()
	return c.fetchGroupsLocked(ctx, union, nil)
}

// fetchGroups refreshes membership for wanted (used after Collect).
func (c *Connector) fetchGroups(ctx context.Context, wanted []core.GroupCondition, prog *connectors.Progress) (core.UserGroups, error) {
	c.groupsMu.Lock()
	defer c.groupsMu.Unlock()
	return c.fetchGroupsLocked(ctx, wanted, prog)
}

func (c *Connector) fetchGroupsLocked(ctx context.Context, wanted []core.GroupCondition, prog *connectors.Progress) (core.UserGroups, error) {
	c.groupsCap.Begin()
	members, names, err := c.loadGroups(ctx, wanted, prog)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		err = c.scrub(err)
		state := core.SourceStateError
		msg := err.Error()
		if connectors.StatusOf(err) == http.StatusForbidden {
			state = core.SourceStateNoPermission
			msg = "Group membership can't be read: grant the Intune app GroupMember.Read.All and User.Read.All (application permissions), then resync."
		}
		c.groupsCap.Finish(state, msg, now)
		if ctx.Err() == nil {
			c.groups.failedAt, c.groups.failedKey, c.groups.failedErr = now, conditionsKey(wanted), err
		}
		return copyMembers(c.groups.Members), err
	}
	c.groupsCap.SetCount(len(names))
	c.groupsCap.Finish(core.SourceStateOK, "", now)
	t := now.UTC()
	c.groups = groupState{Wanted: wanted, Members: members, GroupNames: names, FetchedAt: &t}
	return copyMembers(members), nil
}

func (c *Connector) loadGroups(ctx context.Context, wanted []core.GroupCondition, prog *connectors.Progress) (core.UserGroups, []string, error) {
	type group struct{ id, name string }
	var found []group
	seen := map[string]bool{}
	eventual := http.Header{"ConsistencyLevel": {"eventual"}}
	for _, w := range wanted {
		var first string
		var headers http.Header
		if w.Op == "contains" {
			q := `"displayName:` + strings.ReplaceAll(w.Value, `"`, "") + `"`
			first = "/groups?$search=" + url.QueryEscape(q) + "&$select=id,displayName&$top=50"
			headers = eventual
		} else {
			lit := strings.ReplaceAll(w.Value, "'", "''")
			f := "displayName eq '" + lit + "'"
			if w.Op == "starts_with" {
				f = "startswith(displayName,'" + lit + "')"
			}
			first = "/groups?$filter=" + url.QueryEscape(f) + "&$select=id,displayName&$top=50"
		}
		items, err := c.pages(ctx, first, headers, 50, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, raw := range items {
			var g struct {
				ID          string `json:"id"`
				DisplayName string `json:"displayName"`
			}
			if json.Unmarshal(raw, &g) != nil || g.ID == "" || seen[g.ID] {
				continue
			}
			seen[g.ID] = true
			found = append(found, group{g.ID, g.DisplayName})
		}
	}
	if len(found) > maxGroups {
		found = found[:maxGroups]
	}
	members := core.UserGroups{}
	var names []string
	for i, g := range found {
		if prog != nil {
			prog.Set("groups", fmt.Sprintf("Group members %d of %d groups", i, len(found)))
		}
		names = append(names, g.name)
		users, err := c.pages(ctx, "/groups/"+url.PathEscape(g.id)+"/transitiveMembers/microsoft.graph.user?$select=userPrincipalName,mail&$top=999", eventual, 1<<30, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, raw := range users {
			var u struct {
				UPN  string `json:"userPrincipalName"`
				Mail string `json:"mail"`
			}
			if json.Unmarshal(raw, &u) != nil {
				continue
			}
			addrs := map[string]bool{}
			for _, a := range []string{u.UPN, u.Mail} {
				if a = strings.ToLower(strings.TrimSpace(a)); a != "" && !addrs[a] {
					addrs[a] = true
					if !contains(members[a], g.name) {
						members[a] = append(members[a], g.name)
					}
				}
			}
		}
	}
	return members, names, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func copyMembers(m core.UserGroups) core.UserGroups {
	if m == nil {
		return core.UserGroups{}
	}
	out := make(core.UserGroups, len(m))
	for k, v := range m {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func conditionKey(w core.GroupCondition) string { return w.Op + "|" + strings.ToLower(w.Value) }

func conditionsKey(ws []core.GroupCondition) string {
	keys := make([]string, len(ws))
	for i, w := range ws {
		keys[i] = conditionKey(w)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n")
}

// normalizeConditions trims, maps unknown operators to "=", drops empty and
// duplicate conditions and keeps at most 25 (first wins). Callers order
// conditions by priority (posture passes query.PrioritizedGroups: rules and
// dashboards first, ad-hoc queries only in the remaining slots), and
// ResolveGroups puts the request before the cached conditions.
func normalizeConditions(in []core.GroupCondition) []core.GroupCondition {
	var out []core.GroupCondition
	seen := map[string]bool{}
	for _, w := range in {
		w.Value = strings.TrimSpace(w.Value)
		if w.Op != "starts_with" && w.Op != "contains" {
			w.Op = "="
		}
		if w.Value == "" || seen[conditionKey(w)] {
			continue
		}
		seen[conditionKey(w)] = true
		out = append(out, w)
		if len(out) == maxGroupConditions {
			break
		}
	}
	return out
}

// NormalizePlatform maps Graph operatingSystem to macos|windows|ios|android|linux|other.
func NormalizePlatform(operatingSystem string) string {
	v := strings.ToLower(strings.TrimSpace(operatingSystem))
	switch {
	case strings.HasPrefix(v, "windows"):
		return "windows"
	case v == "macos" || v == "mac os x" || v == "osx":
		return "macos"
	case v == "ios" || v == "ipados":
		return "ios"
	case strings.HasPrefix(v, "android"):
		return "android"
	case strings.HasPrefix(v, "linux"):
		return "linux"
	}
	return "other"
}

// WindowsName returns "Windows 11" for build >= 22000, "Windows 10" below,
// "Windows" when the build is unknown.
func WindowsName(osVersion string) string {
	parts := strings.Split(strings.TrimSpace(osVersion), ".")
	if len(parts) < 3 {
		return "Windows"
	}
	build, ok := connectors.Number(parts[2])
	if !ok {
		return "Windows"
	}
	if build >= 22000 {
		return "Windows 11"
	}
	return "Windows 10"
}

var (
	kbRE      = regexp.MustCompile(`(?i)KB\d{6,8}`)
	kbMarkers = []string{"ORDINODE_KBS:", "PATCHOPS_KBS:"}
)

// ParseKBOutput extracts KB IDs after "ORDINODE_KBS:" (or the legacy
// "PATCHOPS_KBS:") from a Remediation detection output; nil when absent.
func ParseKBOutput(output string) []string {
	for _, marker := range kbMarkers {
		i := strings.Index(output, marker)
		if i < 0 {
			continue
		}
		rest := output[i+len(marker):]
		// Stop at another marker (a script that printed both).
		for _, m := range kbMarkers {
			if j := strings.Index(rest, m); j >= 0 {
				rest = rest[:j]
			}
		}
		out := []string{}
		seen := map[string]bool{}
		for _, m := range kbRE.FindAllString(rest, -1) {
			kb := core.NormalizeKB(m)
			if kb != "" && !seen[kb] {
				seen[kb] = true
				out = append(out, kb)
			}
		}
		return out
	}
	return nil
}
