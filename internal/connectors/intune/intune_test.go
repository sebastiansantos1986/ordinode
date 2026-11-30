package intune

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

const (
	testSecret = "fake-intune-s3cret"
	scriptID   = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
)

// fakeGraph is an httptest Microsoft Graph + Entra token endpoint.
type fakeGraph struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	calls     []string // "METHOD path?query"
	tokens    int
	devices   []map[string]any
	appCalls  []string
	kbStatus  int
	groupsErr int
	tokenErr  string
}

func newFakeGraph(t *testing.T) *fakeGraph {
	f := &fakeGraph{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGraph) json(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeGraph) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	f.mu.Unlock()
	if r.Method == http.MethodPost {
		if r.URL.Path != "/tenant-1/oauth2/v2.0/token" {
			f.t.Errorf("unexpected POST %s", r.URL.Path)
		}
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_secret") != testSecret ||
			r.PostForm.Get("scope") != "https://graph.microsoft.com/.default" {
			f.t.Errorf("token form %v", r.PostForm)
		}
		if f.tokenErr != "" {
			w.WriteHeader(http.StatusUnauthorized)
			f.json(w, map[string]any{"error": "invalid_client", "error_description": f.tokenErr})
			return
		}
		f.mu.Lock()
		f.tokens++
		f.mu.Unlock()
		f.json(w, map[string]any{"access_token": "graph-token", "expires_in": 3600})
		return
	}
	if r.Header.Get("Authorization") != "Bearer graph-token" {
		f.t.Errorf("missing app-only token on %s", r.URL)
	}
	p, q := r.URL.Path, r.URL.Query()
	switch {
	case p == "/v1.0/deviceManagement/managedDevices" && q.Get("$skiptoken") == "":
		if !strings.Contains(q.Get("$select"), "serialNumber") || q.Get("$top") != "500" {
			f.t.Errorf("device query %v", q)
		}
		mid := len(f.devices) / 2
		f.json(w, map[string]any{"value": f.devices[:mid], "@odata.nextLink": f.srv.URL + "/v1.0/deviceManagement/managedDevices?$skiptoken=2"})
	case p == "/v1.0/deviceManagement/managedDevices" && q.Get("$skiptoken") == "2":
		f.json(w, map[string]any{"value": f.devices[len(f.devices)/2:]})
	case strings.HasPrefix(p, "/beta/deviceManagement/managedDevices/") && strings.HasSuffix(p, "/detectedApps"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/beta/deviceManagement/managedDevices/"), "/detectedApps")
		f.mu.Lock()
		f.appCalls = append(f.appCalls, id)
		f.mu.Unlock()
		if id == "broken" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		f.json(w, map[string]any{"value": []any{
			map[string]any{"displayName": "Zoom", "version": "6.6.6", "publisher": "Zoom"},
			map[string]any{"displayName": "", "version": "1"},
		}})
	case strings.HasPrefix(p, "/v1.0/deviceManagement/managedDevices/") && q.Get("$expand") == "detectedApps":
		id := strings.TrimPrefix(p, "/v1.0/deviceManagement/managedDevices/")
		f.mu.Lock()
		f.appCalls = append(f.appCalls, id)
		f.mu.Unlock()
		if id == "broken" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f.json(w, map[string]any{"id": id, "detectedApps": []any{
			map[string]any{"displayName": "Zoom", "version": "6.6.6", "publisher": "Zoom"},
			map[string]any{"displayName": "", "version": "1"},
		}})
	case p == "/beta/deviceManagement/deviceHealthScripts/"+scriptID+"/deviceRunStates":
		if f.kbStatus != 0 {
			w.WriteHeader(f.kbStatus)
			f.json(w, map[string]any{"error": map[string]any{"message": "Application is not authorized"}})
			return
		}
		f.json(w, map[string]any{"value": []any{
			map[string]any{"managedDevice": map[string]any{"id": "a"}, "lastStateUpdateDateTime": "2026-02-27T10:00:00Z",
				"preRemediationDetectionScriptOutput": "ORDINODE_KBS:KB5099701,kb5098950,KB5099701"},
			map[string]any{"managedDevice": map[string]any{"id": "c"}, "preRemediationDetectionScriptOutput": "PATCHOPS_KBS:KB5034441"},
			map[string]any{"managedDevice": map[string]any{"id": "zzz"}, "preRemediationDetectionScriptOutput": "no marker"},
		}})
	case p == "/v1.0/groups":
		if f.groupsErr != 0 {
			w.WriteHeader(f.groupsErr)
			return
		}
		switch {
		case q.Get("$filter") == "displayName eq 'GRP-Finance'":
			f.json(w, map[string]any{"value": []any{map[string]any{"id": "g1", "displayName": "GRP-Finance"}}})
		case q.Get("$filter") == "startswith(displayName,'GRP-O''Brien')":
			f.json(w, map[string]any{"value": []any{map[string]any{"id": "g2", "displayName": "GRP-O'Brien-Team"}}})
		case q.Get("$search") == `"displayName:Sales"`:
			if r.Header.Get("ConsistencyLevel") != "eventual" {
				f.t.Error("$search needs ConsistencyLevel: eventual")
			}
			f.json(w, map[string]any{"value": []any{map[string]any{"id": "g3", "displayName": "EU Sales"}}})
		case strings.HasPrefix(q.Get("$filter"), "displayName eq 'A"):
			f.json(w, map[string]any{"value": []any{}}) // ad-hoc names with no group
		default:
			f.t.Errorf("unexpected group query %v", q)
			f.json(w, map[string]any{"value": []any{}})
		}
	case strings.HasPrefix(p, "/v1.0/groups/") && strings.HasSuffix(p, "/transitiveMembers/microsoft.graph.user"):
		id := strings.Split(p, "/")[3]
		users := map[string][]any{
			"g1": {map[string]any{"userPrincipalName": "Ann@Example.com", "mail": "ann.x@example.com"}},
			"g2": {map[string]any{"userPrincipalName": "ann@example.com"}},
			"g3": {map[string]any{"mail": "bob@example.com"}},
		}[id]
		f.json(w, map[string]any{"value": users})
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeGraph) connector(t *testing.T, mut func(*Config)) *Connector {
	t.Helper()
	cfg := Config{
		TenantID: "tenant-1", ClientID: "client-1", ClientSecret: testSecret, IncludeApps: true,
		GraphURL: f.srv.URL + "/v1.0", GraphBetaURL: f.srv.URL + "/beta", LoginURL: f.srv.URL,
	}
	if mut != nil {
		mut(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Sleep = func(ctx context.Context, d time.Duration) error { return ctx.Err() }
	return c
}

func device(id, os, serial, lastSync string) map[string]any {
	return map[string]any{"id": id, "deviceName": "HOST-" + id, "operatingSystem": os, "serialNumber": serial,
		"osVersion": "10.0.26100.1", "lastSyncDateTime": lastSync, "complianceState": "compliant", "isEncrypted": true,
		"userPrincipalName": "Ann@Example.com", "jailBroken": "Unknown"}
}

func TestPagesThroughGraphWithAppOnlyToken(t *testing.T) {
	f := newFakeGraph(t)
	f.devices = []map[string]any{
		device("a", "Windows", "s1-aaaaa", "2026-02-28T00:00:00Z"),
		device("b", "iOS", "S2AAAAA", "2026-02-28T00:00:00Z"),
		device("c", "macOS", "C02ABC123", "2026-02-28T00:00:00Z"),
	}
	c := f.connector(t, nil)
	var progress []string
	recs, err := c.Collect(context.Background(), false, func(s string) { progress = append(progress, s) })
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("mobile devices are excluded: %d", len(recs))
	}
	if recs[0].SerialNumber != "S1AAAAA" || recs[0].Apps[0].Name != "Zoom" || len(recs[0].Apps) != 1 || !recs[0].AppsCollected {
		t.Fatalf("rec %+v", recs[0])
	}
	if recs[1].Platform != "macos" || recs[1].OS.Name != "macOS" {
		t.Fatalf("mac %+v", recs[1])
	}
	if f.tokens != 1 {
		t.Fatalf("token requested %d times", f.tokens)
	}
	for _, call := range f.calls {
		if !strings.HasPrefix(call, "GET ") && !strings.HasSuffix(strings.SplitN(call, "?", 2)[0], "/oauth2/v2.0/token") {
			t.Errorf("connectors only read data: %s", call)
		}
	}
	if len(progress) == 0 || !strings.Contains(strings.Join(progress, "\n"), "Installed apps") {
		t.Fatalf("progress %v", progress)
	}
	caps := c.Capabilities()
	if caps[0].Name != "devices" || caps[0].State != "ok" || caps[0].Count != 2 || caps[1].State != "disabled" || caps[2].State != "disabled" {
		t.Fatalf("caps %+v", caps)
	}
	if strings.Contains(string(recs[0].Raw), "graph-token") || !strings.Contains(string(recs[0].Raw), "HOST-a") {
		t.Fatalf("raw %s", recs[0].Raw)
	}
}

func TestAppsReReadOnlyForDevicesThatSynced(t *testing.T) {
	f := newFakeGraph(t)
	f.devices = []map[string]any{
		device("a", "Windows", "SA00001", "2026-02-28T00:00:00Z"),
		device("b", "Windows", "SB00001", "2026-02-28T00:00:00Z"),
		device("broken", "Windows", "SC00001", "2026-02-28T00:00:00Z"),
	}
	c := f.connector(t, func(c *Config) { c.AppConcurrency = 2 })
	ctx := context.Background()
	if _, err := c.Collect(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.appCalls) != 3 {
		t.Fatalf("first sync reads all: %v", f.appCalls)
	}
	saved, err := c.ExportState()
	if err != nil || strings.Contains(string(saved), "graph-token") || strings.Contains(string(saved), testSecret) {
		t.Fatalf("state %s err %v", saved, err)
	}
	again := f.connector(t, nil)
	if err := again.ImportState(saved); err != nil {
		t.Fatal(err)
	}
	f.appCalls = nil
	f.devices[1]["lastSyncDateTime"] = "2026-03-01T08:00:00Z"
	recs, err := again.Collect(ctx, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	// b synced again; "broken" never had an app list cached, so it is retried.
	if fmt.Sprint(f.appCalls) != "[b broken]" && fmt.Sprint(f.appCalls) != "[broken b]" {
		t.Fatalf("only devices that synced again: %v", f.appCalls)
	}
	if recs[0].Apps[0].Name != "Zoom" || recs[2].AppsCollected {
		t.Fatalf("cached apps reused, failed app list unknown: %+v / %+v", recs[0], recs[2])
	}
	if caps := again.Capabilities(); caps[0].SyncMode != "apps refreshed for 2 of 3 devices" {
		t.Fatalf("sync mode %q", caps[0].SyncMode)
	}
	f.appCalls = nil
	if _, err := again.Collect(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.appCalls) != 3 {
		t.Fatalf("a full resync re-reads everything: %v", f.appCalls)
	}
	// Devices that disappear leave the cache.
	f.devices = f.devices[:1]
	f.devices = append(f.devices, device("a2", "Windows", "SA00002", "x"))
	if _, err := again.Collect(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	again.mu.Lock()
	_, hasB := again.appCache["b"]
	again.mu.Unlock()
	if hasB {
		t.Fatal("stale cache entry kept")
	}
}

func TestKBReportsFromBetaRemediation(t *testing.T) {
	f := newFakeGraph(t)
	f.devices = []map[string]any{
		device("a", "Windows", "SA00001", "2026-02-28T00:00:00Z"),
		device("c", "Windows", "SC00001", "2026-02-28T00:00:00Z"),
		device("d", "Windows", "SD00001", "2026-02-28T00:00:00Z"),
	}
	c := f.connector(t, func(c *Config) { c.KBScriptID = scriptID; c.IncludeApps = false })
	recs, err := c.Collect(context.Background(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]core.SourceRecord{}
	for _, r := range recs {
		byID[r.SourceID] = r
	}
	if a := byID["a"]; !a.KBsCollected || fmt.Sprint(a.ReportedKBs) != "[KB5099701 KB5098950]" || a.ReportedKBsAt == nil {
		t.Fatalf("a %+v", a)
	}
	if fmt.Sprint(byID["c"].ReportedKBs) != "[KB5034441]" || byID["d"].KBsCollected || byID["a"].AppsCollected {
		t.Fatalf("c/d %+v %+v", byID["c"], byID["d"])
	}
	if caps := c.Capabilities(); caps[1].State != "ok" || caps[1].Count != 2 {
		t.Fatalf("kb cap %+v", caps[1])
	}
	// Missing permission is reported, device sync still works.
	f.kbStatus = http.StatusForbidden
	c2 := f.connector(t, func(c *Config) { c.KBScriptID = scriptID; c.IncludeApps = false })
	recs, err = c2.Collect(context.Background(), false, nil)
	if err != nil || len(recs) != 3 {
		t.Fatalf("err %v", err)
	}
	if caps := c2.Capabilities(); caps[1].State != "no_permission" || caps[0].State != "ok" {
		t.Fatalf("caps %+v", caps)
	}
}

func TestParseKBOutput(t *testing.T) {
	cases := map[string]string{
		"ORDINODE_KBS:KB5099701,kb5098950,KB5099701": "[KB5099701 KB5098950]",
		"PATCHOPS_KBS:KB5099701,kb5098950,KB5099701": "[KB5099701 KB5098950]",
		"noise\nORDINODE_KBS:KB12345,KB5034441":      "[KB5034441]", // fewer than 6 digits ignored
		"ORDINODE_KBS:":                              "[]",
		"nothing reported":                           "[]",
	}
	for in, want := range cases {
		got := ParseKBOutput(in)
		if fmt.Sprint(got) != want {
			t.Errorf("%q -> %v, want %s", in, got, want)
		}
	}
	if ParseKBOutput("nothing reported") != nil || ParseKBOutput("ORDINODE_KBS:") == nil {
		t.Error("nil only when the marker is absent")
	}
}

func TestRefusesNonGraphLinks(t *testing.T) {
	f := newFakeGraph(t)
	c := f.connector(t, nil)
	var p page
	err := c.graph(context.Background(), "https://evil.example.com/v1.0/x", nil, &p)
	if err == nil || !strings.Contains(err.Error(), "non-Graph link") {
		t.Fatalf("err %v", err)
	}
	if f.tokens != 0 {
		t.Fatal("no token may be fetched for a refused link")
	}
}

func TestResolveGroupsCachesAndReportsPermission(t *testing.T) {
	f := newFakeGraph(t)
	f.devices = []map[string]any{device("a", "Windows", "SA00001", "x")}
	c := f.connector(t, func(c *Config) { c.IncludeApps = false })
	ctx := context.Background()
	wanted := []core.GroupCondition{
		{Op: "=", Value: "GRP-Finance"}, {Op: "starts_with", Value: "GRP-O'Brien"}, {Op: "contains", Value: "Sales"},
		{Op: "=", Value: "grp-finance"}, {Op: "=", Value: " "},
	}
	got, err := c.ResolveGroups(ctx, wanted)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got["ann@example.com"]) != "[GRP-Finance GRP-O'Brien-Team]" || fmt.Sprint(got["bob@example.com"]) != "[EU Sales]" || len(got["ann.x@example.com"]) != 1 {
		t.Fatalf("got %v", got)
	}
	if caps := c.Capabilities(); caps[2].State != "ok" || caps[2].Count != 3 {
		t.Fatalf("groups cap %+v", caps[2])
	}
	n := len(f.calls)
	if _, err := c.ResolveGroups(ctx, wanted[:1]); err != nil || len(f.calls) != n {
		t.Fatal("known conditions are answered from the cache")
	}
	// Group membership is refreshed after each sync and survives a restart.
	if _, err := c.Collect(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls[n:], "\n"), "transitiveMembers") {
		t.Fatal("membership not refreshed after sync")
	}
	st, _ := c.ExportState()
	c2 := f.connector(t, nil)
	if err := c2.ImportState(st); err != nil {
		t.Fatal(err)
	}
	n = len(f.calls)
	if g, _ := c2.ResolveGroups(ctx, wanted[:2]); len(g["ann@example.com"]) != 2 || len(f.calls) != n {
		t.Fatal("restored membership must be served without Graph calls")
	}

	// 403 -> no_permission, error returned, no retry for 5 minutes.
	f.groupsErr = http.StatusForbidden
	c3 := f.connector(t, nil)
	now := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	c3.now = func() time.Time { return now }
	_, err = c3.ResolveGroups(ctx, wanted[:1])
	if connectors.StatusOf(err) != http.StatusForbidden {
		t.Fatalf("err %v", err)
	}
	if caps := c3.Capabilities(); caps[2].State != "no_permission" || !strings.Contains(caps[2].Error, "GroupMember.Read.All") {
		t.Fatalf("caps %+v", caps[2])
	}
	n = len(f.calls)
	if _, err := c3.ResolveGroups(ctx, wanted[:1]); err == nil || len(f.calls) != n {
		t.Fatal("failures back off")
	}
	now = now.Add(6 * time.Minute)
	_, _ = c3.ResolveGroups(ctx, wanted[:1])
	if len(f.calls) == n {
		t.Fatal("retried after the back-off")
	}
	if g, err := c3.ResolveGroups(ctx, nil); err != nil || len(g) != 0 || c3.Capabilities()[2].State != "disabled" {
		t.Fatal("no conditions: empty and disabled")
	}
}

func TestSecretNeverInErrors(t *testing.T) {
	f := newFakeGraph(t)
	f.tokenErr = "AADSTS7000215: Invalid client secret provided: " + testSecret
	c := f.connector(t, nil)
	_, err := c.Collect(context.Background(), false, nil)
	if err == nil || strings.Contains(err.Error(), testSecret) || !strings.Contains(err.Error(), "credentials were rejected") {
		t.Fatalf("err %v", err)
	}
	for _, cap := range c.Capabilities() {
		if strings.Contains(cap.Error, testSecret) {
			t.Fatal("secret in capability error")
		}
	}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprint(c.cfg)} {
		if strings.Contains(s, testSecret) {
			t.Fatalf("secret printed: %s", s)
		}
	}
}

func TestNewValidation(t *testing.T) {
	ok := Config{TenantID: "t", ClientID: "c", ClientSecret: "s"}
	if _, err := New(Config{TenantID: "t", ClientID: "c"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	bad := ok
	bad.KBScriptID = "not-a-guid"
	if _, err := New(bad); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	bad = ok
	bad.GraphURL = "http://graph.example.com/v1.0"
	if _, err := New(bad); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("plain http to a non-loopback host must be refused")
	}
	c, err := New(ok)
	if err != nil || c.cfg.AppConcurrency != 4 || c.cfg.GraphURL != defaultGraph || c.cfg.GraphBetaURL != defaultGraphBeta {
		t.Fatalf("%v %+v", err, c.cfg)
	}
	ok.AppConcurrency = 50
	if c, _ := New(ok); c.cfg.AppConcurrency != 10 {
		t.Fatal("concurrency capped at 10")
	}
	if c.Kind() != core.SourceIntune || c.Label() != "Microsoft Intune" {
		t.Fatal("kind/label")
	}
}

func TestNormalizeHelpers(t *testing.T) {
	for in, want := range map[string]string{"Windows": "windows", "Windows 10 Enterprise": "windows", "macOS": "macos", "Mac OS X": "macos",
		"iOS": "ios", "iPadOS": "ios", "Android": "android", "AndroidEnterprise": "android", "Linux": "linux", "ChromeOS": "other", "": "other"} {
		if got := NormalizePlatform(in); got != want {
			t.Errorf("NormalizePlatform(%q) = %q", in, got)
		}
	}
	for in, want := range map[string]string{"10.0.22631.6199": "Windows 11", "10.0.19045.1": "Windows 10", "10.0": "Windows", "": "Windows", "10.0.x.1": "Windows"} {
		if got := WindowsName(in); got != want {
			t.Errorf("WindowsName(%q) = %q", in, got)
		}
	}
	v, _ := connectors.DecodeJSON([]byte(`{"id":"1","deviceName":"WIN-1","serialNumber":"ABC12345","operatingSystem":"Windows",
		"osVersion":"10.0.22631.6199","complianceState":"NonCompliant","isEncrypted":false,"lastSyncDateTime":"2026-02-27T10:00:00Z",
		"enrolledDateTime":"0001-01-01T00:00:00Z","userPrincipalName":"A@Example.com","jailBroken":"Unknown","managedDeviceOwnerType":"company"}`))
	rec := normalizeDevice(v, []core.SourceApp{{Name: "Zoom", Version: "6.6.6"}}, true)
	if rec.Platform != "windows" || rec.OS.Name != "Windows 11" || rec.Encrypted == nil || *rec.Encrypted || rec.Compliance != "noncompliant" ||
		rec.Apps[0].Name != "Zoom" || rec.User.Email != "a@example.com" || rec.EnrolledAt != nil || rec.LastCheckIn == nil ||
		rec.Security.Jailbroken != nil || rec.Ownership != "company" || rec.SerialNumber != "ABC12345" || rec.Managed == nil || !*rec.Managed {
		t.Fatalf("%+v", rec)
	}
}

// Review F2-2: a viewer's ad-hoc query naming 25 groups displaced the
// configured "Finance" group (the combined list was sorted, then cut at 25).
func TestConfiguredGroupsSurviveAdhocFlood(t *testing.T) {
	admin := `e/ Device r/ ( e/ User r/ ( e/ Group f/ Name = "Finance" ) )`
	list := ""
	for i := 0; i < 25; i++ {
		if i > 0 {
			list += ","
		}
		list += fmt.Sprintf("A%02d", i)
	}
	viewer := `e/ Device r/ ( e/ User r/ ( e/ Group f/ Name in (` + list + `) ) )`
	n := normalizeConditions(query.PrioritizedGroups([]string{admin}, []string{viewer}, maxGroupConditions))
	if len(n) != maxGroupConditions || n[0].Value != "Finance" {
		t.Fatalf("normalized = %+v", n)
	}

	// A cache full of ad-hoc conditions cannot evict a configured one.
	f := newFakeGraph(t)
	c := f.connector(t, func(c *Config) { c.IncludeApps = false })
	ctx := context.Background()
	var adhoc []core.GroupCondition
	for i := 0; i < 25; i++ {
		adhoc = append(adhoc, core.GroupCondition{Op: "=", Value: fmt.Sprintf("A%02d", i)})
	}
	if _, err := c.ResolveGroups(ctx, adhoc); err != nil {
		t.Fatal(err)
	}
	calls := len(f.calls)
	if _, err := c.ResolveGroups(ctx, append([]core.GroupCondition{{Op: "=", Value: "GRP-Finance"}}, adhoc[:24]...)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls[calls:], "\n"), "GRP-Finance") {
		t.Fatal("configured condition not fetched")
	}
	c.mu.Lock()
	kept := false
	for _, w := range c.groups.Wanted {
		kept = kept || w.Value == "GRP-Finance"
	}
	c.mu.Unlock()
	if !kept {
		t.Fatal("configured condition dropped from the cache")
	}
}
