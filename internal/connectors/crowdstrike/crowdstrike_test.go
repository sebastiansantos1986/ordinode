package crowdstrike

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const testSecret = "fake-falcon-s3cret"

// DarwinToMacMajor is implemented by the architect (pure mapping used by
// the contract docs); the rest is module M3's.
func TestDarwinToMacMajor(t *testing.T) {
	for darwin, mac := range map[int]int{25: 26, 24: 15, 22: 13, 20: 11} {
		if got := DarwinToMacMajor(darwin); got != mac {
			t.Errorf("Darwin %d -> %d, want %d", darwin, got, mac)
		}
	}
}

type handler func(w http.ResponseWriter, r *http.Request) bool

// falcon is an httptest Falcon API. Routes return false to fall through.
type falcon struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	calls  []string
	routes []handler
	region string
}

func newFalcon(t *testing.T, routes ...handler) *falcon {
	f := &falcon{t: t, routes: routes}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth2/token" {
			if r.Method != http.MethodPost {
				t.Errorf("token via %s", r.Method)
			}
			_ = r.ParseForm()
			if r.PostForm.Get("client_secret") != testSecret {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"errors":[{"code":401,"message":"access denied, invalid client secret `+r.PostForm.Get("client_secret")+`"}]}`)
				return
			}
			if f.region != "" {
				w.Header().Set("X-Cs-Region", f.region)
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"access_token":"tok-%s","expires_in":1799}`, strings.TrimPrefix(f.srv.URL, "http://127.0.0.1:"))
			return
		}
		if r.Method != http.MethodGet {
			t.Errorf("connectors only read: %s %s", r.Method, r.URL)
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok-"+strings.TrimPrefix(f.srv.URL, "http://127.0.0.1:")) {
			t.Errorf("wrong token %q on %s", r.Header.Get("Authorization"), f.srv.URL)
		}
		for _, h := range f.routes {
			if h(w, r) {
				return
			}
		}
		t.Errorf("unexpected %s", r.URL)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func respond(w http.ResponseWriter, status int, v any) bool {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
	return true
}

func path(p string, fn func(w http.ResponseWriter, r *http.Request) bool) handler {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != p {
			return false
		}
		return fn(w, r)
	}
}

func oneHost(id string) handler {
	return path("/devices/combined/devices/v1", func(w http.ResponseWriter, r *http.Request) bool {
		return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{"total": 1}}, "resources": []any{
			map[string]any{"device_id": id, "hostname": "WIN-9", "serial_number": "S9WIN00001", "platform_name": "Windows",
				"kernel_version": "10.0.26100.7171", "product_type_desc": "Workstation", "last_seen": "2026-02-28T10:00:00Z", "client_secret_thing": "x"},
		}})
	})
}

func noApps() handler {
	return path("/discover/combined/applications/v1", func(w http.ResponseWriter, r *http.Request) bool {
		return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{}}, "resources": []any{}})
	})
}

func (f *falcon) connector(t *testing.T, mut func(*Config)) *Connector {
	t.Helper()
	cfg := Config{ClientID: "id", ClientSecret: testSecret, BaseURL: f.srv.URL, CollectApps: true, CollectVulnerabilities: true}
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

func TestDiscoversCloudPagesHostsAndSkipsServers(t *testing.T) {
	hosts := path("/devices/combined/devices/v1", func(w http.ResponseWriter, r *http.Request) bool {
		q := r.URL.Query()
		if q.Get("filter") != "platform_name:['Windows','Mac']" || q.Get("sort") != "device_id.asc" || q.Get("limit") != "1000" {
			t.Errorf("host query %v", q)
		}
		switch q.Get("offset") {
		case "":
			return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{"total": 3, "next": "cursor-2"}}, "resources": []any{
				map[string]any{"device_id": "a", "hostname": "WIN-1", "serial_number": "S1WIN0001", "platform_name": "Windows", "kernel_version": "10.0.26100.7171",
					"product_type_desc": "Workstation", "last_seen": "2026-02-28T10:00:00Z", "agent_version": "7.30", "reduced_functionality_mode": "no", "status": "normal"},
				map[string]any{"device_id": "b", "hostname": "SRV-1", "serial_number": "S2SRV0001", "platform_name": "Windows", "os_build": "20348", "product_type_desc": "Server"},
			}})
		case "cursor-2":
			return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{"total": 3}}, "resources": []any{
				map[string]any{"device_id": "c", "hostname": "MAC-1", "system_serial_number": "C02X00001", "platform_name": "Mac", "major_version": "15", "minor_version": "6",
					"system_product_name": "MacBookPro14,1", "product_type_desc": "Workstation", "reduced_functionality_mode": "yes", "status": "contained", "tags": []any{"FalconGroupingTags/IT"}},
			}})
		}
		return false
	})
	us1 := newFalcon(t)
	us1.region = "us-2"
	us2 := newFalcon(t, hosts)
	us2.region = "us-2"
	c, err := New(Config{ClientID: "id", ClientSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	c.clouds = map[string]string{"us-1": us1.srv.URL, "us-2": us2.srv.URL}
	c.baseURL = us1.srv.URL
	var progress []string
	recs, err := c.Collect(context.Background(), false, func(s string) { progress = append(progress, s) })
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range recs {
		names = append(names, r.Hostname)
	}
	if fmt.Sprint(names) != "[WIN-1 MAC-1]" {
		t.Fatalf("servers must be skipped: %v", names)
	}
	if recs[0].OS.Version != "10.0.26100.7171" || recs[0].OS.Name != "Windows 11" || recs[0].OSApproximate {
		t.Fatalf("win %+v", recs[0].OS)
	}
	mac := recs[1]
	if !mac.Sensor.RFM || !mac.Sensor.Contained || mac.SerialNumber != "C02X00001" || mac.OS.Version != "15.6" || !mac.OSApproximate || mac.Sensor.Tags[0] != "FalconGroupingTags/IT" {
		t.Fatalf("mac %+v sensor %+v", mac, mac.Sensor)
	}
	if mac.Model != "MacBookPro14,1" || mac.ModelIdentifier != "MacBookPro14,1" || recs[0].ModelIdentifier != "" {
		t.Fatalf("model identifier: mac %q/%q win %q", mac.Model, mac.ModelIdentifier, recs[0].ModelIdentifier)
	}
	if mac.AppsCollected || mac.VulnerabilitiesCollected {
		t.Fatal("apps/CVEs disabled: not collected")
	}
	if len(us1.calls) != 1 || !strings.HasPrefix(us1.calls[0], "POST /oauth2/token") {
		t.Fatalf("wrong cloud used only for sign-in: %v", us1.calls)
	}
	if progress[len(progress)-1] != "Hosts 3 of 3" {
		t.Fatalf("progress %v", progress)
	}
	st, _ := c.ExportState()
	if !strings.Contains(string(st), us2.srv.URL) {
		t.Fatalf("detected cloud persisted: %s", st)
	}
	// A restored state switches to the detected cloud; unknown URLs are ignored.
	c2, _ := New(Config{ClientID: "id", ClientSecret: testSecret})
	c2.clouds = c.clouds
	_ = c2.ImportState(st)
	if c2.base() != us2.srv.URL {
		t.Fatal("cloud not restored")
	}
	c3, _ := New(Config{ClientID: "id", ClientSecret: testSecret})
	_ = c3.ImportState([]byte(`{"base_url":"https://evil.example.com"}`))
	if c3.base() != Clouds["us-1"] {
		t.Fatal("unknown base URL from state must be ignored")
	}
}

func TestOSVersion(t *testing.T) {
	cases := []struct {
		host    string
		version string
		approx  bool
	}{
		{`{"platform_name":"Windows","kernel_version":"10.0.26100.7171"}`, "10.0.26100.7171", false},
		{`{"platform_name":"Windows","os_build":"22631.4460"}`, "10.0.22631.4460", false},
		{`{"platform_name":"Windows","os_build":"22631"}`, "10.0.22631", true},
		{`{"platform_name":"Windows"}`, "", true},
		{`{"platform_name":"Mac","major_version":"25","minor_version":"6"}`, "26.6", true},
		{`{"platform_name":"Mac","major_version":"24","minor_version":"6"}`, "15.6", true},
		{`{"platform_name":"Mac","major_version":24,"minor_version":6}`, "15.6", true},
		{`{"platform_name":"Mac","kernel_version":"22.6.0"}`, "13.6", true},
		{`{"platform_name":"Mac","major_version":"15","minor_version":"6"}`, "15.6", true},
		{`{"platform_name":"Mac","major_version":"24","minor_version":"6","os_version":"Sequoia (15.6.1)"}`, "15.6", true},
		{`{"platform_name":"Mac","major_version":"24","minor_version":"6","os_version":"Tahoe (26.0)"}`, "26.0", true},
		{`{"platform_name":"Linux","kernel_version":"6.1"}`, "", true},
	}
	for _, tc := range cases {
		v, a := OSVersion(json.RawMessage(tc.host))
		if v != tc.version || a != tc.approx {
			t.Errorf("%s -> %q %v, want %q %v", tc.host, v, a, tc.version, tc.approx)
		}
	}
}

func spotlight(status int, resources ...any) handler {
	return path("/spotlight/combined/vulnerabilities/v1", func(w http.ResponseWriter, r *http.Request) bool {
		if status != 200 {
			return respond(w, status, map[string]any{"errors": []any{map[string]any{"code": status, "message": "access denied, authorization failed"}}})
		}
		return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{"after": nil}}, "resources": resources})
	})
}

func TestAppsAndCVEsOptionalMissingScopeNotFatal(t *testing.T) {
	apps := path("/discover/combined/applications/v1", func(w http.ResponseWriter, r *http.Request) bool {
		q := r.URL.Query()
		if q.Get("limit") == "5" { // planning probe
			if q.Get("filter") != "category:!'Software Packages'" {
				t.Errorf("probe %v", q)
			}
			return respond(w, 200, map[string]any{"resources": []any{map[string]any{"name": "X", "host": map[string]any{"aid": "aid-1"}}}})
		}
		if q.Get("filter") != "category:!'Software Packages'" || q.Has("facet") {
			t.Errorf("apps query %v (host id present: no host_info facet)", q)
		}
		return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{}}, "resources": []any{
			map[string]any{"id": "app1", "name": "Forcepoint DLP Endpoint", "version": "30.8.136", "vendor": "Forcepoint", "software_type": "application", "host": map[string]any{"aid": "aid-1"}},
			map[string]any{"id": "app2", "name": "Some Extension", "version": "1", "software_type": "browser_extension", "host": map[string]any{"aid": "aid-1"}},
			map[string]any{"id": "app3", "name": "lodash", "version": "4", "category": "Libraries", "host": map[string]any{"aid": "aid-1"}},
			map[string]any{"id": "app4", "name": "Zoom.app", "version": "6", "host": map[string]any{"aid": "aid-1"}},
		}})
	})
	vuln := map[string]any{"aid": "aid-1", "status": "open", "created_timestamp": "2026-01-10T00:00:00Z",
		"cve": map[string]any{"id": "cve-2025-1111", "severity": "CRITICAL", "base_score": 9.8, "exprt_rating": "HIGH", "exploit_status": 90,
			"cisa_info": map[string]any{"is_cisa_kev": true}, "description": strings.Repeat("d", 500)},
		"apps": []any{map[string]any{"product_name_version": "Windows 11"}}, "remediation": map[string]any{"entities": []any{map[string]any{"title": "Install KB5099701 for Windows 11"}}}}

	ok := newFalcon(t, oneHost("aid-1"), apps, spotlight(200, vuln))
	c := ok.connector(t, nil)
	recs, err := c.Collect(context.Background(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	host := recs[0]
	var appNames []string
	for _, a := range host.Apps {
		appNames = append(appNames, a.Name)
	}
	if fmt.Sprint(appNames) != "[Forcepoint DLP Endpoint Zoom]" || !host.AppsCollected {
		t.Fatalf("browser extensions and libraries skipped: %v", appNames)
	}
	v := host.Vulnerabilities[0]
	if v.CVE != "CVE-2025-1111" || v.Severity != "critical" || v.Exploit != "Actively used" || fmt.Sprint(v.KBs) != "[KB5099701]" ||
		!v.KEV || v.Score == nil || *v.Score != 9.8 || v.ExPRT != "high" || v.Product != "Windows 11" || len(v.Description) != 400 ||
		v.FirstSeen == nil || v.Source != "crowdstrike" || v.Remediation[0] != "Install KB5099701 for Windows 11" {
		t.Fatalf("vuln %+v", v)
	}
	caps := c.Capabilities()
	hosts := caps[0]
	if !strings.Contains(string(hosts.Samples[0]), `"client_secret_thing":"[redacted]"`) {
		t.Fatalf("samples must be redacted: %s", hosts.Samples[0])
	}
	found := false
	for _, f := range hosts.Fields {
		if f.Field == "kernel_version" && f.Pct == 100 {
			found = true
		}
	}
	if !found || caps[1].State != "ok" || caps[1].Count != 2 || !strings.Contains(caps[1].SyncMode, "2 libraries/extensions skipped") {
		t.Fatalf("caps %+v", caps[:2])
	}
	if strings.Contains(string(host.Raw), `"x"`) {
		t.Fatalf("raw host not redacted: %s", host.Raw)
	}

	denied := newFalcon(t, oneHost("aid-1"), apps, spotlight(403))
	d := denied.connector(t, nil)
	recs, err = d.Collect(context.Background(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if recs[0].VulnerabilitiesCollected || recs[0].Vulnerabilities != nil {
		t.Fatal("no CVE data rather than 'zero CVEs'")
	}
	vc := d.Capabilities()[2]
	if vc.State != "no_permission" || !strings.Contains(vc.Error, "Vulnerabilities: Read") {
		t.Fatalf("%+v", vc)
	}
	if !recs[0].AppsCollected {
		t.Fatal("apps still collected")
	}
}

func TestSpotlightRepeatedFacetsAndFallbacks(t *testing.T) {
	type seenQ struct {
		facets []string
		filter string
	}
	var seen []seenQ
	var mu sync.Mutex
	vulns := path("/spotlight/combined/vulnerabilities/v1", func(w http.ResponseWriter, r *http.Request) bool {
		q := r.URL.Query()
		mu.Lock()
		seen = append(seen, seenQ{q["facet"], q.Get("filter")})
		mu.Unlock()
		if q.Get("filter") != "status:'open'" {
			return respond(w, 400, map[string]any{"errors": []any{map[string]any{"code": 400, "message": "Invalid filter or facet"}}})
		}
		return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{}}, "resources": []any{
			map[string]any{"aid": "aid-1", "cve": map[string]any{"id": "CVE-2025-2222", "severity": "HIGH"}}}})
	})
	f := newFalcon(t, oneHost("aid-1"), noApps(), vulns)
	c := f.connector(t, nil)
	recs, err := c.Collect(context.Background(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(seen[0].facets) != "[cve remediation]" {
		t.Fatalf("repeated parameters without host_info: %v", seen[0].facets)
	}
	if recs[0].Vulnerabilities[0].CVE != "CVE-2025-2222" || c.vulnQuery.Filter != "status:'open'" || fmt.Sprint(c.vulnQuery.Facets) != "[cve remediation]" {
		t.Fatalf("query %+v recs %+v", c.vulnQuery, recs[0].Vulnerabilities)
	}

	failing := newFalcon(t, oneHost("aid-1"), noApps(), path("/spotlight/combined/vulnerabilities/v1", func(w http.ResponseWriter, r *http.Request) bool {
		return respond(w, 400, map[string]any{"errors": []any{map[string]any{"code": 400, "message": "filter is required"}}})
	}))
	fc := failing.connector(t, nil)
	if _, err := fc.Collect(context.Background(), false, nil); err != nil {
		t.Fatal(err)
	}
	if vc := fc.Capabilities()[2]; vc.State != "error" || !strings.Contains(vc.Error, "filter is required") {
		t.Fatalf("%+v", vc)
	}
}

func TestIncrementalCVEs(t *testing.T) {
	var filters []string
	var mu sync.Mutex
	incrementalSupported := true
	vulns := path("/spotlight/combined/vulnerabilities/v1", func(w http.ResponseWriter, r *http.Request) bool {
		filter := r.URL.Query().Get("filter")
		mu.Lock()
		filters = append(filters, filter)
		mu.Unlock()
		if strings.HasPrefix(filter, "updated_timestamp") {
			if !incrementalSupported {
				return respond(w, 400, map[string]any{"errors": []any{map[string]any{"message": "invalid filter"}}})
			}
			return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{}}, "resources": []any{
				map[string]any{"id": "v1", "aid": "aid-1", "status": "closed", "cve": map[string]any{"id": "CVE-2026-1"}},
				map[string]any{"id": "v3", "aid": "aid-1", "status": "open", "cve": map[string]any{"id": "CVE-2026-3", "severity": "HIGH"}},
			}})
		}
		return respond(w, 200, map[string]any{"meta": map[string]any{"pagination": map[string]any{}}, "resources": []any{
			map[string]any{"id": "v1", "aid": "aid-1", "status": "open", "cve": map[string]any{"id": "CVE-2026-1", "severity": "CRITICAL"}},
			map[string]any{"id": "v2", "aid": "aid-1", "status": "open", "cve": map[string]any{"id": "CVE-2026-2", "severity": "LOW"}},
		}})
	})
	f := newFalcon(t, oneHost("aid-1"), noApps(), vulns)
	now := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	cves := func(r core.SourceRecord) string {
		var out []string
		for _, v := range r.Vulnerabilities {
			out = append(out, v.CVE)
		}
		sort.Strings(out)
		return fmt.Sprint(out)
	}
	c := f.connector(t, nil)
	c.now = func() time.Time { return now }
	recs, err := c.Collect(context.Background(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cves(recs[0]) != "[CVE-2026-1 CVE-2026-2]" || c.Capabilities()[2].SyncMode != "full" {
		t.Fatalf("%s %q", cves(recs[0]), c.Capabilities()[2].SyncMode)
	}
	state, _ := c.ExportState()

	now = now.Add(time.Hour)
	restored := f.connector(t, nil)
	restored.now = func() time.Time { return now }
	if err := restored.ImportState(state); err != nil {
		t.Fatal(err)
	}
	recs, _ = restored.Collect(context.Background(), false, nil)
	if cves(recs[0]) != "[CVE-2026-2 CVE-2026-3]" || restored.Capabilities()[2].SyncMode != "incremental" {
		t.Fatalf("closed removed, new added, unchanged kept: %s %q", cves(recs[0]), restored.Capabilities()[2].SyncMode)
	}
	last := filters[len(filters)-1]
	if !regexp.MustCompile(`^updated_timestamp:>'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z'$`).MatchString(last) || !strings.Contains(last, "2026-03-01T08:45:00Z") {
		t.Fatalf("filter %q (15 min overlap)", last)
	}

	incrementalSupported = false
	recs, _ = restored.Collect(context.Background(), false, nil)
	if restored.Capabilities()[2].SyncMode != "full (incremental filter not supported)" || cves(recs[0]) != "[CVE-2026-1 CVE-2026-2]" {
		t.Fatalf("%q %s", restored.Capabilities()[2].SyncMode, cves(recs[0]))
	}

	// After FullSyncInterval a full refresh runs even when incremental works.
	incrementalSupported = true
	now = now.Add(25 * time.Hour)
	n := len(filters)
	_, _ = restored.Collect(context.Background(), false, nil)
	if strings.HasPrefix(filters[n], "updated_timestamp") || restored.Capabilities()[2].SyncMode != "full" {
		t.Fatalf("daily full refresh: %v", filters[n:])
	}
	// full=true forces it too.
	n = len(filters)
	_, _ = restored.Collect(context.Background(), true, nil)
	if strings.HasPrefix(filters[n], "updated_timestamp") {
		t.Fatal("forced full")
	}
}

func TestIncrementalAppsAndPackageFilterReplan(t *testing.T) {
	var appFilters []string
	acceptPackageFilter := true
	apps := path("/discover/combined/applications/v1", func(w http.ResponseWriter, r *http.Request) bool {
		q := r.URL.Query()
		filter := q.Get("filter")
		if strings.Contains(filter, "Software Packages") && !acceptPackageFilter {
			return respond(w, 400, map[string]any{"errors": []any{map[string]any{"message": "unknown field category"}}})
		}
		if q.Get("limit") == "5" {
			return respond(w, 200, map[string]any{"resources": []any{map[string]any{"name": "X"}}}) // no host id: facet needed
		}
		appFilters = append(appFilters, filter+" facet="+strings.Join(q["facet"], ","))
		if strings.Contains(filter, "last_updated_timestamp") {
			return respond(w, 200, map[string]any{"resources": []any{
				map[string]any{"id": "z2", "name": "Zoom", "version": "6.1", "host": map[string]any{"aid": "aid-1"}}}})
		}
		return respond(w, 200, map[string]any{"resources": []any{
			map[string]any{"id": "z1", "name": "Zoom", "version": "6.0", "host": map[string]any{"aid": "aid-1"}},
			map[string]any{"id": "s1", "name": "Slack", "version": "4", "host": map[string]any{"aid": "aid-1"}}}})
	})
	f := newFalcon(t, oneHost("aid-1"), apps, spotlight(200))
	now := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	c := f.connector(t, nil)
	c.now = func() time.Time { return now }
	recs, _ := c.Collect(context.Background(), false, nil)
	if len(recs[0].Apps) != 2 || !strings.Contains(appFilters[0], "facet=host_info") {
		t.Fatalf("apps %+v filters %v", recs[0].Apps, appFilters)
	}
	now = now.Add(time.Hour)
	recs, _ = c.Collect(context.Background(), false, nil)
	if fmt.Sprint(recs[0].Apps) != "[{Slack 4    } {Zoom 6.1    }]" {
		t.Fatalf("upgraded app replaces the old record: %v", recs[0].Apps)
	}
	if !strings.HasPrefix(c.Capabilities()[1].SyncMode, "incremental") {
		t.Fatal(c.Capabilities()[1].SyncMode)
	}

	// A tenant that stops accepting the package filter is re-planned without it.
	acceptPackageFilter = false
	appFilters = nil
	recs, _ = c.Collect(context.Background(), false, nil)
	if c.Capabilities()[1].State != "ok" || len(recs[0].Apps) != 2 || strings.Contains(strings.Join(appFilters, ""), "Software Packages") {
		t.Fatalf("replan: %+v %v", c.Capabilities()[1], appFilters)
	}
}

func TestSignInErrors(t *testing.T) {
	f := newFalcon(t)
	c := f.connector(t, func(c *Config) { c.ClientSecret = "wrong-" + testSecret })
	_, err := c.Collect(context.Background(), false, nil)
	if err == nil || !strings.Contains(err.Error(), "credentials were rejected") || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("err %v", err)
	}
	if cap := c.Capabilities()[0]; cap.State != "error" || strings.Contains(cap.Error, testSecret) {
		t.Fatalf("%+v", cap)
	}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(s, testSecret) {
			t.Fatalf("secret printed: %s", s)
		}
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer bad.Close()
	c2, _ := New(Config{ClientID: "id", ClientSecret: testSecret, BaseURL: bad.URL})
	if _, err := c2.Collect(context.Background(), false, nil); err == nil || !strings.Contains(err.Error(), "crowdstrike_cloud") {
		t.Fatalf("cloud hint: %v", err)
	}
}

func TestNormalizers(t *testing.T) {
	for js, want := range map[string]string{
		`{"name":"Chrome","software_type":"application"}`: "application",
		`{"browser_extension":true}`:                      "browser_extension",
		`{"software_type":"Browser Extension"}`:           "browser_extension",
		`{"dev_package":true}`:                            "package",
		`{"category":"Software Packages"}`:                "package",
		`{"software_type":"library"}`:                     "package",
		`{"name":"x"}`:                                    "application",
	} {
		if got := AppKind(json.RawMessage(js)); got != want {
			t.Errorf("AppKind(%s) = %s", js, got)
		}
	}
	for code, want := range map[string]string{`0`: "Unproven", `30`: "Available", `"60"`: "Easily accessible", `90`: "Actively used", `45`: "45", `"weird"`: "weird"} {
		_, v, err := NormalizeVulnerability(json.RawMessage(`{"aid":"a","cve":{"id":"CVE-1","exploit_status":` + code + `}}`))
		if err != nil || v.Exploit != want {
			t.Errorf("exploit %s -> %q", code, v.Exploit)
		}
	}
	aid, v, _ := NormalizeVulnerability(json.RawMessage(`{"host_info":{"aid":"h1"},"cve_id":"cve-9","severity":"bogus","app":{"product_name":"Chrome","version":"1.2"}}`))
	if aid != "h1" || v.CVE != "CVE-9" || v.Severity != "low" || v.Product != "Chrome 1.2" || v.Status != "open" || v.Exploit != "" || v.Score != nil {
		t.Fatalf("%s %+v", aid, v)
	}
	if _, _, err := NormalizeVulnerability(json.RawMessage(`{`)); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	rec, err := NormalizeHost(json.RawMessage(`{"device_id":"d","platform_name":"Windows","os_build":"19045","os_version":"Windows 10","status":"containment_pending","serial_number":"To Be Filled By O.E.M."}`))
	if err != nil || rec.OS.Name != "Windows 10" || rec.OS.Version != "10.0.19045" || !rec.Sensor.Contained || rec.SerialNumber != "" || rec.Platform != "windows" {
		t.Fatalf("%+v", rec)
	}
	if _, err := NormalizeHost(json.RawMessage(`"x"`)); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{ClientID: "a"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := New(Config{ClientID: "a", ClientSecret: "b", Cloud: "mars-1"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := New(Config{ClientID: "a", ClientSecret: "b", BaseURL: "http://api.example.com"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("https required")
	}
	c, err := New(Config{ClientID: "a", ClientSecret: "b", Cloud: "EU-1", PageSize: 5, MaxApps: 10})
	if err != nil || c.base() != Clouds["eu-1"] || c.autodiscover || c.cfg.PageSize != 100 || c.cfg.MaxApps != 1000 ||
		c.cfg.MaxVulnerabilities != 250000 || c.cfg.FullSyncInterval != 24*time.Hour {
		t.Fatalf("%v %+v", err, c.cfg)
	}
	caps := c.Capabilities()
	if caps[1].State != "disabled" || caps[2].State != "disabled" || caps[0].State != "not_run" {
		t.Fatalf("%+v", caps)
	}
	if c.Kind() != core.SourceCrowdStrike || c.Label() != "CrowdStrike Falcon" {
		t.Fatal("kind/label")
	}
}

func TestAppHostIDIgnoresDiscoverHostID(t *testing.T) {
	// Real tenants return host.id as "<cid>_<host>", which is not the AID.
	if got := appHostID(map[string]any{"host": map[string]any{"id": "f8cf_ATAJRZJ"}}); got != "" {
		t.Fatalf("host.id must not be used as the AID, got %q", got)
	}
	if got := appHostID(map[string]any{"host": map[string]any{"id": "f8cf_ATAJRZJ", "aid": "aid-1"}}); got != "aid-1" {
		t.Fatalf("want host.aid, got %q", got)
	}
}

func TestVulnSyncModeNotesLimit(t *testing.T) {
	if got := vulnSyncMode("full", 250000, 250000); !strings.Contains(got, "stopped at the limit of 250000") {
		t.Fatal(got)
	}
	if got := vulnSyncMode("incremental", 10, 250000); got != "incremental" {
		t.Fatal(got)
	}
}
