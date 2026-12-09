package api

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture"
)

func appRiskSnap() *core.PostureSnapshot {
	score := 9.8
	return &core.PostureSnapshot{GeneratedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Devices: []core.FleetDevice{
		{ID: "w1", Hostname: "PC-0001", Platform: "windows", AppsSource: core.SourceAgent,
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceAgent: {ID: "a1"}},
			Apps:    []core.SourceApp{{Name: "Example Browser", Version: "1.0", Publisher: "Example Corp"}, {Name: "=HYPERLINK(\"x\")", Version: "1"}},
			Vulnerabilities: []core.Vulnerability{{CVE: "CVE-2026-0001", Source: "ordinode", Feed: "nvd", Severity: "critical", Score: &score,
				App: "Example Browser", AppName: "Example Browser", FixedIn: "1.2"}}},
		{ID: "m1", Hostname: "MAC-0001", Platform: "macos", AppsSource: core.SourceJamf,
			Apps: []core.SourceApp{{Name: "Example Notes", Version: "5.0"}}},
	}}
}

func TestAppRiskRoutes(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	f.posture.snap = appRiskSnap()

	for _, path := range []string{"/api/v1/posture/app-risk?platform=all", "/api/v1/posture/apps?platform=all&sort=risk&offset=0&limit=50",
		"/api/v1/posture/apps?severity=critical"} {
		w := h.do("GET", path, nil)
		wantStatus(t, w, 200)
		var res map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"generated_at", "last_scan_at", "coverage_pct", "devices", "sources", "summary", "items", "total", "offset", "limit"} {
			if _, ok := res[k]; !ok {
				t.Fatalf("%s: key %s missing: %s", path, k, w.Body.String())
			}
		}
		sum := res["summary"].(map[string]any)
		for _, k := range []string{"compliance", "total_apps", "outdated", "vulnerable", "devices_affected", "severity", "cvss"} {
			if _, ok := sum[k]; !ok {
				t.Fatalf("summary key %s missing", k)
			}
		}
		items := res["items"].([]any)
		it := items[0].(map[string]any)
		for _, k := range []string{"id", "name", "publisher", "platform", "status", "hint", "installed_versions", "latest_version", "latest_source",
			"top_cve", "top_cvss", "severity", "cves", "kev", "devices", "devices_vulnerable", "auto_update", "manageable", "patchable", "risk"} {
			if _, ok := it[k]; !ok {
				t.Fatalf("item key %s missing: %v", k, it)
			}
		}
		if it["name"] != "Example Browser" || it["status"] != "vulnerable" || it["top_cvss"] != 9.8 || it["latest_version"] != "1.2" ||
			res["last_scan_at"] != "2026-12-01T10:00:00Z" {
			t.Fatalf("%s: %s", path, w.Body.String())
		}
	}

	// Without sort=risk (or a view-only filter) posture/apps stays the App inventory.
	w := h.do("GET", "/api/v1/posture/apps?limit=50", nil)
	wantStatus(t, w, 200)
	var inv map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &inv)
	if _, ok := inv["rows"]; !ok || inv["summary"] != nil {
		t.Fatalf("inventory changed: %s", w.Body.String())
	}
	w = h.do("GET", "/api/v1/posture/apps.csv?app=example&tz=UTC", nil)
	wantStatus(t, w, 200)
	if strings.Contains(w.Body.String(), "Top CVE") {
		t.Fatalf("inventory CSV changed: %s", w.Body.String())
	}

	// Filters: platform scope and validation.
	w = h.do("GET", "/api/v1/posture/app-risk?platform=macos&status=compliant", nil)
	wantStatus(t, w, 200)
	mac := decode[posture.AppRiskResult](t, w)
	if mac.Devices != 1 || mac.Total != 1 || mac.Items[0].Name != "Example Notes" || mac.Items[0].Manageable != "none" {
		t.Fatalf("%s", w.Body.String())
	}
	for _, bad := range []string{"platform=linux", "status=bad", "severity=x", "auto_update=x", "manageable=x", "sort=x", "limit=-1", "offset=x"} {
		wantError(t, h.do("GET", "/api/v1/posture/app-risk?"+bad, nil), 400, "bad_request")
	}
	// from/to are accepted and ignored.
	wantStatus(t, h.do("GET", "/api/v1/posture/app-risk?from=2026-11-01&to=2026-12-01", nil), 200)

	// Summary for dashboard widgets.
	w = h.do("GET", "/api/v1/posture/app-risk/summary?platform=windows", nil)
	wantStatus(t, w, 200)
	if s := decode[posture.AppRiskResult](t, w); s.Summary.Vulnerable != 1 || s.Summary.TotalApps != 2 || len(s.Items) != 0 {
		t.Fatalf("%s", w.Body.String())
	}

	// Devices of one app, on both paths; the ID is URL-encoded.
	id := url.PathEscape(posture.AppRiskID("windows", "Example Browser"))
	for _, p := range []string{"/api/v1/posture/apps/" + id + "/devices", "/api/v1/posture/app-risk/" + id + "/devices?limit=10"} {
		w = h.do("GET", p, nil)
		wantStatus(t, w, 200)
		d := decode[posture.AppRiskDevicesResult](t, w)
		if d.Total != 1 || d.Items[0].ID != "w1" || d.Items[0].Status != "vulnerable" || d.Items[0].InstalledVersion != "1.0" || d.Items[0].Source != core.SourceAgent {
			t.Fatalf("%s: %s", p, w.Body.String())
		}
	}
	wantError(t, h.do("GET", "/api/v1/posture/apps/app%3Awindows%3Anope.0/devices", nil), 404, "not_found")
	wantError(t, h.do("GET", "/api/v1/posture/apps/"+id+"/devices?limit=x", nil), 400, "bad_request")
}

func TestAppRiskCSVRoute(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	f.posture.snap = appRiskSnap()
	for _, p := range []string{"/api/v1/posture/app-risk.csv?platform=windows", "/api/v1/posture/apps.csv?platform=windows&sort=risk"} {
		w := h.do("GET", p, nil)
		wantStatus(t, w, 200)
		if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || !strings.Contains(w.Header().Get("Content-Disposition"), "ordinode-third-party-apps-") {
			t.Fatalf("%v", w.Header())
		}
		rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 3 || rows[0][0] != "App" || rows[1][0] != "Example Browser" {
			t.Fatalf("%v", rows)
		}
		if rows[2][0] != `'=HYPERLINK("x")` {
			t.Fatalf("formula not neutralized: %q", rows[2][0])
		}
	}
	wantError(t, h.do("GET", "/api/v1/posture/app-risk.csv?severity=nope", nil), 400, "bad_request")
}

func waitScan(t *testing.T, a *API) *scanJob {
	t.Helper()
	a.scans.mu.Lock()
	job := a.scans.job
	a.scans.mu.Unlock()
	if job == nil {
		t.Fatal("no scan job")
	}
	select {
	case <-job.done:
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not finish")
	}
	return a.scanSnapshot()
}

func TestPostureScan(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	w := h.do("GET", "/api/v1/posture/scan", nil)
	wantStatus(t, w, 200)
	if j := decode[scanJob](t, w); j.Status != "idle" {
		t.Fatalf("%s", w.Body.String())
	}
	w = h.do("POST", "/api/v1/posture/scan", nil)
	wantStatus(t, w, http.StatusAccepted)
	first := decode[scanJob](t, w)
	if !strings.HasPrefix(first.ID, "scan_") || first.Status != "running" || first.Throttled || first.StartedAt == nil {
		t.Fatalf("%s", w.Body.String())
	}
	done := waitScan(t, h.api)
	if done.Status != "done" || done.FinishedAt == nil || strings.Join(done.Steps, ",") != "sources,feeds,posture" {
		t.Fatalf("%+v", done)
	}
	if !f.sources.has("Sync(,false,true)") || !f.feeds.has("Refresh(false)") || !f.posture.has("Snapshot(true)") {
		t.Fatalf("calls: %v %v %v", f.sources.calls, f.feeds.calls, f.posture.calls)
	}
	// A second scan inside 5 minutes starts nothing.
	w = h.do("POST", "/api/v1/posture/scan", "{}")
	wantStatus(t, w, http.StatusAccepted)
	again := decode[scanJob](t, w)
	if !again.Throttled || again.ID != first.ID || again.RetryAfter <= 0 || again.RetryAfter > 300 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("%s %v", w.Body.String(), w.Header())
	}
	// The finished scan is the view's last_scan_at and is reported with it.
	w = h.do("GET", "/api/v1/posture/app-risk", nil)
	wantStatus(t, w, 200)
	var res struct {
		LastScanAt *time.Time `json:"last_scan_at"`
		Scan       *scanJob   `json:"scan"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.LastScanAt == nil || !res.LastScanAt.Equal(*done.FinishedAt) || res.Scan == nil || res.Scan.Status != "done" {
		t.Fatalf("%s", w.Body.String())
	}
	// After the window a new scan starts; a failing posture build fails it.
	h.api.scans.mu.Lock()
	old := h.api.scans.job.StartedAt.Add(-scanInterval)
	h.api.scans.job.StartedAt = &old
	h.api.scans.mu.Unlock()
	f.posture.err = core.ErrInvalid
	w = h.do("POST", "/api/v1/posture/scan", nil)
	wantStatus(t, w, http.StatusAccepted)
	if j := decode[scanJob](t, w); j.ID == first.ID || j.Throttled {
		t.Fatalf("%s", w.Body.String())
	}
	if j := waitScan(t, h.api); j.Status != "failed" || j.Error == "" || strings.Contains(j.Error, "invalid") {
		t.Fatalf("%+v", j)
	}
	wantError(t, h.do("POST", "/api/v1/posture/scan", `{"x":1}`), 400, "bad_request")

	// A panicking step fails the scan (the server stays up, the job ends).
	h.api.scans.mu.Lock()
	old = h.api.scans.job.StartedAt.Add(-scanInterval)
	h.api.scans.job.StartedAt = &old
	h.api.scans.mu.Unlock()
	f.posture.err = nil
	h.api.cfg.RefreshFeeds = func() { panic("boom") }
	wantStatus(t, h.do("POST", "/api/v1/posture/scan", nil), http.StatusAccepted)
	if j := waitScan(t, h.api); j.Status != "failed" || j.Error != "the feeds step failed; see the server log" || j.FinishedAt == nil {
		t.Fatalf("%+v", j)
	}
}

// Ids carry ':' : the console sends them with encodeURIComponent (%3A).
func TestAppRiskDevicesEncodedID(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	f.posture.snap = appRiskSnap()
	id := url.QueryEscape(posture.AppRiskID("windows", "Example Browser"))
	if !strings.Contains(id, "%3A") {
		t.Fatal(id)
	}
	w := h.do("GET", "/api/v1/posture/app-risk/"+id+"/devices", nil)
	wantStatus(t, w, 200)
	if d := decode[posture.AppRiskDevicesResult](t, w); d.Total != 1 {
		t.Fatalf("%s", w.Body.String())
	}
}
