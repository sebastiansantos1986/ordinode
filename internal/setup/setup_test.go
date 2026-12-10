package setup

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var fixed = func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }

func open(t *testing.T, dir string) (*Store, *[]core.AuditEvent) {
	t.Helper()
	var ev []core.AuditEvent
	s, err := Open(dir, func(_ context.Context, e core.AuditEvent) error { ev = append(ev, e); return nil }, fixed)
	if err != nil {
		t.Fatal(err)
	}
	return s, &ev
}

func TestSamplesAreValid(t *testing.T) {
	s, _ := open(t, "")
	if len(s.List()) != 4 {
		t.Fatalf("samples: %d", len(s.List()))
	}
	for _, w := range s.List() {
		c := clone(w)
		if err := Validate(c); err != nil {
			t.Errorf("%s: %v", w.Name, err)
		}
		for _, f := range Check(w, s.Settings()) {
			if f.Level == "error" {
				t.Errorf("%s: sample has an error finding: %+v", w.Name, f)
			}
		}
	}
	// The mockup's warning: the Printers step has no timeout.
	w, _ := s.Get("wf_marketing")
	found := false
	for _, f := range Check(w, s.Settings()) {
		found = found || (f.Code == "no_timeout" && strings.Contains(f.Text, "Printers for Floor 3") && strings.Contains(f.Text, "default 15 min"))
	}
	if !found {
		t.Error("no missing-timeout warning for the Printers step")
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	s, ev := open(t, dir)
	w, err := s.Save(context.Background(), Workflow{Name: "Finance", MacOS: &Plan{Essentials: []Step{{ID: "a1", Type: "restart", Label: "Restart"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if w.Status != "draft" || w.Version != 1 || !strings.HasPrefix(w.ID, "wf_") {
		t.Fatalf("new workflow: %+v", w)
	}
	if _, _, err := s.Publish(context.Background(), w.ID, "pilot"); err != nil {
		t.Fatal(err)
	}
	// Editing a pilot workflow starts the next draft version.
	w.Name = "Finance team"
	w2, err := s.Save(context.Background(), *w)
	if err != nil {
		t.Fatal(err)
	}
	if w2.Status != "draft" || w2.Version != 2 {
		t.Fatalf("after edit: %s v%d", w2.Status, w2.Version)
	}
	if _, err := s.SaveSettings(context.Background(), Settings{BrandName: "Acme Setup", Accent: "#7C5CFF", DefaultRetries: 2, DefaultTimeoutMin: 20}); err != nil {
		t.Fatal(err)
	}
	s2, _ := open(t, dir)
	got, err := s2.Get(w.ID)
	if err != nil || got.Name != "Finance team" || got.Version != 2 {
		t.Fatalf("reloaded: %+v %v", got, err)
	}
	if s2.Settings().BrandName != "Acme Setup" || len(s2.List()) != 5 {
		t.Fatalf("reloaded settings/list: %+v %d", s2.Settings(), len(s2.List()))
	}
	if err := s2.Delete(context.Background(), w.ID); err != nil {
		t.Fatal(err)
	}
	if len(*ev) < 4 {
		t.Errorf("audit events: %v", *ev)
	}
}

func TestValidate(t *testing.T) {
	bad := []Workflow{
		{Name: "", MacOS: &Plan{}},
		{Name: "x"},
		{Name: "x", Windows: &Plan{Scope: []Condition{{Field: "chip", Op: "is", Value: "intel"}}}},
		{Name: "x", Scope: []Condition{{Field: "os_min", Op: "at_least", Value: "15"}}, MacOS: &Plan{}},
		{Name: "x", MacOS: &Plan{Essentials: []Step{{ID: "a", Type: "nope", Label: "x"}}}},
		{Name: "x", MacOS: &Plan{Essentials: []Step{{ID: "a", Type: "app", Label: "x"}, {ID: "a", Type: "app", Label: "y"}}}},
		{Name: "x", MacOS: &Plan{Essentials: []Step{{ID: "a", Type: "app", Label: "x", TimeoutMin: ip(0)}}}},
		{Name: "x", MacOS: &Plan{Scope: []Condition{{Field: "department", Op: "at_least", Value: "a"}}}},
	}
	for i, w := range bad {
		if err := Validate(&w); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if err := ValidateSettings(&Settings{BrandName: "x", Accent: "red", DefaultTimeoutMin: 5}); err == nil {
		t.Error("bad accent accepted")
	}
	if err := ValidateSettings(&Settings{BrandName: "x", Accent: "#000000", DefaultTimeoutMin: 5, Logo: "data:image/svg+xml;base64,AAAA"}); err == nil {
		t.Error("SVG logo accepted")
	}
}

// SecretVectors are shared with web/setupmodel_test.go (the console runs
// the same detector while you type).
var SecretVectors = map[string]bool{
	"Jamf policy: install-teams":                         false,
	"Minimum 26.2 · restart once":                        false,
	"Department = Marketing":                             false,
	"Script: Add-Printers.ps1 (signed)":                  false,
	"com.microsoft.teams2":                               false,
	"password=Winter2026!":                               true,
	"LAPS_Password: hunter22":                            true,
	"msiexec /i x.msi --token abcd1234efgh":              true,
	"AKIAIOSFODNN7EXAMPLE":                               true,
	"ghp_abcdefghijklmnopqrstuvwxyz0123456789":           true,
	"Authorization: Bearer abcdefghijklmnopqrstuvwxyz12": true,
	"https://admin:s3cret@files.acme.example/pkg":        true,
	"key 9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddcc":       true,
	"-----BEGIN RSA PRIVATE KEY-----":                    true,
}

func TestLooksSecret(t *testing.T) {
	for v, want := range SecretVectors {
		if got := LooksSecret(v) != ""; got != want {
			t.Errorf("LooksSecret(%q) = %v (%q), want %v", v, got, LooksSecret(v), want)
		}
	}
}

func TestPublishBlockedBySecret(t *testing.T) {
	s, _ := open(t, "")
	w, _ := s.Get("wf_marketing")
	w.MacOS.Background[1].Detail = "run with password=Winter2026!"
	if _, err := s.Save(context.Background(), *w); err != nil {
		t.Fatal(err)
	}
	_, fs, err := s.Publish(context.Background(), w.ID, "pilot")
	if err == nil {
		t.Fatal("published a workflow with a secret")
	}
	found := false
	for _, f := range fs {
		found = found || (f.Code == "secret" && f.StepID == "s_m7")
	}
	if !found {
		t.Errorf("findings: %+v", fs)
	}
}

func TestHandler(t *testing.T) {
	s, _ := open(t, "")
	h := s.Handler()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, Prefix+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do("GET", "workflows", "")
	var list struct{ Items []WorkflowSummary }
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != 200 || len(list.Items) != 4 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	for _, it := range list.Items {
		if it.Status == "draft" && it.DevicesInProgress != 0 {
			t.Errorf("draft %s has devices in progress", it.Name)
		}
	}
	if w := do("GET", "workflows/wf_marketing", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"checks"`) {
		t.Errorf("get: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "workflows/nope", ""); w.Code != 404 {
		t.Errorf("missing: %d", w.Code)
	}
	if w := do("PUT", "workflows/wf_marketing", `{"name":"x","bogus":1,"macos":{}}`); w.Code != 400 {
		t.Errorf("unknown field: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "workflows", `{"name":"New","windows":{"essentials":[],"background":[]}}`); w.Code != 201 {
		t.Errorf("create: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "workflows/wf_marketing/publish", `{"target":"pilot"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"pilot"`) {
		t.Errorf("publish: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"sources", "devices", "settings"} {
		if w := do("GET", p, ""); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := do("GET", "devices", ""); !strings.Contains(w.Body.String(), `"sample":true`) {
		t.Error("devices not flagged sample")
	}
	if w := do("PATCH", "settings", `{}`); w.Code != 405 {
		t.Errorf("patch: %d", w.Code)
	}
	if w := do("DELETE", "workflows/wf_shared", ""); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
}

func TestFileAndAuditHygiene(t *testing.T) {
	dir := t.TempDir()
	s, ev := open(t, dir)
	fi, err := os.Stat(filepath.Join(dir, "setup.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("setup.json: %v %v", fi, err)
	}
	// A draft may hold a secret in its name; the audit log must not.
	secret := "token=ghp_" + strings.Repeat("A1", 18)
	if _, err := s.Save(context.Background(), Workflow{Name: secret, MacOS: &Plan{}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range *ev {
		for _, v := range e.Details {
			if strings.Contains(v, "ghp_") {
				t.Fatalf("secret in audit: %+v", e)
			}
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(m) != 0 {
		t.Errorf("temp files left: %v", m)
	}
	// A failed write leaves memory as it was.
	n := len(s.List())
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if os.Geteuid() != 0 {
		if _, err := s.Save(context.Background(), Workflow{Name: "x", MacOS: &Plan{}}); err == nil {
			t.Fatal("save into a read-only dir succeeded")
		}
		if len(s.List()) != n {
			t.Errorf("failed save kept in memory: %d != %d", len(s.List()), n)
		}
	}
}

func TestHandlerRejectsTrailingData(t *testing.T) {
	s, _ := open(t, "")
	r := httptest.NewRequest("PUT", Prefix+"settings", strings.NewReader(`{"brand_name":"A","accent":"#000000","default_retries":1,"default_timeout_min":5}{}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("trailing data: %d %s", w.Code, w.Body)
	}
}
