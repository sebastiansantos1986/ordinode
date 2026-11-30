package jamf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const (
	testSecret   = "fake-jamf-s3cret"
	testPassword = "fake-jamf-passw0rd"
)

type fakeJamf struct {
	t   *testing.T
	srv *httptest.Server

	mu          sync.Mutex
	calls       []string
	oauthStatus int // non-zero: OAuth endpoint fails with it
	computers   []any
	tokenKind   string
}

func newFakeJamf(t *testing.T) *fakeJamf {
	f := &fakeJamf{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeJamf) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/oauth/token":
		_ = r.ParseForm()
		if r.PostForm.Get("client_secret") != testSecret || r.PostForm.Get("grant_type") != "client_credentials" {
			f.t.Errorf("oauth form %v", r.PostForm)
		}
		if f.oauthStatus != 0 {
			w.WriteHeader(f.oauthStatus)
			fmt.Fprint(w, `{"error":"invalid_client"}`)
			return
		}
		f.tokenKind = "oauth"
		fmt.Fprint(w, `{"access_token":"jamf-token","expires_in":1200}`)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/token":
		user, pw, ok := r.BasicAuth()
		if !ok || user != "reader" || pw != testPassword {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.tokenKind = "basic"
		fmt.Fprintf(w, `{"token":"jamf-token","expires":%q}`, time.Now().Add(30*time.Minute).UTC().Format(time.RFC3339))
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/computers-inventory":
		if r.Header.Get("Authorization") != "Bearer jamf-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		q := r.URL.Query()
		if len(q["section"]) != 8 || q.Get("sort") != "id:asc" || q.Get("page-size") != "50" {
			f.t.Errorf("query %v", q)
		}
		var page int
		fmt.Sscan(q.Get("page"), &page)
		var results []any
		if page < len(f.computers) {
			results = []any{f.computers[page]}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"totalCount": len(f.computers), "results": results})
	default:
		f.t.Errorf("unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeJamf) connector(t *testing.T, mut func(*Config)) *Connector {
	t.Helper()
	cfg := Config{URL: f.srv.URL + "/", ClientID: "client", ClientSecret: testSecret, PageSize: 10}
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

func loadFixture(t *testing.T) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "computer.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPagesWithOAuthTokenReused(t *testing.T) {
	f := newFakeJamf(t)
	f.computers = []any{
		map[string]any{"id": 1, "hardware": map[string]any{"serialNumber": "M1AAAAA"}},
		map[string]any{"id": 2, "hardware": map[string]any{"serialNumber": "M2AAAAA"}},
	}
	c := f.connector(t, nil)
	var progress []string
	recs, err := c.Collect(context.Background(), false, func(s string) { progress = append(progress, s) })
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].SerialNumber != "M1AAAAA" || recs[1].SerialNumber != "M2AAAAA" || recs[0].SourceID != "1" {
		t.Fatalf("recs %+v", recs)
	}
	tokenCalls := 0
	for _, call := range f.calls {
		if strings.Contains(call, "/token") {
			tokenCalls++
		} else if !strings.HasPrefix(call, "GET ") {
			t.Errorf("connectors only read data: %s", call)
		}
	}
	if tokenCalls != 1 || f.tokenKind != "oauth" {
		t.Fatalf("token reused across pages: %d (%s)", tokenCalls, f.tokenKind)
	}
	if progress[len(progress)-1] != "Computers 2 of 2" {
		t.Fatal(progress)
	}
	if caps := c.Capabilities(); caps[0].State != "ok" || caps[0].Count != 2 || caps[0].Name != "computers" {
		t.Fatalf("%+v", caps)
	}
	if st, err := c.ExportState(); st != nil || err != nil {
		t.Fatal("no incremental state")
	}
}

func TestBasicAuthAndOAuthFallback(t *testing.T) {
	f := newFakeJamf(t)
	f.computers = []any{map[string]any{"id": 1, "hardware": map[string]any{"serialNumber": "M1AAAAA"}}}

	basic := f.connector(t, func(c *Config) { c.ClientID, c.ClientSecret, c.Username, c.Password = "", "", "reader", testPassword })
	if _, err := basic.Collect(context.Background(), false, nil); err != nil || f.tokenKind != "basic" {
		t.Fatalf("basic: %v %s", err, f.tokenKind)
	}

	f.oauthStatus = http.StatusUnauthorized
	f.tokenKind = ""
	both := f.connector(t, func(c *Config) { c.Username, c.Password = "reader", testPassword })
	if _, err := both.Collect(context.Background(), false, nil); err != nil || f.tokenKind != "basic" {
		t.Fatalf("fallback: %v %s", err, f.tokenKind)
	}

	oauthOnly := f.connector(t, nil)
	_, err := oauthOnly.Collect(context.Background(), false, nil)
	if connectors.StatusOf(err) != http.StatusUnauthorized || !strings.Contains(err.Error(), "credentials were rejected") {
		t.Fatalf("err %v", err)
	}
	if caps := oauthOnly.Capabilities(); caps[0].State != "error" {
		t.Fatalf("%+v", caps)
	}

	wrongPW := f.connector(t, func(c *Config) {
		c.ClientID, c.ClientSecret, c.Username, c.Password = "", "", "reader", "nope-"+testPassword
	})
	_, err = wrongPW.Collect(context.Background(), false, nil)
	if err == nil || strings.Contains(err.Error(), testPassword) {
		t.Fatalf("err %v", err)
	}
	for _, s := range []string{fmt.Sprint(wrongPW), fmt.Sprintf("%+v", wrongPW), fmt.Sprintf("%#v", wrongPW)} {
		if strings.Contains(s, testPassword) || strings.Contains(s, testSecret) {
			t.Fatalf("credential printed: %s", s)
		}
	}
}

func TestNormalizeComputerFixture(t *testing.T) {
	rec, err := NormalizeComputer(loadFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Source != core.SourceJamf || rec.SourceID != "7" || rec.Hostname != "MAC-7" || rec.SerialNumber != "C02XYZ123" ||
		rec.Platform != "macos" || rec.Manufacturer != "Apple" || rec.Model != "MacBook Pro (14-inch, 2023)" {
		t.Fatalf("identity %+v", rec)
	}
	if rec.OS != (core.SourceOS{Name: "macOS", Version: "26.1", Build: "25B78"}) || rec.Architecture != "arm64" {
		t.Fatalf("os %+v arch %q", rec.OS, rec.Architecture)
	}
	if rec.Encrypted == nil || *rec.Encrypted {
		t.Fatal("NOT_ENCRYPTED -> false")
	}
	if rec.Security.SIP == nil || !*rec.Security.SIP || rec.Security.Gatekeeper == nil || *rec.Security.Gatekeeper ||
		rec.Security.Firewall == nil || !*rec.Security.Firewall {
		t.Fatalf("security %+v", rec.Security)
	}
	if rec.User.Name != "Ann Example" || rec.User.Email != "ann@example.com" || rec.Managed == nil || !*rec.Managed {
		t.Fatalf("user %+v", rec.User)
	}
	if rec.LastCheckIn == nil || rec.LastCheckIn.Format(time.RFC3339) != "2026-02-27T08:15:00Z" || rec.EnrolledAt == nil {
		t.Fatalf("times %v %v", rec.LastCheckIn, rec.EnrolledAt)
	}
	if !rec.AppsCollected || len(rec.Apps) != 2 || rec.Apps[0].Name != "Slack" || rec.Apps[0].BundleID != "com.tinyspeck.slackmacgap" {
		t.Fatalf("apps %+v", rec.Apps)
	}
	got := fmt.Sprint(rec.ExtensionAttributes)
	if got != "[{Java Versions 17.0.12 (Eclipse Temurin), 21.0.4 (Oracle)} {Last Reboot 2026-02-20} {Team Finance}]" {
		t.Fatalf("extension attributes %s", got)
	}
	raw := string(rec.Raw)
	if strings.Contains(raw, "applications") || strings.Contains(raw, "PERSONAL-RECOVERY") || !strings.Contains(raw, `"personalRecoveryKey":"[redacted]"`) {
		t.Fatalf("raw %s", raw)
	}
	if _, err := NormalizeComputer(json.RawMessage(`[1]`)); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestEncryptionFlagsAndArchitecture(t *testing.T) {
	enc := func(js string) string {
		rec, err := NormalizeComputer(json.RawMessage(js))
		if err != nil {
			t.Fatal(err)
		}
		if rec.Encrypted == nil {
			return "nil"
		}
		return fmt.Sprint(*rec.Encrypted)
	}
	for js, want := range map[string]string{
		`{"operatingSystem":{"fileVault2Status":"ALL_ENCRYPTED"}}`:                                                  "true",
		`{"operatingSystem":{"fileVault2Status":"BOOT_ENCRYPTED"}}`:                                                 "true",
		`{"operatingSystem":{"fileVault2Status":"SOME_ENCRYPTED"}}`:                                                 "false",
		`{"diskEncryption":{"bootPartitionEncryptionDetails":{"partitionFileVault2State":"ENCRYPTED"}}}`:            "true",
		`{"diskEncryption":{"bootPartitionEncryptionDetails":{"partitionFileVault2State":"DECRYPTING"}}}`:           "false",
		`{"operatingSystem":{"fileVault2Status":"UNKNOWN"}}`:                                                        "nil",
		`{"general":{"remoteManagement":{"managed":false}},"operatingSystem":{"fileVault2Status":"NOT_ENCRYPTED"}}`: "false",
	} {
		if got := enc(js); got != want {
			t.Errorf("%s -> %s, want %s", js, got, want)
		}
	}
	rec, _ := NormalizeComputer(json.RawMessage(`{"general":{"remoteManagement":{"managed":false}},"security":{"sipStatus":"NOT_COLLECTED","gatekeeperStatus":"APP_STORE_AND_IDENTIFIED_DEVELOPERS"}}`))
	if *rec.Managed || rec.Security.SIP != nil || !*rec.Security.Gatekeeper || rec.Security.Firewall != nil || rec.AppsCollected {
		t.Fatalf("%+v", rec)
	}
	for in, want := range map[string]string{"arm64": "arm64", "Apple M2 Pro": "arm64", "aarch64": "arm64", "x86_64": "x86_64",
		"Intel Core i7": "x86_64", "AMD64": "x86_64", "i386": "x86_64", "": "", "PowerPC": ""} {
		if got := NormalizeArchitecture(in); got != want {
			t.Errorf("NormalizeArchitecture(%q) = %q", in, got)
		}
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{URL: "https://acme.jamfcloud.com", ClientID: "c"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := New(Config{URL: "http://acme.jamfcloud.com", ClientID: "c", ClientSecret: "s"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("https required")
	}
	c, err := New(Config{URL: "https://acme.jamfcloud.com/", Username: "u", Password: "p", PageSize: 5000})
	if err != nil || c.cfg.URL != "https://acme.jamfcloud.com" || c.cfg.PageSize != 1000 {
		t.Fatalf("%v %+v", err, c.cfg)
	}
	if c2, _ := New(Config{URL: "https://a.example.com", ClientID: "c", ClientSecret: "s"}); c2.cfg.PageSize != 200 {
		t.Fatal("default page size")
	}
	if c.Kind() != core.SourceJamf || c.Label() != "Jamf Pro" {
		t.Fatal("kind/label")
	}
}
