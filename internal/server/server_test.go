package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func testConfig(t *testing.T, env map[string]string) *config.Config {
	t.Helper()
	if env == nil {
		env = map[string]string{}
	}
	if env["MDM_SERVER_URL"] == "" {
		env["MDM_SERVER_URL"] = "https://mdm.example.com"
	}
	if env["MDM_DATA_DIR"] == "" {
		env["MDM_DATA_DIR"] = t.TempDir()
	}
	if env["MDM_CVE_FEEDS"] == "" {
		env["MDM_CVE_FEEDS"] = "false" // tests never touch the network
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// pingStore overrides Ping of the (possibly still stubbed) memory store.
type pingStore struct {
	core.Store
	err error
}

func (p pingStore) Ping(context.Context) error { return p.err }

func newTestHandler(t *testing.T, logw io.Writer, storeErr error) http.Handler {
	t.Helper()
	cfg := testConfig(t, nil)
	store := memory.New()
	tca := testutil.NewCA(t)
	ca := pki.New(tca.Cert, tca.Key, store, pki.Config{})
	svcs, err := core.NewServices(core.Deps{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if logw == nil {
		logw = io.Discard
	}
	log := slog.New(slog.NewTextHandler(logw, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h, err := buildHandler(app{cfg: cfg, log: log, store: pingStore{store, storeErr}, ca: ca, svcs: svcs, version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestHandlerSmoke(t *testing.T) {
	var logs syncBuffer
	h := newTestHandler(t, &logs, nil)

	if rec := do(h, "GET", "/healthz"); rec.Code != 200 || rec.Body.String() != "ok" {
		t.Errorf("/healthz: %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(h, "POST", "/healthz"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz: %d", rec.Code)
	}
	rec := do(h, "GET", "/api/v1/health")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"ok"`) || !strings.Contains(rec.Body.String(), `"version":"test"`) {
		t.Errorf("/api/v1/health: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, "GET", "/ui/")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Errorf("/ui/: %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("missing CSP: %q", csp)
	}
	if rec := do(h, "GET", "/ui/app.js"); rec.Code != 200 {
		t.Errorf("/ui/app.js: %d", rec.Code)
	}
	for _, p := range []string{"/", "/ui"} {
		rec := do(h, "GET", p)
		if rec.Code < 300 || rec.Code > 399 || rec.Header().Get("Location") != "/ui/" {
			t.Errorf("%s: %d -> %q", p, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := do(h, "GET", "/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("/nope: %d", rec.Code)
	}
	// Every protocol endpoint is mounted (any status but 404 from the mux).
	for _, p := range []string{core.PathSCEP + "?operation=GetCACaps", core.PathAppleEnroll, core.PathAppleCheckin,
		core.PathAppleConnect, core.PathWindowsDiscovery, core.PathWindowsPolicy, core.PathWindowsEnrollment,
		core.PathWindowsManagement, "/api/v1/info"} {
		rec := do(h, "GET", p)
		if rec.Code == http.StatusNotFound && strings.Contains(rec.Body.String(), "404 page not found") {
			t.Errorf("%s not mounted", p)
		}
	}

	// Request log never contains query strings (enrollment secrets).
	do(h, "GET", core.PathAppleEnroll+"?token=supersecretvalue")
	if strings.Contains(logs.String(), "supersecretvalue") {
		t.Error("query string leaked into the request log")
	}
	if !strings.Contains(logs.String(), "path="+core.PathAppleEnroll) {
		t.Errorf("request not logged: %s", logs.String())
	}
}

func TestAPIHealthDegraded(t *testing.T) {
	h := newTestHandler(t, nil, errors.New("db down"))
	rec := do(h, "GET", "/api/v1/health")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"store":"error"`) {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestRecoverPanics(t *testing.T) {
	h := recoverPanics(slog.New(slog.NewTextHandler(io.Discard, nil)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	if rec := do(h, "GET", "/"); rec.Code != 500 {
		t.Errorf("status %d", rec.Code)
	}
}

func TestPostgresWithoutBuildTag(t *testing.T) {
	cfg := testConfig(t, map[string]string{"MDM_STORE": "postgres", "MDM_POSTGRES_DSN": "postgres://u:p@127.0.0.1:1/mdm"})
	_, err := OpenStore(context.Background(), cfg)
	if err == nil {
		t.Skip("postgres driver compiled in")
	}
	if !errors.Is(err, ErrPostgresNotCompiled) && !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("unexpected error: %v", err)
	}
	if errors.Is(err, ErrPostgresNotCompiled) && !strings.Contains(err.Error(), "-tags postgres") {
		t.Errorf("message lacks build hint: %v", err)
	}
}

func TestHeaderModeRequiresProxyProof(t *testing.T) {
	const secret = "proxy-secret-0123456789"
	cfg := testConfig(t, map[string]string{"MDM_CLIENT_CERT_HEADER": "X-SSL-Client-Cert", "MDM_CLIENT_CERT_PROXY_SECRET": secret})
	store := memory.New()
	tca := testutil.NewCA(t)
	ca := pki.New(tca.Cert, tca.Key, store, pki.Config{})
	svcs, err := core.NewServices(core.Deps{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	a := app{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil)), store: store, ca: ca, svcs: svcs}
	h, err := buildHandler(a)
	if err != nil {
		t.Fatal(err)
	}
	// A valid CA-issued cert in the header, but no proxy secret: treated as
	// no certificate at all.
	c, _ := tca.IssueClientEC(t, "DEV")
	for _, sec := range []string{"", "wrong-secret-0123456789"} {
		req := httptest.NewRequest("POST", core.PathWindowsManagement, strings.NewReader("<SyncML/>"))
		req.Header.Set("X-SSL-Client-Cert", strings.ReplaceAll(string(testutil.CertPEM(c)), "\n", " "))
		if sec != "" {
			req.Header.Set("X-MDM-Proxy-Secret", sec)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("secret %q: %d", sec, rec.Code)
		}
	}
	// Defense in depth: buildHandler refuses header mode with own TLS or
	// without a secret even if Validate was bypassed.
	bad := *cfg
	bad.TLSAuto = true
	if _, err := buildHandler(app{cfg: &bad, store: store, ca: ca, svcs: svcs}); err == nil {
		t.Error("header mode with own TLS accepted")
	}
	bad = *cfg
	bad.ClientCertProxySecret = ""
	if _, err := buildHandler(app{cfg: &bad, store: store, ca: ca, svcs: svcs}); err == nil {
		t.Error("header mode without secret accepted")
	}
}

func TestSweeperStopsOnClose(t *testing.T) {
	cfg := testConfig(t, nil)
	srv, err := New(context.Background(), cfg, Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), SweepInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond) // a few sweeps run against the memory store
	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not stop the sweeper")
	}
	if err := srv.Close(); err != nil { // idempotent
		t.Fatal(err)
	}
}

func TestClientIPFromTrustedProxyOnly(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "203.0.113.7": "203.0.113.7", "10.0.0.1, 203.0.113.7": "203.0.113.7",
		"spoofed, 198.51.100.2 ": "198.51.100.2", "1.2.3.4, junk": "", "::ffff:192.0.2.9": "192.0.2.9",
	} {
		if got := lastForwardedFor([]string{in}); got != want {
			t.Errorf("lastForwardedFor(%q) = %q, want %q", in, got, want)
		}
	}
	if got := lastForwardedFor([]string{"1.1.1.1", "2001:db8::1"}); got != "2001:db8::1" {
		t.Errorf("multiple header values: %q", got)
	}
	proxied := identity.Extractor{Header: "X-SSL-Client-Cert", ProxySecret: "0123456789abcdef-secret"}
	f := clientIPFunc(proxied)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := f(r); got != "" {
		t.Errorf("X-Forwarded-For trusted without the proxy secret: %q", got)
	}
	r.Header.Set(identity.DefaultProxySecretHeader, "0123456789abcdef-secret")
	if got := f(r); got != "203.0.113.7" {
		t.Errorf("from the proxy: %q", got)
	}
	if got := clientIPFunc(identity.Extractor{})(r); got != "" {
		t.Errorf("TLS mode trusts X-Forwarded-For: %q", got)
	}
}
