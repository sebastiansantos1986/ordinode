package main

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

	"mdm/internal/config"
	"mdm/internal/core"
	"mdm/internal/pki"
	"mdm/internal/store/memory"
	"mdm/internal/testutil"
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

func TestVersionFlag(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, func(string) string { return "" }, &out, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "mdmserver "+version) {
		t.Errorf("output %q", out.String())
	}
}

func TestConfigErrors(t *testing.T) {
	err := run(context.Background(), nil, func(string) string { return "" }, io.Discard, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "server_url") {
		t.Errorf("missing server_url: %v", err)
	}
	if err := run(context.Background(), []string{"-config", "/nonexistent.json"}, func(string) string { return "" }, io.Discard, io.Discard, nil); err == nil {
		t.Error("missing config file accepted")
	}
	if err := run(context.Background(), []string{"extra"}, func(string) string { return "" }, io.Discard, io.Discard, nil); err == nil {
		t.Error("extra args accepted")
	}
}

func TestPostgresWithoutBuildTag(t *testing.T) {
	cfg := testConfig(t, map[string]string{"MDM_STORE": "postgres", "MDM_POSTGRES_DSN": "postgres://u:p@127.0.0.1:1/mdm"})
	_, err := openStore(context.Background(), cfg)
	if err == nil {
		t.Skip("postgres driver compiled in")
	}
	if !errors.Is(err, errPostgresNotCompiled) && !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("unexpected error: %v", err)
	}
	if errors.Is(err, errPostgresNotCompiled) && !strings.Contains(err.Error(), "-tags postgres") {
		t.Errorf("message lacks build hint: %v", err)
	}
}

// TestRunServesAndShutsDown starts the real server on a free port and stops
// it with context cancellation (graceful shutdown).
func TestRunServesAndShutsDown(t *testing.T) {
	env := map[string]string{
		"MDM_SERVER_URL":  "http://127.0.0.1",
		"MDM_LISTEN_ADDR": "127.0.0.1:0",
		"MDM_DATA_DIR":    t.TempDir(),
		"MDM_LOG_LEVEL":   "debug",
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	errc := make(chan error, 1)
	var logs syncBuffer
	go func() { errc <- run(ctx, nil, func(k string) string { return env[k] }, io.Discard, &logs, ready) }()

	var addr string
	select {
	case addr = <-ready:
	case err := <-errc:
		testutil.SkipIfNotImplemented(t, err)
		t.Fatalf("run: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("server did not start")
	}
	res, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("healthz: %d %q", res.StatusCode, body)
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("run returned %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("server did not shut down")
	}
	if !strings.Contains(logs.String(), "shutting down") {
		t.Errorf("no shutdown log")
	}
}
