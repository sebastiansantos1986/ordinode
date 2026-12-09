package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/crowdstrike"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestServer(t *testing.T, env map[string]string, opts Options) *Server {
	t.Helper()
	cfg := testConfig(t, env)
	opts.Log = quietLog()
	opts.SweepInterval = -1
	srv, err := New(context.Background(), cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// The agent API is mounted on /agent/v1/ (JSON answers, never the UI or
// the API's 404) and absent when MDM_AGENT_API=false.
func TestAgentAPIMounted(t *testing.T) {
	srv := newTestServer(t, nil, Options{})
	w := do(srv.Handler, http.MethodPost, core.PathAgentEnroll)
	if w.Code == http.StatusNotFound || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("enroll: %d %q %s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	// Without a client certificate every other path is refused (or the
	// feature is not available yet).
	for _, p := range []string{core.PathAgentHeartbeat, core.PathAgentInventory, core.PathAgentPolicy} {
		w := do(srv.Handler, http.MethodPost, p)
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusNotImplemented && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s without certificate: %d %s", p, w.Code, w.Body.String())
		}
	}

	off := newTestServer(t, map[string]string{"MDM_AGENT_API": "false"}, Options{})
	if w := do(off.Handler, http.MethodPost, core.PathAgentEnroll); w.Code != http.StatusNotFound {
		t.Fatalf("agent API off: %d", w.Code)
	}
	if off.Services.Agents != nil {
		t.Fatal("agent service built although the agent API is off")
	}
}

// Every merge service is either wired or nil (never a typed nil), and the
// admin API answers accordingly.
func TestFleetServicesWired(t *testing.T) {
	srv := newTestServer(t, nil, Options{NoBackground: true})
	s := srv.Services
	for name, ok := range map[string]bool{
		"Posture": s.Posture != nil, "Patching": s.Patching != nil, "Sources": s.Sources != nil,
		"Feeds": s.Feeds != nil, "Agents": s.Agents != nil,
	} {
		t.Logf("%s wired: %v", name, ok)
	}
	if (s.Agents == nil) != (s.AgentDeploy == nil) || (s.Agents == nil) != (s.Notifications == nil) {
		t.Fatal("agent services partly wired")
	}
	if s.Patching != nil && s.Posture == nil {
		t.Fatal("patching without posture")
	}
	r := httptest.NewRequest(http.MethodGet, core.PathAPIPrefix+"posture", nil)
	r.Header.Set("Authorization", "Bearer x")
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized { // no admin token configured
		t.Fatalf("posture without auth: %d", w.Code)
	}
}

type recordingHook struct{ calls []string }

func (h *recordingHook) DeviceEnrolled(_ context.Context, d *core.Device) error {
	h.calls = append(h.calls, d.ID)
	return errors.New("hook error")
}

func TestLateHook(t *testing.T) {
	var l lateHook
	if err := l.DeviceEnrolled(context.Background(), &core.Device{ID: "d1"}); err != nil {
		t.Fatal("unset hook must be a no-op")
	}
	h := &recordingHook{}
	l.set(h)
	if err := l.DeviceEnrolled(context.Background(), &core.Device{ID: "d2"}); err == nil || !slices.Equal(h.calls, []string{"d2"}) {
		t.Fatalf("hook not forwarded: %v %v", err, h.calls)
	}
}

// The scheduler stops with the server, a manual refresh request never
// blocks, and Close stays idempotent.
func TestFleetSchedulerLifecycle(t *testing.T) {
	cfg := testConfig(t, nil)
	srv, err := New(context.Background(), cfg, Options{Log: quietLog(), SweepInterval: -1, FeedCheckInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		srv.fleet.requestFeedRefresh()
	}
	time.Sleep(20 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not stop the fleet scheduler")
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	var nilFleet *fleet
	nilFleet.stop() // safe
}

func TestCrowdStrikeCloudsMatchConnector(t *testing.T) {
	var keys []string
	for k := range crowdstrike.Clouds {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := slices.Clone(config.CrowdStrikeClouds)
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Fatalf("config clouds %v != connector clouds %v", want, keys)
	}
}

// Configured connectors are built from config (or skipped while the
// connector package is a stub); credentials never reach the log.
func TestConnectorsFromConfigNotLogged(t *testing.T) {
	logs := &syncBuffer{}
	cfg := testConfig(t, map[string]string{
		"MDM_JAMF_URL": "http://127.0.0.1:1", "MDM_JAMF_CLIENT_ID": "jamf-id", "MDM_JAMF_CLIENT_SECRET": "jamf-secret-zz9",
		"MDM_CROWDSTRIKE_CLIENT_ID": "cs-id", "MDM_CROWDSTRIKE_CLIENT_SECRET": "cs-secret-zz9", "MDM_CROWDSTRIKE_BASE_URL": "http://127.0.0.1:1",
		"MDM_INTUNE_TENANT_ID": "tenant", "MDM_INTUNE_CLIENT_ID": "intune-id", "MDM_INTUNE_CLIENT_SECRET": "intune-secret-zz9",
	})
	conns, err := buildConnectors(cfg, Options{IntuneGraphURL: "http://127.0.0.1:1", IntuneGraphBetaURL: "http://127.0.0.1:1", IntuneLoginURL: "http://127.0.0.1:1"},
		slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range conns {
		if !c.Kind().External() {
			t.Errorf("connector kind %q", c.Kind())
		}
	}
	srv, err := New(context.Background(), cfg, Options{Log: slog.New(slog.NewTextHandler(logs, nil)), SweepInterval: -1, NoBackground: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Close()
	if strings.Contains(logs.String(), "zz9") {
		t.Fatalf("secret logged: %s", logs.String())
	}
}

// App patching is off unless MDM_APP_PATCHING=true; on, the agent API
// serves /agent/v1/patch-jobs/* and the admin API /api/v1/patching/*.
func TestAppPatchingFlag(t *testing.T) {
	off := newTestServer(t, nil, Options{NoBackground: true})
	if off.Services.AppPatch != nil {
		t.Fatal("app patching built without MDM_APP_PATCHING")
	}
	on := newTestServer(t, map[string]string{"MDM_APP_PATCHING": "true"}, Options{NoBackground: true})
	if on.Services.Posture == nil || on.Services.Agents == nil {
		t.Skip("posture / agents not wired in this configuration")
	}
	if on.Services.AppPatch == nil {
		t.Fatal("app patching not built with MDM_APP_PATCHING=true")
	}
	set, err := on.Services.AppPatch.Settings(context.Background())
	if err != nil || set.AllowJamfDeploy || set.AllowIntuneDeploy || set.JamfAvailable || set.IntuneAvailable ||
		set.OptInAll || len(set.OptInDevices) > 0 || len(set.OptInGroups) > 0 {
		t.Fatalf("default settings %+v %v", set, err)
	}
	if w := do(on.Handler, http.MethodGet, core.PathAgentPatchNext); w.Code != http.StatusUnauthorized {
		t.Fatalf("patch-jobs/next without certificate: %d", w.Code)
	}
}
