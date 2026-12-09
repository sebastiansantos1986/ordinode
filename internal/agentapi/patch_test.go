package agentapi

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
)

// fakePatches records which agent asked; only "j1" exists, for agent want.
type fakePatches struct {
	core.AppPatchService
	want    string
	agents  []string
	reports []core.PatchJobReport
}

func (f *fakePatches) NextJob(_ context.Context, a *core.Agent) (*core.AgentPatchJob, error) {
	f.agents = append(f.agents, a.ID)
	if a.ID != f.want {
		return nil, nil
	}
	return &core.AgentPatchJob{ID: "j1", Name: "Google Chrome", Installer: core.AgentPatchInstaller{Type: "pkg"}, TeamID: "EQHXZ8M8AV"}, nil
}

func (f *fakePatches) ReportJob(_ context.Context, a *core.Agent, id string, r core.PatchJobReport) (*core.PatchJob, error) {
	f.agents = append(f.agents, a.ID)
	if a.ID != f.want || id != "j1" {
		return nil, fmt.Errorf("apppatch: no such job: %w", core.ErrNotFound)
	}
	if r.Status == "deferred" {
		return nil, fmt.Errorf("apppatch: no postponement left: install now: %w", core.ErrConflict)
	}
	f.reports = append(f.reports, r)
	return &core.PatchJob{ID: id, Status: r.Status}, nil
}

func TestPatchJobRoutes(t *testing.T) {
	e := newEnv(t)
	fp := &fakePatches{}
	h, err := NewHandler(HandlerConfig{Agents: e.svc, Notifications: e.svc, Patches: fp, CA: e.ca, ClientCerts: identity.Extractor{}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	e.server = srv
	base := srv.URL

	enroll := func(serial string) (string, *http.Client) {
		k := newAgentKey(t)
		var res core.AgentEnrollResult
		tok := e.token(core.CreateAgentTokenRequest{Description: serial, MaxUses: 1})
		if code := do(t, e.client(nil), http.MethodPost, base+core.PathAgentEnroll, enrollReq(tok, k, core.PlatformMacOS, serial), &res); code != http.StatusCreated {
			t.Fatalf("enroll %d", code)
		}
		return res.Agent.ID, e.client(k.tlsCert(res.Certificate))
	}
	a1, c1 := enroll("C02AAA11111")
	_, c2 := enroll("C02BBB22222")
	fp.want = a1

	// No client certificate: 401, the service is never reached.
	if code := do(t, e.client(nil), http.MethodGet, base+core.PathAgentPatchNext, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous next = %d", code)
	}
	if len(fp.agents) != 0 {
		t.Fatal("service called without authentication")
	}
	var job core.AgentPatchJob
	if code := do(t, c1, http.MethodGet, base+core.PathAgentPatchNext, nil, &job); code != http.StatusOK || job.ID != "j1" || job.TeamID != "EQHXZ8M8AV" {
		t.Fatalf("next = %d %+v", code, job)
	}
	if code := do(t, c2, http.MethodGet, base+core.PathAgentPatchNext, nil, nil); code != http.StatusNoContent {
		t.Fatalf("other agent next = %d", code)
	}
	var out map[string]string
	if code := do(t, c1, http.MethodPost, base+"/agent/v1/patch-jobs/j1/report", core.PatchJobReport{Status: "running", Phase: "downloading"}, &out); code != http.StatusOK || out["status"] != "running" {
		t.Fatalf("report = %d %v", code, out)
	}
	if code := do(t, c2, http.MethodPost, base+"/agent/v1/patch-jobs/j1/report", core.PatchJobReport{Status: "succeeded"}, nil); code != http.StatusNotFound {
		t.Fatalf("other agent report = %d", code)
	}
	var e409 struct {
		Error struct{ Message string } `json:"error"`
	}
	if code := do(t, c1, http.MethodPost, base+"/agent/v1/patch-jobs/j1/report", core.PatchJobReport{Status: "deferred"}, &e409); code != http.StatusConflict {
		t.Fatalf("deferral = %d", code)
	}
	for _, p := range []string{"/agent/v1/patch-jobs/j1", "/agent/v1/patch-jobs/j1/run", "/agent/v1/patch-jobs//report", "/agent/v1/patch-jobs/a/b/report"} {
		if code := do(t, c1, http.MethodPost, base+p, core.PatchJobReport{}, nil); code != http.StatusNotFound {
			t.Errorf("%s = %d", p, code)
		}
	}
	if code := do(t, c1, http.MethodPost, base+core.PathAgentPatchNext, nil, nil); code != http.StatusMethodNotAllowed {
		t.Errorf("POST next = %d", code)
	}
	if len(fp.reports) != 1 {
		t.Fatalf("reports %+v", fp.reports)
	}

	// Patching off: 501.
	h2, _ := NewHandler(HandlerConfig{Agents: e.svc, CA: e.ca, ClientCerts: identity.Extractor{}})
	mux2 := http.NewServeMux()
	h2.Register(mux2)
	srv2 := httptest.NewUnstartedServer(mux2)
	srv2.TLS = srv.TLS
	srv2.StartTLS()
	defer srv2.Close()
	tr := c1.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.RootCAs = nil
	tr.TLSClientConfig.InsecureSkipVerify = true // test server only
	if code := do(t, &http.Client{Transport: tr}, http.MethodGet, srv2.URL+core.PathAgentPatchNext, nil, nil); code != http.StatusNotImplemented {
		t.Fatalf("patching off = %d", code)
	}
}

// Patch job reports have their own per-agent bucket (below the general
// limit); next-job polls do not use it.
func TestPatchReportRateLimit(t *testing.T) {
	e := newEnv(t)
	fp := &fakePatches{}
	h, err := NewHandler(HandlerConfig{Agents: e.svc, Notifications: e.svc, Patches: fp, CA: e.ca, ClientCerts: identity.Extractor{}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	e.server = srv
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	tok := e.token(core.CreateAgentTokenRequest{Description: "rl", MaxUses: 1})
	if code := do(t, e.client(nil), http.MethodPost, srv.URL+core.PathAgentEnroll, enrollReq(tok, k, core.PlatformMacOS, "C02RATE0001"), &res); code != http.StatusCreated {
		t.Fatalf("enroll %d", code)
	}
	c := e.client(k.tlsCert(res.Certificate))
	fp.want = res.Agent.ID
	for i := 0; i < PatchReportBurst; i++ {
		if code := do(t, c, http.MethodPost, srv.URL+"/agent/v1/patch-jobs/j1/report", core.PatchJobReport{Status: "running"}, nil); code != http.StatusOK {
			t.Fatalf("report %d = %d", i, code)
		}
	}
	if code := do(t, c, http.MethodPost, srv.URL+"/agent/v1/patch-jobs/j1/report", core.PatchJobReport{Status: "running"}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("report over the burst = %d", code)
	}
	if code := do(t, c, http.MethodGet, srv.URL+core.PathAgentPatchNext, nil, nil); code != http.StatusOK {
		t.Fatalf("next while reports are limited = %d", code)
	}
	now = now.Add(time.Minute / PatchReportPerMinute)
	if code := do(t, c, http.MethodPost, srv.URL+"/agent/v1/patch-jobs/j1/report", core.PatchJobReport{Status: "running"}, nil); code != http.StatusOK {
		t.Fatalf("report after refill = %d", code)
	}
}
