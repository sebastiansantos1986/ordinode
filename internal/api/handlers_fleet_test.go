package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sebastiansantos1986/ordinode/internal/compliance"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture"
)

type fleetFakes struct {
	posture  *fakePosture
	sources  *fakeSources
	feeds    *fakeFeeds
	patching *fakePatching
	agents   *fakeAgents
}

// withFleet plugs fakes of every merge service into the harness.
func withFleet(h *harness) *fleetFakes {
	f := &fleetFakes{&fakePosture{}, &fakeSources{}, &fakeFeeds{}, &fakePatching{}, &fakeAgents{}}
	s := h.api.cfg.Services
	s.Posture, s.Sources, s.Feeds, s.Patching = f.posture, f.sources, f.feeds, f.patching
	s.Agents, s.Notifications, s.AgentDeploy = f.agents, f.agents, f.agents
	f.agents.agents = []core.Agent{{ID: "ax", DeviceID: "x1", Status: core.AgentStatusActive}}
	h.dev.get = func(_ context.Context, id string) (*core.Device, error) {
		if id == "missing" {
			return nil, fmt.Errorf("device: %w", core.ErrNotFound)
		}
		return &core.Device{ID: id}, nil
	}
	s.PlanDeploy = fakePlanDeploy{}
	s.Popups = fakePopups{}
	s.AppPatch = fakeAppPatch{}
	if c, err := compliance.New(compliance.Config{Deployer: fakeComplianceDeployer{}, Intune: fakeIntuneBaselines{}, IntuneWrite: true}); err == nil {
		s.Compliance = c
	}
	h.api.cfg.AgentInstall = func() AgentInstallInfo {
		return AgentInstallInfo{ServerURL: "https://x", MacOSURL: "https://x/agent/download/macos.sh", MacOSSHA256: "abc123"}
	}
	h.api.cfg.AgentLinks = &fakeLinks{links: []PendingAgentLink{{AgentID: "x1", DeviceID: "ph", CandidateDeviceID: "cand"}}}
	// One app, so posture/app-risk/{id}/devices has an ID to serve.
	f.posture.snap = &core.PostureSnapshot{Devices: []core.FleetDevice{{ID: "x1", Hostname: "PC-0001", Platform: "windows",
		AppsSource: core.SourceAgent, Apps: []core.SourceApp{{Name: "Example App", Version: "1.0"}}}}}
	return f
}

// routeURL instantiates a FleetRoute pattern.
func routeURL(r FleetRoute) string {
	id := "x1"
	if strings.HasSuffix(r.Pattern, "/{id}/devices") && strings.HasPrefix(r.Pattern, "posture/app") {
		id = url.PathEscape(posture.AppRiskID("windows", "Example App"))
	}
	p := strings.NewReplacer("{id}", id, "{source}", "jamf", "{ring}", "1").Replace(r.Pattern)
	url := core.PathAPIPrefix + p
	switch r.Pattern {
	case "reports/evidence":
		url += "?kind=posture"
	case "posture/query.csv":
		url += "?q=e/%20Device"
	case "posture/app-paths.csv":
		url += "?app=zoom"
	case "posture/vulnerabilities/diagnose":
		url += "?device=x1&product=chrome"
	}
	return url
}

// routeBody is a minimal valid body for a write route.
func routeBody(r FleetRoute) any {
	switch r.Method {
	case "POST", "PUT":
	default:
		return nil
	}
	switch r.Pattern {
	case "posture/software-rules", "posture/tracked-patches":
		return `{"items":[]}`
	case "agents/{id}/link":
		return `{"device_id":"d1"}`
	case "compliance/windows/baselines":
		return `{"template_id":"66df8dce-0166-4b82-92f7-1f74e3ca17a3_4"}`
	case "patching/jobs", "patching/jobs/preview":
		return `{"app_id":"google-chrome","device_ids":"all_vulnerable","mode":"now"}`
	case "patching/settings":
		return `{"allow_jamf_deploy":false}`
	case "compliance/jamf/setup":
		return `{"baseline":"cis_lvl1","macos":"26","group_id":"7","check":true}`
	}
	return "{}"
}

// Every route of the contract is routed, answers 501 while its service is
// nil, and reaches the service once it is set.
func TestFleetRoutesServed(t *testing.T) {
	h := newHarness(t)
	for _, r := range FleetRoutes {
		w := h.do(r.Method, routeURL(r), routeBody(r))
		if w.Code != http.StatusNotImplemented {
			t.Errorf("%s %s with nil service: %d %s", r.Method, r.Pattern, w.Code, w.Body.String())
		}
	}
	withFleet(h)
	for _, r := range FleetRoutes {
		w := h.do(r.Method, routeURL(r), routeBody(r))
		if w.Code == http.StatusNotFound && strings.Contains(w.Body.String(), "no such endpoint") ||
			w.Code == http.StatusMethodNotAllowed || w.Code == http.StatusNotImplemented || w.Code >= 500 {
			t.Errorf("%s %s: %d %s", r.Method, r.Pattern, w.Code, w.Body.String())
		}
		if w.Code/100 != 2 {
			t.Errorf("%s %s: status %d %s", r.Method, r.Pattern, w.Code, w.Body.String())
		}
	}
}

// Viewers may read everything and change nothing; admins may write.
func TestFleetRoutesRoles(t *testing.T) {
	h := newHarness(t)
	withFleet(h)
	h.mkUser("admin1", core.RoleAdmin)
	h.mkUser("viewer1", core.RoleViewer)
	vt := h.login("viewer1", userPassword)
	at := h.login("admin1", userPassword)
	for _, r := range FleetRoutes {
		w := h.do(r.Method, routeURL(r), routeBody(r), noAuth(), browser(vt))
		if r.Method == "GET" && !r.AdminOnly {
			if w.Code/100 != 2 {
				t.Errorf("viewer %s %s: %d %s", r.Method, r.Pattern, w.Code, w.Body.String())
			}
			continue
		}
		if w.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s: %d (want 403)", r.Method, r.Pattern, w.Code)
		}
		if w := h.do(r.Method, routeURL(r), routeBody(r), noAuth(), browser(at)); w.Code/100 != 2 {
			t.Errorf("admin %s %s: %d %s", r.Method, r.Pattern, w.Code, w.Body.String())
		}
	}
	// No authentication at all.
	for _, r := range FleetRoutes {
		if w := h.do(r.Method, routeURL(r), routeBody(r), noAuth()); w.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s: %d", r.Method, r.Pattern, w.Code)
		}
	}
}

func TestFleetErrorMapping(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{core.ErrNotFound, 404, "not_found"},
		{core.ErrConflict, 409, "conflict"},
		{core.ErrInvalid, 400, "bad_request"},
		{core.ErrNotImplemented, 501, "not_implemented"},
		{errors.New("db exploded with a secret"), 500, "internal"},
	} {
		f.patching.err = fmt.Errorf("wrapped: %w", tc.err)
		e := wantError(t, h.do("POST", "/api/v1/catalog", `{"platform":"macos","name":"x"}`), tc.status, tc.code)
		if tc.status == 500 && strings.Contains(e.Error.Message, "secret") {
			t.Fatal("internal error leaked")
		}
		f.agents.err = fmt.Errorf("wrapped: %w", tc.err)
		wantError(t, h.do("POST", "/api/v1/devices/d1/actions/install-agent", nil), tc.status, tc.code)
	}
	// Strict bodies.
	f.patching.err = nil
	wantError(t, h.do("POST", "/api/v1/catalog", `{"bogus":1}`), 400, "bad_request")
	wantError(t, h.do("POST", "/api/v1/catalog", "{}", withCT("text/plain")), 415, "unsupported_media_type")
}

// queryErr mimics posture/query.Error (the API reads Position by reflection).
type queryErr struct {
	Msg      string
	Position int
}

func (e *queryErr) Error() string { return e.Msg }
func (e *queryErr) Unwrap() error { return core.ErrInvalid }

func TestFleetQueryErrorPosition(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	f.posture.queryErr = fmt.Errorf("query: %w", &queryErr{Msg: "Expected an operator", Position: 4})
	w := h.do("GET", "/api/v1/posture/query?q=e%2F+Devic&group_by=Platform&limit=5", nil)
	wantError(t, w, 400, "bad_request")
	var body struct {
		Error struct {
			Position *int `json:"position"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error.Position == nil || *body.Error.Position != 4 {
		t.Fatalf("position missing: %s", w.Body.String())
	}
	if !f.posture.has("Query(e/ Devic|Platform|5)") {
		t.Fatalf("query args: %v", f.posture.calls)
	}
	// Errors without a position have none.
	f.posture.queryErr = fmt.Errorf("bad: %w", core.ErrInvalid)
	w = h.do("GET", "/api/v1/posture/query?q=x", nil)
	if strings.Contains(w.Body.String(), "position") {
		t.Fatalf("unexpected position: %s", w.Body.String())
	}
	wantError(t, h.do("GET", "/api/v1/posture/query?limit=-1", nil), 400, "bad_request")
}

func TestPostureSyncAndSourceSync(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	wantStatus(t, h.do("POST", "/api/v1/posture/sync", `{"full":true}`), 200)
	if !f.sources.has("Sync(,true,true)") || !f.posture.has("Snapshot(true)") {
		t.Fatalf("calls: %v %v", f.sources.calls, f.posture.calls)
	}
	w := h.do("POST", "/api/v1/sources/sync", `{"source":"jamf","full":false,"wait":true}`)
	wantStatus(t, w, 202)
	if !f.sources.has("Sync(jamf,false,false)") {
		t.Fatalf("wait not forced false: %v", f.sources.calls)
	}
	wantError(t, h.do("POST", "/api/v1/sources/sync", `{"source":"mdm"}`), 400, "bad_request")
	wantError(t, h.do("GET", "/api/v1/sources/nope", nil), 404, "not_found")

	refreshed := make(chan struct{}, 1)
	h.api.cfg.RefreshFeeds = func() { refreshed <- struct{}{} }
	wantStatus(t, h.do("POST", "/api/v1/feeds/refresh", nil), 202)
	select {
	case <-refreshed:
	default:
		t.Fatal("feed refresh not requested from the scheduler")
	}
	acts := strings.Join(h.audit.actions(), ",")
	if !strings.Contains(acts, "source.sync_requested") || !strings.Contains(acts, "feeds.refresh_requested") {
		t.Fatalf("audit: %s", acts)
	}
	var sources sourcesResponse
	w = h.do("GET", "/api/v1/sources", nil)
	wantStatus(t, w, 200)
	sources = decode[sourcesResponse](t, w)
	if len(sources.Items) != 1 || len(sources.Feeds) != 1 {
		t.Fatalf("sources: %+v", sources)
	}
	// Posture sync without connectors only recomputes.
	h.api.cfg.Services.Sources = nil
	wantStatus(t, h.do("POST", "/api/v1/posture/sync", nil), 200)
}

func TestFleetCSVExports(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	w := h.do("GET", "/api/v1/posture/export.csv", nil)
	wantStatus(t, w, 200)
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("content type %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="posture-`) {
		t.Fatalf("disposition %q", cd)
	}
	w = h.do("GET", "/api/v1/reports/evidence?kind=update_plan&plan_id=plan_1&format=csv", nil)
	wantStatus(t, w, 200)
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "evidence-update-plan-plan_1-") || !strings.Contains(w.Body.String(), "Section") {
		t.Fatalf("evidence csv: %q %s", cd, w.Body.String())
	}
	w = h.do("GET", "/api/v1/reports/evidence", nil)
	wantStatus(t, w, 200)
	if !f.patching.has("Evidence(posture,)") {
		t.Fatalf("calls %v", f.patching.calls)
	}
	wantError(t, h.do("GET", "/api/v1/reports/evidence?kind=update_plan", nil), 400, "bad_request")
	wantError(t, h.do("GET", "/api/v1/reports/evidence?kind=weird", nil), 400, "bad_request")
	wantError(t, h.do("GET", "/api/v1/reports/evidence?format=pdf", nil), 400, "bad_request")
	// A failing CSV still answers with a JSON error.
	f.patching.err = fmt.Errorf("plan: %w", core.ErrNotFound)
	wantError(t, h.do("GET", "/api/v1/update-plans/nope/devices.csv", nil), 404, "not_found")
}

func TestAgentTokenCreatedCommands(t *testing.T) {
	h := newHarness(t)
	withFleet(h)
	var logs bytes.Buffer
	h.api.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	w := h.do("POST", "/api/v1/agent-tokens", `{"description":"lab","platform":"windows"}`)
	wantStatus(t, w, 201)
	// The commands embed the secret: never cached, logged or audited.
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("agent token response without Cache-Control: no-store")
	}
	if strings.Contains(logs.String(), "s3cr") {
		t.Fatalf("secret logged: %s", logs.String())
	}
	h.audit.mu.Lock()
	events := append([]core.AuditEvent(nil), h.audit.recorded...)
	h.audit.mu.Unlock()
	for _, ev := range events {
		if b, _ := json.Marshal(ev); strings.Contains(string(b), "s3cr") {
			t.Fatalf("secret audited: %s", b)
		}
	}
	got := decode[AgentTokenCreated](t, w)
	if got.Secret != "s3cr'et" || got.Token.ID != "atok1" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(got.WindowsCommand, "-ServerUrl '"+serverURL+"'") || !strings.Contains(got.WindowsCommand, "-EnrollmentToken 's3cr''et'") {
		t.Fatalf("windows command %q", got.WindowsCommand)
	}
	// Mac: download the script agent, check its SHA-256, install as root;
	// the token is typed at its hidden prompt, never on the command line
	// (shell history, ps).
	if !strings.Contains(got.MacOSCommand, "echo 'abc123  /tmp/ordinode-agent.sh' | shasum -a 256 -c - && sudo zsh /tmp/ordinode-agent.sh install --server '"+serverURL+"'") ||
		strings.Contains(got.MacOSCommand, "s3cr") || strings.Contains(got.MacOSCommand, "-fsSLk") {
		t.Fatalf("mac command %q", got.MacOSCommand)
	}
	wantError(t, h.do("POST", "/api/v1/agent-tokens", `{"platform":"linux"}`), 400, "bad_request")
}

func TestCommandBodyRejectsAgentInstall(t *testing.T) {
	h := newHarness(t)
	h.cmd.enqueue = func(context.Context, string, core.CommandRequest) (*core.Command, error) {
		t.Fatal("enqueue reached")
		return nil, nil
	}
	for _, body := range []string{
		`{"type":"InstallAgent"}`,
		`{"type":"InstallAgentConfig"}`,
		`{"type":"DeviceInformation","agent_install":{"server_url":"https://x","enrollment_secret":"s"}}`,
	} {
		wantError(t, h.do("POST", "/api/v1/devices/d1/commands", body), 400, "bad_request")
	}
}

func TestDeviceAgentAndInstall(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	wantError(t, h.do("GET", "/api/v1/devices/d1/agent", nil), 404, "not_found")
	wantError(t, h.do("GET", "/api/v1/devices/missing/agent", nil), 404, "not_found")
	f.agents.agents = []core.Agent{
		{ID: "old", DeviceID: "d1", Status: core.AgentStatusRevoked},
		{ID: "cur", DeviceID: "d1", Status: core.AgentStatusActive},
	}
	w := h.do("GET", "/api/v1/devices/d1/agent", nil)
	wantStatus(t, w, 200)
	if a := decode[core.Agent](t, w); a.ID != "cur" {
		t.Fatalf("agent %+v", a)
	}
	w = h.do("POST", "/api/v1/devices/d1/actions/install-agent", nil)
	wantStatus(t, w, 201)
	if l := decode[ListResponse[core.Command]](t, w); len(l.Items) != 1 || !f.agents.has("Deploy(d1)") {
		t.Fatalf("%+v", l)
	}
	// The generic action route still answers for unknown actions.
	wantError(t, h.do("POST", "/api/v1/devices/d1/actions/fly", nil), 404, "not_found")
	wantStatus(t, h.do("POST", "/api/v1/agents/a1/revoke", nil), 204)
	wantError(t, h.do("GET", "/api/v1/agents?status=zombie", nil), 400, "bad_request")
}

func TestFleetListsPaginate(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	f.patching.findings = []core.Finding{{}, {}}
	w := h.do("GET", "/api/v1/findings?limit=2&offset=4&platform=macos&status=outdated", nil)
	wantStatus(t, w, 200)
	l := decode[ListResponse[core.Finding]](t, w)
	if l.NextOffset == nil || *l.NextOffset != 6 || !f.patching.has("Findings(macos,outdated,2,4)") {
		t.Fatalf("%+v %v", l, f.patching.calls)
	}
	wantError(t, h.do("GET", "/api/v1/findings?status=weird", nil), 400, "bad_request")
	wantStatus(t, h.do("GET", "/api/v1/findings?status=all", nil), 200) // every status (the UI's "All statuses")
	if !f.patching.has(fmt.Sprintf("Findings(,all,%d,0)", core.DefaultPageLimit)) {
		t.Fatalf("status=all not passed through: %v", f.patching.calls)
	}
	wantError(t, h.do("GET", "/api/v1/findings?severity=extreme", nil), 400, "bad_request")
	w = h.do("GET", "/api/v1/notifications?status=queued,delivered", nil)
	wantStatus(t, w, 200)
	if !f.agents.has("ListNotifications([queued delivered])") {
		t.Fatalf("%v", f.agents.calls)
	}
	wantError(t, h.do("GET", "/api/v1/notifications?status=lost", nil), 400, "bad_request")
}

func TestFleetPutReplacesExisting(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	w := h.do("POST", "/api/v1/posture/dashboards", `{"id":"sneaky","name":"D","widgets":[]}`)
	wantStatus(t, w, 201)
	if !f.posture.has("SaveDashboard()") {
		t.Fatalf("id not ignored on create: %v", f.posture.calls)
	}
	wantStatus(t, h.do("PUT", "/api/v1/posture/dashboards/x1", `{"name":"D","widgets":[]}`), 200)
	wantError(t, h.do("PUT", "/api/v1/posture/dashboards/other", `{"name":"D","widgets":[]}`), 404, "not_found")
	wantError(t, h.do("PUT", "/api/v1/posture/dashboards/x1", `{"id":"x2","name":"D","widgets":[]}`), 400, "bad_request")
	wantStatus(t, h.do("PUT", "/api/v1/update-plans/p1", `{"name":"P"}`), 200)
	if !f.patching.has("SaveUpdatePlan(p1)") {
		t.Fatalf("%v", f.patching.calls)
	}
	wantStatus(t, h.do("GET", "/api/v1/update-plans/p1?members=1", nil), 200)
	if !f.patching.has("UpdatePlan(p1,true)") {
		t.Fatalf("%v", f.patching.calls)
	}
}

func TestOpenAPIDescribesFleetRoutes(t *testing.T) {
	var doc openAPIDoc
	if err := json.Unmarshal(OpenAPISpec(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range FleetRoutes {
		ops, ok := doc.Paths["/"+r.Pattern]
		if !ok {
			t.Errorf("openapi: path /%s missing", r.Pattern)
			continue
		}
		if _, ok := ops[strings.ToLower(r.Method)]; !ok {
			t.Errorf("openapi: %s /%s missing", r.Method, r.Pattern)
		}
	}
}

func TestErrorPosition(t *testing.T) {
	if p := errorPosition(errors.Join(errors.New("a"), fmt.Errorf("b: %w", &queryErr{Position: 7}))); p != 7 {
		t.Fatalf("joined: %d", p)
	}
	if p := errorPosition(core.ErrInvalid); p != -1 {
		t.Fatalf("plain: %d", p)
	}
	var nilErr *queryErr
	if p := errorPosition(fmt.Errorf("x: %w", error(nilErr))); p != -1 {
		t.Fatalf("nil pointer: %d", p)
	}
}

func TestLinkAgentRoute(t *testing.T) {
	h := newHarness(t)
	wantError(t, h.do("POST", "/api/v1/agents/a1/link", `{"device_id":"d1"}`), 501, "not_implemented")
	var got []string
	h.dev.link = func(_ context.Context, agentID, deviceID string) (*core.Agent, error) {
		got = append(got, agentID+">"+deviceID)
		if deviceID == "other-platform" {
			return nil, fmt.Errorf("x: %w", core.ErrInvalid)
		}
		return &core.Agent{ID: agentID, DeviceID: deviceID}, nil
	}
	w := h.do("POST", "/api/v1/agents/a1/link", `{"device_id":"d1"}`)
	wantStatus(t, w, 200)
	if a := decode[core.Agent](t, w); a.DeviceID != "d1" || len(got) != 1 {
		t.Fatalf("%+v %v", a, got)
	}
	wantError(t, h.do("POST", "/api/v1/agents/a1/link", `{}`), 400, "bad_request")
	wantError(t, h.do("POST", "/api/v1/agents/a1/link", `{"device_id":"other-platform"}`), 400, "bad_request")
	wantError(t, h.do("GET", "/api/v1/agents/a1/link", nil), 405, "method_not_allowed")
	h.mkUser("viewer1", core.RoleViewer)
	vt := h.login("viewer1", userPassword)
	wantError(t, h.do("POST", "/api/v1/agents/a1/link", `{"device_id":"d1"}`, noAuth(), browser(vt)), 403, "forbidden")
}

type fakeLinks struct {
	links    []PendingAgentLink
	approved []string
	rejected []string
}

func (f *fakeLinks) PendingLinks(context.Context) ([]PendingAgentLink, error) { return f.links, nil }
func (f *fakeLinks) ApproveLink(_ context.Context, agentID, deviceID string) (*core.Agent, error) {
	f.approved = append(f.approved, agentID+">"+deviceID)
	return &core.Agent{ID: agentID, DeviceID: "cand"}, nil
}
func (f *fakeLinks) RejectLink(_ context.Context, agentID string) error {
	for _, l := range f.links {
		if l.AgentID == agentID {
			f.rejected = append(f.rejected, agentID)
			return nil
		}
	}
	return fmt.Errorf("no pending link: %w", core.ErrNotFound)
}

func TestPendingAgentLinks(t *testing.T) {
	h := newHarness(t)
	wantError(t, h.do("GET", "/api/v1/agents/pending-links", nil), 501, "not_implemented")
	wantError(t, h.do("DELETE", "/api/v1/agents/a1/pending-link", nil), 501, "not_implemented")
	fl := &fakeLinks{links: []PendingAgentLink{{AgentID: "a1", DeviceID: "ph", CandidateDeviceID: "cand"}}}
	h.api.cfg.AgentLinks = fl
	h.dev.link = func(context.Context, string, string) (*core.Agent, error) {
		t.Fatal("core linker used for a pending link")
		return nil, nil
	}
	w := h.do("GET", "/api/v1/agents/pending-links", nil)
	wantStatus(t, w, 200)
	if l := decode[ListResponse[PendingAgentLink]](t, w); len(l.Items) != 1 || l.Items[0].CandidateDeviceID != "cand" {
		t.Fatalf("%+v", l)
	}
	// Approval without device_id = the candidate.
	wantStatus(t, h.do("POST", "/api/v1/agents/a1/link", nil), 200)
	if len(fl.approved) != 1 || fl.approved[0] != "a1>" {
		t.Fatalf("%v", fl.approved)
	}
	wantStatus(t, h.do("DELETE", "/api/v1/agents/a1/pending-link", nil), 204)
	wantError(t, h.do("DELETE", "/api/v1/agents/zz/pending-link", nil), 404, "not_found")
	// Viewers: no access at all.
	h.mkUser("viewer1", core.RoleViewer)
	vt := h.login("viewer1", userPassword)
	wantError(t, h.do("GET", "/api/v1/agents/pending-links", nil, noAuth(), browser(vt)), 403, "forbidden")
	wantError(t, h.do("DELETE", "/api/v1/agents/a1/pending-link", nil, noAuth(), browser(vt)), 403, "forbidden")
}

// Review F2-1: over-long posture queries are rejected with 400 before they
// reach the service (the parser was quadratic in whitespace).
func TestPostureQueryLengthLimit(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	long := url.QueryEscape("e/ Device f/ Name = a" + strings.Repeat(" ", 4000))
	wantError(t, h.do("GET", "/api/v1/posture/query?q="+long, nil), 400, "bad_request")
	wantError(t, h.do("GET", "/api/v1/posture/query/parse?q="+long, nil), 400, "bad_request")
	if len(f.posture.calls) != 0 {
		t.Fatalf("service called: %v", f.posture.calls)
	}
	ok := url.QueryEscape("e/ Device f/ Name = " + strings.Repeat("é", 3980))
	wantStatus(t, h.do("GET", "/api/v1/posture/query/parse?q="+ok, nil), 200)
}

// The Home and Posture pages load the summary and page the devices instead
// of the whole overview.
func TestPostureSummaryAndDevices(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	w := h.do("GET", "/api/v1/posture/summary", nil)
	wantStatus(t, w, 200)
	sum := decode[core.PostureSummaryView](t, w)
	if len(sum.TopRisks) != 1 || sum.TopRisks[0].ID != "disk_unencrypted" || !f.posture.has("Summary") || f.posture.has("Overview") {
		t.Fatalf("%+v %v", sum, f.posture.calls)
	}
	if strings.Contains(w.Body.String(), `"devices":[`) {
		t.Fatalf("summary must not carry the device list: %s", w.Body.String())
	}

	w = h.do("GET", "/api/v1/posture/devices?q=okta&platform=macos&risk=high&source=no-agent&issue=disk_unencrypted&app=Zoom&app_platform=macos&limit=100&offset=200", nil)
	wantStatus(t, w, 200)
	page := decode[core.FleetDevicePage](t, w)
	if len(page.Items) != 1 || page.NextOffset == nil || *page.NextOffset != 201 || page.Count != 5 || page.Total != 9 ||
		!f.posture.has("Devices(okta,macos,high,no-agent,disk_unencrypted,Zoom,macos,100,200)") {
		t.Fatalf("%+v %v", page, f.posture.calls)
	}
	// Defaults and page bounds come from parsePage.
	wantStatus(t, h.do("GET", "/api/v1/posture/devices?limit=9999", nil), 200)
	if !f.posture.has(fmt.Sprintf("Devices(,,,,,,,%d,0)", core.MaxPageLimit)) {
		t.Fatalf("%v", f.posture.calls)
	}
	wantError(t, h.do("GET", "/api/v1/posture/devices?offset=-1", nil), 400, "bad_request")
	f.posture.err = fmt.Errorf("%w: risk must be ...", core.ErrInvalid)
	wantError(t, h.do("GET", "/api/v1/posture/devices?risk=extreme", nil), 400, "bad_request")
	wantError(t, h.do("GET", "/api/v1/posture/summary", nil), 400, "bad_request")
}

// Issue #15: the diagnostic passes its parameters through and validates limit.
func TestPostureVulnDiagnoseRoute(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	w := h.do("GET", "/api/v1/posture/vulnerabilities/diagnose?device=PC-0042&product=Windows%20build%2026200&bucket=ordinode_only&cve=CVE-2026-1&limit=50", nil)
	wantStatus(t, w, 200)
	if !f.posture.has("Diagnose(PC-0042|Windows build 26200|ordinode_only|CVE-2026-1|50)") {
		t.Fatalf("calls %v", f.posture.calls)
	}
	wantError(t, h.do("GET", "/api/v1/posture/vulnerabilities/diagnose?device=x&limit=-1", nil), 400, "bad_request")
	wantStatus(t, h.do("POST", "/api/v1/posture/vulnerabilities/diagnose?device=x", nil), 405)
}

// macOS updates (issue #27): read-only list, CSV and Jamf serials.
func TestPostureOSUpdates(t *testing.T) {
	h := newHarness(t)
	f := withFleet(h)
	h.api.cfg.JamfURL = "https://acme.jamfcloud.com"
	f.posture.snap = &core.PostureSnapshot{Devices: []core.FleetDevice{
		{ID: "m1", Hostname: "ACME-MB-0142", SerialNumber: "C02AAA", Platform: "macos", OS: core.SourceOS{Version: "26.1"},
			Sources:     map[core.SourceKind]core.SourcePresence{core.SourceJamf: {ID: "17"}},
			MacOSUpdate: &core.MacOSUpdate{Status: core.MacSecurityUpdate, Current: "26.1", Target: "26.2", CVEsClosed: 12, ExploitedClosed: 2, Hardware: "supported"}},
		{ID: "m2", Hostname: "ACME-MB-0155", SerialNumber: "C02BBB", Platform: "macos", OS: core.SourceOS{Version: "26.2"},
			Sources:     map[core.SourceKind]core.SourcePresence{core.SourceAgent: {ID: "a2"}},
			MacOSUpdate: &core.MacOSUpdate{Status: core.MacUpToDate, Current: "26.2", Hardware: "unknown"}},
		{ID: "w1", Hostname: "ACME-LT-0168", Platform: "windows"},
	}}
	w := h.do("GET", "/api/v1/posture/os-updates?platform=macos&status=needs_update", nil)
	wantStatus(t, w, 200)
	var res struct {
		All       struct{ Total, SecurityUpdate, UpToDate int } `json:"all"`
		Total     int                                           `json:"total"`
		JamfLinks bool                                          `json:"jamf_links"`
		Rows      []map[string]any                              `json:"rows"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.All.Total != 2 || res.Total != 1 || !res.JamfLinks || len(res.Rows) != 1 || res.Rows[0]["jamf_url"] != "https://acme.jamfcloud.com/computers.html?id=17&o=r" ||
		res.Rows[0]["target"] != "26.2" || res.Rows[0]["cves_closed"] != float64(12) {
		t.Fatalf("%s", w.Body.String())
	}
	w = h.do("GET", "/api/v1/posture/os-updates.csv?exploited=true", nil)
	wantStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), "ACME-MB-0142,C02AAA") || strings.Contains(w.Body.String(), "ACME-MB-0155") ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "ordinode-macos-updates-") {
		t.Fatalf("csv %q", w.Body.String())
	}
	w = h.do("GET", "/api/v1/posture/os-updates.csv?status=needs_update&format=jamf_serials", nil)
	wantStatus(t, w, 200)
	if w.Body.String() != "Serial Number\nC02AAA\n" || !strings.Contains(w.Header().Get("Content-Disposition"), "ordinode-jamf-serials-") {
		t.Fatalf("serials %q", w.Body.String())
	}
	for _, bad := range []string{"platform=windows", "status=weird", "source=sccm", "exploited=maybe", "min_cves=-1", "min_cves=x", "major=0", "major=abc"} {
		wantError(t, h.do("GET", "/api/v1/posture/os-updates?"+bad, nil), 400, "bad_request")
	}
	wantError(t, h.do("GET", "/api/v1/posture/os-updates.csv?format=xlsx", nil), 400, "bad_request")
}

// App patching changes computers: admin users and the bootstrap token only,
// never an API token (Shield).
func TestAppPatchAdminRoutesRefuseAPITokens(t *testing.T) {
	h := newHarness(t)
	withFleet(h)
	tok := withAuth("Bearer " + apiSecret)
	n := 0
	for _, r := range FleetRoutes {
		if !strings.HasPrefix(r.Pattern, "patching/") || !r.AdminOnly {
			continue
		}
		n++
		if w := h.do(r.Method, routeURL(r), routeBody(r), tok); w.Code != http.StatusForbidden {
			t.Errorf("API token %s %s: %d (want 403)", r.Method, r.Pattern, w.Code)
		}
		if w := h.do(r.Method, routeURL(r), routeBody(r)); w.Code/100 != 2 {
			t.Errorf("bootstrap %s %s: %d %s", r.Method, r.Pattern, w.Code, w.Body.String())
		}
	}
	if n < 5 {
		t.Fatalf("only %d admin app patching routes", n)
	}
}
