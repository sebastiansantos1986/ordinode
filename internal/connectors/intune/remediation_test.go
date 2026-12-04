package intune

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const groupID = "11111111-2222-3333-4444-555555555555"
const remID = "99999999-0000-0000-0000-000000000001"

type remGraph struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []string
	bodies  map[string]map[string]any
	scripts []map[string]any
}

func (g *remGraph) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3600}`)
		return
	}
	g.calls = append(g.calls, r.Method+" "+r.URL.Path)
	var body map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		_ = json.Unmarshal(b, &body)
	}
	g.bodies[r.Method+" "+r.URL.Path] = body
	switch {
	case r.URL.Path == "/v1.0/groups":
		if f := r.URL.Query().Get("$filter"); f != "startswith(displayName,'Pilot''s')" {
			g.t.Errorf("group filter %q", f)
		}
		fmt.Fprintf(w, `{"value":[{"id":%q,"displayName":"Pilot's PCs"}]}`, groupID)
	case r.URL.Path == "/beta/deviceManagement/deviceHealthScripts" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"value": g.scripts})
	case r.URL.Path == "/beta/deviceManagement/deviceHealthScripts" && r.Method == http.MethodPost:
		g.scripts = append(g.scripts, map[string]any{"id": remID, "displayName": body["displayName"]})
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":%q}`, remID)
	case r.URL.Path == "/beta/deviceManagement/deviceHealthScripts/"+remID && r.Method == http.MethodPatch:
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/beta/deviceManagement/deviceHealthScripts/"+remID+"/assign":
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/beta/deviceManagement/deviceHealthScripts/"+remID+"/runSummary":
		fmt.Fprint(w, `{"noIssueDetectedDeviceCount":40,"issueDetectedDeviceCount":2,"issueRemediatedDeviceCount":10,"remediationScriptErrorDeviceCount":1,"lastScriptRunDateTime":"2026-12-04T10:00:00Z"}`)
	default:
		g.t.Errorf("unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestRemediationDeploy(t *testing.T) {
	g := &remGraph{t: t, bodies: map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(g.serve))
	defer srv.Close()
	c, err := New(Config{TenantID: "t", ClientID: "c", ClientSecret: testSecret, GraphURL: srv.URL + "/v1.0", GraphBetaURL: srv.URL + "/beta", LoginURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.http.Sleep = func(ctx context.Context, d time.Duration) error { return ctx.Err() }
	ctx := context.Background()
	gs, err := c.SearchGroups(ctx, "Pilot's")
	if err != nil || len(gs) != 1 || gs[0].ID != groupID {
		t.Fatal(err, gs)
	}
	req := core.WindowsDeployRequest{Name: "Ordinode · 7-Zip · Pilot", WingetID: "7zip.7zip", AppMatch: "7-Zip", TargetVersion: "26.03", GroupID: groupID, GroupName: "Pilot's PCs"}
	dep, err := c.DeployRemediation(ctx, req)
	if err != nil || dep.DeploymentID != remID || dep.Tool != "intune" || dep.AppTitleID != "7zip.7zip" {
		t.Fatal(err, dep)
	}
	post := g.bodies["POST /beta/deviceManagement/deviceHealthScripts"]
	det, _ := base64.StdEncoding.DecodeString(post["detectionScriptContent"].(string))
	rem, _ := base64.StdEncoding.DecodeString(post["remediationScriptContent"].(string))
	if post["runAsAccount"] != "system" || !strings.Contains(string(det), "$match = '7-Zip'") || !strings.Contains(string(det), "$target = '26.03'") ||
		!strings.Contains(string(rem), "$id = '7zip.7zip'") || !strings.Contains(string(rem), "--exact --silent") {
		t.Fatalf("scripts:\n%s\n%s", det, rem)
	}
	as := g.bodies["POST /beta/deviceManagement/deviceHealthScripts/"+remID+"/assign"]["deviceHealthScriptAssignments"].([]any)[0].(map[string]any)
	if as["target"].(map[string]any)["groupId"] != groupID || as["runRemediationScript"] != true {
		t.Fatalf("assignment %+v", as)
	}
	// Redeploy updates the same Remediation.
	req.Existing = dep
	if _, err := c.DeployRemediation(ctx, req); err != nil || g.calls[len(g.calls)-2] != "PATCH /beta/deviceManagement/deviceHealthScripts/"+remID {
		t.Fatalf("redeploy %v %v", err, g.calls)
	}
	st, err := c.RemediationStatus(ctx, remID)
	if err != nil || st["updated"] != int64(10) || st["up to date"] != int64(40) || st["last run"] != "2026-12-04 10:00 UTC" {
		t.Fatalf("status %v %+v", err, st)
	}
	if err := c.StopRemediation(ctx, remID); err != nil || len(g.bodies["POST /beta/deviceManagement/deviceHealthScripts/"+remID+"/assign"]["deviceHealthScriptAssignments"].([]any)) != 0 {
		t.Fatal("stop removes assignments", err)
	}
	bad := req
	bad.WingetID = "x; rm -rf /"
	if _, err := c.DeployRemediation(ctx, bad); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("winget id validated")
	}
	bad = req
	bad.TargetVersion = "1'; evil"
	if _, err := c.DeployRemediation(ctx, bad); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("version validated")
	}
}

func TestScriptQuoting(t *testing.T) {
	d := DetectionScript("Bob's [beta]*", "1.2")
	if !strings.Contains(d, "$match = 'Bob''s `[beta`]`*'") {
		t.Fatal(d)
	}
}
