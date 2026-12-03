package jamf

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// fakeDeployJamf keeps groups and deployments by name, like Jamf.
type fakeDeployJamf struct {
	t      *testing.T
	mu     sync.Mutex
	nextID int
	objs   map[string]map[string]map[string]any // kind -> id -> body
	writes []string
	deny   string // path prefix answered with 403
}

func (f *fakeDeployJamf) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/api/oauth/token" {
		fmt.Fprint(w, `{"access_token":"tok","expires_in":1200}`)
		return
	}
	if f.deny != "" && strings.HasPrefix(r.URL.Path, f.deny) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"httpStatus":403,"errors":[]}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/app-installers/titles") {
		if strings.HasSuffix(r.URL.Path, "/titles") {
			if !strings.Contains(r.URL.Query().Get("filter"), "chrome") {
				f.t.Errorf("title filter %q", r.URL.Query().Get("filter"))
			}
			fmt.Fprint(w, `{"totalCount":1,"results":[{"id":"0BF","titleName":"Google Chrome","version":"143.0.1","bundleId":"com.google.Chrome","publisher":"Google"}]}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/0BF") {
			fmt.Fprint(w, `{"id":"0BF","titleName":"Google Chrome","version":"143.0.1"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		return
	}
	kind := ""
	switch {
	case strings.HasPrefix(r.URL.Path, "/api/v3/computer-groups/static-groups"):
		kind = "static"
	case strings.HasPrefix(r.URL.Path, "/api/v3/computer-groups/smart-groups"):
		kind = "smart"
	case strings.HasPrefix(r.URL.Path, "/api/v1/app-installers/deployments"):
		kind = "deploy"
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if f.objs[kind] == nil {
		f.objs[kind] = map[string]map[string]any{}
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	last := parts[len(parts)-1]
	isItem := last != "static-groups" && last != "smart-groups" && last != "deployments"
	var body map[string]any
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
	}
	switch {
	case r.Method == http.MethodGet && !isItem:
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Query().Get("filter"), `name=="`), `"`)
		var res []map[string]any
		for id, o := range f.objs[kind] {
			if o["name"] == name {
				res = append(res, map[string]any{"id": id, "name": name})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"totalCount": len(res), "results": res})
	case r.Method == http.MethodGet:
		o, ok := f.objs[kind][last]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(o)
	case r.Method == http.MethodPost && !isItem:
		for _, o := range f.objs[kind] {
			if o["name"] == body["name"] {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
		}
		f.nextID++
		id := fmt.Sprint(f.nextID)
		body["id"] = id
		f.objs[kind][id] = body
		f.writes = append(f.writes, "POST "+kind)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":%q,"href":"x"}`, id)
	case r.Method == http.MethodPut && isItem:
		if _, ok := f.objs[kind][last]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body["id"] = last
		f.objs[kind][last] = body
		f.writes = append(f.writes, "PUT "+kind)
		fmt.Fprint(w, `{}`)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func newDeployConnector(t *testing.T) (*Connector, *fakeDeployJamf) {
	f := &fakeDeployJamf{t: t, objs: map[string]map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, ClientID: "id", ClientSecret: "s", HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return c, f
}

func TestDeployAppCreatesThenUpdates(t *testing.T) {
	c, f := newDeployConnector(t)
	ctx := context.Background()
	titles, err := c.SearchAppTitles(ctx, "chrome")
	if err != nil || len(titles) != 1 || titles[0].ID != "0BF" || titles[0].Name != "Google Chrome" {
		t.Fatalf("titles %+v %v", titles, err)
	}
	dep, err := c.DeployApp(ctx, core.AppDeployRequest{Name: "Ordinode · Chrome · Pilot", AppTitleID: "0BF", ComputerIDs: []string{"11", "12"}})
	if err != nil {
		t.Fatal(err)
	}
	if dep.State != core.DeploymentDeployed || dep.Computers != 2 || dep.AppTitle != "Google Chrome" || dep.DeploymentID == "" || dep.SmartGroupID == "" || dep.StaticGroupID == "" {
		t.Fatalf("dep %+v", dep)
	}
	st := f.objs["static"][dep.StaticGroupID]
	if st["name"] != "Ordinode · Chrome · Pilot (members)" || fmt.Sprint(st["assignments"]) != "[11 12]" {
		t.Fatalf("static group %+v", st)
	}
	crit := f.objs["smart"][dep.SmartGroupID]["criteria"].([]any)[0].(map[string]any)
	if crit["name"] != "Computer Group" || crit["searchType"] != "member of" || crit["value"] != "Ordinode · Chrome · Pilot (members)" {
		t.Fatalf("smart criteria %+v", crit)
	}
	d := f.objs["deploy"][dep.DeploymentID]
	if d["smartGroupId"] != dep.SmartGroupID || d["appTitleId"] != "0BF" || d["deploymentType"] != "INSTALL_AUTOMATICALLY" || d["enabled"] != true {
		t.Fatalf("deployment %+v", d)
	}
	// Redeploy with new members: same objects are updated, nothing duplicated.
	dep2, err := c.DeployApp(ctx, core.AppDeployRequest{Name: "Ordinode · Chrome · Pilot", AppTitleID: "0BF", ComputerIDs: []string{"11", "13", "14"}, Existing: dep})
	if err != nil {
		t.Fatal(err)
	}
	if dep2.DeploymentID != dep.DeploymentID || len(f.objs["deploy"]) != 1 || len(f.objs["static"]) != 1 || len(f.objs["smart"]) != 1 {
		t.Fatalf("redeploy duplicated objects: %+v", f.objs)
	}
	if fmt.Sprint(f.objs["static"][dep.StaticGroupID]["assignments"]) != "[11 13 14]" {
		t.Fatalf("membership not replaced: %+v", f.objs["static"][dep.StaticGroupID])
	}
	// Lost IDs (e.g. a crash before saving): found again by name.
	if _, err := c.DeployApp(ctx, core.AppDeployRequest{Name: "Ordinode · Chrome · Pilot", AppTitleID: "0BF", ComputerIDs: []string{"11"}}); err != nil || len(f.objs["deploy"]) != 1 {
		t.Fatalf("lookup by name failed: %v %d", err, len(f.objs["deploy"]))
	}
	// Stop disables.
	if err := c.StopAppDeployment(ctx, dep.DeploymentID); err != nil || f.objs["deploy"][dep.DeploymentID]["enabled"] != false {
		t.Fatalf("stop: %v %+v", err, f.objs["deploy"][dep.DeploymentID])
	}
}

func TestDeployAppExplainsMissingPrivilege(t *testing.T) {
	c, f := newDeployConnector(t)
	f.deny = "/api/v3/computer-groups/static-groups"
	_, err := c.DeployApp(context.Background(), core.AppDeployRequest{Name: "Ordinode · x · y", AppTitleID: "0BF", ComputerIDs: []string{"1"}})
	if err == nil || !strings.Contains(err.Error(), "Static Computer Groups") {
		t.Fatalf("err %v", err)
	}
	if len(f.writes) != 0 {
		t.Fatalf("nothing should be written: %v", f.writes)
	}
	if _, err := c.DeployApp(context.Background(), core.AppDeployRequest{Name: "x", AppTitleID: "0BF"}); err == nil {
		t.Fatal("empty computer list must be refused")
	}
}
