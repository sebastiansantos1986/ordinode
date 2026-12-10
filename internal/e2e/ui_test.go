package e2e

import (
	"github.com/sebastiansantos1986/ordinode/internal/api"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/web"
)

// uiCall is one API call site found in app.js.
type uiCall struct {
	Method string
	Path   string // with {param} placeholders for dynamic segments
}

var (
	// api('METHOD', <path expr>  |  get(<path expr>
	reCall = regexp.MustCompile(`(?:\bapi\(\s*'([A-Z]+)'\s*,\s*|\b(?:get|download)\(\s*)('[^']*'(?:\s*\+\s*(?:enc\([^()]*\)|[A-Za-z_][\w.]*|'[^']*'))*)`)
	rePart = regexp.MustCompile(`'[^']*'|enc\([^()]*\)|[A-Za-z_][\w.]*`)
)

// uiAPICalls extracts every API call from app.js. Dynamic parts become
// {param}.
func uiAPICalls(t *testing.T, js string) []uiCall {
	seen := map[uiCall]bool{}
	var out []uiCall
	for _, m := range reCall.FindAllStringSubmatch(js, -1) {
		method := m[1]
		if method == "" {
			method = "GET"
		}
		var b strings.Builder
		for _, p := range rePart.FindAllString(m[2], -1) {
			if strings.HasPrefix(p, "'") {
				b.WriteString(strings.Trim(p, "'"))
			} else if cur := b.String(); cur == "" || strings.HasSuffix(cur, "/") {
				b.WriteString("{param}")
			} else {
				// A dynamic part glued to a literal that does not end in "/"
				// is a query string ('/reports/evidence' + qsOf(...)).
				break
			}
		}
		c := uiCall{Method: method, Path: b.String()}
		if !strings.HasPrefix(c.Path, "/") {
			continue // get('name') of URL/hash parameters, not an API call
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func TestUI(t *testing.T) {
	e := newEnv(t)

	// Static assets.
	st, hdr, body := e.do(e.client, "GET", e.baseURL+"/ui/", "", nil, nil)
	if st != 200 || !strings.Contains(strings.ToLower(string(body)), "<!doctype html>") {
		t.Fatalf("/ui/: %d", st)
	}
	if !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("CSP %q", hdr.Get("Content-Security-Policy"))
	}
	for _, asset := range []struct{ path, ctype string }{
		{"app.js", "javascript"}, {"style.css", "text/css"}, {"favicon.svg", "image/svg+xml"},
	} {
		if !strings.Contains(string(body), asset.path) {
			t.Errorf("index.html does not reference %s", asset.path)
		}
		st, hdr, _ := e.do(e.client, "GET", e.baseURL+"/ui/"+asset.path, "", nil, nil)
		if st != 200 || !strings.Contains(hdr.Get("Content-Type"), asset.ctype) {
			t.Errorf("/ui/%s: %d %q", asset.path, st, hdr.Get("Content-Type"))
		}
	}
	// The console is app.js plus the feature scripts of the PatchOps merge
	// (web/NOTES.md); every one is embedded, served and scanned.
	var js string
	var fleetJS strings.Builder
	for _, name := range uiScripts {
		jsBytes, err := fs.ReadFile(web.FS(), name)
		if err != nil {
			jsBytes, err = fs.ReadFile(web.FS(), "static/"+name)
		}
		must(t, err)
		st, _, served := e.do(e.client, "GET", e.baseURL+"/ui/"+name, "", nil, nil)
		if st != 200 || string(served) != string(jsBytes) {
			t.Fatalf("served %s differs from the embedded one", name)
		}
		if !strings.Contains(string(body), name) {
			t.Errorf("index.html does not load %s", name)
		}
		if name == "app.js" {
			js = string(jsBytes)
		} else {
			fleetJS.Write(jsBytes)
			fleetJS.WriteString("\n")
		}
	}
	if !strings.Contains(js, "'api/v1'") && !strings.Contains(js, "api/v1") {
		t.Fatal("app.js does not use /api/v1")
	}

	// Every request carries the session cookie and the CSRF header the
	// server requires for cookie-authenticated writes.
	for _, want := range []string{"credentials: 'same-origin'", "'X-Requested-With': 'ordinode'"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js does not send %s", want)
		}
	}

	calls := uiAPICalls(t, js+"\n"+fleetJS.String())
	t.Logf("UI API calls: %v", calls)
	if len(calls) < 20 {
		t.Fatalf("only %d API calls found in the UI: %v", len(calls), calls)
	}
	nFleet := 0
	for _, c := range calls {
		if fleetPath(c.Path) {
			nFleet++
		}
	}
	if fleetJS.Len() > 0 && nFleet < 20 {
		t.Fatalf("only %d PatchOps-merge API calls found in the feature scripts", nFleet)
	}

	// Real entities so that every {param} resolves to something that exists.
	_, md := enrollMac(t, e)
	_, wd := enrollWindows(t, e)
	var prof core.Profile
	e.mustAPI(201, "POST", "/profiles", core.ProfileInput{Name: "UI test", Platform: core.PlatformWindows,
		WindowsItems: []core.ProfileItem{{LocURI: "./Device/Vendor/MSFT/Policy/Config/Browser/AllowCookies", Format: "int", Data: "0"}}}, &prof)
	var cmds list[core.Command]
	e.mustAPI(200, "GET", "/commands?limit=1", nil, &cmds)
	if len(cmds.Items) == 0 {
		t.Fatal("no commands")
	}
	tok := e.createToken(core.PlatformWindows, 0)
	var apiTok struct {
		Token core.APIToken `json:"token"`
	}
	e.mustAPI(201, "POST", "/api-tokens", map[string]any{"name": "ui", "expires_at": nil}, &apiTok)
	// A console user for the sign-in and user-management calls (a viewer,
	// so that changing or deleting it never hits the last-admin rule).
	var uiUser core.User
	e.mustAPI(201, "POST", "/users", map[string]any{"username": "ui-user", "display_name": "UI", "role": "viewer", "password": "ui user password 1"}, &uiUser)

	// Resolve placeholders by the preceding collection name.
	ids := map[string]string{
		"devices": wd.ID, "profiles": prof.ID, "commands": cmds.Items[0].ID,
		"enrollment-tokens": tok.Token.ID, "api-tokens": apiTok.Token.ID, "assignments": wd.ID,
		"users": uiUser.ID,
		// PatchOps-merge entities: placeholders (an unknown ID answers 404
		// from the service, which the fleet check below accepts).
		"dashboards": "dash_ui", "sources": "jamf", "update-plans": "plan_ui", "agents": "agent_ui",
		"catalog": "cat_ui", "agent-tokens": "atok_ui", "policies": "00000000-0000-0000-0000-000000000000",
		"groups": "group_ui", "popup-rules": "rule_ui", "popup-icons": "icon_ui",
		"app-risk": "app:windows:ui.00000000",
		// Ordinode Setup preview (internal/setup sample workflow).
		"workflows": "wf_marketing",
	}
	resolve := func(p string) string {
		segs := strings.Split(p, "/")
		for i, s := range segs {
			if s == "{param}" && i > 0 {
				id, ok := ids[segs[i-1]]
				if !ok {
					t.Errorf("cannot resolve parameter in %s", p)
				}
				segs[i] = id
			}
		}
		return strings.Join(segs, "/")
	}
	// Plausible bodies (the UI's own shapes).
	bodies := map[string]any{
		"POST /devices/{param}/commands": map[string]any{"type": "DeviceInformation"},
		"POST /profiles": map[string]any{"name": "UI new", "description": "", "platform": "windows",
			"windows_items": []any{map[string]any{"loc_uri": "./Device/Vendor/MSFT/Policy/Config/Browser/AllowCookies", "format": "int", "data": "1"}}},
		"PUT /profiles/{param}": map[string]any{"name": "UI test", "description": "x",
			"windows_items": []any{map[string]any{"loc_uri": "./Device/Vendor/MSFT/Policy/Config/Browser/AllowCookies", "format": "int", "data": "2"}}},
		"POST /enrollment-tokens":            map[string]any{"description": "ui", "platform": "macos", "max_uses": 0},
		"POST /api-tokens":                   map[string]any{"name": "ui2", "expires_at": nil},
		"POST /devices/{param}/actions/lock": map[string]any{"pin": "123456", "message": "Call IT"},
		// Sign-in: valid credentials (200). Setup: users exist (409).
		// Password change with a bearer token: 403 (tokens have none).
		"POST /auth/login":             map[string]any{"username": "ui-user", "password": "ui user password 1"},
		"POST /auth/setup":             map[string]any{"username": "ui-admin", "password": "ui admin password", "display_name": "UI"},
		"POST /auth/password":          map[string]any{"current_password": "ui user password 1", "new_password": "ui user password 2"},
		"POST /users":                  map[string]any{"username": "ui-new", "display_name": "New", "role": "viewer", "password": "ui new password 1"},
		"PATCH /users/{param}":         map[string]any{"display_name": "UI renamed"},
		"POST /users/{param}/password": map[string]any{"password": "ui user password 3"},
		// Ordinode Setup preview (temporary stub, internal/setup).
		"POST /setup/workflows":                 map[string]any{"name": "UI workflow", "macos": map[string]any{"essentials": []any{}, "background": []any{}}},
		"PUT /setup/workflows/{param}":          map[string]any{"name": "UI workflow", "macos": map[string]any{"essentials": []any{}, "background": []any{}}},
		"POST /setup/workflows/{param}/publish": map[string]any{"target": "pilot"},
		"PUT /setup/settings":                   map[string]any{"brand_name": "Acme Setup", "accent": "#3DF2B0", "default_retries": 3, "default_timeout_min": 15},
	}
	// Remote lock is macOS only: the lock action goes to the Mac.
	deviceFor := map[string]string{"POST /devices/{param}/actions/lock": md.ID}
	// The response fields the UI reads exist (checked before the
	// destructive calls below remove the device).
	for path, fields := range map[string][]string{
		"/info":                                 {"actor", "auth_kind", "role", "user", "can_manage_api_tokens", "can_manage_users", "server_url", "push_configured", "platforms", "version"},
		"/auth/me":                              {"kind", "actor", "role", "user", "can_manage_users"},
		"/auth/setup":                           {"needs_setup"},
		"/users/" + uiUser.ID:                   {"id", "username", "display_name", "role", "disabled", "failed_attempts", "password_changed_at"},
		"/devices/" + md.ID:                     {"id", "platform", "status", "identifier", "serial_number", "device_name", "model", "os_version", "last_seen_at", "enrolled_at", "enrollment_token_id"},
		"/devices/" + wd.ID:                     {"id", "platform", "status", "windows", "last_seen_at"},
		"/devices/" + md.ID + "/inventory":      {"items", "next_offset"},
		"/devices/" + md.ID + "/commands":       {"items", "next_offset"},
		"/devices/" + md.ID + "/enrollments":    {"items"},
		"/commands?status=acknowledged&limit=1": {"items", "next_offset"},
	} {
		var obj map[string]any
		e.mustAPI(200, "GET", path, nil, &obj)
		for _, f := range fields {
			if _, ok := obj[f]; !ok {
				t.Errorf("GET %s: response has no field %q read by the UI", path, f)
			}
		}
	}
	itemFields := func(path string, fields ...string) {
		var l struct{ Items []map[string]any }
		e.mustAPI(200, "GET", path, nil, &l)
		if len(l.Items) == 0 {
			t.Errorf("GET %s: no items", path)
			return
		}
		// Items can be partial (inventory snapshots carry only what one
		// command reported), so a field must appear in at least one item.
		for _, f := range fields {
			found := false
			for _, it := range l.Items {
				if _, ok := it[f]; ok {
					found = true
				}
			}
			if !found {
				t.Errorf("GET %s: no item has field %q read by the UI", path, f)
			}
		}
	}
	itemFields("/devices/"+md.ID+"/inventory?limit=25", "collected_at", "model_name", "os_version", "disk_encryption_enabled", "installed_apps")
	itemFields("/devices/"+md.ID+"/commands?limit=50", "id", "device_id", "type", "status", "created_at", "completed_at", "attempts")
	itemFields("/devices/"+md.ID+"/enrollments", "started_at", "cert_fingerprint")
	itemFields("/audit?limit=8", "time", "actor", "action", "target_type", "target_id")
	itemFields("/users?limit=500", "id", "username", "display_name", "role", "disabled")

	// Link review (Computers › Agents, admins only): the UI calls the three
	// link routes, and they answer with the shapes the UI reads.
	for _, want := range []uiCall{{"GET", "/agents/pending-links"}, {"POST", "/agents/{param}/link"}, {"DELETE", "/agents/{param}/pending-link"}} {
		found := false
		for _, c := range calls {
			found = found || c == want
		}
		if !found {
			t.Errorf("the UI does not call %s %s", want.Method, want.Path)
		}
	}
	if !strings.Contains(fleetJS.String(), "O.isViewer() ? Promise.resolve([]) : get('/agents/pending-links')") ||
		!strings.Contains(fleetJS.String(), "admin ? get('/agents/pending-links')") {
		t.Error("agents.js must not call the admin-only pending-links route for viewers")
	}
	if st, _ := e.api("GET", "/agents/pending-links", nil, nil); st != http.StatusNotImplemented {
		linkSerial := newSerial("C02")
		_, linkMac := e.enrollMac(linkSerial)
		open := e.agentToken(core.CreateAgentTokenRequest{Description: "ui link review", Platform: core.PlatformMacOS})
		claim := e.enrollAgent(open.Secret, core.PlatformMacOS, linkSerial)
		reject := e.enrollAgent(open.Secret, core.PlatformMacOS, linkSerial)
		var agent map[string]any
		e.mustAPI(200, "GET", "/agents/"+claim.res.Agent.ID, nil, &agent)
		if pl, ok := agent["pending_link"].(map[string]any); !ok || pl["candidate_device_id"] != linkMac.ID || pl["claimed_serial"] != linkSerial {
			t.Errorf("agent pending_link read by the UI: %v", agent["pending_link"])
		}
		itemFields("/agents/pending-links", "agent_id", "device_id", "candidate_device_id", "platform", "claimed_serial", "hostname", "created_at")
		// Approve with the UI's body (the picker's device ID).
		var linked core.Agent
		e.mustAPI(200, "POST", "/agents/"+claim.res.Agent.ID+"/link", map[string]any{"device_id": linkMac.ID}, &linked)
		if linked.DeviceID != linkMac.ID || linked.PendingLink != nil {
			t.Errorf("approved link: %+v", linked)
		}
		e.mustAPI(204, "DELETE", "/agents/"+reject.res.Agent.ID+"/pending-link", nil, nil)
		// The decisions show up in the audit list the card reads.
		itemFields("/audit?target_type=agent&limit=100", "time", "actor", "action", "target_id", "details")
		var ev list[core.AuditEvent]
		e.mustAPI(200, "GET", "/audit?target_type=agent&limit=100", nil, &ev)
		seen := map[string]bool{}
		for _, x := range ev.Items {
			seen[x.Action] = true
		}
		for _, a := range []string{"agent.link_pending", "agent.link_approved", "agent.link_rejected"} {
			if !seen[a] {
				t.Errorf("audit lacks %s for the Link review card", a)
			}
		}
	}

	// Destructive calls last, deletes of the device very last.
	sort.SliceStable(calls, func(i, j int) bool { return rank(calls[i]) < rank(calls[j]) })
	for _, c := range calls {
		key := c.Method + " " + c.Path
		path := resolve(c.Path)
		if id, ok := deviceFor[key]; ok {
			path = strings.Replace(path, wd.ID, id, 1)
		}
		var st int
		var b []byte
		if body, ok := bodies[key]; ok {
			st, b = e.api(c.Method, path, body, nil)
		} else if c.Method == "POST" || c.Method == "PUT" {
			// The UI sends these without a body.
			st, _, b = e.do(e.client, c.Method, e.baseURL+"/api/v1"+path, "", nil,
				http.Header{"Authorization": {"Bearer " + adminToken}, "Accept": {"application/json"}})
		} else {
			st, b = e.api(c.Method, path, nil, nil)
		}
		if fleetPath(c.Path) {
			// PatchOps-merge routes: the call must be routed (never the
			// catch-all 404, never 405 or a 5xx other than 501 while a
			// service is a stub). Entities and bodies of these screens are
			// exercised by fleet_test.go and internal/api; here a missing
			// entity (404 from the service) or a body the UI fills from a
			// form (400/409) is fine.
			if st == http.StatusNotImplemented {
				t.Logf("UI call %s: not implemented yet", key)
				continue
			}
			if st == 405 || st >= 500 || st == 415 || (st == 404 && strings.Contains(string(b), "no such endpoint")) {
				t.Errorf("UI call %s (%s): %d %s", key, path, st, b)
			}
			continue
		}
		if st == 404 && strings.Contains(string(b), "no such endpoint") {
			t.Errorf("UI call %s (%s) is not an API route", key, path)
			continue
		}
		if st == 404 || st == 405 || st >= 500 || st == 400 || st == 415 {
			t.Errorf("UI call %s (%s): %d %s", key, path, st, b)
		}
		// The query parameters the UI uses are accepted too.
		if c.Method == "GET" {
			for _, q := range uiQueries[c.Path] {
				if st, b := e.api("GET", path+"?"+q, nil, nil); st != 200 {
					t.Errorf("UI query %s?%s: %d %s", c.Path, q, st, b)
				}
			}
		}
	}
}

// Query strings the UI builds (see qs() calls in app.js).
var uiQueries = map[string][]string{
	"/commands":                  {"status=queued&status=sent&status=notnow&limit=500", "status=acknowledged&type=DeviceLock&limit=50&offset=50", "status=acknowledged&type=DeviceInformation&limit=500"},
	"/devices":                   {"platform=windows&search=DESKTOP&limit=50", "limit=500", "platform=macos&limit=50&offset=50", "status=unenrolling&limit=100", "platform=macos&search=C02&status=enrolled&limit=25&offset=25"},
	"/devices/{param}/inventory": {"limit=25"},
	"/devices/{param}/commands":  {"limit=50", "limit=50&offset=50"},
	"/profiles":                  {"platform=windows&limit=500"},
	"/audit":                     {"limit=8", "action=command.queued&limit=500", "target_type=device&actor=api:bootstrap&limit=100&offset=100", "target_type=agent&limit=100"},
	"/enrollment-tokens":         {"limit=500"},
	"/api-tokens":                {"limit=500"},
	"/users":                     {"limit=500"},
}

func rank(c uiCall) int {
	switch {
	case c.Method == "DELETE" && c.Path == "/devices/{param}":
		return 5
	case c.Method == "POST" && strings.HasSuffix(c.Path, "/unenroll"):
		return 4
	case c.Method == "DELETE" && strings.Count(c.Path, "/") == 2:
		return 3 // parent deletes after sub-resource deletes
	case c.Method == "DELETE":
		return 2
	case c.Method != "GET":
		return 1
	}
	return 0
}

// uiScripts are the console scripts (index.html loads them in this order).
var uiScripts = []string{"app.js", "criteria.js", "fleet.js", "apprisk.js", "patching.js", "agents.js", "popups.js", "setupmodel.js", "setup.js"}

// fleetPath reports whether a UI API path belongs to api.FleetRoutes (or
// the agent link approval route added next to them).
func fleetPath(p string) bool {
	p = strings.TrimSuffix(p, "?")
	switch p {
	case "/agents/{param}/link", "/agents/pending-links", "/agents/{param}/pending-link":
		return true
	}
	for _, r := range api.FleetRoutes {
		pat := "/" + r.Pattern
		for _, ph := range []string{"{id}", "{source}"} {
			pat = strings.ReplaceAll(pat, ph, "{param}")
		}
		if pat == p {
			return true
		}
	}
	return false
}
