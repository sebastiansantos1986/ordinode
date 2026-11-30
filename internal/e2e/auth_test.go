package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const sessionCookie = "__Host-ordinode_session"

// browser is an HTTPS client with a cookie jar that sends what Ordinode
// Console sends (same-origin Origin, X-Requested-With: ordinode).
type browser struct {
	e      *env
	c      *http.Client
	origin string
}

func (e *env) newBrowser() *browser {
	jar, err := cookiejar.New(nil)
	must(e.t, err)
	c := e.newClient(nil)
	c.Jar = jar
	return &browser{e: e, c: c, origin: e.baseURL}
}

// do sends a request; hdr overrides/extends the console's headers (a value
// of "" deletes the header).
func (b *browser) do(method, path string, body any, hdr map[string]string) (*http.Response, []byte) {
	b.e.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		must(b.e.t, err)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, b.e.baseURL+"/api/v1"+path, rd)
	must(b.e.t, err)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", b.origin)
	req.Header.Set("X-Requested-With", "ordinode")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := b.c.Do(req)
	must(b.e.t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	must(b.e.t, err)
	return res, data
}

func (b *browser) want(status int, method, path string, body any, hdr map[string]string) []byte {
	b.e.t.Helper()
	res, data := b.do(method, path, body, hdr)
	if res.StatusCode != status {
		b.e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.StatusCode, status, data)
	}
	return data
}

func (b *browser) cookie() string {
	u, _ := url.Parse(b.e.baseURL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	return ""
}

// TestConsoleSignIn runs the browser flow end to end over HTTPS: first-admin
// setup with the bootstrap token, sign-in, API calls with the session
// cookie, a viewer blocked from writes, sign-out, and the old session being
// rejected afterwards. Directly and behind the TLS-terminating proxy.
func TestConsoleSignIn(t *testing.T) {
	for _, proxied := range []bool{false, true} {
		name := "direct"
		if proxied {
			name = "behind proxy"
		}
		t.Run(name, func(t *testing.T) { consoleSignIn(t, newEnvWith(t, proxied, nil)) })
	}
}

func consoleSignIn(t *testing.T, e *env) {
	const adminPW = "first admin password"
	anon := e.newBrowser()

	// 1. Setup: only while no user exists, only with the bootstrap token.
	var st struct {
		NeedsSetup bool `json:"needs_setup"`
	}
	must(t, json.Unmarshal(anon.want(200, "GET", "/auth/setup", nil, nil), &st))
	if !st.NeedsSetup {
		t.Fatal("needs_setup false on a fresh server")
	}
	setup := map[string]string{"username": "Admin", "password": adminPW, "display_name": "First Admin"}
	anon.want(401, "POST", "/auth/setup", setup, nil)
	var created struct{ User core.User }
	e.mustAPI(201, "POST", "/auth/setup", setup, &created)
	if created.User.Username != "admin" || created.User.Role != core.RoleAdmin {
		t.Fatalf("setup created %+v", created.User)
	}
	e.mustAPI(409, "POST", "/auth/setup", map[string]string{"username": "other", "password": adminPW}, nil)
	must(t, json.Unmarshal(anon.want(200, "GET", "/auth/setup", nil, nil), &st))
	if st.NeedsSetup {
		t.Fatal("needs_setup still true")
	}

	// 2. Sign in.
	admin := e.newBrowser()
	res, body := admin.do("POST", "/auth/login", map[string]string{"username": "admin", "password": "wrong password!"}, nil)
	if res.StatusCode != 401 || !strings.Contains(string(body), "invalid username or password") || admin.cookie() != "" {
		t.Fatalf("bad password: %d %s", res.StatusCode, body)
	}
	res, body = admin.do("POST", "/auth/login", map[string]string{"username": "ADMIN", "password": adminPW}, nil)
	if res.StatusCode != 200 {
		t.Fatalf("login: %d %s", res.StatusCode, body)
	}
	raw := res.Header.Get("Set-Cookie")
	for _, attr := range []string{sessionCookie + "=", "Path=/", "Secure", "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(raw, attr) {
			t.Errorf("Set-Cookie %q lacks %s", raw, attr)
		}
	}
	if strings.Contains(strings.ToLower(raw), "domain=") {
		t.Errorf("Set-Cookie %q has a Domain", raw)
	}
	adminCookie := admin.cookie()
	if adminCookie == "" {
		t.Fatal("cookie jar has no session cookie")
	}

	// 3. The API with the cookie.
	var me struct {
		Kind  string     `json:"kind"`
		Actor string     `json:"actor"`
		Role  core.Role  `json:"role"`
		User  *core.User `json:"user"`
	}
	must(t, json.Unmarshal(admin.want(200, "GET", "/auth/me", nil, nil), &me))
	if me.Kind != "session" || me.User == nil || me.User.DisplayName != "First Admin" || me.Actor != "user:"+created.User.ID {
		t.Fatalf("me = %+v", me)
	}
	admin.want(200, "GET", "/devices", nil, nil)
	var tok tokenCreated
	must(t, json.Unmarshal(admin.want(201, "POST", "/enrollment-tokens", map[string]any{"description": "by cookie", "platform": "macos"}, nil), &tok))
	// CSRF defense in depth.
	admin.want(403, "POST", "/enrollment-tokens", map[string]any{}, map[string]string{"X-Requested-With": ""})
	admin.want(403, "POST", "/enrollment-tokens", map[string]any{}, map[string]string{"Origin": "https://evil.example"})
	admin.want(403, "DELETE", "/enrollment-tokens/"+tok.Token.ID, nil, map[string]string{"Origin": ""})
	admin.want(204, "DELETE", "/enrollment-tokens/"+tok.Token.ID, nil, map[string]string{"Origin": "", "Referer": e.baseURL + "/ui/"})
	// Admin users may manage API tokens and users.
	admin.want(200, "GET", "/api-tokens", nil, nil)
	var viewer core.User
	must(t, json.Unmarshal(admin.want(201, "POST", "/users", map[string]any{
		"username": "viewer", "display_name": "Read Only", "role": "viewer", "password": "viewer password 1",
	}, nil), &viewer))

	// 4. A viewer can read but not write.
	vb := e.newBrowser()
	vb.want(200, "POST", "/auth/login", map[string]string{"username": "viewer", "password": "viewer password 1"}, nil)
	vb.want(200, "GET", "/devices", nil, nil)
	vb.want(200, "GET", "/enrollment-tokens", nil, nil)
	vb.want(403, "POST", "/enrollment-tokens", map[string]any{"description": "nope"}, nil)
	vb.want(403, "POST", "/profiles", map[string]any{"name": "x", "platform": "windows"}, nil)
	vb.want(403, "GET", "/users", nil, nil)
	vb.want(403, "GET", "/api-tokens", nil, nil)

	// The audit log names the user.
	var audit list[core.AuditEvent]
	must(t, json.Unmarshal(admin.want(200, "GET", "/audit?actor=user:"+created.User.ID+"&limit=100", nil, nil), &audit))
	actions := map[string]bool{}
	for _, ev := range audit.Items {
		actions[ev.Action] = true
	}
	for _, a := range []string{"user.login", "user.login_failed", "enrollment_token.created", "enrollment_token.revoked", "user.created"} {
		if !actions[a] {
			t.Errorf("audit for user:%s lacks %s: %v", created.User.ID, a, actions)
		}
	}

	// 5. Sign out: the session is gone server-side.
	admin.want(204, "POST", "/auth/logout", nil, nil)
	if admin.cookie() != "" {
		t.Fatal("logout did not clear the cookie")
	}
	admin.want(401, "GET", "/auth/me", nil, nil)
	replay := e.newBrowser()
	u, _ := url.Parse(e.baseURL)
	replay.c.Jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: adminCookie, Path: "/", Secure: true}})
	replay.want(401, "GET", "/devices", nil, nil)
	// Other sessions are unaffected; API tokens keep working.
	vb.want(200, "GET", "/auth/me", nil, nil)
	e.mustAPI(200, "GET", "/devices", nil, nil)
}
