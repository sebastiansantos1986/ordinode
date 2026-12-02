package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const userPassword = "a long enough password"

func withCookie(token string) reqOpt {
	return func(r *http.Request) {
		r.Header.Del("Authorization")
		r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	}
}

// browser sets what Ordinode Console sends on every request.
func browser(token string) reqOpt {
	return func(r *http.Request) {
		withCookie(token)(r)
		r.Header.Set("Origin", serverURL)
		r.Header.Set("X-Requested-With", "ordinode")
	}
}

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }
func delHeader(k string) reqOpt     { return func(r *http.Request) { r.Header.Del(k) } }

func (h *harness) mkUser(name string, role core.Role) *core.User {
	h.t.Helper()
	u, err := h.users.Create(context.Background(), core.CreateUserInput{Username: name, DisplayName: "The " + name, Role: role, Password: userPassword})
	if err != nil {
		h.t.Fatal(err)
	}
	return u
}

// login signs in and returns the session token from the cookie.
func (h *harness) login(name, password string) string {
	h.t.Helper()
	w := h.do("POST", "/api/v1/auth/login", map[string]string{"username": name, "password": password}, noAuth())
	wantStatus(h.t, w, 200)
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			return c.Value
		}
	}
	h.t.Fatalf("no session cookie in %v", w.Header())
	return ""
}

func TestSetupFlow(t *testing.T) {
	h := newHarness(t)
	st := decode[map[string]bool](t, h.do("GET", "/api/v1/auth/setup", nil, noAuth()))
	if !st["needs_setup"] {
		t.Fatalf("needs_setup = %v on an empty store", st)
	}
	body := map[string]string{"username": "root", "password": userPassword, "display_name": "Root"}
	wantError(t, h.do("POST", "/api/v1/auth/setup", body, noAuth()), 401, "unauthorized")
	wantError(t, h.do("POST", "/api/v1/auth/setup", body, withAuth("Bearer "+apiSecret)), 403, "forbidden")
	wantError(t, h.do("POST", "/api/v1/auth/setup", map[string]string{"username": "root", "password": "short"}), 400, "bad_request")
	w := h.do("POST", "/api/v1/auth/setup", body)
	wantStatus(t, w, 201)
	created := decode[UserResponse](t, w)
	if created.User == nil || created.User.Role != core.RoleAdmin || created.User.Username != "root" {
		t.Fatalf("setup user %+v", created.User)
	}
	if strings.Contains(w.Body.String(), "pbkdf2") {
		t.Fatal("password hash exposed")
	}
	st = decode[map[string]bool](t, h.do("GET", "/api/v1/auth/setup", nil, noAuth()))
	if st["needs_setup"] {
		t.Fatal("needs_setup still true")
	}
	// Only once.
	body["username"] = "second"
	wantError(t, h.do("POST", "/api/v1/auth/setup", body), 409, "conflict")
	// The new admin can sign in.
	h.login("root", userPassword)
}

func TestLoginLogout(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("alice", core.RoleAdmin)

	// Every failure looks the same.
	var bodies []string
	for _, c := range []map[string]string{
		{"username": "alice", "password": "wrong password!!"},
		{"username": "nobody", "password": userPassword},
		{"username": "", "password": ""},
		{"username": "x", "password": userPassword},
	} {
		w := h.do("POST", "/api/v1/auth/login", c, noAuth())
		e := wantError(t, w, 401, "unauthorized")
		if e.Error.Message != "invalid username or password" {
			t.Fatalf("message %q", e.Error.Message)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("cookie set on failure")
		}
		bodies = append(bodies, w.Body.String())
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("failure bodies differ: %q vs %q", b, bodies[0])
		}
	}

	w := h.do("POST", "/api/v1/auth/login", map[string]string{"username": "ALICE", "password": userPassword}, noAuth())
	wantStatus(t, w, 200)
	resp := decode[UserResponse](t, w)
	if resp.User == nil || resp.User.ID != u.ID {
		t.Fatalf("login response %s", w.Body.String())
	}
	raw := w.Header().Get("Set-Cookie")
	for _, attr := range []string{SessionCookieName + "=", "Path=/", "Secure", "HttpOnly", "SameSite=Strict", "Max-Age="} {
		if !strings.Contains(raw, attr) {
			t.Errorf("Set-Cookie %q lacks %s", raw, attr)
		}
	}
	if strings.Contains(strings.ToLower(raw), "domain=") {
		t.Errorf("Set-Cookie %q has a Domain", raw)
	}
	var token string
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionCookieName {
			token = c.Value
		}
	}
	// The token is not what the store keeps.
	for id := range h.ustore.sessions {
		if id == token || id != core.HashSecret(token) {
			t.Fatal("session id must be the SHA-256 of the token")
		}
	}

	// The cookie authenticates API calls (GET needs no CSRF headers).
	h.dev.list = func(ctx context.Context, _ core.DeviceFilter) ([]core.Device, error) {
		h.recordActor(ctx)
		return nil, nil
	}
	wantStatus(t, h.do("GET", "/api/v1/devices", nil, withCookie(token)), 200)
	if h.lastActor() != "user:"+u.ID {
		t.Fatalf("actor %q", h.lastActor())
	}
	me := decode[MeResponse](t, h.do("GET", "/api/v1/auth/me", nil, withCookie(token)))
	if me.Kind != "session" || me.User == nil || me.User.Username != "alice" || me.Role != core.RoleAdmin ||
		!me.CanManageUsers || !me.CanManageAPITokens || me.SessionExpiresAt == nil {
		t.Fatalf("me = %+v", me)
	}
	info := decode[map[string]any](t, h.do("GET", "/api/v1/info", nil, withCookie(token)))
	if info["actor"] != "user:"+u.ID || info["role"] != "admin" || info["auth_kind"] != "session" || info["can_manage_api_tokens"] != true {
		t.Fatalf("info = %v", info)
	}
	if ev := h.ustore.events("user.login"); len(ev) != 1 || ev[0].Actor != "user:"+u.ID {
		t.Fatalf("login audit %+v", ev)
	}

	// /auth/me with bearer tokens.
	me = decode[MeResponse](t, h.do("GET", "/api/v1/auth/me", nil))
	if me.Kind != "bootstrap" || me.Actor != "api:bootstrap" || me.User != nil || !me.CanManageUsers {
		t.Fatalf("me (bootstrap) = %+v", me)
	}
	me = decode[MeResponse](t, h.do("GET", "/api/v1/auth/me", nil, withAuth("Bearer "+apiSecret)))
	if me.Kind != "api_token" || me.Actor != "api:token:tok-1" || me.CanManageUsers || me.CanManageAPITokens {
		t.Fatalf("me (api token) = %+v", me)
	}

	// Logout needs the CSRF headers too, then the session is gone.
	wantError(t, h.do("POST", "/api/v1/auth/logout", nil, withCookie(token)), 403, "forbidden")
	w = h.do("POST", "/api/v1/auth/logout", nil, browser(token))
	wantStatus(t, w, 204)
	if c := w.Header().Get("Set-Cookie"); !strings.Contains(c, "Max-Age=0") {
		t.Fatalf("logout does not clear the cookie: %q", c)
	}
	w = h.do("GET", "/api/v1/devices", nil, withCookie(token))
	wantError(t, w, 401, "unauthorized")
	if !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatal("invalid session cookie not cleared")
	}
	if ev := h.ustore.events("user.logout"); len(ev) != 1 || ev[0].Actor != "user:"+u.ID {
		t.Fatalf("logout audit %+v", ev)
	}
	// Logout without a cookie is a no-op.
	wantStatus(t, h.do("POST", "/api/v1/auth/logout", nil, noAuth()), 204)
	// A bearer header wins over a cookie.
	token = h.login("alice", userPassword)
	wantError(t, h.do("GET", "/api/v1/devices", nil, withCookie(token), withAuth("Bearer nope")), 401, "unauthorized")
	// Login from another site is refused.
	wantError(t, h.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": userPassword},
		noAuth(), withHeader("Origin", "https://evil.example")), 403, "forbidden")
}

func TestCSRFChecks(t *testing.T) {
	h := newHarness(t)
	h.mkUser("alice", core.RoleAdmin)
	token := h.login("alice", userPassword)
	called := 0
	h.enr.create = func(context.Context, core.CreateEnrollmentTokenRequest) (*core.EnrollmentToken, string, error) {
		called++
		return &core.EnrollmentToken{ID: "t1"}, "s", nil
	}
	post := func(opts ...reqOpt) *httptest.ResponseRecorder {
		return h.do("POST", "/api/v1/enrollment-tokens", `{}`, append([]reqOpt{browser(token)}, opts...)...)
	}
	for _, tc := range []struct {
		name string
		opts []reqOpt
	}{
		{"missing X-Requested-With", []reqOpt{delHeader("X-Requested-With")}},
		{"wrong X-Requested-With", []reqOpt{withHeader("X-Requested-With", "XMLHttpRequest")}},
		{"missing Origin and Referer", []reqOpt{delHeader("Origin")}},
		{"wrong Origin", []reqOpt{withHeader("Origin", "https://evil.example")}},
		{"wrong port", []reqOpt{withHeader("Origin", "https://mdm.example.com:8443")}},
		{"http downgrade", []reqOpt{withHeader("Origin", "http://mdm.example.com"), func(r *http.Request) { r.Host = "other.example" }}},
		{"null Origin", []reqOpt{withHeader("Origin", "null")}},
		{"wrong Referer", []reqOpt{delHeader("Origin"), withHeader("Referer", "https://evil.example/ui/")}},
		{"wrong Origin despite good Referer", []reqOpt{withHeader("Origin", "https://evil.example"), withHeader("Referer", serverURL+"/ui/")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantError(t, post(tc.opts...), 403, "forbidden")
		})
	}
	if called != 0 {
		t.Fatal("handler ran despite failed CSRF check")
	}
	// Accepted: Origin = MDM_SERVER_URL (default port spelled out too),
	// Referer from the console, Origin = request Host.
	wantStatus(t, post(), 201)
	wantStatus(t, post(withHeader("Origin", "https://MDM.example.com:443")), 201)
	wantStatus(t, post(delHeader("Origin"), withHeader("Referer", serverURL+"/ui/#/devices")), 201)
	wantStatus(t, post(withHeader("Origin", "https://console.internal:8443"), func(r *http.Request) { r.Host = "console.internal:8443" }), 201)
	// Safe methods and bearer tokens need no CSRF headers.
	h.enr.list = func(context.Context, core.Page) ([]core.EnrollmentToken, error) { return nil, nil }
	wantStatus(t, h.do("GET", "/api/v1/enrollment-tokens", nil, withCookie(token)), 200)
	wantStatus(t, h.do("POST", "/api/v1/enrollment-tokens", `{}`), 201)
	if called != 5 {
		t.Fatalf("handler called %d times", called)
	}
}

func TestRoles(t *testing.T) {
	h := newHarness(t)
	h.mkUser("admin1", core.RoleAdmin)
	viewer := h.mkUser("viewer1", core.RoleViewer)
	vt := h.login("viewer1", userPassword)
	at := h.login("admin1", userPassword)
	h.dev.list = func(context.Context, core.DeviceFilter) ([]core.Device, error) { return nil, nil }
	h.dev.del = func(context.Context, string) error { return nil }
	h.tokens.list = func(context.Context, core.Page) ([]core.APIToken, error) { return nil, nil }
	h.audit.list = func(context.Context, core.AuditFilter) ([]core.AuditEvent, error) { return nil, nil }
	h.enr.create = func(context.Context, core.CreateEnrollmentTokenRequest) (*core.EnrollmentToken, string, error) {
		return &core.EnrollmentToken{ID: "t1"}, "s", nil
	}

	// Viewer: reads only.
	wantStatus(t, h.do("GET", "/api/v1/devices", nil, browser(vt)), 200)
	wantStatus(t, h.do("HEAD", "/api/v1/devices", nil, browser(vt)), 200)
	wantStatus(t, h.do("GET", "/api/v1/audit", nil, browser(vt)), 200)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/v1/enrollment-tokens", `{}`},
		{"DELETE", "/api/v1/devices/d1", ""},
		{"POST", "/api/v1/devices/d1/actions/restart", ""},
		{"PUT", "/api/v1/profiles/p1", `{}`},
		{"POST", "/api/v1/users", `{}`},
		{"POST", "/api/v1/auth/setup", `{}`},
	} {
		var body any
		if c.body != "" {
			body = c.body
		}
		e := wantError(t, h.do(c.method, c.path, body, browser(vt)), 403, "forbidden")
		if !strings.Contains(e.Error.Message, "read-only") {
			t.Errorf("%s %s: %q", c.method, c.path, e.Error.Message)
		}
	}
	// Admin-only reads.
	wantError(t, h.do("GET", "/api/v1/users", nil, browser(vt)), 403, "forbidden")
	wantError(t, h.do("GET", "/api/v1/api-tokens", nil, browser(vt)), 403, "forbidden")
	me := decode[MeResponse](t, h.do("GET", "/api/v1/auth/me", nil, browser(vt)))
	if me.Role != core.RoleViewer || me.CanManageUsers || me.CanManageAPITokens {
		t.Fatalf("viewer me %+v", me)
	}
	// Own account: password change and sign-out.
	w := h.do("POST", "/api/v1/auth/password", map[string]string{"current_password": userPassword, "new_password": "viewer's new password"}, browser(vt))
	wantStatus(t, w, 200)
	vt2 := ""
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionCookieName {
			vt2 = c.Value
		}
	}
	if vt2 == "" || vt2 == vt {
		t.Fatal("no new session after password change")
	}
	wantError(t, h.do("GET", "/api/v1/devices", nil, browser(vt)), 401, "unauthorized")
	wantStatus(t, h.do("GET", "/api/v1/devices", nil, browser(vt2)), 200)
	wantStatus(t, h.do("POST", "/api/v1/auth/logout", nil, browser(vt2)), 204)

	// Admin user: everything, API tokens and users included.
	wantStatus(t, h.do("POST", "/api/v1/enrollment-tokens", `{}`, browser(at)), 201)
	wantStatus(t, h.do("DELETE", "/api/v1/devices/d1", nil, browser(at)), 204)
	wantStatus(t, h.do("GET", "/api/v1/api-tokens", nil, browser(at)), 200)
	wantStatus(t, h.do("GET", "/api/v1/users", nil, browser(at)), 200)
	wantStatus(t, h.do("GET", "/api/v1/users/"+viewer.ID, nil, browser(at)), 200)

	// API tokens: admin API, but no API token or user management.
	tok := withAuth("Bearer " + apiSecret)
	wantStatus(t, h.do("DELETE", "/api/v1/devices/d1", nil, tok), 204)
	wantError(t, h.do("GET", "/api/v1/users", nil, tok), 403, "forbidden")
	wantError(t, h.do("POST", "/api/v1/users", `{"username":"evil","password":"x"}`, tok), 403, "forbidden")
	wantError(t, h.do("GET", "/api/v1/api-tokens", nil, tok), 403, "forbidden")
	// Bearer callers have no password to change.
	wantError(t, h.do("POST", "/api/v1/auth/password", `{"current_password":"a","new_password":"b"}`, tok), 403, "forbidden")
}

func TestUsersCRUD(t *testing.T) {
	h := newHarness(t)
	admin := h.mkUser("admin1", core.RoleAdmin)
	at := h.login("admin1", userPassword)

	w := h.do("POST", "/api/v1/users", map[string]string{"username": "Bob", "display_name": "Bob B.", "password": "bob's password ok"}, browser(at))
	wantStatus(t, w, 201)
	bob := decode[core.User](t, w)
	if bob.Username != "bob" || bob.Role != core.RoleViewer || strings.Contains(w.Body.String(), "pbkdf2") {
		t.Fatalf("created %s", w.Body.String())
	}
	if ev := h.ustore.events("user.created"); len(ev) != 2 || ev[1].Actor != "user:"+admin.ID {
		t.Fatalf("audit %+v", ev)
	}
	wantError(t, h.do("POST", "/api/v1/users", map[string]string{"username": "BOB", "password": "bob's password ok"}, browser(at)), 409, "conflict")
	wantError(t, h.do("POST", "/api/v1/users", map[string]string{"username": "carol", "password": "short"}, browser(at)), 400, "bad_request")
	wantError(t, h.do("POST", "/api/v1/users", map[string]any{"username": "carol", "password": "long enough pw", "extra": 1}, browser(at)), 400, "bad_request")

	l := decode[ListResponse[core.User]](t, h.do("GET", "/api/v1/users", nil, browser(at)))
	if len(l.Items) != 2 || l.Items[0].Username != "admin1" {
		t.Fatalf("list %+v", l)
	}
	wantError(t, h.do("GET", "/api/v1/users/nope", nil, browser(at)), 404, "not_found")

	w = h.do("PATCH", "/api/v1/users/"+bob.ID, map[string]any{"role": "admin", "display_name": "Robert"}, browser(at))
	wantStatus(t, w, 200)
	if got := decode[core.User](t, w); got.Role != core.RoleAdmin || got.DisplayName != "Robert" {
		t.Fatalf("patched %+v", got)
	}
	wantError(t, h.do("PATCH", "/api/v1/users/"+bob.ID, map[string]any{"role": "root"}, browser(at)), 400, "bad_request")

	// Bob signs in; an admin reset ends his session.
	bt := h.login("bob", "bob's password ok")
	wantStatus(t, h.do("POST", "/api/v1/users/"+bob.ID+"/password", map[string]string{"password": "reset password 1"}, browser(at)), 204)
	wantError(t, h.do("GET", "/api/v1/auth/me", nil, browser(bt)), 401, "unauthorized")
	bt = h.login("bob", "reset password 1")

	// Self-protection and last-admin protection.
	wantError(t, h.do("DELETE", "/api/v1/users/"+admin.ID, nil, browser(at)), 409, "conflict")
	wantError(t, h.do("PATCH", "/api/v1/users/"+admin.ID, map[string]any{"disabled": true}, browser(at)), 409, "conflict")
	wantStatus(t, h.do("PATCH", "/api/v1/users/"+bob.ID, map[string]any{"role": "viewer"}, browser(at)), 200)
	wantError(t, h.do("PATCH", "/api/v1/users/"+admin.ID, map[string]any{"role": "viewer"}, browser(at)), 409, "conflict")
	wantError(t, h.do("DELETE", "/api/v1/users/"+admin.ID, nil), 409, "conflict") // bootstrap: still the last admin

	// Disable ends sessions; enable lets the user back in.
	wantStatus(t, h.do("PATCH", "/api/v1/users/"+bob.ID, map[string]any{"disabled": true}, browser(at)), 200)
	wantError(t, h.do("GET", "/api/v1/auth/me", nil, browser(bt)), 401, "unauthorized")
	wantError(t, h.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "reset password 1"}, noAuth()), 401, "unauthorized")
	wantStatus(t, h.do("PATCH", "/api/v1/users/"+bob.ID, map[string]any{"disabled": false}, browser(at)), 200)
	h.login("bob", "reset password 1")

	wantStatus(t, h.do("DELETE", "/api/v1/users/"+bob.ID, nil, browser(at)), 204)
	wantError(t, h.do("DELETE", "/api/v1/users/"+bob.ID, nil, browser(at)), 404, "not_found")
}

func TestChangePasswordEndpoint(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("alice", core.RoleAdmin)
	tok := h.login("alice", userPassword)
	other := h.login("alice", userPassword) // a second browser
	wantError(t, h.do("POST", "/api/v1/auth/password", map[string]string{"current_password": "wrong one here", "new_password": "a new password!"}, browser(tok)), 400, "bad_request")
	wantError(t, h.do("POST", "/api/v1/auth/password", map[string]string{"current_password": userPassword, "new_password": "alice"}, browser(tok)), 400, "bad_request")
	wantError(t, h.do("POST", "/api/v1/auth/password", map[string]string{"current_password": userPassword, "new_password": "a new password!"}, withCookie(tok)), 403, "forbidden")
	w := h.do("POST", "/api/v1/auth/password", map[string]string{"current_password": userPassword, "new_password": "a new password!"}, browser(tok))
	wantStatus(t, w, 200)
	if ev := h.ustore.events("user.password_changed"); len(ev) != 1 || ev[0].Actor != "user:"+u.ID {
		t.Fatalf("audit %+v", ev)
	}
	wantError(t, h.do("GET", "/api/v1/auth/me", nil, browser(other)), 401, "unauthorized")
	wantError(t, h.do("GET", "/api/v1/auth/me", nil, browser(tok)), 401, "unauthorized")
	h.login("alice", "a new password!")
}

func TestLoginLockoutAndRateLimit(t *testing.T) {
	h := newHarness(t)
	h.mkUser("alice", core.RoleAdmin)
	fromIP := func(ip string) reqOpt { return func(r *http.Request) { r.RemoteAddr = ip + ":1234" } }
	bad := map[string]string{"username": "alice", "password": "not the password"}
	for i := 0; i < core.LockoutThreshold; i++ {
		wantError(t, h.do("POST", "/api/v1/auth/login", bad, noAuth(), fromIP("192.0.2.1")), 401, "unauthorized")
	}
	// Locked: 429 with Retry-After, even with the right password.
	w := h.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": userPassword}, noAuth(), fromIP("192.0.2.2"))
	wantError(t, w, 429, "too_many_requests")
	if ra, _ := strconv.Atoi(w.Header().Get("Retry-After")); ra < 800 || ra > 901 {
		t.Fatalf("Retry-After %q, want ~900", w.Header().Get("Retry-After"))
	}
	h.clock.Advance(15 * time.Minute)
	h.login("alice", userPassword)

	// Per-IP token bucket: 10 attempts per minute.
	for i := 0; i < DefaultLoginRateLimit-core.LockoutThreshold-1; i++ {
		wantError(t, h.do("POST", "/api/v1/auth/login", map[string]string{"username": "x" + strconv.Itoa(i), "password": "p"}, noAuth(), fromIP("192.0.2.1")), 401, "unauthorized")
	}
	w = h.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": userPassword}, noAuth(), fromIP("192.0.2.1"))
	wantError(t, w, 429, "too_many_requests")
	if ra, _ := strconv.Atoi(w.Header().Get("Retry-After")); ra < 1 || ra > 7 {
		t.Fatalf("Retry-After %q", w.Header().Get("Retry-After"))
	}
	// Other clients are unaffected.
	wantStatus(t, h.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": userPassword}, noAuth(), fromIP("192.0.2.3")), 200)
}

func TestRateLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newRateLimiter(10)
	l.now = func() time.Time { return now }
	for i := 0; i < 10; i++ {
		if ok, _ := l.allow("a"); !ok {
			t.Fatalf("attempt %d refused", i)
		}
	}
	ok, wait := l.allow("a")
	if ok || wait <= 0 || wait > 6*time.Second {
		t.Fatalf("11th: %v %v", ok, wait)
	}
	if ok, _ := l.allow("b"); !ok {
		t.Fatal("other key limited")
	}
	now = now.Add(6 * time.Second)
	if ok, _ := l.allow("a"); !ok {
		t.Fatal("no refill after 6s")
	}
	if ok, _ := l.allow("a"); ok {
		t.Fatal("refilled too much")
	}
	now = now.Add(2 * time.Minute)
	l.allow("c")
	if _, ok := l.buckets["b"]; ok {
		t.Fatal("full bucket not pruned")
	}
}

func TestClientIPHook(t *testing.T) {
	svc := &core.Services{Devices: &fakeDevices{}, Enrollments: &fakeEnrollments{}, Commands: &fakeCommands{},
		Profiles: &fakeProfiles{}, Audit: &fakeAudit{}, APITokens: &fakeAPITokens{}}
	a, err := New(Config{Services: svc, ClientIP: func(*http.Request) string { return "203.0.113.5" }})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	if got := a.clientIP(r); got != "203.0.113.5" {
		t.Fatalf("clientIP = %q", got)
	}
	a, _ = New(Config{Services: svc})
	if got := a.clientIP(r); got != "192.0.2.1" {
		t.Fatalf("default clientIP = %q", got)
	}
	// Without a UserService, sign-in is not available.
	wantStatus := func(w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("status %d, want %d: %s", w.Code, code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{}`)))
	wantStatus(w, 501)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/auth/setup", nil))
	wantStatus(w, 200)
	if !strings.Contains(w.Body.String(), `"needs_setup":false`) {
		t.Fatal(w.Body.String())
	}
}

func TestReadOnlyAPITokenIsViewer(t *testing.T) {
	h := newHarness(t)
	h.tokens.mu.Lock()
	if h.tokens.secrets == nil {
		h.tokens.secrets = map[string]*core.APIToken{}
	}
	h.tokens.secrets["ro-secret"] = &core.APIToken{ID: "tok_ro", Name: "powerbi", ReadOnly: true}
	h.tokens.mu.Unlock()
	res := h.do("GET", "/api/v1/auth/me", nil, withAuth("Bearer ro-secret"))
	if res.Code != 200 {
		t.Fatalf("read: %d %s", res.Code, res.Body.String())
	}
	wantError(t, h.do("POST", "/api/v1/enrollment-tokens", strings.NewReader(`{"description":"x"}`), withAuth("Bearer ro-secret")), 403, "forbidden")
}
