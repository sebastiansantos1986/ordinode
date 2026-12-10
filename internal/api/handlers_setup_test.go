package api

import (
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/setup"
)

// The TEMPORARY Setup preview (internal/setup) goes through the API's own
// authentication: 501 without a store, viewers and read-only tokens read
// only, console writes need the CSRF headers, admins write.
func TestSetupRoutesAuthz(t *testing.T) {
	h := newHarness(t)
	h.mkUser("admin1", core.RoleAdmin)
	h.mkUser("viewer1", core.RoleViewer)
	at, vt := h.login("admin1", userPassword), h.login("viewer1", userPassword)
	wf := `{"name":"T","macos":{"essentials":[],"background":[]}}`

	wantError(t, h.do("GET", "/api/v1/setup/workflows", nil), 501, "not_implemented")
	wantError(t, h.do("POST", "/api/v1/setup/workflows", wf, noAuth(), browser(at)), 501, "not_implemented")

	st, err := setup.Open("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.api.cfg.Setup = st.Handler()

	wantError(t, h.do("GET", "/api/v1/setup/workflows", nil, noAuth()), 401, "unauthorized")
	wantStatus(t, h.do("GET", "/api/v1/setup/workflows", nil, noAuth(), browser(vt)), 200)
	wantStatus(t, h.do("GET", "/api/v1/setup/settings", nil, noAuth(), browser(vt)), 200)
	for _, c := range []struct{ m, p, body string }{
		{"POST", "/api/v1/setup/workflows", wf},
		{"PUT", "/api/v1/setup/settings", `{"brand_name":"X","accent":"#000000","default_retries":1,"default_timeout_min":5}`},
		{"POST", "/api/v1/setup/workflows/wf_x/publish", `{"target":"live"}`},
		{"DELETE", "/api/v1/setup/workflows/wf_x", ""},
	} {
		var body any
		if c.body != "" {
			body = c.body
		}
		wantError(t, h.do(c.m, c.p, body, noAuth(), browser(vt)), 403, "forbidden")
	}

	// Read-only API token.
	h.tokens.mu.Lock()
	if h.tokens.secrets == nil {
		h.tokens.secrets = map[string]*core.APIToken{}
	}
	h.tokens.secrets["ro-secret"] = &core.APIToken{ID: "tok_ro", Name: "ro", ReadOnly: true}
	h.tokens.mu.Unlock()
	wantStatus(t, h.do("GET", "/api/v1/setup/workflows", nil, withAuth("Bearer ro-secret")), 200)
	wantError(t, h.do("POST", "/api/v1/setup/workflows", wf, withAuth("Bearer ro-secret")), 403, "forbidden")

	// An admin session without the console's CSRF headers is refused.
	wantError(t, h.do("POST", "/api/v1/setup/workflows", wf, noAuth(), withCookie(at)), 403, "forbidden")
	wantStatus(t, h.do("POST", "/api/v1/setup/workflows", wf, noAuth(), browser(at)), 201)

	// Strict decoding.
	if w := h.do("POST", "/api/v1/setup/workflows", `{"name":"T","bogus":1,"macos":{}}`, noAuth(), browser(at)); w.Code != 400 {
		t.Fatalf("unknown field: %d %s", w.Code, w.Body.String())
	}
	big := `{"name":"` + strings.Repeat("a", 2<<20) + `"}`
	if w := h.do("POST", "/api/v1/setup/workflows", big, noAuth(), browser(at)); w.Code != 413 {
		t.Fatalf("large body: %d", w.Code)
	}
}
