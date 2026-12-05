package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

type memSettings struct {
	mu   sync.Mutex
	m    map[string][]byte
	puts int
}

func (s *memSettings) GetSetting(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[key]
	if !ok {
		return nil, fmt.Errorf("setting %s: %w", key, core.ErrNotFound)
	}
	return b, nil
}

func (s *memSettings) PutSetting(_ context.Context, key string, value []byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[key] = append([]byte(nil), value...)
	s.puts++
	return nil
}

// kbSetup returns a harness with a settings store and a signed-in admin
// and viewer (session tokens and user IDs); no rate limit unless limited.
func kbSetup(t *testing.T, limited bool) (h *harness, st *memSettings, admin, viewer, adminID, viewerID string) {
	h = newHarness(t)
	st = &memSettings{}
	h.api.cfg.Settings = st
	if !limited {
		h.api.kbLimiter = newRateLimiter(1 << 20)
	}
	au := h.mkUser("admin1", core.RoleAdmin)
	vu := h.mkUser("viewer1", core.RoleViewer)
	return h, st, h.login("admin1", userPassword), h.login("viewer1", userPassword), au.ID, vu.ID
}

func kbPost(h *harness, tok, q string) int {
	h.t.Helper()
	return h.do("POST", pathKBUnmatched, map[string]string{"query": q}, noAuth(), browser(tok)).Code
}

func kbMisses(t *testing.T, h *harness, opts ...reqOpt) []KBMiss {
	t.Helper()
	w := h.do("GET", pathKBUnmatched, nil, opts...)
	wantStatus(t, w, 200)
	var out struct {
		Items []KBMiss `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Items
}

func TestKBUnmatchedNotConfigured(t *testing.T) {
	h := newHarness(t)
	h.mkUser("admin1", core.RoleAdmin)
	at := h.login("admin1", userPassword)
	wantError(t, h.do("GET", pathKBUnmatched, nil), 501, "not_implemented")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"x"}`, noAuth(), browser(at)), 501, "not_implemented")
}

func TestKBUnmatchedStoreAndList(t *testing.T) {
	h, _, at, vt, aid, vid := kbSetup(t, false)
	if got := kbMisses(t, h); len(got) != 0 {
		t.Fatalf("empty list: %v", got)
	}
	for _, c := range []struct{ tok, q string }{{vt, "  wake on lan  "}, {vt, "printer\x00 setup\n\tnow"}, {at, "Wake on LAN"}} {
		if code := kbPost(h, c.tok, c.q); code != http.StatusNoContent {
			t.Fatalf("POST %q: %d", c.q, code)
		}
	}
	got := kbMisses(t, h)
	if len(got) != 2 {
		t.Fatalf("items = %+v", got)
	}
	// Newest first; the same query from a second user (other case) moved
	// up and counts two people; who posted is recorded.
	w := got[0]
	if w.Query != "wake on lan" || w.Count != 2 || w.FirstBy != vid || w.LastBy != aid || w.LastByName != "The admin1" ||
		len(w.Users) != 2 || got[1].Query != "printer setup now" || got[1].Count != 1 || got[1].LastByName != "The viewer1" {
		t.Fatalf("items = %+v", got)
	}
	if w.LastAt.IsZero() {
		t.Error("last_at not set")
	}

	// Trimmed to 120 characters.
	wantStatus(t, h.do("POST", pathKBUnmatched, map[string]string{"query": strings.Repeat("é", 300)}, noAuth(), browser(vt)), http.StatusNoContent)
	if got := kbMisses(t, h); len([]rune(got[0].Query)) != KBMissMaxLen {
		t.Errorf("long query stored with %d characters", len([]rune(got[0].Query)))
	}

	// Empty after cleaning, unknown fields, wrong type: 400.
	wantError(t, h.do("POST", pathKBUnmatched, map[string]string{"query": " \x01\x7f\u202e "}, noAuth(), browser(vt)), 400, "bad_request")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"x","user":"y"}`, noAuth(), browser(vt)), 400, "bad_request")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":5}`, noAuth(), browser(vt)), 400, "bad_request")
	wantError(t, h.do("DELETE", pathKBUnmatched, nil, noAuth(), browser(at)), 405, "method_not_allowed")
}

// The same user posting a query they already posted changes nothing: no
// count, no rewrite of the list.
func TestKBUnmatchedRepeatSkipped(t *testing.T) {
	h, st, _, vt, _, _ := kbSetup(t, false)
	kbPost(h, vt, "wake on lan")
	kbPost(h, vt, "printer")
	puts := st.puts
	for i := 0; i < 5; i++ {
		if code := kbPost(h, vt, "WAKE on lan"); code != http.StatusNoContent {
			t.Fatalf("repeat: %d", code)
		}
	}
	if st.puts != puts {
		t.Errorf("repeats rewrote the list %d times", st.puts-puts)
	}
	got := kbMisses(t, h)
	if got[0].Query != "printer" || got[1].Count != 1 {
		t.Errorf("repeat changed the list: %+v", got)
	}
}

// At most KBMissPerMinute POSTs per user per minute, then 429 with
// Retry-After; other users are not affected.
func TestKBUnmatchedRateLimit(t *testing.T) {
	h, _, at, vt, _, _ := kbSetup(t, true)
	now := time.Now()
	h.api.kbLimiter.now = func() time.Time { return now }
	for i := 0; i < KBMissPerMinute; i++ {
		if code := kbPost(h, vt, fmt.Sprintf("q%d", i)); code != http.StatusNoContent {
			t.Fatalf("POST %d: %d", i, code)
		}
	}
	w := h.do("POST", pathKBUnmatched, `{"query":"one more"}`, noAuth(), browser(vt))
	wantError(t, w, 429, "too_many_requests")
	if w.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	if code := kbPost(h, at, "admin query"); code != http.StatusNoContent {
		t.Errorf("another user was limited: %d", code)
	}
	now = now.Add(time.Minute)
	if code := kbPost(h, vt, "one more"); code != http.StatusNoContent {
		t.Errorf("after a minute: %d", code)
	}
}

// One user owns at most KBMissPerUser entries (their oldest goes), so a
// flood cannot push other users' searches out; the list keeps KBMissLimit.
func TestKBUnmatchedPerUserCap(t *testing.T) {
	h, _, at, vt, aid, vid := kbSetup(t, false)
	kbPost(h, at, "admin search")
	for i := 0; i < 100; i++ {
		kbPost(h, vt, fmt.Sprintf("flood %d", i))
	}
	got := kbMisses(t, h)
	owned := map[string]int{}
	for _, m := range got {
		owned[m.FirstBy]++
	}
	if owned[vid] != KBMissPerUser || owned[aid] != 1 || len(got) != KBMissPerUser+1 {
		t.Fatalf("owned %v, %d entries", owned, len(got))
	}
	if got[0].Query != "flood 99" || got[KBMissPerUser-1].Query != "flood 80" || got[len(got)-1].Query != "admin search" {
		t.Errorf("kept %s … %s, last %s", got[0].Query, got[KBMissPerUser-1].Query, got[len(got)-1].Query)
	}

	// Many users: the list keeps the newest KBMissLimit.
	h.api.loginLimiter = newRateLimiter(1 << 20)
	n := KBMissLimit/KBMissPerUser + 1
	for u := 0; u < n; u++ {
		name := fmt.Sprintf("viewer-%d", u)
		h.mkUser(name, core.RoleViewer)
		tok := h.login(name, userPassword)
		for i := 0; i < KBMissPerUser; i++ {
			kbPost(h, tok, fmt.Sprintf("%s-%d", name, i))
		}
	}
	if got := kbMisses(t, h); len(got) != KBMissLimit || got[0].Query != fmt.Sprintf("viewer-%d-%d", n-1, KBMissPerUser-1) {
		t.Errorf("kept %d, newest %s", len(got), got[0].Query)
	}
}

// Console users of any role may post (not API tokens, read-only or not,
// nor the bootstrap token); only admins may read the list.
func TestKBUnmatchedRoles(t *testing.T) {
	h, _, at, vt, _, _ := kbSetup(t, false)
	if code := kbPost(h, vt, "from viewer"); code != http.StatusNoContent {
		t.Fatalf("viewer POST: %d", code)
	}
	wantError(t, h.do("GET", pathKBUnmatched, nil, noAuth(), browser(vt)), 403, "forbidden")
	// The viewer exception does not open any other write.
	wantError(t, h.do("POST", "/api/v1/devices/d1/unenroll", nil, noAuth(), browser(vt)), 403, "forbidden")

	ro := "ro-secret-0123456789"
	h.tokens.secrets[ro] = &core.APIToken{ID: "tok-ro", Name: "ro", ReadOnly: true}
	bearer := func(s string) reqOpt { return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+s) } }
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"from ro token"}`, bearer(ro)), 403, "forbidden")
	wantError(t, h.do("GET", pathKBUnmatched, nil, bearer(ro)), 403, "forbidden")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"from token"}`, bearer(apiSecret)), 403, "forbidden")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"from bootstrap"}`), 403, "forbidden")

	got := kbMisses(t, h, noAuth(), browser(at))
	if len(got) != 1 || got[0].Query != "from viewer" {
		t.Fatalf("admin sees %+v", got)
	}
	// Cookie sessions still need the CSRF header for the POST.
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"x"}`, noAuth(), withCookie(vt)), 403, "forbidden")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"x"}`, noAuth()), 401, "unauthorized")
	wantError(t, h.do("GET", pathKBUnmatched, nil, noAuth()), 401, "unauthorized")
}

func TestCleanKBQuery(t *testing.T) {
	for in, want := range map[string]string{
		"  a\tb\r\nc  ":      "a b c",
		"x\u2028y\u2029z":    "x y z",
		"\x1b[31mred\x1b[0m": "[31mred[0m",
		// Format characters (Cf) are dropped: bidi overrides and isolates,
		// zero-width space / non-joiner / joiner, word joiner, BOM, soft hyphen.
		"ab\u202ecd\u202c":       "abcd",
		"in\u2066st\u2069all":    "install",
		"a\u200bb\u200cc\u200dd": "abcd",
		"wo\u2060rd\ufeff":       "word",
		"soft\u00adhyphen":       "softhyphen",
		"":                       "",
	} {
		if got := cleanKBQuery(in); got != want {
			t.Errorf("cleanKBQuery(%q) = %q, want %q", in, got, want)
		}
	}
}
