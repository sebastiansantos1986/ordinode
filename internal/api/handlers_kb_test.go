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
	mu sync.Mutex
	m  map[string][]byte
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
	return nil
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
	wantError(t, h.do("GET", pathKBUnmatched, nil), 501, "not_implemented")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"x"}`), 501, "not_implemented")
}

func TestKBUnmatchedStoreAndList(t *testing.T) {
	h := newHarness(t)
	h.api.cfg.Settings = &memSettings{}

	if got := kbMisses(t, h); len(got) != 0 {
		t.Fatalf("empty list: %v", got)
	}
	for _, q := range []string{"  wake on lan  ", "printer\x00 setup\n\tnow", "Wake on LAN"} {
		wantStatus(t, h.do("POST", pathKBUnmatched, map[string]string{"query": q}), http.StatusNoContent)
	}
	got := kbMisses(t, h)
	if len(got) != 2 {
		t.Fatalf("items = %+v", got)
	}
	// Newest first; the repeated query (other case) moved up with count 2.
	if got[0].Query != "Wake on LAN" || got[0].Count != 2 || got[1].Query != "printer setup now" || got[1].Count != 1 {
		t.Fatalf("items = %+v", got)
	}
	if got[0].LastAt.IsZero() {
		t.Error("last_at not set")
	}

	// Trimmed to 120 characters.
	long := strings.Repeat("é", 300)
	wantStatus(t, h.do("POST", pathKBUnmatched, map[string]string{"query": long}), http.StatusNoContent)
	if got := kbMisses(t, h); len([]rune(got[0].Query)) != KBMissMaxLen {
		t.Errorf("long query stored with %d characters", len([]rune(got[0].Query)))
	}

	// Empty after cleaning, unknown fields, wrong type: 400.
	wantError(t, h.do("POST", pathKBUnmatched, map[string]string{"query": " \x01\x7f "}), 400, "bad_request")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"x","user":"y"}`), 400, "bad_request")
	wantError(t, h.do("POST", pathKBUnmatched, `{"query":5}`), 400, "bad_request")
	// Other methods: 405.
	wantError(t, h.do("DELETE", pathKBUnmatched, nil), 405, "method_not_allowed")
}

func TestKBUnmatchedKeepsLast200(t *testing.T) {
	h := newHarness(t)
	h.api.cfg.Settings = &memSettings{}
	for i := 0; i < KBMissLimit+25; i++ {
		wantStatus(t, h.do("POST", pathKBUnmatched, map[string]string{"query": fmt.Sprintf("q%d", i)}), http.StatusNoContent)
	}
	got := kbMisses(t, h)
	if len(got) != KBMissLimit {
		t.Fatalf("kept %d, want %d", len(got), KBMissLimit)
	}
	if got[0].Query != fmt.Sprintf("q%d", KBMissLimit+24) || got[len(got)-1].Query != "q25" {
		t.Errorf("kept %s … %s", got[0].Query, got[len(got)-1].Query)
	}
}

// Viewers (and read-only API tokens) may post their own queries but not
// read the list; nobody unauthenticated may do either.
func TestKBUnmatchedRoles(t *testing.T) {
	h := newHarness(t)
	h.api.cfg.Settings = &memSettings{}
	h.mkUser("admin1", core.RoleAdmin)
	h.mkUser("viewer1", core.RoleViewer)
	vt := h.login("viewer1", userPassword)
	at := h.login("admin1", userPassword)

	wantStatus(t, h.do("POST", pathKBUnmatched, `{"query":"from viewer"}`, noAuth(), browser(vt)), http.StatusNoContent)
	wantError(t, h.do("GET", pathKBUnmatched, nil, noAuth(), browser(vt)), 403, "forbidden")
	// The viewer exception does not open any other write.
	wantError(t, h.do("POST", "/api/v1/devices/d1/unenroll", nil, noAuth(), browser(vt)), 403, "forbidden")

	ro := "ro-secret-0123456789"
	h.tokens.secrets[ro] = &core.APIToken{ID: "tok-ro", Name: "ro", ReadOnly: true}
	wantStatus(t, h.do("POST", pathKBUnmatched, `{"query":"from token"}`, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+ro) }), http.StatusNoContent)
	wantError(t, h.do("GET", pathKBUnmatched, nil, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+ro) }), 403, "forbidden")

	got := kbMisses(t, h, noAuth(), browser(at))
	if len(got) != 2 || got[0].Query != "from token" || got[1].Query != "from viewer" {
		t.Fatalf("admin sees %+v", got)
	}
	// Cookie sessions still need the CSRF header for the POST.
	w := h.do("POST", pathKBUnmatched, `{"query":"x"}`, noAuth(), withCookie(vt))
	wantError(t, w, 403, "forbidden")

	wantError(t, h.do("POST", pathKBUnmatched, `{"query":"x"}`, noAuth()), 401, "unauthorized")
	wantError(t, h.do("GET", pathKBUnmatched, nil, noAuth()), 401, "unauthorized")
}

func TestCleanKBQuery(t *testing.T) {
	for in, want := range map[string]string{
		"  a\tb\r\nc  ":      "a b c",
		"x\u2028y\u200bz":    "x y z",
		"\x1b[31mred\x1b[0m": "[31mred [0m",
		"":                   "",
	} {
		if got := cleanKBQuery(in); got != want {
			t.Errorf("cleanKBQuery(%q) = %q, want %q", in, got, want)
		}
	}
}
