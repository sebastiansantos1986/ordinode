package connectors

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// recordSleeps returns a Sleep that records durations without waiting.
func recordSleeps() (*[]time.Duration, func(context.Context, time.Duration) error) {
	var mu sync.Mutex
	var got []time.Duration
	return &got, func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		got = append(got, d)
		mu.Unlock()
		return ctx.Err()
	}
}

func TestHTTPRetriesThrottlingWithRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.Header().Set("Retry-After", "600") // capped at 60s
			w.WriteHeader(http.StatusTooManyRequests)
		case 3:
			w.WriteHeader(http.StatusServiceUnavailable) // no header: backoff
		default:
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("Accept = %q", r.Header.Get("Accept"))
			}
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	defer srv.Close()
	sleeps, sleep := recordSleeps()
	h := &HTTP{Source: "Test", Sleep: sleep}
	var out struct{ OK bool }
	if err := h.GetJSON(context.Background(), srv.URL, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || calls.Load() != 4 {
		t.Fatalf("ok=%v calls=%d", out.OK, calls.Load())
	}
	want := []time.Duration{7 * time.Second, 60 * time.Second, 8 * time.Second} // third attempt: 2^3 s
	if fmt.Sprint(*sleeps) != fmt.Sprint(want) {
		t.Fatalf("sleeps = %v, want %v", *sleeps, want)
	}
}

func TestHTTPGivesUpAfterRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	sleeps, sleep := recordSleeps()
	h := &HTTP{Source: "Test", Sleep: sleep}
	err := h.GetJSON(context.Background(), srv.URL, nil, nil)
	if StatusOf(err) != http.StatusBadGateway || calls.Load() != 5 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
	// exponential backoff capped at 15s
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}
	if fmt.Sprint(*sleeps) != fmt.Sprint(want) {
		t.Fatalf("sleeps = %v", *sleeps)
	}
}

func TestHTTPRetriesTruncatedBody(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// Promise more than is sent, then drop the connection.
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"value":[`)
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("no hijacker")
				return
			}
			conn, _, _ := hj.Hijack()
			conn.Close()
			return
		}
		fmt.Fprint(w, `{"value":[1,2]}`)
	}))
	defer srv.Close()
	_, sleep := recordSleeps()
	h := &HTTP{Source: "Test", Sleep: sleep}
	var out struct{ Value []int }
	if err := h.GetJSON(context.Background(), srv.URL, nil, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Value) != 2 || calls.Load() != 2 {
		t.Fatalf("value=%v calls=%d", out.Value, calls.Load())
	}
}

func TestHTTPTruncatedBodyExhaustedMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{`)
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	defer srv.Close()
	_, sleep := recordSleeps()
	h := &HTTP{Source: "Test", Retries: 1, Sleep: sleep}
	err := h.GetJSON(context.Background(), srv.URL, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "incomplete response") {
		t.Fatalf("err = %v", err)
	}
}

func TestHTTPStatusHintsAndDetail(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   string
	}{
		{401, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret"}`, "Test: credentials were rejected — AADSTS7000215: Invalid client secret"},
		{403, `{"error":{"code":"Forbidden","message":"Missing role"}}`, "Test: the API client is missing a required permission — Missing role"},
		{400, `{"errors":[{"code":400,"message":"filter is required"}]}`, "Test: HTTP 400 — filter is required"},
		{404, `{"httpStatus":404,"errors":[{"code":"X","description":"not here"}]}`, "Test: HTTP 404 — not here"},
		{400, `not json`, "Test: HTTP 400"},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		h := &HTTP{Source: "Test"}
		err := h.GetJSON(context.Background(), srv.URL, nil, nil)
		srv.Close()
		var ce *Error
		if !errors.As(err, &ce) || ce.Status != tc.status || err.Error() != tc.want {
			t.Errorf("status %d: err = %v, want %q", tc.status, err, tc.want)
		}
	}
}

func TestHTTPNetworkErrorHasNoURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens any more
	_, sleep := recordSleeps()
	h := &HTTP{Source: "Test", Retries: 1, Sleep: sleep}
	err = h.GetJSON(context.Background(), "http://"+addr+"/path?token=abc", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "network error") || strings.Contains(err.Error(), "token=abc") {
		t.Fatalf("err = %v", err)
	}
}

func TestHTTPDoesNotFollowRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect followed with Authorization %q", r.Header.Get("Authorization"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	h := &HTTP{Source: "Test"}
	err := h.GetJSON(context.Background(), srv.URL, Bearer("t0ken"), nil)
	if StatusOf(err) != http.StatusFound {
		t.Fatalf("err = %v", err)
	}
}

func TestHTTPPostFormReplaysBody(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("method %s ct %s", r.Method, r.Header.Get("Content-Type"))
		}
		_ = r.ParseForm()
		if r.PostForm.Get("client_id") != "abc" {
			t.Errorf("form = %v", r.PostForm)
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"access_token":"x"}`)
	}))
	defer srv.Close()
	_, sleep := recordSleeps()
	h := &HTTP{Source: "Test", Sleep: sleep}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if _, err := h.PostForm(context.Background(), srv.URL, url.Values{"client_id": {"abc"}}, nil, &out); err != nil || out.AccessToken != "x" {
		t.Fatalf("err=%v out=%v", err, out)
	}
}

func TestHTTPContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	h := &HTTP{Source: "Test", Sleep: func(ctx context.Context, d time.Duration) error { cancel(); return ctx.Err() }}
	if err := h.GetJSON(ctx, srv.URL, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestMapLimit(t *testing.T) {
	var inFlight, peak atomic.Int32
	var mu sync.Mutex
	done := map[int]bool{}
	err := MapLimit(context.Background(), 40, 4, func(ctx context.Context, i int) error {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		inFlight.Add(-1)
		mu.Lock()
		done[i] = true
		mu.Unlock()
		return nil
	})
	if err != nil || len(done) != 40 || peak.Load() > 4 {
		t.Fatalf("err=%v done=%d peak=%d", err, len(done), peak.Load())
	}

	boom := errors.New("boom")
	var ran atomic.Int32
	err = MapLimit(context.Background(), 100, 2, func(ctx context.Context, i int) error {
		ran.Add(1)
		if i == 3 {
			return boom
		}
		return nil
	})
	if !errors.Is(err, boom) || ran.Load() >= 100 {
		t.Fatalf("err=%v ran=%d", err, ran.Load())
	}
	if err := MapLimit(context.Background(), 0, 3, nil); err != nil {
		t.Fatal(err)
	}
}

func TestTokenCacheReuseAndReset(t *testing.T) {
	var tc TokenCache
	calls := 0
	fetch := func(context.Context) (string, time.Duration, error) {
		calls++
		return fmt.Sprintf("tok%d", calls), 10 * time.Minute, nil
	}
	now := time.Now()
	a, _ := tc.Get(context.Background(), now, fetch)
	b, _ := tc.Get(context.Background(), now.Add(5*time.Minute), fetch)
	c, _ := tc.Get(context.Background(), now.Add(9*time.Minute+30*time.Second), fetch) // < 1 min left
	tc.Reset()
	d, _ := tc.Get(context.Background(), now.Add(9*time.Minute+30*time.Second), fetch)
	if a != "tok1" || b != "tok1" || c != "tok2" || d != "tok3" {
		t.Fatalf("%s %s %s %s", a, b, c, d)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", &tc, &tc), "tok") {
		t.Fatal("token printed")
	}
}

func TestScrub(t *testing.T) {
	err := &Error{Source: "X", Status: 401, Msg: "bad secret s3cr3t+/= and s3cr3t%2B%2F%3D"}
	got := Scrub(err, "s3cr3t+/=", "")
	if strings.Contains(got.Error(), "s3cr3t") || StatusOf(got) != 401 {
		t.Fatalf("got %v", got)
	}
	plain := Scrub(errors.New("pw hunter22 leaked"), "hunter22")
	if plain.Error() != "pw [redacted] leaked" {
		t.Fatal(plain)
	}
	if Scrub(nil, "x") != nil || !errors.Is(Scrub(context.Canceled, "x"), context.Canceled) {
		t.Fatal("nil/ctx")
	}
}

func TestHelpers(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 4512: "4,512", 1234567: "1,234,567", -1500: "-1,500"} {
		if got := FormatCount(n); got != want {
			t.Errorf("FormatCount(%d) = %q", n, got)
		}
	}
	for in, ok := range map[string]bool{
		"https://acme.jamfcloud.com/": true, "http://127.0.0.1:8080": true, "http://localhost:1": true,
		"http://acme.jamfcloud.com": false, "ftp://x": false, "https://user:pw@x.com": false, "": false,
	} {
		_, err := CheckBaseURL(in)
		if (err == nil) != ok || (err != nil && !errors.Is(err, core.ErrInvalid)) {
			t.Errorf("CheckBaseURL(%q) err=%v", in, err)
		}
	}
	if u, _ := CheckBaseURL("https://acme.jamfcloud.com//"); u != "https://acme.jamfcloud.com" {
		t.Error(u)
	}
	if !SameOrigin("https://a.com/x", "https://A.com/y?z") || SameOrigin("https://a.com", "https://b.com") {
		t.Error("SameOrigin")
	}
	var texts []string
	p := NewProgress(func(s string) { texts = append(texts, s) })
	p.Set("hosts", "Hosts 1")
	p.Set("apps", "Apps 2")
	p.Set("hosts", "")
	if strings.Join(texts, "|") != "Hosts 1|Hosts 1 · Apps 2|Apps 2" {
		t.Fatal(texts)
	}
}
