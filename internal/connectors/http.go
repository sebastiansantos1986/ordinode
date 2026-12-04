package connectors

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Error is a connector failure. Status is the HTTP status (0 = network).
// Messages never contain credentials or tokens.
type Error struct {
	Source string
	Status int
	Msg    string
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Source, e.Msg) }

// StatusOf returns the HTTP status of a connector error (0 when err is not
// an *Error or was a network failure).
func StatusOf(err error) int {
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Status
	}
	return 0
}

// HTTP is the retrying JSON client shared by the connectors.
type HTTP struct {
	Client  *http.Client // nil -> http.DefaultClient
	Source  string       // label used in errors ("Intune", "Jamf", "CrowdStrike")
	Retries int          // 0 -> 4
	// Once disables retries (writes that must not run twice).
	Once    bool
	Timeout time.Duration
	// Sleep is replaced in tests (nil -> time.Sleep honouring ctx).
	Sleep func(ctx context.Context, d time.Duration) error
}

const (
	defaultRetries  = 4
	defaultTimeout  = 180 * time.Second // covers the whole request incl. the body (large pages)
	maxRetryAfter   = 60 * time.Second
	maxBackoff      = 15 * time.Second
	maxResponseBody = 512 << 20
	maxDetail       = 200
)

func (h *HTTP) source() string {
	if h.Source == "" {
		return "connector"
	}
	return h.Source
}

func (h *HTTP) retries() int {
	if h.Once {
		return 0
	}
	if h.Retries <= 0 {
		return defaultRetries
	}
	return h.Retries
}

func (h *HTTP) timeout() time.Duration {
	if h.Timeout <= 0 {
		return defaultTimeout
	}
	return h.Timeout
}

// client returns a copy of the configured client that never follows
// redirects: vendor APIs do not redirect, and following one could send the
// bearer token (or the token request body) to another host.
func (h *HTTP) client() *http.Client {
	var c http.Client
	if h.Client != nil {
		c = *h.Client
	} else {
		c = *http.DefaultClient
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func (h *HTTP) sleep(ctx context.Context, d time.Duration) error {
	if h.Sleep != nil {
		return h.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func backoff(attempt int) time.Duration {
	d := time.Second << attempt
	if d > maxBackoff || d <= 0 {
		return maxBackoff
	}
	return d
}

// retryAfter parses a Retry-After header (delta seconds or HTTP date).
func retryAfter(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if n, err := strconv.ParseFloat(v, 64); err == nil {
		if n <= 0 {
			return 0, false
		}
		d := time.Duration(n * float64(time.Second))
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return 0, false
		}
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	return 0, false
}

// Do sends req with retries (429/5xx/network/timeouts) and returns the
// response with its body fully read (so truncated bodies are retried).
// Non-2xx after retries -> *Error with the 401/403 hints; the response and
// body are still returned so callers can inspect headers.
func (h *HTTP) Do(ctx context.Context, req *http.Request) (*http.Response, []byte, error) {
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return nil, nil, &Error{Source: h.source(), Msg: "request body cannot be replayed"}
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	client := h.client()
	retries := h.retries()
	timeout := h.timeout()
	for attempt := 0; ; attempt++ {
		resp, body, err := h.once(ctx, client, req, timeout)
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			if attempt >= retries {
				return nil, nil, &Error{Source: h.source(), Msg: networkMessage(err, resp != nil, timeout, retries)}
			}
			if serr := h.sleep(ctx, backoff(attempt+1)); serr != nil {
				return nil, nil, serr
			}
			continue
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt < retries {
			wait, ok := retryAfter(resp.Header.Get("Retry-After"))
			if !ok {
				wait = backoff(attempt + 1)
			}
			if serr := h.sleep(ctx, wait); serr != nil {
				return nil, nil, serr
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return resp, body, &Error{Source: h.source(), Status: resp.StatusCode, Msg: statusMessage(resp.StatusCode, body)}
		}
		return resp, body, nil
	}
}

// once performs one attempt. A non-nil resp with an error means the body
// could not be read completely.
func (h *HTTP) once(ctx context.Context, client *http.Client, req *http.Request, timeout time.Duration) (*http.Response, []byte, error) {
	actx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := req.Clone(actx)
	if req.GetBody != nil {
		b, err := req.GetBody()
		if err != nil {
			return nil, nil, err
		}
		r.Body = b
	}
	resp, err := client.Do(r)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return resp, nil, err
	}
	if len(body) > maxResponseBody {
		return resp, nil, errors.New("response larger than 512 MiB")
	}
	return resp, body, nil
}

func networkMessage(err error, partial bool, timeout time.Duration, retries int) string {
	timedOut := errors.Is(err, context.DeadlineExceeded)
	var ue *url.Error
	if errors.As(err, &ue) {
		timedOut = timedOut || ue.Timeout()
		err = ue.Err // drop the URL: never echo request details
	}
	secs := int(timeout / time.Second)
	switch {
	case timedOut && partial:
		return fmt.Sprintf("download took longer than %ds after %d attempts (slow network or very large page)", secs, retries+1)
	case timedOut:
		return fmt.Sprintf("no response within %ds after %d attempts (slow network or very large page)", secs, retries+1)
	case partial:
		return fmt.Sprintf("incomplete response (%v)", err)
	default:
		return fmt.Sprintf("network error (%v)", err)
	}
}

func statusMessage(status int, body []byte) string {
	hint := fmt.Sprintf("HTTP %d", status)
	switch status {
	case http.StatusUnauthorized:
		hint = "credentials were rejected"
	case http.StatusForbidden:
		hint = "the API client is missing a required permission"
	}
	if d := errorDetail(body); d != "" {
		return hint + " — " + d
	}
	return hint
}

// errorDetail extracts the vendor's error text (Graph error.message, OAuth
// error_description, Falcon errors[0].message, Jamf errors[0].description).
func errorDetail(body []byte) string {
	var v struct {
		Error            json.RawMessage `json:"error"`
		ErrorDescription string          `json:"error_description"`
		Errors           []struct {
			Message     string `json:"message"`
			Description string `json:"description"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	var detail string
	var nested struct {
		Message string `json:"message"`
	}
	var plain string
	switch {
	case len(v.Error) > 0 && json.Unmarshal(v.Error, &nested) == nil && nested.Message != "":
		detail = nested.Message
	case v.ErrorDescription != "":
		detail = v.ErrorDescription
	case len(v.Errors) > 0 && v.Errors[0].Message != "":
		detail = v.Errors[0].Message
	case len(v.Errors) > 0 && v.Errors[0].Description != "":
		detail = v.Errors[0].Description
	case len(v.Error) > 0 && json.Unmarshal(v.Error, &plain) == nil:
		detail = plain
	}
	detail = strings.TrimSpace(detail)
	if r := []rune(detail); len(r) > maxDetail {
		detail = string(r[:maxDetail])
	}
	return detail
}

// GetJSON GETs url with headers and decodes the JSON body into v.
func (h *HTTP) GetJSON(ctx context.Context, url string, headers http.Header, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return &Error{Source: h.source(), Msg: "invalid request URL"}
	}
	for k, vals := range headers {
		for _, val := range vals {
			req.Header.Add(k, val)
		}
	}
	_, body, err := h.Do(ctx, req)
	if err != nil {
		return err
	}
	return h.decode(body, v)
}

// PostForm POSTs an application/x-www-form-urlencoded body (OAuth token
// requests: the only writes connectors ever send) and decodes the JSON
// response into v. The response is returned for header inspection.
func (h *HTTP) PostForm(ctx context.Context, url string, form url.Values, headers http.Header, v any) (*http.Response, error) {
	enc := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(enc))
	if err != nil {
		return nil, &Error{Source: h.source(), Msg: "invalid request URL"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, vals := range headers {
		for _, val := range vals {
			req.Header.Add(k, val)
		}
	}
	resp, body, err := h.Do(ctx, req)
	if err != nil {
		return resp, err
	}
	return resp, h.decode(body, v)
}

func (h *HTTP) decode(body []byte, v any) error {
	if v == nil || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return &Error{Source: h.source(), Msg: "invalid JSON response"}
	}
	return nil
}

// BasicAuth returns the value of an Authorization: Basic header.
func BasicAuth(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// Bearer returns headers with Authorization: Bearer token.
func Bearer(token string) http.Header {
	return http.Header{"Authorization": {"Bearer " + token}}
}

// MapLimit runs fn over n items with at most limit in flight; the first
// error cancels the rest and is returned.
func MapLimit(ctx context.Context, n, limit int, fn func(ctx context.Context, i int) error) error {
	if n <= 0 {
		return ctx.Err()
	}
	if limit <= 0 {
		limit = 1
	}
	if limit > n {
		limit = n
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu       sync.Mutex
		next     int
		firstErr error
		wg       sync.WaitGroup
	)
	take := func() (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		if firstErr != nil || next >= n {
			return 0, false
		}
		i := next
		next++
		return i, true
	}
	for w := 0; w < limit; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i, ok := take()
				if !ok {
					return
				}
				if err := ctx.Err(); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				if err := fn(ctx, i); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// TokenCache caches one OAuth access token. Safe for concurrent use; the
// token value is never exposed outside Get.
type TokenCache struct {
	mu      sync.Mutex
	value   string
	expires time.Time
}

// Get returns the cached token while it is valid for at least one more
// minute, otherwise calls fetch (which returns the token and its lifetime).
func (t *TokenCache) Get(ctx context.Context, now time.Time, fetch func(ctx context.Context) (string, time.Duration, error)) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.value != "" && t.expires.After(now.Add(time.Minute)) {
		return t.value, nil
	}
	v, life, err := fetch(ctx)
	if err != nil {
		return "", err
	}
	if life <= 0 {
		life = time.Hour
	}
	t.value, t.expires = v, now.Add(life)
	return v, nil
}

// Reset forgets the token (after a 401 on a data request).
func (t *TokenCache) Reset() {
	t.mu.Lock()
	t.value, t.expires = "", time.Time{}
	t.mu.Unlock()
}

// String never prints the token.
func (t *TokenCache) String() string { return "TokenCache{[redacted]}" }

// Scrub returns err with every occurrence of the given secrets replaced by
// "[redacted]" (defence in depth: vendor error texts are echoed in errors).
// Empty secrets are ignored; nil stays nil. Context errors pass unchanged.
func Scrub(err error, secrets ...string) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	msg := err.Error()
	clean := ScrubString(msg, secrets...)
	if clean == msg {
		return err
	}
	var ce *Error
	if errors.As(err, &ce) {
		return &Error{Source: ce.Source, Status: ce.Status, Msg: ScrubString(ce.Msg, secrets...)}
	}
	return errors.New(clean)
}

// ScrubString replaces each non-empty secret (and its URL/form encodings)
// in s by "[redacted]".
func ScrubString(s string, secrets ...string) string {
	for _, sec := range secrets {
		if len(sec) < 3 {
			continue
		}
		for _, form := range []string{sec, url.QueryEscape(sec), url.PathEscape(sec)} {
			s = strings.ReplaceAll(s, form, "[redacted]")
		}
	}
	return s
}

// FormatCount formats n with thousands separators ("4,512").
func FormatCount(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// Progress joins per-part progress texts ("Devices 500… · Installed apps 10
// of 80 PCs") and reports them to fn. Safe for concurrent use.
type Progress struct {
	mu    sync.Mutex
	fn    func(string)
	order []string
	parts map[string]string
}

// NewProgress returns a Progress reporting to fn (nil -> discard).
func NewProgress(fn func(string)) *Progress {
	return &Progress{fn: fn, parts: map[string]string{}}
}

// Set updates one part ("" clears it) and reports the joined text.
func (p *Progress) Set(part, text string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if _, ok := p.parts[part]; !ok {
		p.order = append(p.order, part)
	}
	p.parts[part] = text
	var out []string
	for _, k := range p.order {
		if v := p.parts[k]; v != "" {
			out = append(out, v)
		}
	}
	fn := p.fn
	joined := strings.Join(out, " · ")
	p.mu.Unlock()
	if fn != nil {
		fn(joined)
	}
}

// CheckBaseURL validates a configured API base URL: https, or http only for
// loopback hosts (test servers). The returned URL has no trailing slash.
func CheckBaseURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: invalid URL", core.ErrInvalid)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return "", fmt.Errorf("%w: URL must use https", core.ErrInvalid)
		}
	default:
		return "", fmt.Errorf("%w: URL must use https", core.ErrInvalid)
	}
	return raw, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.")
}

// SameOrigin reports whether link has the scheme and host of base.
func SameOrigin(base, link string) bool {
	b, err1 := url.Parse(base)
	l, err2 := url.Parse(link)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(b.Scheme, l.Scheme) && strings.EqualFold(b.Host, l.Host)
}
