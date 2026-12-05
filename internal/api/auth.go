package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SessionCookieName is the console session cookie. The __Host- prefix makes
// browsers insist on Secure, Path=/ and no Domain attribute.
const SessionCookieName = "__Host-ordinode_session"

// CSRF defense in depth for cookie-authenticated, state-changing requests
// (on top of SameSite=Strict): this header must be present with this value,
// and Origin (or Referer) must be the server's own origin.
const (
	csrfHeader = "X-Requested-With"
	csrfValue  = "ordinode"
)

// Paths of the sign-in endpoints.
const (
	pathAuthLogin    = core.PathAPIPrefix + "auth/login"
	pathAuthLogout   = core.PathAPIPrefix + "auth/logout"
	pathAuthSetup    = core.PathAPIPrefix + "auth/setup"
	pathAuthPassword = core.PathAPIPrefix + "auth/password"
	pathAuthMe       = core.PathAPIPrefix + "auth/me"
)

// genericLoginFailure is the only message a failed sign-in ever gets.
const genericLoginFailure = "invalid username or password"

// Kinds of authenticated callers.
const (
	kindBootstrap = "bootstrap"
	kindAPIToken  = "api_token"
	kindSession   = "session"
)

// principal is the authenticated caller of a request.
type principal struct {
	kind     string
	actor    string
	user     *core.User    // kindSession only
	session  *core.Session // kindSession only
	readOnly bool          // kindAPIToken: a read-only token acts as a viewer
}

// role is the effective role: API tokens and the bootstrap token act as
// admins (API token management aside, see canManageTokens).
func (p *principal) role() core.Role {
	if p != nil && p.kind == kindSession && p.user != nil {
		return p.user.Role
	}
	if p != nil && p.readOnly {
		return core.RoleViewer
	}
	return core.RoleAdmin
}

// isAdminUserOrBootstrap: may manage API tokens and console users.
func (p *principal) isAdminUserOrBootstrap() bool {
	if p == nil {
		return false
	}
	return p.kind == kindBootstrap || (p.kind == kindSession && p.user != nil && p.user.Role == core.RoleAdmin)
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p *principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(r *http.Request) *principal {
	p, _ := r.Context().Value(principalKey{}).(*principal)
	return p
}

var (
	errMissingAuth = fmt.Errorf("missing bearer token or session: %w", core.ErrUnauthorized)
	errBadAuth     = fmt.Errorf("invalid bearer token: %w", core.ErrUnauthorized)
	errBadSession  = fmt.Errorf("session expired or invalid; sign in again: %w", core.ErrUnauthorized)
)

// authenticate resolves the request's credentials: a bearer token
// (bootstrap or API token) when an Authorization header is present,
// otherwise the session cookie.
func (a *API) authenticate(r *http.Request) (*principal, error) {
	if hdr := r.Header.Get("Authorization"); hdr != "" {
		return a.authenticateBearer(r.Context(), hdr)
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" && a.users() != nil {
		u, s, err := a.users().ValidateSession(r.Context(), c.Value)
		if err != nil {
			if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrNotFound) {
				return nil, errBadSession
			}
			return nil, err
		}
		return &principal{kind: kindSession, actor: core.UserActor(u.ID), user: u, session: s}, nil
	}
	return nil, errMissingAuth
}

func (a *API) authenticateBearer(ctx context.Context, hdr string) (*principal, error) {
	scheme, secret, ok := strings.Cut(hdr, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, errMissingAuth
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errMissingAuth
	}
	if a.hasBootstrap {
		sum := sha256.Sum256([]byte(secret))
		if subtle.ConstantTimeCompare(sum[:], a.bootstrapHash[:]) == 1 {
			return &principal{kind: kindBootstrap, actor: actorBootstrap}, nil
		}
	}
	tok, err := a.cfg.Services.APITokens.Authenticate(ctx, secret)
	if err != nil {
		if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrNotFound) {
			return nil, errBadAuth
		}
		return nil, err
	}
	if tok == nil {
		return nil, errBadAuth
	}
	return &principal{kind: kindAPIToken, actor: actorTokenPrefix + tok.ID, readOnly: tok.ReadOnly}, nil
}

// users returns the user service (nil when sign-in is not configured).
func (a *API) users() core.UserService { return a.cfg.Services.Users }

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// viewerMayWrite lists the state-changing endpoints a viewer may call: the
// ones about their own account, and reporting a knowledge-base search that
// found no article.
func viewerMayWrite(path string) bool {
	return path == pathAuthPassword || path == pathAuthLogout || path == pathKBUnmatched
}

// ---------------------------------------------------------------------------
// CSRF

// normOrigin renders scheme://host[:port] in lowercase without default
// ports; "" if u is not an absolute http(s) URL.
func normOrigin(u *url.URL) string {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func parseOrigin(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return normOrigin(u)
}

// requestOrigins are the origins this server accepts as its own: the one
// of Config.ServerURL and the one of the request's Host header.
func (a *API) sameOrigin(r *http.Request, origin string) bool {
	if origin == "" {
		return false
	}
	if a.serverOrigin != "" && origin == a.serverOrigin {
		return true
	}
	if r.Host == "" {
		return false
	}
	schemes := []string{"https"}
	if r.TLS == nil {
		// Behind a TLS-terminating proxy the browser uses https; plain
		// http only for local development.
		schemes = append(schemes, "http")
	}
	for _, sc := range schemes {
		if origin == parseOrigin(sc+"://"+r.Host) {
			return true
		}
	}
	return false
}

// checkCSRF enforces the custom header and the same-origin check.
func (a *API) checkCSRF(r *http.Request) error {
	if r.Header.Get(csrfHeader) != csrfValue {
		return fmt.Errorf("cookie-authenticated requests must send the header %s: %s", csrfHeader, csrfValue)
	}
	return a.checkOrigin(r, true)
}

// checkOrigin requires Origin (or, if absent, Referer) to be this server.
// When required is false, a request carrying neither header passes.
func (a *API) checkOrigin(r *http.Request, required bool) error {
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		if required {
			return errors.New("cross-site request check failed: no Origin or Referer header")
		}
		return nil
	}
	if !a.sameOrigin(r, parseOrigin(src)) {
		return errors.New("cross-site request check failed: Origin does not match this server")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Cookies

func setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	maxAge := int(math.Ceil(time.Until(expires).Seconds()))
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookieName, Value: token, Path: "/",
		Expires: expires.UTC(), MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookieName, Value: "", Path: "/", MaxAge: -1,
		Expires: time.Unix(0, 0).UTC(),
		Secure:  true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// ---------------------------------------------------------------------------
// Client IP and sign-in rate limiting

// remoteIP is the default Config.ClientIP: the host part of RemoteAddr.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *API) clientIP(r *http.Request) string {
	if a.cfg.ClientIP != nil {
		if ip := a.cfg.ClientIP(r); ip != "" {
			return ip
		}
	}
	return remoteIP(r)
}

// DefaultLoginRateLimit is the number of sign-in attempts per minute per
// client IP (token bucket with the same burst).
const DefaultLoginRateLimit = 10

// rateLimiter is an in-memory token bucket per key.
type rateLimiter struct {
	mu        sync.Mutex
	rate      float64 // tokens per second
	burst     float64
	buckets   map[string]*bucket
	now       func() time.Time
	lastPrune time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// maxBuckets bounds memory; beyond it, full buckets are pruned and, if that
// is not enough, the table is reset.
const maxBuckets = 100_000

func newRateLimiter(perMinute int) *rateLimiter {
	if perMinute <= 0 {
		perMinute = DefaultLoginRateLimit
	}
	return &rateLimiter{
		rate: float64(perMinute) / 60, burst: float64(perMinute),
		buckets: map[string]*bucket{}, now: time.Now,
	}
}

// allow takes one token for key. When none is left it returns false and
// how long until the next token.
func (l *rateLimiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastPrune) > time.Minute || len(l.buckets) >= maxBuckets {
		l.prune(now)
	}
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = math.Min(l.burst, b.tokens+el*l.rate)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	return false, wait
}

func (l *rateLimiter) prune(now time.Time) {
	l.lastPrune = now
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= maxBuckets {
		l.buckets = map[string]*bucket{}
	}
}

// retryAfter sets the Retry-After header (whole seconds, at least 1).
func retryAfter(w http.ResponseWriter, d time.Duration) {
	secs := int64(math.Ceil(d.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
}
