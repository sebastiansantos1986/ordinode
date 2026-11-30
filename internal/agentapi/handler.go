package agentapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// HandlerConfig configures NewHandler.
type HandlerConfig struct {
	Agents        core.AgentService        // required
	Notifications core.NotificationService // nil -> notification paths answer 501
	CA            pki.CA                   // required (Verify + template check)
	// ClientCerts extracts the client certificate (TLS or trusted-proxy
	// header mode), the same Extractor the MDM endpoints use.
	ClientCerts identity.Extractor
	// ClientIP returns the client address for the enroll rate limit (nil ->
	// host of RemoteAddr). The server passes the API's ClientIP function.
	ClientIP func(*http.Request) string
	Log      *slog.Logger
}

// templateVerifier is implemented by pki.LocalCA.
type templateVerifier interface {
	VerifyTemplate(ctx context.Context, cert *x509.Certificate, tmpl core.CertTemplate) error
}

// Enroll rate limits (doc.go: 10/min per client IP and per token).
const (
	EnrollPerIPPerMinute    = 10
	EnrollPerTokenPerMinute = 10
)

// Handler serves the agent API.
type Handler struct {
	cfg      HandlerConfig
	verifier templateVerifier
	ipLimit  *limiter
	tokLimit *limiter
	now      func() time.Time
}

var _ http.Handler = (*Handler)(nil)

// NewHandler validates cfg (ErrInvalid when Agents or CA is nil, or when
// the CA cannot check certificate templates).
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Agents == nil {
		return nil, fmt.Errorf("agentapi: HandlerConfig.Agents is required: %w", core.ErrInvalid)
	}
	if cfg.CA == nil {
		return nil, fmt.Errorf("agentapi: HandlerConfig.CA is required: %w", core.ErrInvalid)
	}
	tv, ok := cfg.CA.(templateVerifier)
	if !ok {
		return nil, fmt.Errorf("agentapi: the CA must implement VerifyTemplate: %w", core.ErrInvalid)
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Handler{cfg: cfg, verifier: tv, ipLimit: newLimiter(EnrollPerIPPerMinute, time.Minute),
		tokLimit: newLimiter(EnrollPerTokenPerMinute, time.Minute), now: time.Now}, nil
}

// Register mounts the handler on core.PathAgentPrefix (method-less
// pattern; methods are checked per route, 405 otherwise).
func (h *Handler) Register(mux *http.ServeMux) { mux.Handle(core.PathAgentPrefix, h) }

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if h == nil || h.cfg.Agents == nil || h.verifier == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "agent API not configured")
		return
	}
	path := r.URL.Path
	if path == core.PathAgentEnroll {
		if !allowMethod(w, r, http.MethodPost) {
			return
		}
		h.enroll(w, r)
		return
	}
	route, id, ok := matchRoute(path)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if !allowMethod(w, r, route.method) {
		return
	}
	agent, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	ctx := core.WithActor(r.Context(), agentActor(agent.ID))
	r = r.WithContext(ctx)
	route.serve(h, w, r, agent, id)
}

type route struct {
	method string
	serve  func(h *Handler, w http.ResponseWriter, r *http.Request, a *core.Agent, id string)
}

var (
	routeRenew         = route{http.MethodPost, (*Handler).renew}
	routeHeartbeat     = route{http.MethodPost, (*Handler).heartbeat}
	routeInventory     = route{http.MethodPost, (*Handler).inventory}
	routePolicy        = route{http.MethodGet, (*Handler).policy}
	routeNotifications = route{http.MethodGet, (*Handler).notifications}
	routeAck           = route{http.MethodPost, (*Handler).ack}
	routeAction        = route{http.MethodPost, (*Handler).action}
)

// matchRoute maps an authenticated path to its route (and notification ID).
func matchRoute(path string) (route, string, bool) {
	switch path {
	case core.PathAgentRenew:
		return routeRenew, "", true
	case core.PathAgentHeartbeat:
		return routeHeartbeat, "", true
	case core.PathAgentInventory:
		return routeInventory, "", true
	case core.PathAgentPolicy:
		return routePolicy, "", true
	case core.PathAgentNotifications:
		return routeNotifications, "", true
	}
	rest, ok := strings.CutPrefix(path, core.PathAgentNotifications+"/")
	if !ok {
		return route{}, "", false
	}
	id, verb, ok := strings.Cut(rest, "/")
	if !ok || id == "" || strings.Contains(verb, "/") || len(id) > 128 {
		return route{}, "", false
	}
	switch verb {
	case "ack":
		return routeAck, id, true
	case "actions":
		return routeAction, id, true
	}
	return route{}, "", false
}

func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method || (method == http.MethodGet && r.Method == http.MethodHead) {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	return false
}

// authenticate resolves the agent from its client certificate. Any failure
// is a bare 401 (no detail).
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (*core.Agent, bool) {
	deny := func(reason string, err error) (*core.Agent, bool) {
		h.cfg.Log.Debug("agentapi: unauthorized", "reason", reason, "err", err, "path", r.URL.Path)
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return nil, false
	}
	cert, err := h.cfg.ClientCerts.ClientCert(r)
	if err != nil || cert == nil {
		return deny("no certificate", err)
	}
	if err := h.cfg.CA.Verify(r.Context(), cert); err != nil {
		return deny("verify", err)
	}
	if err := h.verifier.VerifyTemplate(r.Context(), cert, core.CertTemplateAgentIdentity); err != nil {
		return deny("template", err)
	}
	a, err := h.cfg.Agents.Identify(r.Context(), core.CertFingerprint(cert.Raw))
	if err != nil {
		if !errors.Is(err, core.ErrUnauthorized) {
			h.cfg.Log.Error("agentapi: identify", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "internal error")
			return nil, false
		}
		return deny("identify", err)
	}
	// Defence in depth: the certificate must be the one bound to the agent.
	if a.CertFingerprint != core.CertFingerprint(cert.Raw) || cert.Subject.CommonName != core.AgentCertCommonName(a.ID) {
		return deny("binding", nil)
	}
	return a, true
}

func (h *Handler) clientIP(r *http.Request) string {
	if h.cfg.ClientIP != nil {
		if ip := h.cfg.ClientIP(r); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (h *Handler) enroll(w http.ResponseWriter, r *http.Request) {
	if !h.ipLimit.allow("ip:"+h.clientIP(r), h.now()) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many enrollment attempts")
		return
	}
	var req core.AgentEnrollRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Token != "" && !h.tokLimit.allow("tok:"+core.HashSecret(req.Token), h.now()) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many enrollment attempts")
		return
	}
	res, err := h.cfg.Agents.Enroll(r.Context(), req)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *Handler) renew(w http.ResponseWriter, r *http.Request, a *core.Agent, _ string) {
	var req core.AgentRenewRequest
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := h.cfg.Agents.Renew(r.Context(), a.ID, req)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) heartbeat(w http.ResponseWriter, r *http.Request, a *core.Agent, _ string) {
	var hb core.AgentHeartbeat
	if !decodeBody(w, r, &hb) {
		return
	}
	res, err := h.cfg.Agents.Heartbeat(r.Context(), a.ID, hb)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) inventory(w http.ResponseWriter, r *http.Request, a *core.Agent, _ string) {
	var inv core.AgentInventory
	if !decodeBody(w, r, &inv) {
		return
	}
	res, err := h.cfg.Agents.Inventory(r.Context(), a.ID, inv)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) policy(w http.ResponseWriter, r *http.Request, _ *core.Agent, _ string) {
	p, err := h.cfg.Agents.Policy(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (h *Handler) notifications(w http.ResponseWriter, r *http.Request, a *core.Agent, _ string) {
	if h.cfg.Notifications == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "not implemented")
		return
	}
	items, err := h.cfg.Notifications.Pending(r.Context(), a.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	if items == nil {
		items = []core.AgentNotification{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) ack(w http.ResponseWriter, r *http.Request, a *core.Agent, id string) {
	if h.cfg.Notifications == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "not implemented")
		return
	}
	// The body is optional ("{}"); it is read (bounded) but not used.
	if r.ContentLength != 0 {
		var ignored map[string]any
		if !decodeBody(w, r, &ignored) {
			return
		}
	}
	if err := h.cfg.Notifications.Ack(r.Context(), a.ID, id); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) action(w http.ResponseWriter, r *http.Request, a *core.Agent, id string) {
	if h.cfg.Notifications == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "not implemented")
		return
	}
	var in core.NotificationActionInput
	if !decodeBody(w, r, &in) {
		return
	}
	act, dup, err := h.cfg.Notifications.RecordAction(r.Context(), a.ID, id, in)
	if err != nil {
		h.fail(w, err)
		return
	}
	status := http.StatusCreated
	if dup {
		status = http.StatusOK
	}
	writeJSON(w, status, act)
}

// fail maps service errors (docs/merge-patchops.md §5.2). Messages of 401
// and 5xx are generic; 401 never says why.
func (h *Handler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, core.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
	case errors.Is(err, core.ErrInvalid):
		writeError(w, http.StatusBadRequest, "bad_request", publicMessage(err))
	case errors.Is(err, core.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, core.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", publicMessage(err))
	case errors.Is(err, core.ErrNotImplemented):
		writeError(w, http.StatusNotImplemented, "not_implemented", "not implemented")
	default:
		h.cfg.Log.Error("agentapi: request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// publicMessage strips the package prefix and the sentinel suffix.
func publicMessage(err error) string {
	m := err.Error()
	m = strings.TrimPrefix(m, "agentapi: ")
	for _, s := range []error{core.ErrInvalid, core.ErrConflict} {
		m = strings.TrimSuffix(m, ": "+s.Error())
	}
	return m
}

// ---------------------------------------------------------------------------
// Bodies

var (
	errTooLarge     = errors.New("request body too large")
	errUnsupported  = errors.New("unsupported media type")
	errMalformed    = errors.New("malformed JSON body")
	errTrailingData = errors.New("unexpected data after the JSON object")
)

// decodeBody reads one JSON object (Content-Type application/json, gzip
// Content-Encoding accepted) of at most core.MaxAgentRequestBytes (after
// decompression) into v. Unknown fields are ignored (agents of different
// versions, doc.go); anything after the object, a non-object top level and
// type mismatches are rejected. Writes the error response and returns false
// on failure.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	err := readJSON(w, r, v)
	switch {
	case err == nil:
		return true
	case errors.Is(err, errTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
	case errors.Is(err, errUnsupported):
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "use Content-Type application/json")
	default:
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	}
	return false
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || mt != "application/json" {
			return errUnsupported
		}
	} else if r.ContentLength != 0 {
		return errUnsupported
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, core.MaxAgentRequestBytes)
	switch enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); enc {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return errTooLarge
			}
			return errMalformed
		}
		defer zr.Close()
		body = zr
	default:
		return errUnsupported
	}
	// Bound the decompressed size too (gzip bombs).
	raw, err := io.ReadAll(io.LimitReader(body, core.MaxAgentRequestBytes+1))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errTooLarge
		}
		return errMalformed
	}
	if len(raw) > core.MaxAgentRequestBytes {
		return errTooLarge
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return fmt.Errorf("%w: expected a JSON object", errMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(v); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			return fmt.Errorf("%w: field %q has the wrong type", errMalformed, te.Field)
		}
		return errMalformed
	}
	if dec.More() {
		return errTrailingData
	}
	if _, err := dec.Token(); err != io.EOF {
		return errTrailingData
	}
	return nil
}

// ErrorBody is the error envelope (same shape as the admin API).
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the content of ErrorBody.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `ClientCertificate realm="ordinode-agent"`)
	}
	writeJSON(w, status, ErrorBody{Error: ErrorDetail{Code: code, Message: msg}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":{"code":"internal","message":"internal error"}}`+"\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// ---------------------------------------------------------------------------
// Rate limiting (fixed one-minute windows, in-process: single replica)

type limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string]*window
	swept  time.Time
}

type window struct {
	start time.Time
	n     int
}

func newLimiter(limit int, d time.Duration) *limiter {
	return &limiter{limit: limit, window: d, hits: map[string]*window{}}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) > l.window {
		for k, w := range l.hits {
			if now.Sub(w.start) >= l.window {
				delete(l.hits, k)
			}
		}
		l.swept = now
	}
	w := l.hits[key]
	if w == nil || now.Sub(w.start) >= l.window {
		l.hits[key] = &window{start: now, n: 1}
		return true
	}
	if w.n >= l.limit {
		return false
	}
	w.n++
	return true
}
