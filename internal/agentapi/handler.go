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
	// Locks serves the remote lock paths (nil -> 501; agents skip the lock
	// check then).
	Locks core.RemoteLockService
	CA    pki.CA // required (Verify + template check)
	// ClientCerts extracts the client certificate (TLS or trusted-proxy
	// header mode), the same Extractor the MDM endpoints use.
	ClientCerts identity.Extractor
	// ClientIP returns the client address for the enroll rate limit (nil ->
	// host of RemoteAddr). The server passes the API's ClientIP function.
	ClientIP func(*http.Request) string
	Log      *slog.Logger
	// Clock is the time source for certificate expiry decisions (nil ->
	// the system clock; tests pass the CA's clock).
	Clock core.Clock
	// ComplianceScript returns the check script of a baseline for a macOS
	// major version (nil -> compliance-script answers 204).
	ComplianceScript func(baseline, macos string) (string, error)
}

// templateVerifier is implemented by pki.LocalCA.
type templateVerifier interface {
	VerifyTemplate(ctx context.Context, cert *x509.Certificate, tmpl core.CertTemplate) error
}

// relaxedVerifier is implemented by pki.LocalCA (optional: without it every
// route is strict and 401s carry no reason).
type relaxedVerifier interface {
	VerifyTemplateAllowExpired(ctx context.Context, cert *x509.Certificate, tmpl core.CertTemplate) error
	VerifyIssued(ctx context.Context, cert *x509.Certificate, tmpl core.CertTemplate) error
}

// certLifecycle is implemented by *Service: why a genuine agent
// certificate is refused, recovery from a lost renewal response, and the
// remote lock gate of expired-certificate renewals.
type certLifecycle interface {
	AgentStatusByCertFingerprint(ctx context.Context, fingerprint string) (status core.AgentStatus, found bool, err error)
	// AgentByCommonName returns the active agent named by an agent
	// certificate CN (nil when none).
	AgentByCommonName(ctx context.Context, cn string) (*core.Agent, error)
	// PreviousCertAgent returns the agent when fingerprint is its
	// immediately previous certificate and the current one was never used
	// (a lost renewal response); nil otherwise.
	PreviousCertAgent(ctx context.Context, fingerprint, cn string) (*core.Agent, error)
	// RemoteLockEngagedOn reports whether the device has an active or
	// unconfirmed remote lock.
	RemoteLockEngagedOn(ctx context.Context, deviceID string) (bool, error)
}

// 401 reason codes on the remote lock routes and renew, for a certificate
// this CA really issued to an agent. Informational (logged by the agent):
// nothing on the computer acts on them.
const (
	ReasonAgentRevoked   = "agent_revoked"
	ReasonAgentUnknown   = "agent_unknown"
	ReasonCertSuperseded = "cert_superseded" // the agent renewed; this is its old certificate
)

// MaxExpiredCertAge bounds how long after expiry an agent certificate is
// still accepted on the allowExpired routes.
const MaxExpiredCertAge = 365 * 24 * time.Hour

type renewCertKey struct{}

// renewCert is the certificate a renew request authenticated with:
// Renew re-checks it under the service mutex (two renewals racing with the
// same certificate: only one wins).
type renewCert struct {
	fingerprint string
	previous    bool // the agent's previous certificate (lost renewal response)
}

func renewCertOf(ctx context.Context) (renewCert, bool) {
	v, ok := ctx.Value(renewCertKey{}).(renewCert)
	return v, ok
}

// Enroll rate limits (doc.go: 10/min per client IP and per token).
const (
	EnrollPerIPPerMinute    = 10
	EnrollPerTokenPerMinute = 10
)

// Per-agent rate limits of the authenticated calls: AgentCallsPerMinute
// over all of them (fixed one-minute window), and for POST inventory a
// token bucket of InventoryBurst uploads refilled with InventoryPerMinute
// (the policy's shortest inventory interval is MinInventoryIntervalSeconds;
// the burst covers the upload at agent start and a retry). Excess calls
// answer 429 with Retry-After.
const (
	AgentCallsPerMinute = 60
	InventoryPerMinute  = 1
	InventoryBurst      = 3
)

// Handler serves the agent API.
type Handler struct {
	cfg      HandlerConfig
	verifier templateVerifier
	relaxed  relaxedVerifier // nil: strict everywhere
	ipLimit  *limiter
	tokLimit *limiter
	// callLimit / invLimit: per agent ID.
	callLimit *limiter
	invLimit  *bucket
	now       func() time.Time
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
	rv, _ := cfg.CA.(relaxedVerifier)
	now := time.Now
	if cfg.Clock != nil {
		now = cfg.Clock.Now
	}
	return &Handler{cfg: cfg, verifier: tv, relaxed: rv, ipLimit: newLimiter(EnrollPerIPPerMinute, time.Minute),
		tokLimit: newLimiter(EnrollPerTokenPerMinute, time.Minute), callLimit: newLimiter(AgentCallsPerMinute, time.Minute),
		invLimit: newBucket(InventoryBurst, time.Minute/InventoryPerMinute), now: now}, nil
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
	agent, ok := h.authenticate(w, r, route)
	if !ok {
		return
	}
	if !h.callLimit.allow(agent.ID, h.now()) || (path == core.PathAgentInventory &&
		!h.invLimit.allow(agent.ID, h.now())) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	ctx := core.WithActor(r.Context(), agentActor(agent.ID))
	r = r.WithContext(ctx)
	route.serve(h, w, r, agent, id)
}

type route struct {
	method string
	serve  func(h *Handler, w http.ResponseWriter, r *http.Request, a *core.Agent, id string)
	// allowExpired: an expired (otherwise valid) agent certificate is
	// accepted. Only the remote lock check / report and renew: a locked PC
	// that was offline longer than its certificate lifetime must still get
	// its lock and renew; every other route stays strict.
	allowExpired bool
	// reasons: a 401 for a genuine agent certificate says why
	// (ReasonAgentRevoked / ReasonAgentUnknown / ReasonCertSuperseded).
	reasons bool
	// renew: the renew route. An expired certificate is accepted only while
	// the agent's device has an engaged remote lock, and the immediately
	// previous certificate may renew while the current one was never used.
	renew bool
}

var (
	routeRenew         = route{method: http.MethodPost, serve: (*Handler).renew, allowExpired: true, reasons: true, renew: true}
	routeHeartbeat     = route{method: http.MethodPost, serve: (*Handler).heartbeat}
	routeInventory     = route{method: http.MethodPost, serve: (*Handler).inventory}
	routePolicy        = route{method: http.MethodGet, serve: (*Handler).policy}
	routeCompliance    = route{method: http.MethodGet, serve: (*Handler).complianceScript}
	routeNotifications = route{method: http.MethodGet, serve: (*Handler).notifications}
	routeAck           = route{method: http.MethodPost, serve: (*Handler).ack}
	routeAction        = route{method: http.MethodPost, serve: (*Handler).action}
	routeLock          = route{method: http.MethodGet, serve: (*Handler).lockInstruction, allowExpired: true, reasons: true}
	routeLockResult    = route{method: http.MethodPost, serve: (*Handler).lockResult, allowExpired: true, reasons: true}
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
	case core.PathAgentComplianceScript:
		return routeCompliance, "", true
	case core.PathAgentNotifications:
		return routeNotifications, "", true
	case core.PathAgentLock:
		return routeLock, "", true
	}
	if rest, ok := strings.CutPrefix(path, core.PathAgentLock+"/"); ok {
		id, verb, ok := strings.Cut(rest, "/")
		if !ok || verb != "result" || id == "" || len(id) > 128 {
			return route{}, "", false
		}
		return routeLockResult, id, true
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
// is a bare 401 (no detail), except on rt.reasons routes for a certificate
// that this CA really issued to an agent: then the code says whether that
// agent is revoked or unknown (no secret: the caller holds that agent's key).
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request, rt route) (*core.Agent, bool) {
	var cert *x509.Certificate
	deny := func(reason string, err error) (*core.Agent, bool) {
		h.cfg.Log.Debug("agentapi: unauthorized", "reason", reason, "err", err, "path", r.URL.Path)
		writeError(w, http.StatusUnauthorized, h.denyCode(r.Context(), rt, cert), "unauthorized")
		return nil, false
	}
	cert, err := h.cfg.ClientCerts.ClientCert(r)
	if err != nil || cert == nil {
		cert = nil
		return deny("no certificate", err)
	}
	lc, _ := h.cfg.Agents.(certLifecycle)
	if rt.allowExpired && h.relaxed != nil {
		if err := h.relaxed.VerifyTemplateAllowExpired(r.Context(), cert, core.CertTemplateAgentIdentity); err != nil {
			// A lost renewal response: the agent still has its previous
			// certificate (revoked by the renewal) and may renew with it while
			// the new one was never used.
			if rt.renew && lc != nil && h.relaxed.VerifyIssued(r.Context(), cert, core.CertTemplateAgentIdentity) == nil {
				if a, perr := lc.PreviousCertAgent(r.Context(), core.CertFingerprint(cert.Raw), cert.Subject.CommonName); perr == nil && a != nil {
					if h.now().After(cert.NotAfter) {
						// Same rules as for the current certificate: an expired
						// certificate renews only for a locked device, < 1 year.
						if h.expiredTooLong(cert) {
							return deny("previous certificate expired too long ago", nil)
						}
						if engaged, lerr := lc.RemoteLockEngagedOn(r.Context(), a.DeviceID); lerr != nil || !engaged {
							return deny("expired previous certificate, device not locked", lerr)
						}
					}
					*r = *r.WithContext(context.WithValue(r.Context(), renewCertKey{}, renewCert{fingerprint: core.CertFingerprint(cert.Raw), previous: true}))
					h.cfg.Log.Info("agentapi: renewal with the previous certificate (lost renewal response)", "agent", a.ID)
					return a, true
				}
			}
			return deny("verify (expired allowed)", err)
		}
	} else {
		if err := h.cfg.CA.Verify(r.Context(), cert); err != nil {
			return deny("verify", err)
		}
		if err := h.verifier.VerifyTemplate(r.Context(), cert, core.CertTemplateAgentIdentity); err != nil {
			return deny("template", err)
		}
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
	if rt.renew {
		*r = *r.WithContext(context.WithValue(r.Context(), renewCertKey{}, renewCert{fingerprint: core.CertFingerprint(cert.Raw)}))
	}
	if h.now().After(cert.NotAfter) { // expired: only on allowExpired routes (checked above)
		if h.expiredTooLong(cert) {
			return deny("certificate expired more than a year ago", nil)
		}
		if rt.renew {
			// An expired certificate renews only to keep a locked PC
			// manageable; any other agent re-enrolls with a token.
			engaged := false
			if lc != nil {
				var lerr error
				if engaged, lerr = lc.RemoteLockEngagedOn(r.Context(), a.DeviceID); lerr != nil {
					h.cfg.Log.Error("agentapi: remote lock check", "err", lerr)
					engaged = false
				}
			}
			if !engaged {
				return deny("expired certificate, device not locked", nil)
			}
		}
	}
	return a, true
}

func (h *Handler) expiredTooLong(cert *x509.Certificate) bool {
	return h.now().Sub(cert.NotAfter) > MaxExpiredCertAge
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

// complianceScript serves the policy baseline's check script for the
// agent's macOS version (204: compliance checks off or not a Mac).
func (h *Handler) complianceScript(w http.ResponseWriter, r *http.Request, a *core.Agent, _ string) {
	p, err := h.cfg.Agents.Policy(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	macos := strings.SplitN(strings.TrimSpace(r.URL.Query().Get("macos")), ".", 2)[0]
	if h.cfg.ComplianceScript == nil || p.ComplianceBaseline == "" || a.Platform != core.PlatformMacOS || macos == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	text, err := h.cfg.ComplianceScript(p.ComplianceBaseline, macos)
	if errors.Is(err, core.ErrInvalid) {
		w.WriteHeader(http.StatusNoContent) // unsupported macOS version
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, text)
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

// lockInstruction answers GET PathAgentLock?applied=<lock id>.
func (h *Handler) lockInstruction(w http.ResponseWriter, r *http.Request, a *core.Agent, _ string) {
	if h.cfg.Locks == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "not implemented")
		return
	}
	in, err := h.cfg.Locks.Instruction(r.Context(), a.ID, r.URL.Query().Get("applied"))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, in)
}

// lockResult records POST PathAgentLock/{id}/result.
func (h *Handler) lockResult(w http.ResponseWriter, r *http.Request, a *core.Agent, id string) {
	if h.cfg.Locks == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "not implemented")
		return
	}
	var rep core.AgentLockReport
	if !decodeBody(w, r, &rep) {
		return
	}
	if _, err := h.cfg.Locks.Report(r.Context(), a.ID, id, rep); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// denyCode is the 401 code: "unauthorized", or on rt.reasons routes a
// reason for a genuine agent certificate (issued by this CA with the agent
// template) whose agent is revoked or no longer exists.
func (h *Handler) denyCode(ctx context.Context, rt route, cert *x509.Certificate) string {
	if !rt.reasons || cert == nil || h.relaxed == nil {
		return "unauthorized"
	}
	lookup, ok := h.cfg.Agents.(certLifecycle)
	if !ok || h.relaxed.VerifyIssued(ctx, cert, core.CertTemplateAgentIdentity) != nil {
		return "unauthorized"
	}
	status, found, err := lookup.AgentStatusByCertFingerprint(ctx, core.CertFingerprint(cert.Raw))
	switch {
	case err != nil:
		return "unauthorized"
	case !found:
		// No agent has this certificate any more. If the agent its CN names
		// is active, the certificate was superseded by a renewal: not final.
		if a, err := lookup.AgentByCommonName(ctx, cert.Subject.CommonName); err == nil && a != nil {
			return ReasonCertSuperseded
		}
		return ReasonAgentUnknown
	case status == core.AgentStatusRevoked:
		return ReasonAgentRevoked
	}
	return "unauthorized"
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
	// Bound what decoding may allocate before decoding: element counts
	// and string lengths (an 8 MiB body of "{}," is 2.8 million elements).
	if err := checkJSONBounds(raw, core.MaxAgentRequestArrayItems, core.MaxAgentJSONStringBytes); err != nil {
		return err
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

// maxJSONDepth bounds the nesting of an agent request body.
const maxJSONDepth = 32

// checkJSONBounds scans a JSON text without allocating and refuses it
// (errTooLarge) when an array has more than maxItems elements or a string
// is longer than maxString bytes (raw), and (errMalformed) when it nests
// deeper than maxJSONDepth. Syntax errors are left to the decoder.
func checkJSONBounds(raw []byte, maxItems, maxString int) error {
	type level struct {
		array bool
		n     int
		value bool // the current array element has started
	}
	var stack [maxJSONDepth + 1]level
	depth := 0
	startValue := func() error {
		if depth == 0 {
			return nil
		}
		l := &stack[depth-1]
		if l.array && !l.value {
			l.value = true
			l.n++
			if l.n > maxItems {
				return fmt.Errorf("%w: more than %d elements in an array", errTooLarge, maxItems)
			}
		}
		return nil
	}
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; c {
		case ' ', '\t', '\r', '\n', ':':
		case ',':
			if depth > 0 {
				stack[depth-1].value = false
			}
		case '[', '{':
			if err := startValue(); err != nil {
				return err
			}
			if depth == maxJSONDepth {
				return fmt.Errorf("%w: nested too deeply", errMalformed)
			}
			stack[depth] = level{array: c == '['}
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case '"':
			if err := startValue(); err != nil {
				return err
			}
			start := i
			for i++; i < len(raw) && raw[i] != '"'; i++ {
				if raw[i] == '\\' {
					i++
				}
			}
			if i-start-1 > maxString {
				return fmt.Errorf("%w: a string is longer than %d bytes", errTooLarge, maxString)
			}
		default:
			if err := startValue(); err != nil {
				return err
			}
		}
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

// bucket is a per-key token bucket: capacity tokens, one more every refill.
type bucket struct {
	mu       sync.Mutex
	capacity float64
	refill   time.Duration
	keys     map[string]*tokens
	swept    time.Time
}

type tokens struct {
	n    float64
	last time.Time
}

func newBucket(capacity int, refill time.Duration) *bucket {
	return &bucket{capacity: float64(capacity), refill: refill, keys: map[string]*tokens{}}
}

func (b *bucket) allow(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	full := time.Duration(b.capacity) * b.refill
	if now.Sub(b.swept) > full {
		for k, t := range b.keys {
			if now.Sub(t.last) >= full {
				delete(b.keys, k) // refilled completely: same as absent
			}
		}
		b.swept = now
	}
	t := b.keys[key]
	if t == nil {
		t = &tokens{n: b.capacity, last: now}
		b.keys[key] = t
	} else if el := now.Sub(t.last); el > 0 {
		t.n = min(b.capacity, t.n+float64(el)/float64(b.refill))
		t.last = now
	}
	if t.n < 1 {
		return false
	}
	t.n--
	return true
}
