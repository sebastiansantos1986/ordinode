package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Config configures the API.
type Config struct {
	Services *core.Services // required
	// BootstrapToken, if non-empty, is accepted as an admin bearer secret.
	BootstrapToken string
	// ServerURL is the external base URL used for enrollment links.
	ServerURL string
	// Info is returned by GET /api/v1/info (ServerURL is filled from Config).
	Info Info
	Log  *slog.Logger // nil -> slog.Default()

	// ClientIP returns the client address of a request, used for the
	// sign-in rate limit, session records and audit details (nil or "" ->
	// the host of RemoteAddr). Behind a reverse proxy the server supplies
	// one that reads X-Forwarded-For from the trusted proxy only.
	ClientIP func(*http.Request) string
	// LoginRateLimit is the number of sign-in attempts allowed per minute
	// per client IP (0 -> DefaultLoginRateLimit).
	LoginRateLimit int

	// RefreshFeeds, if set, asks the server's background scheduler to
	// refresh the public vulnerability feeds now (POST /feeds/refresh).
	// nil -> the API runs Services.Feeds.Refresh in its own goroutine.
	RefreshFeeds func()

	// AgentLinks, if set, serves the pending agent-to-device links of the
	// agent service (serial-spoofing protection): GET agents/pending-links,
	// approval through POST agents/{id}/link and DELETE
	// agents/{id}/pending-link. internal/server adapts agentapi's
	// LinkApprover (the API may only import core).
	AgentLinks AgentLinkService

	// AgentInstall, if set, describes how to install the Ordinode Agent
	// from this server (GET agents/install-info).
	AgentInstall func() AgentInstallInfo

	// JamfURL is the Jamf Pro base URL (config jamf_url), used only to
	// build read-only "Open in Jamf" links (posture/os-updates). "" = none.
	JamfURL string

	// Settings, if set, stores the knowledge-base searches that found no
	// article (kb/unmatched-searches, handlers_kb.go); 501 without it.
	Settings SettingStore

	// Setup, if set, serves the TEMPORARY Ordinode Setup preview below
	// setup/ (internal/setup: workflows, sample sources and device
	// progress, Setup settings). It runs after the usual authentication,
	// so viewers may only read. nil -> 501. Replaced when the real
	// workflow API is designed.
	Setup http.Handler
}

// AgentInstallInfo is what the console needs to build agent install
// commands. CASHA256 is set when agents must pin the server's CA (servers
// with their own Ordinode TLS certificate).
type AgentInstallInfo struct {
	ServerURL     string `json:"server_url"`
	MacOSURL      string `json:"macos_url"`
	MacOSSHA256   string `json:"macos_sha256"`
	WindowsURL    string `json:"windows_url"`
	CAURL         string `json:"ca_url"`
	CASHA256      string `json:"ca_sha256,omitempty"`
	ScriptVersion string `json:"script_version"`
}

// PendingAgentLink is an agent that claimed the serial number of an
// existing device without a device-bound token and waits for an admin
// decision (mirrors agentapi.PendingLink).
type PendingAgentLink struct {
	AgentID string `json:"agent_id"`
	// DeviceID is the placeholder (agent-only) device the agent reports to
	// meanwhile; CandidateDeviceID the existing device with that serial.
	DeviceID          string        `json:"device_id"`
	CandidateDeviceID string        `json:"candidate_device_id"`
	Platform          core.Platform `json:"platform"`
	ClaimedSerial     string        `json:"claimed_serial"`
	Hostname          string        `json:"hostname"`
	CreatedAt         time.Time     `json:"created_at"`
}

// AgentLinkService is the admin side of pending agent links.
type AgentLinkService interface {
	PendingLinks(ctx context.Context) ([]PendingAgentLink, error)
	// ApproveLink links a pending agent to deviceID ("" = the candidate);
	// ErrNotFound when the agent has no pending link. Audited by the agent
	// service ("agent.link_approved").
	ApproveLink(ctx context.Context, agentID, deviceID string) (*core.Agent, error)
	// RejectLink refuses a pending link (the agent registration is revoked
	// and deleted; audited). ErrNotFound when the agent has no pending link.
	RejectLink(ctx context.Context, agentID string) error
}

// Info describes the server for the UI.
type Info struct {
	Version        string          `json:"version"`
	ServerURL      string          `json:"server_url"`
	APNsTopic      string          `json:"apns_topic,omitempty"`
	PushConfigured bool            `json:"push_configured"`
	Platforms      []core.Platform `json:"platforms"`
}

// EnrollmentTokenCreated is the POST /enrollment-tokens response; the secret
// and links are only ever shown here.
type EnrollmentTokenCreated struct {
	Token  core.EnrollmentToken `json:"token"`
	Secret string               `json:"secret"`
	// AppleEnrollURL = core.AppleEnrollURL(ServerURL, Secret) (empty for windows-only tokens).
	AppleEnrollURL string `json:"apple_enroll_url,omitempty"`
	// WindowsEnrollURL = core.WindowsEnrollURL(ServerURL) (empty for macos-only tokens).
	WindowsEnrollURL string `json:"windows_enroll_url,omitempty"`
}

// APITokenCreated is the POST /api-tokens response.
type APITokenCreated struct {
	Token  core.APIToken `json:"token"`
	Secret string        `json:"secret"`
}

// ErrorBody is the JSON error envelope.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the content of ErrorBody.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ListResponse is the JSON list envelope. NextOffset is nil when there are
// no more items.
type ListResponse[T any] struct {
	Items      []T  `json:"items"`
	NextOffset *int `json:"next_offset"`
}

// Actor names used for audit (see core.ActorFromContext). API tokens are
// identified by their immutable ID, never by their (admin-chosen) name, so a
// token cannot impersonate "api:bootstrap" or another token in the audit log.
// The name is recorded in the details of the api_token.created event.
const (
	actorBootstrap   = "api:bootstrap"
	actorTokenPrefix = "api:token:"
)

// reservedTokenNames cannot be used for API tokens (compared
// case-insensitively).
var reservedTokenNames = []string{"bootstrap"}

// Public (unauthenticated) paths, in addition to the documented API.
const (
	pathHealth  = core.PathAPIPrefix + "health"
	pathOpenAPI = core.PathAPIPrefix + "openapi.json"
)

// API is the admin API handler.
type API struct {
	cfg           Config
	log           *slog.Logger
	mux           *http.ServeMux
	bootstrapHash [sha256.Size]byte
	hasBootstrap  bool
	serverOrigin  string // normalized origin of cfg.ServerURL ("" if none)
	loginLimiter  *rateLimiter
	kbLimiter     *rateLimiter // kb/unmatched-searches POSTs per console user
	kbMu          sync.Mutex   // read-modify-write of the unmatched-searches list
	scans         scanState    // POST posture/scan (handlers_apprisk.go)
}

// New validates cfg and returns the API.
func New(cfg Config) (*API, error) {
	s := cfg.Services
	if s == nil {
		return nil, fmt.Errorf("api: Services is required: %w", core.ErrInvalid)
	}
	if s.Devices == nil || s.Enrollments == nil || s.Commands == nil ||
		s.Profiles == nil || s.Audit == nil || s.APITokens == nil {
		return nil, fmt.Errorf("api: every service in Services is required: %w", core.ErrInvalid)
	}
	a := &API{cfg: cfg, log: cfg.Log}
	if a.log == nil {
		a.log = slog.Default()
	}
	a.cfg.Info.ServerURL = cfg.ServerURL
	if a.cfg.Info.Platforms == nil {
		a.cfg.Info.Platforms = []core.Platform{}
	}
	if cfg.BootstrapToken != "" {
		a.bootstrapHash = sha256.Sum256([]byte(cfg.BootstrapToken))
		a.hasBootstrap = true
	}
	if u, err := url.Parse(cfg.ServerURL); err == nil {
		a.serverOrigin = normOrigin(u)
	}
	a.loginLimiter = newRateLimiter(cfg.LoginRateLimit)
	a.kbLimiter = newRateLimiter(KBMissPerMinute)
	a.mux = http.NewServeMux()
	a.routes()
	return a, nil
}

// Register mounts the API at core.PathAPIPrefix.
func (a *API) Register(mux *http.ServeMux) {
	mux.Handle(core.PathAPIPrefix, a)
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")

	ctx := core.WithClientIP(r.Context(), a.clientIP(r))
	path := r.URL.Path
	switch {
	case path == pathHealth || path == pathOpenAPI,
		path == pathAuthLogin, path == pathAuthLogout,
		path == pathAuthSetup && safeMethod(r.Method):
		// Public: the handlers authenticate (or not) themselves.
		a.mux.ServeHTTP(w, r.WithContext(core.WithActor(ctx, core.ActorAnonymous)))
		return
	}

	p, err := a.authenticate(r.WithContext(ctx))
	if err != nil {
		h.Set("WWW-Authenticate", `Bearer realm="mdm"`)
		if errors.Is(err, core.ErrUnauthorized) {
			if errors.Is(err, errBadSession) {
				clearSessionCookie(w)
			}
			a.writeError(w, r, http.StatusUnauthorized, "unauthorized", err.Error())
		} else {
			a.log.Error("api: authentication backend failed", "err", err)
			a.writeError(w, r, http.StatusInternalServerError, "internal", "internal error")
		}
		return
	}
	if p.kind == kindSession && !safeMethod(r.Method) {
		if err := a.checkCSRF(r); err != nil {
			a.writeError(w, r, http.StatusForbidden, "forbidden", err.Error())
			return
		}
		if p.role() != core.RoleAdmin && !viewerMayWrite(path) {
			a.writeError(w, r, http.StatusForbidden, "forbidden", "viewers have read-only access")
			return
		}
	}
	if p.kind == kindAPIToken && p.readOnly && !safeMethod(r.Method) {
		a.writeError(w, r, http.StatusForbidden, "forbidden", "this API token is read-only")
		return
	}
	ctx = withPrincipal(core.WithActor(ctx, p.actor), p)
	a.mux.ServeHTTP(w, r.WithContext(ctx))
}

// isBootstrap reports whether the request was authenticated with the
// bootstrap token.
func isBootstrap(r *http.Request) bool {
	p := principalFrom(r)
	return p != nil && p.kind == kindBootstrap
}

// adminOnly restricts h to the bootstrap token and admin console users
// (403 forbidden otherwise). API tokens cannot manage API tokens or console
// users, so a leaked API token cannot be used to persist access.
func (a *API) adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !principalFrom(r).isAdminUserOrBootstrap() {
			a.writeError(w, r, http.StatusForbidden, "forbidden",
				"this endpoint requires the bootstrap admin token (MDM_ADMIN_TOKEN) or a signed-in admin user")
			return
		}
		h(w, r)
	}
}

// route is one path with its per-method handlers.
type route map[string]http.HandlerFunc

// handle registers a method-less pattern that dispatches by method so that
// unsupported methods get a JSON 405 with an Allow header.
func (a *API) handle(pattern string, rt route) {
	allowed := make([]string, 0, len(rt))
	for m := range rt {
		allowed = append(allowed, m)
	}
	sort.Strings(allowed)
	allow := strings.Join(allowed, ", ")
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		method := r.Method
		if method == http.MethodHead {
			method = http.MethodGet
		}
		h, ok := rt[method]
		if !ok {
			w.Header().Set("Allow", allow)
			a.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed",
				"method "+r.Method+" not allowed")
			return
		}
		h(w, r)
	})
}

func (a *API) routes() {
	p := core.PathAPIPrefix
	get := http.MethodGet
	post := http.MethodPost
	put := http.MethodPut
	del := http.MethodDelete
	patch := http.MethodPatch

	a.handle(p+"health", route{get: a.health})
	a.handle(p+"openapi.json", route{get: a.openAPI})
	a.handle(p+"info", route{get: a.info})

	a.handle(p+"devices", route{get: a.listDevices})
	a.handle(p+"devices/{id}", route{get: a.getDevice, del: a.deleteDevice})
	a.handle(p+"devices/{id}/unenroll", route{post: a.unenrollDevice})
	a.handle(p+"devices/{id}/allow-reenroll", route{post: a.allowReenroll})
	a.handle(p+"devices/{id}/inventory", route{get: a.deviceInventory})
	a.handle(p+"devices/{id}/enrollments", route{get: a.deviceEnrollments})
	a.handle(p+"devices/{id}/commands", route{get: a.deviceCommands, post: a.enqueueCommand})
	a.handle(p+"devices/{id}/assignments", route{get: a.deviceAssignments})
	a.handle(p+"devices/{id}/actions/{action}", route{post: a.deviceAction})

	a.handle(p+"commands", route{get: a.listCommands})
	a.handle(p+"commands/{id}", route{get: a.getCommand})
	a.handle(p+"commands/{id}/cancel", route{post: a.cancelCommand})

	a.handle(p+"profiles", route{get: a.listProfiles, post: a.createProfile})
	a.handle(p+"profiles/{id}", route{get: a.getProfile, put: a.updateProfile, del: a.deleteProfile})
	a.handle(p+"profiles/{id}/assignments", route{get: a.profileAssignments})
	a.handle(p+"profiles/{id}/assignments/{device_id}", route{put: a.assign, del: a.unassign})

	a.handle(p+"enrollment-tokens", route{get: a.listEnrollmentTokens, post: a.createEnrollmentToken})
	a.handle(p+"enrollment-tokens/{id}", route{get: a.getEnrollmentToken, del: a.revokeEnrollmentToken})

	a.handle(p+"api-tokens", route{get: a.adminOnly(a.listAPITokens), post: a.adminOnly(a.createAPIToken)})
	a.handle(p+"api-tokens/{id}", route{del: a.adminOnly(a.revokeAPIToken)})

	a.handle(p+"auth/login", route{post: a.login})
	a.handle(p+"auth/logout", route{post: a.logout})
	a.handle(p+"auth/me", route{get: a.me})
	a.handle(p+"auth/password", route{post: a.changeOwnPassword})
	a.handle(p+"auth/setup", route{get: a.setupStatus, post: a.setup})

	a.handle(p+"users", route{get: a.adminOnly(a.listUsers), post: a.adminOnly(a.createUser)})
	a.handle(p+"users/{id}", route{get: a.adminOnly(a.getUser), patch: a.adminOnly(a.patchUser), del: a.adminOnly(a.deleteUser)})
	a.handle(p+"users/{id}/password", route{post: a.adminOnly(a.resetUserPassword)})

	a.handle(p+"audit", route{get: a.listAudit})

	a.fleetRoutes()      // handlers_fleet.go
	a.registerKBRoutes() // handlers_kb.go

	// TEMPORARY: Ordinode Setup preview (internal/setup).
	a.mux.HandleFunc(p+"setup/", func(w http.ResponseWriter, r *http.Request) {
		if a.cfg.Setup == nil {
			a.writeError(w, r, http.StatusNotImplemented, "not_implemented", "Ordinode Setup is not enabled on this server")
			return
		}
		a.cfg.Setup.ServeHTTP(w, r)
	})

	// Everything else below the prefix.
	a.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		a.writeError(w, r, http.StatusNotFound, "not_found", "no such endpoint")
	})
}
