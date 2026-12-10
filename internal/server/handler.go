package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/sebastiansantos1986/ordinode/agents"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/api"
	"github.com/sebastiansantos1986/ordinode/internal/apple/enrollprofile"
	"github.com/sebastiansantos1986/ordinode/internal/apple/mdmserver"
	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/scep"
	"github.com/sebastiansantos1986/ordinode/internal/setup"
	"github.com/sebastiansantos1986/ordinode/internal/windows/enroll"
	"github.com/sebastiansantos1986/ordinode/internal/windows/omadm"
	"github.com/sebastiansantos1986/ordinode/web"
)

// app holds everything buildHandler wires together.
type app struct {
	cfg     *config.Config
	log     *slog.Logger
	store   core.Store // used for the health check (Ping)
	ca      pki.CA
	svcs    *core.Services
	topic   string         // APNs topic ("" = push not configured)
	signer  *profileSigner // nil = mdmserver signs with the CA (cfg.SignProfiles)
	version string
	fleet   *fleet // nil in hand-built apps (tests)
}

// buildHandler mounts every component on one mux and wraps it with the
// request logging / panic recovery middleware.
func buildHandler(a app) (http.Handler, error) {
	if a.log == nil {
		a.log = slog.Default()
	}
	cfg := a.cfg
	certs := identity.Extractor{}
	if cfg.ClientCertMode == config.ClientCertHeader {
		trusted, err := identity.ParseTrustedProxies(cfg.TrustedProxies)
		if err != nil {
			return nil, err
		}
		if cfg.TLSEnabled() {
			return nil, errors.New("client_cert_mode \"header\" cannot be combined with TLS served by this process")
		}
		if len(cfg.ClientCertProxySecret) < identity.MinProxySecretLen {
			return nil, errors.New("client_cert_mode \"header\" requires client_cert_proxy_secret")
		}
		certs = identity.Extractor{
			Header:            cfg.ClientCertHeader,
			ProxySecretHeader: cfg.ClientCertProxySecretHeader,
			ProxySecret:       cfg.ClientCertProxySecret,
			TrustedProxies:    trusted,
		}
	}
	mux := http.NewServeMux()

	// SCEP: the challenge is the macOS enrollment token secret.
	scepSrv, err := scep.New(scep.Config{
		CA:       a.ca,
		Renewals: a.svcs.Enrollments, // SCEP RenewalReq -> EnrollmentService.RenewCertificate
		Validator: scep.ValidatorFunc(func(ctx context.Context, challenge string, _ *x509.CertificateRequest) (string, error) {
			t, err := a.svcs.Enrollments.CheckToken(ctx, challenge, core.PlatformMacOS)
			if err != nil {
				return "", err
			}
			return t.ID, nil
		}),
		Log: a.log, // the package adds component=scep
	})
	if err != nil {
		return nil, fmt.Errorf("scep: %w", err)
	}
	scepSrv.Register(mux)

	// Apple MDM.
	appleSrv, err := mdmserver.New(mdmserver.Config{
		Devices: a.svcs.Devices, Enrollments: a.svcs.Enrollments, Commands: a.svcs.Commands,
		CA: a.ca, ClientCerts: certs, AllowMTLSIdentity: cfg.AppleAllowMTLSIdentity,
		ProfileIdentifier: mdmserver.DefaultProfileIdentifier,
		ServerURL:         cfg.ServerURL, Topic: a.topic,
		Organization: cfg.OrgName, SignProfiles: cfg.SignProfiles && a.signer == nil, IncludeRootCA: true,
		Log: a.log, // the package adds component=apple-mdm
	})
	if err != nil {
		return nil, fmt.Errorf("apple mdm: %w", err)
	}
	if a.signer != nil {
		// A dedicated profile-signing certificate is configured: mdmserver
		// emits the unsigned profile and we sign it here.
		mux.Handle(core.PathAppleEnroll, a.signer.wrap(appleSrv.EnrollHandler(), a.log))
		mux.Handle(core.PathAppleCheckin, appleSrv.CheckinHandler())
		mux.Handle(core.PathAppleConnect, appleSrv.ConnectHandler())
	} else {
		appleSrv.Register(mux)
	}

	// Windows enrollment (MS-MDE2) and management (OMA-DM).
	winEnroll, err := enroll.New(enroll.Config{
		Enrollments: a.svcs.Enrollments, CA: a.ca, ServerURL: cfg.ServerURL,
		ProviderID: cfg.WindowsProviderID, Organization: cfg.OrgName,
		PollIntervalMinutes: cfg.WindowsPollMinutes, ClientCerts: certs, // renewals authenticate with the current cert
		Log: a.log, // the package adds component
	})
	if err != nil {
		return nil, fmt.Errorf("windows enrollment: %w", err)
	}
	winEnroll.Register(mux)

	omaSrv, err := omadm.New(omadm.Config{
		Devices: a.svcs.Devices, Commands: a.svcs.Commands, CA: a.ca,
		ClientCerts: certs, ServerURL: cfg.ServerURL, Log: a.log, // the package adds component=omadm
	})
	if err != nil {
		return nil, fmt.Errorf("windows omadm: %w", err)
	}
	omaSrv.Register(mux)

	// Admin API.
	var refreshFeeds func()
	if a.fleet != nil && a.fleet.feeds != nil {
		refreshFeeds = a.fleet.requestFeedRefresh
	}
	var links api.AgentLinkService
	if a.fleet != nil && a.fleet.agents != nil {
		links = agentLinks{svc: a.fleet.agents}
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.ca.Certificate().Raw})
	installInfo := func() api.AgentInstallInfo {
		base := strings.TrimRight(cfg.ServerURL, "/")
		info := api.AgentInstallInfo{ServerURL: base, MacOSURL: base + pathAgentDownload + "macos.sh", MacOSSHA256: agents.SHA256(agents.MacOSScript()),
			WindowsURL: base + pathAgentDownload + "windows.zip", CAURL: base + pathAgentDownload + "ca.pem", ScriptVersion: "2.0.0"}
		if cfg.TLSAuto {
			info.CASHA256 = agents.SHA256(caPEM)
		}
		return info
	}
	var settings api.SettingStore
	if st, ok := a.store.(api.SettingStore); ok {
		settings = st
	}
	// TEMPORARY: Ordinode Setup preview store (internal/setup), one JSON
	// file under the data directory; in memory when there is none.
	setupDir := ""
	if cfg.DataDir != "" {
		setupDir = filepath.Join(cfg.DataDir, "setup")
	}
	var setupAudit setup.Audit
	if a.svcs.Audit != nil {
		setupAudit = a.svcs.Audit.Record
	}
	// A preview must not keep the server from starting: an unreadable
	// setup.json turns Setup off (501) and is logged.
	var setupHandler http.Handler
	if setupStore, err := setup.Open(setupDir, setupAudit, nil); err != nil {
		a.log.Error("setup: preview turned off", "err", err)
	} else {
		setupHandler = setupStore.Handler()
	}
	apiSrv, err := api.New(api.Config{
		Setup:        setupHandler,
		Settings:     settings,
		AgentInstall: installInfo,
		AgentLinks:   links,
		Services:     a.svcs, BootstrapToken: cfg.AdminToken, ServerURL: cfg.ServerURL,
		Log:          a.log.With("component", "api"),
		ClientIP:     clientIPFunc(certs),
		RefreshFeeds: refreshFeeds,
		JamfURL:      cfg.JamfURL,
		Info: api.Info{Version: a.version, APNsTopic: a.topic, PushConfigured: a.topic != "",
			Platforms: []core.Platform{core.PlatformMacOS, core.PlatformWindows}},
	})
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	apiSrv.Register(mux)

	// Ordinode Agent API. Same mux and the same identity.Extractor as the
	// MDM endpoints: in tls mode the TLS config requests (does not require)
	// client certificates, in header mode the proxy forwards them; the
	// handler lets POST /agent/v1/enroll through without a certificate and
	// requires a verified agent-identity certificate everywhere else.
	agentH, err := agentHandler(cfg, a.svcs, a.ca, certs, a.log)
	if err != nil {
		return nil, err
	}
	if agentH != nil {
		mux.Handle(core.PathAgentPrefix, agentH)
	}

	// Agent downloads (public: installing still needs an enrollment token).
	mux.Handle(pathAgentDownload, agentDownloads(caPEM, a.ca.Certificate().Raw, func() core.PopupService { return a.svcs.Popups }))

	// Unauthenticated health endpoints (more specific than /api/v1/).
	mux.HandleFunc(core.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc(pathAPIHealth, a.apiHealth)

	// Admin UI.
	mux.Handle(core.PathUIPrefix, securityHeaders(web.Handler()))
	mux.Handle("/ui", http.RedirectHandler(core.PathUIPrefix, http.StatusMovedPermanently))
	mux.Handle("/{$}", http.RedirectHandler(core.PathUIPrefix, http.StatusFound))

	// certs.Middleware strips the proxy secret header and, for requests that
	// fail the proxy check, the client-cert header (no-op in TLS mode).
	return logRequests(a.log, recoverPanics(a.log, certs.Middleware(mux))), nil
}

// clientIPFunc returns api.Config.ClientIP: behind the trusted reverse
// proxy (header mode, request proved by the proxy secret) the client is the
// last X-Forwarded-For entry, which the proxy appends; otherwise "" (the API
// then uses RemoteAddr). Client-supplied X-Forwarded-For on direct
// connections is never trusted.
func clientIPFunc(certs identity.Extractor) func(*http.Request) string {
	return func(r *http.Request) string {
		if !certs.FromTrustedProxy(r) {
			return ""
		}
		return lastForwardedFor(r.Header.Values("X-Forwarded-For"))
	}
}

// lastForwardedFor returns the last valid IP of the X-Forwarded-For header
// values ("" if none).
func lastForwardedFor(values []string) string {
	parts := strings.Split(strings.Join(values, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(parts[i])
		if p == "" {
			continue
		}
		ip, err := netip.ParseAddr(p)
		if err != nil {
			return ""
		}
		return ip.Unmap().String()
	}
	return ""
}

// pathAPIHealth is an unauthenticated JSON readiness probe.
const pathAPIHealth = "/api/v1/health"

func (a app) apiHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":{"code":"method_not_allowed","message":"method not allowed"}}`))
		return
	}
	body := map[string]string{"status": "ok", "version": a.version, "store": "ok"}
	status := http.StatusOK
	if a.store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		err := a.store.Ping(ctx)
		cancel()
		if err != nil {
			a.log.Warn("health: store ping failed", "err", err)
			body["status"], body["store"] = "degraded", "error"
			status = http.StatusServiceUnavailable
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// securityHeaders hardens the UI responses (no inline scripts, no framing).
func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-cache")
		h.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// Request logging and panic recovery

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach Flush/SetDeadline etc.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// logRequests logs one line per request. Only the path is logged, never the
// query string (the Apple enrollment URL carries the token secret in it).
func logRequests(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		level := slog.LevelInfo
		switch {
		case r.URL.Path == core.PathHealth || r.URL.Path == pathAPIHealth:
			level = slog.LevelDebug
		case rec.status >= 500:
			level = slog.LevelError
		case rec.status >= 400:
			level = slog.LevelWarn
		}
		attrs := []slog.Attr{
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rec.status),
			slog.Int64("bytes", rec.bytes),
			slog.Duration("duration", time.Since(start)),
			slog.String("remote", r.RemoteAddr),
			slog.String("proto", r.Proto),
		}
		if ua := r.UserAgent(); ua != "" {
			attrs = append(attrs, slog.String("user_agent", ua))
		}
		if r.TLS != nil {
			attrs = append(attrs, slog.Bool("client_cert", len(r.TLS.PeerCertificates) > 0))
		}
		log.LogAttrs(r.Context(), level, "http request", attrs...)
	})
}

func recoverPanics(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Error("panic in handler", "path", r.URL.Path, "panic", fmt.Sprint(v))
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// Dedicated profile-signing certificate

// profileSigner signs the Apple enrollment profile with a configured
// certificate (e.g. one from a public CA, so macOS shows it as "Verified")
// instead of the MDM CA.
type profileSigner struct {
	cert  *x509.Certificate
	key   crypto.Signer
	chain []*x509.Certificate
}

func loadProfileSigner(cfg *config.Config) (*profileSigner, error) {
	if cfg.ProfileSigningCert == "" {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(cfg.ProfileSigningCert, cfg.ProfileSigningKey)
	if err != nil {
		return nil, fmt.Errorf("profile signing certificate: %w", err)
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("profile signing key does not support signing")
	}
	ps := &profileSigner{key: signer}
	for i, der := range pair.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("profile signing certificate: %w", err)
		}
		if i == 0 {
			ps.cert = c
		} else {
			ps.chain = append(ps.chain, c)
		}
	}
	return ps, nil
}

// bufferedResponse captures a handler's response.
type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

const appleProfileContentType = "application/x-apple-aspen-config"

func (ps *profileSigner) wrap(h http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := &bufferedResponse{header: http.Header{}}
		h.ServeHTTP(buf, r)
		if buf.status == 0 {
			buf.status = http.StatusOK
		}
		body := buf.body.Bytes()
		if buf.status == http.StatusOK && buf.header.Get("Content-Type") == appleProfileContentType {
			signed, err := enrollprofile.Sign(body, ps.cert, ps.key, ps.chain)
			if err != nil {
				log.Error("signing enrollment profile", "err", err)
				http.Error(w, "cannot sign enrollment profile", http.StatusInternalServerError)
				return
			}
			body = signed
			buf.header.Del("Content-Length")
		}
		for k, v := range buf.header {
			w.Header()[k] = v
		}
		if buf.header.Get("Content-Length") == "" {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(buf.status)
		_, _ = w.Write(body)
	})
}

const pathAgentDownload = "/agent/download/"

// agentDownloads serves the agent files: macos.sh (script agent),
// windows.zip (PowerShell kit with the CA certificate) and ca.pem.
func agentDownloads(caPEM, caDER []byte, popups func() core.PopupService) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		var body []byte
		name := strings.TrimPrefix(r.URL.Path, pathAgentDownload)
		if sha, ok := strings.CutPrefix(name, "icons/"); ok {
			// Popup icons by SHA-256 (content-addressed; never changes).
			p := popups()
			if p == nil {
				http.NotFound(w, r)
				return
			}
			img, ct, err := p.IconImage(r.Context(), sha)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
			w.Header().Set("X-Checksum-Sha256", sha)
			_, _ = w.Write(img)
			return
		}
		switch name {
		case "macos.sh":
			body = agents.MacOSScript()
			w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="ordinode-agent.sh"`)
		case "ca.pem":
			body = caPEM
			w.Header().Set("Content-Type", "application/x-pem-file")
		case "windows.zip":
			b, err := agents.WindowsKit(map[string][]byte{"ordinode-ca.cer": caDER})
			if err != nil {
				http.Error(w, "kit unavailable", http.StatusInternalServerError)
				return
			}
			body = b
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", `attachment; filename="Ordinode-Agent-Windows.zip"`)
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Checksum-Sha256", agents.SHA256(body))
		_, _ = w.Write(body)
	})
}
