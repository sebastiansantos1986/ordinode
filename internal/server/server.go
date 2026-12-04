// Package server is the full mdmserver wiring (store, CA, APNs, services,
// every protocol handler, admin API and UI on one mux). It was extracted
// from cmd/ordinode so integration tests (internal/e2e) can build exactly
// the handler the binary serves; cmd/ordinode only adds flag parsing,
// logging setup, the listener and graceful shutdown.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/apple/apns"
	"github.com/sebastiansantos1986/ordinode/internal/apple/commands"
	"github.com/sebastiansantos1986/ordinode/internal/apple/mdmserver"
	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/feeds"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
	"github.com/sebastiansantos1986/ordinode/internal/store/postgres"
	"github.com/sebastiansantos1986/ordinode/internal/windows/omadm"
)

// Options are process-level settings that are not part of config.Config.
type Options struct {
	Log     *slog.Logger // nil -> slog.Default()
	Version string

	// APNsBaseURL / APNsHTTPClient override the APNs gateway (tests point
	// them at a fake HTTP/2 server). Empty/nil -> production/sandbox per cfg.
	APNsBaseURL    string
	APNsHTTPClient *http.Client

	// SweepInterval is how often Services.Sweep runs (0 -> 5m; < 0 disables
	// the background sweeper, e.g. in tests that call it themselves).
	SweepInterval time.Duration

	// PasswordIterations overrides the PBKDF2 cost of new console-user
	// password hashes (0 -> core.PasswordIterations). Tests only.
	PasswordIterations int

	// FeedCheckInterval is how often the scheduler checks whether the
	// public feeds are due (0 -> DefaultFeedCheckInterval).
	FeedCheckInterval time.Duration
	// FeedURLs / FeedsHTTPClient override the public feed endpoints (tests;
	// zero -> production URLs, default client).
	FeedURLs        feeds.URLs
	IntelURLs       intel.URLs
	FeedsHTTPClient *http.Client
	// IntuneGraphURL / IntuneGraphBetaURL / IntuneLoginURL override the
	// Microsoft endpoints of the Intune connector (tests only).
	IntuneGraphURL, IntuneGraphBetaURL, IntuneLoginURL string
	// ExtraConnectors are added to the configured connectors (tests).
	ExtraConnectors []core.SourceConnector
	// NoBackground disables the connector scheduler and the feeds
	// refresher (tests that drive syncs explicitly).
	NoBackground bool
}

// DefaultSweepInterval is the Services.Sweep period.
const DefaultSweepInterval = 5 * time.Minute

// Server is the wired application.
type Server struct {
	Handler   http.Handler
	TLSConfig *tls.Config // nil when TLS is terminated by a proxy
	Store     core.Store
	CA        pki.CA
	Services  *core.Services
	Topic     string // APNs topic ("" = push not configured)

	stopSweep func() // stops the background sweeper and waits for it
	fleet     *fleet // PatchOps-merge services and their scheduler
}

// Close stops the background sweeper and releases the store.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	if s.stopSweep != nil {
		s.stopSweep()
		s.stopSweep = nil
	}
	s.fleet.stop()
	if s.Store == nil {
		return nil
	}
	if err := s.Store.Close(); err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	return nil
}

// New opens the store, loads or creates the CA, configures APNs, builds the
// services and the HTTP handler, and computes the TLS configuration.
func New(ctx context.Context, cfg *config.Config, opts Options) (*Server, error) {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	store, err := OpenStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = store.Close()
		}
	}()

	ca, err := pki.LoadOrCreate(pki.Config{Dir: cfg.CADir, Organization: cfg.OrgName}, store)
	if err != nil {
		return nil, fmt.Errorf("certificate authority (%s): %w", cfg.CADir, err)
	}

	topic, notifiers, err := setupAPNs(cfg, opts, log)
	if err != nil {
		return nil, err
	}

	hook := &lateHook{} // agent auto-install; set once the agent service exists
	svcs, err := core.NewServices(core.Deps{
		Store: store,
		Log:   log,
		Platforms: map[core.Platform]core.PlatformCommands{
			core.PlatformMacOS:   commands.NewPlatform(),
			core.PlatformWindows: omadm.NewPlatformWithProviderID(cfg.WindowsProviderID),
		},
		Notifiers: notifiers,
		// CommandUnenroll on macOS removes the enrollment profile served by
		// mdmserver (handler.go passes the same identifier).
		AppleEnrollmentProfileIdentifier: mdmserver.DefaultProfileIdentifier,
		PasswordIterations:               opts.PasswordIterations,
		EnrollmentHooks:                  []core.EnrollmentHook{hook},
	})
	if err != nil {
		return nil, fmt.Errorf("services: %w", err)
	}

	fl, err := newFleet(ctx, fleetDeps{cfg: cfg, opts: opts, log: log, store: store, ca: ca, svcs: svcs, hook: hook})
	if err != nil {
		return nil, err
	}

	signer, err := loadProfileSigner(cfg)
	if err != nil {
		return nil, err
	}

	handler, err := buildHandler(app{
		cfg: cfg, log: log, store: store, ca: ca, svcs: svcs,
		topic: topic, signer: signer, version: opts.Version, fleet: fl,
	})
	if err != nil {
		return nil, err
	}

	tlsCfg, err := serverTLSConfig(ctx, cfg, ca)
	if err != nil {
		return nil, err
	}
	ok = true
	srv := &Server{Handler: handler, TLSConfig: tlsCfg, Store: store, CA: ca, Services: svcs, Topic: topic, fleet: fl}
	if !opts.NoBackground {
		fl.start()
	}
	if opts.SweepInterval >= 0 {
		interval := opts.SweepInterval
		if interval == 0 {
			interval = DefaultSweepInterval
		}
		srv.stopSweep = startSweeper(svcs, interval, log)
	}
	return srv, nil
}

// startSweeper runs svcs.Sweep every interval (finishing admin unenrolls
// the device never answered, purging expired console sessions) until the returned stop function is called;
// stop waits for a running sweep to return.
func startSweeper(svcs *core.Services, interval time.Duration, log *slog.Logger) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if err := svcs.Sweep(ctx, now); err != nil && ctx.Err() == nil {
					log.Error("periodic sweep failed", "err", err)
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

// ErrPostgresNotCompiled is returned when store=postgres in a binary built
// without the "postgres" build tag.
var ErrPostgresNotCompiled = errors.New(`store "postgres" is not available in this binary: ` +
	`build with -tags postgres after "go get github.com/jackc/pgx/v5" (see "make build-postgres")`)

// OpenStore opens the configured store.
func OpenStore(ctx context.Context, cfg *config.Config) (core.Store, error) {
	switch cfg.Store {
	case config.StorePostgres:
		octx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		pg, err := postgres.Open(octx, cfg.PostgresDSN)
		if errors.Is(err, postgres.ErrDriverMissing) {
			return nil, ErrPostgresNotCompiled
		}
		if err != nil {
			return nil, fmt.Errorf("postgres store: %w", err)
		}
		return pg, nil
	case config.StoreMemory, "":
		return memory.New(), nil
	}
	return nil, fmt.Errorf("unknown store %q", cfg.Store)
}

func setupAPNs(cfg *config.Config, opts Options, log *slog.Logger) (string, map[core.Platform]core.Notifier, error) {
	notifiers := map[core.Platform]core.Notifier{}
	if cfg.APNsCert == "" {
		return "", notifiers, nil
	}
	pushCert, err := tls.LoadX509KeyPair(cfg.APNsCert, cfg.APNsKey)
	if err != nil {
		return "", nil, fmt.Errorf("apns push certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(pushCert.Certificate[0])
	if err != nil {
		return "", nil, fmt.Errorf("apns push certificate: %w", err)
	}
	if time.Now().After(leaf.NotAfter) {
		log.Warn("APNs push certificate has expired; renew it at identity.apple.com", "not_after", leaf.NotAfter)
	}
	topic, err := apns.TopicFromCertificate(leaf)
	if err != nil {
		return "", nil, fmt.Errorf("apns push certificate topic: %w", err)
	}
	ccfg := apns.ClientConfig{Certificate: pushCert, BaseURL: opts.APNsBaseURL, HTTPClient: opts.APNsHTTPClient}
	if ccfg.BaseURL == "" && cfg.APNsSandbox {
		ccfg.BaseURL = apns.DevelopmentURL
	}
	client, err := apns.NewClient(ccfg)
	if err != nil {
		return "", nil, fmt.Errorf("apns client: %w", err)
	}
	notifiers[core.PlatformMacOS] = apns.NewNotifier(client)
	log.Info("APNs configured", "topic", topic, "sandbox", cfg.APNsSandbox, "expires", leaf.NotAfter)
	return topic, notifiers, nil
}

// serverTLSConfig returns nil when TLS is served by a proxy.
func serverTLSConfig(ctx context.Context, cfg *config.Config, ca pki.CA) (*tls.Config, error) {
	if !cfg.TLSEnabled() {
		return nil, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.ClientCertMode == config.ClientCertTLS {
		// Windows OMA-DM presents its device cert; it is verified in the
		// handler with pki.CA.Verify, not by crypto/tls.
		tc.ClientAuth = tls.RequestClientCert
	}
	switch {
	case cfg.TLSCert != "":
		cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("tls certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	case cfg.TLSAuto:
		host := cfg.ServerHost()
		cert, err := autoTLSCert(ctx, ca, cfg.DataDir, host)
		if err != nil {
			return nil, fmt.Errorf("tls_auto: issue server certificate for %q: %w", host, err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return tc, nil
}
