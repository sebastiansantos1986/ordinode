// Command mdmserver is the single MDM server binary: Apple MDM (enrollment
// profile, SCEP, check-in, connect), Windows MS-MDE2 enrollment + OMA-DM,
// the admin REST API (/api/v1/) and the embedded admin UI (/ui/).
//
// Usage:
//
//	mdmserver [-config file.json] [-version]
//
// Configuration comes from defaults < JSON file < MDM_* environment
// variables; see internal/config and README.md.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"mdm/internal/apple/apns"
	"mdm/internal/apple/commands"
	"mdm/internal/config"
	"mdm/internal/core"
	"mdm/internal/pki"
	"mdm/internal/store/memory"
	"mdm/internal/store/postgres"
	"mdm/internal/windows/omadm"
)

// version is set with -ldflags "-X main.version=...".
var version = "dev"

// shutdownTimeout bounds graceful shutdown after SIGINT/SIGTERM.
const shutdownTimeout = 20 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "mdmserver:", err)
		os.Exit(1)
	}
}

// run parses flags, loads the configuration, wires the server and serves
// until ctx is canceled. If ready is non-nil it receives the bound listener
// address once the server accepts connections (used by tests).
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, ready chan<- string) error {
	fs := flag.NewFlagSet("mdmserver", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path of a JSON config file (overrides MDM_CONFIG_FILE)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *showVersion {
		fmt.Fprintln(stdout, "mdmserver", version)
		return nil
	}

	cfg, err := config.LoadFile(*configPath, getenv)
	if err != nil {
		return err
	}
	log := newLogger(cfg, stderr)
	slog.SetDefault(log)
	log.Info("starting mdmserver", "version", version, "config", cfg)
	warnConfig(cfg, log)

	store, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); err != nil && !errors.Is(err, core.ErrNotImplemented) {
			log.Warn("closing store", "err", err)
		}
	}()

	ca, err := pki.LoadOrCreate(pki.Config{Dir: cfg.CADir, Organization: cfg.OrgName}, store)
	if err != nil {
		return fmt.Errorf("certificate authority (%s): %w", cfg.CADir, err)
	}

	topic, notifiers, err := setupAPNs(cfg, log)
	if err != nil {
		return err
	}

	svcs, err := core.NewServices(core.Deps{
		Store: store,
		Log:   log,
		Platforms: map[core.Platform]core.PlatformCommands{
			core.PlatformMacOS:   commands.NewPlatform(),
			core.PlatformWindows: omadm.NewPlatform(),
		},
		Notifiers: notifiers,
	})
	if err != nil {
		return fmt.Errorf("services: %w", err)
	}

	signer, err := loadProfileSigner(cfg)
	if err != nil {
		return err
	}

	handler, err := buildHandler(app{
		cfg: cfg, log: log, store: store, ca: ca, svcs: svcs,
		topic: topic, signer: signer, version: version,
	})
	if err != nil {
		return err
	}

	tlsCfg, err := serverTLSConfig(ctx, cfg, ca)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	log.Info("listening", "addr", ln.Addr().String(), "tls", tlsCfg != nil, "server_url", cfg.ServerURL,
		"ui", core.JoinURL(cfg.ServerURL, core.PathUIPrefix))
	if ready != nil {
		ready <- ln.Addr().String()
	}

	errc := make(chan error, 1)
	go func() {
		if tlsCfg != nil {
			errc <- srv.ServeTLS(ln, "", "") // certificates are in srv.TLSConfig
			return
		}
		errc <- srv.Serve(ln)
	}()

	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down", "timeout", shutdownTimeout.String())
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("shutdown: %w", err)
	}
	log.Info("stopped")
	return nil
}

func newLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.Level()}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

func warnConfig(cfg *config.Config, log *slog.Logger) {
	if cfg.AdminToken == "" {
		log.Warn("no admin token configured (MDM_ADMIN_TOKEN); the admin API and UI cannot be used until one is set")
	}
	if cfg.Store == config.StoreMemory {
		log.Warn("using the in-memory store: all data is lost on restart (set MDM_STORE=postgres for production)")
	}
	if strings.HasPrefix(cfg.ServerURL, "http://") {
		log.Warn("server_url is plain http: Apple and Windows devices require https")
	}
	if cfg.APNsCert == "" {
		log.Warn("no APNs push certificate configured: macOS enrollment is disabled (profile download answers 503)")
	}
	switch cfg.ClientCertMode {
	case config.ClientCertTLS:
		if !cfg.TLSEnabled() {
			log.Warn("client_cert_mode=tls but TLS is not enabled: Windows OMA-DM needs client certificates; enable TLS or set MDM_CLIENT_CERT_HEADER behind a proxy")
		}
		if cfg.ClientCertHeader != "" {
			log.Warn("client_cert_header is ignored because client_cert_mode is tls")
		}
	case config.ClientCertHeader:
		log.Info("trusting client certificates from proxy header; the server must only be reachable through that proxy", "header", cfg.ClientCertHeader)
	}
}

// errPostgresNotCompiled is returned when store=postgres in a binary built
// without the "postgres" build tag.
var errPostgresNotCompiled = errors.New(`store "postgres" is not available in this binary: ` +
	`build with -tags postgres after "go get github.com/jackc/pgx/v5" (see "make build-postgres")`)

func openStore(ctx context.Context, cfg *config.Config) (core.Store, error) {
	switch cfg.Store {
	case config.StorePostgres:
		octx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		pg, err := postgres.Open(octx, cfg.PostgresDSN)
		if errors.Is(err, postgres.ErrDriverMissing) {
			return nil, errPostgresNotCompiled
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

func setupAPNs(cfg *config.Config, log *slog.Logger) (string, map[core.Platform]core.Notifier, error) {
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
	ccfg := apns.ClientConfig{Certificate: pushCert}
	if cfg.APNsSandbox {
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
		cert, err := ca.IssueTLSServer(ctx, []string{host})
		if err != nil {
			return nil, fmt.Errorf("tls_auto: issue server certificate for %q: %w", host, err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return tc, nil
}
