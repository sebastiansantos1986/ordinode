// Command ordinode is the single MDM server binary: Apple MDM (enrollment
// profile, SCEP, check-in, connect), Windows MS-MDE2 enrollment + OMA-DM,
// the admin REST API (/api/v1/) and the embedded admin UI (/ui/).
//
// Usage:
//
//	ordinode [-config file.json] [-version]
//
// Configuration comes from defaults < JSON file < MDM_* environment
// variables; see internal/config and README.md.
package main

import (
	"context"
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

	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/memlimit"
	"github.com/sebastiansantos1986/ordinode/internal/server"
)

// version is set with -ldflags "-X main.version=...".
var version = "dev"

// shutdownTimeout bounds graceful shutdown after SIGINT/SIGTERM.
const shutdownTimeout = 20 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "ordinode:", err)
		os.Exit(1)
	}
}

// run parses flags, loads the configuration, wires the server and serves
// until ctx is canceled. If ready is non-nil it receives the bound listener
// address once the server accepts connections (used by tests).
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, ready chan<- string) error {
	fs := flag.NewFlagSet("ordinode", flag.ContinueOnError)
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
		fmt.Fprintln(stdout, "ordinode", version)
		return nil
	}

	cfg, err := config.LoadFile(*configPath, getenv)
	if err != nil {
		return err
	}
	log := newLogger(cfg, stderr)
	slog.SetDefault(log)
	log.Info("starting ordinode", "version", version, "config", cfg)
	// Soft memory limit: GOMEMLIMIT, else 85% of the container's limit
	// (see internal/memlimit and deploy/docker-compose.yml).
	ml := memlimit.Configure(getenv, nil)
	if ml.Source == "none" {
		log.Warn("no memory limit: set GOMEMLIMIT (and a container mem_limit); see deploy/docker-compose.yml")
	} else {
		log.Info("memory limit", "soft_limit_mib", ml.Limit>>20, "from", ml.Source, "container_limit_mib", ml.Container>>20)
	}
	warnConfig(cfg, log)

	app, err := server.New(ctx, cfg, server.Options{Log: log, Version: version})
	if err != nil {
		return err
	}
	defer func() {
		if err := app.Close(); err != nil {
			log.Warn("closing store", "err", err)
		}
	}()
	handler, tlsCfg := app.Handler, app.TLSConfig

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
