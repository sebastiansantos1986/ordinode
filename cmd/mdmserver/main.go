// Command mdmserver is the single MDM server binary.
//
// OWNER: implementer #12. This architect version shows the intended wiring
// and must keep compiling; replace config handling, TLS, logging and
// graceful shutdown with the real implementation.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"

	"mdm/internal/api"
	"mdm/internal/apple/apns"
	"mdm/internal/apple/commands"
	"mdm/internal/apple/mdmserver"
	"mdm/internal/config"
	"mdm/internal/core"
	"mdm/internal/identity"
	"mdm/internal/pki"
	"mdm/internal/scep"
	"mdm/internal/store/memory"
	"mdm/internal/store/postgres"
	"mdm/internal/windows/enroll"
	"mdm/internal/windows/omadm"
	"mdm/web"
)

// version is set with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "mdmserver:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	log := slog.Default()
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}

	var store core.Store
	switch cfg.Store {
	case "postgres":
		pg, err := postgres.Open(ctx, cfg.PostgresDSN)
		if err != nil {
			return err
		}
		store = pg
	default:
		store = memory.New()
	}
	defer store.Close()

	ca, err := pki.LoadOrCreate(pki.Config{Dir: filepath.Join(cfg.DataDir, "ca"), Organization: cfg.OrgName}, store)
	if err != nil {
		return err
	}

	// APNs (optional).
	var topic string
	notifiers := map[core.Platform]core.Notifier{}
	if cfg.APNsCert != "" {
		pushCert, err := tls.LoadX509KeyPair(cfg.APNsCert, cfg.APNsKey)
		if err != nil {
			return fmt.Errorf("apns cert: %w", err)
		}
		leaf, err := x509.ParseCertificate(pushCert.Certificate[0])
		if err != nil {
			return err
		}
		if topic, err = apns.TopicFromCertificate(leaf); err != nil {
			return err
		}
		client, err := apns.NewClient(apns.ClientConfig{Certificate: pushCert})
		if err != nil {
			return err
		}
		notifiers[core.PlatformMacOS] = apns.NewNotifier(client)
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
		return err
	}

	certs := identity.Extractor{Header: cfg.ClientCertHeader}
	mux := http.NewServeMux()

	scepSrv, err := scep.New(scep.Config{
		CA: ca,
		Validator: scep.ValidatorFunc(func(ctx context.Context, challenge string, _ *x509.CertificateRequest) (string, error) {
			t, err := svcs.Enrollments.CheckToken(ctx, challenge, core.PlatformMacOS)
			if err != nil {
				return "", err
			}
			return t.ID, nil
		}),
		Log: log,
	})
	if err != nil {
		return err
	}
	scepSrv.Register(mux)

	appleSrv, err := mdmserver.New(mdmserver.Config{
		Devices: svcs.Devices, Enrollments: svcs.Enrollments, Commands: svcs.Commands,
		CA: ca, ClientCerts: certs, ServerURL: cfg.ServerURL, Topic: topic,
		Organization: cfg.OrgName, SignProfiles: cfg.SignProfiles, IncludeRootCA: true, Log: log,
	})
	if err != nil {
		return err
	}
	appleSrv.Register(mux)

	winEnroll, err := enroll.New(enroll.Config{
		Enrollments: svcs.Enrollments, CA: ca, ServerURL: cfg.ServerURL,
		ProviderID: cfg.WindowsProviderID, Organization: cfg.OrgName, Log: log,
	})
	if err != nil {
		return err
	}
	winEnroll.Register(mux)

	omaSrv, err := omadm.New(omadm.Config{
		Devices: svcs.Devices, Commands: svcs.Commands, CA: ca,
		ClientCerts: certs, ServerURL: cfg.ServerURL, Log: log,
	})
	if err != nil {
		return err
	}
	omaSrv.Register(mux)

	apiSrv, err := api.New(api.Config{
		Services: svcs, BootstrapToken: cfg.AdminToken, ServerURL: cfg.ServerURL, Log: log,
		Info: api.Info{Version: version, APNsTopic: topic, PushConfigured: topic != "",
			Platforms: []core.Platform{core.PlatformMacOS, core.PlatformWindows}},
	})
	if err != nil {
		return err
	}
	apiSrv.Register(mux)

	mux.Handle(core.PathUIPrefix, web.Handler())
	mux.HandleFunc(core.PathHealth, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })

	srv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: mux,
		// RequestClientCert: Windows OMA-DM presents its device cert; it is
		// verified in the handler with pki.CA.Verify, not by crypto/tls.
		TLSConfig: &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12},
	}
	log.Info("listening", "addr", cfg.ListenAddr)
	if cfg.TLSCert != "" {
		return srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	}
	return srv.ListenAndServe()
}
