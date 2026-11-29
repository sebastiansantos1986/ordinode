package enroll

import (
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// Config configures the enrollment services.
type Config struct {
	Enrollments core.EnrollmentService // required
	CA          pki.CA                 // required
	// ServerURL is the external base URL, e.g. "https://mdm.example.com".
	ServerURL string // required
	// ProviderID is the DMClient provider / w7 PROVIDER-ID (default "mdm").
	ProviderID string
	// Organization is the w7 NAME (default "MDM").
	Organization string
	// PollIntervalMinutes for the steady-state DMClient poll (default 60).
	PollIntervalMinutes int
	// ClientCerts extracts the device's current certificate (mTLS or the
	// trusted proxy header); used to authenticate WSTEP renewals.
	ClientCerts identity.Extractor
	Log         *slog.Logger // nil -> slog.Default()
}

// Server serves Discovery, Policy and Enrollment. It is safe for
// concurrent use (it holds no mutable state).
type Server struct {
	cfg Config
	log *slog.Logger
}

// New validates cfg (missing required -> error wrapping core.ErrInvalid) and
// applies defaults.
func New(cfg Config) (*Server, error) {
	var missing []string
	if cfg.Enrollments == nil {
		missing = append(missing, "Enrollments")
	}
	if cfg.CA == nil {
		missing = append(missing, "CA")
	}
	if strings.TrimSpace(cfg.ServerURL) == "" {
		missing = append(missing, "ServerURL")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("enroll.New: missing %s: %w", strings.Join(missing, ", "), core.ErrInvalid)
	}
	u, err := url.Parse(cfg.ServerURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("enroll.New: ServerURL %q must be an absolute http(s) URL: %w", cfg.ServerURL, core.ErrInvalid)
	}
	if cfg.PollIntervalMinutes < 0 {
		return nil, fmt.Errorf("enroll.New: negative PollIntervalMinutes: %w", core.ErrInvalid)
	}
	if cfg.ProviderID == "" {
		cfg.ProviderID = DefaultProviderID
	}
	if cfg.Organization == "" {
		cfg.Organization = DefaultOrganization
	}
	if cfg.PollIntervalMinutes == 0 {
		cfg.PollIntervalMinutes = DefaultPollIntervalMinutes
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Server{cfg: cfg, log: cfg.Log.With("component", "windows/enroll")}, nil
}

// Register mounts the three handlers at core.PathWindowsDiscovery,
// core.PathWindowsPolicy and core.PathWindowsEnrollment.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathWindowsDiscovery, s.DiscoveryHandler())
	mux.Handle(core.PathWindowsPolicy, s.PolicyHandler())
	mux.Handle(core.PathWindowsEnrollment, s.EnrollmentHandler())
}

// DiscoveryHandler handles GET and POST Discover.
func (s *Server) DiscoveryHandler() http.Handler { return http.HandlerFunc(s.serveDiscovery) }

// PolicyHandler handles MS-XCEP GetPolicies.
func (s *Server) PolicyHandler() http.Handler { return http.HandlerFunc(s.servePolicy) }

// EnrollmentHandler handles MS-WSTEP RequestSecurityToken.
func (s *Server) EnrollmentHandler() http.Handler { return http.HandlerFunc(s.serveEnrollment) }

// ProvisioningOptions are the inputs of BuildProvisioningDoc.
type ProvisioningOptions struct {
	CACert              *x509.Certificate
	DeviceCert          *x509.Certificate
	DeviceID            string // used in SSLCLIENTCERTSEARCHCRITERIA (cert CN)
	EnrollmentType      string // "Device" -> System store, else User
	ManagementURL       string // JoinURL(ServerURL, PathWindowsManagement)
	ProviderID          string
	Organization        string
	DeviceName          string // EntDeviceName (optional)
	PollIntervalMinutes int
}
