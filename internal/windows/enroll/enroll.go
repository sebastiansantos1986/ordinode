package enroll

import (
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"

	"mdm/internal/core"
	"mdm/internal/pki"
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
	Log                 *slog.Logger // nil -> slog.Default()
}

// Server serves Discovery, Policy and Enrollment.
type Server struct {
	cfg Config
}

// New validates cfg (missing required -> error wrapping core.ErrInvalid) and
// applies defaults.
func New(cfg Config) (*Server, error) {
	return &Server{cfg: cfg}, nil
}

// Register mounts the three handlers at core.PathWindowsDiscovery,
// core.PathWindowsPolicy and core.PathWindowsEnrollment.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathWindowsDiscovery, s.DiscoveryHandler())
	mux.Handle(core.PathWindowsPolicy, s.PolicyHandler())
	mux.Handle(core.PathWindowsEnrollment, s.EnrollmentHandler())
}

func notImplemented(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "not implemented", http.StatusNotImplemented)
}

// DiscoveryHandler handles GET and POST Discover.
func (s *Server) DiscoveryHandler() http.Handler { return http.HandlerFunc(notImplemented) }

// PolicyHandler handles MS-XCEP GetPolicies.
func (s *Server) PolicyHandler() http.Handler { return http.HandlerFunc(notImplemented) }

// EnrollmentHandler handles MS-WSTEP RequestSecurityToken.
func (s *Server) EnrollmentHandler() http.Handler { return http.HandlerFunc(notImplemented) }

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

// BuildProvisioningDoc returns the wap-provisioningdoc XML (UTF-8, with XML
// declaration) described in the package documentation.
func BuildProvisioningDoc(opts ProvisioningOptions) ([]byte, error) {
	return nil, fmt.Errorf("enroll.BuildProvisioningDoc: %w", core.ErrNotImplemented)
}
