package mdmserver

import (
	"log/slog"
	"net/http"

	"mdm/internal/core"
	"mdm/internal/identity"
	"mdm/internal/pki"
)

// Config configures the Apple MDM endpoints.
type Config struct {
	Devices     core.DeviceService     // required
	Enrollments core.EnrollmentService // required
	Commands    core.CommandService    // required
	CA          pki.CA                 // required
	// ClientCerts extracts mTLS / proxy-header certs (fallback when no
	// Mdm-Signature header is present).
	ClientCerts identity.Extractor
	// ServerURL is the external base URL, e.g. "https://mdm.example.com".
	ServerURL string // required
	// Topic is the APNs topic of the push certificate ("" -> enrollment
	// profile download answers 503).
	Topic string
	// ProfileIdentifier is the enrollment profile PayloadIdentifier
	// (default "com.github.mdm.enroll").
	ProfileIdentifier string
	// Organization shown in the profile.
	Organization string
	// SignProfiles signs the enrollment profile with the CA key.
	SignProfiles bool
	// IncludeRootCA embeds the CA certificate as a root payload.
	IncludeRootCA bool
	Log           *slog.Logger // nil -> slog.Default()
}

// Server serves the Apple device-facing endpoints.
type Server struct {
	cfg Config
}

// New validates cfg (required fields -> error wrapping core.ErrInvalid).
func New(cfg Config) (*Server, error) {
	return &Server{cfg: cfg}, nil
}

// Register mounts EnrollHandler, CheckinHandler and ConnectHandler at
// core.PathAppleEnroll, core.PathAppleCheckin, core.PathAppleConnect.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathAppleEnroll, s.EnrollHandler())
	mux.Handle(core.PathAppleCheckin, s.CheckinHandler())
	mux.Handle(core.PathAppleConnect, s.ConnectHandler())
}

func notImplemented(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "not implemented", http.StatusNotImplemented)
}

// EnrollHandler serves the .mobileconfig download.
func (s *Server) EnrollHandler() http.Handler { return http.HandlerFunc(notImplemented) }

// CheckinHandler serves the check-in protocol.
func (s *Server) CheckinHandler() http.Handler { return http.HandlerFunc(notImplemented) }

// ConnectHandler serves the command/connect protocol.
func (s *Server) ConnectHandler() http.Handler { return http.HandlerFunc(notImplemented) }
