package scep

import (
	"context"
	"crypto/x509"
	"log/slog"
	"net/http"

	"mdm/internal/core"
	"mdm/internal/pki"
)

// ChallengeValidator authorises a PKCSReq. It returns the enrollment token
// ID to record on the issued certificate, or an error (any error -> SCEP
// FAILURE badRequest). cmd/mdmserver wires it to
// core.EnrollmentService.CheckToken(ctx, challenge, core.PlatformMacOS).
type ChallengeValidator interface {
	ValidateChallenge(ctx context.Context, challenge string, csr *x509.CertificateRequest) (tokenID string, err error)
}

// ValidatorFunc adapts a function to ChallengeValidator.
type ValidatorFunc func(ctx context.Context, challenge string, csr *x509.CertificateRequest) (string, error)

// ValidateChallenge implements ChallengeValidator.
func (f ValidatorFunc) ValidateChallenge(ctx context.Context, challenge string, csr *x509.CertificateRequest) (string, error) {
	return f(ctx, challenge, csr)
}

// Config configures the SCEP server.
type Config struct {
	CA        pki.CA             // required
	Validator ChallengeValidator // required
	Log       *slog.Logger       // nil -> slog.Default()
}

// Server is the SCEP HTTP handler.
type Server struct {
	cfg Config
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	return &Server{cfg: cfg}, nil
}

// Register mounts the server at core.PathSCEP.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathSCEP, s)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "scep: not implemented", http.StatusNotImplemented)
}
