package scep

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// ChallengeValidator authorises a PKCSReq. It returns the enrollment token
// ID to record on the issued certificate, or an error (any error -> SCEP
// FAILURE badRequest). cmd/ordinode wires it to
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

// CertificateRenewer binds a certificate issued for a RenewalReq to the
// enrolled device of the signing (old) certificate.
// core.EnrollmentService implements it.
type CertificateRenewer interface {
	RenewCertificate(ctx context.Context, platform core.Platform, oldFingerprint string, newCert *x509.Certificate) (*core.Device, error)
}

// Config configures the SCEP server.
type Config struct {
	CA        pki.CA             // required
	Validator ChallengeValidator // required
	// Renewals handles RenewalReq (wire core.Services.Enrollments). nil ->
	// every RenewalReq gets FAILURE/badRequest. Renewal also requires CA to
	// be a *pki.LocalCA (template check and rollback revocation).
	Renewals CertificateRenewer
	Log      *slog.Logger // nil -> slog.Default()
}

// Server is the SCEP HTTP handler. It is stateless and safe for concurrent use.
type Server struct {
	cfg Config
	log *slog.Logger
	cms cmsCodec
}

// Content types and limits.
const (
	ContentTypeCACert     = "application/x-x509-ca-cert"
	ContentTypeCARACert   = "application/x-x509-ca-ra-cert"
	ContentTypePKIMessage = "application/x-pki-message"
	// MaxMessageSize bounds PKIOperation request bodies.
	MaxMessageSize = 1 << 20
)

// Capabilities is the GetCACaps response, one capability per line.
var Capabilities = []string{"AES", "POSTPKIOperation", "SHA-256", "SHA-1", "SCEPStandard", "Renewal"}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.CA == nil {
		return nil, fmt.Errorf("scep: Config.CA is required: %w", core.ErrInvalid)
	}
	if cfg.Validator == nil {
		return nil, fmt.Errorf("scep: Config.Validator is required: %w", core.ErrInvalid)
	}
	if cfg.CA.Certificate() == nil || cfg.CA.PrivateKey() == nil {
		return nil, fmt.Errorf("scep: CA has no certificate or key: %w", core.ErrInvalid)
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &Server{cfg: cfg, log: log.With("component", "scep"), cms: stdCMS{}}, nil
}

// Register mounts the server at core.PathSCEP.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathSCEP, s)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	op := r.URL.Query().Get("operation")
	switch op {
	case "GetCACaps":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, strings.Join(Capabilities, "\n"))
	case "GetCACert":
		w.Header().Set("Content-Type", ContentTypeCACert)
		_, _ = w.Write(s.cfg.CA.Certificate().Raw)
	case "PKIOperation":
		s.pkiOperation(w, r)
	case "":
		http.Error(w, "missing operation parameter", http.StatusBadRequest)
	default:
		http.Error(w, "unsupported operation", http.StatusBadRequest)
	}
}

func (s *Server) pkiOperation(w http.ResponseWriter, r *http.Request) {
	var msg []byte
	if r.Method == http.MethodGet {
		m := r.URL.Query().Get("message")
		if m == "" {
			http.Error(w, "missing message parameter", http.StatusBadRequest)
			return
		}
		if len(m) > MaxMessageSize*4/3+4 {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		b, err := decodeBase64(m)
		if err != nil {
			http.Error(w, "message is not base64", http.StatusBadRequest)
			return
		}
		msg = b
	} else {
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxMessageSize+1))
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		if len(body) > MaxMessageSize {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		// RFC 8894 says binary; tolerate clients that send base64.
		if len(body) > 0 && body[0] != 0x30 {
			if b, err := decodeBase64(string(body)); err == nil {
				body = b
			}
		}
		msg = body
	}
	if len(msg) == 0 {
		http.Error(w, "empty message", http.StatusBadRequest)
		return
	}

	resp, err := s.handlePKIMessage(r.Context(), msg)
	if err != nil {
		var he *httpError
		if errors.As(err, &he) {
			s.log.Warn("scep: rejected PKIOperation", "status", he.status, "err", he.err)
			http.Error(w, he.msg, he.status)
			return
		}
		s.log.Error("scep: PKIOperation failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ContentTypePKIMessage)
	_, _ = w.Write(resp)
}

// decodeBase64 accepts standard or URL-safe alphabets, with or without
// padding, and ignores whitespace. A '+' turned into ' ' by form decoding
// of an unescaped query parameter is restored.
func decodeBase64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t':
			return -1
		case ' ':
			return '+'
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

// httpError is a request that cannot be answered with a CertRep at all.
type httpError struct {
	status int
	msg    string
	err    error
}

func (e *httpError) Error() string { return fmt.Sprintf("%s: %v", e.msg, e.err) }

func badHTTP(msg string, err error) error {
	return &httpError{status: http.StatusBadRequest, msg: msg, err: err}
}
