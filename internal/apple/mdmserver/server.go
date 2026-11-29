package mdmserver

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/apple/commands"
	"github.com/sebastiansantos1986/ordinode/internal/apple/enrollprofile"
	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
)

// Config configures the Apple MDM endpoints.
type Config struct {
	Devices     core.DeviceService     // required
	Enrollments core.EnrollmentService // required
	Commands    core.CommandService    // required
	CA          pki.CA                 // required
	// ClientCerts extracts mTLS / proxy-header certs. They are only used as
	// the device identity when AllowMTLSIdentity is true.
	ClientCerts identity.Extractor
	// AllowMTLSIdentity lets check-in / connect requests without an
	// Mdm-Signature header authenticate with the mTLS (or proxy-header)
	// client certificate instead. Off by default: the enrollment profile
	// always sets SignMessage=true, so every genuine device request carries
	// an Mdm-Signature, and a header-supplied certificate (which a
	// misconfigured proxy may pass through from the client) is not proof of
	// key possession on its own.
	AllowMTLSIdentity bool
	// ServerURL is the external base URL, e.g. "https://mdm.example.com".
	ServerURL string // required
	// Topic is the APNs topic of the push certificate ("" -> enrollment
	// profile download answers 503).
	Topic string
	// ProfileIdentifier is the enrollment profile PayloadIdentifier
	// (default "com.ordinode.enroll").
	ProfileIdentifier string
	// Organization shown in the profile.
	Organization string
	// SignProfiles signs the enrollment profile with the CA key.
	SignProfiles bool
	// IncludeRootCA embeds the CA certificate as a root payload.
	IncludeRootCA bool
	Log           *slog.Logger // nil -> slog.Default()
}

// DefaultProfileIdentifier is used when Config.ProfileIdentifier is empty.
const DefaultProfileIdentifier = "com.ordinode.enroll"

// MaxBodyBytes is the maximum accepted check-in / connect request body.
const MaxBodyBytes = 32 << 20

// notNowSessionTTL bounds how long a "NotNow seen in this connect session"
// marker lives without an Idle report clearing it.
const notNowSessionTTL = 15 * time.Minute

// Server serves the Apple device-facing endpoints. It is safe for
// concurrent use.
type Server struct {
	cfg Config
	log *slog.Logger

	// Seams onto other packages (replaced by fakes in tests).
	decodePlist     func(data []byte, v any) error
	parseResponse   func(body []byte) (*commands.Response, error)
	verifyDetached  func(sig, body []byte) (*x509.Certificate, error)
	generateProfile func(opts enrollprofile.Options) ([]byte, error)
	signProfile     func(profile []byte, cert *x509.Certificate, key crypto.Signer, chain []*x509.Certificate) ([]byte, error)
	now             func() time.Time

	// notNow records devices that reported NotNow during the current connect
	// session (cleared by the next Idle report). While set, NextForDevice is
	// called with skipNotNow = true so a NotNow'd command is not offered again
	// in the same session even after the device acknowledged another command.
	mu     sync.Mutex
	notNow map[string]time.Time
}

// New validates cfg (required fields -> error wrapping core.ErrInvalid).
func New(cfg Config) (*Server, error) {
	var missing []string
	if cfg.Devices == nil {
		missing = append(missing, "Devices")
	}
	if cfg.Enrollments == nil {
		missing = append(missing, "Enrollments")
	}
	if cfg.Commands == nil {
		missing = append(missing, "Commands")
	}
	if cfg.CA == nil {
		missing = append(missing, "CA")
	}
	if cfg.ServerURL == "" {
		missing = append(missing, "ServerURL")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("mdmserver: missing required config %v: %w", missing, core.ErrInvalid)
	}
	if cfg.ProfileIdentifier == "" {
		cfg.ProfileIdentifier = DefaultProfileIdentifier
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		cfg:             cfg,
		log:             log.With("component", "apple-mdm"),
		decodePlist:     plist.Unmarshal,
		parseResponse:   commands.ParseResponse,
		verifyDetached:  cmsVerifyDetached,
		generateProfile: enrollprofile.Generate,
		signProfile:     enrollprofile.Sign,
		now:             time.Now,
		notNow:          make(map[string]time.Time),
	}, nil
}

func cmsVerifyDetached(sig, body []byte) (*x509.Certificate, error) {
	sd, err := cms.VerifyDetached(sig, body)
	if err != nil {
		return nil, err
	}
	c := sd.Signer()
	if c == nil {
		return nil, cms.ErrNoSigner
	}
	return c, nil
}

// Register mounts EnrollHandler, CheckinHandler and ConnectHandler at
// core.PathAppleEnroll, core.PathAppleCheckin, core.PathAppleConnect.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathAppleEnroll, s.EnrollHandler())
	mux.Handle(core.PathAppleCheckin, s.CheckinHandler())
	mux.Handle(core.PathAppleConnect, s.ConnectHandler())
}

// EnrollHandler serves the .mobileconfig download.
func (s *Server) EnrollHandler() http.Handler { return http.HandlerFunc(s.serveEnroll) }

// CheckinHandler serves the check-in protocol.
func (s *Server) CheckinHandler() http.Handler { return http.HandlerFunc(s.serveCheckin) }

// ConnectHandler serves the command/connect protocol.
func (s *Server) ConnectHandler() http.Handler { return http.HandlerFunc(s.serveConnect) }

// --- NotNow session tracking

func (s *Server) markNotNow(deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.notNow[deviceID] = now
	// Opportunistic pruning keeps the map bounded by active devices.
	if len(s.notNow) > 1024 {
		for id, t := range s.notNow {
			if now.Sub(t) > notNowSessionTTL {
				delete(s.notNow, id)
			}
		}
	}
}

func (s *Server) clearNotNow(deviceID string) {
	s.mu.Lock()
	delete(s.notNow, deviceID)
	s.mu.Unlock()
}

func (s *Server) inNotNowSession(deviceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.notNow[deviceID]
	if !ok {
		return false
	}
	if s.now().Sub(t) > notNowSessionTTL {
		delete(s.notNow, deviceID)
		return false
	}
	return true
}

// --- HTTP helpers

func allowMethods(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, m := range methods {
		if r.Method == m {
			return true
		}
	}
	allow := ""
	for i, m := range methods {
		if i > 0 {
			allow += ", "
		}
		allow += m
	}
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// statusForServiceError maps a core service error to an HTTP status.
// 401 is reserved for identity failures (Apple devices may unenroll on 401).
func statusForServiceError(err error) int {
	switch {
	case errors.Is(err, core.ErrUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, core.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, core.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, core.ErrConflict):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func writeEmpty(w http.ResponseWriter) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}
