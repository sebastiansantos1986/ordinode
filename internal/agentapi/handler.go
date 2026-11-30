package agentapi

import (
	"crypto/x509"
	"log/slog"
	"net/http"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// HandlerConfig configures NewHandler.
type HandlerConfig struct {
	Agents        core.AgentService        // required
	Notifications core.NotificationService // nil -> notification paths answer 501
	CA            pki.CA                   // required (Verify + template check)
	// ClientCerts extracts the client certificate (TLS or trusted-proxy
	// header mode), the same Extractor the MDM endpoints use.
	ClientCerts identity.Extractor
	// ClientIP returns the client address for the enroll rate limit (nil ->
	// host of RemoteAddr). The server passes the API's ClientIP function.
	ClientIP func(*http.Request) string
	Log      *slog.Logger
}

// Handler serves the agent API.
type Handler struct {
	cfg HandlerConfig
}

var _ http.Handler = (*Handler)(nil)

// NewHandler validates cfg (ErrInvalid when Agents or CA is nil).
func NewHandler(cfg HandlerConfig) (*Handler, error) { return nil, core.ErrNotImplemented }

// Register mounts the handler on core.PathAgentPrefix (method-less
// pattern; methods are checked per route, 405 otherwise).
func (h *Handler) Register(mux *http.ServeMux) { mux.Handle(core.PathAgentPrefix, h) }

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "not implemented", http.StatusNotImplemented)
}

// ParseCSR parses and checks a DER PKCS#10 request: signature valid, key
// ECDSA P-256/P-384 or RSA >= 2048. Errors wrap core.ErrInvalid.
func ParseCSR(der []byte) (*x509.CertificateRequest, error) { return nil, core.ErrNotImplemented }
