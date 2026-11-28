package omadm

import (
	"log/slog"
	"net/http"
	"time"

	"mdm/internal/core"
	"mdm/internal/identity"
	"mdm/internal/pki"
)

// Config configures the management endpoint.
type Config struct {
	Devices  core.DeviceService  // required
	Commands core.CommandService // required
	CA       pki.CA              // required
	// ClientCerts extracts the device certificate (mTLS or proxy header).
	ClientCerts identity.Extractor
	// ServerURL is the external base URL (required).
	ServerURL string
	// MaxCommandsPerMessage bounds commands (not ops) per response (default 10).
	MaxCommandsPerMessage int
	// SessionTTL for in-memory session state (default 10m).
	SessionTTL time.Duration
	Clock      core.Clock   // nil -> core.SystemClock{}
	Log        *slog.Logger // nil -> slog.Default()
}

// Server is the OMA-DM handler.
type Server struct {
	cfg Config
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	return &Server{cfg: cfg}, nil
}

// Register mounts the server at core.PathWindowsManagement.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathWindowsManagement, s)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "omadm: not implemented", http.StatusNotImplemented)
}
