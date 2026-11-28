package api

import (
	"log/slog"
	"net/http"

	"mdm/internal/core"
)

// Config configures the API.
type Config struct {
	Services *core.Services // required
	// BootstrapToken, if non-empty, is accepted as an admin bearer secret.
	BootstrapToken string
	// ServerURL is the external base URL used for enrollment links.
	ServerURL string
	// Info is returned by GET /api/v1/info (ServerURL is filled from Config).
	Info Info
	Log  *slog.Logger // nil -> slog.Default()
}

// Info describes the server for the UI.
type Info struct {
	Version        string          `json:"version"`
	ServerURL      string          `json:"server_url"`
	APNsTopic      string          `json:"apns_topic,omitempty"`
	PushConfigured bool            `json:"push_configured"`
	Platforms      []core.Platform `json:"platforms"`
}

// EnrollmentTokenCreated is the POST /enrollment-tokens response; the secret
// and links are only ever shown here.
type EnrollmentTokenCreated struct {
	Token  core.EnrollmentToken `json:"token"`
	Secret string               `json:"secret"`
	// AppleEnrollURL = core.AppleEnrollURL(ServerURL, Secret) (empty for windows-only tokens).
	AppleEnrollURL string `json:"apple_enroll_url,omitempty"`
	// WindowsEnrollURL = core.WindowsEnrollURL(ServerURL) (empty for macos-only tokens).
	WindowsEnrollURL string `json:"windows_enroll_url,omitempty"`
}

// APITokenCreated is the POST /api-tokens response.
type APITokenCreated struct {
	Token  core.APIToken `json:"token"`
	Secret string        `json:"secret"`
}

// ErrorBody is the JSON error envelope.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the content of ErrorBody.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ListResponse is the JSON list envelope. NextOffset is nil when there are
// no more items.
type ListResponse[T any] struct {
	Items      []T  `json:"items"`
	NextOffset *int `json:"next_offset"`
}

// API is the admin API handler.
type API struct {
	cfg Config
}

// New validates cfg and returns the API.
func New(cfg Config) (*API, error) {
	return &API{cfg: cfg}, nil
}

// Register mounts the API at core.PathAPIPrefix.
func (a *API) Register(mux *http.ServeMux) {
	mux.Handle(core.PathAPIPrefix, a)
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = w.Write([]byte(`{"error":{"code":"not_implemented","message":"api not implemented"}}`))
}
