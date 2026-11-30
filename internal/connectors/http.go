package connectors

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Error is a connector failure. Status is the HTTP status (0 = network).
// Messages never contain credentials or tokens.
type Error struct {
	Source string
	Status int
	Msg    string
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Source, e.Msg) }

// HTTP is the retrying JSON client shared by the connectors.
type HTTP struct {
	Client  *http.Client // nil -> http.DefaultClient
	Source  string       // label used in errors ("Intune", "Jamf", "CrowdStrike")
	Retries int          // 0 -> 4
	Timeout time.Duration
	// Sleep is replaced in tests (nil -> time.Sleep honouring ctx).
	Sleep func(ctx context.Context, d time.Duration) error
}

// Do sends req with retries (429/5xx/network/timeouts) and returns the
// response with its body fully read (so truncated bodies are retried).
// Non-2xx after retries -> *Error with the 401/403 hints.
func (h *HTTP) Do(ctx context.Context, req *http.Request) (*http.Response, []byte, error) {
	return nil, nil, core.ErrNotImplemented
}

// GetJSON GETs url with headers and decodes the JSON body into v.
func (h *HTTP) GetJSON(ctx context.Context, url string, headers http.Header, v any) error {
	return core.ErrNotImplemented
}

// MapLimit runs fn over n items with at most limit in flight; the first
// error cancels the rest and is returned.
func MapLimit(ctx context.Context, n, limit int, fn func(ctx context.Context, i int) error) error {
	return core.ErrNotImplemented
}
