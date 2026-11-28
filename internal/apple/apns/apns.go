package apns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"time"

	"mdm/internal/core"
)

// APNs endpoints. MDM push certificates work only against production.
const (
	ProductionURL  = "https://api.push.apple.com"
	DevelopmentURL = "https://api.sandbox.push.apple.com"
)

// Notification is one MDM push.
type Notification struct {
	Token     []byte // raw device token from TokenUpdate
	PushMagic string
	Topic     string // must equal the push certificate topic
}

// Pusher sends MDM pushes.
type Pusher interface {
	Push(ctx context.Context, n Notification) error
}

// PushError is returned for non-200 APNs responses.
type PushError struct {
	StatusCode int    // HTTP status (400, 403, 410, ...)
	Reason     string // APNs "reason", e.g. "BadDeviceToken", "Unregistered"
	APNsID     string // apns-id response header
}

func (e *PushError) Error() string {
	return fmt.Sprintf("apns: push failed: %d %s", e.StatusCode, e.Reason)
}

// ClientConfig configures NewClient.
type ClientConfig struct {
	// Certificate is the MDM push certificate + key (required unless
	// HTTPClient is given).
	Certificate tls.Certificate
	// BaseURL defaults to ProductionURL (tests point it at an httptest server).
	BaseURL string
	// HTTPClient overrides the client built from Certificate (tests).
	HTTPClient *http.Client
	// Timeout per push (default 15s).
	Timeout time.Duration
}

// Client is the HTTP/2 APNs Pusher.
type Client struct {
	cfg ClientConfig
}

var _ Pusher = (*Client)(nil)

// NewClient builds a Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	return &Client{cfg: cfg}, nil
}

// Push implements Pusher.
func (c *Client) Push(ctx context.Context, n Notification) error {
	return fmt.Errorf("apns.Push: %w", core.ErrNotImplemented)
}

// TopicFromCertificate returns the push topic of an MDM push certificate:
// the value of the subject UID attribute (OID 0.9.2342.19200300.100.1.1),
// e.g. "com.apple.mgmt.External.<uuid>". Error if absent.
func TopicFromCertificate(cert *x509.Certificate) (string, error) {
	return "", fmt.Errorf("apns.TopicFromCertificate: %w", core.ErrNotImplemented)
}

// NewNotifier adapts a Pusher to core.Notifier. Notify pushes only for
// macOS devices with d.Apple.HasPushToken(); otherwise it returns nil.
// Topic is d.Apple.Topic.
func NewNotifier(p Pusher) core.Notifier {
	return notifier{p: p}
}

type notifier struct{ p Pusher }

func (n notifier) Notify(ctx context.Context, d *core.Device) error {
	return fmt.Errorf("apns.Notify: %w", core.ErrNotImplemented)
}
