package apns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// APNs endpoints. MDM push certificates work only against production.
const (
	ProductionURL  = "https://api.push.apple.com"
	DevelopmentURL = "https://api.sandbox.push.apple.com"
)

// Defaults used by NewClient.
const (
	// DefaultTimeout bounds one push when ClientConfig.Timeout is 0.
	DefaultTimeout = 15 * time.Second
	// MaxConcurrentPushes bounds the number of in-flight pushes per Client.
	MaxConcurrentPushes = 64
	// Expiration is how long APNs keeps an undeliverable MDM push
	// (apns-expiration). MDM pushes carry no data, so a day is plenty.
	Expiration = 24 * time.Hour
)

// OIDUserID is the X.500 userid attribute (0.9.2342.19200300.100.1.1) that
// carries the push topic in an MDM push certificate subject.
var OIDUserID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}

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

// TokenInvalid reports whether APNs said the device token is no longer
// usable (410, or reason BadDeviceToken / Unregistered / DeviceTokenNotForTopic).
// Callers may stop pushing to such a device until its next TokenUpdate.
func (e *PushError) TokenInvalid() bool {
	if e.StatusCode == http.StatusGone {
		return true
	}
	switch e.Reason {
	case "BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic", "ExpiredToken":
		return true
	}
	return false
}

// Temporary reports whether the failure is worth retrying later (429, 5xx).
func (e *PushError) Temporary() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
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
	// Topic is the push topic used for every push. Empty -> derived from
	// Certificate (TopicFromCertificate). When the client has a topic,
	// Notification.Topic (which originates from the device's TokenUpdate)
	// is ignored; it is only used when no topic is known (tests with a
	// bare HTTPClient).
	Topic string
}

// Client is the HTTP/2 APNs Pusher. It is safe for concurrent use.
type Client struct {
	cfg     ClientConfig
	baseURL string
	hc      *http.Client
	timeout time.Duration
	sem     chan struct{}
	now     func() time.Time
	topic   string // server push topic ("" -> use Notification.Topic)
}

// Topic returns the push topic the client pushes with ("" if unknown).
func (c *Client) Topic() string { return c.topic }

func certificateTopic(tc tls.Certificate) string {
	leaf := tc.Leaf
	if leaf == nil && len(tc.Certificate) > 0 {
		var err error
		if leaf, err = x509.ParseCertificate(tc.Certificate[0]); err != nil {
			return ""
		}
	}
	if leaf == nil {
		return ""
	}
	t, err := TopicFromCertificate(leaf)
	if err != nil {
		return ""
	}
	return t
}

var _ Pusher = (*Client)(nil)

// NewClient builds a Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	base := strings.TrimRight(cfg.BaseURL, "/")
	if base == "" {
		base = ProductionURL
	}
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return nil, fmt.Errorf("apns: invalid BaseURL %q: %w", cfg.BaseURL, core.ErrInvalid)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	topic := cfg.Topic
	if topic == "" {
		topic = certificateTopic(cfg.Certificate)
	}
	hc := cfg.HTTPClient
	if hc == nil {
		if len(cfg.Certificate.Certificate) == 0 || cfg.Certificate.PrivateKey == nil {
			return nil, fmt.Errorf("apns: push certificate and key required: %w", core.ErrInvalid)
		}
		tr := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cfg.Certificate},
				MinVersion:   tls.VersionTLS12,
			},
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     5 * time.Minute,
			MaxIdleConnsPerHost: 4,
		}
		hc = &http.Client{Transport: tr}
	}
	return &Client{
		cfg:     cfg,
		baseURL: base,
		hc:      hc,
		timeout: timeout,
		sem:     make(chan struct{}, MaxConcurrentPushes),
		now:     time.Now,
		topic:   topic,
	}, nil
}

// Push implements Pusher. It returns *PushError for non-200 APNs responses,
// an error wrapping core.ErrInvalid for an unusable Notification, and the
// context / transport error otherwise.
func (c *Client) Push(ctx context.Context, n Notification) error {
	if len(n.Token) == 0 {
		return fmt.Errorf("apns: empty device token: %w", core.ErrInvalid)
	}
	if n.PushMagic == "" {
		return fmt.Errorf("apns: empty PushMagic: %w", core.ErrInvalid)
	}
	topic := c.topic
	if topic == "" {
		topic = n.Topic
	}
	if topic == "" {
		return fmt.Errorf("apns: empty topic: %w", core.ErrInvalid)
	}

	// Concurrency limit.
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("apns: push: %w", ctx.Err())
	}
	defer func() { <-c.sem }()

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	body, err := json.Marshal(struct {
		MDM string `json:"mdm"`
	}{n.PushMagic})
	if err != nil {
		return fmt.Errorf("apns: encode body: %w", err)
	}
	url := c.baseURL + "/3/device/" + hex.EncodeToString(n.Token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("apns: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apns-topic", topic)
	req.Header.Set("apns-push-type", "mdm")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", strconv.FormatInt(c.now().Add(Expiration).Unix(), 10))

	resp, err := c.hc.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			return fmt.Errorf("apns: push: %w (%v)", ctxErr, err)
		}
		return fmt.Errorf("apns: push: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	pe := &PushError{StatusCode: resp.StatusCode, APNsID: resp.Header.Get("apns-id")}
	var e struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(data, &e) == nil && e.Reason != "" {
		pe.Reason = e.Reason
	} else {
		pe.Reason = http.StatusText(resp.StatusCode)
	}
	return pe
}

// TopicFromCertificate returns the push topic of an MDM push certificate:
// the value of the subject UID attribute (OID 0.9.2342.19200300.100.1.1),
// e.g. "com.apple.mgmt.External.<uuid>". Error if absent.
func TopicFromCertificate(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", fmt.Errorf("apns: nil certificate: %w", core.ErrInvalid)
	}
	if t := topicFromNames(cert.Subject.Names); t != "" {
		return t, nil
	}
	// Fall back to parsing the raw subject (Names is populated by
	// x509.ParseCertificate, but a hand-built cert may only have RawSubject).
	if len(cert.RawSubject) > 0 {
		var seq pkix.RDNSequence
		if rest, err := asn1.Unmarshal(cert.RawSubject, &seq); err == nil && len(rest) == 0 {
			var name pkix.Name
			name.FillFromRDNSequence(&seq)
			if t := topicFromNames(name.Names); t != "" {
				return t, nil
			}
		}
	}
	return "", fmt.Errorf("apns: certificate subject has no UID (push topic): %w", core.ErrInvalid)
}

func topicFromNames(names []pkix.AttributeTypeAndValue) string {
	for _, atv := range names {
		if atv.Type.Equal(OIDUserID) {
			if s, ok := atv.Value.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// LoadCertificatePEM parses an MDM push certificate and private key from
// PEM (as produced by `openssl pkcs12 -in push.p12 -nodes`). The returned
// certificate has Leaf set. PKCS#12 is not supported by the standard
// library; convert .p12 files to PEM first.
func LoadCertificatePEM(certPEM, keyPEM []byte) (tls.Certificate, error) {
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("apns: load push certificate: %v: %w", err, core.ErrInvalid)
	}
	if c.Leaf == nil {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("apns: parse push certificate: %v: %w", err, core.ErrInvalid)
		}
		c.Leaf = leaf
	}
	return c, nil
}

// NewNotifier adapts a Pusher to core.Notifier. Notify pushes only for
// macOS devices with d.Apple.HasPushToken(); otherwise it returns nil.
// Topic is d.Apple.Topic, but a *Client always pushes with its own
// (push-certificate) topic instead.
func NewNotifier(p Pusher) core.Notifier {
	return notifier{p: p}
}

type notifier struct{ p Pusher }

func (n notifier) Notify(ctx context.Context, d *core.Device) error {
	if n.p == nil || d == nil || d.Platform != core.PlatformMacOS || !d.Apple.HasPushToken() {
		return nil
	}
	err := n.p.Push(ctx, Notification{
		Token:     d.Apple.Token,
		PushMagic: d.Apple.PushMagic,
		Topic:     d.Apple.Topic,
	})
	if err != nil {
		return fmt.Errorf("apns: notify device %s: %w", d.ID, err)
	}
	return nil
}
