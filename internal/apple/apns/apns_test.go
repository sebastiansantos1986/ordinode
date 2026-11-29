package apns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

const testTopic = "com.apple.mgmt.External.0c1f7b4e-5e2a-4d8a-9a43-8a1c2b3d4e5f"

type captured struct {
	Method, Path, Proto string
	Header              http.Header
	Body                []byte
	ClientCN            string
}

// newAPNsServer starts an HTTP/2 TLS server that requires a client cert and
// replies with status/body. It returns the server and a channel of requests.
func newAPNsServer(t *testing.T, status int, body string) (*httptest.Server, chan captured) {
	t.Helper()
	ch := make(chan captured, 16)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c := captured{Method: r.Method, Path: r.URL.Path, Proto: r.Proto, Header: r.Header.Clone(), Body: b}
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			c.ClientCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		ch <- c
		w.Header().Set("apns-id", "11111111-2222-3333-4444-555555555555")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, ch
}

// pushCert returns a tls.Certificate that looks like an MDM push cert.
func pushCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	ca := testutil.NewCA(t)
	key := testutil.SharedRSAKey(t)
	cert := ca.Issue(t, &x509.Certificate{
		Subject: pkix.Name{
			CommonName: "APSP:" + testTopic[len("com.apple.mgmt.External."):],
			ExtraNames: []pkix.AttributeTypeAndValue{{Type: OIDUserID, Value: testTopic}},
		},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &key.PublicKey)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}, cert
}

// newTestClient builds a Client via NewClient using the push certificate
// (exercising the real transport) and trusts the test server.
func newTestClient(t *testing.T, srv *httptest.Server, timeout time.Duration) *Client {
	t.Helper()
	cert, _ := pushCert(t)
	c, err := NewClient(ClientConfig{Certificate: cert, BaseURL: srv.URL, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return c
}

func TestPushSuccess(t *testing.T) {
	srv, ch := newAPNsServer(t, http.StatusOK, "")
	c := newTestClient(t, srv, 0)
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	c.now = func() time.Time { return fixed }

	err := c.Push(context.Background(), Notification{
		Token: []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01}, PushMagic: "magic-123", Topic: testTopic,
	})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	r := <-ch
	if r.Method != http.MethodPost {
		t.Errorf("method %s", r.Method)
	}
	if r.Path != "/3/device/deadbeef01" {
		t.Errorf("path %s", r.Path)
	}
	if r.Proto != "HTTP/2.0" {
		t.Errorf("proto %s, want HTTP/2.0", r.Proto)
	}
	if r.ClientCN == "" {
		t.Error("client certificate not presented")
	}
	want := map[string]string{
		"apns-topic":      testTopic,
		"apns-push-type":  "mdm",
		"apns-priority":   "10",
		"apns-expiration": strconv.FormatInt(fixed.Add(Expiration).Unix(), 10),
		"Content-Type":    "application/json",
	}
	for k, v := range want {
		if got := r.Header.Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
	var body map[string]any
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatalf("body %q: %v", r.Body, err)
	}
	if len(body) != 1 || body["mdm"] != "magic-123" {
		t.Errorf("body %v", body)
	}
}

func TestPushErrors(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantReason   string
		tokenInvalid bool
		temporary    bool
	}{
		{"unregistered", 410, `{"reason":"Unregistered","timestamp":1700000000000}`, "Unregistered", true, false},
		{"bad token", 400, `{"reason":"BadDeviceToken"}`, "BadDeviceToken", true, false},
		{"topic", 400, `{"reason":"DeviceTokenNotForTopic"}`, "DeviceTokenNotForTopic", true, false},
		{"bad cert", 403, `{"reason":"BadCertificate"}`, "BadCertificate", false, false},
		{"too many", 429, `{"reason":"TooManyRequests"}`, "TooManyRequests", false, true},
		{"server", 503, `not json`, "Service Unavailable", false, true},
		{"empty body", 500, ``, "Internal Server Error", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ch := newAPNsServer(t, tt.status, tt.body)
			c := newTestClient(t, srv, 0)
			err := c.Push(context.Background(), Notification{Token: []byte{1, 2}, PushMagic: "m", Topic: testTopic})
			<-ch
			var pe *PushError
			if !errors.As(err, &pe) {
				t.Fatalf("err %v (%T), want *PushError", err, err)
			}
			if pe.StatusCode != tt.status || pe.Reason != tt.wantReason {
				t.Errorf("got %d %q, want %d %q", pe.StatusCode, pe.Reason, tt.status, tt.wantReason)
			}
			if pe.APNsID != "11111111-2222-3333-4444-555555555555" {
				t.Errorf("apns-id %q", pe.APNsID)
			}
			if pe.TokenInvalid() != tt.tokenInvalid || pe.Temporary() != tt.temporary {
				t.Errorf("TokenInvalid=%v Temporary=%v", pe.TokenInvalid(), pe.Temporary())
			}
			if pe.Error() == "" {
				t.Error("empty Error()")
			}
		})
	}
}

func TestPushInvalidNotification(t *testing.T) {
	c, err := NewClient(ClientConfig{HTTPClient: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		n    Notification
	}{
		{"no token", Notification{PushMagic: "m", Topic: "t"}},
		{"no magic", Notification{Token: []byte{1}, Topic: "t"}},
		{"no topic", Notification{Token: []byte{1}, PushMagic: "m"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := c.Push(context.Background(), tt.n); !errors.Is(err, core.ErrInvalid) {
				t.Errorf("err %v, want ErrInvalid", err)
			}
		})
	}
}

func TestNewClient(t *testing.T) {
	cert, _ := pushCert(t)
	tests := []struct {
		name    string
		cfg     ClientConfig
		wantErr bool
		wantURL string
	}{
		{"defaults", ClientConfig{Certificate: cert}, false, ProductionURL},
		{"sandbox", ClientConfig{Certificate: cert, BaseURL: DevelopmentURL + "/"}, false, DevelopmentURL},
		{"http client only", ClientConfig{HTTPClient: http.DefaultClient}, false, ProductionURL},
		{"no cert", ClientConfig{}, true, ""},
		{"bad url", ClientConfig{Certificate: cert, BaseURL: "ftp://x"}, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewClient(tt.cfg)
			if tt.wantErr {
				if !errors.Is(err, core.ErrInvalid) {
					t.Fatalf("err %v, want ErrInvalid", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.baseURL != tt.wantURL {
				t.Errorf("baseURL %q", c.baseURL)
			}
			if c.timeout != DefaultTimeout {
				t.Errorf("timeout %v", c.timeout)
			}
		})
	}
}

func TestPushTimeoutAndCancel(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	defer close(release)

	n := Notification{Token: []byte{1}, PushMagic: "m", Topic: testTopic}

	c, err := NewClient(ClientConfig{HTTPClient: srv.Client(), BaseURL: srv.URL, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = c.Push(context.Background(), n)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timeout: err %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("timeout not honored")
	}

	c2, _ := NewClient(ClientConfig{HTTPClient: srv.Client(), BaseURL: srv.URL, Timeout: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if err := c2.Push(ctx, n); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: err %v", err)
	}
}

func TestPushConcurrencyLimit(t *testing.T) {
	var inflight, peak atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := inflight.Add(1)
		for {
			p := peak.Load()
			if v <= p || peak.CompareAndSwap(p, v) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	c, err := NewClient(ClientConfig{HTTPClient: srv.Client(), BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.sem = make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Push(context.Background(), Notification{Token: []byte{byte(i)}, PushMagic: "m", Topic: "t"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if p := peak.Load(); p > 3 || p < 1 {
		t.Errorf("peak in-flight %d, want 1..3", p)
	}

	// A full semaphore + canceled context returns promptly.
	for i := 0; i < cap(c.sem); i++ {
		c.sem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Push(ctx, Notification{Token: []byte{1}, PushMagic: "m", Topic: "t"}); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
}

func TestTopicFromCertificate(t *testing.T) {
	_, withUID := pushCert(t)
	ca := testutil.NewCA(t)
	noUID, _ := ca.IssueClientRSA(t, "no uid")

	// A cert built by hand with only RawSubject set.
	rawSubj, err := asn1.Marshal(pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: OIDUserID, Value: testTopic}}}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	rawOnly := &x509.Certificate{RawSubject: rawSubj}

	tests := []struct {
		name    string
		cert    *x509.Certificate
		want    string
		wantErr bool
	}{
		{"uid", withUID, testTopic, false},
		{"raw subject only", rawOnly, testTopic, false},
		{"no uid", noUID, "", true},
		{"nil", nil, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TopicFromCertificate(tt.cert)
			if tt.wantErr {
				if !errors.Is(err, core.ErrInvalid) {
					t.Errorf("err %v, want ErrInvalid", err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestLoadCertificatePEM(t *testing.T) {
	_, cert := pushCert(t)
	key := testutil.SharedRSAKey(t)
	c, err := LoadCertificatePEM(testutil.CertPEM(cert), testutil.KeyPEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	if c.Leaf == nil {
		t.Fatal("Leaf nil")
	}
	if topic, err := TopicFromCertificate(c.Leaf); err != nil || topic != testTopic {
		t.Errorf("topic %q %v", topic, err)
	}
	if _, err := LoadCertificatePEM([]byte("junk"), []byte("junk")); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("junk: %v", err)
	}
	other := testutil.RSAKey(t)
	if _, err := LoadCertificatePEM(testutil.CertPEM(cert), testutil.KeyPEM(t, other)); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("mismatched key: %v", err)
	}
}

type fakePusher struct {
	mu    sync.Mutex
	calls []Notification
	err   error
}

func (f *fakePusher) Push(_ context.Context, n Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, n)
	return f.err
}

func TestNotifier(t *testing.T) {
	good := &core.Device{ID: "d1", Platform: core.PlatformMacOS, Apple: &core.AppleDeviceState{
		Token: []byte{9, 9}, PushMagic: "pm", Topic: testTopic,
	}}
	tests := []struct {
		name      string
		dev       *core.Device
		pushErr   error
		wantCalls int
		wantErr   bool
	}{
		{"pushes", good, nil, 1, false},
		{"push error", good, &PushError{StatusCode: 410, Reason: "Unregistered"}, 1, true},
		{"nil device", nil, nil, 0, false},
		{"windows", &core.Device{Platform: core.PlatformWindows, Windows: &core.WindowsDeviceState{}}, nil, 0, false},
		{"no apple state", &core.Device{Platform: core.PlatformMacOS}, nil, 0, false},
		{"no token", &core.Device{Platform: core.PlatformMacOS, Apple: &core.AppleDeviceState{PushMagic: "pm", Topic: "t"}}, nil, 0, false},
		{"no magic", &core.Device{Platform: core.PlatformMacOS, Apple: &core.AppleDeviceState{Token: []byte{1}, Topic: "t"}}, nil, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &fakePusher{err: tt.pushErr}
			err := NewNotifier(fp).Notify(context.Background(), tt.dev)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err %v", err)
			}
			if tt.wantErr {
				var pe *PushError
				if !errors.As(err, &pe) || pe.Reason != "Unregistered" {
					t.Errorf("err %v does not unwrap to PushError", err)
				}
			}
			if len(fp.calls) != tt.wantCalls {
				t.Fatalf("calls %d", len(fp.calls))
			}
			if tt.wantCalls == 1 {
				n := fp.calls[0]
				if string(n.Token) != string(good.Apple.Token) || n.PushMagic != "pm" || n.Topic != testTopic {
					t.Errorf("notification %+v", n)
				}
			}
		})
	}
	if err := NewNotifier(nil).Notify(context.Background(), good); err != nil {
		t.Errorf("nil pusher: %v", err)
	}
}

// The push topic comes from the server's push certificate, never from the
// device-supplied Notification.Topic.
func TestPushUsesCertificateTopic(t *testing.T) {
	srv, ch := newAPNsServer(t, http.StatusOK, "")
	c := newTestClient(t, srv, 0)
	if got := c.Topic(); got != testTopic {
		t.Fatalf("Topic() = %q, want %q", got, testTopic)
	}
	for _, topic := range []string{"com.apple.mgmt.External.attacker", ""} {
		err := c.Push(context.Background(), Notification{Token: []byte{1}, PushMagic: "m", Topic: topic})
		if err != nil {
			t.Fatalf("Push(topic %q): %v", topic, err)
		}
		if r := <-ch; r.Header.Get("apns-topic") != testTopic {
			t.Errorf("apns-topic = %q, want %q", r.Header.Get("apns-topic"), testTopic)
		}
	}
	// ClientConfig.Topic overrides the certificate.
	c2, err := NewClient(ClientConfig{HTTPClient: http.DefaultClient, Topic: "explicit"})
	if err != nil || c2.Topic() != "explicit" {
		t.Fatalf("explicit topic: %v %q", err, c2.Topic())
	}
}
