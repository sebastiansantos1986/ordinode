// Package e2e drives the real mdmserver wiring (internal/server) over TLS
// with protocol clients written from the specs: an Apple device (SCEP,
// check-in, connect with Mdm-Signature), a Windows device (MS-MDE2
// discovery/policy/WSTEP, OMA-DM over mTLS), a fake APNs gateway and the
// admin API / UI.
package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/server"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

const proxyCertHeader = "X-SSL-Client-Cert"

const adminToken = "e2e-bootstrap-admin-token-0123456789"

// proxySecret is the shared secret the TLS-terminating proxy sends in
// proxySecretHeader (MDM_CLIENT_CERT_PROXY_SECRET).
const (
	proxySecret       = "e2e-proxy-secret-0123456789"
	proxySecretHeader = "X-MDM-Proxy-Secret"
)

// push is one request received by the fake APNs gateway.
type push struct {
	Token     string // hex device token from the path
	Topic     string
	PushType  string
	PushMagic string
}

// fakeAPNs is an HTTP/2 TLS server that records MDM pushes.
type fakeAPNs struct {
	srv      *httptest.Server
	mu       sync.Mutex
	pushes   []push
	certSeen []*x509.Certificate
	notify   chan struct{}
	failWith atomic.Int32 // non-zero: answer every push with this status
}

func newFakeAPNs(t *testing.T) *fakeAPNs {
	f := &fakeAPNs{notify: make(chan struct{}, 100)}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, `{"reason":"BadProtocol"}`, http.StatusBadRequest)
			return
		}
		if code := f.failWith.Load(); code != 0 {
			w.Header().Set("apns-id", core.NewID())
			w.WriteHeader(int(code))
			if code == http.StatusGone {
				_, _ = w.Write([]byte(`{"reason":"Unregistered","timestamp":1700000000000}`))
			} else {
				_, _ = w.Write([]byte(`{"reason":"InternalServerError"}`))
			}
			return
		}
		if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/3/device/") {
			http.Error(w, `{"reason":"BadPath"}`, http.StatusNotFound)
			return
		}
		var body struct {
			MDM string `json:"mdm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.MDM == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"reason":"BadPayload"}`))
			return
		}
		f.mu.Lock()
		f.pushes = append(f.pushes, push{
			Token: strings.TrimPrefix(r.URL.Path, "/3/device/"), Topic: r.Header.Get("apns-topic"),
			PushType: r.Header.Get("apns-push-type"), PushMagic: body.MDM,
		})
		if r.TLS != nil {
			f.certSeen = append(f.certSeen, r.TLS.PeerCertificates...)
		}
		f.mu.Unlock()
		w.Header().Set("apns-id", core.NewID())
		w.WriteHeader(http.StatusOK)
		select {
		case f.notify <- struct{}{}:
		default:
		}
	}))
	f.srv.EnableHTTP2 = true
	f.srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPNs) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pushes)
}

// waitPush waits for a push with the given PushMagic received after the
// first n pushes and returns it.
func (f *fakeAPNs) waitPush(t *testing.T, n int, magic string) push {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		f.mu.Lock()
		for i := n; i < len(f.pushes); i++ {
			if f.pushes[i].PushMagic == magic {
				p := f.pushes[i]
				f.mu.Unlock()
				return p
			}
		}
		f.mu.Unlock()
		select {
		case <-f.notify:
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatalf("no APNs push for this device after the first %d pushes", n)
		}
	}
}

// env is one running server.
type env struct {
	t       *testing.T
	srv     *httptest.Server
	app     *server.Server
	baseURL string
	caCert  *x509.Certificate
	pool    *x509.CertPool
	client  *http.Client // trusts our CA, no client cert
	apns    *fakeAPNs
	topic   string
	pushKey *x509.Certificate
	// profileSigner is the expected signer of the enrollment profile
	// (the CA unless MDM_PROFILE_SIGNING_CERT is set).
	profileSigner *x509.Certificate
	caDir         string
	// backendURL is the plain-HTTP backend behind the proxy (behindProxy
	// only): requests sent there bypass the proxy's header rewriting.
	backendURL string
}

// newEnv starts the real server wiring on an httptest TLS listener with
// tls_auto (server cert from our CA), client-cert requesting, the memory
// store, a temp CA dir and a fake APNs gateway.
func newEnv(t *testing.T) *env { return newEnvWith(t, false, nil) }

// newEnvWith(t, true) runs the server behind a TLS-terminating reverse
// proxy (like deploy/nginx.conf.example): plain HTTP backend, client
// certificate forwarded URL-escaped in X-SSL-Client-Cert.
func newEnvWith(t *testing.T, behindProxy bool, extraEnv func(dir string) map[string]string) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t, apns: newFakeAPNs(t)}

	// APNs push certificate carrying the topic in the UID attribute (as
	// Apple's MDM push certificates do).
	e.topic = "com.apple.mgmt.External." + core.NewID()
	pushCA := testutil.NewCA(t)
	pushKey := testutil.RSAKey(t)
	pushCert := pushCA.Issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(4242),
		Subject: pkix.Name{CommonName: "APSP:" + e.topic, ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: e.topic},
		}},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &pushKey.PublicKey)
	e.pushKey = pushCert
	certFile, keyFile := filepath.Join(dir, "push.pem"), filepath.Join(dir, "push.key")
	must(t, os.WriteFile(certFile, testutil.CertPEM(pushCert), 0o600))
	must(t, os.WriteFile(keyFile, testutil.KeyPEM(t, pushKey), 0o600))

	// Listener first so that server_url is known before wiring.
	e.srv = httptest.NewUnstartedServer(nil)
	e.baseURL = "https://" + e.srv.Listener.Addr().String()

	vars := map[string]string{
		"MDM_SERVER_URL":  e.baseURL,
		"MDM_DATA_DIR":    filepath.Join(dir, "data"),
		"MDM_CA_DIR":      filepath.Join(dir, "ca"),
		"MDM_STORE":       "memory",
		"MDM_ADMIN_TOKEN": adminToken,
		"MDM_APNS_CERT":   certFile,
		"MDM_APNS_KEY":    keyFile,
		"MDM_ORG_NAME":    "E2E Org",
		"MDM_LOG_LEVEL":   "debug",
		// Never download the public vulnerability feeds from tests.
		"MDM_CVE_FEEDS": "false",
	}
	if extraEnv != nil {
		for k, v := range extraEnv(dir) {
			vars[k] = v
		}
	}
	if behindProxy {
		vars["MDM_CLIENT_CERT_HEADER"] = proxyCertHeader
		vars["MDM_CLIENT_CERT_PROXY_SECRET"] = proxySecret
	} else {
		vars["MDM_TLS_AUTO"] = "true"
	}
	cfg, err := config.Load(func(k string) string { return vars[k] })
	must(t, err)

	// APNs client: presents the push certificate, trusts the fake gateway.
	apnsTLS := &tls.Config{
		RootCAs: e.apns.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{pushCert.Raw}, PrivateKey: pushKey, Leaf: pushCert,
		}},
	}
	apnsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: apnsTLS, ForceAttemptHTTP2: true}}

	logw := &testLogWriter{t: t}
	log := slog.New(slog.NewTextHandler(logw, &slog.HandlerOptions{Level: slog.LevelDebug}))
	app, err := server.New(context.Background(), cfg, server.Options{
		Log: log, Version: "e2e", APNsBaseURL: e.apns.srv.URL, APNsHTTPClient: apnsClient,
		// Cheap console-user password hashes (production: 600,000 PBKDF2
		// iterations, ~2 s per hash under -race). The format and the
		// production cost are covered by core's unit tests.
		PasswordIterations: 1000,
	})
	must(t, err)
	e.app = app
	errLog := slog.NewLogLogger(log.Handler(), slog.LevelWarn)
	var backend *httptest.Server
	if behindProxy {
		if app.TLSConfig != nil {
			t.Fatal("TLS enabled although a proxy terminates TLS")
		}
		backend = httptest.NewUnstartedServer(app.Handler)
		backend.Config.ErrorLog = errLog
		backend.Start()
		e.backendURL = backend.URL
		target, err := url.Parse(backend.URL)
		must(t, err)
		e.srv.Config.Handler = &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.SetXForwarded()
				pr.Out.Host = pr.In.Host
				// Overwrite any client-supplied value (nginx proxy_set_header).
				pr.Out.Header.Del(proxyCertHeader)
				pr.Out.Header.Set(proxySecretHeader, proxySecret)
				if pr.In.TLS != nil && len(pr.In.TLS.PeerCertificates) > 0 {
					pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pr.In.TLS.PeerCertificates[0].Raw})
					pr.Out.Header.Set(proxyCertHeader, url.QueryEscape(string(pemCert))) // $ssl_client_escaped_cert
				}
			},
			ErrorLog: errLog,
		}
		e.srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	} else {
		if app.TLSConfig == nil || app.TLSConfig.ClientAuth != tls.RequestClientCert {
			t.Fatalf("server TLS config does not request client certs: %+v", app.TLSConfig)
		}
		e.srv.Config.Handler = app.Handler
		e.srv.TLS = app.TLSConfig
	}
	e.srv.Config.ErrorLog = errLog
	// cmd/ordinode serves with http.Server.ServeTLS, which enables HTTP/2.
	e.srv.EnableHTTP2 = true
	e.srv.StartTLS()
	t.Cleanup(func() {
		e.srv.Close()
		if backend != nil {
			backend.Close()
		}
		logw.stop()
		_ = app.Close()
	})

	// The CA written to the temp CA dir is the one that signed the TLS cert.
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca", "ca.crt"))
	must(t, err)
	blk, _ := pem.Decode(caPEM)
	if blk == nil {
		t.Fatal("ca.crt is not PEM")
	}
	e.caCert, err = x509.ParseCertificate(blk.Bytes)
	must(t, err)
	if !e.caCert.Equal(app.CA.Certificate()) {
		t.Fatal("ca.crt on disk differs from the running CA")
	}
	if e.profileSigner == nil {
		e.profileSigner = e.caCert
	}
	e.caDir = filepath.Join(dir, "ca")
	e.pool = x509.NewCertPool()
	e.pool.AddCert(e.caCert)
	if behindProxy {
		e.pool.AddCert(e.srv.Certificate()) // the proxy's own (public) certificate
	}
	e.client = e.newClient(nil)
	return e
}

// newClient returns an HTTPS client trusting our CA (verifies the tls_auto
// server certificate for 127.0.0.1), optionally presenting a client cert.
func (e *env) newClient(cert *tls.Certificate) *http.Client {
	tc := &tls.Config{RootCAs: e.pool, MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	// The admin/Apple client speaks HTTP/2, the Windows (mTLS) clients
	// HTTP/1.1, so both protocol stacks are exercised.
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: cert == nil}}
}

// testLogWriter forwards server logs to t.Log (only shown on failure / -v)
// and stops after cleanup so late log lines cannot race with test exit.
type testLogWriter struct {
	t       *testing.T
	mu      sync.Mutex
	stopped bool
	dupKeys []string // log lines with a repeated component attribute
}

func (w *testLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if strings.Count(string(p), " component=") > 1 && len(w.dupKeys) < 5 {
		w.dupKeys = append(w.dupKeys, string(p))
	}
	if !w.stopped && os.Getenv("E2E_LOG") != "" {
		w.t.Log(strings.TrimRight(string(p), "\n"))
	}
	return len(p), nil
}

func (w *testLogWriter) stop() {
	w.mu.Lock()
	w.stopped = true
	dups := w.dupKeys
	w.mu.Unlock()
	for _, l := range dups {
		w.t.Errorf("log record repeats the component attribute: %s", l)
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// do performs a raw request and returns status, headers and body.
func (e *env) do(c *http.Client, method, url, contentType string, body []byte, hdr http.Header) (int, http.Header, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	must(e.t, err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	res, err := c.Do(req)
	must(e.t, err)
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	must(e.t, err)
	return res.StatusCode, res.Header, b
}

// api calls the admin API with the bootstrap token. body (if non-nil) is
// JSON-encoded; out (if non-nil) receives the decoded response on 2xx.
func (e *env) api(method, path string, body, out any) (int, []byte) {
	e.t.Helper()
	var raw []byte
	ct := ""
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		must(e.t, err)
		ct = "application/json"
	}
	st, _, b := e.do(e.client, method, e.baseURL+"/api/v1"+path, ct, raw,
		http.Header{"Authorization": {"Bearer " + adminToken}, "Accept": {"application/json"}})
	if out != nil && st/100 == 2 {
		if err := json.Unmarshal(b, out); err != nil {
			e.t.Fatalf("%s %s: decode %s: %v", method, path, b, err)
		}
	}
	return st, b
}

// mustAPI is api that fails the test unless the status is want.
func (e *env) mustAPI(want int, method, path string, body, out any) []byte {
	e.t.Helper()
	st, b := e.api(method, path, body, out)
	if st != want {
		e.t.Fatalf("%s %s: status %d (want %d): %s", method, path, st, want, b)
	}
	return b
}

type tokenCreated struct {
	Token            core.EnrollmentToken `json:"token"`
	Secret           string               `json:"secret"`
	AppleEnrollURL   string               `json:"apple_enroll_url"`
	WindowsEnrollURL string               `json:"windows_enroll_url"`
	WindowsDiscovery string               `json:"windows_discovery_url"`
	WindowsUsername  string               `json:"windows_username"`
}

func (e *env) createToken(platform core.Platform, maxUses int) tokenCreated {
	e.t.Helper()
	var tc tokenCreated
	e.mustAPI(201, "POST", "/enrollment-tokens", core.CreateEnrollmentTokenRequest{
		Description: "e2e " + string(platform), Platform: platform, MaxUses: maxUses,
	}, &tc)
	if tc.Secret == "" || tc.Token.ID == "" {
		e.t.Fatalf("token response lacks secret/id: %+v", tc)
	}
	return tc
}

type list[T any] struct {
	Items      []T  `json:"items"`
	NextOffset *int `json:"next_offset"`
}

func (e *env) device(id string) core.Device {
	e.t.Helper()
	var d core.Device
	e.mustAPI(200, "GET", "/devices/"+id, nil, &d)
	return d
}

func (e *env) command(id string) core.Command {
	e.t.Helper()
	var c core.Command
	e.mustAPI(200, "GET", "/commands/"+id, nil, &c)
	return c
}

func (e *env) commands(deviceID string) []core.Command {
	e.t.Helper()
	var l list[core.Command]
	e.mustAPI(200, "GET", "/devices/"+deviceID+"/commands?limit=200", nil, &l)
	return l.Items
}

func (e *env) inventory(deviceID string) []core.InventorySnapshot {
	e.t.Helper()
	var l list[core.InventorySnapshot]
	e.mustAPI(200, "GET", "/devices/"+deviceID+"/inventory?limit=100", nil, &l)
	return l.Items
}

func (e *env) assignments(deviceID string) []core.Assignment {
	e.t.Helper()
	var l list[core.Assignment]
	e.mustAPI(200, "GET", "/devices/"+deviceID+"/assignments", nil, &l)
	return l.Items
}

// findDevice returns the device with the given identifier via the API.
func (e *env) findDevice(platform core.Platform, identifier string) core.Device {
	e.t.Helper()
	var l list[core.Device]
	e.mustAPI(200, "GET", "/devices?platform="+string(platform)+"&limit=500", nil, &l)
	for _, d := range l.Items {
		if strings.EqualFold(d.Identifier, identifier) {
			return d
		}
	}
	e.t.Fatalf("device %s/%s not listed (%d devices)", platform, identifier, len(l.Items))
	return core.Device{}
}

func dump(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}
