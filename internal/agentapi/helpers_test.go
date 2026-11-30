package agentapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

type env struct {
	t      *testing.T
	store  *fakeStore
	audit  *fakeAudit
	cmds   *fakeCommands
	clock  *core.FixedClock
	ca     *pki.LocalCA
	svc    *Service
	h      *Handler
	server *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st := newFakeStore()
	caCert, caKey := longLivedCA(t)
	clock := core.NewFixedClock(time.Now())
	ca := pki.New(caCert, caKey, st, pki.Config{Clock: clock})
	e := &env{t: t, store: st, audit: &fakeAudit{}, cmds: newFakeCommands(st), clock: clock, ca: ca}
	svc, err := NewService(ServiceConfig{Store: st, CA: ca, Commands: e.cmds, Audit: e.audit,
		ServerURL: "https://mdm.example.com", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

// handler builds the HTTP handler with the given extractor.
func (e *env) handler(x identity.Extractor) *Handler {
	e.t.Helper()
	h, err := NewHandler(HandlerConfig{Agents: e.svc, Notifications: e.svc, CA: e.ca, ClientCerts: x})
	if err != nil {
		e.t.Fatal(err)
	}
	return h
}

// startTLS serves the agent API over TLS requesting (not verifying) client
// certificates, like internal/server in tls mode.
func (e *env) startTLS() {
	e.t.Helper()
	e.h = e.handler(identity.Extractor{})
	mux := http.NewServeMux()
	e.h.Register(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	e.t.Cleanup(srv.Close)
	e.server = srv
}

// client returns an HTTPS client trusting the test server, presenting cert
// (nil = no client certificate).
func (e *env) client(cert *tls.Certificate) *http.Client {
	base := e.server.Client().Transport.(*http.Transport).Clone()
	base.TLSClientConfig = base.TLSClientConfig.Clone()
	if cert != nil {
		base.TLSClientConfig.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: base, Timeout: 10 * time.Second}
}

func (e *env) token(req core.CreateAgentTokenRequest) string {
	e.t.Helper()
	_, secret, err := e.svc.CreateToken(context.Background(), req)
	if err != nil {
		e.t.Fatal(err)
	}
	return secret
}

func (e *env) mdmDevice(p core.Platform, serial string) *core.Device {
	e.t.Helper()
	now := e.clock.Now()
	d := &core.Device{ID: core.NewID(), Platform: p, Status: core.DeviceStatusEnrolled, Identifier: "UDID-" + core.NewID(),
		SerialNumber: serial, DeviceName: "Real Mac", Model: "Mac14,2", OSVersion: "15.1", EnrolledAt: &now, CreatedAt: now, UpdatedAt: now}
	if err := e.store.CreateDevice(context.Background(), d); err != nil {
		e.t.Fatal(err)
	}
	return d
}

// agentKey is a device key plus its DER CSR.
type agentKey struct {
	key crypto.Signer
	csr []byte
}

func newAgentKey(t *testing.T) agentKey {
	k := testutil.ECKey(t)
	der, _ := testutil.CSR(t, "ignored", k, "")
	return agentKey{key: k, csr: der}
}

func (k agentKey) tlsCert(der []byte) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k.key}
}

func enrollReq(token string, k agentKey, p core.Platform, serial string) core.AgentEnrollRequest {
	return core.AgentEnrollRequest{Token: token, CSR: k.csr, Platform: p, SerialNumber: serial,
		Hostname: "host-" + serial, Model: "MacBookPro18,3", Architecture: "arm64", AgentVersion: "2.0.0"}
}

// do sends a JSON request and decodes the JSON response into out (if non-nil).
func do(t *testing.T, c *http.Client, method, url string, body any, out any) int {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s: %v\n%s", url, err, raw)
		}
	}
	return resp.StatusCode
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// longLivedCA is a test root valid for ten years (testutil.NewCA lasts one
// day, which would cap the 90-day agent certificates).
func longLivedCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key := testutil.SharedRSAKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Agent Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return mustParse(t, der), key
}

func identityNone() identity.Extractor { return identity.Extractor{} }

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func enrollTokenReq() core.CreateAgentTokenRequest { return core.CreateAgentTokenRequest{} }
