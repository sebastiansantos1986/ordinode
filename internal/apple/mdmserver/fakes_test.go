package mdmserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/apple/commands"
	"github.com/sebastiansantos1986/ordinode/internal/apple/enrollprofile"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// --- fake core services

type identifyCall struct {
	Platform    core.Platform
	Fingerprint string
	Identifier  string
	Actor       string
}

type fakeDevices struct {
	core.DeviceService // unimplemented methods panic

	mu      sync.Mutex
	byFP    map[string]*core.Device
	err     error // forced Identify error
	calls   []identifyCall
	onCalls int
}

func (f *fakeDevices) Identify(ctx context.Context, p core.Platform, fp, identifier string) (*core.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, identifyCall{p, fp, identifier, core.ActorFromContext(ctx)})
	if f.err != nil {
		return nil, f.err
	}
	d, ok := f.byFP[fp]
	if !ok || p != d.Platform || d.Status == core.DeviceStatusUnenrolled {
		return nil, fmt.Errorf("fake identify: %w", core.ErrUnauthorized)
	}
	if identifier != "" && identifier != d.Identifier {
		return nil, fmt.Errorf("fake identify mismatch: %w", core.ErrUnauthorized)
	}
	cp := *d
	return &cp, nil
}

type tokenUpdateCall struct {
	DeviceID string
	Msg      core.AppleTokenUpdate
	Actor    string
}

type fakeEnrollments struct {
	core.EnrollmentService

	mu            sync.Mutex
	authCalls     []core.AppleAuthenticate
	authCerts     []*x509.Certificate
	authErr       error
	tokenUpdates  []tokenUpdateCall
	tokenErr      error
	checkOuts     []string
	checkOutActor []string
	checkOutErr   error
	validSecret   string
	checkTokenErr error
	checkCalls    []string
}

func (f *fakeEnrollments) AppleAuthenticate(_ context.Context, msg core.AppleAuthenticate, cert *x509.Certificate) (*core.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authCalls = append(f.authCalls, msg)
	f.authCerts = append(f.authCerts, cert)
	if f.authErr != nil {
		return nil, f.authErr
	}
	return &core.Device{ID: "dev-new", Platform: core.PlatformMacOS, Identifier: msg.Identifier(), Status: core.DeviceStatusPending}, nil
}

func (f *fakeEnrollments) AppleTokenUpdate(ctx context.Context, id string, msg core.AppleTokenUpdate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenUpdates = append(f.tokenUpdates, tokenUpdateCall{id, msg, core.ActorFromContext(ctx)})
	return f.tokenErr
}

func (f *fakeEnrollments) AppleCheckOut(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkOuts = append(f.checkOuts, id)
	f.checkOutActor = append(f.checkOutActor, core.ActorFromContext(ctx))
	return f.checkOutErr
}

func (f *fakeEnrollments) CheckToken(_ context.Context, secret string, p core.Platform) (*core.EnrollmentToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkCalls = append(f.checkCalls, secret)
	if f.checkTokenErr != nil {
		return nil, f.checkTokenErr
	}
	if p != core.PlatformMacOS || secret == "" || secret != f.validSecret {
		return nil, core.ErrTokenInvalid
	}
	return &core.EnrollmentToken{ID: "tok-1", Platform: core.PlatformMacOS}, nil
}

type nextCall struct {
	DeviceID   string
	SkipNotNow bool
}

type fakeCommands struct {
	core.CommandService

	mu        sync.Mutex
	queue     []*core.Command // deliverable, in order
	reports   []core.CommandResult
	reportErr error
	nextCalls []nextCall
	nextErr   error
	actors    []string
}

func (f *fakeCommands) ReportResult(ctx context.Context, res core.CommandResult) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, res)
	f.actors = append(f.actors, core.ActorFromContext(ctx))
	if f.reportErr != nil {
		return f.reportErr
	}
	for _, c := range f.queue {
		if c.ID == res.CommandID && c.DeviceID == res.DeviceID {
			c.Status = res.Status
			return nil
		}
	}
	return fmt.Errorf("fake: command %s: %w", res.CommandID, core.ErrNotFound)
}

func (f *fakeCommands) NextForDevice(_ context.Context, deviceID string, skipNotNow bool) (*core.Command, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextCalls = append(f.nextCalls, nextCall{deviceID, skipNotNow})
	if f.nextErr != nil {
		return nil, f.nextErr
	}
	for _, c := range f.queue {
		if c.DeviceID != deviceID {
			continue
		}
		switch c.Status {
		case core.CommandQueued, core.CommandSent:
		case core.CommandNotNow:
			if skipNotNow {
				continue
			}
		default:
			continue
		}
		c.Status = core.CommandSent
		c.Attempts++
		cp := *c
		return &cp, nil
	}
	return nil, fmt.Errorf("fake: queue empty: %w", core.ErrNotFound)
}

// --- fake CA

type fakeCA struct {
	cert      *x509.Certificate
	key       *rsa.PrivateKey
	verifyErr error
	revoked   map[string]bool // by fingerprint
	mu        sync.Mutex
	verified  int
}

func (f *fakeCA) Certificate() *x509.Certificate { return f.cert }
func (f *fakeCA) PrivateKey() *rsa.PrivateKey    { return f.key }
func (f *fakeCA) IssueFromCSR(context.Context, *x509.CertificateRequest, pki.IssueOptions) (*x509.Certificate, error) {
	return nil, errors.New("not used")
}
func (f *fakeCA) IssueTLSServer(context.Context, []string) (tls.Certificate, error) {
	return tls.Certificate{}, errors.New("not used")
}
func (f *fakeCA) Verify(_ context.Context, c *x509.Certificate) error {
	f.mu.Lock()
	f.verified++
	f.mu.Unlock()
	if f.verifyErr != nil {
		return f.verifyErr
	}
	if err := c.CheckSignatureFrom(f.cert); err != nil {
		return fmt.Errorf("fake CA: %v: %w", err, core.ErrUnauthorized)
	}
	if f.revoked[core.CertFingerprint(c.Raw)] {
		return fmt.Errorf("fake CA: revoked: %w", core.ErrUnauthorized)
	}
	return nil
}

// --- fake codecs (JSON stands in for plist; fake detached signature)

func jsonDecode(data []byte, v any) error { return json.Unmarshal(data, v) }

func jsonParseResponse(body []byte) (*commands.Response, error) {
	var r commands.Response
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// fakeSign produces the fake "CMS": signer cert DER || sha256(body).
func fakeSign(cert *x509.Certificate, body []byte) string {
	sum := sha256.Sum256(body)
	return base64.StdEncoding.EncodeToString(append(append([]byte{}, cert.Raw...), sum[:]...))
}

func fakeVerifyDetached(sig, body []byte) (*x509.Certificate, error) {
	if len(sig) <= sha256.Size {
		return nil, errors.New("fake cms: short signature")
	}
	der, sum := sig[:len(sig)-sha256.Size], sig[len(sig)-sha256.Size:]
	want := sha256.Sum256(body)
	if !bytes.Equal(sum, want[:]) {
		return nil, errors.New("fake cms: digest mismatch")
	}
	return x509.ParseCertificate(der)
}

// --- test environment

var (
	fixturesOnce sync.Once
	fixCA        *testutil.CA
	fixDevCert   *x509.Certificate
	fixDevKey    *rsa.PrivateKey
)

// sharedFixtures returns one CA and device identity for the whole package
// (RSA key generation is slow, especially under -race).
func sharedFixtures(t testing.TB) (*testutil.CA, *x509.Certificate, *rsa.PrivateKey) {
	fixturesOnce.Do(func() {
		fixCA = testutil.NewCA(t)
		fixDevKey = testutil.SharedRSAKey(t)
		fixDevCert = fixCA.IssueClient(t, "MDM Identity", &fixDevKey.PublicKey)
	})
	return fixCA, fixDevCert, fixDevKey
}

const (
	testUDID   = "00008103-000A1B2C3D4E5F60"
	testDevice = "dev-1"
	testTopic  = "com.apple.mgmt.External.0b6c3d4e-1111-2222-3333-444455556666"
)

type env struct {
	t       *testing.T
	srv     *Server
	ca      *testutil.CA
	fca     *fakeCA
	devCert *x509.Certificate
	devKey  *rsa.PrivateKey
	devices *fakeDevices
	enr     *fakeEnrollments
	cmds    *fakeCommands

	genOpts  []enrollprofile.Options
	signArgs []*x509.Certificate
}

// testProxySecret is the shared secret of the trusted proxy in tests.
const testProxySecret = "proxy-secret"

func newEnv(t *testing.T, mod func(*Config)) *env {
	t.Helper()
	ca, devCert, devKey := sharedFixtures(t)
	e := &env{
		t:       t,
		ca:      ca,
		fca:     &fakeCA{cert: ca.Cert, key: ca.Key, revoked: map[string]bool{}},
		devCert: devCert,
		devKey:  devKey,
		devices: &fakeDevices{byFP: map[string]*core.Device{
			core.CertFingerprint(devCert.Raw): {ID: testDevice, Platform: core.PlatformMacOS, Identifier: testUDID, Status: core.DeviceStatusEnrolled},
		}},
		enr:  &fakeEnrollments{validSecret: "s3cret"},
		cmds: &fakeCommands{},
	}
	cfg := Config{
		Devices:     e.devices,
		Enrollments: e.enr,
		Commands:    e.cmds,
		CA:          e.fca,
		ClientCerts: identity.Extractor{Header: "X-Client-Cert", ProxySecret: testProxySecret},
		ServerURL:   "https://mdm.example.com/",
		Topic:       testTopic,
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.decodePlist = jsonDecode
	srv.parseResponse = jsonParseResponse
	srv.verifyDetached = fakeVerifyDetached
	srv.generateProfile = func(o enrollprofile.Options) ([]byte, error) {
		e.genOpts = append(e.genOpts, o)
		return []byte("<plist>profile</plist>"), nil
	}
	srv.signProfile = func(p []byte, c *x509.Certificate, _ crypto.Signer, _ []*x509.Certificate) ([]byte, error) {
		e.signArgs = append(e.signArgs, c)
		return append([]byte("SIGNED:"), p...), nil
	}
	e.srv = srv
	return e
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signed sends body to h with a fake Mdm-Signature by the device cert.
func (e *env) signed(h http.Handler, body []byte) *httptest.ResponseRecorder {
	return e.signedBy(h, e.devCert, body)
}

func (e *env) signedBy(h http.Handler, cert *x509.Certificate, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/x", bytes.NewReader(body))
	req.Header.Set(HeaderMdmSignature, fakeSign(cert, body))
	return serve(h, req)
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func (e *env) enqueue(cmds ...*core.Command) {
	for _, c := range cmds {
		if c.DeviceID == "" {
			c.DeviceID = testDevice
		}
		if c.Status == "" {
			c.Status = core.CommandQueued
		}
		if c.ApplePayload == nil {
			c.ApplePayload = []byte("<plist><dict><key>CommandUUID</key><string>" + c.ID + "</string></dict></plist>")
		}
		e.cmds.queue = append(e.cmds.queue, c)
	}
}
