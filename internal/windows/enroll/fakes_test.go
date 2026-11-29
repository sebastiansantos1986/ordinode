package enroll

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

const (
	testSecret    = "s3cret-token"
	testTokenID   = "tok-1"
	testServerURL = "https://mdm.example.com/"
	testDeviceID  = "2B3C4D5E6F708192A3B4C5D6E7F80910"
)

// ---------------------------------------------------------------------------
// fake core.EnrollmentService

type fakeEnrollments struct {
	mu          sync.Mutex
	checkErr    error // overrides CheckToken result
	enrollErr   error // WindowsEnroll result
	checkCalls  []checkCall
	enrollCalls []core.WindowsEnrollment
	renewErr    error
	renewCalls  []renewCall
	discarded   []*x509.Certificate
}

type checkCall struct {
	Secret   string
	Platform core.Platform
}

var _ core.EnrollmentService = (*fakeEnrollments)(nil)

func (f *fakeEnrollments) CheckToken(_ context.Context, secret string, p core.Platform) (*core.EnrollmentToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkCalls = append(f.checkCalls, checkCall{secret, p})
	if f.checkErr != nil {
		return nil, f.checkErr
	}
	if secret != testSecret || p != core.PlatformWindows {
		return nil, fmt.Errorf("fake: %w", core.ErrTokenInvalid)
	}
	return &core.EnrollmentToken{ID: testTokenID, Platform: core.PlatformWindows, SecretHash: core.HashSecret(secret)}, nil
}

func (f *fakeEnrollments) WindowsEnroll(_ context.Context, e core.WindowsEnrollment) (*core.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrollCalls = append(f.enrollCalls, e)
	if f.enrollErr != nil {
		return nil, f.enrollErr
	}
	if e.TokenSecret != testSecret {
		return nil, core.ErrTokenInvalid
	}
	return &core.Device{ID: core.NewID(), Platform: core.PlatformWindows, Identifier: e.DeviceID, Status: core.DeviceStatusEnrolled}, nil
}

func (f *fakeEnrollments) enrolls() []core.WindowsEnrollment {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]core.WindowsEnrollment(nil), f.enrollCalls...)
}

func (f *fakeEnrollments) checks() []checkCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]checkCall(nil), f.checkCalls...)
}

func (f *fakeEnrollments) CreateToken(context.Context, core.CreateEnrollmentTokenRequest) (*core.EnrollmentToken, string, error) {
	return nil, "", core.ErrNotImplemented
}
func (f *fakeEnrollments) GetToken(context.Context, string) (*core.EnrollmentToken, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeEnrollments) ListTokens(context.Context, core.Page) ([]core.EnrollmentToken, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeEnrollments) RevokeToken(context.Context, string) error { return core.ErrNotImplemented }
func (f *fakeEnrollments) AppleAuthenticate(context.Context, core.AppleAuthenticate, *x509.Certificate) (*core.Device, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeEnrollments) AppleTokenUpdate(context.Context, string, core.AppleTokenUpdate) error {
	return core.ErrNotImplemented
}
func (f *fakeEnrollments) AppleCheckOut(context.Context, string) error { return core.ErrNotImplemented }

// ---------------------------------------------------------------------------
// fake pki.CA backed by testutil.CA

type fakeCA struct {
	ca        *testutil.CA
	mu        sync.Mutex
	issueErr  error
	verifyErr error
	issued    []pki.IssueOptions
}

var _ pki.CA = (*fakeCA)(nil)

func newFakeCA(t testing.TB) *fakeCA { return &fakeCA{ca: testutil.NewCA(t)} }

func (c *fakeCA) Certificate() *x509.Certificate { return c.ca.Cert }
func (c *fakeCA) PrivateKey() *rsa.PrivateKey    { return c.ca.Key }

func (c *fakeCA) IssueFromCSR(_ context.Context, csr *x509.CertificateRequest, opts pki.IssueOptions) (*x509.Certificate, error) {
	c.mu.Lock()
	c.issued = append(c.issued, opts)
	err := c.issueErr
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("fake: %w", core.ErrInvalid)
	}
	if opts.Template != core.CertTemplateWindowsDevice {
		return nil, fmt.Errorf("fake: template %q: %w", opts.Template, core.ErrInvalid)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: opts.CommonName},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.ca.Cert, csr.PublicKey, c.ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func (c *fakeCA) IssueTLSServer(context.Context, []string) (tls.Certificate, error) {
	return tls.Certificate{}, core.ErrNotImplemented
}

// Verify checks the chain against the test CA (verifyErr overrides).
func (c *fakeCA) Verify(_ context.Context, cert *x509.Certificate) error {
	c.mu.Lock()
	err := c.verifyErr
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: c.ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("fake verify: %v: %w", err, core.ErrUnauthorized)
	}
	return nil
}

func (c *fakeCA) issues() []pki.IssueOptions {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]pki.IssueOptions(nil), c.issued...)
}

// fakeCertStore implements pki.CertStore for the real-pki test.
type fakeCertStore struct {
	mu    sync.Mutex
	certs map[string]core.Certificate
}

func (s *fakeCertStore) CreateCertificate(_ context.Context, c *core.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.certs == nil {
		s.certs = map[string]core.Certificate{}
	}
	if _, ok := s.certs[c.Serial]; ok {
		return core.ErrConflict
	}
	s.certs[c.Serial] = *c
	return nil
}

func (s *fakeCertStore) GetCertificateBySerial(_ context.Context, serial string) (*core.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok {
		return nil, core.ErrNotFound
	}
	return &c, nil
}

// ---------------------------------------------------------------------------
// helpers

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type harness struct {
	srv  *Server
	enr  *fakeEnrollments
	ca   *fakeCA
	mux  *http.ServeMux
	conf Config
}

func newHarness(t testing.TB) *harness {
	t.Helper()
	h := &harness{enr: &fakeEnrollments{}, ca: newFakeCA(t)}
	h.conf = Config{
		Enrollments:         h.enr,
		CA:                  h.ca,
		ServerURL:           testServerURL,
		ProviderID:          "TestMDM",
		Organization:        "Example Corp",
		PollIntervalMinutes: 30,
		Log:                 discardLogger(),
	}
	srv, err := New(h.conf)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.srv = srv
	h.mux = http.NewServeMux()
	srv.Register(h.mux)
	return h
}

func (h *harness) do(t testing.TB, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", contentTypeSOAP)
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	return rec
}

func fixture(t testing.TB, name string, repl ...string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer(repl...).Replace(string(b))
}

// csrB64 returns a base64 PKCS#10 (line-wrapped like Windows clients do).
func csrB64(t testing.TB) string {
	t.Helper()
	der, _ := testutil.CSR(t, "ignored-cn", testutil.SharedRSAKey(t), "")
	s := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	for len(s) > 64 {
		b.WriteString(s[:64])
		b.WriteString("\r\n")
		s = s[64:]
	}
	b.WriteString(s)
	return b.String()
}

func rstFixture(t testing.TB, password, csr, deviceID, enrollmentType string) string {
	return fixture(t, "request_security_token.xml",
		"{{PASSWORD}}", password, "{{CSR}}", csr, "{{DEVICEID}}", deviceID, "{{ENROLLMENTTYPE}}", enrollmentType)
}

// ---------------------------------------------------------------------------
// response decoding

type respEnvelope struct {
	XMLName xml.Name `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
	Header  struct {
		Action     string `xml:"http://www.w3.org/2005/08/addressing Action"`
		RelatesTo  string `xml:"http://www.w3.org/2005/08/addressing RelatesTo"`
		ActivityID struct {
			CorrelationID string `xml:"CorrelationId,attr"`
			Value         string `xml:",chardata"`
		} `xml:"http://schemas.microsoft.com/2004/09/ServiceModel/Diagnostics ActivityId"`
		Security *struct {
			Timestamp struct {
				Created string `xml:"Created"`
				Expires string `xml:"Expires"`
			} `xml:"Timestamp"`
		} `xml:"Security"`
	} `xml:"http://www.w3.org/2003/05/soap-envelope Header"`
	Body struct {
		Fault *struct {
			Code struct {
				Value   string `xml:"Value"`
				Subcode struct {
					Value string `xml:"Value"`
				} `xml:"Subcode"`
			} `xml:"Code"`
			Reason string `xml:"Reason>Text"`
			Detail struct {
				ErrorType string `xml:"DeviceEnrollmentServiceError>ErrorType"`
				TraceID   string `xml:"DeviceEnrollmentServiceError>TraceId"`
			} `xml:"Detail"`
		} `xml:"Fault"`
		Discover *struct {
			AuthPolicy                 string `xml:"DiscoverResult>AuthPolicy"`
			EnrollmentVersion          string `xml:"DiscoverResult>EnrollmentVersion"`
			EnrollmentPolicyServiceURL string `xml:"DiscoverResult>EnrollmentPolicyServiceUrl"`
			EnrollmentServiceURL       string `xml:"DiscoverResult>EnrollmentServiceUrl"`
		} `xml:"http://schemas.microsoft.com/windows/management/2012/01/enrollment DiscoverResponse"`
		Policies *struct {
			Policies []struct {
				PolicySchema      int    `xml:"attributes>policySchema"`
				MinimalKeyLength  int    `xml:"attributes>privateKeyAttributes>minimalKeyLength"`
				KeySpec           string `xml:"attributes>privateKeyAttributes>keySpec"`
				PrivateKeyFlags   string `xml:"attributes>privateKeyFlags"`
				SubjectNameFlags  string `xml:"attributes>subjectNameFlags"`
				HashAlgorithmOIDR string `xml:"attributes>hashAlgorithmOIDReference"`
			} `xml:"response>policies>policy"`
			OIDs []struct {
				Value string `xml:"value"`
				Group int    `xml:"group"`
				Ref   string `xml:"oIDReferenceID"`
			} `xml:"oIDs>oID"`
		} `xml:"http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy GetPoliciesResponse"`
		RSTRC *struct {
			Responses []struct {
				TokenType string `xml:"TokenType"`
				Token     struct {
					ValueType    string `xml:"ValueType,attr"`
					EncodingType string `xml:"EncodingType,attr"`
					Value        string `xml:",chardata"`
				} `xml:"RequestedSecurityToken>BinarySecurityToken"`
				RequestID string `xml:"RequestID"`
			} `xml:"RequestSecurityTokenResponse"`
		} `xml:"http://docs.oasis-open.org/ws-sx/ws-trust/200512 RequestSecurityTokenResponseCollection"`
	} `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
}

func decodeResp(t testing.TB, rec *httptest.ResponseRecorder) *respEnvelope {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != contentTypeSOAP {
		t.Fatalf("Content-Type = %q", ct)
	}
	var env respEnvelope
	if err := xml.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("response is not valid XML: %v\n%s", err, rec.Body.String())
	}
	return &env
}

func wantFault(t testing.TB, rec *httptest.ResponseRecorder, code string, ft faultType) {
	t.Helper()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body %s", rec.Code, rec.Body.String())
	}
	env := decodeResp(t, rec)
	f := env.Body.Fault
	if f == nil {
		t.Fatalf("no fault in %s", rec.Body.String())
	}
	if env.Header.Action != actionFault {
		t.Errorf("Action = %q", env.Header.Action)
	}
	if f.Code.Value != code {
		t.Errorf("code = %q, want %q", f.Code.Value, code)
	}
	if f.Code.Subcode.Value != "s:"+string(ft) {
		t.Errorf("subcode = %q, want s:%s", f.Code.Subcode.Value, ft)
	}
	if f.Detail.ErrorType != string(ft) {
		t.Errorf("ErrorType = %q, want %s", f.Detail.ErrorType, ft)
	}
	if f.Detail.TraceID == "" || f.Reason == "" {
		t.Errorf("TraceId/Reason empty")
	}
	if strings.Contains(rec.Body.String(), testSecret) {
		t.Errorf("fault leaks secret")
	}
}

// WAP doc navigation.

func parseWAP(t testing.TB, doc []byte) *wapProvisioningDoc {
	t.Helper()
	var w wapProvisioningDoc
	if err := xml.Unmarshal(doc, &w); err != nil {
		t.Fatalf("wap doc: %v\n%s", err, doc)
	}
	if w.Version != "1.1" {
		t.Errorf("version = %q", w.Version)
	}
	return &w
}

func findChar(chars []characteristic, path ...string) *characteristic {
	for i := range chars {
		if chars[i].Type == path[0] {
			if len(path) == 1 {
				return &chars[i]
			}
			if c := findChar(chars[i].Characteristics, path[1:]...); c != nil {
				return c
			}
		}
	}
	return nil
}

func parmOf(c *characteristic, name string) (parm, bool) {
	if c == nil {
		return parm{}, false
	}
	for _, p := range c.Parms {
		if p.Name == name {
			return p, true
		}
	}
	return parm{}, false
}

type renewCall struct {
	Platform       core.Platform
	OldFingerprint string
	NewCert        *x509.Certificate
}

func (f *fakeEnrollments) RenewCertificate(_ context.Context, platform core.Platform, oldFingerprint string, newCert *x509.Certificate) (*core.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renewCalls = append(f.renewCalls, renewCall{platform, oldFingerprint, newCert})
	if f.renewErr != nil {
		return nil, f.renewErr
	}
	return &core.Device{ID: "dev-1", Platform: core.PlatformWindows, Identifier: testDeviceID, Status: core.DeviceStatusEnrolled,
		Windows: &core.WindowsDeviceState{EnrollmentType: "Device"}}, nil
}

// DiscardCertificate implements certDiscarder.
func (f *fakeEnrollments) DiscardCertificate(_ context.Context, c *x509.Certificate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.discarded = append(f.discarded, c)
	return nil
}

func (f *fakeEnrollments) discards() []*x509.Certificate {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*x509.Certificate(nil), f.discarded...)
}

func (f *fakeEnrollments) renews() []renewCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]renewCall(nil), f.renewCalls...)
}
