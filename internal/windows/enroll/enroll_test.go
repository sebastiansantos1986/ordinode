package enroll

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestNewValidation(t *testing.T) {
	enr := &fakeEnrollments{}
	ca := newFakeCA(t)
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"ok", Config{Enrollments: enr, CA: ca, ServerURL: "https://h"}, true},
		{"ok http with path", Config{Enrollments: enr, CA: ca, ServerURL: "http://h:8080/mdm/"}, true},
		{"no enrollments", Config{CA: ca, ServerURL: "https://h"}, false},
		{"no CA", Config{Enrollments: enr, ServerURL: "https://h"}, false},
		{"no URL", Config{Enrollments: enr, CA: ca}, false},
		{"relative URL", Config{Enrollments: enr, CA: ca, ServerURL: "/x"}, false},
		{"bad scheme", Config{Enrollments: enr, CA: ca, ServerURL: "ftp://h"}, false},
		{"negative poll", Config{Enrollments: enr, CA: ca, ServerURL: "https://h", PollIntervalMinutes: -1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(tt.cfg)
			if tt.ok {
				if err != nil || s == nil {
					t.Fatalf("New: %v", err)
				}
				if s.cfg.ProviderID != DefaultProviderID || s.cfg.Organization != DefaultOrganization ||
					s.cfg.PollIntervalMinutes != DefaultPollIntervalMinutes || s.cfg.Log == nil {
					t.Errorf("defaults not applied: %+v", s.cfg)
				}
				return
			}
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestMethods(t *testing.T) {
	h := newHarness(t)
	tests := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, core.PathWindowsDiscovery, http.StatusOK},
		{http.MethodPut, core.PathWindowsDiscovery, http.StatusMethodNotAllowed},
		{http.MethodDelete, core.PathWindowsDiscovery, http.StatusMethodNotAllowed},
		{http.MethodGet, core.PathWindowsPolicy, http.StatusMethodNotAllowed},
		{http.MethodGet, core.PathWindowsEnrollment, http.StatusMethodNotAllowed},
		{http.MethodPut, core.PathWindowsEnrollment, http.StatusMethodNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.method+tt.path, func(t *testing.T) {
			rec := h.do(t, tt.method, tt.path, "")
			if rec.Code != tt.want {
				t.Fatalf("status %d, want %d", rec.Code, tt.want)
			}
			if tt.want == http.StatusOK && rec.Body.Len() != 0 {
				t.Errorf("GET discovery body = %q, want empty", rec.Body.String())
			}
			if tt.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") == "" {
				t.Errorf("no Allow header")
			}
		})
	}
}

func TestDiscover(t *testing.T) {
	h := newHarness(t)
	tests := []struct {
		reqVersion, want string
	}{
		{"4.0", "4.0"},
		{"3.0", "3.0"},
		{"5.0", "4.0"},
		{"6.0", "4.0"},
		{"", "4.0"},
		{"garbage", "4.0"},
	}
	for _, tt := range tests {
		t.Run("version "+tt.reqVersion, func(t *testing.T) {
			rec := h.do(t, http.MethodPost, core.PathWindowsDiscovery, fixture(t, "discover.xml", "{{VERSION}}", tt.reqVersion))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			env := decodeResp(t, rec)
			if env.Header.Action != actionDiscoverResponse {
				t.Errorf("Action = %q", env.Header.Action)
			}
			if env.Header.RelatesTo != "urn:uuid:748132ec-a575-4329-b01b-6171a9cf8478" {
				t.Errorf("RelatesTo = %q", env.Header.RelatesTo)
			}
			if env.Header.ActivityID.Value == "" {
				t.Errorf("ActivityId missing")
			}
			d := env.Body.Discover
			if d == nil {
				t.Fatalf("no DiscoverResponse: %s", rec.Body.String())
			}
			if d.AuthPolicy != "OnPremise" {
				t.Errorf("AuthPolicy = %q", d.AuthPolicy)
			}
			if d.EnrollmentVersion != tt.want {
				t.Errorf("EnrollmentVersion = %q, want %q", d.EnrollmentVersion, tt.want)
			}
			if d.EnrollmentPolicyServiceURL != "https://mdm.example.com/EnrollmentServer/Policy.svc" {
				t.Errorf("policy URL = %q", d.EnrollmentPolicyServiceURL)
			}
			if d.EnrollmentServiceURL != "https://mdm.example.com/EnrollmentServer/Enrollment.svc" {
				t.Errorf("enrollment URL = %q", d.EnrollmentServiceURL)
			}
		})
	}
}

func TestDiscoverFederatedOnlyStillOnPremise(t *testing.T) {
	h := newHarness(t)
	body := strings.Replace(fixture(t, "discover.xml", "{{VERSION}}", "4.0"),
		"<AuthPolicy>OnPremise</AuthPolicy>", "", 1)
	rec := h.do(t, http.MethodPost, core.PathWindowsDiscovery, body)
	env := decodeResp(t, rec)
	if env.Body.Discover == nil || env.Body.Discover.AuthPolicy != "OnPremise" {
		t.Fatalf("unexpected: %s", rec.Body.String())
	}
}

func TestMalformedRequests(t *testing.T) {
	h := newHarness(t)
	paths := []string{core.PathWindowsDiscovery, core.PathWindowsPolicy, core.PathWindowsEnrollment}
	bodies := map[string]string{
		"not xml":       "this is not xml",
		"truncated":     `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>`,
		"soap 1.1":      `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body/></s:Envelope>`,
		"empty body":    `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body/></s:Envelope>`,
		"empty request": "",
		"too large":     `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>` + strings.Repeat("x", maxRequestBytes) + `</s:Body></s:Envelope>`,
	}
	for _, p := range paths {
		for name, body := range bodies {
			t.Run(p+"/"+name, func(t *testing.T) {
				wantFault(t, h.do(t, http.MethodPost, p, body), "s:Sender", faultMessageFormat)
			})
		}
	}
	if n := len(h.enr.enrolls()); n != 0 {
		t.Errorf("WindowsEnroll called %d times", n)
	}
}

func TestGetPolicies(t *testing.T) {
	h := newHarness(t)
	rec := h.do(t, http.MethodPost, core.PathWindowsPolicy, fixture(t, "get_policies.xml", "{{PASSWORD}}", testSecret))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	env := decodeResp(t, rec)
	if env.Header.Action != actionGetPoliciesResponse {
		t.Errorf("Action = %q", env.Header.Action)
	}
	if env.Header.RelatesTo != "urn:uuid:72048B64-0F19-448F-8C2E-B4C661860AA0" {
		t.Errorf("RelatesTo = %q", env.Header.RelatesTo)
	}
	if env.Header.ActivityID.Value != "8c6060c4-3d78-4d73-ae17-e8bce88426ee" ||
		env.Header.ActivityID.CorrelationID != "8c6060c4-3d78-4d73-ae17-e8bce88426ee" {
		t.Errorf("ActivityId not echoed: %+v", env.Header.ActivityID)
	}
	p := env.Body.Policies
	if p == nil || len(p.Policies) != 1 {
		t.Fatalf("policies: %s", rec.Body.String())
	}
	pol := p.Policies[0]
	if pol.PolicySchema != 3 || pol.MinimalKeyLength != 2048 || pol.KeySpec != "0" ||
		pol.PrivateKeyFlags != "0" || pol.SubjectNameFlags != "0" {
		t.Errorf("policy = %+v", pol)
	}
	if len(p.OIDs) != 1 || p.OIDs[0].Value != "2.16.840.1.101.3.4.2.1" || p.OIDs[0].Ref != pol.HashAlgorithmOIDR || p.OIDs[0].Group != 1 {
		t.Errorf("oIDs = %+v (hash ref %q)", p.OIDs, pol.HashAlgorithmOIDR)
	}
	calls := h.enr.checks()
	if len(calls) != 1 || calls[0] != (checkCall{testSecret, core.PlatformWindows}) {
		t.Errorf("CheckToken calls = %+v", calls)
	}
}

func TestGetPoliciesRejections(t *testing.T) {
	noSecurity := func(s string) string {
		start := strings.Index(s, "<wsse:Security")
		end := strings.Index(s, "</wsse:Security>") + len("</wsse:Security>")
		return s[:start] + s[end:]
	}
	tests := []struct {
		name     string
		password string
		mutate   func(string) string
		checkErr error
		code     string
		ft       faultType
	}{
		{"wrong password", "nope", nil, nil, "s:Sender", faultAuthentication},
		{"empty password", "", nil, nil, "s:Sender", faultAuthentication},
		{"no security header", testSecret, noSecurity, nil, "s:Sender", faultInvalidSecurity},
		{"no GetPolicies", testSecret, func(s string) string { return strings.ReplaceAll(s, "GetPolicies", "Other") }, nil, "s:Sender", faultMessageFormat},
		{"revoked token", testSecret, nil, fmt.Errorf("revoked: %w", core.ErrTokenInvalid), "s:Sender", faultAuthentication},
		{"service down", testSecret, nil, errors.New("db down"), "s:Receiver", faultEnrollmentServer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.enr.checkErr = tt.checkErr
			body := fixture(t, "get_policies.xml", "{{PASSWORD}}", tt.password)
			if tt.mutate != nil {
				body = tt.mutate(body)
			}
			rec := h.do(t, http.MethodPost, core.PathWindowsPolicy, body)
			wantFault(t, rec, tt.code, tt.ft)
			if env := decodeResp(t, rec); env.Header.RelatesTo != "urn:uuid:72048B64-0F19-448F-8C2E-B4C661860AA0" {
				t.Errorf("fault RelatesTo = %q", env.Header.RelatesTo)
			}
		})
	}
}

// enrollOK runs a successful enrollment and returns the decoded WAP doc.
func enrollOK(t *testing.T, h *harness, deviceID, enrollmentType string) (*respEnvelope, []byte) {
	t.Helper()
	rec := h.do(t, http.MethodPost, core.PathWindowsEnrollment, rstFixture(t, testSecret, csrB64(t), deviceID, enrollmentType))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	env := decodeResp(t, rec)
	if env.Body.RSTRC == nil || len(env.Body.RSTRC.Responses) != 1 {
		t.Fatalf("no RSTRC: %s", rec.Body.String())
	}
	tok := env.Body.RSTRC.Responses[0].Token
	if tok.ValueType != valueTypeProvisionDoc || tok.EncodingType != encodingTypeBase64 {
		t.Errorf("token attrs = %q %q", tok.ValueType, tok.EncodingType)
	}
	doc, err := base64.StdEncoding.DecodeString(tok.Value)
	if err != nil {
		t.Fatalf("token base64: %v", err)
	}
	return env, doc
}

func TestEnrollment(t *testing.T) {
	tests := []struct {
		enrollmentType, store string
	}{
		{"Device", "System"},
		{"Full", "User"},
		{"", "User"},
	}
	for _, tt := range tests {
		t.Run("type "+tt.enrollmentType, func(t *testing.T) {
			h := newHarness(t)
			env, doc := enrollOK(t, h, testDeviceID, tt.enrollmentType)

			if env.Header.Action != actionRSTRC {
				t.Errorf("Action = %q", env.Header.Action)
			}
			if env.Header.RelatesTo != "urn:uuid:0d5a1441-5891-453b-becf-a2e5f6ea3749" {
				t.Errorf("RelatesTo = %q", env.Header.RelatesTo)
			}
			if env.Header.Security == nil || env.Header.Security.Timestamp.Created == "" {
				t.Errorf("no wsse Timestamp")
			}
			r := env.Body.RSTRC.Responses[0]
			if r.TokenType != tokenTypeDeviceEnrollment || r.RequestID != "0" {
				t.Errorf("RSTR = %+v", r)
			}

			// Issuance.
			issues := h.ca.issues()
			if len(issues) != 1 {
				t.Fatalf("IssueFromCSR calls = %d", len(issues))
			}
			want := pki.IssueOptions{Template: core.CertTemplateWindowsDevice, EnrollmentTokenID: testTokenID, CommonName: testDeviceID}
			if issues[0] != want {
				t.Errorf("IssueOptions = %+v, want %+v", issues[0], want)
			}

			// Registration with all AdditionalContext fields.
			calls := h.enr.enrolls()
			if len(calls) != 1 {
				t.Fatalf("WindowsEnroll calls = %d", len(calls))
			}
			e := calls[0]
			cert, err := x509.ParseCertificate(e.CertDER)
			if err != nil {
				t.Fatalf("CertDER: %v", err)
			}
			e.CertDER = nil
			wantE := core.WindowsEnrollment{
				TokenSecret:    testSecret,
				Username:       "user@contoso.com",
				DeviceID:       testDeviceID,
				HWDevID:        "CF1D12AA5AE42E47D52465E9A71316CAF3AFCC1D3088F230F4D50B371FB2256F",
				DeviceName:     "DESKTOP-ABC123",
				OSVersion:      "10.0.19045.2006",
				OSEdition:      "48",
				DeviceType:     "CIMClient_Windows",
				EnrollmentType: tt.enrollmentType,
			}
			if fmt.Sprintf("%+v", e) != fmt.Sprintf("%+v", wantE) {
				t.Errorf("WindowsEnrollment =\n%+v\nwant\n%+v", e, wantE)
			}
			if cert.Subject.CommonName != testDeviceID {
				t.Errorf("cert CN = %q", cert.Subject.CommonName)
			}
			if err := cert.CheckSignatureFrom(h.ca.ca.Cert); err != nil {
				t.Errorf("cert not from CA: %v", err)
			}

			// Provisioning doc.
			w := parseWAP(t, doc)
			root := findChar(w.Characteristics, "CertificateStore", "Root", "System", Thumbprint(h.ca.ca.Cert))
			if p, ok := parmOf(root, "EncodedCertificate"); !ok || p.Value != base64.StdEncoding.EncodeToString(h.ca.ca.Cert.Raw) {
				t.Errorf("root CA cert missing/wrong")
			}
			my := findChar(w.Characteristics, "CertificateStore", "My", tt.store, Thumbprint(cert))
			if p, ok := parmOf(my, "EncodedCertificate"); !ok || p.Value != base64.StdEncoding.EncodeToString(cert.Raw) {
				t.Errorf("device cert missing/wrong in My/%s:\n%s", tt.store, doc)
			}
			if findChar(w.Characteristics, "CertificateStore", "My", tt.store, "PrivateKeyContainer") == nil {
				t.Errorf("PrivateKeyContainer missing")
			}
			app := findChar(w.Characteristics, "APPLICATION")
			checks := map[string]string{
				"APPID":                       "w7",
				"PROVIDER-ID":                 "TestMDM",
				"NAME":                        "Example Corp",
				"ADDR":                        "https://mdm.example.com/ManagementServer/MDM.svc",
				"SSLCLIENTCERTSEARCHCRITERIA": "Subject=CN%3D" + testDeviceID + "&Stores=MY%5C" + tt.store,
				"DEFAULTENCODING":             "application/vnd.syncml.dm+xml",
			}
			for k, v := range checks {
				if p, ok := parmOf(app, k); !ok || p.Value != v {
					t.Errorf("APPLICATION %s = %q, want %q", k, p.Value, v)
				}
			}
			prov := findChar(w.Characteristics, "DMClient", "Provider", "TestMDM")
			if p, _ := parmOf(prov, "EntDeviceName"); p.Value != "DESKTOP-ABC123" {
				t.Errorf("EntDeviceName = %q", p.Value)
			}
			if p, _ := parmOf(prov, "UPN"); p.Value != "user@contoso.com" {
				t.Errorf("UPN = %q", p.Value)
			}
			poll := findChar(w.Characteristics, "DMClient", "Provider", "TestMDM", "Poll")
			if p, _ := parmOf(poll, "IntervalForRemainingScheduledRetries"); p.Value != "30" {
				t.Errorf("poll interval = %q", p.Value)
			}
		})
	}
}

func TestEnrollmentRejections(t *testing.T) {
	smallKey := func(t *testing.T) string {
		der, _ := testutil.CSR(t, "x", rsaKey1024(t), "")
		return base64.StdEncoding.EncodeToString(der)
	}
	badSig := func(t *testing.T) string {
		der, _ := testutil.CSR(t, "x", testutil.SharedRSAKey(t), "")
		der = bytes.Clone(der)
		der[len(der)-5] ^= 0xff
		return base64.StdEncoding.EncodeToString(der)
	}
	tests := []struct {
		name      string
		password  string
		csr       func(*testing.T) string
		deviceID  string
		mutate    func(string) string
		checkErr  error
		issueErr  error
		enrollErr error
		code      string
		ft        faultType
		wantIssue bool
	}{
		{name: "wrong token", password: "bad", code: "s:Sender", ft: faultAuthentication},
		{name: "expired token", checkErr: fmt.Errorf("expired: %w", core.ErrTokenInvalid), code: "s:Sender", ft: faultAuthentication},
		{name: "no security", mutate: func(s string) string {
			return s[:strings.Index(s, "<wsse:Security")] + s[strings.Index(s, "</wsse:Security>")+len("</wsse:Security>"):]
		}, code: "s:Sender", ft: faultInvalidSecurity},
		{name: "missing DeviceID", deviceID: "-", code: "s:Sender", ft: faultMessageFormat},
		{name: "bad base64", csr: func(*testing.T) string { return "!!!not-base64!!!" }, code: "s:Sender", ft: faultMessageFormat},
		{name: "not a CSR", csr: func(*testing.T) string { return base64.StdEncoding.EncodeToString([]byte("hello")) }, code: "s:Sender", ft: faultMessageFormat},
		{name: "bad CSR signature", csr: badSig, code: "s:Sender", ft: faultMessageFormat},
		{name: "1024-bit key", csr: smallKey, code: "s:Sender", ft: faultMessageFormat},
		{name: "PKCS7 value type", mutate: func(s string) string { return strings.Replace(s, "#PKCS10", "#PKCS7", 1) }, code: "s:Sender", ft: faultMessageFormat},
		{name: "renew without client certificate", mutate: func(s string) string { return strings.Replace(s, "200512/Issue", "200512/Renew", 1) }, code: "s:Sender", ft: faultAuthentication},
		{name: "unknown request type", mutate: func(s string) string { return strings.Replace(s, "200512/Issue", "200512/Cancel", 1) }, code: "s:Sender", ft: faultMessageFormat},
		{name: "no BinarySecurityToken", mutate: func(s string) string {
			return s[:strings.Index(s, "<wsse:BinarySecurityToken")] + s[strings.Index(s, "</wsse:BinarySecurityToken>")+len("</wsse:BinarySecurityToken>"):]
		}, code: "s:Sender", ft: faultMessageFormat},
		{name: "CA rejects CSR", issueErr: fmt.Errorf("bad: %w", core.ErrInvalid), code: "s:Sender", ft: faultMessageFormat, wantIssue: true},
		{name: "CA failure", issueErr: errors.New("disk full"), code: "s:Receiver", ft: faultEnrollmentServer, wantIssue: true},
		{name: "token exhausted at consume", enrollErr: fmt.Errorf("exhausted: %w", core.ErrTokenInvalid), code: "s:Sender", ft: faultAuthentication, wantIssue: true},
		{name: "enroll internal error", enrollErr: errors.New("db"), code: "s:Receiver", ft: faultEnrollmentServer, wantIssue: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.enr.checkErr = tt.checkErr
			h.enr.enrollErr = tt.enrollErr
			h.ca.issueErr = tt.issueErr
			pw := tt.password
			if pw == "" {
				pw = testSecret
			}
			csr := csrB64(t)
			if tt.csr != nil {
				csr = tt.csr(t)
			}
			id := testDeviceID
			if tt.deviceID == "-" {
				id = ""
			}
			body := rstFixture(t, pw, csr, id, "Device")
			if tt.mutate != nil {
				body = tt.mutate(body)
			}
			rec := h.do(t, http.MethodPost, core.PathWindowsEnrollment, body)
			wantFault(t, rec, tt.code, tt.ft)
			if got := len(h.ca.issues()) > 0; got != tt.wantIssue {
				t.Errorf("IssueFromCSR called = %v, want %v", got, tt.wantIssue)
			}
			if tt.enrollErr == nil && len(h.enr.enrolls()) != 0 {
				t.Errorf("WindowsEnroll must not be called")
			}
			// core.WindowsEnroll discards the certificate itself on failure.
			if n := len(h.enr.discards()); n != 0 {
				t.Errorf("enroll handler discarded %d certificates (core's job)", n)
			}
		})
	}
}

func TestEnrollmentConcurrent(t *testing.T) {
	h := newHarness(t)
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := rstFixture(t, testSecret, csrB64(t), fmt.Sprintf("%030X%02d", 0xDE, i), "Device")
			rec := h.do(t, http.MethodPost, core.PathWindowsEnrollment, body)
			if rec.Code != http.StatusOK {
				errs <- rec.Body.String()
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if n := len(h.enr.enrolls()); n != 8 {
		t.Errorf("enrolls = %d", n)
	}
}

// TestEnrollmentRealPKI runs the flow against pki.LocalCA (skips while pki is a stub).
func TestEnrollmentRealPKI(t *testing.T) {
	tca := testutil.NewCA(t)
	store := &fakeCertStore{}
	ca := pki.New(tca.Cert, tca.Key, store, pki.Config{})
	_, probe := testutil.CSR(t, "probe", testutil.SharedRSAKey(t), "")
	if _, err := ca.IssueFromCSR(context.Background(), probe, pki.IssueOptions{Template: core.CertTemplateWindowsDevice, CommonName: "probe"}); err != nil {
		testutil.SkipIfNotImplemented(t, err)
		t.Fatalf("probe issue: %v", err)
	}

	h := newHarness(t)
	h.conf.CA = ca
	srv, err := New(h.conf)
	if err != nil {
		t.Fatal(err)
	}
	h.mux = http.NewServeMux()
	srv.Register(h.mux)
	_, doc := enrollOK(t, h, testDeviceID, "Device")

	e := h.enr.enrolls()[0]
	cert, err := x509.ParseCertificate(e.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != testDeviceID {
		t.Errorf("CN = %q", cert.Subject.CommonName)
	}
	row, err := store.GetCertificateBySerial(context.Background(), core.SerialString(cert.SerialNumber))
	if err != nil {
		t.Fatalf("cert not recorded: %v", err)
	}
	if row.EnrollmentTokenID != testTokenID {
		t.Errorf("EnrollmentTokenID = %q", row.EnrollmentTokenID)
	}
	if err := ca.Verify(context.Background(), cert); err != nil {
		testutil.SkipIfNotImplemented(t, err)
		t.Errorf("Verify: %v", err)
	}
	w := parseWAP(t, doc)
	if findChar(w.Characteristics, "CertificateStore", "My", "System", Thumbprint(cert)) == nil {
		t.Errorf("device cert missing from doc")
	}
}

func TestBuildProvisioningDoc(t *testing.T) {
	tca := testutil.NewCA(t)
	dev, _ := tca.IssueClientRSA(t, "dev")
	base := ProvisioningOptions{
		CACert:        tca.Cert,
		DeviceCert:    dev,
		DeviceID:      "ABC",
		ManagementURL: "https://h/ManagementServer/MDM.svc",
	}
	t.Run("validation", func(t *testing.T) {
		muts := map[string]func(*ProvisioningOptions){
			"no CA":       func(o *ProvisioningOptions) { o.CACert = nil },
			"no device":   func(o *ProvisioningOptions) { o.DeviceCert = nil },
			"empty cert":  func(o *ProvisioningOptions) { o.DeviceCert = &x509.Certificate{} },
			"no deviceID": func(o *ProvisioningOptions) { o.DeviceID = " " },
			"no URL":      func(o *ProvisioningOptions) { o.ManagementURL = "" },
			"neg poll":    func(o *ProvisioningOptions) { o.PollIntervalMinutes = -5 },
		}
		for name, m := range muts {
			o := base
			m(&o)
			if _, err := BuildProvisioningDoc(o); !errors.Is(err, core.ErrInvalid) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
	})
	t.Run("defaults", func(t *testing.T) {
		doc, err := BuildProvisioningDoc(base)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(doc, []byte(`<?xml version="1.0" encoding="UTF-8"?>`)) {
			t.Errorf("no XML declaration: %.60s", doc)
		}
		w := parseWAP(t, doc)
		app := findChar(w.Characteristics, "APPLICATION")
		want := map[string]string{
			"PROVIDER-ID": DefaultProviderID, "NAME": DefaultOrganization, "ADDR": base.ManagementURL,
			"CONNRETRYFREQ": "6", "INITIALBACKOFFTIME": "30000", "MAXBACKOFFTIME": "120000",
			"SSLCLIENTCERTSEARCHCRITERIA": "Subject=CN%3DABC&Stores=MY%5CUser",
		}
		for k, v := range want {
			if p, ok := parmOf(app, k); !ok || p.Value != v {
				t.Errorf("%s = %q, want %q", k, p.Value, v)
			}
		}
		if p, ok := parmOf(app, "BACKCOMPATRETRYDISABLED"); !ok || p.Value != "" {
			t.Errorf("BACKCOMPATRETRYDISABLED = %+v %v", p, ok)
		}
		var levels []string
		for _, c := range app.Characteristics {
			if c.Type == "APPAUTH" {
				p, _ := parmOf(&c, "AAUTHLEVEL")
				levels = append(levels, p.Value)
			}
		}
		if strings.Join(levels, ",") != "CLIENT,APPSRV" {
			t.Errorf("APPAUTH levels = %v", levels)
		}
		prov := findChar(w.Characteristics, "DMClient", "Provider", DefaultProviderID)
		if prov == nil {
			t.Fatal("DMClient provider missing")
		}
		if _, ok := parmOf(prov, "EntDeviceName"); ok {
			t.Errorf("EntDeviceName present without DeviceName")
		}
		if _, ok := parmOf(prov, "UPN"); ok {
			t.Errorf("UPN present via public builder")
		}
		poll := findChar(w.Characteristics, "DMClient", "Provider", DefaultProviderID, "Poll")
		wantPoll := map[string]string{
			"NumberOfFirstRetries": "8", "IntervalForFirstSetOfRetries": "15",
			"NumberOfSecondRetries": "5", "IntervalForSecondSetOfRetries": "60",
			"NumberOfRemainingScheduledRetries": "0", "IntervalForRemainingScheduledRetries": "60",
			"PollOnLogin": "true",
		}
		for k, v := range wantPoll {
			if p, ok := parmOf(poll, k); !ok || p.Value != v {
				t.Errorf("Poll %s = %q, want %q", k, p.Value, v)
			}
		}
		// Thumbprints are uppercase SHA-1 hex (40 chars).
		tp := Thumbprint(dev)
		if len(tp) != 40 || strings.ToUpper(tp) != tp {
			t.Errorf("thumbprint %q", tp)
		}
		if !bytes.Contains(doc, []byte(`type="`+tp+`"`)) || !bytes.Contains(doc, []byte(`type="`+Thumbprint(tca.Cert)+`"`)) {
			t.Errorf("thumbprints missing")
		}
	})
	t.Run("escaping", func(t *testing.T) {
		o := base
		o.DeviceID = "a b,c=d&e"
		o.DeviceName = `PC <"&>`
		o.Organization = "A & B"
		o.EnrollmentType = "device"
		doc, err := BuildProvisioningDoc(o)
		if err != nil {
			t.Fatal(err)
		}
		w := parseWAP(t, doc)
		app := findChar(w.Characteristics, "APPLICATION")
		if p, _ := parmOf(app, "SSLCLIENTCERTSEARCHCRITERIA"); p.Value != "Subject=CN%3Da%20b%2Cc%3Dd%26e&Stores=MY%5CSystem" {
			t.Errorf("criteria = %q", p.Value)
		}
		if p, _ := parmOf(app, "NAME"); p.Value != "A & B" {
			t.Errorf("NAME = %q", p.Value)
		}
		if p, _ := parmOf(findChar(w.Characteristics, "DMClient", "Provider", DefaultProviderID), "EntDeviceName"); p.Value != o.DeviceName {
			t.Errorf("EntDeviceName = %q", p.Value)
		}
		var any struct{}
		if err := xml.Unmarshal(doc, &any); err != nil {
			t.Errorf("not well-formed: %v", err)
		}
	})
}

func TestNegotiateVersion(t *testing.T) {
	for in, want := range map[string]string{"1.0": "1.0", "4.0": "4.0", "4": "4.0", "4.1": "4.0", " 3.0 ": "3.0", "-1": "4.0", "0": "4.0"} {
		if got := negotiateVersion(in); got != want {
			t.Errorf("negotiateVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecodeBase64(t *testing.T) {
	for in, want := range map[string]string{"aGVsbG8=": "hello", "aGVs\r\nbG8=": "hello", "aGVsbG8": "hello", " aGk= ": "hi"} {
		got, err := decodeBase64(in)
		if err != nil || string(got) != want {
			t.Errorf("decodeBase64(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := decodeBase64("***"); err == nil {
		t.Errorf("want error")
	}
}

func rsaKey1024(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
