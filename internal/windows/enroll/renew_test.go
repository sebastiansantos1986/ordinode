package enroll

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// renewBody builds a ROBO renewal request (no UsernameToken, as Windows
// sends for automatic renewal) with the given token.
func renewBody(valueType, token, deviceID string) string {
	ctx := `<ac:ContextItem Name="DeviceType"><ac:Value>CIMClient_Windows</ac:Value></ac:ContextItem>`
	if deviceID != "" {
		ctx += `<ac:ContextItem Name="DeviceID"><ac:Value>` + deviceID + `</ac:Value></ac:ContextItem>`
	}
	return `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing"
  xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
  xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512" xmlns:ac="http://schemas.xmlsoap.org/ws/2006/12/authorization">
 <s:Header>
  <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep</a:Action>
  <a:MessageID>urn:uuid:61a17f2c-42e9-4a45-9c85-f15c1c8baee8</a:MessageID>
  <a:To s:mustUnderstand="1">https://mdm.example.com/EnrollmentServer/Enrollment.svc</a:To>
 </s:Header>
 <s:Body>
  <wst:RequestSecurityToken>
   <wst:TokenType>http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken</wst:TokenType>
   <wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Renew</wst:RequestType>
   <wsse:BinarySecurityToken ValueType="` + valueType + `" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">` + token + `</wsse:BinarySecurityToken>
   <ac:AdditionalContext>` + ctx + `</ac:AdditionalContext>
  </wst:RequestSecurityToken>
 </s:Body>
</s:Envelope>`
}

// pkcs7Wrap builds a minimal CMS SignedData carrying der as id-data content.
func pkcs7Wrap(t *testing.T, der []byte) []byte {
	t.Helper()
	type encap struct {
		Type    asn1.ObjectIdentifier
		Content []byte `asn1:"explicit,tag:0"`
	}
	type signedData struct {
		Version     int
		DigestAlgs  asn1.RawValue
		Encap       encap
		SignerInfos asn1.RawValue
	}
	emptySet := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: []byte{}}
	sd, err := asn1.Marshal(signedData{1, emptySet, encap{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, der}, emptySet})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type renewHarness struct {
	*harness
	old *x509.Certificate
}

func newRenewHarness(t *testing.T) *renewHarness {
	h := newHarness(t)
	old := h.ca.ca.IssueClient(t, testDeviceID, &testutil.SharedRSAKey(t).PublicKey)
	return &renewHarness{harness: h, old: old}
}

func (h *renewHarness) post(t *testing.T, cert *x509.Certificate, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, core.PathWindowsEnrollment, strings.NewReader(body))
	req.Header.Set("Content-Type", contentTypeSOAP)
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	return rec
}

func TestRenewal(t *testing.T) {
	csrDER, _ := testutil.CSR(t, "ignored", testutil.RSAKey(t), "")
	tokens := map[string]struct{ vt, tok string }{
		"pkcs10":            {"http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10", base64.StdEncoding.EncodeToString(csrDER)},
		"pkcs7":             {"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#PKCS7", base64.StdEncoding.EncodeToString(pkcs7Wrap(t, csrDER))},
		"pkcs7 double b64":  {"http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS7", base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(pkcs7Wrap(t, csrDER))))},
		"pkcs7 with device": {"#PKCS7", base64.StdEncoding.EncodeToString(pkcs7Wrap(t, csrDER))},
	}
	for name, tc := range tokens {
		t.Run(name, func(t *testing.T) {
			h := newRenewHarness(t)
			devID := ""
			if name == "pkcs7 with device" {
				devID = strings.ToLower(testDeviceID)
			}
			rec := h.post(t, h.old, renewBody(tc.vt, tc.tok, devID))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			env := decodeResp(t, rec)
			if env.Header.Action != actionRSTRC {
				t.Errorf("Action = %q", env.Header.Action)
			}
			// Issued with the device's identity, no token.
			issues := h.ca.issues()
			if len(issues) != 1 || issues[0] != (pki.IssueOptions{Template: core.CertTemplateWindowsDevice, CommonName: testDeviceID}) {
				t.Fatalf("issues = %+v", issues)
			}
			renews := h.enr.renews()
			if len(renews) != 1 || renews[0].Platform != core.PlatformWindows || renews[0].OldFingerprint != core.CertFingerprint(h.old.Raw) {
				t.Fatalf("renews = %+v", renews)
			}
			newCert := renews[0].NewCert
			if len(h.enr.checks()) != 0 || len(h.enr.enrolls()) != 0 {
				t.Error("renewal must not touch enrollment tokens")
			}
			r := env.Body.RSTRC.Responses[0]
			if r.TokenType != tokenTypeDeviceEnrollment {
				t.Errorf("TokenType %q", r.TokenType)
			}
			doc, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Token.Value))
			if err != nil {
				t.Fatal(err)
			}
			w := parseWAP(t, doc)
			// The fake device was enrolled as "Device" -> System store.
			my := findChar(w.Characteristics, "CertificateStore", "My", "System", Thumbprint(newCert))
			if my == nil {
				t.Fatalf("new cert missing in My/System:\n%s", doc)
			}
			if p, _ := parmOf(my, "EncodedCertificate"); p.Value != base64.StdEncoding.EncodeToString(newCert.Raw) {
				t.Error("EncodedCertificate mismatch")
			}
			if findChar(my.Characteristics, "PrivateKeyContainer") == nil {
				t.Error("PrivateKeyContainer missing")
			}
			if findChar(w.Characteristics, "CertificateStore", "Root", "System", Thumbprint(h.ca.ca.Cert)) == nil {
				t.Error("root missing")
			}
			app := findChar(w.Characteristics, "APPLICATION")
			if p, ok := parmOf(app, "PROVIDER-ID"); !ok || p.Value != "TestMDM" {
				t.Errorf("PROVIDER-ID %+v", p)
			}
			if _, ok := parmOf(app, "ADDR"); ok {
				t.Error("renewal must not re-provision the DM account")
			}
			if findChar(w.Characteristics, "DMClient") != nil {
				t.Error("renewal must not carry DMClient")
			}
		})
	}
}

func TestRenewalRejections(t *testing.T) {
	csrDER, _ := testutil.CSR(t, "ignored", testutil.SharedRSAKey(t), "")
	good := renewBody("#PKCS10", base64.StdEncoding.EncodeToString(csrDER), "")
	foreign := testutil.NewCA(t).IssueClient(t, testDeviceID, &testutil.SharedRSAKey(t).PublicKey)
	tests := []struct {
		name        string
		cert        func(h *renewHarness) *x509.Certificate
		body        string
		verifyErr   error
		renewErr    error
		ft          faultType
		wantIssue   bool
		wantDiscard bool
	}{
		{name: "no client cert", cert: func(*renewHarness) *x509.Certificate { return nil }, body: good, ft: faultAuthentication},
		{name: "foreign cert", cert: func(*renewHarness) *x509.Certificate { return foreign }, body: good, ft: faultAuthentication},
		{name: "revoked/expired cert", verifyErr: fmt.Errorf("revoked: %w", core.ErrUnauthorized), body: good, ft: faultAuthentication},
		{name: "device id mismatch", body: renewBody("#PKCS10", base64.StdEncoding.EncodeToString(csrDER), "SOMEONEELSE"), ft: faultAuthentication},
		{name: "garbage pkcs7", body: renewBody("#PKCS7", base64.StdEncoding.EncodeToString([]byte("nope")), ""), ft: faultMessageFormat},
		{name: "pkcs7 without csr", body: renewBody("#PKCS7", base64.StdEncoding.EncodeToString(pkcs7Wrap(t, []byte("x"))), ""), ft: faultMessageFormat},
		{name: "unknown value type", body: renewBody("#X509v3", base64.StdEncoding.EncodeToString(csrDER), ""), ft: faultMessageFormat},
		{name: "unbound cert", renewErr: fmt.Errorf("unbound: %w", core.ErrUnauthorized), body: good, ft: faultAuthentication, wantIssue: true, wantDiscard: true},
		{name: "renew internal error", renewErr: errors.New("db"), body: good, ft: faultEnrollmentServer, wantIssue: true, wantDiscard: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newRenewHarness(t)
			h.ca.verifyErr = tt.verifyErr
			h.enr.renewErr = tt.renewErr
			cert := h.old
			if tt.cert != nil {
				cert = tt.cert(h)
			}
			rec := h.post(t, cert, tt.body)
			code := "s:Sender"
			if tt.ft == faultEnrollmentServer {
				code = "s:Receiver"
			}
			wantFault(t, rec, code, tt.ft)
			if got := len(h.ca.issues()) > 0; got != tt.wantIssue {
				t.Errorf("issued = %v, want %v", got, tt.wantIssue)
			}
			if got := len(h.enr.discards()); (got == 1) != tt.wantDiscard {
				t.Errorf("discards = %d, want %v", got, tt.wantDiscard)
			}
		})
	}
}

func TestRenewalThroughTrustedProxyHeader(t *testing.T) {
	h := newRenewHarness(t)
	h.conf.ClientCerts = identity.Extractor{Header: "X-Client-Cert", ProxySecret: "proxy-secret-0123456789"}
	srv, err := New(h.conf)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, _ := testutil.CSR(t, "ignored", testutil.SharedRSAKey(t), "")
	for _, secret := range []string{"proxy-secret-0123456789", "forged"} {
		req := httptest.NewRequest(http.MethodPost, core.PathWindowsEnrollment,
			strings.NewReader(renewBody("#PKCS10", base64.StdEncoding.EncodeToString(csrDER), "")))
		req.Header.Set("X-Client-Cert", base64.StdEncoding.EncodeToString(h.old.Raw))
		req.Header.Set(identity.DefaultProxySecretHeader, secret)
		rec := httptest.NewRecorder()
		srv.EnrollmentHandler().ServeHTTP(rec, req)
		if want := secret != "forged"; (rec.Code == 200) != want {
			t.Errorf("secret %q: status %d", secret, rec.Code)
		}
	}
}

func TestRenewalWindowConsistent(t *testing.T) {
	if policyRenewal != strconv.Itoa(RenewPeriodDays*24*3600) || renewPeriodSeconds != RenewPeriodDays*24*3600 {
		t.Errorf("policy renewalPeriodSeconds %s != RenewPeriodDays %d", policyRenewal, RenewPeriodDays)
	}
	if policyValidity != strconv.FormatInt(policyValiditySeconds, 10) {
		t.Errorf("policy validity %s != pki.DefaultDeviceValidity %d", policyValidity, policyValiditySeconds)
	}
	if RenewRetryDays >= RenewPeriodDays || time.Duration(RenewPeriodDays)*24*time.Hour >= pki.DefaultDeviceValidity {
		t.Error("renewal window inconsistent with validity")
	}
	if !strings.Contains(policyBody, "<renewalPeriodSeconds>"+policyRenewal+"</renewalPeriodSeconds>") {
		t.Error("policy body does not advertise the renewal period")
	}
	h := newHarness(t)
	_, doc := enrollOK(t, h, testDeviceID, "Full")
	w := parseWAP(t, doc)
	renew := findChar(w.Characteristics, "CertificateStore", "My", "WSTEP", "Renew")
	if renew == nil {
		t.Fatalf("WSTEP/Renew missing:\n%s", doc)
	}
	for name, want := range map[string]string{"ROBOSupport": "true", "RenewPeriod": strconv.Itoa(RenewPeriodDays), "RetryInterval": strconv.Itoa(RenewRetryDays)} {
		if p, ok := parmOf(renew, name); !ok || p.Value != want || p.Datatype == "" {
			t.Errorf("%s = %+v", name, p)
		}
	}
}
