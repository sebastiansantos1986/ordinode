package enroll

import (
	"context"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestValidDeviceID(t *testing.T) {
	good := []string{
		testDeviceID,                             // 32 hex, what Windows 10/11 sends
		strings.ToLower(testDeviceID),            // case-insensitive
		"0123456789ABCDEF",                       // 16 hex
		strings.Repeat("a", 64),                  // 64 hex
		"6f2b1a3c-9d8e-4f7a-8b1c-2d3e4f5a6b7c",   // GUID
		"{6F2B1A3C-9D8E-4F7A-8B1C-2D3E4F5A6B7C}", // braced GUID
	}
	bad := []string{
		"", "mdm.example.com", "localhost", "10.0.0.5", "::1", "*", "probe",
		"0123456789ABCDE",                       // 15 hex
		strings.Repeat("a", 65),                 // 65 hex
		"6F2B1A3C 9D8E4F7A8B1C2D3E4F5A6B7C",     // space
		"6F2B1A3C9D8E4F7A8B1C2D3E4F5A6B7C.com",  // dot
		"CN=6F2B1A3C9D8E4F7A8B1C2D3E4F5A6B7C",   // subject injection
		"6F2B1A3C9D8E4F7A8B1C2D3E4F5A6B7C,O=x",  // RDN injection
		"6f2b1a3c-9d8e-4f7a-8b1c-2d3e4f5a6b7",   // short GUID
		"6f2b1a3c-9d8e-4f7a-8b1c-2d3e4f5a6b7cd", // long GUID
		"6f2b1a3c9-d8e-4f7a-8b1c-2d3e4f5a6b7c",  // wrong grouping
		"6f2b1a3c-9d8e-4f7a-8b1c-2d3e-f5a6b7c",  // six groups
		"{6f2b1a3c-9d8e-4f7a-8b1c-2d3e4f5a6b7c", // unbalanced brace
		"6g2b1a3c-9d8e-4f7a-8b1c-2d3e4f5a6b7c",  // not hex
		"{0123456789ABCDEF}",                    // braces around bare hex
	}
	for _, id := range good {
		if !validDeviceID(id) {
			t.Errorf("validDeviceID(%q) = false, want true", id)
		}
	}
	for _, id := range bad {
		if validDeviceID(id) {
			t.Errorf("validDeviceID(%q) = true, want false", id)
		}
	}
}

// A malformed DeviceID is refused before any certificate is issued.
func TestEnrollmentRejectsMalformedDeviceID(t *testing.T) {
	for _, id := range []string{"mdm.example.com", "10.0.0.5", "probe", "ABCDEF0123456789ABCDEF0123456789,O=x"} {
		t.Run(id, func(t *testing.T) {
			h := newHarness(t)
			rec := h.do(t, http.MethodPost, core.PathWindowsEnrollment, rstFixture(t, testSecret, csrB64(t), id, "Device"))
			wantFault(t, rec, "s:Sender", faultMessageFormat)
			if n := len(h.ca.issues()); n != 0 {
				t.Errorf("IssueFromCSR called %d times", n)
			}
			if n := len(h.enr.enrolls()); n != 0 {
				t.Errorf("WindowsEnroll called %d times", n)
			}
		})
	}
}

// With the real CA, the issued certificate has CN=<DeviceID>, clientAuth
// only, no SANs, and the provisioning document's
// SSLCLIENTCERTSEARCHCRITERIA selects exactly that subject (unchanged for
// existing enrolled devices).
func TestEnrollmentRealPKIDeviceCertIsNotAServerCert(t *testing.T) {
	tca := testutil.NewCA(t)
	ca := pki.New(tca.Cert, tca.Key, &fakeCertStore{}, pki.Config{})
	for _, id := range []string{testDeviceID, "{6F2B1A3C-9D8E-4F7A-8B1C-2D3E4F5A6B7C}"} {
		h := newHarness(t)
		h.conf.CA = ca
		srv, err := New(h.conf)
		if err != nil {
			t.Fatal(err)
		}
		h.mux = http.NewServeMux()
		srv.Register(h.mux)
		_, doc := enrollOK(t, h, id, "Device")
		cert, err := x509.ParseCertificate(h.enr.enrolls()[0].CertDER)
		if err != nil {
			t.Fatal(err)
		}
		if cert.Subject.String() != "CN="+id {
			t.Errorf("subject = %q", cert.Subject.String())
		}
		if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.DNSNames)+len(cert.IPAddresses) != 0 {
			t.Errorf("EKU %v SANs %v %v", cert.ExtKeyUsage, cert.DNSNames, cert.IPAddresses)
		}
		want := "Subject=" + percentEncode("CN="+id) + "&amp;Stores=MY%5CSystem"
		if !strings.Contains(string(doc), want) {
			t.Errorf("provisioning doc lacks %q:\n%s", want, doc)
		}
		if err := ca.Verify(context.Background(), cert); err != nil {
			t.Errorf("Verify: %v", err)
		}
	}
}
