package pki

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// No device or agent certificate may look like a server certificate: a
// client-controlled identifier (Windows DeviceID, agent ID) that reads like a
// host name or IP address is refused, and none of these templates ever
// carries serverAuth or SANs. Only IssueTLSServer issues serverAuth.
func TestClientTemplatesNeverLookLikeServerCerts(t *testing.T) {
	ca, _, _ := newTestCA(t)
	key := testutil.ECKey(t)
	_, csr := testutil.CSR(t, "mdm.example.com", key, "")
	templates := []core.CertTemplate{core.CertTemplateAppleIdentity, core.CertTemplateWindowsDevice, core.CertTemplateAgentIdentity}
	bad := []string{"mdm.example.com", "localhost.", "*.example.com", "10.0.0.5", "::1", "[::1]", "ordinode-agent:a.b"}
	for _, tmpl := range templates {
		for _, cn := range bad {
			if _, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: tmpl, CommonName: cn}); !errors.Is(err, core.ErrInvalid) {
				t.Errorf("%s CN=%q: err = %v, want ErrInvalid", tmpl, cn, err)
			}
		}
	}
	good := map[core.CertTemplate]string{
		core.CertTemplateAppleIdentity: "",
		core.CertTemplateWindowsDevice: "2B3C4D5E6F708192A3B4C5D6E7F80910",
		core.CertTemplateAgentIdentity: core.AgentCertCommonName("1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b"),
	}
	for tmpl, cn := range good {
		c, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: tmpl, CommonName: cn})
		if err != nil {
			t.Fatalf("%s CN=%q: %v", tmpl, cn, err)
		}
		if hasEKU(c, x509.ExtKeyUsageServerAuth) || hasEKU(c, x509.ExtKeyUsageAny) || len(c.UnknownExtKeyUsage) != 0 {
			t.Errorf("%s: EKU %v %v", tmpl, c.ExtKeyUsage, c.UnknownExtKeyUsage)
		}
		if len(c.DNSNames)+len(c.IPAddresses) != 0 {
			t.Errorf("%s: SANs %v %v", tmpl, c.DNSNames, c.IPAddresses)
		}
		// The issued certificate must fail server-name verification for the
		// host the CSR asked for.
		if err := c.VerifyHostname("mdm.example.com"); err == nil {
			t.Errorf("%s: certificate verifies as mdm.example.com", tmpl)
		}
	}
	// The server's own TLS certificate is the one with serverAuth.
	tc, err := ca.IssueTLSServer(context.Background(), []string{"mdm.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasEKU(tc.Leaf, x509.ExtKeyUsageServerAuth) {
		t.Errorf("IssueTLSServer EKU = %v", tc.Leaf.ExtKeyUsage)
	}
}

func TestCheckNotServerCert(t *testing.T) {
	for _, tmpl := range []*x509.Certificate{
		{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}},
		{UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidServerAuth}},
		{DNSNames: []string{"mdm.example.com"}},
	} {
		for _, name := range []core.CertTemplate{core.CertTemplateAppleIdentity, core.CertTemplateWindowsDevice, core.CertTemplateAgentIdentity, core.CertTemplateProfileSigning} {
			if err := checkNotServerCert(tmpl, name); !errors.Is(err, core.ErrInvalid) {
				t.Errorf("%s %+v: %v, want ErrInvalid", name, tmpl, err)
			}
		}
		if err := checkNotServerCert(tmpl, core.CertTemplateTLSServer); err != nil {
			t.Errorf("tls-server: %v", err)
		}
	}
}
