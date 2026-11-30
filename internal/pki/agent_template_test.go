package pki

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// TestIssueAgentIdentity covers the template added for the Ordinode Agent
// (PatchOps merge): server-chosen CN, clientAuth only, AgentCertValidity,
// recorded with its template so the agent API can require it.
func TestIssueAgentIdentity(t *testing.T) {
	ca, _, _ := newTestCA(t)
	key := testutil.ECKey(t)
	_, csr := testutil.CSR(t, "admin", key, "")
	cn := core.AgentCertCommonName("agent-1")
	c, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAgentIdentity, CommonName: cn})
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject.String() != "CN="+cn {
		t.Errorf("subject = %q", c.Subject.String())
	}
	if !hasEKU(c, x509.ExtKeyUsageClientAuth) || len(c.ExtKeyUsage) != 1 {
		t.Errorf("EKU = %v", c.ExtKeyUsage)
	}
	if got := c.NotAfter.Sub(c.NotBefore); got > core.AgentCertValidity+2*60*60*1e9 || got < core.AgentCertValidity-2*60*60*1e9 {
		t.Errorf("validity = %v", got)
	}
	if err := ca.VerifyTemplate(context.Background(), c, core.CertTemplateAgentIdentity); err != nil {
		t.Errorf("VerifyTemplate(agent): %v", err)
	}
	if err := ca.VerifyTemplate(context.Background(), c, core.CertTemplateAppleIdentity); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("VerifyTemplate(apple) = %v, want ErrUnauthorized", err)
	}
	if _, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAgentIdentity}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("agent without CommonName: %v, want ErrInvalid", err)
	}
}
