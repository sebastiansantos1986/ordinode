package testutil

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestCAAndCSR(t *testing.T) {
	ca := NewCA(t)
	c, _ := ca.IssueClientEC(t, "dev")
	if _, err := c.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	_, csr := CSR(t, "device", SharedRSAKey(t), "s3cret-Token_x")
	found := false
	// Parse raw attributes to find the challenge.
	var info struct {
		Raw        asn1.RawContent
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0,set"`
	}
	if _, err := asn1.Unmarshal(csr.RawTBSCertificateRequest, &info); err != nil {
		t.Fatal(err)
	}
	for _, a := range info.Attributes {
		var attr struct {
			Type   asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		}
		if _, err := asn1.Unmarshal(a.FullBytes, &attr); err != nil {
			t.Fatal(err)
		}
		if attr.Type.Equal(OIDChallengePassword) && string(attr.Values[0].Bytes) == "s3cret-Token_x" {
			found = true
		}
	}
	if !found {
		t.Fatal("challenge not found")
	}
	if _, csr2 := CSR(t, "ec", ECKey(t), ""); csr2.Subject.CommonName != "ec" {
		t.Fatal("cn")
	}
	_ = SelfSigned(t, "transient", SharedRSAKey(t))
	_ = ca.IssueServer(t)
}
