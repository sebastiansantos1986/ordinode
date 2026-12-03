package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

type fakeIssuer struct{ n int }

func (f *fakeIssuer) IssueTLSServer(_ context.Context, hosts []string) (tls.Certificate, error) {
	f.n++
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(f.n)), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: time.Now(), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, err
}

func TestAutoTLSCertIsReused(t *testing.T) {
	dir := t.TempDir()
	f := &fakeIssuer{}
	a, err := autoTLSCert(context.Background(), f, dir, "mdm.example.com")
	if err != nil {
		t.Fatal(err)
	}
	b, err := autoTLSCert(context.Background(), f, dir, "mdm.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if f.n != 1 || string(a.Certificate[0]) != string(b.Certificate[0]) {
		t.Fatalf("issued %d times; want the saved cert reused", f.n)
	}
	if _, err := autoTLSCert(context.Background(), f, dir, "other.example.com"); err != nil || f.n != 2 {
		t.Fatalf("a new host needs a new cert (issued %d, %v)", f.n, err)
	}
}
