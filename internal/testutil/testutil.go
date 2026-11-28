// Package testutil provides throwaway keys, CAs, certificates and CSRs for
// tests. Only *_test.go files may import it.
//
// OWNER: architect (implementers may use it but must not edit it; add local
// helpers in your own package's _test.go files instead).
package testutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// SkipIfNotImplemented skips the test when err is (or wraps)
// errors.ErrUnsupported, i.e. a dependency owned by another implementer is
// still an architect stub. Use it ONLY around calls into other packages.
func SkipIfNotImplemented(t testing.TB, err error) {
	t.Helper()
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skipf("dependency not implemented yet: %v", err)
	}
}

var (
	sharedOnce sync.Once
	sharedKey  *rsa.PrivateKey
)

// SharedRSAKey returns a process-wide cached 2048-bit RSA key (fast; use
// when key uniqueness does not matter).
func SharedRSAKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	sharedOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		sharedKey = k
	})
	return sharedKey
}

// RSAKey generates a fresh 2048-bit RSA key.
func RSAKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	return k
}

// ECKey generates a fresh P-256 key.
func ECKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ec key: %v", err)
	}
	return k
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	return n.Add(n, big.NewInt(1))
}

func ski(pub crypto.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil
	}
	h := sha1.Sum(spki.PublicKey.Bytes)
	return h[:]
}

// CA is a throwaway RSA certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  *rsa.PrivateKey
}

// NewCA creates a self-signed RSA CA ("Test CA") valid for one day.
func NewCA(t testing.TB) *CA {
	t.Helper()
	key := RSAKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: "Test CA", Organization: []string{"MDM Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &CA{Cert: cert, Key: key}
}

// Pool returns a CertPool containing the CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// Issue signs a certificate for pub using tmpl (SerialNumber, NotBefore,
// NotAfter, AuthorityKeyId and SubjectKeyId are filled if zero).
func (ca *CA) Issue(t testing.TB, tmpl *x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = serial(t)
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	}
	if tmpl.SubjectKeyId == nil {
		tmpl.SubjectKeyId = ski(pub)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// IssueClient issues a clientAuth certificate with CN=cn for pub.
func (ca *CA) IssueClient(t testing.TB, cn string, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	return ca.Issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: cn},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, pub)
}

// IssueClientRSA issues a clientAuth certificate with a fresh RSA key.
func (ca *CA) IssueClientRSA(t testing.TB, cn string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	k := RSAKey(t)
	return ca.IssueClient(t, cn, &k.PublicKey), k
}

// IssueClientEC issues a clientAuth certificate with a fresh P-256 key.
func (ca *CA) IssueClientEC(t testing.TB, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k := ECKey(t)
	return ca.IssueClient(t, cn, &k.PublicKey), k
}

// IssueServer issues a serverAuth certificate for hosts (DNS names or IPs)
// with a fresh P-256 key, returned as a tls.Certificate with chain [leaf, CA].
func (ca *CA) IssueServer(t testing.TB, hosts ...string) tls.Certificate {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1"}
	}
	k := ECKey(t)
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: hosts[0]},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	c := ca.Issue(t, tmpl, &k.PublicKey)
	return tls.Certificate{Certificate: [][]byte{c.Raw, ca.Cert.Raw}, PrivateKey: k, Leaf: c}
}

// SelfSigned creates a self-signed certificate for key with CN=cn (like the
// transient certificate an Apple SCEP client signs its PKCSReq with).
func SelfSigned(t testing.TB, cn string, key crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: serial(t),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("self-signed: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// OIDChallengePassword is the PKCS#9 challengePassword attribute.
var OIDChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}

// CSR builds a PKCS#10 request for key with subject CN=cn. If challenge is
// non-empty a challengePassword attribute (PrintableString if possible,
// otherwise UTF8String) is included — crypto/x509 cannot emit it, so the
// request is assembled by hand. Supports *rsa.PrivateKey (SHA256WithRSA) and
// *ecdsa.PrivateKey (ECDSAWithSHA256). Returns DER and the parsed request.
func CSR(t testing.TB, cn string, key crypto.Signer, challenge string) ([]byte, *x509.CertificateRequest) {
	t.Helper()
	der, err := buildCSR(cn, key, challenge)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("csr signature: %v", err)
	}
	return der, csr
}

func buildCSR(cn string, key crypto.Signer, challenge string) ([]byte, error) {
	subject, err := asn1.Marshal(pkix.Name{CommonName: cn}.ToRDNSequence())
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	var attrs []asn1.RawValue
	if challenge != "" {
		tag := asn1.TagPrintableString
		for _, r := range challenge {
			if !isPrintable(r) {
				tag = asn1.TagUTF8String
				break
			}
		}
		val, err := asn1.Marshal(asn1.RawValue{Tag: tag, Class: asn1.ClassUniversal, Bytes: []byte(challenge)})
		if err != nil {
			return nil, err
		}
		attr, err := asn1.Marshal(struct {
			Type   asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		}{OIDChallengePassword, []asn1.RawValue{{FullBytes: val}}})
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, asn1.RawValue{FullBytes: attr})
	}
	info := struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0,set"`
	}{0, asn1.RawValue{FullBytes: subject}, asn1.RawValue{FullBytes: spki}, attrs}
	if attrs == nil {
		info.Attributes = []asn1.RawValue{}
	}
	infoDER, err := asn1.Marshal(info)
	if err != nil {
		return nil, err
	}
	var algo pkix.AlgorithmIdentifier
	var hashed []byte
	h := crypto.SHA256.New()
	h.Write(infoDER)
	hashed = h.Sum(nil)
	switch key.Public().(type) {
	case *rsa.PublicKey:
		algo = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.NullRawValue}
	case *ecdsa.PublicKey:
		algo = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
	default:
		return nil, errors.New("unsupported key type")
	}
	sig, err := key.Sign(rand.Reader, hashed, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Info      asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: infoDER}, algo, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}})
}

func isPrintable(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' ||
		r == ' ' || r == '\'' || r == '(' || r == ')' || r == '+' || r == ',' || r == '-' ||
		r == '.' || r == '/' || r == ':' || r == '=' || r == '?'
}

// CertPEM encodes a certificate as PEM.
func CertPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// KeyPEM encodes a private key as PKCS#8 PEM.
func KeyPEM(t testing.TB, key crypto.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
