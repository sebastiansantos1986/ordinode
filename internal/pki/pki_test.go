package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// ---------------------------------------------------------------------------
// fake store

type fakeStore struct {
	mu        sync.Mutex
	bySerial  map[string]core.Certificate
	byFP      map[string]string
	conflicts int   // number of upcoming CreateCertificate calls that fail with ErrConflict
	createErr error // returned by CreateCertificate when non-nil
	getErr    error // returned by GetCertificateBySerial when non-nil
	creates   int
}

func newFakeStore() *fakeStore {
	return &fakeStore{bySerial: map[string]core.Certificate{}, byFP: map[string]string{}}
}

func (s *fakeStore) CreateCertificate(_ context.Context, c *core.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creates++
	if s.createErr != nil {
		return s.createErr
	}
	if s.conflicts > 0 {
		s.conflicts--
		return fmt.Errorf("fake: duplicate serial: %w", core.ErrConflict)
	}
	if _, ok := s.bySerial[c.Serial]; ok {
		return fmt.Errorf("fake: duplicate serial: %w", core.ErrConflict)
	}
	if _, ok := s.byFP[c.Fingerprint]; ok {
		return fmt.Errorf("fake: duplicate fingerprint: %w", core.ErrConflict)
	}
	cp := *c
	cp.DER = append([]byte(nil), c.DER...)
	s.bySerial[c.Serial] = cp
	s.byFP[c.Fingerprint] = c.Serial
	return nil
}

func (s *fakeStore) GetCertificateBySerial(_ context.Context, serial string) (*core.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return nil, s.getErr
	}
	c, ok := s.bySerial[serial]
	if !ok {
		return nil, fmt.Errorf("fake: certificate %s: %w", serial, core.ErrNotFound)
	}
	return &c, nil
}

func (s *fakeStore) revoke(serial string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.bySerial[serial]
	c.RevokedAt = &at
	s.bySerial[serial] = c
}

func (s *fakeStore) get(t *testing.T, serial string) core.Certificate {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.bySerial[serial]
	if !ok {
		t.Fatalf("serial %s not recorded", serial)
	}
	return c
}

// ---------------------------------------------------------------------------
// helpers

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// newTestCA returns a LocalCA built around a fresh pki-generated root (with
// the fixed clock) using 2048-bit keys for speed.
func newTestCA(t *testing.T) (*LocalCA, *fakeStore, *core.FixedClock) {
	t.Helper()
	clock := core.NewFixedClock(testNow)
	store := newFakeStore()
	cfg := withDefaults(Config{KeyBits: 2048, Clock: clock})
	cert, key, err := createCA(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return New(cert, key, store, cfg), store, clock
}

func mustIssue(t *testing.T, ca *LocalCA, opts IssueOptions, cn string, key crypto.Signer) *x509.Certificate {
	t.Helper()
	_, csr := testutil.CSR(t, cn, key, "")
	cert, err := ca.IssueFromCSR(context.Background(), csr, opts)
	if err != nil {
		t.Fatalf("IssueFromCSR: %v", err)
	}
	return cert
}

func hasEKU(c *x509.Certificate, eku x509.ExtKeyUsage) bool {
	for _, u := range c.ExtKeyUsage {
		if u == eku {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// LoadOrCreate

func TestLoadOrCreateCreatesThenReloads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	store := newFakeStore()
	cfg := Config{Dir: dir, KeyBits: 2048, CommonName: "Acme Root", Organization: "Acme"}
	ca1, err := LoadOrCreate(cfg, store)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	c := ca1.Certificate()
	if c.Subject.CommonName != "Acme Root" || len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "Acme" {
		t.Errorf("subject = %v", c.Subject)
	}
	if !c.IsCA || !c.BasicConstraintsValid {
		t.Error("CA cert is not a CA")
	}
	if c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA cert lacks certSign")
	}
	if len(c.SubjectKeyId) == 0 {
		t.Error("CA cert lacks SubjectKeyId")
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		t.Errorf("not self-signed: %v", err)
	}
	if got := c.NotAfter.Sub(c.NotBefore); got < CAValidity || got > CAValidity+time.Hour {
		t.Errorf("CA validity = %v", got)
	}
	if ca1.PrivateKey().N.BitLen() != 2048 {
		t.Errorf("key bits = %d", ca1.PrivateKey().N.BitLen())
	}
	if c.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Errorf("sig alg = %v", c.SignatureAlgorithm)
	}

	// Files and permissions.
	fiDir, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fiDir.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", fiDir.Mode().Perm())
	}
	fiKey, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if fiKey.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v", fiKey.Mode().Perm())
	}
	keyPEM, _ := os.ReadFile(filepath.Join(dir, "ca.key"))
	if b, _ := pem.Decode(keyPEM); b == nil || b.Type != "PRIVATE KEY" {
		t.Errorf("key PEM type wrong")
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if b, _ := pem.Decode(certPEM); b == nil || b.Type != "CERTIFICATE" {
		t.Errorf("cert PEM type wrong")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("unexpected files in CA dir: %v", entries)
	}

	// Reload: same cert and key.
	ca2, err := LoadOrCreate(Config{Dir: dir}, store)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !ca2.Certificate().Equal(ca1.Certificate()) {
		t.Error("reloaded cert differs")
	}
	if !ca2.PrivateKey().Equal(ca1.PrivateKey()) {
		t.Error("reloaded key differs")
	}

	// The reloaded CA verifies certs issued by the first instance.
	leaf := mustIssue(t, ca1, IssueOptions{Template: core.CertTemplateAppleIdentity}, "dev", testutil.SharedRSAKey(t))
	if err := ca2.Verify(context.Background(), leaf); err != nil {
		t.Errorf("reloaded CA Verify: %v", err)
	}
}

func TestLoadOrCreatePKCS1Key(t *testing.T) {
	dir := t.TempDir()
	tca := testutil.NewCA(t)
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), testutil.CertPEM(tca.Cert), 0o644); err != nil {
		t.Fatal(err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(tca.Key)})
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), pkcs1, 0o600); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreate(Config{Dir: dir}, newFakeStore())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !ca.Certificate().Equal(tca.Cert) || !ca.PrivateKey().Equal(tca.Key) {
		t.Error("loaded CA differs")
	}
}

func TestLoadOrCreateErrors(t *testing.T) {
	tca := testutil.NewCA(t)
	other := testutil.NewCA(t)
	ecKey := testutil.ECKey(t)
	leafCert, leafKey := tca.IssueClientRSA(t, "leaf")

	tests := []struct {
		name    string
		cfg     Config
		cert    []byte // nil -> file absent
		key     []byte
		wantErr error
	}{
		{name: "no dir", cfg: Config{}, wantErr: core.ErrInvalid},
		{name: "small key", cfg: Config{KeyBits: 1024}, wantErr: core.ErrInvalid},
		{name: "only cert", cert: testutil.CertPEM(tca.Cert), wantErr: ErrCAFilesIncomplete},
		{name: "only key", key: testutil.KeyPEM(t, tca.Key), wantErr: ErrCAFilesIncomplete},
		{name: "mismatched key", cert: testutil.CertPEM(tca.Cert), key: testutil.KeyPEM(t, other.Key), wantErr: core.ErrInvalid},
		{name: "ec key", cert: testutil.CertPEM(tca.Cert), key: testutil.KeyPEM(t, ecKey), wantErr: core.ErrInvalid},
		{name: "garbage cert", cert: []byte("hello"), key: testutil.KeyPEM(t, tca.Key), wantErr: core.ErrInvalid},
		{name: "garbage key", cert: testutil.CertPEM(tca.Cert), key: []byte("hello"), wantErr: core.ErrInvalid},
		{name: "corrupt cert DER", cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}), key: testutil.KeyPEM(t, tca.Key), wantErr: core.ErrInvalid},
		{name: "not a CA", cert: testutil.CertPEM(leafCert), key: testutil.KeyPEM(t, leafKey), wantErr: core.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			if tt.name != "no dir" {
				cfg.Dir = t.TempDir()
			}
			if tt.cert != nil {
				if err := os.WriteFile(filepath.Join(cfg.Dir, "ca.crt"), tt.cert, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tt.key != nil {
				if err := os.WriteFile(filepath.Join(cfg.Dir, "ca.key"), tt.key, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := LoadOrCreate(cfg, newFakeStore())
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestDefaults(t *testing.T) {
	cfg := withDefaults(Config{})
	if cfg.CommonName != "MDM Root CA" || cfg.Organization != "MDM" || cfg.KeyBits != 3072 ||
		cfg.DeviceValidity != 365*24*time.Hour || cfg.Clock == nil {
		t.Errorf("defaults = %+v", cfg)
	}
}

// ---------------------------------------------------------------------------
// IssueFromCSR

func TestIssueTemplates(t *testing.T) {
	ca, store, _ := newTestCA(t)
	rsaKey := testutil.SharedRSAKey(t)
	ecKey := testutil.ECKey(t)
	day := 24 * time.Hour

	tests := []struct {
		name         string
		opts         IssueOptions
		cn           string
		key          crypto.Signer
		wantCN       string
		wantKU       x509.KeyUsage
		wantEKU      []x509.ExtKeyUsage
		wantValidity time.Duration
	}{
		{
			name: "apple identity rsa", opts: IssueOptions{Template: core.CertTemplateAppleIdentity, EnrollmentTokenID: "tok-1"},
			cn: "UDID-1", key: rsaKey, wantCN: DeviceIdentityCommonName,
			wantKU: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, wantEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			wantValidity: 365 * day,
		},
		{
			name: "apple identity ec custom validity", opts: IssueOptions{Template: core.CertTemplateAppleIdentity, Validity: 30 * day},
			cn: "UDID-2", key: ecKey, wantCN: DeviceIdentityCommonName,
			wantKU: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, wantEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			wantValidity: 30 * day,
		},
		{
			name: "windows device CN override", opts: IssueOptions{Template: core.CertTemplateWindowsDevice, CommonName: "DEVICE-GUID", EnrollmentTokenID: "tok-2"},
			cn: "ignored", key: rsaKey, wantCN: "DEVICE-GUID",
			wantKU: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, wantEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			wantValidity: 365 * day,
		},
		{
			name: "tls server capped", opts: IssueOptions{Template: core.CertTemplateTLSServer, Validity: 5000 * day},
			cn: "mdm.example.com", key: ecKey, wantCN: "mdm.example.com",
			wantKU: x509.KeyUsageDigitalSignature, wantEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			wantValidity: 825 * day,
		},
		{
			name: "profile signing", opts: IssueOptions{Template: core.CertTemplateProfileSigning},
			cn: "Profile Signer", key: rsaKey, wantCN: "Profile Signer",
			wantKU: x509.KeyUsageDigitalSignature, wantEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection},
			wantValidity: 2 * 365 * day,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustIssue(t, ca, tt.opts, tt.cn, tt.key)
			if c.Subject.CommonName != tt.wantCN {
				t.Errorf("CN = %q, want %q", c.Subject.CommonName, tt.wantCN)
			}
			if c.KeyUsage != tt.wantKU {
				t.Errorf("KeyUsage = %v, want %v", c.KeyUsage, tt.wantKU)
			}
			if fmt.Sprint(c.ExtKeyUsage) != fmt.Sprint(tt.wantEKU) {
				t.Errorf("EKU = %v, want %v", c.ExtKeyUsage, tt.wantEKU)
			}
			if !c.NotBefore.Equal(testNow.Add(-5 * time.Minute)) {
				t.Errorf("NotBefore = %v", c.NotBefore)
			}
			if !c.NotAfter.Equal(testNow.Add(tt.wantValidity)) {
				t.Errorf("NotAfter = %v, want %v", c.NotAfter, testNow.Add(tt.wantValidity))
			}
			if !c.BasicConstraintsValid || c.IsCA {
				t.Error("want BasicConstraints CA=false")
			}
			if c.SignatureAlgorithm != x509.SHA256WithRSA {
				t.Errorf("sig alg = %v", c.SignatureAlgorithm)
			}
			if string(c.AuthorityKeyId) != string(ca.Certificate().SubjectKeyId) {
				t.Error("AuthorityKeyId != CA SubjectKeyId")
			}
			if len(c.SubjectKeyId) == 0 {
				t.Error("missing SubjectKeyId")
			}
			if c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > 128 {
				t.Errorf("serial = %v", c.SerialNumber)
			}
			if err := c.CheckSignatureFrom(ca.Certificate()); err != nil {
				t.Errorf("signature: %v", err)
			}
			row := store.get(t, core.SerialString(c.SerialNumber))
			if row.Fingerprint != core.CertFingerprint(c.Raw) || row.Template != tt.opts.Template ||
				row.EnrollmentTokenID != tt.opts.EnrollmentTokenID || row.Subject != c.Subject.String() ||
				!row.NotBefore.Equal(c.NotBefore) || !row.NotAfter.Equal(c.NotAfter) ||
				string(row.DER) != string(c.Raw) || !row.CreatedAt.Equal(testNow) || row.RevokedAt != nil {
				t.Errorf("recorded row = %+v", row)
			}
		})
	}
}

func TestIssueTLSServerTemplateSANs(t *testing.T) {
	ca, _, _ := newTestCA(t)
	_, csr := testutil.CSR(t, "10.0.0.5", testutil.ECKey(t), "")
	c, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateTLSServer})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.IPAddresses) != 1 || !c.IPAddresses[0].Equal(net.ParseIP("10.0.0.5")) {
		t.Errorf("IPs = %v", c.IPAddresses)
	}
}

// Device identity certificates get a server-chosen subject; CSR subject,
// SANs and requested extensions are ignored.
func TestIssueDeviceIgnoresCSRSubjectSANsAndExtensions(t *testing.T) {
	ca, _, _ := newTestCA(t)
	key := testutil.ECKey(t)
	extraOID := asn1.ObjectIdentifier{1, 2, 3, 4, 5}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "admin", Organization: []string{"Evil Corp"}},
		DNSNames:        []string{"mdm.example.com"},
		EmailAddresses:  []string{"u@example.com"},
		ExtraExtensions: []pkix.Extension{{Id: extraOID, Value: []byte{0x05, 0x00}}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(der)
	check := func(c *x509.Certificate, wantCN string) {
		t.Helper()
		if c.Subject.String() != "CN="+wantCN {
			t.Errorf("subject = %q, want CN=%s", c.Subject.String(), wantCN)
		}
		if len(c.DNSNames)+len(c.EmailAddresses)+len(c.IPAddresses)+len(c.URIs) != 0 {
			t.Errorf("SANs copied: %v %v %v %v", c.DNSNames, c.EmailAddresses, c.IPAddresses, c.URIs)
		}
		for _, e := range c.Extensions {
			if e.Id.Equal(extraOID) {
				t.Error("requested extension copied")
			}
		}
	}
	c, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAppleIdentity})
	if err != nil {
		t.Fatal(err)
	}
	check(c, DeviceIdentityCommonName)
	c, err = ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAppleIdentity, CommonName: "UDID-9"})
	if err != nil {
		t.Fatal(err)
	}
	check(c, "UDID-9")
	c, err = ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateWindowsDevice, CommonName: "DEVICE-GUID"})
	if err != nil {
		t.Fatal(err)
	}
	check(c, "DEVICE-GUID")
	// The Windows template needs the DeviceID (SSLCLIENTCERTSEARCHCRITERIA
	// searches for CN=<DeviceID>); it never falls back to the CSR subject.
	if _, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateWindowsDevice}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("windows without CommonName: %v, want ErrInvalid", err)
	}
}

func TestIssueValidityCappedAtCA(t *testing.T) {
	ca, _, _ := newTestCA(t)
	c := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateAppleIdentity, Validity: 50 * 365 * 24 * time.Hour}, "x", testutil.SharedRSAKey(t))
	if !c.NotAfter.Equal(ca.Certificate().NotAfter) {
		t.Errorf("NotAfter %v not capped at CA %v", c.NotAfter, ca.Certificate().NotAfter)
	}
}

func TestIssueRejects(t *testing.T) {
	ca, store, _ := newTestCA(t)
	rsaKey := testutil.SharedRSAKey(t)
	_, goodCSR := testutil.CSR(t, "good", rsaKey, "")

	// Tampered CSR: change subject after signing.
	_, tampered := testutil.CSR(t, "good", rsaKey, "")
	badDER := append([]byte(nil), tampered.Raw...)
	idx := indexOf(badDER, []byte("good"))
	if idx < 0 {
		t.Fatal("CN not found in CSR")
	}
	copy(badDER[idx:], "evil")
	badSig, err := x509.ParseCertificateRequest(badDER)
	if err != nil {
		t.Fatal(err)
	}

	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	_, smallCSR := testutil.CSR(t, "small", small, "")
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p224DER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "p224"}}, p224)
	if err != nil {
		t.Fatal(err)
	}
	p224CSR, _ := x509.ParseCertificateRequest(p224DER)
	emptyDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	emptyCSR, _ := x509.ParseCertificateRequest(emptyDER)

	tests := []struct {
		name string
		csr  *x509.CertificateRequest
		opts IssueOptions
	}{
		{"nil csr", nil, IssueOptions{Template: core.CertTemplateAppleIdentity}},
		{"bad signature", badSig, IssueOptions{Template: core.CertTemplateAppleIdentity}},
		{"no template", goodCSR, IssueOptions{}},
		{"unknown template", goodCSR, IssueOptions{Template: "bogus"}},
		{"rsa 1024", smallCSR, IssueOptions{Template: core.CertTemplateAppleIdentity}},
		{"p224", p224CSR, IssueOptions{Template: core.CertTemplateAppleIdentity}},
		{"empty subject", emptyCSR, IssueOptions{Template: core.CertTemplateProfileSigning}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := store.creates
			_, err := ca.IssueFromCSR(context.Background(), tt.csr, tt.opts)
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if store.creates != before {
				t.Error("store written for rejected CSR")
			}
		})
	}
}

func indexOf(b, sub []byte) int {
	for i := 0; i+len(sub) <= len(b); i++ {
		if string(b[i:i+len(sub)]) == string(sub) {
			return i
		}
	}
	return -1
}

func TestIssueSerialConflictRetry(t *testing.T) {
	ca, store, _ := newTestCA(t)
	store.conflicts = 2
	c := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateAppleIdentity}, "x", testutil.SharedRSAKey(t))
	if store.creates != 3 {
		t.Errorf("creates = %d, want 3", store.creates)
	}
	store.get(t, core.SerialString(c.SerialNumber))

	store.conflicts = 100
	_, csr := testutil.CSR(t, "y", testutil.SharedRSAKey(t), "")
	if _, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAppleIdentity}); !errors.Is(err, core.ErrConflict) {
		t.Errorf("err = %v, want ErrConflict after exhausting retries", err)
	}
}

func TestIssueStoreError(t *testing.T) {
	ca, store, _ := newTestCA(t)
	boom := errors.New("db down")
	store.createErr = boom
	_, csr := testutil.CSR(t, "y", testutil.SharedRSAKey(t), "")
	if _, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAppleIdentity}); !errors.Is(err, boom) {
		t.Errorf("err = %v, want store error", err)
	}
	if store.creates != 1 {
		t.Errorf("creates = %d, want no retry on non-conflict", store.creates)
	}
}

func TestIssueNoStore(t *testing.T) {
	ca, _, _ := newTestCA(t)
	ca2 := New(ca.Certificate(), ca.PrivateKey(), nil, Config{})
	_, csr := testutil.CSR(t, "y", testutil.SharedRSAKey(t), "")
	if _, err := ca2.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAppleIdentity}); err == nil {
		t.Error("issuing without a store must fail")
	}
}

func TestIssueCanceledContext(t *testing.T) {
	ca, _, _ := newTestCA(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, csr := testutil.CSR(t, "y", testutil.SharedRSAKey(t), "")
	if _, err := ca.IssueFromCSR(ctx, csr, IssueOptions{Template: core.CertTemplateAppleIdentity}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestSerialsUniqueConcurrent(t *testing.T) {
	ca, store, _ := newTestCA(t)
	key := testutil.SharedRSAKey(t)
	_, csr := testutil.CSR(t, "c", key, "")
	const n = 40
	var wg sync.WaitGroup
	serials := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ca.IssueFromCSR(context.Background(), csr, IssueOptions{Template: core.CertTemplateAppleIdentity})
			if err != nil {
				t.Error(err)
				return
			}
			serials <- core.SerialString(c.SerialNumber)
		}()
	}
	wg.Wait()
	close(serials)
	seen := map[string]bool{}
	for s := range serials {
		if seen[s] {
			t.Errorf("duplicate serial %s", s)
		}
		seen[s] = true
	}
	if len(store.bySerial) != n {
		t.Errorf("recorded %d, want %d", len(store.bySerial), n)
	}
}

func TestRandomSerial(t *testing.T) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	for i := 0; i < 200; i++ {
		s, err := randomSerial()
		if err != nil {
			t.Fatal(err)
		}
		if s.Sign() <= 0 || s.Cmp(limit) >= 0 {
			t.Fatalf("serial out of range: %v", s)
		}
	}
}

// ---------------------------------------------------------------------------
// IssueTLSServer

func TestIssueTLSServer(t *testing.T) {
	ca, store, _ := newTestCA(t)
	tc, err := ca.IssueTLSServer(context.Background(), []string{"mdm.example.com", "127.0.0.1", "[::1]", " "})
	if err != nil {
		t.Fatal(err)
	}
	if len(tc.Certificate) != 2 || string(tc.Certificate[1]) != string(ca.Certificate().Raw) {
		t.Fatal("chain must be [leaf, CA]")
	}
	leaf := tc.Leaf
	if leaf == nil {
		t.Fatal("Leaf nil")
	}
	if leaf.Subject.CommonName != "mdm.example.com" || fmt.Sprint(leaf.DNSNames) != "[mdm.example.com]" || len(leaf.IPAddresses) != 2 {
		t.Errorf("names: CN=%s DNS=%v IP=%v", leaf.Subject.CommonName, leaf.DNSNames, leaf.IPAddresses)
	}
	if !hasEKU(leaf, x509.ExtKeyUsageServerAuth) || hasEKU(leaf, x509.ExtKeyUsageClientAuth) {
		t.Errorf("EKU = %v", leaf.ExtKeyUsage)
	}
	if _, ok := tc.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Errorf("key type %T", tc.PrivateKey)
	}
	if got := leaf.NotAfter.Sub(testNow); got != MaxTLSServerValidity {
		t.Errorf("validity %v", got)
	}
	row := store.get(t, core.SerialString(leaf.SerialNumber))
	if row.Template != core.CertTemplateTLSServer {
		t.Errorf("template %q", row.Template)
	}
	// Usable for an actual handshake verification.
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate())
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "mdm.example.com", Roots: pool, CurrentTime: testNow}); err != nil {
		t.Errorf("x509 verify: %v", err)
	}
	if _, err := tls.X509KeyPair(pemChain(tc), testutil.KeyPEM(t, tc.PrivateKey)); err != nil {
		t.Errorf("key pair mismatch: %v", err)
	}

	if _, err := ca.IssueTLSServer(context.Background(), nil); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("no hosts: %v", err)
	}
}

func pemChain(tc tls.Certificate) []byte {
	var out []byte
	for _, d := range tc.Certificate {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	return out
}

// ---------------------------------------------------------------------------
// Verify

func TestVerify(t *testing.T) {
	ca, store, clock := newTestCA(t)
	key := testutil.SharedRSAKey(t)
	good := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateAppleIdentity}, "good", key)
	win := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateWindowsDevice, CommonName: "W"}, "w", key)
	revoked := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateAppleIdentity}, "revoked", key)
	store.revoke(core.SerialString(revoked.SerialNumber), testNow)
	noClientAuth := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateProfileSigning}, "signer", key)
	tlsCert, err := ca.IssueTLSServer(context.Background(), []string{"h"})
	if err != nil {
		t.Fatal(err)
	}

	// Signed by the CA key but never recorded.
	unrecorded := signWithCA(t, ca, &x509.Certificate{
		SerialNumber: big.NewInt(424242), Subject: pkix.Name{CommonName: "ghost"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &key.PublicKey)
	// Same serial as a recorded cert but different content (fingerprint mismatch).
	twin := signWithCA(t, ca, &x509.Certificate{
		SerialNumber: good.SerialNumber, Subject: pkix.Name{CommonName: "twin"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &key.PublicKey)

	foreign := testutil.NewCA(t)
	foreignCert := foreign.IssueClient(t, "foreign", &key.PublicKey)
	selfSigned := testutil.SelfSigned(t, "self", key)

	tests := []struct {
		name    string
		cert    *x509.Certificate
		at      time.Time
		wantErr bool
	}{
		{"own apple cert", good, testNow, false},
		{"own windows cert", win, testNow, false},
		{"own cert near expiry", good, good.NotAfter.Add(-time.Second), false},
		{"nil", nil, testNow, true},
		{"foreign CA", foreignCert, testNow, true},
		{"self signed", selfSigned, testNow, true},
		{"CA itself", ca.Certificate(), testNow, true},
		{"expired", good, good.NotAfter.Add(time.Second), true},
		{"not yet valid", good, good.NotBefore.Add(-time.Second), true},
		{"missing clientAuth", noClientAuth, testNow, true},
		{"server cert", tlsCert.Leaf, testNow, true},
		{"unknown serial", unrecorded, testNow, true},
		{"fingerprint mismatch", twin, testNow, true},
		{"revoked", revoked, testNow, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock.Set(tt.at)
			err := ca.Verify(context.Background(), tt.cert)
			if tt.wantErr {
				if !errors.Is(err, core.ErrUnauthorized) {
					t.Fatalf("err = %v, want ErrUnauthorized", err)
				}
				if errors.Is(err, core.ErrNotFound) {
					t.Errorf("err must not wrap ErrNotFound: %v", err)
				}
			} else if err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestVerifyStoreFailures(t *testing.T) {
	ca, store, _ := newTestCA(t)
	good := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateAppleIdentity}, "good", testutil.SharedRSAKey(t))
	store.getErr = errors.New("db down")
	if err := ca.Verify(context.Background(), good); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("store error: %v", err)
	}
	noStore := New(ca.Certificate(), ca.PrivateKey(), nil, Config{Clock: core.NewFixedClock(testNow)})
	if err := noStore.Verify(context.Background(), good); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("nil store: %v", err)
	}
}

func signWithCA(t *testing.T, ca *LocalCA, tmpl *x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Certificate(), pub, ca.PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSubjectKeyIDMatchesTestutil(t *testing.T) {
	// Our SKI method must match the one crypto/x509 & testutil use so AKI/SKI chains line up.
	tca := testutil.NewCA(t)
	ski, err := subjectKeyID(&tca.Key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(ski) != string(tca.Cert.SubjectKeyId) {
		t.Error("SKI mismatch")
	}
}

// An existing ca.key with group/other permissions is loaded with a warning;
// a world-readable one is refused.
func TestLoadOrCreateKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := t.TempDir()
	if _, err := LoadOrCreate(Config{Dir: dir, KeyBits: 2048}, newFakeStore()); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, KeyFileName)
	var logs bytes.Buffer
	cfg := Config{Dir: dir, Log: slog.New(slog.NewTextHandler(&logs, nil))}

	if _, err := LoadOrCreate(cfg, newFakeStore()); err != nil || logs.Len() != 0 {
		t.Fatalf("0600: err %v logs %q", err, logs.String())
	}
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(cfg, newFakeStore()); err != nil {
		t.Fatalf("0640: %v", err)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), KeyFileName) {
		t.Errorf("0640: no warning logged: %q", logs.String())
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(cfg, newFakeStore()); err == nil || !strings.Contains(err.Error(), "world-readable") {
		t.Fatalf("0644: err = %v, want world-readable refusal", err)
	}
}

type revokingStore struct{ *fakeStore }

func (s revokingStore) RevokeCertificate(_ context.Context, serial string, at time.Time) error {
	s.revoke(serial, at)
	return nil
}

func TestRevokeAndVerifyTemplate(t *testing.T) {
	ca, store, _ := newTestCA(t)
	key := testutil.SharedRSAKey(t)
	apple := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateAppleIdentity}, "a", key)
	win := mustIssue(t, ca, IssueOptions{Template: core.CertTemplateWindowsDevice, CommonName: "W"}, "w", key)
	ctx := context.Background()
	if err := ca.VerifyTemplate(ctx, apple, core.CertTemplateAppleIdentity); err != nil {
		t.Errorf("apple: %v", err)
	}
	if err := ca.VerifyTemplate(ctx, win, core.CertTemplateAppleIdentity); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("windows cert as apple identity: %v", err)
	}
	// fakeStore has no RevokeCertificate.
	if err := ca.Revoke(ctx, apple); err == nil {
		t.Error("Revoke without a revoking store succeeded")
	}
	rca := New(ca.Certificate(), ca.PrivateKey(), revokingStore{store}, ca.cfg)
	if err := rca.Revoke(ctx, apple); err != nil {
		t.Fatal(err)
	}
	if err := rca.Verify(ctx, apple); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("revoked cert verified: %v", err)
	}
}
