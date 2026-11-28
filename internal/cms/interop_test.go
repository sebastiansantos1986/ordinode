package cms

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Fixtures in testdata/ were generated with OpenSSL 3.0 (commands in
// testdata/README); rsa.key/ec.key are throwaway test keys.

func loadPair(t *testing.T, name string) (*x509.Certificate, crypto.PrivateKey) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join("testdata", name+".crt"), filepath.Join("testdata", name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return c, pair.PrivateKey
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOpenSSLSignedFixtures(t *testing.T) {
	rsaCert, _ := loadPair(t, "rsa")
	ecCert, _ := loadPair(t, "ec")
	content := readFixture(t, "content.txt")
	cases := []struct {
		file     string
		detached bool
		signer   *x509.Certificate
		hash     crypto.Hash
		ber      bool
		noAttrs  bool
	}{
		{"ber_indef_sha256.p7m", false, rsaCert, crypto.SHA256, true, false},
		{"ec_ber.p7m", false, ecCert, crypto.SHA256, true, false},
		{"sha1_attached.p7m", false, rsaCert, crypto.SHA1, false, false},
		{"smime_sha1.p7m", false, rsaCert, crypto.SHA1, false, false},
		{"sha384_detached.p7s", true, rsaCert, crypto.SHA384, false, false},
		{"sha512_keyid.p7m", false, rsaCert, crypto.SHA512, false, false}, // SubjectKeyIdentifier sid
		{"noattr.p7m", false, rsaCert, crypto.SHA256, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			der := readFixture(t, tc.file)
			if tc.ber {
				norm, err := BERToDER(der)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(norm, der) {
					t.Fatal("fixture is expected to be BER (indefinite length)")
				}
			}
			var sd *SignedData
			var err error
			if tc.detached {
				sd, err = VerifyDetached(der, content)
			} else {
				sd, err = Verify(der)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !tc.detached && !bytes.Equal(sd.Content, content) {
				t.Errorf("content = %q", sd.Content)
			}
			if !sd.Signer().Equal(tc.signer) {
				t.Errorf("signer = %v", sd.Signer())
			}
			if sd.Signers[0].DigestAlgorithm != tc.hash {
				t.Errorf("digest = %v, want %v", sd.Signers[0].DigestAlgorithm, tc.hash)
			}
			if tc.noAttrs != (sd.Signers[0].SignedAttributes == nil) {
				t.Errorf("signed attributes = %d", len(sd.Signers[0].SignedAttributes))
			}
			// Tampered content must fail.
			bad := append([]byte(nil), content...)
			bad[0] ^= 0x20
			if tc.detached {
				_, err = VerifyDetached(der, bad)
			} else {
				b := append([]byte(nil), der...)
				i := bytes.Index(b, content[:10])
				if i < 0 {
					t.Fatal("content not found in fixture")
				}
				b[i] ^= 0x20
				_, err = Verify(b)
			}
			if !errors.Is(err, ErrVerification) {
				t.Errorf("tampered: err = %v, want ErrVerification", err)
			}
		})
	}
}

func TestOpenSSLDegenerateFixture(t *testing.T) {
	rsaCert, _ := loadPair(t, "rsa")
	ecCert, _ := loadPair(t, "ec")
	sd, err := Parse(readFixture(t, "degenerate.p7b"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sd.Signers) != 0 || len(sd.Certificates) != 2 {
		t.Fatalf("signers=%d certs=%d", len(sd.Signers), len(sd.Certificates))
	}
	if !sd.Certificates[0].Equal(rsaCert) || !sd.Certificates[1].Equal(ecCert) {
		t.Error("certificate order/content mismatch")
	}
}

func TestOpenSSLEnvelopedFixtures(t *testing.T) {
	cert, key := loadPair(t, "rsa")
	content := readFixture(t, "content.txt")
	for _, f := range []string{"env_aes128.p7m", "env_aes192.p7m", "env_aes256.p7m", "env_des3.p7m", "env_oaep.p7m", "env_keyid.p7m"} {
		t.Run(f, func(t *testing.T) {
			got, err := Decrypt(readFixture(t, f), cert, key.(*rsa.PrivateKey))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, content) {
				t.Fatalf("plaintext = %q", got)
			}
		})
	}
	other, _ := loadPair(t, "ec")
	if _, err := Decrypt(readFixture(t, "env_aes256.p7m"), other, key.(*rsa.PrivateKey)); err == nil {
		t.Error("decrypted with a certificate that is not a recipient")
	}
}
