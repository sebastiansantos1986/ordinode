package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

type signerFixture struct {
	name string
	cert *x509.Certificate
	key  crypto.Signer
}

func signers(t *testing.T) (*testutil.CA, []signerFixture) {
	t.Helper()
	ca := testutil.NewCA(t)
	rc, rk := ca.IssueClientRSA(t, "rsa device")
	ec, ek := ca.IssueClientEC(t, "ec device")
	ss := testutil.SelfSigned(t, "scep transient", testutil.SharedRSAKey(t))
	return ca, []signerFixture{
		{"rsa", rc, rk},
		{"ecdsa", ec, ek},
		{"self-signed-rsa", ss, testutil.SharedRSAKey(t)},
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	ca, fx := signers(t)
	contents := map[string][]byte{
		"empty": {},
		"small": []byte("hello"),
		"plist": []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>MessageType</key><string>Authenticate</string></dict></plist>`),
		"large": bytes.Repeat([]byte{0xAB}, 70000),
	}
	for _, f := range fx {
		for cname, content := range contents {
			for _, detached := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/detached=%v", f.name, cname, detached), func(t *testing.T) {
					der, err := Sign(content, f.cert, f.key, &SignOptions{Detached: detached, ExtraCertificates: []*x509.Certificate{ca.Cert}})
					if err != nil {
						t.Fatal(err)
					}
					var sd *SignedData
					if detached {
						sd, err = VerifyDetached(der, content)
						if err != nil {
							t.Fatal(err)
						}
						if sd.Content != nil {
							t.Errorf("detached content = %d bytes, want nil", len(sd.Content))
						}
						if _, err := Verify(der); !errors.Is(err, ErrVerification) {
							t.Errorf("Verify(detached) err = %v, want ErrVerification", err)
						}
					} else {
						sd, err = Verify(der)
						if err != nil {
							t.Fatal(err)
						}
						if !bytes.Equal(sd.Content, content) {
							t.Errorf("content mismatch")
						}
						// VerifyDetached of attached data with matching content works.
						if _, err := VerifyDetached(der, content); err != nil {
							t.Errorf("VerifyDetached(attached, same content): %v", err)
						}
						if _, err := VerifyDetached(der, append([]byte("x"), content...)); !errors.Is(err, ErrVerification) {
							t.Errorf("VerifyDetached(attached, other content) err = %v", err)
						}
					}
					if !sd.ContentType.Equal(OIDData) {
						t.Errorf("content type %v", sd.ContentType)
					}
					if !sd.Signer().Equal(f.cert) {
						t.Errorf("signer mismatch")
					}
					if len(sd.Certificates) != 2 || !sd.Certificates[0].Equal(f.cert) || !sd.Certificates[1].Equal(ca.Cert) {
						t.Errorf("certificates = %d", len(sd.Certificates))
					}
					if sd.Signers[0].DigestAlgorithm != crypto.SHA256 {
						t.Errorf("digest = %v", sd.Signers[0].DigestAlgorithm)
					}
					for _, oid := range []asn1.ObjectIdentifier{OIDAttributeContentType, OIDAttributeMessageDigest, OIDAttributeSigningTime} {
						if _, ok := sd.Attribute(oid); !ok {
							t.Errorf("missing attribute %v", oid)
						}
					}
					st, _ := sd.Attribute(OIDAttributeSigningTime)
					var tm time.Time
					if _, err := asn1.Unmarshal(st.FullBytes, &tm); err != nil || time.Since(tm) > time.Minute {
						t.Errorf("signingTime %v %v", tm, err)
					}
				})
			}
		}
	}
}

func TestSignDetachedHelper(t *testing.T) {
	ca, fx := signers(t)
	body := []byte("<plist/>")
	der, err := SignDetached(body, fx[0].cert, fx[0].key, []*x509.Certificate{ca.Cert, fx[0].cert})
	if err != nil {
		t.Fatal(err)
	}
	// Mdm-Signature travels base64 encoded.
	hdr := base64.StdEncoding.EncodeToString(der)
	raw, _ := base64.StdEncoding.DecodeString(hdr)
	sd, err := VerifyDetached(raw, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(sd.Certificates) != 2 {
		t.Errorf("signer duplicated: %d certs", len(sd.Certificates))
	}
	if _, err := VerifyDetached(raw, []byte("<plist />")); !errors.Is(err, ErrVerification) {
		t.Errorf("wrong body: %v", err)
	}
}

func TestTamperDetection(t *testing.T) {
	_, fx := signers(t)
	content := []byte("the quick brown fox jumps over the lazy dog")
	for _, f := range fx[:2] {
		der, err := Sign(content, f.cert, f.key, nil)
		if err != nil {
			t.Fatal(err)
		}
		p, err := parseSignedData(der)
		if err != nil {
			t.Fatal(err)
		}
		sigBytes := p.signers[0].info.Signature
		mdIdx := bytes.Index(der, sha256Sum(content))
		cases := map[string]func([]byte){
			"content":   func(b []byte) { b[bytes.Index(b, content)+4] ^= 1 },
			"signature": func(b []byte) { b[bytes.Index(b, sigBytes)+10] ^= 1 },
			"digest":    func(b []byte) { b[mdIdx] ^= 1 },
		}
		for name, mutate := range cases {
			t.Run(f.name+"/"+name, func(t *testing.T) {
				b := append([]byte(nil), der...)
				mutate(b)
				_, err := Verify(b)
				if !errors.Is(err, ErrVerification) {
					t.Fatalf("err = %v, want ErrVerification", err)
				}
			})
		}
	}
}

func TestSignerNotIncluded(t *testing.T) {
	ca, fx := signers(t)
	der, err := Sign([]byte("x"), fx[0].cert, fx[0].key, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Rebuild SignedData with only the CA certificate.
	inner, err := unwrapContentInfo(der, OIDSignedData)
	if err != nil {
		t.Fatal(err)
	}
	var s signedDataASN1
	if _, err := asn1.Unmarshal(inner, &s); err != nil {
		t.Fatal(err)
	}
	sd := tlv(0x30, tlv(0x02, []byte{1}), s.DigestAlgorithms.FullBytes,
		tlv(0x30, rawOID(OIDData).FullBytes, tlv(0xA0, tlv(0x04, []byte("x")))),
		certificatesField([]*x509.Certificate{ca.Cert}), s.SignerInfos.FullBytes)
	out := tlv(0x30, rawOID(OIDSignedData).FullBytes, tlv(0xA0, sd))
	parsed, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Signer() != nil || len(parsed.Signers) != 1 {
		t.Fatalf("signer should be unresolved")
	}
	if _, err := Verify(out); !errors.Is(err, ErrNoSigner) {
		t.Fatalf("err = %v, want ErrNoSigner", err)
	}
}

func TestSignErrors(t *testing.T) {
	_, fx := signers(t)
	if _, err := Sign([]byte("x"), fx[0].cert, fx[1].key, nil); err == nil {
		t.Error("mismatched key accepted")
	}
	if _, err := Sign([]byte("x"), nil, fx[0].key, nil); err == nil {
		t.Error("nil cert accepted")
	}
	if _, err := Sign([]byte("x"), fx[0].cert, nil, nil); err == nil {
		t.Error("nil key accepted")
	}
	dup := Attribute{Type: OIDAttributeMessageDigest, Value: asn1.RawValue{FullBytes: tlv(0x04, []byte{1})}}
	if _, err := Sign([]byte("x"), fx[0].cert, fx[0].key, &SignOptions{ExtraSignedAttributes: []Attribute{dup}}); err == nil {
		t.Error("duplicate messageDigest accepted")
	}
	if _, err := Sign([]byte("x"), fx[0].cert, fx[0].key, &SignOptions{ExtraSignedAttributes: []Attribute{{}}}); err == nil {
		t.Error("attribute without type accepted")
	}
}

var (
	oidSCEPMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidSCEPPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidSCEPFailInfo       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSCEPSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidSCEPRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	oidSCEPTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
)

func TestExtraSignedAttributes(t *testing.T) {
	_, fx := signers(t)
	strs := map[string]asn1.ObjectIdentifier{"3": oidSCEPMessageType, "0": oidSCEPPKIStatus, "2": oidSCEPFailInfo, "ABCDEF0123456789": oidSCEPTransactionID}
	octs := map[string]asn1.ObjectIdentifier{"sender-nonce-16b": oidSCEPSenderNonce, "recip-nonce--16b": oidSCEPRecipientNonce}
	var extra []Attribute
	for v, oid := range strs {
		a, err := PrintableStringAttribute(oid, v)
		if err != nil {
			t.Fatal(err)
		}
		extra = append(extra, a)
	}
	for v, oid := range octs {
		extra = append(extra, OctetStringAttribute(oid, []byte(v)))
	}
	// A value given via Class/Tag/Bytes rather than FullBytes.
	oidCustom := asn1.ObjectIdentifier{1, 2, 3, 4}
	extra = append(extra, Attribute{Type: oidCustom, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte("ünïcode")}})

	for _, f := range fx {
		t.Run(f.name, func(t *testing.T) {
			der, err := Sign([]byte("envelope"), f.cert, f.key, &SignOptions{ExtraSignedAttributes: extra})
			if err != nil {
				t.Fatal(err)
			}
			sd, err := Verify(der)
			if err != nil {
				t.Fatal(err)
			}
			if n := len(sd.Signers[0].SignedAttributes); n != 3+len(extra) {
				t.Errorf("%d attributes", n)
			}
			for want, oid := range strs {
				v, ok := sd.Attribute(oid)
				if !ok {
					t.Fatalf("missing %v", oid)
				}
				if v.Tag != asn1.TagPrintableString {
					t.Errorf("%v tag %d", oid, v.Tag)
				}
				got, err := AttributeString(v)
				if err != nil || got != want {
					t.Errorf("%v = %q %v, want %q", oid, got, err, want)
				}
				var s string
				if _, err := asn1.Unmarshal(v.FullBytes, &s); err != nil || s != want {
					t.Errorf("FullBytes decode %q %v", s, err)
				}
			}
			for want, oid := range octs {
				v, ok := sd.Attribute(oid)
				if !ok {
					t.Fatalf("missing %v", oid)
				}
				got, err := AttributeOctets(v)
				if err != nil || string(got) != want {
					t.Errorf("%v = %q %v", oid, got, err)
				}
				if _, err := AttributeString(v); err == nil {
					t.Errorf("octets decoded as string")
				}
			}
			v, ok := sd.Attribute(oidCustom)
			if s, err := AttributeString(v); !ok || err != nil || s != "ünïcode" {
				t.Errorf("custom = %q %v", s, err)
			}
			if _, ok := sd.Attribute(asn1.ObjectIdentifier{9, 9}); ok {
				t.Error("unexpected attribute")
			}
		})
	}
	if _, err := PrintableStringAttribute(oidCustom, "not printablé"); err == nil {
		t.Error("non-printable accepted")
	}
}

func TestSignedAttributesAreDERSorted(t *testing.T) {
	_, fx := signers(t)
	a := OctetStringAttribute(asn1.ObjectIdentifier{1, 1}, []byte{1})
	der, err := Sign([]byte("x"), fx[0].cert, fx[0].key, &SignOptions{ExtraSignedAttributes: []Attribute{a}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := parseSignedData(der)
	if err != nil {
		t.Fatal(err)
	}
	var prev []byte
	b := p.signers[0].info.SignedAttrs.Bytes
	for len(b) > 0 {
		var rv asn1.RawValue
		b, _ = asn1.Unmarshal(b, &rv)
		if prev != nil && bytes.Compare(prev, rv.FullBytes) > 0 {
			t.Fatal("signed attributes not sorted")
		}
		prev = rv.FullBytes
	}
}

func TestDegenerate(t *testing.T) {
	ca, fx := signers(t)
	certs := []*x509.Certificate{ca.Cert, fx[0].cert, fx[1].cert}
	for n := 1; n <= len(certs); n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			der, err := DegenerateCertificates(certs[:n])
			if err != nil {
				t.Fatal(err)
			}
			sd, err := Parse(der)
			if err != nil {
				t.Fatal(err)
			}
			if len(sd.Signers) != 0 || sd.Signer() != nil || sd.Content != nil {
				t.Errorf("degenerate has signers/content")
			}
			if len(sd.Certificates) != n {
				t.Fatalf("%d certs", len(sd.Certificates))
			}
			for i := range n {
				if !sd.Certificates[i].Equal(certs[i]) {
					t.Errorf("cert %d mismatch", i)
				}
			}
			if _, err := Verify(der); !errors.Is(err, ErrVerification) && !errors.Is(err, ErrNoSigner) {
				t.Errorf("Verify degenerate: %v", err)
			}
			if _, err := VerifyDetached(der, nil); !errors.Is(err, ErrNoSigner) {
				t.Errorf("VerifyDetached degenerate: %v, want ErrNoSigner", err)
			}
		})
	}
	if _, err := DegenerateCertificates(nil); err == nil {
		t.Error("empty list accepted")
	}
	if _, err := DegenerateCertificates([]*x509.Certificate{nil}); err == nil {
		t.Error("nil cert accepted")
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	ca := testutil.NewCA(t)
	rc, rk := ca.IssueClientRSA(t, "recipient")
	oc, ok := ca.IssueClientRSA(t, "other")
	contents := [][]byte{{}, []byte("a"), bytes.Repeat([]byte("0123456789abcdef"), 4), bytes.Repeat([]byte{7}, 100001)}
	algs := map[string]EncryptionAlgorithm{"default": 0, "aes128": AES128CBC, "aes192": AES192CBC, "aes256": AES256CBC, "des3": DESEDE3CBC}
	for name, alg := range algs {
		for _, oaep := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/oaep=%v", name, oaep), func(t *testing.T) {
				for _, c := range contents {
					der, err := encrypt(c, []*x509.Certificate{oc, rc}, alg, oaep)
					if err != nil {
						t.Fatal(err)
					}
					for _, r := range []struct {
						cert *x509.Certificate
						key  *rsa.PrivateKey
					}{{rc, rk}, {oc, ok}} {
						got, err := Decrypt(der, r.cert, r.key)
						if err != nil {
							t.Fatalf("decrypt %d bytes: %v", len(c), err)
						}
						if !bytes.Equal(got, c) {
							t.Fatalf("plaintext mismatch")
						}
					}
				}
			})
		}
	}
	der, err := Encrypt([]byte("secret"), []*x509.Certificate{rc}, AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(der, rawOID(oidAES256CBC).FullBytes) {
		t.Error("default cipher is not AES-256-CBC")
	}
	t.Run("wrong cert", func(t *testing.T) {
		if _, err := Decrypt(der, oc, ok); err == nil {
			t.Fatal("decrypted with non-recipient cert")
		}
	})
	t.Run("right cert wrong key", func(t *testing.T) {
		if _, err := Decrypt(der, rc, ok); err == nil {
			t.Fatal("decrypted with wrong key")
		}
	})
	t.Run("not enveloped", func(t *testing.T) {
		d, _ := DegenerateCertificates([]*x509.Certificate{rc})
		if _, err := Decrypt(d, rc, rk); err == nil {
			t.Fatal("decrypted SignedData")
		}
	})
	t.Run("ec key", func(t *testing.T) {
		ec, ek := ca.IssueClientEC(t, "ec")
		if _, err := Encrypt([]byte("x"), []*x509.Certificate{ec}, 0); err == nil {
			t.Error("encrypted to EC recipient")
		}
		if _, err := Decrypt(der, ec, ecDecrypter{ek}); err == nil {
			t.Error("decrypted with EC key")
		}
	})
	t.Run("bad args", func(t *testing.T) {
		if _, err := Encrypt([]byte("x"), nil, 0); err == nil {
			t.Error("no recipients accepted")
		}
		if _, err := Encrypt([]byte("x"), []*x509.Certificate{rc}, 99); err == nil {
			t.Error("unknown alg accepted")
		}
		if _, err := Decrypt(nil, rc, rk); err == nil {
			t.Error("empty input accepted")
		}
		if _, err := Decrypt(der[:len(der)-5], rc, rk); err == nil {
			t.Error("truncated input accepted")
		}
	})
}

type ecDecrypter struct{ k *ecdsa.PrivateKey }

func (e ecDecrypter) Public() crypto.PublicKey { return &e.k.PublicKey }
func (e ecDecrypter) Decrypt(_ io.Reader, _ []byte, _ crypto.DecrypterOpts) ([]byte, error) {
	return nil, errors.New("no")
}

// SCEP-like nesting: degenerate -> enveloped -> signed with SCEP attributes.
func TestSCEPStyleNesting(t *testing.T) {
	ca := testutil.NewCA(t)
	reqKey := testutil.SharedRSAKey(t)
	transient := testutil.SelfSigned(t, "device", reqKey)
	issued, _ := ca.IssueClientRSA(t, "device")

	deg, err := DegenerateCertificates([]*x509.Certificate{issued})
	if err != nil {
		t.Fatal(err)
	}
	env, err := Encrypt(deg, []*x509.Certificate{transient}, AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	mt, _ := PrintableStringAttribute(oidSCEPMessageType, "3")
	st, _ := PrintableStringAttribute(oidSCEPPKIStatus, "0")
	rep, err := Sign(env, ca.Cert, ca.Key, &SignOptions{ExtraSignedAttributes: []Attribute{mt, st, OctetStringAttribute(oidSCEPRecipientNonce, []byte("nonce"))}})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := Verify(rep)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := sd.Attribute(oidSCEPPKIStatus)
	if s, _ := AttributeString(v); s != "0" {
		t.Errorf("pkiStatus %q", s)
	}
	inner, err := Decrypt(sd.Content, transient, reqKey)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Parse(inner)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Certificates) != 1 || !d.Certificates[0].Equal(issued) {
		t.Fatal("issued cert not recovered")
	}
}

func TestConcurrentUse(t *testing.T) {
	_, fx := signers(t)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			f := fx[i%2]
			msg := []byte(strings.Repeat("m", i))
			der, err := Sign(msg, f.cert, f.key, &SignOptions{Detached: i%3 == 0})
			if err != nil {
				errs <- err
				return
			}
			if i%3 == 0 {
				_, err = VerifyDetached(der, msg)
			} else {
				_, err = Verify(der)
			}
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestParseGarbage(t *testing.T) {
	inputs := map[string][]byte{
		"nil":       nil,
		"junk":      []byte("not asn1 at all"),
		"oid only":  tlv(0x30, rawOID(OIDSignedData).FullBytes),
		"wrong oid": tlv(0x30, rawOID(OIDData).FullBytes, tlv(0xA0, tlv(0x04, []byte("x")))),
		"bad inner": tlv(0x30, rawOID(OIDSignedData).FullBytes, tlv(0xA0, tlv(0x30, tlv(0x02, []byte{1})))),
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(in); err == nil {
				t.Error("Parse accepted garbage")
			}
			if _, err := Verify(in); err == nil {
				t.Error("Verify accepted garbage")
			}
		})
	}
}

// Padding failures must be indistinguishable from any other content
// decryption failure (no CBC padding oracle): one error value.
func TestDecryptPaddingErrorsIndistinguishable(t *testing.T) {
	ca := testutil.NewCA(t)
	rc, rk := ca.IssueClientRSA(t, "recipient")
	pt := bytes.Repeat([]byte("A"), 32) // full padding block: 16 x 0x10
	der, err := Encrypt(pt, []*x509.Certificate{rc}, AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	// The ciphertext ends the encoding; flipping the last byte of the
	// second-to-last block flips the final plaintext (padding) byte.
	tamper := func(x byte) []byte {
		d := append([]byte(nil), der...)
		d[len(d)-17] ^= x
		return d
	}
	var msgs []string
	for _, x := range []byte{0x10 /* pad byte 0 */, 0xFF /* > block size */, 0x18 /* n=8, bytes mismatch */, 0x11 /* n=1 valid! */} {
		_, err := Decrypt(tamper(x), rc, rk)
		if x == 0x11 {
			// Padding 0x01 is valid; decryption succeeds with garbage.
			continue
		}
		if !errors.Is(err, ErrDecryption) {
			t.Fatalf("tamper %#x: err = %v, want ErrDecryption", x, err)
		}
		msgs = append(msgs, err.Error())
	}
	for _, m := range msgs[1:] {
		if m != msgs[0] {
			t.Errorf("distinguishable errors: %q vs %q", msgs[0], m)
		}
	}
	for _, b := range [][]byte{{}, {1, 2, 3, 0}, bytes.Repeat([]byte{17}, 16), append(bytes.Repeat([]byte{0}, 14), 2, 3)} {
		if _, err := pkcs7Unpad(b, 16); err != ErrDecryption {
			t.Errorf("pkcs7Unpad(%x) = %v, want ErrDecryption", b, err)
		}
	}
	if out, err := pkcs7Unpad(append([]byte("abc"), bytes.Repeat([]byte{13}, 13)...), 16); err != nil || string(out) != "abc" {
		t.Errorf("valid padding: %q %v", out, err)
	}
}
