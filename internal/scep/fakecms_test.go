package scep

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// clientCodec is what the test-side SCEP client needs on top of the
// server's codec.
type clientCodec interface {
	cmsCodec
	VerifyDetached(der, content []byte) (*cms.SignedData, error)
	// tamper corrupts a signed message so that Parse still works but Verify fails.
	tamper(t *testing.T, der []byte) []byte
	name() string
}

// realCMS is the production codec plus test helpers.
type realCMS struct{ stdCMS }

func (realCMS) name() string { return "cms" }
func (realCMS) VerifyDetached(der, content []byte) (*cms.SignedData, error) {
	return cms.VerifyDetached(der, content)
}

// tamper flips the last byte: the end of a DER SignedData is the last
// SignerInfo's signature value.
func (realCMS) tamper(t *testing.T, der []byte) []byte {
	out := append([]byte(nil), der...)
	out[len(out)-1] ^= 0xff
	return out
}

// fakeCMS is a transparent JSON stand-in for CMS. It performs no
// cryptography but preserves the structure the server relies on (signer
// certificate, signed attributes, recipients).
type fakeCMS struct{}

const fakeMagic = "FAKECMS:"

type fakeAttr struct {
	OID   string
	Value []byte // complete DER TLV
}

type fakeSigned struct {
	Kind       string // "signed" | "degenerate"
	Content    []byte
	HasContent bool
	Signer     []byte
	Certs      [][]byte
	Attrs      []fakeAttr
	Bad        bool
}

type fakeEnveloped struct {
	Kind       string // "enveloped"
	Recipients [][]byte
	Alg        int
	Content    []byte
}

func fakeEncode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return append([]byte(fakeMagic), b...)
}

func fakeDecode(der []byte, v any) error {
	if !bytes.HasPrefix(der, []byte(fakeMagic)) {
		return errors.New("fakecms: not a fake message")
	}
	return json.Unmarshal(der[len(fakeMagic):], v)
}

func (fakeCMS) name() string { return "fake" }

func (fakeCMS) Sign(content []byte, signer *x509.Certificate, key crypto.Signer, opts *cms.SignOptions) ([]byte, error) {
	if signer == nil || key == nil {
		return nil, errors.New("fakecms: no signer")
	}
	m := fakeSigned{Kind: "signed", Signer: signer.Raw, Certs: [][]byte{signer.Raw}}
	if opts == nil || !opts.Detached {
		m.Content = content
		m.HasContent = true
	}
	if opts != nil {
		for _, c := range opts.ExtraCertificates {
			m.Certs = append(m.Certs, c.Raw)
		}
		for _, a := range opts.ExtraSignedAttributes {
			full := a.Value.FullBytes
			if len(full) == 0 {
				var err error
				if full, err = asn1.Marshal(a.Value); err != nil {
					return nil, err
				}
			}
			m.Attrs = append(m.Attrs, fakeAttr{OID: a.Type.String(), Value: full})
		}
	}
	return fakeEncode(m), nil
}

func (fakeCMS) DegenerateCertificates(certs []*x509.Certificate) ([]byte, error) {
	m := fakeSigned{Kind: "degenerate"}
	for _, c := range certs {
		m.Certs = append(m.Certs, c.Raw)
	}
	return fakeEncode(m), nil
}

func (f fakeCMS) Parse(der []byte) (*cms.SignedData, error) {
	var m fakeSigned
	if err := fakeDecode(der, &m); err != nil {
		return nil, err
	}
	if m.Kind != "signed" && m.Kind != "degenerate" {
		return nil, fmt.Errorf("fakecms: kind %q is not SignedData", m.Kind)
	}
	sd := &cms.SignedData{ContentType: cms.OIDData}
	if m.HasContent {
		sd.Content = m.Content
		if sd.Content == nil {
			sd.Content = []byte{}
		}
	}
	for _, raw := range m.Certs {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, err
		}
		sd.Certificates = append(sd.Certificates, c)
	}
	if m.Kind == "signed" {
		si := cms.SignerInfo{DigestAlgorithm: crypto.SHA256}
		if c, err := x509.ParseCertificate(m.Signer); err == nil {
			si.Certificate = c
		}
		for _, a := range m.Attrs {
			oid, err := parseOID(a.OID)
			if err != nil {
				return nil, err
			}
			var rv asn1.RawValue
			if _, err := asn1.Unmarshal(a.Value, &rv); err != nil {
				return nil, err
			}
			si.SignedAttributes = append(si.SignedAttributes, cms.Attribute{Type: oid, Value: rv})
		}
		sd.Signers = []cms.SignerInfo{si}
	}
	return sd, nil
}

func (f fakeCMS) Verify(der []byte) (*cms.SignedData, error) {
	var m fakeSigned
	if err := fakeDecode(der, &m); err != nil {
		return nil, err
	}
	sd, err := f.Parse(der)
	if err != nil {
		return nil, err
	}
	if m.Bad {
		return nil, cms.ErrVerification
	}
	if len(sd.Signers) == 0 || sd.Signer() == nil {
		return nil, cms.ErrNoSigner
	}
	return sd, nil
}

func (f fakeCMS) VerifyDetached(der, content []byte) (*cms.SignedData, error) {
	sd, err := f.Verify(der)
	if err != nil {
		return nil, err
	}
	if sd.Content != nil && !bytes.Equal(sd.Content, content) {
		return nil, cms.ErrVerification
	}
	return sd, nil
}

func (fakeCMS) tamper(t *testing.T, der []byte) []byte {
	t.Helper()
	var m fakeSigned
	if err := fakeDecode(der, &m); err != nil {
		t.Fatal(err)
	}
	m.Bad = true
	return fakeEncode(m)
}

func (fakeCMS) Encrypt(content []byte, recipients []*x509.Certificate, alg cms.EncryptionAlgorithm) ([]byte, error) {
	m := fakeEnveloped{Kind: "enveloped", Alg: int(alg), Content: content}
	for _, r := range recipients {
		m.Recipients = append(m.Recipients, r.Raw)
	}
	return fakeEncode(m), nil
}

func (fakeCMS) Decrypt(der []byte, cert *x509.Certificate, key crypto.Decrypter) ([]byte, error) {
	var m fakeEnveloped
	if err := fakeDecode(der, &m); err != nil {
		return nil, err
	}
	if m.Kind != "enveloped" {
		return nil, errors.New("fakecms: not EnvelopedData")
	}
	for _, r := range m.Recipients {
		if bytes.Equal(r, cert.Raw) {
			return m.Content, nil
		}
	}
	return nil, errors.New("fakecms: no matching recipient")
}

func parseOID(s string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	n := 0
	have := false
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if !have {
				return nil, fmt.Errorf("bad OID %q", s)
			}
			oid = append(oid, n)
			n, have = 0, false
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return nil, fmt.Errorf("bad OID %q", s)
		}
		n = n*10 + int(s[i]-'0')
		have = true
	}
	return oid, nil
}

// codecs returns the codecs to run protocol tests with: always the fake;
// the real cms package once it is implemented (otherwise that subtest skips).
func codecs() []clientCodec { return []clientCodec{fakeCMS{}, realCMS{}} }

// requireImplemented skips the current (sub)test while internal/cms is a stub.
func requireImplemented(t *testing.T, c clientCodec) {
	t.Helper()
	if _, ok := c.(realCMS); !ok {
		return
	}
	key := testutil.SharedRSAKey(t)
	cert := testutil.SelfSigned(t, "probe", key)
	_, err := cms.Sign([]byte("probe"), cert, key, nil)
	testutil.SkipIfNotImplemented(t, err)
	_, err = cms.Encrypt([]byte("probe"), []*x509.Certificate{cert}, cms.AES256CBC)
	testutil.SkipIfNotImplemented(t, err)
	_, err = cms.DegenerateCertificates([]*x509.Certificate{cert})
	testutil.SkipIfNotImplemented(t, err)
}
