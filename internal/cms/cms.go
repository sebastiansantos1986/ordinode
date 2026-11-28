package cms

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

func notImpl(fn string) error { return fmt.Errorf("cms.%s: %w", fn, errors.ErrUnsupported) }

// Well-known OIDs exported for callers (SCEP uses the attribute OIDs).
var (
	OIDData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	OIDSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}

	OIDAttributeContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDAttributeMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	OIDAttributeSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
)

// ErrNoSigner: SignedData has no SignerInfo (e.g. degenerate) or the signer
// certificate is not included.
var ErrNoSigner = errors.New("cms: signer certificate not found")

// ErrVerification: signature or message digest mismatch.
var ErrVerification = errors.New("cms: verification failed")

// Attribute is one CMS attribute with a single value. Value is the complete
// DER TLV of that value (e.g. a PrintableString or OCTET STRING); when
// encoding, it becomes the only element of the attribute's SET OF values.
type Attribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// SignOptions customises Sign. The zero value means: attached content of
// type id-data, no extra certificates, no extra attributes.
type SignOptions struct {
	// Detached omits the encapsulated content (eContent absent).
	Detached bool
	// ExtraCertificates are added to SignedData.certificates after the signer.
	ExtraCertificates []*x509.Certificate
	// ExtraSignedAttributes are appended after contentType, messageDigest,
	// signingTime.
	ExtraSignedAttributes []Attribute
}

// Sign creates a DER SignedData ContentInfo over content, signed by key
// (*rsa.PrivateKey or *ecdsa.PrivateKey, or any crypto.Signer whose Public()
// is one of those) with signer included in certificates. opts may be nil.
func Sign(content []byte, signer *x509.Certificate, key crypto.Signer, opts *SignOptions) ([]byte, error) {
	return nil, notImpl("Sign")
}

// SignDetached is Sign with Detached=true and the given extra certificates.
func SignDetached(content []byte, signer *x509.Certificate, key crypto.Signer, extra []*x509.Certificate) ([]byte, error) {
	return nil, notImpl("SignDetached")
}

// SignerInfo describes one parsed signer.
type SignerInfo struct {
	// Certificate is the signer's certificate (nil if not included).
	Certificate *x509.Certificate
	// SignedAttributes in encoded order (nil if absent).
	SignedAttributes []Attribute
	// DigestAlgorithm used, e.g. crypto.SHA256.
	DigestAlgorithm crypto.Hash
}

// SignedData is a parsed SignedData.
type SignedData struct {
	// ContentType of the encapsulated content (normally OIDData).
	ContentType asn1.ObjectIdentifier
	// Content is the encapsulated content (nil if detached or degenerate).
	Content []byte
	// Certificates are all certificates included, in order.
	Certificates []*x509.Certificate
	// Signers, in order. Empty for degenerate (certs-only) SignedData.
	Signers []SignerInfo
}

// Signer returns the first signer's certificate, or nil.
func (sd *SignedData) Signer() *x509.Certificate {
	if sd == nil || len(sd.Signers) == 0 {
		return nil
	}
	return sd.Signers[0].Certificate
}

// Attribute returns the first signer's signed attribute with the given type.
func (sd *SignedData) Attribute(oid asn1.ObjectIdentifier) (asn1.RawValue, bool) {
	if sd == nil || len(sd.Signers) == 0 {
		return asn1.RawValue{}, false
	}
	for _, a := range sd.Signers[0].SignedAttributes {
		if a.Type.Equal(oid) {
			return a.Value, true
		}
	}
	return asn1.RawValue{}, false
}

// Parse parses a DER/BER SignedData ContentInfo without verifying it.
func Parse(der []byte) (*SignedData, error) {
	return nil, notImpl("Parse")
}

// Verify parses an attached SignedData and verifies every signer's
// signature (and messageDigest). It requires at least one signer
// (ErrNoSigner) and returns the parsed structure.
func Verify(der []byte) (*SignedData, error) {
	return nil, notImpl("Verify")
}

// VerifyDetached is Verify for a detached signature over content (e.g. the
// Apple Mdm-Signature header over the HTTP body). If the SignedData also
// contains encapsulated content, content must equal it.
func VerifyDetached(der []byte, content []byte) (*SignedData, error) {
	return nil, notImpl("VerifyDetached")
}

// DegenerateCertificates encodes a certs-only SignedData ContentInfo
// (version 1, no digest algorithms, no content, no signers).
func DegenerateCertificates(certs []*x509.Certificate) ([]byte, error) {
	return nil, notImpl("DegenerateCertificates")
}

// EncryptionAlgorithm selects the EnvelopedData content cipher.
type EncryptionAlgorithm int

const (
	AES128CBC EncryptionAlgorithm = iota + 1
	AES256CBC
	DESEDE3CBC
)

// Encrypt creates a DER EnvelopedData ContentInfo of content for the given
// RSA recipient certificates.
func Encrypt(content []byte, recipients []*x509.Certificate, alg EncryptionAlgorithm) ([]byte, error) {
	return nil, notImpl("Encrypt")
}

// Decrypt decrypts an EnvelopedData ContentInfo with the recipient's
// certificate (matched by IssuerAndSerialNumber) and RSA private key
// (key must implement crypto.Decrypter with an *rsa.PublicKey).
func Decrypt(der []byte, cert *x509.Certificate, key crypto.Decrypter) ([]byte, error) {
	return nil, notImpl("Decrypt")
}
