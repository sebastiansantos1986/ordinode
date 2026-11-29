package cms

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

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

// ErrDecryption is the single error Decrypt returns for every failure after
// the recipient was found: content-key decryption, wrong key length, and
// content padding. Callers must not be able to tell these apart (padding
// oracle); it is returned unwrapped and with a fixed message.
var ErrDecryption = errors.New("cms: decryption failed")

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

// EncryptionAlgorithm selects the EnvelopedData content cipher.
type EncryptionAlgorithm int

const (
	AES128CBC EncryptionAlgorithm = iota + 1
	AES256CBC
	DESEDE3CBC
	// AES192CBC is an addition to the contract (decrypt has always
	// supported it; encrypt accepts it too).
	AES192CBC
)
