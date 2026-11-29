package scep

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"unicode/utf16"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
)

// SCEP signed-attribute OIDs (RFC 8894 §3.2.1.2): id-VeriSign 2.16.840.1.113733
// pki(1) attributes(9).
var (
	OIDMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	OIDPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	OIDFailInfo       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	OIDSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	OIDRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	OIDTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}

	// OIDChallengePassword is the PKCS#9 challengePassword CSR attribute.
	OIDChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
)

// MessageType values (decimal strings on the wire).
const (
	MessageTypeCertRep    = "3"
	MessageTypeRenewalReq = "17"
	MessageTypeUpdateReq  = "18"
	MessageTypePKCSReq    = "19"
	MessageTypeCertPoll   = "20"
	MessageTypeGetCert    = "21"
	MessageTypeGetCRL     = "22"
)

// PKIStatus values.
const (
	StatusSuccess = "0"
	StatusFailure = "2"
	StatusPending = "3"
)

// FailInfo values.
const (
	FailBadAlg          = "0"
	FailBadMessageCheck = "1"
	FailBadRequest      = "2"
	FailBadTime         = "3"
	FailBadCertID       = "4"
)

// normalizeRaw makes sure Tag/Class/Bytes are populated (an Attribute value
// may carry only FullBytes).
func normalizeRaw(rv asn1.RawValue) (asn1.RawValue, error) {
	if len(rv.FullBytes) > 0 && rv.Bytes == nil {
		var out asn1.RawValue
		rest, err := asn1.Unmarshal(rv.FullBytes, &out)
		if err != nil {
			return asn1.RawValue{}, err
		}
		if len(rest) > 0 {
			return asn1.RawValue{}, errors.New("trailing data after attribute value")
		}
		return out, nil
	}
	return rv, nil
}

// decodeString decodes a universal string type (Printable, UTF8, IA5, T61,
// BMP). SCEP mandates PrintableString but clients vary.
func decodeString(rv asn1.RawValue) (string, error) {
	rv, err := normalizeRaw(rv)
	if err != nil {
		return "", err
	}
	if rv.Class != asn1.ClassUniversal {
		return "", fmt.Errorf("unexpected class %d", rv.Class)
	}
	switch rv.Tag {
	case asn1.TagPrintableString, asn1.TagUTF8String, asn1.TagIA5String, asn1.TagT61String:
		return string(rv.Bytes), nil
	case asn1.TagBMPString:
		if len(rv.Bytes)%2 != 0 {
			return "", errors.New("odd BMPString length")
		}
		u := make([]uint16, len(rv.Bytes)/2)
		for i := range u {
			u[i] = uint16(rv.Bytes[2*i])<<8 | uint16(rv.Bytes[2*i+1])
		}
		return string(utf16.Decode(u)), nil
	}
	return "", fmt.Errorf("unexpected string tag %d", rv.Tag)
}

func decodeOctets(rv asn1.RawValue) ([]byte, error) {
	rv, err := normalizeRaw(rv)
	if err != nil {
		return nil, err
	}
	if rv.Class != asn1.ClassUniversal || rv.Tag != asn1.TagOctetString {
		return nil, fmt.Errorf("expected OCTET STRING, got class %d tag %d", rv.Class, rv.Tag)
	}
	return rv.Bytes, nil
}

func printableAttr(oid asn1.ObjectIdentifier, s string) (cms.Attribute, error) {
	der, err := asn1.MarshalWithParams(s, "printable")
	if err != nil {
		return cms.Attribute{}, fmt.Errorf("scep: encode %v: %w", oid, err)
	}
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(der, &rv); err != nil {
		return cms.Attribute{}, err
	}
	return cms.Attribute{Type: oid, Value: rv}, nil
}

func octetAttr(oid asn1.ObjectIdentifier, b []byte) (cms.Attribute, error) {
	der, err := asn1.Marshal(b)
	if err != nil {
		return cms.Attribute{}, fmt.Errorf("scep: encode %v: %w", oid, err)
	}
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(der, &rv); err != nil {
		return cms.Attribute{}, err
	}
	return cms.Attribute{Type: oid, Value: rv}, nil
}

// rawAttr re-encodes rv (Class/Tag/Bytes) into a self-contained attribute value.
func rawAttr(oid asn1.ObjectIdentifier, rv asn1.RawValue) (cms.Attribute, error) {
	der, err := asn1.Marshal(asn1.RawValue{Class: rv.Class, Tag: rv.Tag, IsCompound: rv.IsCompound, Bytes: rv.Bytes})
	if err != nil {
		return cms.Attribute{}, fmt.Errorf("scep: encode %v: %w", oid, err)
	}
	var out asn1.RawValue
	if _, err := asn1.Unmarshal(der, &out); err != nil {
		return cms.Attribute{}, err
	}
	return cms.Attribute{Type: oid, Value: out}, nil
}

// challengePassword extracts the PKCS#9 challengePassword from a CSR. The
// crypto/x509 parser drops attributes whose values are not SEQUENCEs, so the
// CertificationRequestInfo is walked by hand. Returns "" if absent.
func challengePassword(csr *x509.CertificateRequest) (string, error) {
	var info asn1.RawValue
	if _, err := asn1.Unmarshal(csr.RawTBSCertificateRequest, &info); err != nil {
		return "", fmt.Errorf("parse CertificationRequestInfo: %w", err)
	}
	rest := info.Bytes
	// version, subject, subjectPKInfo
	for i := 0; i < 3; i++ {
		var skip asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &skip); err != nil {
			return "", fmt.Errorf("parse CertificationRequestInfo: %w", err)
		}
	}
	if len(rest) == 0 {
		return "", nil
	}
	var attrs asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &attrs); err != nil {
		return "", fmt.Errorf("parse CSR attributes: %w", err)
	}
	if attrs.Class != asn1.ClassContextSpecific || attrs.Tag != 0 {
		return "", nil
	}
	for a := attrs.Bytes; len(a) > 0; {
		var attr struct {
			Type   asn1.ObjectIdentifier
			Values asn1.RawValue
		}
		var err error
		if a, err = asn1.Unmarshal(a, &attr); err != nil {
			return "", fmt.Errorf("parse CSR attribute: %w", err)
		}
		if !attr.Type.Equal(OIDChallengePassword) {
			continue
		}
		var v asn1.RawValue
		if _, err := asn1.Unmarshal(attr.Values.Bytes, &v); err != nil {
			return "", fmt.Errorf("parse challengePassword: %w", err)
		}
		s, err := decodeString(v)
		if err != nil {
			return "", fmt.Errorf("parse challengePassword: %w", err)
		}
		return s, nil
	}
	return "", nil
}
