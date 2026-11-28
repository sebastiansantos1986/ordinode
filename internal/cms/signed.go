package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"
)

// ---- ASN.1 structures used for parsing ----

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"optional,tag:0"` // [0] EXPLICIT, unwrapped by hand
}

type encapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"optional,tag:0"` // [0] EXPLICIT, unwrapped by hand
}

type signedDataASN1 struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo encapContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue
}

type signerInfoASN1 struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type attributeASN1 struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

// rawSigner keeps what verification needs beyond the public SignerInfo.
type rawSigner struct {
	info          signerInfoASN1
	hash          crypto.Hash
	hasSignedAttr bool
	signedAttrDER []byte // SET-tagged DER of the signed attributes
}

type parsed struct {
	sd          *SignedData
	signers     []rawSigner
	hasContent  bool
	digestInput []byte // the octets over which messageDigest is computed
}

// ---- Signing ----

// Sign creates a DER SignedData ContentInfo over content, signed by key
// (*rsa.PrivateKey or *ecdsa.PrivateKey, or any crypto.Signer whose Public()
// is one of those) with signer included in certificates. opts may be nil.
//
// The signed attributes are encoded as a DER SET OF, i.e. sorted by their
// encodings (see NOTES.md); the logical set is contentType, messageDigest,
// signingTime followed by opts.ExtraSignedAttributes.
func Sign(content []byte, signer *x509.Certificate, key crypto.Signer, opts *SignOptions) ([]byte, error) {
	if opts == nil {
		opts = &SignOptions{}
	}
	if signer == nil || key == nil {
		return nil, errors.New("cms: Sign requires a signer certificate and key")
	}
	if pk, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pk.Equal(signer.PublicKey) {
		return nil, errors.New("cms: signing key does not match signer certificate")
	}

	var sigAlg []byte
	switch key.Public().(type) {
	case *rsa.PublicKey:
		sigAlg = algID(oidSHA256WithRSA, true)
	case *ecdsa.PublicKey:
		sigAlg = algID(oidECDSAWithSHA256, false)
	default:
		return nil, fmt.Errorf("cms: unsupported signer key type %T", key.Public())
	}

	digest := sha256Sum(content)

	// Signed attributes.
	ctAttr, err := encodeAttribute(Attribute{Type: OIDAttributeContentType, Value: rawOID(OIDData)})
	if err != nil {
		return nil, err
	}
	mdAttr, err := encodeAttribute(Attribute{Type: OIDAttributeMessageDigest, Value: asn1.RawValue{FullBytes: tlv(0x04, digest)}})
	if err != nil {
		return nil, err
	}
	timeDER, err := asn1.Marshal(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		return nil, err
	}
	stAttr, err := encodeAttribute(Attribute{Type: OIDAttributeSigningTime, Value: asn1.RawValue{FullBytes: timeDER}})
	if err != nil {
		return nil, err
	}
	attrs := [][]byte{ctAttr, mdAttr, stAttr}
	for _, a := range opts.ExtraSignedAttributes {
		for _, std := range []asn1.ObjectIdentifier{OIDAttributeContentType, OIDAttributeMessageDigest, OIDAttributeSigningTime} {
			if a.Type.Equal(std) {
				return nil, fmt.Errorf("cms: extra signed attribute %v is set automatically", a.Type)
			}
		}
		enc, err := encodeAttribute(a)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, enc)
	}
	sort.SliceStable(attrs, func(i, j int) bool { return bytes.Compare(attrs[i], attrs[j]) < 0 })
	attrContent := bytes.Join(attrs, nil)
	signedAttrSET := tlv(0x31, attrContent)

	h := sha256Sum(signedAttrSET)
	sig, err := key.Sign(rand.Reader, h, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("cms: sign: %w", err)
	}

	sid, err := marshalIssuerAndSerial(signer)
	if err != nil {
		return nil, err
	}
	signerInfo := tlv(0x30,
		tlv(0x02, []byte{1}),
		sid,
		algID(oidSHA256, true),
		tlv(0xA0, attrContent),
		sigAlg,
		tlv(0x04, sig),
	)

	certs := []*x509.Certificate{signer}
	for _, c := range opts.ExtraCertificates {
		if c != nil && !c.Equal(signer) {
			certs = append(certs, c)
		}
	}

	encap := [][]byte{rawOID(OIDData).FullBytes}
	if !opts.Detached {
		encap = append(encap, tlv(0xA0, tlv(0x04, content)))
	}

	sd := tlv(0x30,
		tlv(0x02, []byte{1}),
		tlv(0x31, algID(oidSHA256, true)),
		tlv(0x30, encap...),
		certificatesField(certs),
		tlv(0x31, signerInfo),
	)
	return tlv(0x30, rawOID(OIDSignedData).FullBytes, tlv(0xA0, sd)), nil
}

// SignDetached is Sign with Detached=true and the given extra certificates.
func SignDetached(content []byte, signer *x509.Certificate, key crypto.Signer, extra []*x509.Certificate) ([]byte, error) {
	return Sign(content, signer, key, &SignOptions{Detached: true, ExtraCertificates: extra})
}

// DegenerateCertificates encodes a certs-only SignedData ContentInfo
// (version 1, no digest algorithms, no content, no signers).
func DegenerateCertificates(certs []*x509.Certificate) ([]byte, error) {
	if len(certs) == 0 {
		return nil, errors.New("cms: DegenerateCertificates requires at least one certificate")
	}
	for _, c := range certs {
		if c == nil {
			return nil, errors.New("cms: nil certificate")
		}
	}
	sd := tlv(0x30,
		tlv(0x02, []byte{1}),
		tlv(0x31),
		tlv(0x30, rawOID(OIDData).FullBytes),
		certificatesField(certs),
		tlv(0x31),
	)
	return tlv(0x30, rawOID(OIDSignedData).FullBytes, tlv(0xA0, sd)), nil
}

func certificatesField(certs []*x509.Certificate) []byte {
	var raw []byte
	for _, c := range certs {
		raw = append(raw, c.Raw...)
	}
	return tlv(0xA0, raw)
}

func encodeAttribute(a Attribute) ([]byte, error) {
	if len(a.Type) == 0 {
		return nil, errors.New("cms: attribute without type")
	}
	oid, err := asn1.Marshal(a.Type)
	if err != nil {
		return nil, fmt.Errorf("cms: attribute type: %w", err)
	}
	val, err := asn1.Marshal(a.Value)
	if err != nil {
		return nil, fmt.Errorf("cms: attribute %v value: %w", a.Type, err)
	}
	if len(val) == 0 {
		return nil, fmt.Errorf("cms: attribute %v has empty value", a.Type)
	}
	return tlv(0x30, oid, tlv(0x31, val)), nil
}

func marshalIssuerAndSerial(c *x509.Certificate) ([]byte, error) {
	if c.SerialNumber == nil {
		return nil, errors.New("cms: certificate without serial number")
	}
	serial, err := asn1.Marshal(c.SerialNumber)
	if err != nil {
		return nil, err
	}
	return tlv(0x30, c.RawIssuer, serial), nil
}

func algID(oid asn1.ObjectIdentifier, nullParams bool) []byte {
	o := rawOID(oid).FullBytes
	if nullParams {
		return tlv(0x30, o, []byte{0x05, 0x00})
	}
	return tlv(0x30, o)
}

func rawOID(oid asn1.ObjectIdentifier) asn1.RawValue {
	b, err := asn1.Marshal(oid)
	if err != nil {
		panic(err) // static OIDs only
	}
	return asn1.RawValue{FullBytes: b}
}

func sha256Sum(b []byte) []byte {
	h := crypto.SHA256.New()
	h.Write(b)
	return h.Sum(nil)
}

// ---- Parsing ----

// Parse parses a DER/BER SignedData ContentInfo without verifying it.
func Parse(der []byte) (*SignedData, error) {
	p, err := parseSignedData(der)
	if err != nil {
		return nil, err
	}
	return p.sd, nil
}

func unwrapContentInfo(der []byte, want asn1.ObjectIdentifier) ([]byte, error) {
	if len(der) == 0 {
		return nil, errors.New("cms: empty input")
	}
	norm, err := BERToDER(der)
	if err != nil {
		return nil, err
	}
	var ci contentInfo
	rest, err := asn1.Unmarshal(norm, &ci)
	if err != nil {
		return nil, fmt.Errorf("cms: ContentInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("cms: trailing data after ContentInfo")
	}
	if !ci.ContentType.Equal(want) {
		return nil, fmt.Errorf("cms: content type %v, want %v", ci.ContentType, want)
	}
	if len(ci.Content.FullBytes) == 0 || !ci.Content.IsCompound {
		return nil, errors.New("cms: ContentInfo without content")
	}
	var inner asn1.RawValue
	rest, err = asn1.Unmarshal(ci.Content.Bytes, &inner)
	if err != nil {
		return nil, fmt.Errorf("cms: ContentInfo content: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("cms: trailing data in ContentInfo content")
	}
	return inner.FullBytes, nil
}

func parseSignedData(der []byte) (*parsed, error) {
	inner, err := unwrapContentInfo(der, OIDSignedData)
	if err != nil {
		return nil, err
	}
	var s signedDataASN1
	rest, err := asn1.Unmarshal(inner, &s)
	if err != nil {
		return nil, fmt.Errorf("cms: SignedData: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("cms: trailing data after SignedData")
	}
	if s.DigestAlgorithms.Tag != asn1.TagSet || s.SignerInfos.Tag != asn1.TagSet {
		return nil, errors.New("cms: SignedData: expected SET")
	}

	p := &parsed{sd: &SignedData{ContentType: s.EncapContentInfo.EContentType}}
	if wrapper := s.EncapContentInfo.EContent; len(wrapper.FullBytes) > 0 {
		var ec asn1.RawValue
		if !wrapper.IsCompound {
			return nil, errors.New("cms: eContent is not [0] EXPLICIT")
		}
		if rest, err := asn1.Unmarshal(wrapper.Bytes, &ec); err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("cms: eContent: malformed")
		}
		p.hasContent = true
		if ec.Class == asn1.ClassUniversal && ec.Tag == asn1.TagOctetString && !ec.IsCompound {
			p.sd.Content = ec.Bytes
			p.digestInput = ec.Bytes
		} else {
			// PKCS#7 v1.5 style: content is the ASN.1 value itself; the
			// digest covers its contents octets.
			p.sd.Content = ec.FullBytes
			p.digestInput = ec.Bytes
		}
		if p.sd.Content == nil {
			p.sd.Content = []byte{}
		}
	}

	if len(s.Certificates.FullBytes) > 0 {
		certs, err := parseCertificates(s.Certificates.Bytes)
		if err != nil {
			return nil, err
		}
		p.sd.Certificates = certs
	}

	sis := s.SignerInfos.Bytes
	for len(sis) > 0 {
		var si signerInfoASN1
		var err error
		sis, err = asn1.Unmarshal(sis, &si)
		if err != nil {
			return nil, fmt.Errorf("cms: SignerInfo: %w", err)
		}
		rs := rawSigner{info: si}
		h, ok := hashFromOID(si.DigestAlgorithm.Algorithm)
		if !ok {
			return nil, fmt.Errorf("cms: unsupported digest algorithm %v", si.DigestAlgorithm.Algorithm)
		}
		rs.hash = h
		pub := SignerInfo{DigestAlgorithm: h}
		if len(si.SignedAttrs.FullBytes) > 0 {
			rs.hasSignedAttr = true
			rs.signedAttrDER = tlv(0x31, si.SignedAttrs.Bytes)
			attrs, err := parseAttributes(si.SignedAttrs.Bytes)
			if err != nil {
				return nil, err
			}
			pub.SignedAttributes = attrs
		}
		pub.Certificate = findSigner(si.SID, p.sd.Certificates)
		p.signers = append(p.signers, rs)
		p.sd.Signers = append(p.sd.Signers, pub)
	}
	return p, nil
}

func parseCertificates(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for len(b) > 0 {
		var rv asn1.RawValue
		var err error
		b, err = asn1.Unmarshal(b, &rv)
		if err != nil {
			return nil, fmt.Errorf("cms: certificates: %w", err)
		}
		if rv.Class != asn1.ClassUniversal || rv.Tag != asn1.TagSequence {
			continue // other CertificateChoices (attribute certs etc.)
		}
		c, err := x509.ParseCertificate(rv.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("cms: certificate: %w", err)
		}
		out = append(out, c)
	}
	return out, nil
}

func parseAttributes(b []byte) ([]Attribute, error) {
	var out []Attribute
	for len(b) > 0 {
		var a attributeASN1
		var err error
		b, err = asn1.Unmarshal(b, &a)
		if err != nil {
			return nil, fmt.Errorf("cms: attribute: %w", err)
		}
		if a.Values.Class != asn1.ClassUniversal || a.Values.Tag != asn1.TagSet {
			return nil, fmt.Errorf("cms: attribute %v: values are not a SET", a.Type)
		}
		var v asn1.RawValue
		if len(a.Values.Bytes) > 0 {
			if _, err := asn1.Unmarshal(a.Values.Bytes, &v); err != nil {
				return nil, fmt.Errorf("cms: attribute %v value: %w", a.Type, err)
			}
		}
		out = append(out, Attribute{Type: a.Type, Value: v})
	}
	return out, nil
}

func findSigner(sid asn1.RawValue, certs []*x509.Certificate) *x509.Certificate {
	switch {
	case sid.Class == asn1.ClassUniversal && sid.Tag == asn1.TagSequence:
		var ias issuerAndSerial
		if _, err := asn1.Unmarshal(sid.FullBytes, &ias); err != nil || ias.Serial == nil {
			return nil
		}
		for _, c := range certs {
			if c.SerialNumber != nil && c.SerialNumber.Cmp(ias.Serial) == 0 && sameName(c.RawIssuer, ias.Issuer.FullBytes) {
				return c
			}
		}
	case sid.Class == asn1.ClassContextSpecific && sid.Tag == 0:
		ski := sid.Bytes
		if sid.IsCompound { // tolerate [0] EXPLICIT OCTET STRING
			var os []byte
			if _, err := asn1.Unmarshal(sid.Bytes, &os); err == nil {
				ski = os
			}
		}
		for _, c := range certs {
			if len(c.SubjectKeyId) > 0 && bytes.Equal(c.SubjectKeyId, ski) {
				return c
			}
		}
		for _, c := range certs {
			if computed := computeSKI(c); computed != nil && bytes.Equal(computed, ski) {
				return c
			}
		}
	}
	return nil
}

func sameName(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	var na, nb pkix.RDNSequence
	if _, err := asn1.Unmarshal(a, &na); err != nil {
		return false
	}
	if _, err := asn1.Unmarshal(b, &nb); err != nil {
		return false
	}
	return na.String() == nb.String()
}

// computeSKI is the RFC 5280 method 1 key identifier (SHA-1 of the
// subjectPublicKey BIT STRING).
func computeSKI(c *x509.Certificate) []byte {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil
	}
	h := sha1.Sum(spki.PublicKey.Bytes)
	return h[:]
}

// ---- Verification ----

// Verify parses an attached SignedData and verifies every signer's
// signature (and messageDigest). It requires at least one signer
// (ErrNoSigner) and returns the parsed structure.
func Verify(der []byte) (*SignedData, error) {
	p, err := parseSignedData(der)
	if err != nil {
		return nil, err
	}
	if !p.hasContent {
		return nil, fmt.Errorf("%w: no encapsulated content (detached signature?)", ErrVerification)
	}
	if err := p.verify(p.digestInput); err != nil {
		return nil, err
	}
	return p.sd, nil
}

// VerifyDetached is Verify for a detached signature over content (e.g. the
// Apple Mdm-Signature header over the HTTP body). If the SignedData also
// contains encapsulated content, content must equal it.
func VerifyDetached(der []byte, content []byte) (*SignedData, error) {
	p, err := parseSignedData(der)
	if err != nil {
		return nil, err
	}
	if p.hasContent {
		if !bytes.Equal(p.sd.Content, content) {
			return nil, fmt.Errorf("%w: encapsulated content differs from detached content", ErrVerification)
		}
		content = p.digestInput
	}
	if err := p.verify(content); err != nil {
		return nil, err
	}
	return p.sd, nil
}

func (p *parsed) verify(content []byte) error {
	if len(p.signers) == 0 {
		return ErrNoSigner
	}
	for i, rs := range p.signers {
		cert := p.sd.Signers[i].Certificate
		if cert == nil {
			return ErrNoSigner
		}
		h := rs.hash.New()
		h.Write(content)
		contentDigest := h.Sum(nil)

		signed := contentDigest
		if rs.hasSignedAttr {
			md, ok := attrValue(p.sd.Signers[i].SignedAttributes, OIDAttributeMessageDigest)
			if !ok {
				return fmt.Errorf("%w: messageDigest attribute missing", ErrVerification)
			}
			var got []byte
			if _, err := asn1.Unmarshal(md.FullBytes, &got); err != nil {
				return fmt.Errorf("%w: messageDigest: %v", ErrVerification, err)
			}
			if !bytes.Equal(got, contentDigest) {
				return fmt.Errorf("%w: message digest mismatch", ErrVerification)
			}
			if ct, ok := attrValue(p.sd.Signers[i].SignedAttributes, OIDAttributeContentType); ok {
				var oid asn1.ObjectIdentifier
				if _, err := asn1.Unmarshal(ct.FullBytes, &oid); err != nil || !oid.Equal(p.sd.ContentType) {
					return fmt.Errorf("%w: contentType attribute does not match content", ErrVerification)
				}
			}
			ah := rs.hash.New()
			ah.Write(rs.signedAttrDER)
			signed = ah.Sum(nil)
		}
		if err := checkSignature(cert, rs, signed); err != nil {
			return err
		}
	}
	return nil
}

func checkSignature(cert *x509.Certificate, rs rawSigner, digest []byte) error {
	kind := signatureKind(rs.info.SignatureAlgorithm.Algorithm)
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if kind != sigRSA {
			return fmt.Errorf("%w: signature algorithm %v does not match RSA key", ErrVerification, rs.info.SignatureAlgorithm.Algorithm)
		}
		if err := rsa.VerifyPKCS1v15(pub, rs.hash, digest, rs.info.Signature); err != nil {
			return fmt.Errorf("%w: %v", ErrVerification, err)
		}
	case *ecdsa.PublicKey:
		if kind != sigECDSA {
			return fmt.Errorf("%w: signature algorithm %v does not match ECDSA key", ErrVerification, rs.info.SignatureAlgorithm.Algorithm)
		}
		if !ecdsa.VerifyASN1(pub, digest, rs.info.Signature) {
			return fmt.Errorf("%w: invalid ECDSA signature", ErrVerification)
		}
	default:
		return fmt.Errorf("%w: unsupported signer key type %T", ErrVerification, cert.PublicKey)
	}
	return nil
}

func attrValue(attrs []Attribute, oid asn1.ObjectIdentifier) (asn1.RawValue, bool) {
	for _, a := range attrs {
		if a.Type.Equal(oid) {
			return a.Value, true
		}
	}
	return asn1.RawValue{}, false
}
