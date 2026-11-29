package cms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

type envelopedDataASN1 struct {
	Version              int
	OriginatorInfo       asn1.RawValue `asn1:"optional,tag:0"`
	RecipientInfos       asn1.RawValue
	EncryptedContentInfo encryptedContentInfo
	UnprotectedAttrs     asn1.RawValue `asn1:"optional,tag:1"`
}

type encryptedContentInfo struct {
	ContentType      asn1.ObjectIdentifier
	Algorithm        pkix.AlgorithmIdentifier
	EncryptedContent asn1.RawValue `asn1:"optional,tag:0"`
}

type keyTransRecipientInfo struct {
	Version      int
	RID          asn1.RawValue
	KeyEncAlg    pkix.AlgorithmIdentifier
	EncryptedKey []byte
}

type oaepParams struct {
	Hash    pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
	MGF     pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
	PSource pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:2"`
}

// cipherSpec describes a content-encryption algorithm.
type cipherSpec struct {
	oid    asn1.ObjectIdentifier
	keyLen int
	block  func(key []byte) (cipher.Block, error)
}

var cipherSpecs = []cipherSpec{
	{oidAES128CBC, 16, aes.NewCipher},
	{oidAES192CBC, 24, aes.NewCipher},
	{oidAES256CBC, 32, aes.NewCipher},
	{oidDESEDE3CBC, 24, des.NewTripleDESCipher},
	{oidDESCBC, 8, des.NewCipher}, // decrypt only (legacy SCEP clients)
}

func specByOID(oid asn1.ObjectIdentifier) (cipherSpec, bool) {
	for _, s := range cipherSpecs {
		if s.oid.Equal(oid) {
			return s, true
		}
	}
	return cipherSpec{}, false
}

func specByAlg(alg EncryptionAlgorithm) (cipherSpec, error) {
	var oid asn1.ObjectIdentifier
	switch alg {
	case 0, AES256CBC:
		oid = oidAES256CBC
	case AES128CBC:
		oid = oidAES128CBC
	case AES192CBC:
		oid = oidAES192CBC
	case DESEDE3CBC:
		oid = oidDESEDE3CBC
	default:
		return cipherSpec{}, fmt.Errorf("cms: unsupported encryption algorithm %d", alg)
	}
	s, _ := specByOID(oid)
	return s, nil
}

// Encrypt creates a DER EnvelopedData ContentInfo of content for the given
// RSA recipient certificates. alg 0 means AES256CBC. Keys are transported
// with rsaEncryption (PKCS#1 v1.5); recipients are identified by
// IssuerAndSerialNumber.
func Encrypt(content []byte, recipients []*x509.Certificate, alg EncryptionAlgorithm) ([]byte, error) {
	return encrypt(content, recipients, alg, false)
}

func encrypt(content []byte, recipients []*x509.Certificate, alg EncryptionAlgorithm, oaep bool) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("cms: Encrypt requires at least one recipient")
	}
	spec, err := specByAlg(alg)
	if err != nil {
		return nil, err
	}
	key := make([]byte, spec.keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if spec.oid.Equal(oidDESEDE3CBC) {
		setOddParity(key)
	}
	block, err := spec.block(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, block.BlockSize())
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	padded := pkcs7Pad(content, block.BlockSize())
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	var ris [][]byte
	for _, r := range recipients {
		if r == nil {
			return nil, errors.New("cms: nil recipient certificate")
		}
		pub, ok := r.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("cms: recipient %q: key type %T is not RSA", r.Subject.CommonName, r.PublicKey)
		}
		var ek, keyAlg []byte
		if oaep {
			ek, err = rsa.EncryptOAEP(crypto.SHA256.New(), rand.Reader, pub, key, nil)
			hashAlg := algID(oidSHA256, true)
			params := tlv(0x30,
				tlv(0xA0, hashAlg),
				tlv(0xA1, tlv(0x30, rawOID(oidMGF1).FullBytes, hashAlg)),
			)
			keyAlg = tlv(0x30, rawOID(oidRSAESOAEP).FullBytes, params)
		} else {
			ek, err = rsa.EncryptPKCS1v15(rand.Reader, pub, key)
			keyAlg = algID(oidRSAEncryption, true)
		}
		if err != nil {
			return nil, fmt.Errorf("cms: encrypt key: %w", err)
		}
		rid, err := marshalIssuerAndSerial(r)
		if err != nil {
			return nil, err
		}
		ris = append(ris, tlv(0x30, tlv(0x02, []byte{0}), rid, keyAlg, tlv(0x04, ek)))
	}

	eci := tlv(0x30,
		rawOID(OIDData).FullBytes,
		tlv(0x30, rawOID(spec.oid).FullBytes, tlv(0x04, iv)),
		tlv(0x80, ct),
	)
	ed := tlv(0x30, tlv(0x02, []byte{0}), tlv(0x31, ris...), eci)
	return tlv(0x30, rawOID(OIDEnvelopedData).FullBytes, tlv(0xA0, ed)), nil
}

// Decrypt decrypts an EnvelopedData ContentInfo with the recipient's
// certificate (matched by IssuerAndSerialNumber) and RSA private key
// (key must implement crypto.Decrypter with an *rsa.PublicKey).
//
// Recipients identified by SubjectKeyIdentifier are matched as well. Key
// transport: rsaEncryption (PKCS#1 v1.5) and RSAES-OAEP. Content ciphers:
// AES-128/192/256-CBC, DES-EDE3-CBC and DES-CBC.
func Decrypt(der []byte, cert *x509.Certificate, key crypto.Decrypter) ([]byte, error) {
	if cert == nil || key == nil {
		return nil, errors.New("cms: Decrypt requires a certificate and key")
	}
	if _, ok := key.Public().(*rsa.PublicKey); !ok {
		return nil, fmt.Errorf("cms: decryption key type %T is not RSA", key.Public())
	}
	inner, err := unwrapContentInfo(der, OIDEnvelopedData)
	if err != nil {
		return nil, err
	}
	var ed envelopedDataASN1
	rest, err := asn1.Unmarshal(inner, &ed)
	if err != nil {
		return nil, fmt.Errorf("cms: EnvelopedData: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("cms: trailing data after EnvelopedData")
	}
	if ed.RecipientInfos.Class != asn1.ClassUniversal || ed.RecipientInfos.Tag != asn1.TagSet {
		return nil, errors.New("cms: EnvelopedData: recipientInfos is not a SET")
	}

	eci := ed.EncryptedContentInfo
	spec, ok := specByOID(eci.Algorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("cms: unsupported content encryption algorithm %v", eci.Algorithm.Algorithm)
	}
	var iv []byte
	if _, err := asn1.Unmarshal(eci.Algorithm.Parameters.FullBytes, &iv); err != nil {
		return nil, fmt.Errorf("cms: content encryption IV: %w", err)
	}
	if len(eci.EncryptedContent.FullBytes) == 0 {
		return nil, errors.New("cms: EnvelopedData without encrypted content")
	}
	ct, err := octetsOf(eci.EncryptedContent)
	if err != nil {
		return nil, err
	}

	ri, err := findRecipient(ed.RecipientInfos.Bytes, cert)
	if err != nil {
		return nil, err
	}
	cek, err := decryptKey(ri, key, spec.keyLen)
	if err != nil {
		return nil, err
	}
	block, err := spec.block(cek)
	if err != nil {
		return nil, ErrDecryption
	}
	bs := block.BlockSize()
	if len(iv) != bs {
		return nil, fmt.Errorf("cms: IV length %d, want %d", len(iv), bs)
	}
	if len(ct) == 0 || len(ct)%bs != 0 {
		return nil, errors.New("cms: ciphertext is not a multiple of the block size")
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return pkcs7Unpad(pt, bs)
}

// octetsOf returns the octets of an (implicitly tagged) OCTET STRING that may
// be in constructed form: the BER normaliser cannot flatten an implicitly
// tagged value because it does not know its underlying type.
func octetsOf(rv asn1.RawValue) ([]byte, error) {
	if !rv.IsCompound {
		return rv.Bytes, nil
	}
	var out []byte
	b := rv.Bytes
	for len(b) > 0 {
		var seg asn1.RawValue
		var err error
		b, err = asn1.Unmarshal(b, &seg)
		if err != nil {
			return nil, fmt.Errorf("cms: encrypted content segment: %w", err)
		}
		if seg.Class != asn1.ClassUniversal || seg.Tag != asn1.TagOctetString {
			return nil, errors.New("cms: encrypted content segment is not an OCTET STRING")
		}
		s, err := octetsOf(seg)
		if err != nil {
			return nil, err
		}
		out = append(out, s...)
	}
	return out, nil
}

func findRecipient(b []byte, cert *x509.Certificate) (*keyTransRecipientInfo, error) {
	certs := []*x509.Certificate{cert}
	for len(b) > 0 {
		var rv asn1.RawValue
		var err error
		b, err = asn1.Unmarshal(b, &rv)
		if err != nil {
			return nil, fmt.Errorf("cms: RecipientInfo: %w", err)
		}
		if rv.Class != asn1.ClassUniversal || rv.Tag != asn1.TagSequence {
			continue // kari/kekri/pwri/ori: unsupported, skip
		}
		var ktri keyTransRecipientInfo
		if _, err := asn1.Unmarshal(rv.FullBytes, &ktri); err != nil {
			return nil, fmt.Errorf("cms: KeyTransRecipientInfo: %w", err)
		}
		if findSigner(ktri.RID, certs) != nil {
			return &ktri, nil
		}
	}
	return nil, errors.New("cms: no recipient matches the certificate")
}

func decryptKey(ri *keyTransRecipientInfo, key crypto.Decrypter, keyLen int) ([]byte, error) {
	alg := ri.KeyEncAlg.Algorithm
	switch {
	case alg.Equal(oidRSAEncryption):
		// SessionKeyLen makes padding failures indistinguishable from a
		// wrong key (Bleichenbacher mitigation); the content padding check
		// then fails.
		cek, err := key.Decrypt(rand.Reader, ri.EncryptedKey, &rsa.PKCS1v15DecryptOptions{SessionKeyLen: keyLen})
		if err != nil || len(cek) != keyLen {
			return nil, ErrDecryption
		}
		return cek, nil
	case alg.Equal(oidRSAESOAEP):
		opts, err := parseOAEP(ri.KeyEncAlg.Parameters)
		if err != nil {
			return nil, err
		}
		cek, err := key.Decrypt(rand.Reader, ri.EncryptedKey, opts)
		if err != nil || len(cek) != keyLen {
			return nil, ErrDecryption
		}
		return cek, nil
	}
	return nil, fmt.Errorf("cms: unsupported key transport algorithm %v", alg)
}

func parseOAEP(params asn1.RawValue) (*rsa.OAEPOptions, error) {
	opts := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	if len(params.FullBytes) == 0 || (params.Tag == asn1.TagNull && params.Class == asn1.ClassUniversal) {
		return opts, nil
	}
	var p oaepParams
	if _, err := asn1.Unmarshal(params.FullBytes, &p); err != nil {
		return nil, fmt.Errorf("cms: RSAES-OAEP params: %w", err)
	}
	if len(p.Hash.Algorithm) > 0 {
		h, ok := hashFromOID(p.Hash.Algorithm)
		if !ok {
			return nil, fmt.Errorf("cms: OAEP hash %v unsupported", p.Hash.Algorithm)
		}
		opts.Hash = h
	}
	if len(p.MGF.Algorithm) > 0 {
		if !p.MGF.Algorithm.Equal(oidMGF1) {
			return nil, fmt.Errorf("cms: OAEP mask generation %v unsupported", p.MGF.Algorithm)
		}
		var mh pkix.AlgorithmIdentifier
		if _, err := asn1.Unmarshal(p.MGF.Parameters.FullBytes, &mh); err != nil {
			return nil, fmt.Errorf("cms: OAEP MGF1 params: %w", err)
		}
		h, ok := hashFromOID(mh.Algorithm)
		if !ok {
			return nil, fmt.Errorf("cms: OAEP MGF1 hash %v unsupported", mh.Algorithm)
		}
		opts.MGFHash = h
	}
	if len(p.PSource.Parameters.FullBytes) > 0 {
		var label []byte
		if _, err := asn1.Unmarshal(p.PSource.Parameters.FullBytes, &label); err != nil {
			return nil, fmt.Errorf("cms: OAEP pSource: %w", err)
		}
		opts.Label = label
	}
	return opts, nil
}

func pkcs7Pad(b []byte, bs int) []byte {
	n := bs - len(b)%bs
	return append(append([]byte(nil), b...), bytes.Repeat([]byte{byte(n)}, n)...)
}

// pkcs7Unpad strips PKCS#7 padding. Every failure returns the single value
// ErrDecryption, and the check runs in time independent of the padding
// value (it always inspects the last block), so a caller cannot build a
// CBC padding oracle from either the error or its timing.
func pkcs7Unpad(b []byte, bs int) ([]byte, error) {
	if len(b) == 0 || len(b)%bs != 0 {
		return nil, ErrDecryption
	}
	n := int(b[len(b)-1])
	// good == 1 iff 1 <= n <= bs and the last n bytes all equal n.
	good := subtle.ConstantTimeLessOrEq(1, n) & subtle.ConstantTimeLessOrEq(n, bs)
	last := b[len(b)-bs:]
	for i := 0; i < bs; i++ {
		// Byte i (from the end, 1-based i+1) is padding iff i < n.
		inPad := subtle.ConstantTimeLessOrEq(i+1, n)
		eq := subtle.ConstantTimeByteEq(last[bs-1-i], byte(n))
		// inPad -> eq
		good &= subtle.ConstantTimeSelect(inPad, eq, 1)
	}
	if good != 1 {
		return nil, ErrDecryption
	}
	return b[:len(b)-n], nil
}

func setOddParity(key []byte) {
	for i, b := range key {
		b &^= 1
		var ones int
		for x := b; x != 0; x &= x - 1 {
			ones++
		}
		if ones%2 == 0 {
			b |= 1
		}
		key[i] = b
	}
}
