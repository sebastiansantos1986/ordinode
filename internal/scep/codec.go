package scep

import (
	"crypto"
	"crypto/x509"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
)

// cmsCodec is the subset of internal/cms used by the server. It exists so
// the protocol logic can be unit-tested with a fake while cms is developed
// independently; production always uses stdCMS.
type cmsCodec interface {
	Parse(der []byte) (*cms.SignedData, error)
	Verify(der []byte) (*cms.SignedData, error)
	Decrypt(der []byte, cert *x509.Certificate, key crypto.Decrypter) ([]byte, error)
	Encrypt(content []byte, recipients []*x509.Certificate, alg cms.EncryptionAlgorithm) ([]byte, error)
	Sign(content []byte, signer *x509.Certificate, key crypto.Signer, opts *cms.SignOptions) ([]byte, error)
	DegenerateCertificates(certs []*x509.Certificate) ([]byte, error)
}

type stdCMS struct{}

func (stdCMS) Parse(der []byte) (*cms.SignedData, error)  { return cms.Parse(der) }
func (stdCMS) Verify(der []byte) (*cms.SignedData, error) { return cms.Verify(der) }
func (stdCMS) Decrypt(der []byte, cert *x509.Certificate, key crypto.Decrypter) ([]byte, error) {
	return cms.Decrypt(der, cert, key)
}
func (stdCMS) Encrypt(content []byte, recipients []*x509.Certificate, alg cms.EncryptionAlgorithm) ([]byte, error) {
	return cms.Encrypt(content, recipients, alg)
}
func (stdCMS) Sign(content []byte, signer *x509.Certificate, key crypto.Signer, opts *cms.SignOptions) ([]byte, error) {
	return cms.Sign(content, signer, key, opts)
}
func (stdCMS) DegenerateCertificates(certs []*x509.Certificate) ([]byte, error) {
	return cms.DegenerateCertificates(certs)
}
