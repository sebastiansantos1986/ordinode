package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// DeviceIdentityCommonName is the subject CN of apple-identity certificates
// when IssueOptions.CommonName is empty (the CSR subject is never used).
const DeviceIdentityCommonName = "MDM Device Identity"

// maxSerialAttempts bounds the retry loop on serial collisions (ErrConflict).
const maxSerialAttempts = 5

// randomSerial returns a random positive serial of at most 127 bits (16
// DER content bytes, top bit clear so the INTEGER stays positive).
func randomSerial() (*big.Int, error) {
	var b [16]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("pki: random serial: %w", err)
		}
		b[0] &= 0x7f
		n := new(big.Int).SetBytes(b[:])
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

// subjectKeyID is the RFC 5280 §4.2.1.2 method (1) key identifier: SHA-1 of
// the subjectPublicKey BIT STRING.
func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, invalid("marshal public key: %v", err)
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, invalid("parse public key: %v", err)
	}
	h := sha1.Sum(spki.PublicKey.Bytes)
	return h[:], nil
}

// checkPublicKey accepts RSA >= MinKeyBits and ECDSA P-256/P-384/P-521.
func checkPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < MinKeyBits {
			return invalid("RSA key of %d bits below minimum %d", k.N.BitLen(), MinKeyBits)
		}
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return invalid("unsupported ECDSA curve")
		}
	default:
		return invalid("unsupported public key type %T", pub)
	}
	return nil
}

// IssueFromCSR implements CA.
func (ca *LocalCA) IssueFromCSR(ctx context.Context, csr *x509.CertificateRequest, opts IssueOptions) (*x509.Certificate, error) {
	if csr == nil {
		return nil, invalid("nil CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, invalid("CSR signature: %v", err)
	}
	if err := checkPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	// Only the CSR's public key is ever used for device templates; requested
	// extensions are never copied for any template (x509.CreateCertificate
	// only emits what tmpl carries).
	tmpl := &x509.Certificate{
		Subject:               csr.Subject,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	var validity time.Duration
	switch opts.Template {
	case core.CertTemplateAppleIdentity:
		// Server-chosen subject, no SANs: the device controls the CSR, and
		// nothing it asks for (CN=admin, DNS names, ...) may end up in a
		// certificate signed by our CA.
		cn := opts.CommonName
		if cn == "" {
			cn = DeviceIdentityCommonName
		}
		tmpl.Subject = pkix.Name{CommonName: cn}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		validity = ca.cfg.DeviceValidity
	case core.CertTemplateWindowsDevice:
		// Subject CN=<DeviceID> (opts.CommonName) is required: the
		// provisioning document's SSLCLIENTCERTSEARCHCRITERIA searches the
		// cert store for exactly that subject.
		if opts.CommonName == "" {
			return nil, invalid("windows-device certificates require IssueOptions.CommonName (DeviceID)")
		}
		tmpl.Subject = pkix.Name{CommonName: opts.CommonName}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		validity = ca.cfg.DeviceValidity
	case core.CertTemplateAgentIdentity:
		// Ordinode Agent client certificate: server-chosen subject
		// CN=core.AgentCertCommonName(agentID) (opts.CommonName, required),
		// no SANs, clientAuth only (added by the architect for the PatchOps
		// merge; see docs/merge-patchops.md).
		if opts.CommonName == "" {
			return nil, invalid("agent-identity certificates require IssueOptions.CommonName")
		}
		tmpl.Subject = pkix.Name{CommonName: opts.CommonName}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		validity = core.AgentCertValidity
	case core.CertTemplateTLSServer:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		if _, ok := csr.PublicKey.(*rsa.PublicKey); ok {
			tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
		}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		copySANs(tmpl, csr)
		if len(tmpl.DNSNames) == 0 && len(tmpl.IPAddresses) == 0 {
			if csr.Subject.CommonName == "" {
				return nil, invalid("TLS server CSR without CN or SANs")
			}
			addHost(tmpl, csr.Subject.CommonName)
		}
		validity = MaxTLSServerValidity
	case core.CertTemplateProfileSigning:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection}
		validity = DefaultProfileSigningValidity
	case "":
		return nil, invalid("IssueOptions.Template is required")
	default:
		return nil, invalid("unknown certificate template %q", opts.Template)
	}
	if opts.CommonName != "" {
		tmpl.Subject = pkix.Name{CommonName: opts.CommonName}
	}
	if opts.Validity > 0 {
		validity = opts.Validity
	}
	if opts.Template == core.CertTemplateTLSServer && validity > MaxTLSServerValidity {
		validity = MaxTLSServerValidity
	}
	if len(tmpl.Subject.ToRDNSequence()) == 0 && len(tmpl.DNSNames) == 0 && len(tmpl.IPAddresses) == 0 && len(tmpl.EmailAddresses) == 0 && len(tmpl.URIs) == 0 {
		return nil, invalid("CSR has an empty subject and no SANs")
	}
	return ca.sign(ctx, tmpl, csr.PublicKey, validity, opts)
}

func copySANs(tmpl *x509.Certificate, csr *x509.CertificateRequest) {
	tmpl.DNSNames = append([]string(nil), csr.DNSNames...)
	tmpl.EmailAddresses = append([]string(nil), csr.EmailAddresses...)
	tmpl.IPAddresses = append([]net.IP(nil), csr.IPAddresses...)
	tmpl.URIs = append(tmpl.URIs, csr.URIs...)
}

func addHost(tmpl *x509.Certificate, h string) {
	if ip := net.ParseIP(h); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else {
		tmpl.DNSNames = append(tmpl.DNSNames, h)
	}
}

// sign fills serial, validity, key IDs and signature algorithm, signs,
// and records the certificate (retrying with a fresh serial on ErrConflict).
func (ca *LocalCA) sign(ctx context.Context, tmpl *x509.Certificate, pub crypto.PublicKey, validity time.Duration, opts IssueOptions) (*x509.Certificate, error) {
	if ca.cert == nil || ca.key == nil {
		return nil, invalid("CA certificate or key missing")
	}
	if ca.store == nil {
		return nil, fmt.Errorf("pki: no certificate store configured")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	now := ca.now()
	tmpl.NotBefore = now.Add(-backdate)
	tmpl.NotAfter = now.Add(validity)
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		// A certificate must not outlive its issuer.
		tmpl.NotAfter = ca.cert.NotAfter
	}
	if !tmpl.NotAfter.After(now) {
		return nil, fmt.Errorf("pki: CA certificate expired at %s", ca.cert.NotAfter.Format(time.RFC3339))
	}
	tmpl.SubjectKeyId = ski
	tmpl.AuthorityKeyId = ca.cert.SubjectKeyId
	tmpl.SignatureAlgorithm = x509.SHA256WithRSA

	var lastErr error
	for attempt := 0; attempt < maxSerialAttempts; attempt++ {
		serial, err := randomSerial()
		if err != nil {
			return nil, err
		}
		tmpl.SerialNumber = serial
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
		if err != nil {
			return nil, fmt.Errorf("pki: sign certificate: %w", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("pki: parse issued certificate: %w", err)
		}
		row := &core.Certificate{
			Serial:            core.SerialString(cert.SerialNumber),
			Fingerprint:       core.CertFingerprint(cert.Raw),
			Template:          opts.Template,
			Subject:           cert.Subject.String(),
			NotBefore:         cert.NotBefore.UTC(),
			NotAfter:          cert.NotAfter.UTC(),
			EnrollmentTokenID: opts.EnrollmentTokenID,
			DER:               cert.Raw,
			CreatedAt:         now,
		}
		err = ca.store.CreateCertificate(ctx, row)
		if err == nil {
			return cert, nil
		}
		if !errors.Is(err, core.ErrConflict) {
			return nil, fmt.Errorf("pki: record certificate: %w", err)
		}
		lastErr = err
	}
	return nil, fmt.Errorf("pki: could not allocate a unique serial after %d attempts: %w", maxSerialAttempts, lastErr)
}

// IssueTLSServer implements CA.
func (ca *LocalCA) IssueTLSServer(ctx context.Context, hosts []string) (tls.Certificate, error) {
	var clean []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		// Accept "[::1]" style IPv6 literals.
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
		if h != "" {
			clean = append(clean, h)
		}
	}
	if len(clean) == 0 {
		return tls.Certificate{}, invalid("IssueTLSServer: at least one host is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("pki: generate TLS key: %w", err)
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: clean[0]},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range clean {
		addHost(tmpl, h)
	}
	cert, err := ca.sign(ctx, tmpl, &key.PublicKey, MaxTLSServerValidity, IssueOptions{Template: core.CertTemplateTLSServer})
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{cert.Raw, ca.cert.Raw},
		PrivateKey:  key,
		Leaf:        cert,
	}, nil
}

// Verify implements CA.
func (ca *LocalCA) Verify(ctx context.Context, cert *x509.Certificate) error {
	if cert == nil {
		return unauthorized("no client certificate")
	}
	if ca.cert == nil {
		return unauthorized("CA not configured")
	}
	if err := cert.CheckSignatureFrom(ca.cert); err != nil {
		return unauthorized("certificate not issued by this CA: %v", err)
	}
	if cert.IsCA {
		return unauthorized("CA certificate presented as client identity")
	}
	now := ca.now()
	if now.Before(cert.NotBefore) {
		return unauthorized("certificate not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return unauthorized("certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	clientAuth := false
	for _, u := range cert.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			clientAuth = true
			break
		}
	}
	if !clientAuth {
		return unauthorized("certificate lacks clientAuth extended key usage")
	}
	if ca.store == nil {
		return unauthorized("no certificate store configured")
	}
	serial := core.SerialString(cert.SerialNumber)
	row, err := ca.store.GetCertificateBySerial(ctx, serial)
	if err != nil {
		// Only ErrUnauthorized is wrapped so callers never map this to 404/500.
		return unauthorized("certificate serial %s not recorded (%v)", serial, err)
	}
	if row.Fingerprint != "" && row.Fingerprint != core.CertFingerprint(cert.Raw) {
		return unauthorized("certificate serial %s fingerprint mismatch", serial)
	}
	if row.RevokedAt != nil {
		return unauthorized("certificate serial %s revoked at %s", serial, row.RevokedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// CertRevoker is the optional store capability used by LocalCA.Revoke
// (core.Store implements it).
type CertRevoker interface {
	RevokeCertificate(ctx context.Context, serial string, at time.Time) error
}

// Revoke marks cert revoked in the store. It fails if the store does not
// implement CertRevoker. Used by SCEP to roll back a renewal whose device
// binding failed.
func (ca *LocalCA) Revoke(ctx context.Context, cert *x509.Certificate) error {
	if cert == nil {
		return invalid("nil certificate")
	}
	r, ok := ca.store.(CertRevoker)
	if !ok {
		return fmt.Errorf("pki: certificate store cannot revoke")
	}
	if err := r.RevokeCertificate(ctx, core.SerialString(cert.SerialNumber), ca.now()); err != nil {
		return fmt.Errorf("pki: revoke certificate: %w", err)
	}
	return nil
}

// VerifyTemplate is Verify plus a check that the store records cert as
// issued from template tmpl (e.g. only apple-identity certificates may sign
// a SCEP RenewalReq). Any failure wraps core.ErrUnauthorized.
func (ca *LocalCA) VerifyTemplate(ctx context.Context, cert *x509.Certificate, tmpl core.CertTemplate) error {
	if err := ca.Verify(ctx, cert); err != nil {
		return err
	}
	row, err := ca.store.GetCertificateBySerial(ctx, core.SerialString(cert.SerialNumber))
	if err != nil {
		return unauthorized("certificate serial not recorded (%v)", err)
	}
	if row.Template != tmpl {
		return unauthorized("certificate template %q, want %q", row.Template, tmpl)
	}
	return nil
}
