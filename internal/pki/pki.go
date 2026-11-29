package pki

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// CertStore is the subset of core.Store used by the CA (core.Store satisfies it).
type CertStore interface {
	CreateCertificate(ctx context.Context, c *core.Certificate) error
	GetCertificateBySerial(ctx context.Context, serial string) (*core.Certificate, error)
}

// IssueOptions parameterises IssueFromCSR.
type IssueOptions struct {
	Template core.CertTemplate // required
	// EnrollmentTokenID is recorded on the core.Certificate row.
	EnrollmentTokenID string
	// CommonName overrides the CSR subject with CN=CommonName (Windows device certs).
	CommonName string
	// Validity overrides the template default when > 0.
	Validity time.Duration
}

// CA is the certificate authority used across the server. Implementations
// must be safe for concurrent use.
type CA interface {
	// Certificate returns the CA certificate.
	Certificate() *x509.Certificate
	// PrivateKey returns the CA RSA key (used by SCEP to decrypt PKCS#7
	// EnvelopedData and to sign CertRep, and to sign enrollment profiles).
	PrivateKey() *rsa.PrivateKey

	// IssueFromCSR verifies the CSR signature (csr.CheckSignature), builds a
	// certificate from opts.Template, signs it, records it in the store, and
	// returns it. Errors wrap core.ErrInvalid for bad CSRs/options.
	IssueFromCSR(ctx context.Context, csr *x509.CertificateRequest, opts IssueOptions) (*x509.Certificate, error)

	// IssueTLSServer creates a fresh ECDSA P-256 key and a CertTemplateTLSServer
	// certificate for hosts (DNS names or IPs); the returned tls.Certificate
	// chain is [leaf, CA]. Used by cmd/ordinode when TLS is enabled without
	// a configured certificate.
	IssueTLSServer(ctx context.Context, hosts []string) (tls.Certificate, error)

	// Verify checks that cert was issued by this CA (signature), is within its
	// validity period at now, has ExtKeyUsage ClientAuth, and is recorded in
	// the store and not revoked. Any failure -> error wrapping
	// core.ErrUnauthorized.
	Verify(ctx context.Context, cert *x509.Certificate) error
}

// Config configures LoadOrCreate.
type Config struct {
	// Dir holds ca.crt and ca.key; created (0700) if missing.
	Dir string
	// CommonName / Organization of a newly created CA (defaults "MDM Root CA" / "MDM").
	CommonName   string
	Organization string
	// KeyBits for a newly created CA key (default 3072; minimum 2048).
	KeyBits int
	// DeviceValidity default for device templates (default 365 days).
	DeviceValidity time.Duration
	// Clock (nil -> core.SystemClock{}).
	Clock core.Clock
	// Log receives warnings (e.g. a ca.key readable by group). nil ->
	// slog.Default().
	Log *slog.Logger
}

// Defaults and limits.
const (
	DefaultCommonName     = "MDM Root CA"
	DefaultOrganization   = "MDM"
	DefaultKeyBits        = 3072
	MinKeyBits            = 2048
	DefaultDeviceValidity = 365 * 24 * time.Hour
	// CAValidity is the lifetime of a newly created root CA.
	CAValidity = 10 * 365 * 24 * time.Hour
	// MaxTLSServerValidity caps CertTemplateTLSServer certificates.
	MaxTLSServerValidity = 825 * 24 * time.Hour
	// DefaultProfileSigningValidity is used by CertTemplateProfileSigning.
	DefaultProfileSigningValidity = 2 * 365 * 24 * time.Hour
	// backdate is subtracted from NotBefore to tolerate client clock skew.
	backdate = 5 * time.Minute
	// File names inside Config.Dir.
	CertFileName = "ca.crt"
	KeyFileName  = "ca.key"
)

// LocalCA is the file-backed CA implementation. It is immutable after
// construction and safe for concurrent use (provided the CertStore is).
type LocalCA struct {
	cert  *x509.Certificate
	key   *rsa.PrivateKey
	store CertStore
	cfg   Config
}

var _ CA = (*LocalCA)(nil)

// New wraps an existing CA certificate and key (used by tests and LoadOrCreate).
// cfg.Dir is ignored.
func New(cert *x509.Certificate, key *rsa.PrivateKey, store CertStore, cfg Config) *LocalCA {
	cfg = withDefaults(cfg)
	return &LocalCA{cert: cert, key: key, store: store, cfg: cfg}
}

func withDefaults(cfg Config) Config {
	if cfg.CommonName == "" {
		cfg.CommonName = DefaultCommonName
	}
	if cfg.Organization == "" {
		cfg.Organization = DefaultOrganization
	}
	if cfg.KeyBits == 0 {
		cfg.KeyBits = DefaultKeyBits
	}
	if cfg.DeviceValidity <= 0 {
		cfg.DeviceValidity = DefaultDeviceValidity
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return cfg
}

func (ca *LocalCA) Certificate() *x509.Certificate { return ca.cert }
func (ca *LocalCA) PrivateKey() *rsa.PrivateKey    { return ca.key }

func (ca *LocalCA) now() time.Time { return ca.cfg.Clock.Now().UTC() }

// ErrCAFilesIncomplete is returned by LoadOrCreate when only one of
// ca.crt / ca.key exists.
var ErrCAFilesIncomplete = errors.New("pki: only one of ca.crt / ca.key exists")

func invalid(format string, args ...any) error {
	return fmt.Errorf("pki: "+format+": %w", append(args, core.ErrInvalid)...)
}

func unauthorized(format string, args ...any) error {
	return fmt.Errorf("pki: "+format+": %w", append(args, core.ErrUnauthorized)...)
}
