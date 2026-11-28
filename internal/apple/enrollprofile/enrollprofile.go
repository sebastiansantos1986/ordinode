package enrollprofile

import (
	"crypto"
	"crypto/x509"
	"fmt"

	"mdm/internal/core"
)

// SCEPOptions describes the SCEP payload.
type SCEPOptions struct {
	URL        string // core.JoinURL(serverURL, core.PathSCEP)
	Name       string // CA identifier, e.g. "MDM CA" (default)
	Challenge  string // enrollment token secret
	CommonName string // subject CN of the identity cert (default "MDM Identity")
	KeySize    int    // default 2048
}

// Options configures Generate.
type Options struct {
	Identifier   string // top-level PayloadIdentifier, e.g. "com.example.mdm.enroll" (required)
	DisplayName  string // default "MDM Enrollment"
	Organization string
	Description  string

	ServerURL  string // core.JoinURL(base, core.PathAppleConnect) (required)
	CheckInURL string // core.JoinURL(base, core.PathAppleCheckin) (required)
	Topic      string // APNs topic from the push cert (required)

	SCEP SCEPOptions

	// AccessRights bitmask; 0 -> 8191 (all rights).
	AccessRights int
	// SignMessage enables the Mdm-Signature header. The server always sets
	// it to true.
	SignMessage bool
	// CheckOutWhenRemoved (server sets true).
	CheckOutWhenRemoved bool
	// ServerCapabilities, e.g. none for MVP.
	ServerCapabilities []string
	// RootCertificates are embedded as com.apple.security.root payloads
	// (our CA so the device trusts a self-issued TLS cert).
	RootCertificates []*x509.Certificate
}

// Generate returns the unsigned XML .mobileconfig. Missing required options
// -> error wrapping core.ErrInvalid.
func Generate(opts Options) ([]byte, error) {
	return nil, fmt.Errorf("enrollprofile.Generate: %w", core.ErrNotImplemented)
}

// Sign wraps profile in an attached CMS SignedData (cms.Sign) signed by
// cert/key with chain as extra certificates. Content-Type for download:
// "application/x-apple-aspen-config".
func Sign(profile []byte, cert *x509.Certificate, key crypto.Signer, chain []*x509.Certificate) ([]byte, error) {
	return nil, fmt.Errorf("enrollprofile.Sign: %w", core.ErrNotImplemented)
}
