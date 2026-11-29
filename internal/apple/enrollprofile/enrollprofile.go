package enrollprofile

import (
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
)

// ContentType is the MIME type of a (signed or unsigned) .mobileconfig.
const ContentType = "application/x-apple-aspen-config"

// Defaults applied by Generate.
const (
	DefaultDisplayName  = "MDM Enrollment"
	DefaultSCEPName     = "MDM CA"
	DefaultCommonName   = "MDM Identity"
	DefaultKeySize      = 2048
	DefaultAccessRights = 8191 // all rights (bits 0..12)
)

// Payload type strings.
const (
	PayloadTypeConfiguration = "Configuration"
	PayloadTypeSCEP          = "com.apple.security.scep"
	PayloadTypeMDM           = "com.apple.mdm"
	PayloadTypeRoot          = "com.apple.security.root"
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

// payloadHeader holds the keys common to every payload.
type payloadHeader struct {
	PayloadType         string `plist:"PayloadType"`
	PayloadVersion      int    `plist:"PayloadVersion"`
	PayloadIdentifier   string `plist:"PayloadIdentifier"`
	PayloadUUID         string `plist:"PayloadUUID"`
	PayloadDisplayName  string `plist:"PayloadDisplayName,omitempty"`
	PayloadDescription  string `plist:"PayloadDescription,omitempty"`
	PayloadOrganization string `plist:"PayloadOrganization,omitempty"`
}

type profile struct {
	payloadHeader
	PayloadScope             string `plist:"PayloadScope"`
	PayloadRemovalDisallowed bool   `plist:"PayloadRemovalDisallowed"`
	PayloadContent           []any  `plist:"PayloadContent"`
}

type rootPayload struct {
	payloadHeader
	PayloadCertificateFileName string `plist:"PayloadCertificateFileName"`
	PayloadContent             []byte `plist:"PayloadContent"`
}

type scepContent struct {
	URL        string       `plist:"URL"`
	Name       string       `plist:"Name"`
	Subject    [][][]string `plist:"Subject"`
	Challenge  string       `plist:"Challenge"`
	Keysize    int          `plist:"Keysize"`
	KeyType    string       `plist:"Key Type"`
	KeyUsage   int          `plist:"Key Usage"`
	Retries    int          `plist:"Retries"`
	RetryDelay int          `plist:"RetryDelay"`
}

type scepPayload struct {
	payloadHeader
	PayloadContent scepContent `plist:"PayloadContent"`
}

type mdmPayload struct {
	payloadHeader
	IdentityCertificateUUID string   `plist:"IdentityCertificateUUID"`
	Topic                   string   `plist:"Topic"`
	ServerURL               string   `plist:"ServerURL"`
	CheckInURL              string   `plist:"CheckInURL"`
	SignMessage             bool     `plist:"SignMessage"`
	AccessRights            int      `plist:"AccessRights"`
	CheckOutWhenRemoved     bool     `plist:"CheckOutWhenRemoved"`
	ServerCapabilities      []string `plist:"ServerCapabilities,omitempty"`
}

// Generate returns the unsigned XML .mobileconfig. Missing required options
// -> error wrapping core.ErrInvalid.
//
// The top-level PayloadUUID is random; sub-payload UUIDs are derived
// deterministically from Identifier (name-based UUID), so repeated
// downloads of the same enrollment profile carry the same SCEP/MDM payload
// UUIDs.
func Generate(opts Options) ([]byte, error) {
	if err := validate(&opts); err != nil {
		return nil, err
	}
	id := opts.Identifier

	scepID := id + ".scep"
	scepUUID := stableUUID(scepID)
	content := make([]any, 0, len(opts.RootCertificates)+2)

	for i, c := range opts.RootCertificates {
		rid := id + ".root." + strconv.Itoa(i)
		name := c.Subject.CommonName
		if name == "" {
			name = "Root CA " + strconv.Itoa(i)
		}
		content = append(content, rootPayload{
			payloadHeader: payloadHeader{
				PayloadType:         PayloadTypeRoot,
				PayloadVersion:      1,
				PayloadIdentifier:   rid,
				PayloadUUID:         stableUUID(rid + "\x00" + string(c.Raw)),
				PayloadDisplayName:  name,
				PayloadDescription:  "Installs the root certificate " + name,
				PayloadOrganization: opts.Organization,
			},
			PayloadCertificateFileName: fileName(name) + ".cer",
			PayloadContent:             c.Raw,
		})
	}

	content = append(content, scepPayload{
		payloadHeader: payloadHeader{
			PayloadType:         PayloadTypeSCEP,
			PayloadVersion:      1,
			PayloadIdentifier:   scepID,
			PayloadUUID:         scepUUID,
			PayloadDisplayName:  "Device Identity (SCEP)",
			PayloadDescription:  "Requests the device identity certificate",
			PayloadOrganization: opts.Organization,
		},
		PayloadContent: scepContent{
			URL:        opts.SCEP.URL,
			Name:       opts.SCEP.Name,
			Subject:    [][][]string{{{"CN", opts.SCEP.CommonName}}},
			Challenge:  opts.SCEP.Challenge,
			Keysize:    opts.SCEP.KeySize,
			KeyType:    "RSA",
			KeyUsage:   5, // signing | encryption
			Retries:    3,
			RetryDelay: 10,
		},
	})

	mdmID := id + ".mdm"
	content = append(content, mdmPayload{
		payloadHeader: payloadHeader{
			PayloadType:         PayloadTypeMDM,
			PayloadVersion:      1,
			PayloadIdentifier:   mdmID,
			PayloadUUID:         stableUUID(mdmID),
			PayloadDisplayName:  "Mobile Device Management",
			PayloadDescription:  "Enrolls this device in mobile device management",
			PayloadOrganization: opts.Organization,
		},
		IdentityCertificateUUID: scepUUID,
		Topic:                   opts.Topic,
		ServerURL:               opts.ServerURL,
		CheckInURL:              opts.CheckInURL,
		SignMessage:             opts.SignMessage,
		AccessRights:            opts.AccessRights,
		CheckOutWhenRemoved:     opts.CheckOutWhenRemoved,
		ServerCapabilities:      opts.ServerCapabilities,
	})

	p := profile{
		payloadHeader: payloadHeader{
			PayloadType:         PayloadTypeConfiguration,
			PayloadVersion:      1,
			PayloadIdentifier:   id,
			PayloadUUID:         strings.ToUpper(core.NewID()),
			PayloadDisplayName:  opts.DisplayName,
			PayloadDescription:  opts.Description,
			PayloadOrganization: opts.Organization,
		},
		PayloadScope:   "System",
		PayloadContent: content,
	}
	out, err := plist.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("enrollprofile: encode profile: %w", err)
	}
	return out, nil
}

// validate checks required options and fills defaults in place.
func validate(o *Options) error {
	invalid := func(format string, a ...any) error {
		return fmt.Errorf("enrollprofile: "+format+": %w", append(a, core.ErrInvalid)...)
	}
	o.Identifier = strings.TrimSpace(o.Identifier)
	switch {
	case o.Identifier == "":
		return invalid("Identifier is required")
	case o.Topic == "":
		return invalid("Topic is required")
	case o.SCEP.Challenge == "":
		return invalid("SCEP.Challenge is required")
	}
	for _, u := range []struct{ name, v string }{
		{"ServerURL", o.ServerURL}, {"CheckInURL", o.CheckInURL}, {"SCEP.URL", o.SCEP.URL},
	} {
		if u.v == "" {
			return invalid("%s is required", u.name)
		}
		pu, err := url.Parse(u.v)
		if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
			return invalid("%s %q is not an absolute http(s) URL", u.name, u.v)
		}
	}
	if o.DisplayName == "" {
		o.DisplayName = DefaultDisplayName
	}
	if o.SCEP.Name == "" {
		o.SCEP.Name = DefaultSCEPName
	}
	if o.SCEP.CommonName == "" {
		o.SCEP.CommonName = DefaultCommonName
	}
	switch o.SCEP.KeySize {
	case 0:
		o.SCEP.KeySize = DefaultKeySize
	case 1024, 2048, 4096:
	default:
		return invalid("SCEP.KeySize %d not one of 1024, 2048, 4096", o.SCEP.KeySize)
	}
	switch {
	case o.AccessRights == 0:
		o.AccessRights = DefaultAccessRights
	case o.AccessRights < 0 || o.AccessRights > DefaultAccessRights:
		return invalid("AccessRights %d out of range 1..%d", o.AccessRights, DefaultAccessRights)
	}
	for i, c := range o.RootCertificates {
		if c == nil || len(c.Raw) == 0 {
			return invalid("RootCertificates[%d] is empty", i)
		}
	}
	return nil
}

// stableUUID returns an uppercase name-based (version 5 layout, SHA-1)
// UUID for name, so payload UUIDs are stable across generations.
func stableUUID(name string) string {
	// Fixed namespace for this package (random, generated once).
	ns := [16]byte{0x6b, 0x2e, 0x51, 0x0d, 0x8a, 0x3f, 0x4c, 0x1e, 0x9d, 0x47, 0x2f, 0xa0, 0x5c, 0x13, 0xe8, 0x76}
	h := sha1.New()
	h.Write(ns[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)
	var u [16]byte
	copy(u[:], sum)
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]))
}

func fileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "root"
	}
	return b.String()
}

// Sign wraps profile in an attached CMS SignedData (cms.Sign) signed by
// cert/key with chain as extra certificates. Content-Type for download:
// "application/x-apple-aspen-config".
func Sign(profile []byte, cert *x509.Certificate, key crypto.Signer, chain []*x509.Certificate) ([]byte, error) {
	if len(profile) == 0 {
		return nil, fmt.Errorf("enrollprofile: empty profile: %w", core.ErrInvalid)
	}
	if cert == nil || key == nil {
		return nil, fmt.Errorf("enrollprofile: signing certificate and key required: %w", core.ErrInvalid)
	}
	extra := make([]*x509.Certificate, 0, len(chain))
	for _, c := range chain {
		if c != nil && !c.Equal(cert) {
			extra = append(extra, c)
		}
	}
	der, err := cms.Sign(profile, cert, key, &cms.SignOptions{ExtraCertificates: extra})
	if err != nil {
		return nil, fmt.Errorf("enrollprofile: sign profile: %w", err)
	}
	return der, nil
}
