package enroll

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Defaults applied by New and BuildProvisioningDoc.
const (
	DefaultProviderID          = "mdm"
	DefaultOrganization        = "MDM"
	DefaultPollIntervalMinutes = 60
)

// wap-provisioningdoc model (no namespaces).
type wapProvisioningDoc struct {
	XMLName         xml.Name         `xml:"wap-provisioningdoc"`
	Version         string           `xml:"version,attr"`
	Characteristics []characteristic `xml:"characteristic"`
}

type characteristic struct {
	Type            string           `xml:"type,attr"`
	Parms           []parm           `xml:"parm"`
	Characteristics []characteristic `xml:"characteristic"`
}

type parm struct {
	Name     string `xml:"name,attr"`
	Value    string `xml:"value,attr,omitempty"`
	Datatype string `xml:"datatype,attr,omitempty"`
}

// Thumbprint returns the uppercase hex SHA-1 of a certificate's DER, the
// form used by the Windows CertificateStore CSP.
func Thumbprint(cert *x509.Certificate) string {
	sum := sha1.Sum(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// certStoreFor returns "System" for device enrollments and "User" otherwise.
func certStoreFor(enrollmentType string) string {
	if strings.EqualFold(strings.TrimSpace(enrollmentType), "Device") {
		return "System"
	}
	return "User"
}

// percentEncode escapes everything except RFC 3986 unreserved characters
// (used inside SSLCLIENTCERTSEARCHCRITERIA, e.g. "=" -> %3D).
func percentEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0xf])
		}
	}
	return b.String()
}

// BuildProvisioningDoc returns the wap-provisioningdoc XML (UTF-8, with XML
// declaration) described in the package documentation.
func BuildProvisioningDoc(opts ProvisioningOptions) ([]byte, error) {
	return buildProvisioningDoc(opts, "")
}

// buildProvisioningDoc additionally sets the DMClient UPN when upn != ""
// (ProvisioningOptions has no field for it).
func buildProvisioningDoc(opts ProvisioningOptions, upn string) ([]byte, error) {
	var missing []string
	if opts.CACert == nil || len(opts.CACert.Raw) == 0 {
		missing = append(missing, "CACert")
	}
	if opts.DeviceCert == nil || len(opts.DeviceCert.Raw) == 0 {
		missing = append(missing, "DeviceCert")
	}
	if strings.TrimSpace(opts.DeviceID) == "" {
		missing = append(missing, "DeviceID")
	}
	if strings.TrimSpace(opts.ManagementURL) == "" {
		missing = append(missing, "ManagementURL")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("enroll.BuildProvisioningDoc: missing %s: %w", strings.Join(missing, ", "), core.ErrInvalid)
	}
	if opts.PollIntervalMinutes < 0 {
		return nil, fmt.Errorf("enroll.BuildProvisioningDoc: negative PollIntervalMinutes: %w", core.ErrInvalid)
	}
	providerID := opts.ProviderID
	if providerID == "" {
		providerID = DefaultProviderID
	}
	org := opts.Organization
	if org == "" {
		org = DefaultOrganization
	}
	poll := opts.PollIntervalMinutes
	if poll == 0 {
		poll = DefaultPollIntervalMinutes
	}
	store := certStoreFor(opts.EnrollmentType)

	certStore := characteristic{
		Type: "CertificateStore",
		Characteristics: []characteristic{
			{Type: "Root", Characteristics: []characteristic{{
				Type: "System",
				Characteristics: []characteristic{{
					Type:  Thumbprint(opts.CACert),
					Parms: []parm{{Name: "EncodedCertificate", Value: base64.StdEncoding.EncodeToString(opts.CACert.Raw)}},
				}},
			}}},
			{Type: "My", Characteristics: []characteristic{{
				Type: store,
				Characteristics: []characteristic{
					{
						Type:  Thumbprint(opts.DeviceCert),
						Parms: []parm{{Name: "EncodedCertificate", Value: base64.StdEncoding.EncodeToString(opts.DeviceCert.Raw)}},
					},
					{Type: "PrivateKeyContainer"},
				},
			}, renewCharacteristic()}},
		},
	}

	application := characteristic{
		Type: "APPLICATION",
		Parms: []parm{
			{Name: "APPID", Value: "w7"},
			{Name: "PROVIDER-ID", Value: providerID},
			{Name: "NAME", Value: org},
			{Name: "ADDR", Value: opts.ManagementURL},
			{Name: "CONNRETRYFREQ", Value: "6"},
			{Name: "INITIALBACKOFFTIME", Value: "30000"},
			{Name: "MAXBACKOFFTIME", Value: "120000"},
			{Name: "BACKCOMPATRETRYDISABLED"},
			{Name: "DEFAULTENCODING", Value: "application/vnd.syncml.dm+xml"},
			{Name: "SSLCLIENTCERTSEARCHCRITERIA", Value: "Subject=" + percentEncode("CN="+opts.DeviceID) + "&Stores=MY%5C" + store},
		},
		Characteristics: []characteristic{
			{Type: "APPAUTH", Parms: []parm{
				{Name: "AAUTHLEVEL", Value: "CLIENT"},
				{Name: "AAUTHTYPE", Value: "DIGEST"},
				{Name: "AAUTHSECRET", Value: "dummy"},
				{Name: "AAUTHDATA", Value: "nonce"},
			}},
			{Type: "APPAUTH", Parms: []parm{
				{Name: "AAUTHLEVEL", Value: "APPSRV"},
				{Name: "AAUTHTYPE", Value: "BASIC"},
				{Name: "AAUTHNAME", Value: "dummy"},
				{Name: "AAUTHSECRET", Value: "dummy"},
			}},
		},
	}

	var providerParms []parm
	if opts.DeviceName != "" {
		providerParms = append(providerParms, parm{Name: "EntDeviceName", Value: opts.DeviceName, Datatype: "string"})
	}
	if upn != "" {
		providerParms = append(providerParms, parm{Name: "UPN", Value: upn, Datatype: "string"})
	}
	pollParms := []parm{
		{Name: "NumberOfFirstRetries", Value: "8", Datatype: "integer"},
		{Name: "IntervalForFirstSetOfRetries", Value: "15", Datatype: "integer"},
		{Name: "NumberOfSecondRetries", Value: "5", Datatype: "integer"},
		{Name: "IntervalForSecondSetOfRetries", Value: "60", Datatype: "integer"},
		{Name: "NumberOfRemainingScheduledRetries", Value: "0", Datatype: "integer"},
		{Name: "IntervalForRemainingScheduledRetries", Value: strconv.Itoa(poll), Datatype: "integer"},
		{Name: "PollOnLogin", Value: "true", Datatype: "boolean"},
	}
	dmClient := characteristic{
		Type: "DMClient",
		Characteristics: []characteristic{{
			Type: "Provider",
			Characteristics: []characteristic{{
				Type:            providerID,
				Parms:           providerParms,
				Characteristics: []characteristic{{Type: "Poll", Parms: pollParms}},
			}},
		}},
	}

	doc := wapProvisioningDoc{
		Version:         "1.1",
		Characteristics: []characteristic{certStore, application, dmClient},
	}
	out, err := xml.Marshal(doc)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("enroll.BuildProvisioningDoc: marshal"), err)
	}
	return append([]byte(xml.Header), out...), nil
}

// buildRenewalDoc returns the provisioning document answering a WSTEP
// renewal: only the CertificateStore (root + renewed device certificate,
// with the renewal settings) and the APPLICATION PROVIDER-ID, as in the
// Windows MDM "Certificate Renewal" response example.
func buildRenewalDoc(caCert, deviceCert *x509.Certificate, enrollmentType, providerID string) ([]byte, error) {
	if caCert == nil || deviceCert == nil {
		return nil, fmt.Errorf("enroll.buildRenewalDoc: missing certificate: %w", core.ErrInvalid)
	}
	if providerID == "" {
		providerID = DefaultProviderID
	}
	store := certStoreFor(enrollmentType)
	doc := wapProvisioningDoc{
		Version: "1.1",
		Characteristics: []characteristic{
			{Type: "CertificateStore", Characteristics: []characteristic{
				{Type: "Root", Characteristics: []characteristic{{
					Type: "System",
					Characteristics: []characteristic{{
						Type:  Thumbprint(caCert),
						Parms: []parm{{Name: "EncodedCertificate", Value: base64.StdEncoding.EncodeToString(caCert.Raw)}},
					}},
				}}},
				{Type: "My", Characteristics: []characteristic{{
					Type: store,
					Characteristics: []characteristic{{
						Type:            Thumbprint(deviceCert),
						Parms:           []parm{{Name: "EncodedCertificate", Value: base64.StdEncoding.EncodeToString(deviceCert.Raw)}},
						Characteristics: []characteristic{{Type: "PrivateKeyContainer"}},
					}},
				}, renewCharacteristic()}},
			}},
			{Type: "APPLICATION", Parms: []parm{{Name: "PROVIDER-ID", Value: providerID}}},
		},
	}
	out, err := xml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("enroll.buildRenewalDoc: marshal: %w", err)
	}
	return append([]byte(xml.Header), out...), nil
}
