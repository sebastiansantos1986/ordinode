package enroll

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// Certificate renewal (MS-MDE2 §3.5 / "Certificate Renewal" in the Windows
// MDM docs). The device renews automatically (ROBO) RenewPeriodDays before
// its MDM certificate expires: it POSTs a RequestSecurityToken with
// RequestType .../Renew to the enrollment service URL, authenticated by its
// CURRENT certificate over client TLS (no UsernameToken secret). The
// BinarySecurityToken is a PKCS#7 SignedData wrapping a PKCS#10 (ValueType
// ...#PKCS7) or a bare PKCS#10 (...#PKCS10). The answer is an RSTRC whose
// provisioning document only carries the CertificateStore (root + new
// device cert) and the APPLICATION PROVIDER-ID.

// Renewal window. Microsoft recommends starting 40-60 days before expiry and
// retrying every 4-5 days; the same values are advertised in the WAP
// document (CertificateStore/My/WSTEP/Renew) and the MS-XCEP policy
// (renewalPeriodSeconds), and validityPeriodSeconds matches
// pki.DefaultDeviceValidity.
const (
	RenewPeriodDays    = 60
	RenewRetryDays     = 4
	renewPeriodSeconds = RenewPeriodDays * 24 * 60 * 60
)

var policyValiditySeconds = int64(pki.DefaultDeviceValidity / time.Second)

const valueTypePKCS7Suffix = "#PKCS7"

// certDiscarder is an optional EnrollmentService extension that revokes a
// certificate issued for a renewal that then failed. core.WindowsEnroll and
// core.RenewCertificate both revoke the new certificate on failure by
// themselves (and export no discard method), so this is only a hook for
// other EnrollmentService implementations. Asserted at run time.
type certDiscarder interface {
	DiscardCertificate(ctx context.Context, cert *x509.Certificate) error
}

// discard revokes an issued certificate that ended up unused (orphan).
func (s *Server) discard(ctx context.Context, cert *x509.Certificate, why error) {
	if cert == nil {
		return
	}
	d, ok := s.cfg.Enrollments.(certDiscarder)
	if !ok {
		// core.RenewCertificate revokes it itself on failure.
		s.log.Debug("renewal failed; certificate revocation left to the enrollment service", "cert_serial", core.SerialString(cert.SerialNumber), "cause", why)
		return
	}
	if err := d.DiscardCertificate(context.WithoutCancel(ctx), cert); err != nil {
		s.log.Error("discarding unbound certificate failed", "cert_serial", core.SerialString(cert.SerialNumber), "err", err)
		return
	}
	s.log.Info("discarded unbound certificate", "cert_serial", core.SerialString(cert.SerialNumber), "cause", why)
}

func isRenew(requestType string) bool {
	return strings.HasSuffix(strings.TrimSpace(requestType), "/Renew")
}

// renew runs the WSTEP renewal flow and returns the s:Body of the RSTRC.
func (s *Server) renew(r *http.Request, env *envelope) (string, *soapFault) {
	ctx := r.Context()
	rst := env.Body.RST

	// 1. The current device certificate (TLS or trusted proxy header).
	old, err := s.cfg.ClientCerts.ClientCert(r)
	if err != nil {
		return "", newFault(faultAuthentication, "A valid device certificate is required for renewal.",
			fmt.Errorf("renew: %v: %w", err, core.ErrUnauthorized))
	}
	if err := s.cfg.CA.Verify(ctx, old); err != nil {
		return "", newFault(faultAuthentication, "The device certificate is not valid.",
			fmt.Errorf("renew: %w: %w", err, core.ErrUnauthorized))
	}
	identifier := strings.TrimSpace(old.Subject.CommonName)
	if identifier == "" {
		return "", newFault(faultAuthentication, "The device certificate is not valid.",
			fmt.Errorf("renew: certificate without CN: %w", core.ErrUnauthorized))
	}
	if id := contextItems(rst.ContextItems)["DeviceID"]; id != "" && !strings.EqualFold(id, identifier) {
		return "", newFault(faultAuthentication, "The device certificate does not belong to this device.",
			fmt.Errorf("renew: DeviceID %q != certificate CN %q: %w", id, identifier, core.ErrUnauthorized))
	}

	// 2. The new key's request.
	csr, f := parseRequestToken(rst.BinarySecurityToken)
	if f != nil {
		return "", f
	}

	// 3. Issue, then bind (core checks the old cert is bound to an
	// enrolled Windows device and revokes it).
	cert, err := s.cfg.CA.IssueFromCSR(ctx, csr, pki.IssueOptions{
		Template:   core.CertTemplateWindowsDevice,
		CommonName: identifier,
	})
	if err != nil {
		if errors.Is(err, core.ErrInvalid) {
			return "", newFault(faultMessageFormat, "The certificate request was rejected.", err)
		}
		return "", newFault(faultEnrollmentServer, "Certificate issuance failed.", err)
	}
	if cert == nil {
		return "", newFault(faultEnrollmentServer, "Certificate issuance failed.", errors.New("IssueFromCSR returned nil"))
	}
	dev, err := s.cfg.Enrollments.RenewCertificate(ctx, core.PlatformWindows, core.CertFingerprint(old.Raw), cert)
	if err != nil {
		s.discard(ctx, cert, err)
		return "", authFault(err)
	}
	enrollmentType := ""
	if dev != nil && dev.Windows != nil {
		enrollmentType = dev.Windows.EnrollmentType
	}
	doc, err := buildRenewalDoc(s.cfg.CA.Certificate(), cert, enrollmentType, s.cfg.ProviderID)
	if err != nil {
		return "", newFault(faultEnrollmentServer, "Provisioning document could not be built.", err)
	}
	devID := ""
	if dev != nil {
		devID = dev.ID
	}
	s.log.Info("windows device certificate renewed", "device_id", devID, "identifier", identifier,
		"old_serial", core.SerialString(old.SerialNumber), "cert_serial", core.SerialString(cert.SerialNumber),
		"not_after", cert.NotAfter)
	return rstrcBody(doc), nil
}

// rstrcBody wraps a provisioning document in the RSTRC s:Body.
func rstrcBody(doc []byte) string {
	return `<s:Body>` +
		`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
		`<RequestSecurityTokenResponse>` +
		`<TokenType>` + tokenTypeDeviceEnrollment + `</TokenType>` +
		`<DispositionMessage xmlns="` + nsEnrollment + `"></DispositionMessage>` +
		`<RequestedSecurityToken>` +
		`<BinarySecurityToken ValueType="` + valueTypeProvisionDoc + `" EncodingType="` + encodingTypeBase64 + `" xmlns="` + nsWSSecExt + `">` +
		base64.StdEncoding.EncodeToString(doc) +
		`</BinarySecurityToken>` +
		`</RequestedSecurityToken>` +
		`<RequestID xmlns="` + nsEnrollment + `">0</RequestID>` +
		`</RequestSecurityTokenResponse>` +
		`</RequestSecurityTokenResponseCollection></s:Body>`
}

// parseRequestToken decodes a PKCS#10 or PKCS#7-wrapped PKCS#10 token.
func parseRequestToken(bst *binarySecurityToken) (*x509.CertificateRequest, *soapFault) {
	if bst == nil || strings.TrimSpace(bst.Value) == "" {
		return nil, newFault(faultMessageFormat, "BinarySecurityToken missing.", errMessageFormat)
	}
	vt := strings.TrimSpace(bst.ValueType)
	switch {
	case vt == "", strings.HasSuffix(vt, valueTypePKCS10Suffix):
		return parseCSR(bst)
	case strings.HasSuffix(vt, valueTypePKCS7Suffix):
	default:
		return nil, newFault(faultMessageFormat, "Unsupported BinarySecurityToken ValueType.", errors.New("value type "+vt))
	}
	der, err := decodeBase64(bst.Value)
	if err != nil {
		return nil, newFault(faultMessageFormat, "BinarySecurityToken is not valid base64.", err)
	}
	// Some clients base64-encode the PKCS#7 a second time.
	if len(der) > 0 && der[0] != 0x30 {
		if inner, err := decodeBase64(string(der)); err == nil {
			der = inner
		}
	}
	inner, err := pkcs7Content(der)
	if err != nil {
		return nil, newFault(faultMessageFormat, "BinarySecurityToken is not a valid PKCS#7 request.", err)
	}
	return parseCSR(&binarySecurityToken{ValueType: valueTypePKCS10Suffix, Value: base64.StdEncoding.EncodeToString(inner)})
}

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// pkcs7Content returns the encapsulated content (the PKCS#10) of a
// PKCS#7/CMS SignedData. The signature is not checked: the request is
// authenticated by the TLS client certificate, and the CSR's own signature
// proves possession of the new key.
func pkcs7Content(der []byte) ([]byte, error) {
	// encoding/asn1 keeps an explicitly tagged RawValue's [0] wrapper in
	// FullBytes, so .Bytes is the inner element's full encoding.
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("pkcs7: content info: %v", err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("pkcs7: content type %v is not signedData", ci.ContentType)
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo struct {
			EContentType asn1.ObjectIdentifier
			EContent     asn1.RawValue `asn1:"explicit,optional,tag:0"`
		}
		Rest []asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("pkcs7: signed data: %v", err)
	}
	ec := sd.EncapContentInfo.EContent
	if len(ec.FullBytes) == 0 {
		return nil, errors.New("pkcs7: no encapsulated content")
	}
	// eContent is an OCTET STRING (possibly constructed, BER): collect it.
	content, err := octets(ec.Bytes)
	if err != nil {
		return nil, err
	}
	return content, nil
}

// octets parses one (primitive or constructed) OCTET STRING.
func octets(b []byte) ([]byte, error) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	if err != nil {
		return nil, fmt.Errorf("pkcs7: eContent: %v", err)
	}
	if len(rest) != 0 || v.Class != asn1.ClassUniversal || v.Tag != asn1.TagOctetString {
		return nil, errors.New("pkcs7: eContent is not an OCTET STRING")
	}
	if !v.IsCompound {
		return v.Bytes, nil
	}
	var out []byte
	for in := v.Bytes; len(in) > 0; {
		var part asn1.RawValue
		r, err := asn1.Unmarshal(in, &part)
		if err != nil || part.Tag != asn1.TagOctetString || part.IsCompound {
			return nil, errors.New("pkcs7: malformed constructed eContent")
		}
		out = append(out, part.Bytes...)
		in = r
	}
	return out, nil
}

// renewCharacteristic returns the CertificateStore/My/WSTEP/Renew parameters.
func renewCharacteristic() characteristic {
	return characteristic{Type: "WSTEP", Characteristics: []characteristic{{
		Type: "Renew",
		Parms: []parm{
			{Name: "ROBOSupport", Value: "true", Datatype: "boolean"},
			{Name: "RenewPeriod", Value: strconv.Itoa(RenewPeriodDays), Datatype: "integer"},
			{Name: "RetryInterval", Value: strconv.Itoa(RenewRetryDays), Datatype: "integer"},
		},
	}}}
}
