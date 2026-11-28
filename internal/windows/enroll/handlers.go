package enroll

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mdm/internal/core"
	"mdm/internal/pki"
)

// maxEnrollmentVersion is the highest EnrollmentVersion we answer with.
const maxEnrollmentVersion = 4.0

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// fail logs f and writes it as a SOAP fault.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, rc replyContext, op string, f *soapFault) {
	level := s.log.Warn
	if f.Type == faultEnrollmentServer {
		level = s.log.Error
	}
	level("enrollment request failed", "op", op, "fault", string(f.Type), "activity_id", rc.ActivityID,
		"remote", r.RemoteAddr, "error", f.Error())
	writeFault(w, rc, f)
}

// parseRequest reads the envelope; on failure it writes a MessageFormat
// fault and returns nil.
func (s *Server) parseRequest(w http.ResponseWriter, r *http.Request, op string) *envelope {
	env, err := readEnvelope(r)
	if err != nil {
		s.fail(w, r, newReplyContext(nil), op, newFault(faultMessageFormat, "The request could not be parsed.", err))
		return nil
	}
	return env
}

// ---------------------------------------------------------------------------
// Discovery

func (s *Server) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		w.WriteHeader(http.StatusOK)
		return
	case http.MethodPost:
	default:
		methodNotAllowed(w, "GET, POST")
		return
	}
	env := s.parseRequest(w, r, "discover")
	if env == nil {
		return
	}
	rc := newReplyContext(env)
	if env.Body.Discover == nil {
		s.fail(w, r, rc, "discover", newFault(faultMessageFormat, "Discover element missing.", errMessageFormat))
		return
	}
	req := env.Body.Discover.Request
	version := negotiateVersion(req.RequestVersion)
	s.log.Info("windows discovery", "email", strings.TrimSpace(req.EmailAddress),
		"request_version", strings.TrimSpace(req.RequestVersion), "enrollment_version", version,
		"device_type", strings.TrimSpace(req.DeviceType), "app_version", strings.TrimSpace(req.ApplicationVersion),
		"os_edition", strings.TrimSpace(req.OSEdition), "auth_policies", req.AuthPolicies)

	body := `<s:Body xmlns:xsi="` + nsXSI + `" xmlns:xsd="` + nsXSD + `">` +
		`<DiscoverResponse xmlns="` + nsDiscovery + `"><DiscoverResult>` +
		`<AuthPolicy>OnPremise</AuthPolicy>` +
		`<EnrollmentVersion>` + esc(version) + `</EnrollmentVersion>` +
		`<EnrollmentPolicyServiceUrl>` + esc(core.JoinURL(s.cfg.ServerURL, core.PathWindowsPolicy)) + `</EnrollmentPolicyServiceUrl>` +
		`<EnrollmentServiceUrl>` + esc(core.JoinURL(s.cfg.ServerURL, core.PathWindowsEnrollment)) + `</EnrollmentServiceUrl>` +
		`</DiscoverResult></DiscoverResponse></s:Body>`
	writeEnvelope(w, http.StatusOK, actionDiscoverResponse, rc, "", body)
}

// negotiateVersion returns the requested version capped at 4.0 ("4.0" when
// missing or unparsable).
func negotiateVersion(requested string) string {
	requested = strings.TrimSpace(requested)
	v, err := strconv.ParseFloat(requested, 64)
	if err != nil || v <= 0 || v >= maxEnrollmentVersion {
		return "4.0"
	}
	return requested
}

// ---------------------------------------------------------------------------
// Policy (MS-XCEP)

func (s *Server) servePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	env := s.parseRequest(w, r, "get_policies")
	if env == nil {
		return
	}
	rc := newReplyContext(env)
	if env.Body.GetPolicies == nil {
		s.fail(w, r, rc, "get_policies", newFault(faultMessageFormat, "GetPolicies element missing.", errMessageFormat))
		return
	}
	ut, f := usernameTokenOf(env)
	if f != nil {
		s.fail(w, r, rc, "get_policies", f)
		return
	}
	tok, f := s.checkToken(r, ut)
	if f != nil {
		s.fail(w, r, rc, "get_policies", f)
		return
	}
	s.log.Info("windows get policies", "token_id", tok.ID, "username", strings.TrimSpace(ut.Username))
	writeEnvelope(w, http.StatusOK, actionGetPoliciesResponse, rc, "", policyBody)
}

// policyBody is the GetPoliciesResponse body: one policy, minimal key
// length 2048, SHA-256 hash (oID reference 0).
const policyBody = `<s:Body xmlns:xsi="` + nsXSI + `" xmlns:xsd="` + nsXSD + `">` +
	`<GetPoliciesResponse xmlns="` + nsPolicy + `">` +
	`<response>` +
	`<policyID></policyID>` +
	`<policyFriendlyName xsi:nil="true"></policyFriendlyName>` +
	`<nextUpdateHours xsi:nil="true"></nextUpdateHours>` +
	`<policiesNotChanged xsi:nil="true"></policiesNotChanged>` +
	`<policies><policy>` +
	`<policyOIDReference>0</policyOIDReference>` +
	`<cAs xsi:nil="true"></cAs>` +
	`<attributes>` +
	`<commonName>MDMDeviceEnrollment</commonName>` +
	`<policySchema>3</policySchema>` +
	`<certificateValidity><validityPeriodSeconds>31536000</validityPeriodSeconds><renewalPeriodSeconds>2592000</renewalPeriodSeconds></certificateValidity>` +
	`<permission><enroll>true</enroll><autoEnroll>false</autoEnroll></permission>` +
	`<privateKeyAttributes>` +
	`<minimalKeyLength>2048</minimalKeyLength>` +
	`<keySpec>0</keySpec>` +
	`<keyUsageProperty xsi:nil="true"></keyUsageProperty>` +
	`<permissions xsi:nil="true"></permissions>` +
	`<algorithmOIDReference xsi:nil="true"></algorithmOIDReference>` +
	`<cryptoProviders xsi:nil="true"></cryptoProviders>` +
	`</privateKeyAttributes>` +
	`<revision><majorRevision>101</majorRevision><minorRevision>0</minorRevision></revision>` +
	`<supersededPolicies xsi:nil="true"></supersededPolicies>` +
	`<privateKeyFlags>0</privateKeyFlags>` +
	`<subjectNameFlags>0</subjectNameFlags>` +
	`<enrollmentFlags xsi:nil="true"></enrollmentFlags>` +
	`<generalFlags xsi:nil="true"></generalFlags>` +
	`<hashAlgorithmOIDReference>0</hashAlgorithmOIDReference>` +
	`<rARequirements xsi:nil="true"></rARequirements>` +
	`<keyArchivalAttributes xsi:nil="true"></keyArchivalAttributes>` +
	`<extensions xsi:nil="true"></extensions>` +
	`</attributes>` +
	`</policy></policies>` +
	`</response>` +
	`<cAs xsi:nil="true"></cAs>` +
	`<oIDs><oID>` +
	`<value>2.16.840.1.101.3.4.2.1</value>` +
	`<group>1</group>` +
	`<oIDReferenceID>0</oIDReferenceID>` +
	`<defaultName>szOID_NIST_sha256</defaultName>` +
	`</oID></oIDs>` +
	`</GetPoliciesResponse></s:Body>`

// ---------------------------------------------------------------------------
// Credentials

func usernameTokenOf(env *envelope) (*usernameToken, *soapFault) {
	sec := env.Header.Security
	if sec == nil || sec.UsernameToken == nil {
		return nil, newFault(faultInvalidSecurity, "WS-Security UsernameToken missing.", core.ErrUnauthorized)
	}
	return sec.UsernameToken, nil
}

// checkToken validates the UsernameToken password as a Windows enrollment
// token secret without consuming it.
func (s *Server) checkToken(r *http.Request, ut *usernameToken) (*core.EnrollmentToken, *soapFault) {
	secret := strings.TrimSpace(ut.Password)
	if secret == "" {
		return nil, newFault(faultAuthentication, "Invalid credentials.", core.ErrTokenInvalid)
	}
	tok, err := s.cfg.Enrollments.CheckToken(r.Context(), secret, core.PlatformWindows)
	if err != nil {
		return nil, authFault(err)
	}
	if tok == nil {
		return nil, newFault(faultEnrollmentServer, "Enrollment service error.", errors.New("CheckToken returned nil token"))
	}
	return tok, nil
}

// authFault maps service errors to faults.
func authFault(err error) *soapFault {
	switch {
	case errors.Is(err, core.ErrUnauthorized), errors.Is(err, core.ErrNotFound):
		return newFault(faultAuthentication, "Invalid credentials.", err)
	case errors.Is(err, core.ErrInvalid):
		return newFault(faultMessageFormat, "The request is invalid.", err)
	default:
		return newFault(faultEnrollmentServer, "Enrollment service error.", err)
	}
}

// ---------------------------------------------------------------------------
// Enrollment (MS-WSTEP)

func (s *Server) serveEnrollment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	env := s.parseRequest(w, r, "request_security_token")
	if env == nil {
		return
	}
	rc := newReplyContext(env)
	resp, f := s.enroll(r, env)
	if f != nil {
		s.fail(w, r, rc, "request_security_token", f)
		return
	}
	writeEnvelope(w, http.StatusOK, actionRSTRC, rc, securityTimestampHeader(time.Now()), resp)
}

// contextItems returns the AdditionalContext as a map (first occurrence of
// each name wins, values trimmed).
func contextItems(items []contextItem) map[string]string {
	m := make(map[string]string, len(items))
	for _, it := range items {
		name := strings.TrimSpace(it.Name)
		if _, ok := m[name]; ok || name == "" {
			continue
		}
		m[name] = strings.TrimSpace(it.Value)
	}
	return m
}

// decodeBase64 decodes standard base64, ignoring whitespace and tolerating
// missing padding.
func decodeBase64(s string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "="))
}

// parseCSR decodes and validates the PKCS#10 BinarySecurityToken.
func parseCSR(bst *binarySecurityToken) (*x509.CertificateRequest, *soapFault) {
	if bst == nil || strings.TrimSpace(bst.Value) == "" {
		return nil, newFault(faultMessageFormat, "BinarySecurityToken missing.", errMessageFormat)
	}
	if vt := strings.TrimSpace(bst.ValueType); vt != "" && !strings.HasSuffix(vt, valueTypePKCS10Suffix) {
		return nil, newFault(faultMessageFormat, "Unsupported BinarySecurityToken ValueType.", errors.New("value type "+vt))
	}
	der, err := decodeBase64(bst.Value)
	if err != nil {
		return nil, newFault(faultMessageFormat, "BinarySecurityToken is not valid base64.", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, newFault(faultMessageFormat, "BinarySecurityToken is not a valid PKCS#10 request.", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, newFault(faultMessageFormat, "Certificate request signature is invalid.", err)
	}
	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, newFault(faultMessageFormat, "RSA key must be at least 2048 bits.", errors.New("rsa key too short"))
		}
	case *ecdsa.PublicKey:
	default:
		return nil, newFault(faultMessageFormat, "Unsupported key type.", errors.New("unsupported key type"))
	}
	return csr, nil
}

// enroll runs the WSTEP flow and returns the s:Body of the RSTRC.
func (s *Server) enroll(r *http.Request, env *envelope) (string, *soapFault) {
	ctx := r.Context()
	rst := env.Body.RST
	if rst == nil {
		return "", newFault(faultMessageFormat, "RequestSecurityToken element missing.", errMessageFormat)
	}
	if rt := strings.TrimSpace(rst.RequestType); rt != "" && !strings.HasSuffix(rt, "/Issue") {
		return "", newFault(faultMessageFormat, "Only the Issue request type is supported.", errors.New("request type "+rt))
	}
	ut, f := usernameTokenOf(env)
	if f != nil {
		return "", f
	}
	// 1. Validate the token (not consumed yet).
	tok, f := s.checkToken(r, ut)
	if f != nil {
		return "", f
	}
	// 2. CSR.
	csr, f := parseCSR(rst.BinarySecurityToken)
	if f != nil {
		return "", f
	}
	// 3. AdditionalContext.
	items := contextItems(rst.ContextItems)
	deviceID := items["DeviceID"]
	if deviceID == "" {
		return "", newFault(faultMessageFormat, "AdditionalContext DeviceID missing.", errMessageFormat)
	}
	e := core.WindowsEnrollment{
		TokenSecret:    strings.TrimSpace(ut.Password),
		Username:       strings.TrimSpace(ut.Username),
		DeviceID:       deviceID,
		HWDevID:        items["HWDevID"],
		DeviceName:     items["DeviceName"],
		OSVersion:      items["OSVersion"],
		OSEdition:      items["OSEdition"],
		DeviceType:     items["DeviceType"],
		EnrollmentType: items["EnrollmentType"],
	}
	// 4. Issue the device certificate.
	cert, err := s.cfg.CA.IssueFromCSR(ctx, csr, pki.IssueOptions{
		Template:          core.CertTemplateWindowsDevice,
		EnrollmentTokenID: tok.ID,
		CommonName:        deviceID,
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
	e.CertDER = cert.Raw
	// 5. Register the device (consumes the token).
	dev, err := s.cfg.Enrollments.WindowsEnroll(ctx, e)
	if err != nil {
		return "", authFault(err)
	}
	// 6. Provisioning document.
	doc, err := buildProvisioningDoc(ProvisioningOptions{
		CACert:              s.cfg.CA.Certificate(),
		DeviceCert:          cert,
		DeviceID:            deviceID,
		EnrollmentType:      e.EnrollmentType,
		ManagementURL:       core.JoinURL(s.cfg.ServerURL, core.PathWindowsManagement),
		ProviderID:          s.cfg.ProviderID,
		Organization:        s.cfg.Organization,
		DeviceName:          e.DeviceName,
		PollIntervalMinutes: s.cfg.PollIntervalMinutes,
	}, e.Username)
	if err != nil {
		return "", newFault(faultEnrollmentServer, "Provisioning document could not be built.", err)
	}
	devID := ""
	if dev != nil {
		devID = dev.ID
	}
	s.log.Info("windows device enrolled", "device_id", devID, "identifier", deviceID, "token_id", tok.ID,
		"enrollment_type", e.EnrollmentType, "device_type", e.DeviceType, "os_version", e.OSVersion,
		"cert_serial", core.SerialString(cert.SerialNumber))

	body := `<s:Body>` +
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
	return body, nil
}
