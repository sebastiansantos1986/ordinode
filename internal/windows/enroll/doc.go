// Package enroll implements Windows MDM enrollment ([MS-MDE2]): the
// Discovery service, the X.509 Certificate Enrollment Policy service
// ([MS-XCEP]) and the WS-Trust X.509v3 Token Enrollment service
// ([MS-WSTEP]), plus the WAP provisioning document returned on success.
//
// OWNER: implementer #7.
// Imports allowed: standard library, mdm/internal/core, mdm/internal/pki.
//
// All POST endpoints speak SOAP 1.2 (Content-Type
// "application/soap+xml; charset=utf-8") with WS-Addressing headers; every
// response sets a:Action (per operation, see below), a:RelatesTo = request
// a:MessageID, and an ActivityId. Parse with encoding/xml; tolerate unknown
// elements and namespace prefixes.
//
// Discovery (core.PathWindowsDiscovery):
//
//	GET  -> 200 empty body (devices probe availability first).
//	POST Discover -> DiscoverResponse (Action
//	     http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/DiscoverResponse):
//	     AuthPolicy "OnPremise"; EnrollmentVersion = request RequestVersion
//	     (default "4.0" if missing, never above "4.0");
//	     EnrollmentPolicyServiceUrl = JoinURL(ServerURL, PathWindowsPolicy);
//	     EnrollmentServiceUrl       = JoinURL(ServerURL, PathWindowsEnrollment).
//	     If the request's AuthPolicies do not contain OnPremise, still answer
//	     OnPremise (Windows 10+ supports it).
//
// Policy (core.PathWindowsPolicy), MS-XCEP GetPolicies:
//
//	Validate wsse:Security/UsernameToken/Password with
//	Enrollments.CheckToken(secret, windows) (invalid -> SOAP fault, below).
//	Respond GetPoliciesResponse (Action
//	http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse)
//	with one policy: policySchema 3, minimalKeyLength 2048, hashAlgorithmOIDReference
//	-> SHA-256 (2.16.840.1.101.3.4.2.1), keySpec 0 (not specified),
//	privateKeyFlags 0, subjectNameFlags 0, no CA references needed.
//
// Enrollment (core.PathWindowsEnrollment), MS-WSTEP RequestSecurityToken:
//
//  1. UsernameToken Password -> Enrollments.CheckToken(secret, windows).
//  2. BinarySecurityToken (ValueType ...#PKCS10, base64) -> x509.ParseCertificateRequest.
//  3. AdditionalContext ContextItems: DeviceID (required), HWDevID,
//     EnrollmentType, DeviceType, OSEdition, OSVersion, DeviceName.
//     DeviceID must be 16-64 hex digits or a GUID (8-4-4-4-12, optionally
//     braced): validDeviceID. Anything else is an s:MessageFormat fault
//     before any certificate is issued (it becomes the certificate CN).
//  4. CA.IssueFromCSR(csr, pki.IssueOptions{Template: core.CertTemplateWindowsDevice,
//     EnrollmentTokenID: token.ID, CommonName: DeviceID}).
//  5. Enrollments.WindowsEnroll(core.WindowsEnrollment{... CertDER: cert.Raw}).
//  6. Respond RequestSecurityTokenResponseCollection (Action
//     http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep)
//     whose RequestedSecurityToken/BinarySecurityToken (ValueType
//     http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentProvisionDoc,
//     EncodingType ...#base64binary) is base64(BuildProvisioningDoc(...)).
//
// SOAP faults (MS-MDE2 2.2.9 style): s:Receiver / s:Sender with subcode
// "s:Authentication" for invalid tokens (HTTP 401 is NOT used; respond 500
// with the fault body as MS-MDE2 clients expect), "s:MessageFormat" for
// unparsable requests, "s:EnrollmentServer" for internal errors.
//
// WAP provisioning document (MS-MDE2 "wap-provisioningdoc", version 1.1):
//
//	CertificateStore/Root/System/<CA SHA-1 thumbprint, uppercase hex>/EncodedCertificate = base64(CA DER)
//	CertificateStore/My/<Store>/<device cert SHA-1 thumbprint>/EncodedCertificate = base64(device DER)
//	    and PrivateKeyContainer (empty characteristic)
//	    <Store> = "System" when EnrollmentType == "Device", else "User"
//	APPLICATION (w7): APPID=w7, PROVIDER-ID=ProviderID, NAME=Organization,
//	    ADDR=JoinURL(ServerURL, PathWindowsManagement), CONNRETRYFREQ=6,
//	    INITIALBACKOFFTIME=30000, MAXBACKOFFTIME=120000, BACKCOMPATRETRYDISABLED,
//	    DEFAULTENCODING=application/vnd.syncml.dm+xml,
//	    SSLCLIENTCERTSEARCHCRITERIA=Subject=CN%3D<DeviceID>&Stores=MY%5C<Store>,
//	    APPAUTH entries (CLIENT/DIGEST and APPSRV/BASIC with dummy secrets).
//	DMClient/Provider/<ProviderID>: EntDeviceName, Poll schedule:
//	    NumberOfFirstRetries=8, IntervalForFirstSetOfRetries=15 (minutes),
//	    NumberOfSecondRetries=5, IntervalForSecondSetOfRetries=60,
//	    NumberOfRemainingScheduledRetries=0 (infinite),
//	    IntervalForRemainingScheduledRetries=PollIntervalMinutes (default 60),
//	    PollOnLogin=true.
//
// SHA-1 thumbprints are computed locally (crypto/sha1 over DER) and never stored.
package enroll
