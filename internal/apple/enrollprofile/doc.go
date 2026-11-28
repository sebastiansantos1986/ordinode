// Package enrollprofile generates the macOS enrollment .mobileconfig: a
// Configuration profile containing a SCEP payload (device identity) and an
// MDM payload that references it, optionally root CA payloads, optionally
// CMS-signed.
//
// OWNER: implementer #4 (also owns internal/apple/apns).
// Imports allowed: standard library, mdm/internal/core, mdm/internal/plist,
// mdm/internal/cms.
//
// Generated structure (Apple "Profile-Specific Payload Keys",
// "MDM" payload and "SCEP" payload docs):
//
//	PayloadType "Configuration", PayloadVersion 1, PayloadIdentifier = Options.Identifier,
//	PayloadUUID (random), PayloadDisplayName, PayloadOrganization,
//	PayloadDescription, PayloadScope "System", PayloadContent = [
//	  com.apple.security.root     (one per Options.RootCertificates; PayloadContent = DER)
//	  com.apple.security.scep     PayloadContent{URL, Name, Subject [[["CN", CommonName]]],
//	                              Challenge, Keysize, "Key Type" "RSA", "Key Usage" 5,
//	                              Retries 3, RetryDelay 10}
//	  com.apple.mdm               IdentityCertificateUUID = SCEP PayloadUUID, Topic,
//	                              ServerURL, CheckInURL, SignMessage, AccessRights,
//	                              CheckOutWhenRemoved, ServerCapabilities
//	]
//
// Sub-payload identifiers: Options.Identifier + ".scep", ".mdm", ".root.<n>".
package enrollprofile
