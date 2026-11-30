// Package pki is the server's certificate authority: CA bootstrap
// (create/load root key + cert), certificate issuance from CSRs using fixed
// templates, issuance records via the Store, and identity certificate
// verification.
//
// OWNER: implementer #3 (also owns internal/scep).
// Imports allowed: standard library, mdm/internal/core.
//
// Templates (core.CertTemplate -> certificate):
//
//	CertTemplateAppleIdentity:  subject CN = IssueOptions.CommonName or "MDM Device Identity" (never the CSR subject/SANs); KeyUsage DigitalSignature|KeyEncipherment;
//	                            ExtKeyUsage ClientAuth; validity Config.DeviceValidity (default 365d)
//	CertTemplateWindowsDevice:  subject CN = IssueOptions.CommonName (required; no CSR subject/SANs);
//	                            KeyUsage DigitalSignature|KeyEncipherment; ExtKeyUsage ClientAuth;
//	                            validity Config.DeviceValidity
//	CertTemplateTLSServer:      CN = hosts[0], SANs = hosts (IP or DNS); ExtKeyUsage ServerAuth; 825 days max.
//	                            Issued ONLY by IssueTLSServer (MDM_TLS_AUTO); IssueFromCSR refuses it.
//	CertTemplateAgentIdentity:  subject CN = IssueOptions.CommonName ("ordinode-agent:<id>", required);
//	                            ExtKeyUsage ClientAuth; validity core.AgentCertValidity
//
// Server-certificate guard: only CertTemplateTLSServer may carry serverAuth
// (or anyExtendedKeyUsage) or DNS/IP SANs (checked in sign for every
// certificate). Client identity templates (apple-identity, windows-device,
// agent-identity) also refuse a CN with a dot, a wildcard or an IP address,
// so no device or agent certificate can pass for a host name with clients
// that fall back to the subject CN.
//
//	CertTemplateProfileSigning: KeyUsage DigitalSignature; ExtKeyUsage CodeSigning|EmailProtection;
//	                            used only if the server signs .mobileconfig files with a dedicated cert
//
// All issued certs: random positive 128-bit serial (retry on ErrConflict),
// NotBefore = now-5m, AuthorityKeyId = CA SubjectKeyId, BasicConstraints CA=false,
// SHA-256 signature. Each is recorded with Store.CreateCertificate.
//
// CA key: RSA (SCEP clients require RSA key transport to the CA), default
// 3072 bits; self-signed; validity 10 years; files Dir/ca.crt (PEM
// "CERTIFICATE") and Dir/ca.key (PEM "PRIVATE KEY", PKCS#8, mode 0600).
// Load also accepts "RSA PRIVATE KEY" (PKCS#1).
package pki
