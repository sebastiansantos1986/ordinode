# windows/enroll — implementer notes

Files: `enroll.go` (Config/New/Register/handlers), `handlers.go` (Discovery,
GetPolicies, RequestSecurityToken), `soap.go` (parsing, envelopes, faults),
`provisioning.go` (WAP document), tests + `testdata/` fixtures modelled on
the MS-MDE2 §4 examples.

Additional exported helpers (additive): `Thumbprint(*x509.Certificate)`,
`DefaultProviderID`, `DefaultOrganization`, `DefaultPollIntervalMinutes`.

## Decisions / deviations

* Faults: `s:Sender` for client-caused faults (Authentication,
  InvalidSecurity, MessageFormat), `s:Receiver` for `EnrollmentServer`.
  HTTP 500 with Action `http://www.w3.org/2005/08/addressing/soap/fault` and
  a `DeviceEnrollmentServiceError` detail (ErrorType, Message, TraceId =
  ActivityId). A missing `wsse:Security/UsernameToken` gives subcode
  `s:InvalidSecurity` (not listed in doc.go, which only names
  Authentication/MessageFormat/EnrollmentServer); a wrong/expired/revoked
  token gives `s:Authentication` as doc.go specifies.
* EnrollmentVersion: request RequestVersion if it parses as a number in
  (0, 4.0), else "4.0".
* CSR: RSA keys < 2048 bits are rejected (matches the policy's
  minimalKeyLength); ECDSA accepted. Issue: ValueType `#PKCS10` only.
* Renewal (renew.go): `RequestType .../Renew` (ROBO). Authenticated by the
  device's CURRENT cert via `Config.ClientCerts` (mTLS or trusted proxy
  header) + `CA.Verify`; no UsernameToken needed. Token ValueType `#PKCS10`
  or `#PKCS7` (CMS SignedData wrapping the PKCS#10; double-base64 tolerated;
  the PKCS#7 signature is not checked: TLS authenticates, the CSR signature
  proves the new key). AdditionalContext DeviceID, if sent, must match the
  old cert CN. New cert: same CN, template WindowsDevice; then
  `EnrollmentService.RenewCertificate(windows, oldFP, newCert)` (checks
  bound+enrolled, revokes old). Response: RSTRC with a provisioning doc
  holding only CertificateStore (Root, My/<User|System by the device's
  EnrollmentType>/<thumb>/EncodedCertificate + PrivateKeyContainer,
  WSTEP/Renew) and APPLICATION PROVIDER-ID (Microsoft's renewal example).
* Renewal window: WAP `CertificateStore/My/WSTEP/Renew` ROBOSupport=true,
  RenewPeriod=60 days, RetryInterval=4 days; MS-XCEP policy
  validityPeriodSeconds=365d (pki.DefaultDeviceValidity),
  renewalPeriodSeconds=60d. Tested for consistency.
* Imports `mdm/internal/identity` (for Config.ClientCerts).
* DMClient `UPN` is set to the UsernameToken username. `ProvisioningOptions`
  has no field for it, so the handler uses an unexported variant of
  `BuildProvisioningDoc`; the public function never emits UPN.

## Contract observations

* If `WindowsEnroll` fails after `CA.IssueFromCSR`, core revokes the new
  certificate itself. `RenewCertificate` does not; the handler calls an
  optional `DiscardCertificate(ctx, *x509.Certificate)` on the
  EnrollmentService if it exists (none today), so a failed renewal leaves
  an unbound certificate (Identify rejects it).
* Config has no Clock; the RSTR wsse Timestamp uses `time.Now()`.
