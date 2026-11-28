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
  minimalKeyLength); ECDSA accepted. Only `RequestType .../Issue` and
  ValueType `#PKCS10` are supported (renewal/PKCS#7 → MessageFormat fault).
* DMClient `UPN` is set to the UsernameToken username. `ProvisioningOptions`
  has no field for it, so the handler uses an unexported variant of
  `BuildProvisioningDoc`; the public function never emits UPN.
* GetPolicies `validityPeriodSeconds` is advertised as 1 year (informational
  only; actual validity is pki's DeviceValidity).

## Contract observations

* If `EnrollmentService.WindowsEnroll` fails after `CA.IssueFromCSR`
  succeeded, the issued certificate row remains in the store un-bound (this
  package has no way to revoke it; `pki.CA` has no revoke method). It is
  harmless (Identify needs a bound device) but leaves an orphan row.
* Config has no Clock; the RSTR wsse Timestamp uses `time.Now()`.
