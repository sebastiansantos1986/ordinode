# internal/scep — implementation notes (implementer #3)

Files: `scep.go` (HTTP routing, base64/size handling), `message.go`
(PKIOperation processing, CertRep), `attrs.go` (SCEP attribute OIDs and
encodings, challengePassword extraction), `codec.go` (small unexported
interface over internal/cms so tests can also run with a fake codec).

* **GetCACert** returns the single CA certificate as DER
  (`application/x-x509-ca-cert`), per doc.go. There is no RA/chain, so
  `application/x-x509-ca-ra-cert` is not used.
* **challengePassword**: crypto/x509 drops non-SEQUENCE CSR attributes, so
  the CertificationRequestInfo is parsed by hand (Printable/UTF8/IA5/T61/BMP).
* **CertRep encryption** is always AES-256-CBC: `cms.Decrypt` does not
  report the request's content cipher, so we cannot mirror it. We advertise
  AES, so conforming clients (Apple) handle it.
* **FAILURE CertRep** is signed with empty attached id-data content (no
  pkcsPKIEnvelope). The transactionID is echoed with its original encoding.
  recipientNonce is omitted if the request had no senderNonce.
* **failInfo mapping**: bad outer signature -> badMessageCheck (1); non-RSA
  signer (we cannot encrypt the reply) -> badAlg (0); everything else ->
  badRequest (2). In particular undecryptable envelope, unparsable CSR and
  bad CSR signature all give the identical FAILURE/badRequest CertRep (no
  CBC padding / decryption oracle; cms returns one `ErrDecryption` value).
* **HTTP errors**: a message that cannot be parsed as SignedData, or that
  lacks messageType/transactionID -> 400. Non-`ErrInvalid` issuance errors
  (e.g. the store is down) and cms `ErrNotImplemented` -> 500, so clients
  retry instead of getting a final FAILURE. Body limit 1 MiB (413). POST
  bodies that are base64 instead of DER are accepted; in GET `message`, a
  '+' that became ' ' is fixed.
* **RenewalReq** (fix agent C): requires `Config.Renewals`
  (`CertificateRenewer`, i.e. `core.EnrollmentService`) and a CA that is a
  `*pki.LocalCA` (`VerifyTemplate`, `Revoke`). The signer must pass
  `VerifyTemplate(apple-identity)` (Verify + store row template), so
  Windows device certs cannot renew. The new cert uses the apple-identity
  template (server-chosen subject, no SANs) with token ID "" and is then
  bound with `RenewCertificate(macos, sha256(signer), newCert)` (core
  carries the token ID over and revokes the old cert). If that fails the
  new cert is revoked and the client gets FAILURE/badRequest (identity
  errors: ErrUnauthorized/NotFound/Invalid/Conflict) or HTTP 500
  (transient, incl. ErrNotImplemented). `Renewals == nil` -> every
  RenewalReq FAILURE/badRequest.
  **Wiring (agent B, internal/server/handler.go):** add
  `Renewals: a.svcs.Enrollments` to `scep.Config`.
* Tests run every protocol case twice: with the fake codec and with the
  real `internal/cms`; the real one skips while cms is a stub (it is now
  implemented, and those tests pass).
