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
* **failInfo mapping**: bad signature / undecryptable envelope / bad CSR
  signature -> badMessageCheck (1); non-RSA signer (we cannot encrypt the
  reply) -> badAlg (0); everything else (bad/missing challenge, unsupported
  messageType, unparsable CSR, renewal signer failing `CA.Verify`, CA
  `ErrInvalid`) -> badRequest (2).
* **HTTP errors**: a message that cannot be parsed as SignedData, or that
  lacks messageType/transactionID -> 400. Non-`ErrInvalid` issuance errors
  (e.g. the store is down) and cms `ErrNotImplemented` -> 500, so clients
  retry instead of getting a final FAILURE. Body limit 1 MiB (413). POST
  bodies that are base64 instead of DER are accepted; in GET `message`, a
  '+' that became ' ' is fixed.
* RenewalReq issues with token ID "" and does not rebind the device (as
  ARCHITECTURE.md §5 says).
* Tests run every protocol case twice: with the fake codec and with the
  real `internal/cms`; the real one skips while cms is a stub (it is now
  implemented, and those tests pass).
