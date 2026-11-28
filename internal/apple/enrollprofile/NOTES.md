# enrollprofile — implementer notes

* UUIDs: the top-level PayloadUUID is random (per doc.go). Sub-payload UUIDs
  (SCEP, MDM, root.<n>) are stable name-based UUIDs (SHA-1, version 5 layout,
  package-private namespace) derived from `Identifier` (+ cert DER for
  roots). So `IdentityCertificateUUID` is the same across downloads.
* Validation (all → `core.ErrInvalid`): Identifier, Topic, SCEP.Challenge,
  and the absolute http(s) URLs ServerURL, CheckInURL and SCEP.URL are
  required. KeySize must be 0 (→2048), 1024, 2048 or 4096. AccessRights must be 0 (→8191) or
  1..8191. No RootCertificates entry may be nil.
* SignMessage / CheckOutWhenRemoved are emitted exactly as given. The
  server is expected to pass true. ServerCapabilities is omitted when empty.
  PayloadRemovalDisallowed=false is emitted at the top level.
* Sign: attached `cms.Sign` with `chain` as ExtraCertificates (nil entries and
  duplicates of the signer are dropped). Exported `ContentType`
  ("application/x-apple-aspen-config") and the payload type and default constants.
