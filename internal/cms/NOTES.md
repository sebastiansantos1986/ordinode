# internal/cms — implementer notes

## Implemented

- `Sign` / `SignDetached`: SHA-256, RSA PKCS#1 v1.5 (`sha256WithRSAEncryption`)
  and ECDSA (`ecdsa-with-SHA256`), signer by IssuerAndSerialNumber, SignerInfo
  and SignedData version 1, signed attributes contentType, messageDigest,
  signingTime (UTCTime) + `ExtraSignedAttributes`. The signing key must match
  the signer certificate.
- `Parse` / `Verify` / `VerifyDetached`: BER input (see `BERToDER`), digests
  SHA-1/224/256/384/512 (also tolerates a signature OID in digestAlgorithm),
  RSA PKCS#1 v1.5 and ECDSA, with or without signed attributes; checks
  messageDigest and the contentType attribute; signature over the DER SET
  encoding of signed attributes. Signer cert found by IssuerAndSerialNumber
  (raw issuer bytes, falling back to a parsed-name comparison) or
  SubjectKeyIdentifier (cert extension, falling back to the RFC 5280 SHA-1
  key id). No chain validation (callers use `pki.CA.Verify`).
- `DegenerateCertificates`: certs-only SignedData (empty list is an error).
- `Encrypt`: AES-128/192/256-CBC, DES-EDE3-CBC; `alg == 0` means AES-256-CBC;
  rsaEncryption key transport, recipients by IssuerAndSerialNumber.
- `Decrypt`: KeyTransRecipientInfo by IssuerAndSerialNumber or SKI;
  rsaEncryption (PKCS#1 v1.5, with Bleichenbacher-safe `SessionKeyLen`) and
  RSAES-OAEP (hash/MGF1/label params); AES-128/192/256-CBC, DES-EDE3-CBC and
  legacy DES-CBC; constructed (BER) encryptedContent.

## Additions to the API (exported helpers, contract untouched)

- `AES192CBC EncryptionAlgorithm` (value 4).
- `BERToDER(ber []byte) ([]byte, error)`.
- `PrintableStringAttribute`, `OctetStringAttribute`, `AttributeString`,
  `AttributeOctets` — convenience for SCEP attributes (messageType,
  pkiStatus, failInfo, transactionID as PrintableString; nonces as OCTET
  STRING). `SignedData.Attribute(oid)` returns the value with `FullBytes`, so
  `asn1.Unmarshal(v.FullBytes, &s)` works too.

## Contract notes / discrepancies

- `SignOptions.ExtraSignedAttributes` says the extras "are appended after
  contentType, messageDigest, signingTime". Signed attributes are a DER
  `SET OF`, which must be sorted by encoding; strict verifiers re-encode the
  set, so `Sign` emits them sorted. Logically the set is exactly the three
  standard attributes plus the extras; only the wire order differs. Extras
  may not repeat the three standard types (error).
- `Verify` on a detached or degenerate SignedData returns `ErrVerification`
  (no content); `VerifyDetached` on a degenerate one returns `ErrNoSigner`.
- BER normalisation keeps SET element order (signatures refer to the
  sender's bytes) and flattens constructed universal strings; implicitly
  tagged constructed OCTET STRINGs (EnvelopedData encryptedContent) are
  flattened by `Decrypt` itself.
- Unparseable certificates inside SignedData.certificates make `Parse` fail
  rather than being skipped silently.

## Not implemented

- RSA-PSS signatures, RC2 content encryption, key-agreement / KEK /
  password recipient infos, countersignatures, CRLs (ignored when present).

## Decryption errors (fix agent C)

`Decrypt` returns the single unwrapped value `ErrDecryption` ("cms:
decryption failed") for every failure after the recipient was found:
content-key decryption (PKCS#1 v1.5 with SessionKeyLen, OAEP), wrong key
length, cipher setup and PKCS#7 padding. Padding is checked in constant time
over the whole last block. Structural errors (bad ASN.1, unknown cipher, no
matching recipient) still have descriptive errors — they do not depend on
the plaintext.
