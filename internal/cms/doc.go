// Package cms implements the subset of PKCS#7 / CMS (RFC 5652) needed by the
// MDM server, using encoding/asn1 and crypto/x509 only.
//
// OWNER: implementer #2. Imports: standard library only.
//
// Requirements:
//   - SignedData creation (Sign): SHA-256 digest; RSA (PKCS#1 v1.5,
//     sha256WithRSAEncryption) and ECDSA (ecdsa-with-SHA256) keys; signed
//     attributes always present: contentType, messageDigest, signingTime, plus
//     SignOptions.ExtraSignedAttributes (SCEP: messageType, pkiStatus,
//     transactionID, senderNonce, recipientNonce, failInfo). Signer identified
//     by IssuerAndSerialNumber. Version 1. Output is DER ContentInfo.
//   - SignedData parsing + verification: accept BER indefinite lengths in
//     ContentInfo/content wrappers (Apple devices and openssl may emit them),
//     digests SHA-1/SHA-256/SHA-384/SHA-512, RSA PKCS#1 v1.5 and ECDSA,
//     with or without signed attributes; verifies messageDigest. Signer
//     certificate is found among SignedData.certificates by
//     IssuerAndSerialNumber or SubjectKeyIdentifier. Verification does NOT
//     check the certificate chain (callers use pki.CA.Verify).
//   - Degenerate certs-only SignedData (no signers, no content) for SCEP
//     GetCACert (multi-cert) and CertRep inner content.
//   - EnvelopedData: KeyTransRecipientInfo with rsaEncryption (PKCS#1 v1.5)
//     and IssuerAndSerialNumber; content encryption AES-128-CBC,
//     AES-256-CBC, DES-EDE3-CBC (decrypt must support all three; encrypt
//     takes the algorithm).
//
// Protocol references: RFC 5652 (CMS), RFC 8894 (SCEP), Apple MDM
// "Mdm-Signature" header (detached CMS over the request body).
package cms
