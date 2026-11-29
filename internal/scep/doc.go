// Package scep implements a SCEP server (RFC 8894) sufficient for Apple
// devices' com.apple.security.scep payload.
//
// OWNER: implementer #3 (also owns internal/pki).
// Imports allowed: standard library, mdm/internal/core, mdm/internal/pki,
// mdm/internal/cms.
//
// Endpoint: core.PathSCEP, GET and POST, query parameter "operation":
//
//	GetCACaps    -> text/plain, one per line: "AES", "POSTPKIOperation",
//	                "SHA-256", "SHA-1", "SCEPStandard", "Renewal"
//	GetCACert    -> application/x-x509-ca-cert, DER of pki.CA.Certificate()
//	                (single cert, no RA)
//	PKIOperation -> GET: base64 "message" query parameter; POST: raw DER body.
//	                Response application/x-pki-message.
//	anything else -> 400
//
// PKIOperation processing:
//  1. cms.Parse + verify the outer SignedData (signer = requester's
//     self-signed or existing cert). Read signed attributes messageType (19 =
//     PKCSReq, 17 = RenewalReq), transactionID, senderNonce.
//  2. cms.Decrypt the inner EnvelopedData with CA cert/key -> PKCS#10 CSR.
//  3. PKCSReq: extract challengePassword attribute (OID 1.2.840.113549.1.9.7,
//     PrintableString or UTF8String) from the CSR and call
//     ChallengeValidator.ValidateChallenge -> enrollment token ID.
//     RenewalReq: requires Config.Renewals; the outer signer cert must be an
//     apple-identity cert passing pki.LocalCA.VerifyTemplate; no challenge;
//     token ID "". After issuance Renewals.RenewCertificate(macos,
//     fingerprint(signer), newCert) binds it; on error the new cert is
//     revoked and FAILURE (or HTTP 500 for transient errors) is returned.
//  4. ca.IssueFromCSR(ctx, csr, IssueOptions{Template: CertTemplateAppleIdentity,
//     EnrollmentTokenID: tokenID}).
//  5. CertRep: degenerate SignedData of [issued cert] -> EnvelopedData to the
//     requester's signer certificate (cms.AES256CBC) ->
//     SignedData signed by CA with attributes messageType=3 (CertRep),
//     pkiStatus=0 (SUCCESS), transactionID (echo), recipientNonce (= request
//     senderNonce), senderNonce (fresh 16 bytes).
//     On validation failure: pkiStatus=2 (FAILURE), failInfo=2 (badRequest)
//     or 0 (badAlg)/1 (badMessageCheck, outer signature only), no encrypted
//     content. Decryption and CSR failures are all badRequest (no oracle).
//
// Attribute value encodings: messageType, pkiStatus, failInfo, transactionID
// are PrintableString; senderNonce and recipientNonce are OCTET STRING.
package scep
