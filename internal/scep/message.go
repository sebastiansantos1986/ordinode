package scep

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"mdm/internal/cms"
	"mdm/internal/core"
	"mdm/internal/pki"
)

// pkiRequest holds the envelope-level fields of an incoming pkiMessage.
type pkiRequest struct {
	messageType   string
	transactionID string
	// transactionIDRaw is echoed verbatim so that IDs which are not valid
	// PrintableStrings survive the round trip.
	transactionIDRaw asn1.RawValue
	senderNonce      []byte
	signer           *x509.Certificate
}

func readRequestAttrs(sd *cms.SignedData) (*pkiRequest, error) {
	req := &pkiRequest{signer: sd.Signer()}
	mt, ok := sd.Attribute(OIDMessageType)
	if !ok {
		return nil, errors.New("missing messageType attribute")
	}
	var err error
	if req.messageType, err = decodeString(mt); err != nil {
		return nil, fmt.Errorf("messageType: %w", err)
	}
	tid, ok := sd.Attribute(OIDTransactionID)
	if !ok {
		return nil, errors.New("missing transactionID attribute")
	}
	if req.transactionID, err = decodeString(tid); err != nil {
		return nil, fmt.Errorf("transactionID: %w", err)
	}
	if req.transactionIDRaw, err = normalizeRaw(tid); err != nil {
		return nil, fmt.Errorf("transactionID: %w", err)
	}
	if req.transactionID == "" {
		return nil, errors.New("empty transactionID")
	}
	if n, ok := sd.Attribute(OIDSenderNonce); ok {
		if req.senderNonce, err = decodeOctets(n); err != nil {
			return nil, fmt.Errorf("senderNonce: %w", err)
		}
	}
	return req, nil
}

// handlePKIMessage processes a DER pkiMessage and returns the DER CertRep.
// An *httpError means no CertRep can be produced (malformed envelope);
// any other error is an internal failure (HTTP 500, client may retry).
func (s *Server) handlePKIMessage(ctx context.Context, msg []byte) ([]byte, error) {
	sd, verr := s.cms.Verify(msg)
	if verr != nil {
		if errors.Is(verr, core.ErrNotImplemented) {
			return nil, verr
		}
		psd, perr := s.cms.Parse(msg)
		if perr != nil {
			return nil, badHTTP("malformed PKI message", verr)
		}
		req, err := readRequestAttrs(psd)
		if err != nil {
			return nil, badHTTP("malformed PKI message", err)
		}
		return s.fail(req, FailBadMessageCheck, fmt.Errorf("signature verification: %w", verr))
	}
	req, err := readRequestAttrs(sd)
	if err != nil {
		return nil, badHTTP("malformed PKI message", err)
	}
	log := s.log.With("transaction_id", req.transactionID, "message_type", req.messageType)

	switch req.messageType {
	case MessageTypePKCSReq, MessageTypeRenewalReq:
	default:
		return s.fail(req, FailBadRequest, fmt.Errorf("unsupported messageType %q", req.messageType))
	}
	if req.signer == nil {
		return nil, badHTTP("malformed PKI message", cms.ErrNoSigner)
	}
	if _, ok := req.signer.PublicKey.(*rsa.PublicKey); !ok {
		// The CertRep must be encrypted to the signer's key with RSA key transport.
		return s.fail(req, FailBadAlg, fmt.Errorf("signer key %T is not RSA", req.signer.PublicKey))
	}
	if len(sd.Content) == 0 {
		return s.fail(req, FailBadRequest, errors.New("no pkcsPKIEnvelope content"))
	}

	csrDER, err := s.cms.Decrypt(sd.Content, s.cfg.CA.Certificate(), s.cfg.CA.PrivateKey())
	if err != nil {
		if errors.Is(err, core.ErrNotImplemented) {
			return nil, err
		}
		return s.fail(req, FailBadMessageCheck, fmt.Errorf("decrypt pkcsPKIEnvelope: %w", err))
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return s.fail(req, FailBadRequest, fmt.Errorf("parse CSR: %w", err))
	}
	if err := csr.CheckSignature(); err != nil {
		return s.fail(req, FailBadMessageCheck, fmt.Errorf("CSR signature: %w", err))
	}

	var tokenID string
	switch req.messageType {
	case MessageTypePKCSReq:
		challenge, err := challengePassword(csr)
		if err != nil {
			return s.fail(req, FailBadRequest, err)
		}
		if challenge == "" {
			return s.fail(req, FailBadRequest, errors.New("CSR has no challengePassword"))
		}
		tokenID, err = s.cfg.Validator.ValidateChallenge(ctx, challenge, csr)
		if err != nil {
			// Never log the challenge itself.
			return s.fail(req, FailBadRequest, fmt.Errorf("challenge rejected: %w", err))
		}
	case MessageTypeRenewalReq:
		if err := s.cfg.CA.Verify(ctx, req.signer); err != nil {
			return s.fail(req, FailBadRequest, fmt.Errorf("renewal signer: %w", err))
		}
	}

	cert, err := s.cfg.CA.IssueFromCSR(ctx, csr, issueOptions(tokenID))
	if err != nil {
		if errors.Is(err, core.ErrInvalid) {
			return s.fail(req, FailBadRequest, fmt.Errorf("issue: %w", err))
		}
		return nil, fmt.Errorf("scep: issue certificate: %w", err)
	}

	degenerate, err := s.cms.DegenerateCertificates([]*x509.Certificate{cert})
	if err != nil {
		return nil, fmt.Errorf("scep: encode issued certificate: %w", err)
	}
	envelope, err := s.cms.Encrypt(degenerate, []*x509.Certificate{req.signer}, cms.AES256CBC)
	if err != nil {
		return nil, fmt.Errorf("scep: encrypt CertRep: %w", err)
	}
	out, err := s.certRep(req, StatusSuccess, "", envelope)
	if err != nil {
		return nil, err
	}
	log.Info("scep: issued certificate",
		"serial", core.SerialString(cert.SerialNumber),
		"subject", cert.Subject.String(),
		"enrollment_token_id", tokenID,
		"not_after", cert.NotAfter)
	return out, nil
}

func issueOptions(tokenID string) pki.IssueOptions {
	return pki.IssueOptions{Template: core.CertTemplateAppleIdentity, EnrollmentTokenID: tokenID}
}

// fail builds a FAILURE CertRep and logs the reason.
func (s *Server) fail(req *pkiRequest, failInfo string, reason error) ([]byte, error) {
	s.log.Warn("scep: request failed",
		"transaction_id", req.transactionID,
		"message_type", req.messageType,
		"fail_info", failInfo,
		"err", reason)
	return s.certRep(req, StatusFailure, failInfo, nil)
}

// certRep builds the CA-signed CertRep. envelope is the EnvelopedData for
// SUCCESS; for FAILURE it is nil and the signed content is empty.
func (s *Server) certRep(req *pkiRequest, status, failInfo string, envelope []byte) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("scep: nonce: %w", err)
	}
	var attrs []cms.Attribute
	add := func(a cms.Attribute, err error) error {
		if err != nil {
			return err
		}
		attrs = append(attrs, a)
		return nil
	}
	if err := add(printableAttr(OIDMessageType, MessageTypeCertRep)); err != nil {
		return nil, err
	}
	if err := add(printableAttr(OIDPKIStatus, status)); err != nil {
		return nil, err
	}
	if status == StatusFailure {
		if err := add(printableAttr(OIDFailInfo, failInfo)); err != nil {
			return nil, err
		}
	}
	if req.transactionID != "" {
		if err := add(rawAttr(OIDTransactionID, req.transactionIDRaw)); err != nil {
			return nil, err
		}
	}
	if len(req.senderNonce) > 0 {
		if err := add(octetAttr(OIDRecipientNonce, req.senderNonce)); err != nil {
			return nil, err
		}
	}
	if err := add(octetAttr(OIDSenderNonce, nonce)); err != nil {
		return nil, err
	}
	opts := &cms.SignOptions{ExtraSignedAttributes: attrs}
	if envelope == nil {
		// FAILURE: no pkcsPKIEnvelope. Encapsulate empty id-data content (as
		// common SCEP servers do) so clients can verify with an attached-
		// content verifier.
		envelope = []byte{}
	}
	out, err := s.cms.Sign(envelope, s.cfg.CA.Certificate(), s.cfg.CA.PrivateKey(), opts)
	if err != nil {
		return nil, fmt.Errorf("scep: sign CertRep: %w", err)
	}
	return out, nil
}
