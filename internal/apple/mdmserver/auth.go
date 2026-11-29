package mdmserver

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
)

// HeaderMdmSignature is the Apple request-signing header: base64 of a
// detached CMS SignedData over the request body.
const HeaderMdmSignature = "Mdm-Signature"

// errIdentity marks a device identity failure (answered with 401).
var errIdentity = fmt.Errorf("device identity: %w", core.ErrUnauthorized)

// readBody reads the (size-limited) request body. On failure it writes the
// response and returns ok == false.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "cannot read request body", http.StatusBadRequest)
		}
		return nil, false
	}
	if len(body) == 0 {
		http.Error(w, "empty request body", http.StatusBadRequest)
		return nil, false
	}
	// Devices send XML plists for check-in and connect. Binary plists are
	// refused up front (before signature verification and decoding) to keep
	// the binary decoder off the unauthenticated attack surface.
	if bytes.HasPrefix(body, []byte("bplist")) {
		http.Error(w, "binary property lists are not accepted", http.StatusUnsupportedMediaType)
		return nil, false
	}
	return body, true
}

// decodeSignatureHeader decodes the base64 Mdm-Signature value, ignoring
// whitespace (padding optional).
func decodeSignatureHeader(v string) ([]byte, error) {
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, v)
	if compact == "" {
		return nil, errors.New("empty Mdm-Signature")
	}
	if b, err := base64.StdEncoding.DecodeString(compact); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(compact, "="))
}

// requestCertificate performs steps 1-3 of the identity procedure (see
// doc.go): obtain the signer / client certificate and verify it was issued
// by our CA. Identity failures wrap errIdentity (-> 401); other errors are
// transient (-> 500).
func (s *Server) requestCertificate(ctx context.Context, r *http.Request, body []byte) (*x509.Certificate, error) {
	var cert *x509.Certificate
	if v, present := r.Header[HeaderMdmSignature]; present {
		sig, err := decodeSignatureHeader(strings.Join(v, ""))
		if err != nil {
			return nil, fmt.Errorf("%w: bad Mdm-Signature encoding: %v", errIdentity, err)
		}
		c, err := s.verifyDetached(sig, body)
		if err != nil {
			if errors.Is(err, core.ErrNotImplemented) {
				return nil, fmt.Errorf("verify Mdm-Signature: %w", err)
			}
			return nil, fmt.Errorf("%w: Mdm-Signature verification failed: %v", errIdentity, err)
		}
		if c == nil {
			return nil, fmt.Errorf("%w: Mdm-Signature has no signer certificate", errIdentity)
		}
		cert = c
	} else {
		if !s.cfg.AllowMTLSIdentity {
			return nil, fmt.Errorf("%w: missing Mdm-Signature", errIdentity)
		}
		c, err := s.cfg.ClientCerts.ClientCert(r)
		if err != nil {
			if errors.Is(err, identity.ErrNoCertificate) {
				return nil, fmt.Errorf("%w: no Mdm-Signature and no client certificate", errIdentity)
			}
			return nil, fmt.Errorf("%w: client certificate: %v", errIdentity, err)
		}
		cert = c
	}
	// Defense in depth: the cert must chain directly to our CA certificate
	// (pki issues device certs from the root). CA.Verify checks this too,
	// plus validity, EKU, store record and revocation.
	if caCert := s.cfg.CA.Certificate(); caCert != nil {
		if err := cert.CheckSignatureFrom(caCert); err != nil {
			return nil, fmt.Errorf("%w: certificate not issued by our CA: %v", errIdentity, err)
		}
	}
	if err := s.cfg.CA.Verify(ctx, cert); err != nil {
		if errors.Is(err, core.ErrUnauthorized) {
			return nil, fmt.Errorf("%w: %v", errIdentity, err)
		}
		// Store outage or similar: never 401 on transient errors.
		return nil, fmt.Errorf("verify certificate: %w", err)
	}
	return cert, nil
}

// identify performs step 4: resolve the device bound to cert and identifier.
func (s *Server) identify(ctx context.Context, cert *x509.Certificate, identifier string) (*core.Device, error) {
	d, err := s.cfg.Devices.Identify(ctx, core.PlatformMacOS, core.CertFingerprint(cert.Raw), identifier)
	if err != nil {
		if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrNotFound) {
			return nil, fmt.Errorf("%w: %v", errIdentity, err)
		}
		return nil, fmt.Errorf("identify device: %w", err)
	}
	if d == nil {
		return nil, fmt.Errorf("%w: no device", errIdentity)
	}
	return d, nil
}

// writeAuthError answers an identity-procedure error: 401 for identity
// failures, 500 otherwise.
func (s *Server) writeAuthError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errIdentity) {
		s.log.WarnContext(r.Context(), "device identity rejected", "path", r.URL.Path, "remote", r.RemoteAddr, "err", err)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.log.ErrorContext(r.Context(), "device identity check failed", "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
