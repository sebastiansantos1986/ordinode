// Package identity extracts TLS client certificates from HTTP requests,
// either from the TLS connection (mTLS terminated by this process) or from a
// header set by a trusted reverse proxy.
//
// OWNER: architect (fully implemented; implementers use it, do not edit).
//
// Supported header encodings (auto-detected):
//   - URL-escaped PEM (nginx $ssl_client_escaped_cert, Caddy, HAProxy)
//   - raw PEM, also with newlines replaced by spaces or tabs
//   - base64 DER (standard or URL alphabet, padding optional)
//   - Envoy XFCC: the Cert="<url-escaped PEM>" element
package identity

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ErrNoCertificate means no client certificate was presented.
var ErrNoCertificate = errors.New("identity: no client certificate")

// Extractor finds the client certificate of a request.
type Extractor struct {
	// Header, if non-empty, is the request header carrying the client
	// certificate from a trusted TLS-terminating proxy. Only configure it
	// when the server is reachable exclusively through that proxy.
	Header string
}

// ClientCert returns the leaf client certificate. The TLS peer certificate
// wins when present; otherwise the configured header is decoded. It does NOT
// verify the certificate (use pki.CA.Verify).
func (e Extractor) ClientCert(r *http.Request) (*x509.Certificate, error) {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0], nil
	}
	if e.Header == "" {
		return nil, ErrNoCertificate
	}
	v := strings.TrimSpace(r.Header.Get(e.Header))
	if v == "" || v == "(null)" {
		return nil, ErrNoCertificate
	}
	return ParseCertHeader(v)
}

// ParseCertHeader decodes a certificate header value (see package doc).
func ParseCertHeader(v string) (*x509.Certificate, error) {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, `Cert="`); i >= 0 { // Envoy XFCC
		rest := v[i+len(`Cert="`):]
		if j := strings.IndexByte(rest, '"'); j >= 0 {
			v = rest[:j]
		}
	}
	if strings.Contains(v, "%") {
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		} else if u, err := url.PathUnescape(v); err == nil {
			v = u
		}
	}
	if strings.Contains(v, "-----BEGIN") {
		return parsePEMLoose(v)
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, v)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if der, err := enc.DecodeString(compact); err == nil {
			if c, err := x509.ParseCertificate(der); err == nil {
				return c, nil
			}
		}
	}
	return nil, errors.New("identity: cannot decode certificate header")
}

func parsePEMLoose(v string) (*x509.Certificate, error) {
	if b, _ := pem.Decode([]byte(v)); b != nil {
		return x509.ParseCertificate(b.Bytes)
	}
	// Newlines were replaced by spaces/tabs: rebuild the body.
	const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	i, j := strings.Index(v, begin), strings.Index(v, end)
	if i < 0 || j < i {
		return nil, errors.New("identity: malformed PEM certificate header")
	}
	body := strings.Join(strings.Fields(v[i+len(begin):j]), "")
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, errors.New("identity: malformed PEM certificate header")
	}
	return x509.ParseCertificate(der)
}
