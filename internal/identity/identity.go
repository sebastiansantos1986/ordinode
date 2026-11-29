// Package identity extracts TLS client certificates from HTTP requests,
// either from the TLS connection (mTLS terminated by this process) or from a
// header set by a trusted reverse proxy.
//
// OWNER: architect; proxy authentication (ProxySecret, TrustedProxies,
// Middleware) added by fix agent B.
//
// Header mode is only trusted when the request proves it came from the
// proxy: it must carry ProxySecretHeader with the shared ProxySecret
// (compared in constant time) and, when TrustedProxies is set, come from one
// of those networks. A request failing the check is treated as carrying no
// certificate; Middleware also strips the certificate header from it.
//
// Supported header encodings (auto-detected):
//   - URL-escaped PEM (nginx $ssl_client_escaped_cert, Caddy, HAProxy)
//   - raw PEM, also with newlines replaced by spaces or tabs
//   - base64 DER (standard or URL alphabet, padding optional)
//   - Envoy XFCC: the Cert="<url-escaped PEM>" element
package identity

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// ErrNoCertificate means no client certificate was presented.
var ErrNoCertificate = errors.New("identity: no client certificate")

// ErrUntrustedProxy means a certificate header was present but the request
// did not prove it came from the trusted proxy. It wraps ErrNoCertificate.
var ErrUntrustedProxy = fmt.Errorf("%w (certificate header from an untrusted source ignored)", ErrNoCertificate)

// DefaultProxySecretHeader is the header carrying the proxy shared secret
// when Extractor.ProxySecretHeader is empty.
const DefaultProxySecretHeader = "X-MDM-Proxy-Secret"

// MinProxySecretLen is the minimum accepted ProxySecret length.
const MinProxySecretLen = 16

// Extractor finds the client certificate of a request.
type Extractor struct {
	// Header, if non-empty, is the request header carrying the client
	// certificate from a trusted TLS-terminating proxy.
	Header string
	// ProxySecretHeader names the header with the proxy shared secret
	// (default DefaultProxySecretHeader).
	ProxySecretHeader string
	// ProxySecret is the shared secret the proxy sends. Required for header
	// mode: with Header set and ProxySecret empty, the header is never
	// trusted (fail closed).
	ProxySecret string
	// TrustedProxies, if non-empty, additionally restricts header mode to
	// requests whose RemoteAddr is in one of these networks.
	TrustedProxies []netip.Prefix
}

type trustedKey struct{}

func (e Extractor) secretHeader() string {
	if e.ProxySecretHeader != "" {
		return e.ProxySecretHeader
	}
	return DefaultProxySecretHeader
}

// FromTrustedProxy reports whether r proves it came through the trusted
// proxy (shared secret, and source network when TrustedProxies is set).
// Always false when Header is empty.
func (e Extractor) FromTrustedProxy(r *http.Request) bool {
	if e.Header == "" {
		return false
	}
	if v, ok := r.Context().Value(trustedKey{}).(bool); ok {
		return v
	}
	return e.checkProxy(r)
}

func (e Extractor) checkProxy(r *http.Request) bool {
	if e.ProxySecret == "" {
		return false
	}
	got := r.Header.Values(e.secretHeader())
	if len(got) != 1 || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got[0])), []byte(e.ProxySecret)) != 1 {
		return false
	}
	if len(e.TrustedProxies) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range e.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Middleware checks the proxy proof once per request. It removes the secret
// header (handlers never see it) and, when the check fails, the certificate
// header too. A no-op when Header is empty.
func (e Extractor) Middleware(next http.Handler) http.Handler {
	if e.Header == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := e.checkProxy(r)
		r = r.Clone(context.WithValue(r.Context(), trustedKey{}, ok))
		r.Header.Del(e.secretHeader())
		if !ok {
			r.Header.Del(e.Header)
		}
		next.ServeHTTP(w, r)
	})
}

// ParseTrustedProxies parses a comma/space separated list of CIDRs or bare
// IP addresses.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if strings.Contains(f, "/") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, fmt.Errorf("identity: trusted proxy %q: %v", f, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("identity: trusted proxy %q: %v", f, err)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// ClientCert returns the leaf client certificate. The TLS peer certificate
// wins when present; otherwise the configured header is decoded, but only
// when the request comes from the trusted proxy (FromTrustedProxy), else
// ErrUntrustedProxy. It does NOT verify the certificate (use pki.CA.Verify).
func (e Extractor) ClientCert(r *http.Request) (*x509.Certificate, error) {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0], nil
	}
	if e.Header == "" {
		return nil, ErrNoCertificate
	}
	if !e.FromTrustedProxy(r) {
		if strings.TrimSpace(r.Header.Get(e.Header)) != "" {
			return nil, ErrUntrustedProxy
		}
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
