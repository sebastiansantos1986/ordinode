package identity

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestIdentityHeader(t *testing.T) {
	ca := testutil.NewCA(t)
	c, _ := ca.IssueClientEC(t, "dev")
	pemStr := string(testutil.CertPEM(c))
	cases := map[string]string{
		"escaped": url.QueryEscape(pemStr),
		"spaces":  strings.ReplaceAll(strings.TrimSpace(pemStr), "\n", " "),
		"raw":     pemStr,
		"xfcc":    `By=spiffe://x;Hash=abc;Cert="` + url.QueryEscape(pemStr) + `";Subject="CN=dev"`,
	}
	for name, v := range cases {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("X-Client-Cert", strings.ReplaceAll(v, "\n", "\t"))
		if name == "raw" {
			r.Header.Set("X-Client-Cert", strings.ReplaceAll(v, "\n", " "))
		}
		r.Header.Set(DefaultProxySecretHeader, testSecret)
		got, err := Extractor{Header: "X-Client-Cert", ProxySecret: testSecret}.ClientCert(r)
		if err != nil || !got.Equal(c) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	b64, _ := ParseCertHeader(strings.Join(strings.Split(strings.TrimSpace(pemStr), "\n")[1:len(strings.Split(strings.TrimSpace(pemStr), "\n"))-1], ""))
	if b64 == nil || !b64.Equal(c) {
		t.Fatal("base64 der")
	}
	r := httptest.NewRequest("POST", "/", nil)
	if _, err := (Extractor{}).ClientCert(r); err != ErrNoCertificate {
		t.Fatal("expected ErrNoCertificate")
	}
}

const testSecret = "0123456789abcdef-secret"

func TestProxyProof(t *testing.T) {
	ca := testutil.NewCA(t)
	c, _ := ca.IssueClientEC(t, "dev")
	hdr := url.QueryEscape(string(testutil.CertPEM(c)))
	trusted, err := ParseTrustedProxies("10.0.0.0/8, 192.0.2.7")
	if err != nil || len(trusted) != 2 {
		t.Fatalf("parse: %v %v", trusted, err)
	}
	if _, err := ParseTrustedProxies("10.0.0.0/33"); err == nil {
		t.Fatal("bad CIDR accepted")
	}
	req := func(secret, remote string) *http.Request {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = remote
		r.Header.Set("X-Client-Cert", hdr)
		if secret != "" {
			r.Header.Set(DefaultProxySecretHeader, secret)
		}
		return r
	}
	cases := []struct {
		name   string
		e      Extractor
		secret string
		remote string
		ok     bool
	}{
		{"no secret configured fails closed", Extractor{Header: "X-Client-Cert"}, "", "10.1.1.1:1", false},
		{"missing secret", Extractor{Header: "X-Client-Cert", ProxySecret: testSecret}, "", "10.1.1.1:1", false},
		{"wrong secret", Extractor{Header: "X-Client-Cert", ProxySecret: testSecret}, "nope", "10.1.1.1:1", false},
		{"good secret", Extractor{Header: "X-Client-Cert", ProxySecret: testSecret}, testSecret, "203.0.113.1:1", true},
		{"good secret, untrusted source", Extractor{Header: "X-Client-Cert", ProxySecret: testSecret, TrustedProxies: trusted}, testSecret, "203.0.113.1:1", false},
		{"good secret, trusted CIDR", Extractor{Header: "X-Client-Cert", ProxySecret: testSecret, TrustedProxies: trusted}, testSecret, "10.2.3.4:5", true},
		{"good secret, trusted IP", Extractor{Header: "X-Client-Cert", ProxySecret: testSecret, TrustedProxies: trusted}, testSecret, "192.0.2.7:443", true},
	}
	for _, tc := range cases {
		got, err := tc.e.ClientCert(req(tc.secret, tc.remote))
		if tc.ok != (err == nil) {
			t.Errorf("%s: err=%v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrNoCertificate) {
			t.Errorf("%s: want ErrNoCertificate, got %v", tc.name, err)
		}
		if tc.ok && !got.Equal(c) {
			t.Errorf("%s: wrong cert", tc.name)
		}
		// Through the middleware: headers are stripped as documented.
		var seen *http.Request
		tc.e.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r })).
			ServeHTTP(httptest.NewRecorder(), req(tc.secret, tc.remote))
		if seen.Header.Get(DefaultProxySecretHeader) != "" {
			t.Errorf("%s: secret header reached the handler", tc.name)
		}
		if tc.ok == (seen.Header.Get("X-Client-Cert") == "") {
			t.Errorf("%s: cert header present=%v", tc.name, seen.Header.Get("X-Client-Cert") != "")
		}
		if _, err := tc.e.ClientCert(seen); tc.ok != (err == nil) {
			t.Errorf("%s: after middleware err=%v", tc.name, err)
		}
	}
}
