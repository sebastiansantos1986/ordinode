package identity

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mdm/internal/testutil"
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
		got, err := Extractor{Header: "X-Client-Cert"}.ClientCert(r)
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
