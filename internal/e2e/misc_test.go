package e2e

import (
	"context"
	"crypto/x509"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/server"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// TestProfileSigningCert: a dedicated signing certificate (with chain)
// signs the enrollment profile instead of the CA.
func TestProfileSigningCert(t *testing.T) {
	signCA := testutil.NewCA(t)
	signCert, signKey := signCA.IssueClientRSA(t, "Profile Signer")
	e := newEnvWith(t, false, func(dir string) map[string]string {
		chain := append(testutil.CertPEM(signCert), testutil.CertPEM(signCA.Cert)...)
		cf, kf := filepath.Join(dir, "sign.pem"), filepath.Join(dir, "sign.key")
		must(t, os.WriteFile(cf, chain, 0o600))
		must(t, os.WriteFile(kf, testutil.KeyPEM(t, signKey), 0o600))
		return map[string]string{"MDM_PROFILE_SIGNING_CERT": cf, "MDM_PROFILE_SIGNING_KEY": kf}
	})
	e.profileSigner = signCert
	tok := e.createToken(core.PlatformMacOS, 0)
	_, _, body := e.do(e.client, "GET", tok.AppleEnrollURL, "", nil, nil)
	sd, err := cms.Verify(body)
	must(t, err)
	foundChain := false
	for _, c := range sd.Certificates {
		if c.Equal(signCA.Cert) {
			foundChain = true
		}
	}
	if !foundChain {
		t.Error("signing chain not embedded")
	}
	enrollMac(t, e)
}

// TestAPITokens: an API token works as bearer, is audited by name, and
// stops working when revoked.
func TestAPITokens(t *testing.T) {
	e := newEnv(t)
	var created struct {
		Token  core.APIToken `json:"token"`
		Secret string        `json:"secret"`
	}
	e.mustAPI(201, "POST", "/api-tokens", map[string]any{"name": "ci", "expires_at": nil}, &created)
	call := func(method, path string, body []byte) int {
		ct := ""
		if body != nil {
			ct = "application/json"
		}
		st, _, _ := e.do(e.client, method, e.baseURL+"/api/v1"+path, ct, body, map[string][]string{"Authorization": {"Bearer " + created.Secret}})
		return st
	}
	if st := call("GET", "/devices", nil); st != 200 {
		t.Fatalf("API token GET /devices: %d", st)
	}
	if st := call("POST", "/enrollment-tokens", []byte(`{"platform":"windows","max_uses":1}`)); st != 201 {
		t.Fatalf("API token create enrollment token: %d", st)
	}
	var audit list[core.AuditEvent]
	actor := "api:token:" + created.Token.ID
	e.mustAPI(200, "GET", "/audit?actor="+url.QueryEscape(actor), nil, &audit)
	if len(audit.Items) == 0 {
		t.Errorf("no audit events for actor %s", actor)
	}
	// Only the bootstrap token manages API tokens: an API token cannot list,
	// mint or revoke them (no escalation from a leaked token).
	if st := call("GET", "/api-tokens", nil); st != 403 {
		t.Errorf("API token GET /api-tokens: %d, want 403", st)
	}
	if st := call("POST", "/api-tokens", []byte(`{"name":"escalate"}`)); st != 403 {
		t.Errorf("API token POST /api-tokens: %d, want 403", st)
	}
	if st := call("DELETE", "/api-tokens/"+created.Token.ID, nil); st != 403 {
		t.Errorf("API token DELETE /api-tokens/{id}: %d, want 403", st)
	}
	var toks list[core.APIToken]
	e.mustAPI(200, "GET", "/api-tokens", nil, &toks)
	if len(toks.Items) != 1 || toks.Items[0].ID != created.Token.ID || toks.Items[0].RevokedAt != nil {
		t.Errorf("api tokens after refused calls: %s", dump(toks.Items))
	}
	e.mustAPI(204, "DELETE", "/api-tokens/"+created.Token.ID, nil, nil)
	if st := call("GET", "/devices", nil); st != 401 {
		t.Errorf("revoked API token: %d", st)
	}
	if st, _, _ := e.do(e.client, "GET", e.baseURL+"/api/v1/devices", "", nil, nil); st != 401 {
		t.Errorf("no token: %d", st)
	}
	// The server speaks HTTP/2 over TLS (as http.Server.ServeTLS does).
	if res, err := e.client.Get(e.baseURL + "/healthz"); err != nil {
		t.Fatal(err)
	} else {
		res.Body.Close()
		if res.ProtoMajor != 2 {
			t.Errorf("proto %s, want HTTP/2", res.Proto)
		}
	}
	// Unauthenticated health endpoints.
	for _, p := range []string{"/healthz", "/api/v1/health"} {
		if st, _, _ := e.do(e.client, "GET", e.baseURL+p, "", nil, nil); st != 200 {
			t.Errorf("%s: %d", p, st)
		}
	}
}

// TestCAPersists: a second process with the same CA dir loads the same CA.
func TestCAPersists(t *testing.T) {
	e := newEnv(t)
	cfg, err := config.Load(func(k string) string {
		return map[string]string{"MDM_SERVER_URL": e.baseURL, "MDM_DATA_DIR": t.TempDir(), "MDM_CA_DIR": e.caDir, "MDM_CVE_FEEDS": "false"}[k]
	})
	must(t, err)
	app, err := server.New(context.Background(), cfg, server.Options{})
	must(t, err)
	defer app.Close()
	if !app.CA.Certificate().Equal(e.caCert) {
		t.Error("CA regenerated instead of loaded")
	}
	if app.Topic != "" {
		t.Error("topic without push cert")
	}
}

// TestSignedMobileconfig: a CMS-signed .mobileconfig is accepted and its
// identifier extracted; the device receives it unchanged.
func TestSignedMobileconfig(t *testing.T) {
	e := newEnv(t)
	m, d := enrollMac(t, e)
	content, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.signed",
		"PayloadUUID": core.NewID(), "PayloadDisplayName": "Signed", "PayloadContent": []any{},
	})
	must(t, err)
	ca := testutil.NewCA(t)
	cert, key := ca.IssueClientRSA(t, "Vendor")
	signed, err := cms.Sign(content, cert, key, &cms.SignOptions{ExtraCertificates: []*x509.Certificate{ca.Cert}})
	must(t, err)
	var p core.Profile
	e.mustAPI(201, "POST", "/profiles", core.ProfileInput{Name: "Signed", Platform: core.PlatformMacOS, MobileConfig: signed}, &p)
	if p.Identifier != "com.example.signed" {
		t.Errorf("identifier %q", p.Identifier)
	}
	e.mustAPI(201, "PUT", "/profiles/"+p.ID+"/assignments/"+d.ID, nil, nil)
	cmd := m.idle()
	if requestType(cmd) != "InstallProfile" {
		t.Fatalf("got %v", cmd)
	}
	if pl, _ := cmd["Command"].(map[string]any)["Payload"].([]byte); string(pl) != string(signed) {
		t.Error("signed payload altered")
	}
	m.ack(cmd)
}

// TestTokenRulesAndSearch: max_uses, expiry, revocation and device search.
func TestTokenRulesAndSearch(t *testing.T) {
	e := newEnv(t)
	var tc tokenCreated
	e.mustAPI(201, "POST", "/enrollment-tokens", core.CreateEnrollmentTokenRequest{Platform: core.PlatformWindows, MaxUses: 2}, &tc)
	for i := 0; i < 2; i++ {
		newWin(e).enroll(tc.Secret)
	}
	w3 := newWin(e)
	_, enrollURL := w3.discover()
	if st, b := w3.requestSecurityToken(enrollURL, tc.Secret); st != 500 || !strings.Contains(string(b), "Authentication") {
		t.Errorf("third use of a 2-use token: %d", st)
	}

	past := time.Now().Add(-time.Hour)
	var expired tokenCreated
	st, b := e.api("POST", "/enrollment-tokens", core.CreateEnrollmentTokenRequest{Platform: core.PlatformMacOS, ExpiresAt: &past}, &expired)
	if st == 201 {
		if st, _, _ := e.do(e.client, "GET", expired.AppleEnrollURL, "", nil, nil); st != 403 {
			t.Errorf("expired token profile download: %d", st)
		}
	} else if st != 400 {
		t.Errorf("create expired token: %d %s", st, b)
	}

	rev := e.createToken(core.PlatformMacOS, 0)
	e.mustAPI(204, "DELETE", "/enrollment-tokens/"+rev.Token.ID, nil, nil)
	if st, _, _ := e.do(e.client, "GET", rev.AppleEnrollURL, "", nil, nil); st != 403 {
		t.Errorf("revoked token profile download: %d", st)
	}

	// Search by name / serial / identifier, as the UI does.
	m, md := enrollMac(t, e)
	for _, q := range []string{"Ada", m.Serial, m.UDID} {
		var l list[core.Device]
		e.mustAPI(200, "GET", "/devices?search="+url.QueryEscape(q), nil, &l)
		if len(l.Items) != 1 || l.Items[0].ID != md.ID {
			t.Errorf("search %q: %d results", q, len(l.Items))
		}
	}
	// Pagination envelope.
	var l list[core.Device]
	e.mustAPI(200, "GET", "/devices?limit=1", nil, &l)
	if len(l.Items) != 1 || l.NextOffset == nil || *l.NextOffset != 1 {
		t.Errorf("page 1: %d items next %v", len(l.Items), l.NextOffset)
	}
	e.mustAPI(200, "GET", "/devices?limit=1&offset=1", nil, &l)
	if len(l.Items) != 1 {
		t.Errorf("page 2: %d items", len(l.Items))
	}
}
