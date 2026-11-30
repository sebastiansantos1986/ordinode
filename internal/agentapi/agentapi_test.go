package agentapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

var bg = context.Background()

func TestNewServiceValidates(t *testing.T) {
	_, err := NewService(ServiceConfig{})
	testutil.SkipIfNotImplemented(t, err)
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if _, err := NewHandler(HandlerConfig{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("NewHandler err = %v", err)
	}
}

func TestParseCSRRejectsGarbage(t *testing.T) {
	_, err := ParseCSR([]byte("not a csr"))
	testutil.SkipIfNotImplemented(t, err)
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func TestRegisterMountsPrefix(t *testing.T) {
	mux := http.NewServeMux()
	(&Handler{}).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, core.PathAgentPolicy, nil))
	if rec.Code == http.StatusNotFound {
		t.Fatal("agent prefix not mounted")
	}
}

func csrFor(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParseCSR(t *testing.T) {
	p256 := testutil.ECKey(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	for name, der := range map[string][]byte{"p256": csrFor(t, p256), "p384": csrFor(t, p384), "rsa2048": csrFor(t, testutil.SharedRSAKey(t))} {
		if _, err := ParseCSR(der); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := csrFor(t, p256)
	bad[len(bad)-3] ^= 0xff // break the signature
	for name, der := range map[string][]byte{"empty": nil, "p521": csrFor(t, p521), "rsa1024": csrFor(t, rsa1024), "bad signature": bad,
		"huge": make([]byte, MaxCSRBytes+1)} {
		if _, err := ParseCSR(der); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestCreateTokenBounds(t *testing.T) {
	e := newEnv(t)
	now := e.clock.Now()
	tok, secret, err := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{Description: "  lab\x00 ", Platform: core.PlatformWindows})
	if err != nil {
		t.Fatal(err)
	}
	if secret == "" || tok.SecretHash != core.HashSecret(secret) || tok.Description != "lab" || !tok.ExpiresAt.Equal(now.Add(core.DefaultAgentTokenTTL)) {
		t.Fatalf("token = %+v", tok)
	}
	past, far := now.Add(-time.Minute), now.Add(core.MaxAgentTokenTTL+time.Hour)
	for name, req := range map[string]core.CreateAgentTokenRequest{
		"past": {ExpiresAt: &past}, "too far": {ExpiresAt: &far}, "bad platform": {Platform: "ios"}, "negative uses": {MaxUses: -1},
	} {
		if _, _, err := e.svc.CreateToken(bg, req); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: "nope"}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
	d := e.mdmDevice(core.PlatformWindows, "PF1234567")
	bound, _, err := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID, MaxUses: 10})
	if err != nil || bound.MaxUses != 1 || bound.Platform != core.PlatformWindows {
		t.Fatalf("bound token = %+v %v", bound, err)
	}
	if _, _, err := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID, Platform: core.PlatformMacOS}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("bound platform mismatch: %v", err)
	}
	if ev := e.audit.find("agent_token.created"); len(ev) != 2 {
		t.Errorf("audit = %d", len(ev))
	}
	for _, ev := range e.audit.events {
		for _, v := range ev.Details {
			if v == secret {
				t.Fatal("secret in audit details")
			}
		}
	}
}

func TestEnrollHappyPath(t *testing.T) {
	e := newEnv(t)
	tok := e.token(core.CreateAgentTokenRequest{})
	res, err := e.svc.Enroll(bg, enrollReq(tok, newAgentKey(t), core.PlatformMacOS, "C02ABCDEF01"))
	if err != nil {
		t.Fatal(err)
	}
	cert := mustParse(t, res.Certificate)
	if err := e.ca.VerifyTemplate(bg, cert, core.CertTemplateAgentIdentity); err != nil {
		t.Fatalf("template: %v", err)
	}
	if len(cert.DNSNames) != 0 || cert.Subject.CommonName != core.AgentCertCommonName(res.Agent.ID) {
		t.Errorf("cert subject %v sans %v", cert.Subject, cert.DNSNames)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got < core.AgentCertValidity || got > core.AgentCertValidity+time.Hour {
		t.Errorf("validity %v", got)
	}
	a, _ := e.store.GetAgent(bg, res.Agent.ID)
	if a.Status != core.AgentStatusActive || a.CertFingerprint != core.CertFingerprint(cert.Raw) || a.CertSerial != core.SerialString(cert.SerialNumber) ||
		a.SerialNumber != "C02ABCDEF01" || a.Health.Architecture != "arm64" {
		t.Errorf("agent = %+v", a)
	}
	d, _ := e.store.GetDevice(bg, res.DeviceID)
	if d.Status != core.DeviceStatusUnmanaged || d.Identifier != "agent:C02ABCDEF01" || d.SerialNumber != "C02ABCDEF01" {
		t.Errorf("device = %+v", d)
	}
	ev := e.audit.find("agent.enrolled")
	if len(ev) != 1 || ev[0].Details["link"] != linkNew || ev[0].Actor != "agent:"+res.Agent.ID {
		t.Errorf("audit = %+v", ev)
	}
	// Placeholder serial -> agent:<agentID>.
	res2, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformWindows, "To Be Filled By O.E.M."))
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := e.store.GetDevice(bg, res2.DeviceID)
	if d2.Identifier != "agent:"+res2.Agent.ID {
		t.Errorf("placeholder serial identifier = %q", d2.Identifier)
	}
}

func TestEnrollTokenFailures(t *testing.T) {
	e := newEnv(t)
	k := newAgentKey(t)
	soon := e.clock.Now().Add(time.Hour)
	expiring := e.token(core.CreateAgentTokenRequest{ExpiresAt: &soon})
	revokedTok, revokedSecret, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{})
	_ = e.svc.RevokeToken(bg, revokedTok.ID)
	single := e.token(core.CreateAgentTokenRequest{MaxUses: 1})
	if _, err := e.svc.Enroll(bg, enrollReq(single, k, core.PlatformMacOS, "SERIAL0001")); err != nil {
		t.Fatal(err)
	}
	winOnly := e.token(core.CreateAgentTokenRequest{Platform: core.PlatformWindows})
	e.clock.Advance(2 * time.Hour)
	cases := map[string]string{"unknown": "no-such-token-secret", "expired": expiring, "revoked": revokedSecret, "exhausted": single, "other platform": winOnly, "empty": ""}
	for name, secret := range cases {
		_, err := e.svc.Enroll(bg, enrollReq(secret, newAgentKey(t), core.PlatformMacOS, "SERIAL0002"))
		if !errors.Is(err, core.ErrTokenInvalid) {
			t.Errorf("%s: err = %v, want ErrTokenInvalid", name, err)
		}
	}
	if n := len(e.audit.find("agent.enroll_failed")); n != len(cases) {
		t.Errorf("enroll_failed audits = %d, want %d", n, len(cases))
	}
	// Bad CSR: ErrInvalid and the token is not consumed.
	tokObj, secret, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{MaxUses: 1})
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	req := enrollReq(secret, k, core.PlatformMacOS, "SERIAL0003")
	req.CSR = csrFor(t, rsa1024)
	if _, err := e.svc.Enroll(bg, req); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad csr: %v", err)
	}
	if got, _ := e.store.GetAgentToken(bg, tokObj.ID); got.Uses != 0 {
		t.Errorf("token consumed by a failed enrollment: uses %d", got.Uses)
	}
	if _, err := e.svc.Enroll(bg, enrollReq(secret, k, "ios", "SERIAL0003")); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("bad platform: %v", err)
	}
}

// TestEnrollCompensation: a failure after the token use was consumed undoes
// everything the enrollment did (token use, device, agent, certificate).
func TestEnrollCompensation(t *testing.T) {
	boom := errors.New("store down")
	certsRevoked := func(e *env) (issued, revoked int) {
		e.store.mu.Lock()
		defer e.store.mu.Unlock()
		for _, c := range e.store.certs {
			issued++
			if c.RevokedAt != nil {
				revoked++
			}
		}
		return
	}
	check := func(t *testing.T, e *env, tokID string, devices int) {
		t.Helper()
		if got, _ := e.store.GetAgentToken(bg, tokID); got.Uses != 0 {
			t.Errorf("token use not given back: %d", got.Uses)
		}
		if n := len(e.store.agents); n != 0 {
			t.Errorf("agents left: %d", n)
		}
		if n := len(e.store.devices); n != devices {
			t.Errorf("devices = %d, want %d", n, devices)
		}
		if issued, revoked := certsRevoked(e); issued != 1 || revoked != 1 {
			t.Errorf("certificates issued %d revoked %d, want 1/1", issued, revoked)
		}
	}

	t.Run("CreateAgentFails", func(t *testing.T) {
		e := newEnv(t)
		tok, secret, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{MaxUses: 1})
		e.store.failCreateAgent = boom
		if _, err := e.svc.Enroll(bg, enrollReq(secret, newAgentKey(t), core.PlatformMacOS, "C02ROLL0001")); !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
		check(t, e, tok.ID, 0) // the new agent-only device is deleted
		e.store.failCreateAgent = nil
		if _, err := e.svc.Enroll(bg, enrollReq(secret, newAgentKey(t), core.PlatformMacOS, "C02ROLL0001")); err != nil {
			t.Fatalf("retry with the single-use token: %v", err)
		}
	})
	t.Run("PendingLinkPlaceholder", func(t *testing.T) {
		e := newEnv(t)
		e.mdmDevice(core.PlatformMacOS, "C02ROLL0002")
		tok, secret, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{})
		e.store.failCreateAgent = boom
		if _, err := e.svc.Enroll(bg, enrollReq(secret, newAgentKey(t), core.PlatformMacOS, "C02ROLL0002")); !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
		check(t, e, tok.ID, 1) // placeholder deleted, MDM device kept
		if links, _ := e.svc.PendingLinks(bg); len(links) != 0 {
			t.Errorf("pending links = %+v", links)
		}
	})
	t.Run("FailureAfterAgentCreated", func(t *testing.T) {
		e := newEnv(t)
		d := e.mdmDevice(core.PlatformMacOS, "C02ROLL0003")
		tok, secret, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID, MaxUses: 1})
		e.store.failGetSetting = map[string]error{core.SettingAgentPolicy: boom}
		if _, err := e.svc.Enroll(bg, enrollReq(secret, newAgentKey(t), core.PlatformMacOS, "C02ROLL0003")); !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
		check(t, e, tok.ID, 1) // agent deleted; the existing device is kept
		if _, err := e.store.GetDevice(bg, d.ID); err != nil {
			t.Fatalf("bound device deleted: %v", err)
		}
		if ev := e.audit.find("agent.enrolled"); len(ev) != 0 {
			t.Errorf("rolled-back enrollment audited as enrolled: %+v", ev)
		}
	})
}

func TestEnrollBoundToken(t *testing.T) {
	e := newEnv(t)
	d := e.mdmDevice(core.PlatformMacOS, "C02BOUND001")
	_, secret, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID})
	// A contradicting serial is refused.
	if _, err := e.svc.Enroll(bg, enrollReq(secret, newAgentKey(t), core.PlatformMacOS, "C02OTHER001")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("serial mismatch: %v", err)
	}
	// The refused attempt released the use.
	res, err := e.svc.Enroll(bg, enrollReq(secret, newAgentKey(t), core.PlatformMacOS, "C02BOUND001"))
	if err != nil {
		t.Fatal(err)
	}
	if res.DeviceID != d.ID {
		t.Fatalf("linked to %s, want MDM device %s", res.DeviceID, d.ID)
	}
	if ev := e.audit.find("agent.enrolled"); ev[len(ev)-1].Details["link"] != linkToken {
		t.Errorf("link = %v", ev[len(ev)-1].Details)
	}
	// Other platform token for the same device.
	_, wsec, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID})
	if _, err := e.svc.Enroll(bg, enrollReq(wsec, newAgentKey(t), core.PlatformWindows, "C02BOUND001")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Errorf("platform mismatch: %v", err)
	}
	// Device deleted -> token useless.
	_, dsec, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID})
	_ = e.store.DeleteDevice(bg, d.ID)
	if _, err := e.svc.Enroll(bg, enrollReq(dsec, newAgentKey(t), core.PlatformMacOS, "C02BOUND001")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Errorf("deleted device: %v", err)
	}
}

// TestSerialSpoofingProtection: rule 4 of links.go and admin approval.
func TestSerialSpoofingProtection(t *testing.T) {
	e := newEnv(t)
	real := e.mdmDevice(core.PlatformMacOS, "C02SPOOF001")
	tok := e.token(core.CreateAgentTokenRequest{})
	res, err := e.svc.Enroll(bg, enrollReq(tok, newAgentKey(t), core.PlatformMacOS, "C02SPOOF001"))
	if err != nil {
		t.Fatal(err)
	}
	if res.DeviceID == real.ID {
		t.Fatal("agent merged into the MDM device without a bound token or approval")
	}
	ph, _ := e.store.GetDevice(bg, res.DeviceID)
	if ph.Status != core.DeviceStatusUnmanaged || ph.SerialNumber != "" || ph.Identifier != "agent:"+res.Agent.ID {
		t.Fatalf("placeholder = %+v", ph)
	}
	links, err := e.svc.PendingLinks(bg)
	if err != nil || len(links) != 1 || links[0].AgentID != res.Agent.ID || links[0].CandidateDeviceID != real.ID || links[0].ClaimedSerial != "C02SPOOF001" {
		t.Fatalf("pending links = %+v %v", links, err)
	}
	if len(e.audit.find("agent.link_pending")) != 1 {
		t.Error("no agent.link_pending audit")
	}
	if ag, _ := e.store.GetAgent(bg, res.Agent.ID); ag.PendingLink == nil || ag.PendingLink.CandidateDeviceID != real.ID || res.Agent.PendingLink == nil {
		t.Fatalf("agent pending link = %+v", ag.PendingLink)
	}
	// Inventory stays on the placeholder, serial not exposed for correlation.
	if _, err := e.svc.Inventory(bg, res.Agent.ID, core.AgentInventory{OS: &core.AgentOS{Version: "1.0"}}); err != nil {
		t.Fatal(err)
	}
	if len(e.store.snapshots(real.ID)) != 0 {
		t.Fatal("inventory on the MDM device")
	}
	ph, _ = e.store.GetDevice(bg, res.DeviceID)
	if ph.SerialNumber != "" {
		t.Errorf("placeholder got the serial: %+v", ph)
	}
	// Notification to the real device is refused (no active agent there).
	if _, err := e.svc.CreateNotification(bg, core.CreateNotificationRequest{DeviceID: real.ID, Title: "t", Body: "b"}); !errors.Is(err, core.ErrConflict) {
		t.Errorf("notification to unlinked MDM device: %v", err)
	}

	// Approval links it.
	if _, err := e.svc.ApproveLink(bg, "nope", ""); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("approve unknown: %v", err)
	}
	a, err := e.svc.ApproveLink(core.WithActor(bg, "user:admin"), res.Agent.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.DeviceID != real.ID {
		t.Fatalf("approved agent device = %s", a.DeviceID)
	}
	if _, err := e.store.GetDevice(bg, res.DeviceID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("placeholder not deleted: %v", err)
	}
	if links, _ := e.svc.PendingLinks(bg); len(links) != 0 {
		t.Errorf("links after approval = %+v", links)
	}
	if ev := e.audit.find("agent.link_approved"); len(ev) != 1 || ev[0].Actor != "user:admin" {
		t.Errorf("approve audit = %+v", ev)
	}
	if _, err := e.svc.Inventory(bg, res.Agent.ID, core.AgentInventory{OS: &core.AgentOS{Version: "15.2"}}); err != nil {
		t.Fatal(err)
	}
	if got := e.store.snapshots(real.ID); len(got) != 1 || got[0].SerialNumber != "C02SPOOF001" {
		t.Errorf("snapshots after approval = %+v", got)
	}
	if d, _ := e.store.GetDevice(bg, real.ID); d.OSVersion != "15.1" {
		t.Errorf("MDM fields overwritten: %+v", d)
	}
	if ag, _ := e.store.GetAgent(bg, res.Agent.ID); ag.PendingLink != nil {
		t.Errorf("pending link kept after approval: %+v", ag.PendingLink)
	}
	if err := e.svc.RejectLink(bg, res.Agent.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("reject an approved agent: %v", err)
	}

	// Rejection: the claim is refused, the agent and its placeholder go.
	res2, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "C02SPOOF001"))
	if err != nil {
		t.Fatal(err)
	}
	if links, _ := e.svc.PendingLinks(bg); len(links) != 1 || links[0].AgentID != res2.Agent.ID {
		t.Fatalf("links = %+v", links)
	}
	if err := e.svc.RejectLink(core.WithActor(bg, "user:admin"), res2.Agent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.GetAgent(bg, res2.Agent.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("rejected agent kept: %v", err)
	}
	if _, err := e.store.GetDevice(bg, res2.DeviceID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("placeholder kept: %v", err)
	}
	if ev := e.audit.find("agent.link_rejected"); len(ev) != 1 || ev[0].Actor != "user:admin" {
		t.Errorf("reject audit = %+v", ev)
	}
	if links, _ := e.svc.PendingLinks(bg); len(links) != 0 {
		t.Errorf("links after reject = %+v", links)
	}
}

func TestSerialLinkingAgentOnlyDevices(t *testing.T) {
	e := newEnv(t)
	first, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformWindows, "PF0LINK01"))
	if err != nil {
		t.Fatal(err)
	}
	// Same serial while the first agent is active: pending, not a takeover.
	second, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformWindows, "PF0LINK01"))
	if err != nil {
		t.Fatal(err)
	}
	if second.DeviceID == first.DeviceID {
		t.Fatal("second agent took over an agent-only device with an active agent")
	}
	if a, _ := e.store.GetAgent(bg, first.Agent.ID); a.Status != core.AgentStatusActive {
		t.Fatal("first agent was revoked by an unbound enrollment")
	}
	// After the first agent is revoked (uninstall), a reinstall links by serial.
	if err := e.svc.Revoke(bg, first.Agent.ID); err != nil {
		t.Fatal(err)
	}
	third, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformWindows, "pf0link01"))
	if err != nil {
		t.Fatal(err)
	}
	if third.DeviceID != first.DeviceID {
		t.Fatalf("reinstall not linked by serial: %s vs %s", third.DeviceID, first.DeviceID)
	}
	if ev := e.audit.find("agent.enrolled"); ev[len(ev)-1].Details["link"] != linkSerial {
		t.Errorf("link mode = %v", ev[len(ev)-1].Details)
	}
	// Other platform never matches.
	mac, _ := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "PF0LINK01"))
	if mac.DeviceID == first.DeviceID {
		t.Error("cross-platform link")
	}
}

func TestEnrollReplacesPreviousAgent(t *testing.T) {
	e := newEnv(t)
	d := e.mdmDevice(core.PlatformMacOS, "C02REPL0001")
	_, s1, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID})
	r1, err := e.svc.Enroll(bg, enrollReq(s1, newAgentKey(t), core.PlatformMacOS, "C02REPL0001"))
	if err != nil {
		t.Fatal(err)
	}
	_, s2, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID})
	r2, err := e.svc.Enroll(bg, enrollReq(s2, newAgentKey(t), core.PlatformMacOS, "C02REPL0001"))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := e.store.GetAgent(bg, r1.Agent.ID)
	if old.Status != core.AgentStatusRevoked || old.RevokedAt == nil {
		t.Fatalf("old agent = %+v", old)
	}
	if c, _ := e.store.GetCertificateBySerial(bg, old.CertSerial); c.RevokedAt == nil {
		t.Error("old certificate not revoked")
	}
	if _, err := e.svc.Identify(bg, old.CertFingerprint); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("old agent identify: %v", err)
	}
	if a, err := e.svc.Identify(bg, r2.Agent.CertFingerprint); err != nil || a.ID != r2.Agent.ID {
		t.Errorf("new agent identify: %v", err)
	}
	if ev := e.audit.find("agent.replaced"); len(ev) != 1 || ev[0].TargetID != r1.Agent.ID {
		t.Errorf("replaced audit = %+v", ev)
	}
}

func TestSanitizeHeartbeat(t *testing.T) {
	long := strings.Repeat("é", 300)
	up, neg, bat := int64(10), int64(-5), 150
	in := core.AgentHeartbeat{
		Hostname: "host\x00name\xff", Model: long, Architecture: strings.Repeat("a", 50), AgentVersion: strings.Repeat("9", 100),
		UptimeSeconds: &up, BatteryPercent: &bat,
		InstalledKBs: []string{"kb5032190", "KB5032190", "5031455", "bogus", "KB12", ""},
	}
	out := SanitizeHeartbeat(in)
	if out.Hostname != "hostname�" {
		t.Errorf("hostname = %q", out.Hostname)
	}
	if len(out.Model) > core.MaxAgentStringLen || !strings.HasPrefix(out.Model, "é") || !strings.HasSuffix(out.Model, "é") {
		t.Errorf("model len %d", len(out.Model))
	}
	if len(out.Architecture) != 20 || len(out.AgentVersion) != core.MaxAgentShortLen {
		t.Errorf("arch %q version %q", out.Architecture, out.AgentVersion)
	}
	if out.BatteryPercent != nil || out.UptimeSeconds == nil || *out.UptimeSeconds != 10 {
		t.Errorf("battery %v uptime %v", out.BatteryPercent, out.UptimeSeconds)
	}
	if strings.Join(out.InstalledKBs, ",") != "KB5032190,KB5031455" {
		t.Errorf("kbs = %v", out.InstalledKBs)
	}
	in.UptimeSeconds = &neg
	in.InstalledKBs = make([]string, core.MaxAgentKBs+50)
	for i := range in.InstalledKBs {
		in.InstalledKBs[i] = "KB" + strings.Repeat("1", 4) + string(rune('0'+i%10)) + string(rune('0'+(i/10)%10)) + string(rune('0'+(i/100)%10)) + string(rune('0'+(i/1000)%10))
	}
	out = SanitizeHeartbeat(in)
	if out.UptimeSeconds != nil || len(out.InstalledKBs) != core.MaxAgentKBs {
		t.Errorf("uptime %v kbs %d", out.UptimeSeconds, len(out.InstalledKBs))
	}
	if SanitizeHeartbeat(core.AgentHeartbeat{}).InstalledKBs != nil {
		t.Error("nil KBs must stay nil (not reported)")
	}
}

func TestSanitizeInventory(t *testing.T) {
	apps := make([]core.AgentSoftware, core.MaxAgentSoftware+10)
	for i := range apps {
		apps[i] = core.AgentSoftware{Name: "App", Version: strings.Repeat("1", 100)}
	}
	apps[0].Name = " \x00 "
	out := SanitizeInventory(core.AgentInventory{
		OS:       &core.AgentOS{Name: strings.Repeat("n", 100), Version: strings.Repeat("v", 50), Build: strings.Repeat("b", 50), Release: strings.Repeat("r", 30), Edition: strings.Repeat("e", 200)},
		Software: apps,
	})
	if len(out.OS.Name) != 80 || len(out.OS.Version) != 40 || len(out.OS.Build) != 40 || len(out.OS.Release) != 20 || len(out.OS.Edition) != 120 {
		t.Errorf("os = %+v", out.OS)
	}
	if len(out.Software) != core.MaxAgentSoftware || len(out.Software[0].Version) != core.MaxAgentVersionLen {
		t.Errorf("software = %d", len(out.Software))
	}
	if SanitizeInventory(core.AgentInventory{}).Software == nil {
		t.Error("software must be a non-nil slice")
	}
}

func TestInventorySnapshotShape(t *testing.T) {
	e := newEnv(t)
	d := e.mdmDevice(core.PlatformWindows, "PF0SHAPE1")
	d.Model = ""
	_ = e.store.UpdateDevice(bg, d)
	_, secret, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID})
	req := enrollReq(secret, newAgentKey(t), core.PlatformWindows, "PF0SHAPE1")
	req.Model = "Dell Latitude 7440"
	req.AssignedUser = `CORP\alice`
	res, err := e.svc.Enroll(bg, req)
	if err != nil {
		t.Fatal(err)
	}
	no := false
	if _, err := e.svc.Heartbeat(bg, res.Agent.ID, core.AgentHeartbeat{DiskEncrypted: &no, InstalledKBs: []string{"KB5032190"}}); err != nil {
		t.Fatal(err)
	}
	captured := e.clock.Now().Add(-time.Minute)
	r, err := e.svc.Inventory(bg, res.Agent.ID, core.AgentInventory{CapturedAt: &captured,
		OS:       &core.AgentOS{Name: "Windows 11", Version: "10.0.26100.2314", Build: "26100", Release: "24H2", Edition: "Microsoft Windows 11 Enterprise"},
		Software: []core.AgentSoftware{{Name: "7-Zip", Version: "24.08", Publisher: "Igor Pavlov", InstallSource: "machine", BundleIdentifier: "7-Zip"}, {Name: ""}}})
	if err != nil || r.SoftwareCount != 1 {
		t.Fatalf("inventory = %+v %v", r, err)
	}
	s := e.store.snapshots(d.ID)[0]
	if s.Source != core.InventorySourceAgent || s.OSName != "Windows 11" || s.OSVersion != "10.0.26100.2314" || s.BuildVersion != "26100" ||
		s.DeviceName != "host-PF0SHAPE1" || s.SerialNumber != "PF0SHAPE1" || s.DiskEncryptionEnabled == nil || *s.DiskEncryptionEnabled {
		t.Errorf("snapshot = %+v", s)
	}
	if s.Extra["os_release"] != "24H2" || s.Extra["os_edition"] != "Microsoft Windows 11 Enterprise" || s.Extra["agent_id"] != res.Agent.ID ||
		s.Extra["assigned_user"] != `CORP\alice` || s.Extra["architecture"] != "arm64" || s.Extra["agent_version"] != "2.0.0" {
		t.Errorf("extra = %v", s.Extra)
	}
	if len(s.InstalledApps) != 1 || s.InstalledApps[0] != (core.InstalledApp{Name: "7-Zip", Identifier: "7-Zip", Version: "24.08", Publisher: "Igor Pavlov", InstallSource: "machine"}) {
		t.Errorf("apps = %+v", s.InstalledApps)
	}
	// MDM device: the agent never sets or changes its fields, not even
	// empty ones (MDM is the only writer).
	got, _ := e.store.GetDevice(bg, d.ID)
	if got.Model != "" || got.DeviceName != "Real Mac" || got.OSVersion != "15.1" || got.SerialNumber != d.SerialNumber {
		t.Errorf("device = %+v", got)
	}
	a, _ := e.store.GetAgent(bg, res.Agent.ID)
	if len(a.Health.InstalledKBs) != 1 || a.Health.InstalledKBsAt == nil {
		t.Errorf("health = %+v", a.Health)
	}
	// A heartbeat without KBs keeps them.
	_, _ = e.svc.Heartbeat(bg, res.Agent.ID, core.AgentHeartbeat{})
	if a, _ := e.store.GetAgent(bg, res.Agent.ID); len(a.Health.InstalledKBs) != 1 {
		t.Error("KBs dropped by a heartbeat that did not report them")
	}
}

func TestPolicyBounds(t *testing.T) {
	e := newEnv(t)
	p, _ := e.svc.Policy(bg)
	if *p != core.DefaultAgentPolicy() {
		t.Fatalf("default = %+v", p)
	}
	out, err := e.svc.SetPolicy(bg, core.AgentPolicy{InventoryIntervalSeconds: 5, NotificationPollSeconds: 99999, AllowCustomPopups: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.InventoryIntervalSeconds != 60 || out.NotificationPollSeconds != 300 || out.Version != "pol_2" || out.AllowSystemNotifications {
		t.Errorf("policy = %+v", out)
	}
	out, _ = e.svc.SetPolicy(bg, core.AgentPolicy{InventoryIntervalSeconds: 100000})
	if out.InventoryIntervalSeconds != 86400 || out.NotificationPollSeconds != 15 || out.Version != "pol_3" {
		t.Errorf("policy = %+v", out)
	}
	if got, _ := e.svc.Policy(bg); *got != *out {
		t.Errorf("stored %+v want %+v", got, out)
	}
	if len(e.audit.find("agent.policy_updated")) != 2 {
		t.Error("policy audit missing")
	}
}

func TestNotificationSettingsSanitize(t *testing.T) {
	def := core.DefaultNotificationSettings()
	out := SanitizeNotificationSettings(def, core.NotificationSettings{AccentColor: "red", PopupWidth: 5000, MaxDeferrals: 99, Presentation: "banner",
		Position: "middle", AppName: strings.Repeat("x", 300), HelpURL: "javascript:alert(1)", ShowClose: false})
	if out.AccentColor != def.AccentColor || out.PopupWidth != 720 || out.MaxDeferrals != 10 || out.Presentation != "custom" ||
		out.Position != "center" || len(out.AppName) != 200 || out.HelpURL != "" || out.ShowClose {
		t.Errorf("settings = %+v", out)
	}
	out = SanitizeNotificationSettings(def, core.NotificationSettings{AccentColor: "#00ff00", PopupWidth: 1, MaxDeferrals: -1, Presentation: "system", Position: "top_right", HelpURL: "https://help.example.com"})
	if out.AccentColor != "#00FF00" || out.PopupWidth != 420 || out.MaxDeferrals != 0 || out.Presentation != "system" || out.Position != "top_right" || out.HelpURL != "https://help.example.com" || out.AppName != def.AppName {
		t.Errorf("settings = %+v", out)
	}
	e := newEnv(t)
	if _, err := e.svc.SetSettings(bg, core.NotificationSettings{AppName: "Acme Updates"}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.svc.Settings(bg); st.AppName != "Acme Updates" || st.Organization != def.Organization {
		t.Errorf("stored = %+v", st)
	}
}

func TestNotificationsQueueAckActionIsolation(t *testing.T) {
	e := newEnv(t)
	r1, _ := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "C02NOTIF001"))
	r2, _ := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "C02NOTIF002"))
	admin := core.WithActor(bg, "user:u1")
	if _, err := e.svc.CreateNotification(admin, core.CreateNotificationRequest{DeviceID: r1.DeviceID, Title: " ", Body: "b"}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("empty title: %v", err)
	}
	if _, err := e.svc.CreateNotification(admin, core.CreateNotificationRequest{DeviceID: "nope", Title: "t", Body: "b"}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
	n, err := e.svc.CreateNotification(admin, core.CreateNotificationRequest{DeviceID: r1.DeviceID, Title: strings.Repeat("T", 200), Body: "b",
		Presentation: "system", Appearance: &core.NotificationSettings{AccentColor: "#112233"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Title) != 120 || n.Mode != "simulation" || n.Status != core.NotificationQueued || n.Presentation != "system" ||
		n.Appearance.AccentColor != "#112233" || n.CreatedBy != "user:u1" || n.Category != NotificationCategory {
		t.Errorf("notification = %+v", n)
	}
	// The other agent sees nothing and cannot touch it.
	if p, _ := e.svc.Pending(bg, r2.Agent.ID); len(p) != 0 {
		t.Errorf("other agent pending = %+v", p)
	}
	if err := e.svc.Ack(bg, r2.Agent.ID, n.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("other agent ack: %v", err)
	}
	if _, _, err := e.svc.RecordAction(bg, r2.Agent.ID, n.ID, core.NotificationActionInput{ActionID: "a1", Action: "dismiss"}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("other agent action: %v", err)
	}
	if p, _ := e.svc.Pending(bg, r1.Agent.ID); len(p) != 1 {
		t.Fatalf("pending = %+v", p)
	}
	if err := e.svc.Ack(bg, r1.Agent.ID, n.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Ack(bg, r1.Agent.ID, n.ID); err != nil {
		t.Errorf("second ack: %v", err)
	}
	for _, bad := range []core.NotificationActionInput{{ActionID: "", Action: "defer"}, {ActionID: "a1", Action: "install"}, {ActionID: "a\x01", Action: "defer"}} {
		if _, _, err := e.svc.RecordAction(bg, r1.Agent.ID, n.ID, bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	act, dup, err := e.svc.RecordAction(bg, r1.Agent.ID, n.ID, core.NotificationActionInput{ActionID: "a1", Action: "install_now"})
	if err != nil || dup || act.Mode != "simulation" || act.DeviceID != r1.DeviceID {
		t.Fatalf("action = %+v %v %v", act, dup, err)
	}
	again, dup, err := e.svc.RecordAction(bg, r1.Agent.ID, n.ID, core.NotificationActionInput{ActionID: "a1", Action: "dismiss"})
	if err != nil || !dup || again.Action != "install_now" {
		t.Fatalf("duplicate = %+v %v %v", again, dup, err)
	}
	got, _ := e.store.GetNotification(bg, n.ID)
	if got.Status != core.NotificationAcknowledged || got.Action != "install_now" || got.AcknowledgedAt == nil || got.DeliveredAt == nil {
		t.Errorf("notification after action = %+v", got)
	}
	// ActionID reused for another device's notification -> conflict, not a duplicate.
	n2, _ := e.svc.CreateNotification(admin, core.CreateNotificationRequest{DeviceID: r2.DeviceID, Title: "t", Body: "b"})
	if _, _, err := e.svc.RecordAction(bg, r2.Agent.ID, n2.ID, core.NotificationActionInput{ActionID: "a1", Action: "defer"}); !errors.Is(err, core.ErrConflict) {
		t.Errorf("cross-device action id: %v", err)
	}
	if l, _ := e.svc.ListActions(bg, core.NotificationActionFilter{DeviceID: r1.DeviceID}); len(l) != 1 {
		t.Errorf("actions = %+v", l)
	}
	// Revoked agent: unauthorized.
	_ = e.svc.Revoke(bg, r1.Agent.ID)
	if _, err := e.svc.Pending(bg, r1.Agent.ID); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("revoked pending: %v", err)
	}
	if _, err := e.svc.Heartbeat(bg, r1.Agent.ID, core.AgentHeartbeat{}); !errors.Is(err, core.ErrUnauthorized) {
		t.Errorf("revoked heartbeat: %v", err)
	}
}

func TestDeleteAgentRemovesAgentOnlyDevice(t *testing.T) {
	e := newEnv(t)
	r, _ := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "C02DELETE01"))
	if err := e.svc.Delete(bg, r.Agent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.GetDevice(bg, r.DeviceID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("agent-only device kept: %v", err)
	}
	if c, _ := e.store.GetCertificateBySerial(bg, r.Agent.CertSerial); c.RevokedAt == nil {
		t.Error("certificate not revoked on delete")
	}
	// An MDM device is kept.
	d := e.mdmDevice(core.PlatformMacOS, "C02DELETE02")
	_, s, _ := e.svc.CreateToken(bg, core.CreateAgentTokenRequest{DeviceID: d.ID})
	r2, _ := e.svc.Enroll(bg, enrollReq(s, newAgentKey(t), core.PlatformMacOS, "C02DELETE02"))
	_ = e.svc.Delete(bg, r2.Agent.ID)
	if _, err := e.store.GetDevice(bg, d.ID); err != nil {
		t.Errorf("MDM device deleted: %v", err)
	}
	if len(e.audit.find("agent.deleted")) != 2 {
		t.Error("delete audit")
	}
}

func macPackage() *core.AgentPackage {
	return &core.AgentPackage{Platform: core.PlatformMacOS, Version: "2.0.0", URL: "https://dl.example.com/agent.pkg",
		SHA256: strings.Repeat("ab", 32), SizeBytes: 1000, BundleIdentifier: "com.ordinode.agent"}
}

func winPackage() *core.AgentPackage {
	return &core.AgentPackage{Version: "2.0.0.0", URL: "https://dl.example.com/agent.msi",
		SHA256: strings.Repeat("CD", 32), SizeBytes: 2000, ProductCode: "{AF9257BA-6BBD-4624-AA9B-0182D50292C3}"}
}

func TestDeploymentSettingsValidation(t *testing.T) {
	e := newEnv(t)
	st, err := e.svc.SetDeploymentSettings(bg, core.AgentDeploymentSettings{AutoInstall: true, MacOS: macPackage(), Windows: winPackage()})
	if err != nil {
		t.Fatal(err)
	}
	if st.Windows.Platform != core.PlatformWindows || st.Windows.SHA256 != strings.Repeat("cd", 32) {
		t.Errorf("windows = %+v", st.Windows)
	}
	bad := []core.AgentDeploymentSettings{
		{MacOS: &core.AgentPackage{URL: "http://x/a.pkg", SHA256: strings.Repeat("a", 64), SizeBytes: 1, Version: "1", BundleIdentifier: "a.b"}},
		{MacOS: winPackage()},
		{Windows: &core.AgentPackage{URL: "https://x/a.msi", SHA256: strings.Repeat("a", 64), SizeBytes: 1, Version: "1", ProductCode: "nope"}},
		{Windows: &core.AgentPackage{URL: "https://x/a.msi", SHA256: "short", SizeBytes: 1, Version: "1", ProductCode: "{AF9257BA-6BBD-4624-AA9B-0182D50292C3}"}},
	}
	for i, b := range bad {
		if _, err := e.svc.SetDeploymentSettings(bg, b); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("bad[%d]: %v", i, err)
		}
	}
}

// TestDeployAndInstallTicket covers Deploy for both platforms and the
// install-ticket redaction: the command payloads never contain a usable
// enrollment token, the ticket works only after the device acknowledged the
// install, once, and a replay is detected.
func TestDeployAndInstallTicket(t *testing.T) {
	e := newEnv(t)
	mac := e.mdmDevice(core.PlatformMacOS, "C02DEPLOY01")
	if _, err := e.svc.Deploy(bg, mac.ID); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("no package: %v", err)
	}
	if _, err := e.svc.SetDeploymentSettings(bg, core.AgentDeploymentSettings{MacOS: macPackage(), Windows: winPackage()}); err != nil {
		t.Fatal(err)
	}
	unmanaged, _ := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "C02NOMDM001"))
	if _, err := e.svc.Deploy(bg, unmanaged.DeviceID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("unmanaged device: %v", err)
	}
	if _, err := e.svc.Deploy(bg, "nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
	tokensBefore, _ := e.store.ListAgentTokens(bg, core.Page{})

	cmds, err := e.svc.Deploy(core.WithActor(bg, "user:admin"), mac.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 2 || cmds[0].Type != core.CommandInstallAgentConfig || cmds[1].Type != core.CommandInstallAgent {
		t.Fatalf("commands = %+v", cmds)
	}
	// The stored command carries only the placeholder; no enrollment token
	// was created yet.
	if stored := ticketFromProfile(t, cmds[0].ApplePayload); stored != core.AgentInstallSecretPlaceholder {
		t.Fatalf("stored payload secret = %q", stored)
	}
	if _, err := e.svc.Enroll(bg, enrollReq(core.AgentInstallSecretPlaceholder, newAgentKey(t), core.PlatformMacOS, "C02DEPLOY01")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("placeholder: %v", err)
	}
	if tokensAfter, _ := e.store.ListAgentTokens(bg, core.Page{}); len(tokensAfter) != len(tokensBefore) {
		t.Fatal("Deploy created an enrollment token whose secret would be in the payload")
	}
	// The ticket is put into the profile at delivery only; the package
	// command has nothing to render.
	ticket := ticketFromProfile(t, e.cmds.deliver(t, e.svc, cmds[0].ID).ApplePayload)
	if !IsInstallTicket(ticket) || ticket == core.AgentInstallSecretPlaceholder {
		t.Fatalf("delivered secret %q is not a ticket", ticket)
	}
	if again, _ := e.cmds.Get(bg, cmds[0].ID); strings.Contains(string(again.ApplePayload), strings.TrimPrefix(ticket, TicketPrefix)) {
		t.Fatal("delivered ticket stored in the command")
	}
	if d := e.cmds.deliver(t, e.svc, cmds[1].ID); !bytes.Equal(d.ApplePayload, cmds[1].ApplePayload) {
		t.Error("InstallEnterpriseApplication payload was rendered")
	}
	if ev := e.audit.find("agent.deploy_queued"); len(ev) != 1 || strings.Contains(ev[0].Details["commands"], ticket) {
		t.Errorf("deploy audit = %+v", ev)
	}
	for _, ev := range e.audit.events {
		for _, v := range ev.Details {
			if strings.Contains(v, strings.TrimPrefix(ticket, TicketPrefix)) {
				t.Fatal("ticket in audit details")
			}
		}
	}

	// Even the device's own ticket is refused before the device
	// acknowledged the install.
	k := newAgentKey(t)
	if _, err := e.svc.Enroll(bg, enrollReq(ticket, k, core.PlatformMacOS, "C02DEPLOY01")); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("before ack: %v, want ErrConflict (retry)", err)
	}
	e.cmds.setStatus(t, cmds[0].ID, core.CommandAcknowledged)
	if _, err := e.svc.Enroll(bg, enrollReq(ticket, k, core.PlatformMacOS, "C02DEPLOY01")); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("profile acked only: %v, want ErrConflict", err)
	}
	e.cmds.setStatus(t, cmds[1].ID, core.CommandAcknowledged)
	if _, err := e.svc.Enroll(bg, enrollReq(ticket, k, core.PlatformWindows, "C02DEPLOY01")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("other platform: %v", err)
	}
	res, err := e.svc.Enroll(bg, enrollReq(ticket, k, core.PlatformMacOS, "C02DEPLOY01"))
	if err != nil {
		t.Fatal(err)
	}
	if res.DeviceID != mac.ID {
		t.Fatalf("ticket agent linked to %s, want the MDM device %s", res.DeviceID, mac.ID)
	}
	tok, _ := e.store.GetAgentToken(bg, res.Agent.EnrollmentTokenID)
	if tok.DeviceID != mac.ID || tok.MaxUses != 1 || tok.Uses != 1 {
		t.Errorf("exchanged token = %+v", tok)
	}
	// The Mac stops carrying the ticket: the configuration profile is
	// queued again without EnrollmentToken, and delivered as stored.
	scrub := e.cmds.cmds[e.cmds.order[len(e.cmds.order)-1]]
	if scrub.Type != core.CommandInstallAgentConfig || scrub.DeviceID != mac.ID || ticketFromProfile(t, scrub.ApplePayload) != "" {
		t.Fatalf("scrub command = %+v", scrub)
	}
	if d := e.cmds.deliver(t, e.svc, scrub.ID); ticketFromProfile(t, d.ApplePayload) != "" {
		t.Fatal("scrub profile rendered with a ticket")
	}
	// A redeemed ticket is not rendered again.
	if again := ticketFromProfile(t, e.cmds.deliver(t, e.svc, cmds[0].ID).ApplePayload); again != core.AgentInstallSecretPlaceholder {
		t.Fatalf("redelivery after redemption rendered %q", again)
	}
	// Replay: ticket burned, the agent enrolled with it purged.
	if _, err := e.svc.Enroll(bg, enrollReq(ticket, newAgentKey(t), core.PlatformMacOS, "C02DEPLOY01")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := e.store.GetAgent(bg, res.Agent.ID); !errors.Is(err, core.ErrNotFound) {
		t.Error("agent of a replayed ticket not purged")
	}
	found := false
	for _, ev := range e.audit.find("agent.enroll_failed") {
		found = found || ev.Details["reason"] == "install_ticket_replayed"
	}
	if !found {
		t.Error("replay not audited")
	}
	if _, err := e.svc.Enroll(bg, enrollReq(ticket, newAgentKey(t), core.PlatformMacOS, "C02DEPLOY01")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("burned ticket: %v", err)
	}

	// Windows: one command, ticket on the MSI command line at delivery; expiry.
	win := e.mdmDevice(core.PlatformWindows, "PF0DEPLOY2")
	wcmds, err := e.svc.Deploy(bg, win.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(wcmds) != 1 || wcmds[0].Type != core.CommandInstallAgent || len(wcmds[0].WindowsOps) != 2 {
		t.Fatalf("windows commands = %+v", wcmds)
	}
	if !strings.Contains(wcmds[0].WindowsOps[1].Data, "SERVERURL=&quot;https://mdm.example.com&quot;") || msiTicket(t, wcmds[0]) != core.AgentInstallSecretPlaceholder {
		t.Fatalf("stored command line: %s", wcmds[0].WindowsOps[1].Data)
	}
	wticket := msiTicket(t, e.cmds.deliver(t, e.svc, wcmds[0].ID))
	if !IsInstallTicket(wticket) || wticket == core.AgentInstallSecretPlaceholder {
		t.Fatalf("windows secret %q", wticket)
	}
	// Every delivery gets its own ticket; all of them belong to the deployment.
	if w2 := msiTicket(t, e.cmds.deliver(t, e.svc, wcmds[0].ID)); w2 == wticket {
		t.Fatal("redelivery reused the ticket")
	}
	e.cmds.setStatus(t, wcmds[0].ID, core.CommandAcknowledged)
	e.clock.Advance(core.DeployAgentTokenTTL + time.Minute)
	if _, err := e.svc.Enroll(bg, enrollReq(wticket, newAgentKey(t), core.PlatformWindows, "PF0DEPLOY2")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("expired ticket: %v", err)
	}
	// Redeploy supersedes (the old queued command is canceled); a failed
	// install command kills the ticket.
	wcmds2, _ := e.svc.Deploy(bg, win.ID)
	t2 := msiTicket(t, e.cmds.deliver(t, e.svc, wcmds2[0].ID))
	e.cmds.setStatus(t, wcmds2[0].ID, core.CommandError)
	if _, err := e.svc.Enroll(bg, enrollReq(t2, newAgentKey(t), core.PlatformWindows, "PF0DEPLOY2")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("failed install ticket: %v", err)
	}
	wcmds3, _ := e.svc.Deploy(bg, win.ID)
	if c, _ := e.cmds.Get(bg, wcmds3[0].ID); c.Status != core.CommandQueued {
		t.Fatal(c.Status)
	}
	if _, err := e.svc.Deploy(bg, win.ID); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.cmds.Get(bg, wcmds3[0].ID); c.Status != core.CommandCanceled {
		t.Fatalf("superseded install command %s", c.Status)
	}
}

// msiTicket returns the ENROLLMENTTOKEN of a Windows InstallAgent command.
func msiTicket(t *testing.T, c core.Command) string {
	t.Helper()
	data := c.WindowsOps[1].Data
	i := strings.Index(data, "ENROLLMENTTOKEN=&quot;")
	if i < 0 {
		t.Fatalf("command line: %s", data)
	}
	v := data[i+len("ENROLLMENTTOKEN=&quot;"):]
	return v[:strings.Index(v, "&quot;")]
}

func ticketFromProfile(t *testing.T, payload []byte) string {
	t.Helper()
	var top struct {
		Command struct {
			Payload []byte `plist:"Payload"`
		} `plist:"Command"`
	}
	if err := plist.Unmarshal(payload, &top); err != nil {
		t.Fatal(err)
	}
	var prof struct {
		PayloadContent []struct {
			PayloadContent map[string]struct {
				Forced []struct {
					Settings map[string]string `plist:"mcx_preference_settings"`
				} `plist:"Forced"`
			} `plist:"PayloadContent"`
		} `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(top.Command.Payload, &prof); err != nil {
		t.Fatal(err)
	}
	return prof.PayloadContent[0].PayloadContent["com.ordinode.agent"].Forced[0].Settings["EnrollmentToken"]
}

func TestEnrollmentHookOnlyWithAutoInstall(t *testing.T) {
	e := newEnv(t)
	d := e.mdmDevice(core.PlatformWindows, "PF0HOOK01")
	if _, err := e.svc.SetDeploymentSettings(bg, core.AgentDeploymentSettings{AutoInstall: false, Windows: winPackage()}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeviceEnrolled(bg, d); err != nil || len(e.cmds.order) != 0 {
		t.Fatalf("auto install off: %v, %d commands", err, len(e.cmds.order))
	}
	_, _ = e.svc.SetDeploymentSettings(bg, core.AgentDeploymentSettings{AutoInstall: true, MacOS: macPackage()})
	if err := e.svc.DeviceEnrolled(bg, d); err != nil || len(e.cmds.order) != 0 {
		t.Fatalf("no windows package: %v, %d commands", err, len(e.cmds.order))
	}
	_, _ = e.svc.SetDeploymentSettings(bg, core.AgentDeploymentSettings{AutoInstall: true, Windows: winPackage()})
	if err := e.svc.DeviceEnrolled(bg, d); err != nil || len(e.cmds.order) != 1 {
		t.Fatalf("auto install: %v, %d commands", err, len(e.cmds.order))
	}
	if err := e.svc.DeviceEnrolled(bg, nil); err != nil {
		t.Error(err)
	}
}

// --- handler-level checks -------------------------------------------------

func TestHandlerBodiesAndRouting(t *testing.T) {
	e := newEnv(t)
	h := e.handler(identityNone())
	post := func(path, ctype, enc string, body []byte) int {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		if enc != "" {
			r.Header.Set("Content-Encoding", enc)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := post(core.PathAgentEnroll, "text/plain", "", []byte(`{}`)); c != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain = %d", c)
	}
	if c := post(core.PathAgentEnroll, "application/json", "", []byte(`{"token":"x"} {"token":"y"}`)); c != http.StatusBadRequest {
		t.Errorf("trailing data = %d", c)
	}
	if c := post(core.PathAgentEnroll, "application/json", "", []byte(`["x"]`)); c != http.StatusBadRequest {
		t.Errorf("array = %d", c)
	}
	if c := post(core.PathAgentEnroll, "application/json", "", []byte(`{"token":42}`)); c != http.StatusBadRequest {
		t.Errorf("wrong type = %d", c)
	}
	big := append([]byte(`{"token":"`), bytes.Repeat([]byte("a"), core.MaxAgentRequestBytes)...)
	if c := post(core.PathAgentEnroll, "application/json", "", append(big, '"', '}')); c != http.StatusRequestEntityTooLarge {
		t.Errorf("too large = %d", c)
	}
	// gzip bomb: small on the wire, too large decompressed.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(big)
	_ = zw.Close()
	if c := post(core.PathAgentEnroll, "application/json", "gzip", gz.Bytes()); c != http.StatusRequestEntityTooLarge {
		t.Errorf("gzip bomb = %d", c)
	}
	if c := post(core.PathAgentEnroll, "application/json", "br", []byte(`{}`)); c != http.StatusUnsupportedMediaType {
		t.Errorf("brotli = %d", c)
	}
	// A real enrollment through gzip works.
	tok := e.token(core.CreateAgentTokenRequest{})
	body, _ := jsonMarshal(enrollReq(tok, newAgentKey(t), core.PlatformMacOS, "C02GZIP0001"))
	gz.Reset()
	zw = gzip.NewWriter(&gz)
	_, _ = zw.Write(body)
	_ = zw.Close()
	if c := post(core.PathAgentEnroll, "application/json; charset=utf-8", "gzip", gz.Bytes()); c != http.StatusCreated {
		t.Errorf("gzip enroll = %d", c)
	}
	// Methods and unknown paths.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, core.PathAgentEnroll, nil))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
		t.Errorf("GET enroll = %d %q", w.Code, w.Header().Get("Allow"))
	}
	for path, want := range map[string]int{
		"/agent/v1/nope": http.StatusNotFound, "/agent/v1/notifications/x/y/ack": http.StatusNotFound,
		"/agent/v1/notifications//ack": http.StatusNotFound, core.PathAgentHeartbeat: http.StatusUnauthorized,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}")))
		if w.Code != want {
			t.Errorf("%s = %d, want %d", path, w.Code, want)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, core.PathAgentPolicy, nil))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"code":"unauthorized"`) || w.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("401 = %d %s", w.Code, w.Body.String())
	}
	// 404 vs 405 for a notification route.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/agent/v1/notifications/abc/ack", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET ack = %d", w.Code)
	}
}

func TestHandlerEnrollRateLimit(t *testing.T) {
	e := newEnv(t)
	h := e.handler(identityNone())
	codes := map[int]int{}
	for i := 0; i < EnrollPerIPPerMinute+2; i++ {
		r := httptest.NewRequest(http.MethodPost, core.PathAgentEnroll, strings.NewReader(`{"token":"t`+string(rune('a'+i))+`","platform":"macos"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		codes[w.Code]++
	}
	if codes[http.StatusTooManyRequests] != 2 {
		t.Errorf("codes = %v", codes)
	}
	// Per token, across IPs.
	h = e.handler(identityNone())
	n429 := 0
	for i := 0; i < EnrollPerTokenPerMinute+3; i++ {
		r := httptest.NewRequest(http.MethodPost, core.PathAgentEnroll, strings.NewReader(`{"token":"same","platform":"macos"}`))
		r.RemoteAddr = "10.0.0." + string(rune('1'+i%9)) + ":1234"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			n429++
		}
	}
	if n429 != 3 {
		t.Errorf("per-token 429s = %d", n429)
	}
}
