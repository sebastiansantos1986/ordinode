package agentapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// TestE2EAgentOverMTLS: enroll -> inventory -> heartbeat -> policy ->
// notification fetch/ack/action over real TLS with client certificates;
// forged/unbound/MDM certificates and token reuse are refused.
func TestE2EAgentOverMTLS(t *testing.T) {
	e := newEnv(t)
	e.startTLS()
	base := e.server.URL
	anon := e.client(nil)
	tok := e.token(core.CreateAgentTokenRequest{Description: "lab", MaxUses: 1})

	// 1. Enroll (no client certificate).
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	if code := do(t, anon, http.MethodPost, base+core.PathAgentEnroll, enrollReq(tok, k, core.PlatformMacOS, "C02XYZ12345"), &res); code != http.StatusCreated {
		t.Fatalf("enroll = %d", code)
	}
	cert := mustParse(t, res.Certificate)
	if cert.Subject.CommonName != core.AgentCertCommonName(res.Agent.ID) || res.DeviceID == "" || len(res.CACertificates) != 1 {
		t.Fatalf("enroll result: CN=%q device=%q ca=%d", cert.Subject.CommonName, res.DeviceID, len(res.CACertificates))
	}
	if res.Policy.InventoryIntervalSeconds != 900 {
		t.Errorf("policy = %+v", res.Policy)
	}
	agentClient := e.client(k.tlsCert(res.Certificate))

	// Token reuse is refused (single-use).
	k2 := newAgentKey(t)
	if code := do(t, anon, http.MethodPost, base+core.PathAgentEnroll, enrollReq(tok, k2, core.PlatformMacOS, "C02OTHER999"), nil); code != http.StatusUnauthorized {
		t.Fatalf("reused token = %d, want 401", code)
	}

	// 2. Inventory.
	inv := core.AgentInventory{OS: &core.AgentOS{Name: "macOS", Version: "15.1", Build: "24B83"},
		Software: []core.AgentSoftware{{Name: "Google Chrome", Version: "131.0", BundleIdentifier: "com.google.Chrome", InstallSource: "applications"}}}
	var ir core.AgentInventoryResult
	if code := do(t, agentClient, http.MethodPost, base+core.PathAgentInventory, inv, &ir); code != http.StatusOK || !ir.Accepted || ir.SoftwareCount != 1 {
		t.Fatalf("inventory = %d %+v", code, ir)
	}
	snaps := e.store.snapshots(res.DeviceID)
	if len(snaps) != 1 || snaps[0].Source != core.InventorySourceAgent || snaps[0].SerialNumber != "C02XYZ12345" || snaps[0].OSVersion != "15.1" {
		t.Fatalf("snapshots = %+v", snaps)
	}
	d, _ := e.store.GetDevice(context.Background(), res.DeviceID)
	if d.Status != core.DeviceStatusUnmanaged || d.Identifier != "agent:C02XYZ12345" || d.OSVersion != "15.1" {
		t.Errorf("device = %+v", d)
	}

	// 3. Heartbeat.
	yes := true
	var hr core.AgentHeartbeatResult
	if code := do(t, agentClient, http.MethodPost, base+core.PathAgentHeartbeat, core.AgentHeartbeat{Hostname: "mac-1", DiskEncrypted: &yes, AgentVersion: "2.0.1"}, &hr); code != http.StatusOK || !hr.Accepted || hr.RenewCertificate {
		t.Fatalf("heartbeat = %d %+v", code, hr)
	}
	a, _ := e.store.GetAgent(context.Background(), res.Agent.ID)
	if a.Hostname != "mac-1" || a.AgentVersion != "2.0.1" || a.Health.DiskEncrypted == nil || !*a.Health.DiskEncrypted {
		t.Errorf("agent after heartbeat = %+v", a)
	}

	// 4. Policy.
	var pol core.AgentPolicy
	if code := do(t, agentClient, http.MethodGet, base+core.PathAgentPolicy, nil, &pol); code != http.StatusOK || pol.Version == "" {
		t.Fatalf("policy = %d %+v", code, pol)
	}

	// 5. Notifications: queue (admin), fetch, ack, action (+ duplicate).
	n, err := e.svc.CreateNotification(core.WithActor(context.Background(), "user:admin"),
		core.CreateNotificationRequest{DeviceID: res.DeviceID, Title: "Update Chrome", Body: "Chrome 131.1 is available."})
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Items []core.AgentNotification `json:"items"`
	}
	if code := do(t, agentClient, http.MethodGet, base+core.PathAgentNotifications, nil, &list); code != http.StatusOK || len(list.Items) != 1 || list.Items[0].ID != n.ID {
		t.Fatalf("notifications = %d %+v", code, list)
	}
	ackURL := base + strings.Replace(core.PathAgentNotificationAck, "{id}", n.ID, 1)
	if code := do(t, agentClient, http.MethodPost, ackURL, map[string]any{}, nil); code != http.StatusNoContent {
		t.Fatalf("ack = %d", code)
	}
	actURL := base + strings.Replace(core.PathAgentNotificationAction, "{id}", n.ID, 1)
	in := core.NotificationActionInput{ActionID: "6f1c2f0e-1111-4222-8333-944455556666", Action: "defer"}
	var act core.NotificationAction
	if code := do(t, agentClient, http.MethodPost, actURL, in, &act); code != http.StatusCreated || act.Mode != "simulation" || act.AgentID != res.Agent.ID {
		t.Fatalf("action = %d %+v", code, act)
	}
	if code := do(t, agentClient, http.MethodPost, actURL, in, nil); code != http.StatusOK {
		t.Fatalf("duplicate action = %d, want 200", code)
	}
	if code := do(t, agentClient, http.MethodPost, actURL, core.NotificationActionInput{ActionID: "x-2", Action: "rm -rf"}, nil); code != http.StatusBadRequest {
		t.Fatalf("disallowed action = %d", code)
	}
	if code := do(t, agentClient, http.MethodGet, base+core.PathAgentNotifications, nil, &list); code != http.StatusOK || len(list.Items) != 0 {
		t.Fatalf("after ack: %d %+v", code, list)
	}

	// 6. Refused identities.
	// No certificate.
	if code := do(t, anon, http.MethodGet, base+core.PathAgentPolicy, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("no cert = %d", code)
	}
	// Forged: same CN from another CA.
	other := testutil.NewCA(t)
	fk := testutil.ECKey(t)
	forged := other.IssueClient(t, core.AgentCertCommonName(res.Agent.ID), fk.Public())
	if code := do(t, e.client(&tls.Certificate{Certificate: [][]byte{forged.Raw}, PrivateKey: fk}), http.MethodGet, base+core.PathAgentPolicy, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("forged cert = %d", code)
	}
	// Unbound: a genuine agent-identity certificate of our CA that no agent holds.
	uk := newAgentKey(t)
	csr, _ := x509.ParseCertificateRequest(uk.csr)
	unbound, err := e.ca.IssueFromCSR(context.Background(), csr, pki.IssueOptions{Template: core.CertTemplateAgentIdentity, CommonName: core.AgentCertCommonName(res.Agent.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if code := do(t, e.client(uk.tlsCert(unbound.Raw)), http.MethodGet, base+core.PathAgentPolicy, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("unbound cert = %d", code)
	}
	// MDM identity certificate of our CA.
	mk := newAgentKey(t)
	mcsr, _ := x509.ParseCertificateRequest(mk.csr)
	mdm, err := e.ca.IssueFromCSR(context.Background(), mcsr, pki.IssueOptions{Template: core.CertTemplateAppleIdentity})
	if err != nil {
		t.Fatal(err)
	}
	if code := do(t, e.client(mk.tlsCert(mdm.Raw)), http.MethodGet, base+core.PathAgentPolicy, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("MDM identity cert = %d", code)
	}
	// Right certificate, wrong key: the TLS handshake itself fails.
	if _, err := e.client(newAgentKey(t).tlsCert(res.Certificate)).Get(base + core.PathAgentPolicy); err == nil {
		t.Error("certificate with a foreign key was accepted")
	}

	// 7. Revoked agent is refused.
	if err := e.svc.Revoke(context.Background(), res.Agent.ID); err != nil {
		t.Fatal(err)
	}
	if code := do(t, agentClient, http.MethodGet, base+core.PathAgentPolicy, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("revoked agent = %d", code)
	}
}

// TestE2ESerialSpoofing: an agent with an unbound token claiming the
// serial of an MDM-managed Mac never reports into that Mac's record.
func TestE2ESerialSpoofing(t *testing.T) {
	e := newEnv(t)
	e.startTLS()
	real := e.mdmDevice(core.PlatformMacOS, "C02REAL0001")
	tok := e.token(core.CreateAgentTokenRequest{MaxUses: 5})
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	if code := do(t, e.client(nil), http.MethodPost, e.server.URL+core.PathAgentEnroll, enrollReq(tok, k, core.PlatformMacOS, "c02-real-0001"), &res); code != http.StatusCreated {
		t.Fatalf("enroll = %d", code)
	}
	if res.DeviceID == real.ID {
		t.Fatal("spoofing agent was merged into the MDM device")
	}
	c := e.client(k.tlsCert(res.Certificate))
	inv := core.AgentInventory{OS: &core.AgentOS{Name: "macOS", Version: "9.9"}, Software: []core.AgentSoftware{{Name: "Fake"}}}
	if code := do(t, c, http.MethodPost, e.server.URL+core.PathAgentInventory, inv, nil); code != http.StatusOK {
		t.Fatalf("inventory = %d", code)
	}
	if got := e.store.snapshots(real.ID); len(got) != 0 {
		t.Fatalf("MDM device received agent inventory: %+v", got)
	}
	ph := e.store.snapshots(res.DeviceID)
	if len(ph) != 1 || ph[0].SerialNumber != "" || ph[0].Extra["claimed_serial"] != "c02-real-0001" || ph[0].Extra["link_status"] != "pending" {
		t.Fatalf("placeholder snapshot = %+v", ph)
	}
	d, _ := e.store.GetDevice(context.Background(), real.ID)
	if d.OSVersion != "15.1" {
		t.Errorf("MDM device changed: %+v", d)
	}
	// The placeholder does not correlate by serial.
	if l, _ := e.store.ListDevicesBySerial(context.Background(), core.PlatformMacOS, "C02REAL0001"); len(l) != 1 || l[0].ID != real.ID {
		t.Errorf("serial lookup = %+v", l)
	}
}

// TestHeaderModeIdentification: the trusted-proxy header mode of
// internal/identity identifies agents; a header without the proxy secret
// is ignored.
func TestHeaderModeIdentification(t *testing.T) {
	e := newEnv(t)
	tok := e.token(core.CreateAgentTokenRequest{})
	k := newAgentKey(t)
	res, err := e.svc.Enroll(context.Background(), enrollReq(tok, k, core.PlatformWindows, "PF3ABCDE"))
	if err != nil {
		t.Fatal(err)
	}
	x := identity.Extractor{Header: "X-Client-Cert", ProxySecret: "0123456789abcdef-proxy"}
	h := e.handler(x)
	pemCert := url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: res.Certificate})))
	send := func(secret string) int {
		r := httptest.NewRequest(http.MethodGet, core.PathAgentPolicy, nil)
		r.Header.Set("X-Client-Cert", pemCert)
		if secret != "" {
			r.Header.Set(identity.DefaultProxySecretHeader, secret)
		}
		w := httptest.NewRecorder()
		x.Middleware(h).ServeHTTP(w, r)
		return w.Code
	}
	if code := send("0123456789abcdef-proxy"); code != http.StatusOK {
		t.Fatalf("header mode = %d", code)
	}
	if code := send(""); code != http.StatusUnauthorized {
		t.Fatalf("header without proxy secret = %d", code)
	}
	if code := send("wrong-secret-wrong-secret"); code != http.StatusUnauthorized {
		t.Fatalf("header with wrong secret = %d", code)
	}
}

// TestE2ERenew: the renewed certificate works, the old one is refused.
func TestE2ERenew(t *testing.T) {
	e := newEnv(t)
	e.startTLS()
	tok := e.token(core.CreateAgentTokenRequest{})
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	if code := do(t, e.client(nil), http.MethodPost, e.server.URL+core.PathAgentEnroll, enrollReq(tok, k, core.PlatformMacOS, "C02RENEW001"), &res); code != http.StatusCreated {
		t.Fatalf("enroll = %d", code)
	}
	oldClient := e.client(k.tlsCert(res.Certificate))
	// Two thirds of the lifetime later the heartbeat asks for renewal.
	e.clock.Advance(core.AgentCertValidity * 2 / 3)
	var hr core.AgentHeartbeatResult
	if code := do(t, oldClient, http.MethodPost, e.server.URL+core.PathAgentHeartbeat, core.AgentHeartbeat{}, &hr); code != http.StatusOK || !hr.RenewCertificate {
		t.Fatalf("heartbeat = %d %+v", code, hr)
	}
	k2 := newAgentKey(t)
	var rr core.AgentEnrollResult
	if code := do(t, oldClient, http.MethodPost, e.server.URL+core.PathAgentRenew, core.AgentRenewRequest{CSR: k2.csr}, &rr); code != http.StatusOK {
		t.Fatalf("renew = %d", code)
	}
	if rr.Agent.ID != res.Agent.ID || len(e.audit.find("agent.renewed")) != 1 {
		t.Fatalf("renew result %+v", rr.Agent)
	}
	if code := do(t, e.client(k2.tlsCert(rr.Certificate)), http.MethodGet, e.server.URL+core.PathAgentPolicy, nil, nil); code != http.StatusOK {
		t.Errorf("new cert = %d", code)
	}
	if code := do(t, oldClient, http.MethodGet, e.server.URL+core.PathAgentPolicy, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("old cert after renew = %d", code)
	}
}
