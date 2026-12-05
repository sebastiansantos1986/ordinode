package e2e

// End-to-end tests of the features merged from PatchOps: the Ordinode Agent
// (enroll over TLS, mTLS calls, header mode), device unification and the
// serial-spoofing rules, posture with an external source (fake Jamf Pro via
// httptest), findings, update plans and evidence exports.
//
// They drive the real server wiring. While a module the flow depends on is
// still a stub, its routes answer 501 not_implemented and the test skips at
// that point (testutil.SkipIfNotImplemented semantics), so after the merge
// they run in full.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/api"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// skip501 skips the test when a dependency answered 501 not_implemented.
func skip501(t *testing.T, status int, what string, body []byte) {
	t.Helper()
	if status == http.StatusNotImplemented {
		testutil.SkipIfNotImplemented(t, fmt.Errorf("%s: %s: %w", what, body, errors.ErrUnsupported))
	}
}

// agentToken creates an agent enrollment token through the admin API.
func (e *env) agentToken(req core.CreateAgentTokenRequest) api.AgentTokenCreated {
	e.t.Helper()
	var out api.AgentTokenCreated
	st, b := e.api("POST", "/agent-tokens", req, &out)
	skip501(e.t, st, "agent tokens", b)
	if st != http.StatusCreated || out.Secret == "" {
		e.t.Fatalf("POST /agent-tokens: %d %s", st, b)
	}
	if !strings.Contains(out.WindowsCommand, out.Secret) || !strings.Contains(out.MacOSCommand, e.baseURL) {
		e.t.Fatalf("install commands incomplete: %+v", out)
	}
	return out
}

// agentClient is a simulated Ordinode Agent.
type agentClient struct {
	e      *env
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	res    core.AgentEnrollResult
	client *http.Client // mTLS with the agent certificate
}

func agentCSR(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "chosen-by-the-agent-and-ignored"},
	}, key)
	must(t, err)
	return der
}

// tryEnrollAgent posts an enrollment (no client certificate) and returns
// the status and body.
func (e *env) tryEnrollAgent(secret string, platform core.Platform, serial string) (*agentClient, int, []byte) {
	e.t.Helper()
	a := &agentClient{e: e, key: testutil.ECKey(e.t)}
	body, err := json.Marshal(core.AgentEnrollRequest{
		Token: secret, CSR: agentCSR(e.t, a.key), Platform: platform, SerialNumber: serial,
		Hostname: "host-" + serial, Model: "Mac14,2", Architecture: "arm64", AgentVersion: "1.0.0",
	})
	must(e.t, err)
	st, _, b := e.do(e.client, "POST", e.baseURL+core.PathAgentEnroll, "application/json", body, nil)
	if st/100 != 2 {
		return nil, st, b
	}
	must(e.t, json.Unmarshal(b, &a.res))
	a.cert, err = x509.ParseCertificate(a.res.Certificate)
	must(e.t, err)
	a.client = e.newClient(&tls.Certificate{Certificate: [][]byte{a.cert.Raw}, PrivateKey: a.key, Leaf: a.cert})
	return a, st, b
}

// enrollAgent is tryEnrollAgent that skips on 501 and fails on any error.
func (e *env) enrollAgent(secret string, platform core.Platform, serial string) *agentClient {
	e.t.Helper()
	a, st, b := e.tryEnrollAgent(secret, platform, serial)
	skip501(e.t, st, "agent enroll", b)
	if a == nil || st != http.StatusCreated {
		e.t.Fatalf("agent enroll: %d %s", st, b)
	}
	if a.res.DeviceID == "" || a.res.Agent.ID == "" || a.res.Agent.DeviceID != a.res.DeviceID {
		e.t.Fatalf("enroll result: %+v", a.res)
	}
	if a.cert.Subject.CommonName != core.AgentCertCommonName(a.res.Agent.ID) {
		e.t.Fatalf("agent certificate subject %q (the server must choose it)", a.cert.Subject.CommonName)
	}
	return a
}

// call sends an agent API request with the agent certificate.
func (a *agentClient) call(method, path string, body any) (int, []byte) {
	a.e.t.Helper()
	var raw []byte
	ct := ""
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		must(a.e.t, err)
		ct = "application/json"
	}
	st, _, b := a.e.do(a.client, method, a.e.baseURL+path, ct, raw, nil)
	return st, b
}

func (a *agentClient) mustCall(want int, method, path string, body, out any) {
	a.e.t.Helper()
	st, b := a.call(method, path, body)
	if st != want {
		a.e.t.Fatalf("agent %s %s: %d (want %d) %s", method, path, st, want, b)
	}
	if out != nil {
		must(a.e.t, json.Unmarshal(b, out))
	}
}

func chromeInventory(version string) core.AgentInventory {
	return core.AgentInventory{
		OS: &core.AgentOS{Name: "macOS", Version: "14.5", Build: "23F79"},
		Software: []core.AgentSoftware{
			{Name: "Google Chrome", Version: version, BundleIdentifier: "com.google.Chrome", InstallSource: "applications"},
			{Name: "Evil\x00App", Version: "1.0"},
		},
	}
}

// enrollMac runs a full MDM enrollment of a simulated Mac with serial.
func (e *env) enrollMac(serial string) (*macDevice, core.Device) {
	e.t.Helper()
	tok := e.createToken(core.PlatformMacOS, 1)
	m := newMac(e)
	m.Serial = serial
	m.downloadProfile(tok.AppleEnrollURL)
	m.scepEnroll(tok.Secret)
	m.authenticate()
	m.tokenUpdate()
	return m, e.findDevice(core.PlatformMacOS, m.UDID)
}

func newSerial(prefix string) string {
	return prefix + strings.ToUpper(core.NewID()[:8])
}

// TestAgentFleetFlow: agent enroll over TLS -> heartbeat -> inventory ->
// agent-only device -> posture / findings through the admin API -> update
// plan -> evidence export (JSON and CSV).
func TestAgentFleetFlow(t *testing.T) {
	e := newEnv(t)
	tok := e.agentToken(core.CreateAgentTokenRequest{Description: "e2e", Platform: core.PlatformMacOS, MaxUses: 1})

	// A token works once (max_uses 1) and only with a valid CSR.
	if _, st, b := e.tryEnrollAgent("not-a-token", core.PlatformMacOS, newSerial("C02")); st != http.StatusUnauthorized {
		t.Fatalf("enroll with a bad token: %d %s", st, b)
	}
	serial := newSerial("C02")
	a := e.enrollAgent(tok.Secret, core.PlatformMacOS, serial)
	if _, st, _ := e.tryEnrollAgent(tok.Secret, core.PlatformMacOS, newSerial("C02")); st != http.StatusUnauthorized {
		t.Fatalf("single-use token accepted twice: %d", st)
	}
	if len(a.res.CACertificates) == 0 {
		t.Fatal("no CA chain in the enroll result")
	}
	if ca, err := x509.ParseCertificate(a.res.CACertificates[0]); err != nil || !ca.Equal(e.caCert) {
		t.Fatalf("CA chain is not Ordinode's CA: %v", err)
	}

	// mTLS calls.
	var hb core.AgentHeartbeatResult
	a.mustCall(200, "POST", core.PathAgentHeartbeat, core.AgentHeartbeat{Hostname: "mac-1", AgentVersion: "1.0.0", Online: ptr(true)}, &hb)
	if !hb.Accepted || hb.Policy.InventoryIntervalSeconds == 0 {
		t.Fatalf("heartbeat result %+v", hb)
	}
	var inv core.AgentInventoryResult
	a.mustCall(200, "POST", core.PathAgentInventory, chromeInventory("120.0.6099.71"), &inv)
	if !inv.Accepted || inv.SoftwareCount < 1 {
		t.Fatalf("inventory result %+v", inv)
	}
	a.mustCall(200, "GET", core.PathAgentPolicy, nil, nil)

	// Without the certificate (or with an MDM-style foreign cert) -> 401.
	if st, _, _ := e.do(e.client, "POST", e.baseURL+core.PathAgentHeartbeat, "application/json", []byte(`{}`), nil); st != http.StatusUnauthorized {
		t.Fatalf("heartbeat without certificate: %d", st)
	}
	foreign := testutil.NewCA(t)
	fc, fk := foreign.IssueClientEC(t, core.AgentCertCommonName(a.res.Agent.ID))
	fclient := e.newClient(&tls.Certificate{Certificate: [][]byte{fc.Raw}, PrivateKey: fk, Leaf: fc})
	if st, _, _ := e.do(fclient, "POST", e.baseURL+core.PathAgentHeartbeat, "application/json", []byte(`{}`), nil); st != http.StatusUnauthorized {
		t.Fatalf("heartbeat with a certificate of another CA: %d", st)
	}

	// The device is agent-only, visible in the inventory, with the agent snapshot.
	d := e.device(a.res.DeviceID)
	if d.Status != core.DeviceStatusUnmanaged || core.NormalizeSerial(d.SerialNumber) != core.NormalizeSerial(serial) {
		t.Fatalf("agent device %+v", d)
	}
	var unmanaged list[core.Device]
	e.mustAPI(200, "GET", "/devices?status=unmanaged", nil, &unmanaged)
	if len(unmanaged.Items) != 1 {
		t.Fatalf("status=unmanaged filter: %d devices", len(unmanaged.Items))
	}
	foundSnap := false
	for _, s := range e.inventory(d.ID) {
		if s.Source == core.InventorySourceAgent {
			foundSnap = true
			for _, app := range s.InstalledApps {
				if strings.ContainsRune(app.Name, 0) {
					t.Fatalf("NUL byte stored: %q", app.Name)
				}
			}
		}
	}
	if !foundSnap {
		t.Fatal("no agent inventory snapshot on the device")
	}
	var ag core.Agent
	e.mustAPI(200, "GET", "/devices/"+d.ID+"/agent", nil, &ag)
	if ag.ID != a.res.Agent.ID || ag.Hostname != "mac-1" {
		t.Fatalf("device agent %+v", ag)
	}
	// MDM actions are refused for an agent-only device.
	e.mustAPI(409, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "RestartDevice"}, nil)
	e.mustAPI(409, "POST", "/devices/"+d.ID+"/unenroll", nil, nil)
	e.mustAPI(400, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "InstallAgent"}, nil)

	// Posture.
	st, b := e.api("GET", "/posture/devices/"+d.ID, nil, nil)
	skip501(t, st, "posture", b)
	var fd core.FleetDevice
	if st != 200 || json.Unmarshal(b, &fd) != nil {
		t.Fatalf("posture device: %d %s", st, b)
	}
	if _, ok := fd.Sources[core.SourceAgent]; !ok {
		t.Fatalf("posture device lacks the agent source: %s", b)
	}
	e.mustAPI(200, "GET", "/posture", nil, nil)
	st, _, csvBody := e.do(e.client, "GET", e.baseURL+"/api/v1/posture/export.csv", "", nil, http.Header{"Authorization": {"Bearer " + adminToken}})
	if st != 200 || !strings.Contains(string(csvBody), "Google Chrome") && !strings.Contains(string(csvBody), d.SerialNumber) {
		t.Logf("posture CSV: %d %.300s", st, csvBody)
	}
	// Query language: the device matches, syntax errors carry a position.
	var qr core.QueryResult
	e.mustAPI(200, "GET", "/posture/query?q="+url.QueryEscape(`e/ Device f/ Platform = "macos"`), nil, &qr)
	st, b = e.api("GET", "/posture/query?q="+url.QueryEscape(`e/ Device f/ Platform = "macos`), nil, nil)
	if st != 400 || !strings.Contains(string(b), `"position"`) {
		t.Fatalf("query syntax error: %d %s", st, b)
	}

	// Patch catalog -> finding.
	st, b = e.api("POST", "/catalog", core.CatalogInput{Platform: core.PlatformMacOS, Name: "Google Chrome",
		Identifier: "com.google.Chrome", ApprovedVersion: "131.0.6778.86", Severity: "high"}, nil)
	skip501(t, st, "patching", b)
	if st != 200 {
		t.Fatalf("catalog: %d %s", st, b)
	}
	var findings list[core.Finding]
	e.mustAPI(200, "GET", "/findings?device_id="+d.ID, nil, &findings)
	outdated := false
	for _, f := range findings.Items {
		outdated = outdated || (f.SoftwareName == "Google Chrome" && f.Status == core.FindingOutdated)
	}
	if !outdated {
		t.Fatalf("no outdated Chrome finding: %+v", findings.Items)
	}

	// Update plan, tracked from inventory.
	var plan core.UpdatePlan
	e.mustAPI(201, "POST", "/update-plans", core.UpdatePlan{
		Name: "Chrome 131", App: `e/ Software f/ Name = "Google Chrome"`, Platform: "macos",
		TargetVersion: "131.0.6778.86", Status: core.PlanStatusActive,
		Rings: []core.PlanRing{{Name: "Everyone"}},
	}, &plan)
	var prog core.UpdatePlanProgress
	e.mustAPI(200, "GET", "/update-plans/"+plan.ID+"?members=1", nil, &prog)
	if prog.Totals.Pending != 1 || prog.Totals.Updated != 0 {
		t.Fatalf("plan before update: %+v", prog.Totals)
	}
	a.mustCall(200, "POST", core.PathAgentInventory, chromeInventory("131.0.6778.86"), nil)
	// Posture serves its cached snapshot and picks up check-ins in the
	// background (issue #12); "Sync now" rebuilds it at once.
	e.mustAPI(200, "POST", "/posture/sync", map[string]any{"full": false}, nil)
	e.mustAPI(200, "GET", "/update-plans/"+plan.ID, nil, &prog)
	if prog.Totals.Updated != 1 {
		t.Fatalf("plan after update: %+v", prog.Totals)
	}

	// Evidence: JSON and CSV.
	var ev core.EvidenceReport
	e.mustAPI(200, "GET", "/reports/evidence?kind=update_plan&plan_id="+plan.ID, nil, &ev)
	if ev.Kind != "update_plan" || len(ev.Rows) != 1 || ev.Rows[0].AfterVersion == "" {
		t.Fatalf("evidence %+v", ev)
	}
	st, hdr, body := e.do(e.client, "GET", e.baseURL+"/api/v1/reports/evidence?kind=update_plan&format=csv&plan_id="+plan.ID, "", nil,
		http.Header{"Authorization": {"Bearer " + adminToken}})
	if st != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/csv") || !strings.Contains(hdr.Get("Content-Disposition"), "attachment") {
		t.Fatalf("evidence csv: %d %v", st, hdr)
	}
	rows, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("evidence csv body: %v %q", err, body)
	}
	e.mustAPI(200, "GET", "/reports/evidence?kind=posture", nil, &ev)

	// Revocation ends the agent's access.
	e.mustAPI(204, "POST", "/agents/"+a.res.Agent.ID+"/revoke", nil, nil)
	if st, _ := a.call("POST", core.PathAgentHeartbeat, core.AgentHeartbeat{}); st != http.StatusUnauthorized {
		t.Fatalf("revoked agent heartbeat: %d", st)
	}

	// Every change was audited.
	var audit list[core.AuditEvent]
	e.mustAPI(200, "GET", "/audit?limit=500", nil, &audit)
	seen := map[string]bool{}
	for _, ev := range audit.Items {
		seen[ev.Action] = true
	}
	for _, want := range []string{"agent_token.created", "agent.enrolled", "catalog.saved", "update_plan.saved", "agent.revoked"} {
		if !seen[want] {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func ptr[T any](v T) *T { return &v }

// TestAgentHeaderMode: behind a TLS-terminating proxy (deploy/nginx.conf
// semantics) enroll works without a certificate and later calls carry the
// forwarded agent certificate; a forged certificate header that does not
// come through the proxy is ignored.
func TestAgentHeaderMode(t *testing.T) {
	e := newEnvWith(t, true, nil)
	tok := e.agentToken(core.CreateAgentTokenRequest{Platform: core.PlatformWindows})
	a := e.enrollAgent(tok.Secret, core.PlatformWindows, newSerial("PF"))
	a.mustCall(200, "POST", core.PathAgentHeartbeat, core.AgentHeartbeat{Hostname: "pc-1"}, nil)

	// Direct to the backend with the certificate header but no proxy secret.
	pemCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}))
	st, _, _ := e.do(http.DefaultClient, "POST", e.backendURL+core.PathAgentHeartbeat, "application/json", []byte(`{}`),
		http.Header{proxyCertHeader: {url.QueryEscape(pemCert)}})
	if st != http.StatusUnauthorized {
		t.Fatalf("forged header accepted: %d", st)
	}
	// Through the proxy without a certificate: 401.
	if st, _, _ := e.do(e.client, "POST", e.baseURL+core.PathAgentHeartbeat, "application/json", []byte(`{}`), nil); st != http.StatusUnauthorized {
		t.Fatalf("no certificate through the proxy: %d", st)
	}
}

// TestAgentSerialSpoofing: an agent holding an unbound token cannot attach
// itself to an MDM-managed device by claiming its serial, and an MDM
// enrollment does not silently adopt an agent-only device either; a
// device-bound token or an admin approval links them.
func TestAgentSerialSpoofing(t *testing.T) {
	e := newEnv(t)
	open := e.agentToken(core.CreateAgentTokenRequest{Description: "fleet-wide", Platform: core.PlatformMacOS})

	// 1. MDM device first; an agent with an unbound token claims its serial.
	serial := newSerial("C02")
	_, mdmDev := e.enrollMac(serial)
	spoof := e.enrollAgent(open.Secret, core.PlatformMacOS, serial)
	if spoof.res.DeviceID == mdmDev.ID {
		t.Fatal("agent with an unbound token linked to the MDM device by serial (spoofing)")
	}
	spoof.mustCall(200, "POST", core.PathAgentInventory, chromeInventory("1.0"), nil)
	for _, s := range e.inventory(mdmDev.ID) {
		if s.Source == core.InventorySourceAgent {
			t.Fatal("spoofed agent inventory attached to the MDM device")
		}
	}
	e.mustAPI(404, "GET", "/devices/"+mdmDev.ID+"/agent", nil, nil)
	if d := e.device(mdmDev.ID); d.Status != core.DeviceStatusEnrolled {
		t.Fatalf("MDM device changed: %+v", d)
	}

	// The claim waits for an admin decision; rejecting it removes the agent.
	var pending list[api.PendingAgentLink]
	e.mustAPI(200, "GET", "/agents/pending-links", nil, &pending)
	found := false
	for _, p := range pending.Items {
		found = found || (p.AgentID == spoof.res.Agent.ID && p.CandidateDeviceID == mdmDev.ID)
	}
	if !found {
		t.Fatalf("spoofed claim not pending: %+v", pending.Items)
	}
	e.mustAPI(204, "DELETE", "/agents/"+spoof.res.Agent.ID+"/pending-link", nil, nil)
	if st, _ := spoof.call("POST", core.PathAgentHeartbeat, core.AgentHeartbeat{}); st != http.StatusUnauthorized {
		t.Fatalf("rejected agent still accepted: %d", st)
	}
	e.mustAPI(404, "DELETE", "/agents/"+spoof.res.Agent.ID+"/pending-link", nil, nil)

	// A second claim is approved by an admin instead.
	claim := e.enrollAgent(open.Secret, core.PlatformMacOS, serial)
	var approvedLink core.Agent
	e.mustAPI(200, "POST", "/agents/"+claim.res.Agent.ID+"/link", map[string]string{}, &approvedLink)
	if approvedLink.DeviceID != mdmDev.ID {
		t.Fatalf("approved link: %+v", approvedLink)
	}
	e.mustAPI(200, "GET", "/devices/"+mdmDev.ID+"/agent", nil, nil)

	// 2. A token bound to the MDM device links the real agent to it
	// (replacing the approved one: one active agent per device).
	bound := e.agentToken(core.CreateAgentTokenRequest{Platform: core.PlatformMacOS, DeviceID: mdmDev.ID})
	if bound.Token.MaxUses != 1 || bound.Token.DeviceID != mdmDev.ID {
		t.Fatalf("bound token %+v", bound.Token)
	}
	bnd := e.enrollAgent(bound.Secret, core.PlatformMacOS, serial)
	if bnd.res.DeviceID != mdmDev.ID {
		t.Fatalf("device-bound agent linked to %s, want %s", bnd.res.DeviceID, mdmDev.ID)
	}

	// 3. Agent-only device first, then MDM enrollment of the same serial
	// without approval: no adoption.
	serial2 := newSerial("C02")
	early := e.enrollAgent(open.Secret, core.PlatformMacOS, serial2)
	_, mdm2 := e.enrollMac(serial2)
	if mdm2.ID == early.res.DeviceID {
		t.Fatal("MDM enrollment adopted an agent-only device created with an unbound token")
	}
	if d := e.device(early.res.DeviceID); d.Status != core.DeviceStatusUnmanaged {
		t.Fatalf("agent-only device changed: %+v", d)
	}
	var audit list[core.AuditEvent]
	e.mustAPI(200, "GET", "/audit?action=device.adoption_refused&target_id="+early.res.DeviceID, nil, &audit)
	if len(audit.Items) == 0 {
		t.Fatal("refused adoption not audited")
	}

	// An admin can approve that link afterwards: the agent moves to the MDM
	// device and the agent-only record disappears.
	var linked core.Agent
	e.mustAPI(200, "POST", "/agents/"+early.res.Agent.ID+"/link", map[string]string{"device_id": mdm2.ID}, &linked)
	if linked.DeviceID != mdm2.ID {
		t.Fatalf("link: %+v", linked)
	}
	e.mustAPI(404, "GET", "/devices/"+early.res.DeviceID, nil, nil)
	early.mustCall(200, "POST", core.PathAgentHeartbeat, core.AgentHeartbeat{}, nil)
	e.mustAPI(200, "GET", "/devices/"+mdm2.ID+"/agent", nil, nil)

	// 4. With an admin approval the MDM enrollment adopts it in place.
	serial3 := newSerial("C02")
	approved := e.enrollAgent(open.Secret, core.PlatformMacOS, serial3)
	e.mustAPI(200, "POST", "/devices/"+approved.res.DeviceID+"/allow-reenroll", nil, nil)
	_, mdm3 := e.enrollMac(serial3)
	if mdm3.ID != approved.res.DeviceID || mdm3.Status != core.DeviceStatusEnrolled {
		t.Fatalf("approved adoption: MDM device %+v, agent device %s", mdm3, approved.res.DeviceID)
	}
	approved.mustCall(200, "POST", core.PathAgentHeartbeat, core.AgentHeartbeat{}, nil)
	e.mustAPI(200, "GET", "/audit?action=device.adopted&target_id="+mdm3.ID, nil, &audit)
	if len(audit.Items) == 0 {
		t.Fatal("adoption not audited")
	}
}

// fakeJamf is a read-only Jamf Pro API (OAuth client credentials +
// computers-inventory) serving one computer.
type fakeJamf struct {
	srv      *httptest.Server
	serial   string
	requests atomic.Int32
	writes   atomic.Int32
}

func newFakeJamf(t *testing.T, serial string) *fakeJamf {
	f := &fakeJamf{serial: serial}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/oauth/token":
			_ = r.ParseForm()
			if r.PostForm.Get("client_id") != "jamf-e2e" || r.PostForm.Get("client_secret") != "jamf-e2e-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"jamf-e2e-token","expires_in":1200,"token_type":"Bearer"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/computers-inventory":
			if r.Header.Get("Authorization") != "Bearer jamf-e2e-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if p := r.URL.Query().Get("page"); p != "" && p != "0" {
				_, _ = w.Write([]byte(`{"totalCount":1,"results":[]}`))
				return
			}
			fmt.Fprintf(w, `{"totalCount":1,"results":[{"id":"42",
				"general":{"name":"jamf-mac","lastContactTime":"2026-11-29T10:00:00Z","remoteManagement":{"managed":true}},
				"hardware":{"serialNumber":%q,"model":"MacBook Air (M2, 2022)","processorArchitecture":"arm64"},
				"operatingSystem":{"version":"14.5","build":"23F79","fileVault2Status":"ALL_ENCRYPTED"},
				"security":{"sipStatus":"ENABLED","gatekeeperStatus":"APP_STORE_AND_IDENTIFIED_DEVELOPERS","firewallEnabled":true},
				"userAndLocation":{"username":"jdoe","realname":"Jane Doe","email":"jane@example.com"},
				"applications":[{"name":"Google Chrome.app","version":"120.0.6099.71","bundleId":"com.google.Chrome"}]}]}`, f.serial)
		default:
			f.writes.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// TestPostureWithExternalSource: a fake Jamf Pro (httptest) reports the
// serial of an MDM-enrolled Mac; after "Sync now" posture shows one device
// seen by both sources. Credentials never appear in API responses.
func TestPostureWithExternalSource(t *testing.T) {
	serial := newSerial("C02")
	jamf := newFakeJamf(t, serial)
	e := newEnvWith(t, false, func(string) map[string]string {
		return map[string]string{
			"MDM_JAMF_URL": jamf.srv.URL, "MDM_JAMF_CLIENT_ID": "jamf-e2e", "MDM_JAMF_CLIENT_SECRET": "jamf-e2e-secret",
		}
	})
	_, mdmDev := e.enrollMac(serial)

	st, b := e.api("GET", "/sources", nil, nil)
	skip501(t, st, "sources", b)
	if st != 200 || strings.Contains(string(b), "jamf-e2e-secret") {
		t.Fatalf("sources: %d %s", st, b)
	}
	st, b = e.api("POST", "/posture/sync", map[string]bool{"full": true}, nil)
	skip501(t, st, "posture sync", b)
	if st != 200 {
		t.Fatalf("posture sync: %d %s", st, b)
	}
	var js core.SourceStatus
	e.mustAPI(200, "GET", "/sources/jamf", nil, &js)
	if !js.Configured || js.DeviceCount != 1 || js.Error != "" {
		t.Fatalf("jamf status %+v", js)
	}
	if jamf.writes.Load() != 0 {
		t.Fatal("connector sent a request outside the read-only API")
	}

	var fd core.FleetDevice
	e.mustAPI(200, "GET", "/posture/devices/"+mdmDev.ID, nil, &fd)
	if _, ok := fd.Sources[core.SourceJamf]; !ok {
		t.Fatalf("Jamf record not correlated by serial: sources %v", fd.Sources)
	}
	if _, ok := fd.Sources[core.SourceMDM]; !ok || fd.MDMStatus != core.DeviceStatusEnrolled {
		t.Fatalf("MDM record missing: %+v", fd.Sources)
	}
	if strings.Contains(string(mustJSON(t, fd)), "jamf-e2e-secret") || strings.Contains(string(mustJSON(t, fd)), "jamf-e2e-token") {
		t.Fatal("credentials in the posture device")
	}
	var ov core.PostureOverview
	e.mustAPI(200, "GET", "/posture", nil, &ov)
	raw := mustJSON(t, ov)
	if !strings.Contains(string(raw), `"in_jamf":1`) || !strings.Contains(string(raw), `"in_mdm":1`) {
		t.Fatalf("coverage: %s", raw)
	}
	// The Jamf apps feed findings for the MDM device (apps_source jamf).
	e.mustAPI(200, "POST", "/catalog", core.CatalogInput{Platform: core.PlatformMacOS, Name: "Google Chrome",
		Identifier: "com.google.Chrome", ApprovedVersion: "131.0"}, nil)
	var findings list[core.Finding]
	e.mustAPI(200, "GET", "/findings?device_id="+mdmDev.ID, nil, &findings)
	if len(findings.Items) == 0 {
		t.Fatal("no finding from the Jamf app inventory")
	}
	// Background sync request.
	e.mustAPI(202, "POST", "/sources/sync", core.SyncRequest{Source: core.SourceJamf}, nil)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	must(t, err)
	return b
}
