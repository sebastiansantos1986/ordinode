package e2e

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// Tests for the protections added after the security review: device
// takeover, Apple request identity, header-mode spoofing (TestBehindProxy),
// certificate renewal and graceful/timed-out unenroll.

// TestAppleTakeoverRefused: an attacker holding any valid enrollment token
// cannot take over an enrolled Mac by presenting its UDID.
func TestAppleTakeoverRefused(t *testing.T) {
	e := newEnv(t)
	victim, d := enrollMac(t, e)

	evilTok := e.createToken(core.PlatformMacOS, 1)
	evil := newMac(e)
	evil.UDID, evil.Serial = victim.UDID, victim.Serial
	evil.downloadProfile(evilTok.AppleEnrollURL)
	evil.scepEnroll(evilTok.Secret) // SCEP alone binds nothing
	st, b := evil.put(evil.Profile.CheckInURL, map[string]any{
		"MessageType": "Authenticate", "Topic": e.topic, "UDID": victim.UDID, "SerialNumber": victim.Serial,
	})
	if st != 401 && st != 403 {
		t.Fatalf("takeover Authenticate: %d %s, want 401/403", st, b)
	}
	// Nor can the attacker's identity continue with TokenUpdate or connect.
	if st, _ := evil.put(evil.Profile.CheckInURL, map[string]any{"MessageType": "TokenUpdate", "Topic": e.topic, "UDID": victim.UDID,
		"Token": []byte("evil-token"), "PushMagic": "evil-magic"}); st != 401 && st != 403 {
		t.Errorf("takeover TokenUpdate: %d", st)
	}
	if st, _ := evil.put(evil.Profile.ServerURL, map[string]any{"UDID": victim.UDID, "Status": "Idle"}); st != 401 {
		t.Errorf("takeover connect: %d", st)
	}

	// The victim is untouched and keeps working, including pushes.
	got := e.device(d.ID)
	if got.CertFingerprint != d.CertFingerprint || got.Status != core.DeviceStatusEnrolled {
		t.Errorf("victim changed: %s", dump(got))
	}
	n := e.apns.count()
	var c core.Command
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "ProfileList"}, &c)
	e.apns.waitPush(t, n, victim.PushMagic)
	if cmd := victim.idle(); cmd == nil || cmd["CommandUUID"] != c.ID {
		t.Fatalf("victim did not get its command: %v", cmd)
	} else if next := victim.ack(cmd); next != nil {
		t.Fatalf("unexpected %v", next)
	}
	var tt core.EnrollmentToken
	e.mustAPI(200, "GET", "/enrollment-tokens/"+evilTok.Token.ID, nil, &tt)
	if tt.Uses != 0 {
		t.Errorf("refused takeover consumed a token use: %d", tt.Uses)
	}
	var audit list[core.AuditEvent]
	e.mustAPI(200, "GET", "/audit?action=device.takeover_refused&target_id="+d.ID, nil, &audit)
	if len(audit.Items) == 0 {
		t.Error("no device.takeover_refused audit event")
	}
}

// TestWindowsTakeoverRefused: the same for a PC and its DeviceID.
func TestWindowsTakeoverRefused(t *testing.T) {
	e := newEnv(t)
	victim, d := enrollWindows(t, e)

	evilTok := e.createToken(core.PlatformWindows, 1)
	evil := newWin(e)
	evil.DeviceID = victim.DeviceID
	policyURL, enrollURL := evil.discover()
	if st, b := evil.getPolicies(policyURL, evilTok.Secret); st != 200 {
		t.Fatalf("GetPolicies: %d %s", st, b)
	}
	st, b := evil.requestSecurityToken(enrollURL, evilTok.Secret)
	if st != 500 || xmlText(t, b, "BinarySecurityToken") != "" {
		t.Fatalf("takeover RequestSecurityToken: %d %s", st, b)
	}
	if faults := xmlTexts(t, b, "Fault"); len(faults) != 1 {
		t.Fatalf("takeover answered without a SOAP fault: %s", b)
	}

	got := e.device(d.ID)
	if got.CertFingerprint != d.CertFingerprint || got.Status != core.DeviceStatusEnrolled {
		t.Errorf("victim changed: %s", dump(got))
	}
	var c core.Command
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/restart", nil, &c)
	if ops := victim.runSession(nil); len(ops) != 1 || ops[0].LocURI != "./Device/Vendor/MSFT/Reboot/RebootNow" {
		t.Fatalf("victim session ops %+v", ops)
	}
	if st := e.command(c.ID).Status; st != core.CommandAcknowledged {
		t.Errorf("victim command %s", st)
	}
	var tt core.EnrollmentToken
	e.mustAPI(200, "GET", "/enrollment-tokens/"+evilTok.Token.ID, nil, &tt)
	if tt.Uses != 0 {
		t.Errorf("refused takeover consumed a token use: %d", tt.Uses)
	}
}

// TestAppleRequestIdentity: the Mac's identity is its Mdm-Signature; a TLS
// client certificate alone is not enough, and binary plists are refused.
func TestAppleRequestIdentity(t *testing.T) {
	e := newEnv(t)
	m, _ := enrollMac(t, e)
	mtls := e.newClient(&tls.Certificate{Certificate: [][]byte{m.Cert.Raw}, PrivateKey: m.Key, Leaf: m.Cert})
	body, err := plist.Marshal(map[string]any{"UDID": m.UDID, "Status": "Idle"})
	must(t, err)
	for _, u := range []string{m.Profile.ServerURL, m.Profile.CheckInURL} {
		if st, _, b := e.do(mtls, "PUT", u, "application/x-apple-aspen-mdm-checkin", body, http.Header{"User-Agent": {"MDM/1.0"}}); st != 401 {
			t.Errorf("%s with the identity as TLS client cert but no Mdm-Signature: %d %s", u, st, b)
		}
	}
	// Binary plist, correctly signed: 415.
	bin := append([]byte("bplist00"), make([]byte, 32)...)
	for _, u := range []string{m.Profile.ServerURL, m.Profile.CheckInURL} {
		st, _, b := e.do(e.client, "PUT", u, "application/x-apple-aspen-mdm-checkin", bin,
			http.Header{"Mdm-Signature": {signWith(t, m.Cert, m.Key, bin)}})
		if st != http.StatusUnsupportedMediaType {
			t.Errorf("%s with a binary plist: %d %s, want 415", u, st, b)
		}
	}
	// The signed XML request still works.
	if cmd := m.idle(); cmd != nil {
		t.Errorf("unexpected %v", cmd)
	}
}

// TestMacSCEPRenewal: a RenewalReq signed by the current identity gets a
// new identity; the old one stops working. Other signers are refused.
func TestMacSCEPRenewal(t *testing.T) {
	e := newEnv(t)
	m, d := enrollMac(t, e)
	oldCert, oldKey := m.Cert, m.Key

	newKey := testutil.RSAKey(t)
	cert, status, failInfo := m.scepRenew(newKey, oldCert, oldKey)
	if status != "0" || cert == nil {
		t.Fatalf("RenewalReq: pkiStatus %q failInfo %q", status, failInfo)
	}
	m.Cert, m.Key = cert, newKey
	if cmd := m.idle(); cmd != nil {
		t.Errorf("unexpected %v", cmd)
	}
	got := e.device(d.ID)
	if got.CertFingerprint != core.CertFingerprint(cert.Raw) || got.Status != core.DeviceStatusEnrolled || got.EnrollmentTokenID != d.EnrollmentTokenID {
		t.Errorf("device after renewal: %s", dump(got))
	}
	if st, _ := m.putSigned(m.Profile.ServerURL, map[string]any{"UDID": m.UDID, "Status": "Idle"}, oldCert, oldKey); st != 401 {
		t.Errorf("old identity after renewal: %d, want 401", st)
	}
	// The old (revoked) identity cannot renew again.
	if c, status, _ := m.scepRenew(testutil.RSAKey(t), oldCert, oldKey); status != "2" || c != nil {
		t.Errorf("RenewalReq signed by the revoked identity: pkiStatus %q", status)
	}

	// A Windows device certificate (same CA, other template) as signer.
	w, wd := enrollWindows(t, e)
	if c, status, _ := m.scepRenew(testutil.RSAKey(t), w.Cert, w.Key); status != "2" || c != nil {
		t.Errorf("RenewalReq signed by a Windows device cert: pkiStatus %q", status)
	}
	// A self-signed signer (PKCSReq-style) without a challenge.
	k := testutil.RSAKey(t)
	if c, status, _ := m.scepRenew(k, testutil.SelfSigned(t, "x", k), k); status != "2" || c != nil {
		t.Errorf("RenewalReq signed by a self-signed cert: pkiStatus %q", status)
	}
	// Both devices are unaffected.
	if cmd := m.idle(); cmd != nil {
		t.Errorf("unexpected %v", cmd)
	}
	if ops := w.runSession(nil); len(ops) != 0 {
		t.Errorf("windows ops %+v", ops)
	}
	if got := e.device(wd.ID); got.CertFingerprint != wd.CertFingerprint {
		t.Errorf("windows device cert changed")
	}
}

// TestWindowsWSTEPRenewal: a WSTEP Renew authenticated by the current
// device certificate returns a new certificate that works for OMA-DM; the
// old certificate is rejected.
func TestWindowsWSTEPRenewal(t *testing.T) {
	e := newEnv(t)
	w, d := enrollWindows(t, e)
	_, enrollURL := w.discover()

	newKey := testKey2048(t)
	st, resp := w.renew(e.newClient(w.tlsCert()), enrollURL, newKey)
	if st != 200 {
		t.Fatalf("WSTEP Renew: %d %s", st, resp)
	}
	cert := renewedCert(t, resp, newKey)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: e.pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("renewed cert does not chain to the CA: %v", err)
	}
	if cert.Subject.CommonName != w.DeviceID {
		t.Errorf("renewed cert CN %q", cert.Subject.CommonName)
	}
	old := *w
	w.Cert, w.Key = cert, newKey

	var c core.Command
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/restart", nil, &c)
	if ops := w.runSession(nil); len(ops) != 1 {
		t.Fatalf("session with the renewed cert: ops %+v", ops)
	}
	if got := e.device(d.ID); got.CertFingerprint != core.CertFingerprint(cert.Raw) || got.Status != core.DeviceStatusEnrolled {
		t.Errorf("device after renewal: %s", dump(got))
	}
	old.session = w.session
	old.startSession()
	if st, _, b := old.post(nil, old.firstMessage()); st != 401 {
		t.Errorf("OMA-DM with the old cert after renewal: %d %s", st, b)
	}
	// The old cert cannot renew again; neither can a request without one.
	if st, b := old.renew(e.newClient(old.tlsCert()), enrollURL, testKey2048(t)); st != 500 || xmlText(t, b, "BinarySecurityToken") != "" {
		t.Errorf("Renew with the old cert: %d %s", st, b)
	}
	if st, b := w.renew(e.client, enrollURL, testKey2048(t)); st != 500 || xmlText(t, b, "BinarySecurityToken") != "" {
		t.Errorf("Renew without a client cert: %d %s", st, b)
	}
	// A macOS identity cannot renew as a Windows device.
	m, _ := enrollMac(t, e)
	macTLS := &tls.Certificate{Certificate: [][]byte{m.Cert.Raw}, PrivateKey: m.Key, Leaf: m.Cert}
	if st, b := w.renew(e.newClient(macTLS), enrollURL, testKey2048(t)); st != 500 || xmlText(t, b, "BinarySecurityToken") != "" {
		t.Errorf("Renew with a macOS identity: %d %s", st, b)
	}
	if ops := w.runSession(nil); len(ops) != 0 {
		t.Errorf("ops %+v", ops)
	}
}

// renew sends a WSTEP Renew (ROBO, no UsernameToken) for newKey with c.
func (w *winDevice) renew(c *http.Client, enrollURL string, newKey any) (int, []byte) {
	w.t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: w.DeviceID}, SignatureAlgorithm: x509.SHA256WithRSA,
	}, newKey)
	must(w.t, err)
	req := `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope ` + soapNS + `>
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep</a:Action>
    <a:MessageID>urn:uuid:` + core.NewID() + `</a:MessageID>
    <a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo>
    <a:To s:mustUnderstand="1">` + enrollURL + `</a:To>
  </s:Header>
  <s:Body>
    <wst:RequestSecurityToken>
      <wst:TokenType>http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken</wst:TokenType>
      <wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Renew</wst:RequestType>
      <wsse:BinarySecurityToken ValueType="http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">` +
		base64.StdEncoding.EncodeToString(csr) + `</wsse:BinarySecurityToken>
      <ac:AdditionalContext xmlns="http://schemas.xmlsoap.org/ws/2006/12/authorization">
        <ac:ContextItem Name="DeviceType"><ac:Value>CIMClient_Windows</ac:Value></ac:ContextItem>
        <ac:ContextItem Name="DeviceID"><ac:Value>` + w.DeviceID + `</ac:Value></ac:ContextItem>
      </ac:AdditionalContext>
    </wst:RequestSecurityToken>
  </s:Body>
</s:Envelope>`
	st, _, b := w.e.do(c, "POST", enrollURL, soapContentType, []byte(req), http.Header{"User-Agent": {"ENROLLClient"}})
	return st, b
}

// renewedCert extracts the certificate for key from the provisioning
// document of a WSTEP Renew response.
func renewedCert(t *testing.T, resp []byte, key crypto.Signer) *x509.Certificate {
	t.Helper()
	wap, err := base64.StdEncoding.DecodeString(xmlText(t, resp, "BinarySecurityToken"))
	if err != nil || len(wap) == 0 {
		t.Fatalf("renewal provisioning doc: %v\n%s", err, resp)
	}
	var doc wapCharacteristic
	if err := xml.Unmarshal(wap, &doc); err != nil {
		t.Fatalf("renewal provisioning doc: %v\n%s", err, wap)
	}
	type equaler interface{ Equal(x crypto.PublicKey) bool }
	var found *x509.Certificate
	var walk func(c wapCharacteristic)
	walk = func(c wapCharacteristic) {
		if v := c.parm("EncodedCertificate"); v != "" {
			if der, err := base64.StdEncoding.DecodeString(v); err == nil {
				if cert, err := x509.ParseCertificate(der); err == nil {
					if pub, ok := cert.PublicKey.(equaler); ok && pub.Equal(key.Public()) {
						found = cert
					}
				}
			}
		}
		for _, ch := range c.Chars {
			walk(ch)
		}
	}
	walk(doc)
	if found == nil {
		t.Fatalf("no certificate for the new key in the renewal doc:\n%s", wap)
	}
	return found
}

// TestWindowsAdminUnenroll: admin unenroll sends DMClient Unenroll; the
// device's 200 finishes it.
func TestWindowsAdminUnenroll(t *testing.T) {
	e := newEnv(t)
	w, d := enrollWindows(t, e)
	e.mustAPI(204, "POST", "/devices/"+d.ID+"/unenroll", nil, nil)
	if st := e.device(d.ID).Status; st != core.DeviceStatusUnenrolling {
		t.Fatalf("status after admin unenroll %s, want unenrolling", st)
	}
	// No new commands while unenrolling.
	if st, b := e.api("POST", "/devices/"+d.ID+"/actions/restart", nil, nil); st/100 == 2 {
		t.Errorf("command accepted while unenrolling: %d %s", st, b)
	}
	ops := w.runSession(func(opSeen) int { return 200 })
	if len(ops) != 1 || ops[0].Verb != "Exec" || ops[0].LocURI != "./Vendor/MSFT/DMClient/Unenroll" {
		t.Fatalf("unenroll ops %+v", ops)
	}
	if st := e.device(d.ID).Status; st != core.DeviceStatusUnenrolled {
		t.Errorf("status after Unenroll 200 %s, want unenrolled", st)
	}
	w.startSession()
	if st, _, _ := w.post(nil, w.firstMessage()); st != 401 {
		t.Errorf("session after admin unenroll: %d, want 401", st)
	}
}

// TestUnenrollSweep: an admin unenroll the device never answers is
// finished by the sweep after the timeout (72h), not before.
func TestUnenrollSweep(t *testing.T) {
	e := newEnv(t)
	m, md := enrollMac(t, e)
	w, wd := enrollWindows(t, e)
	for _, id := range []string{md.ID, wd.ID} {
		e.mustAPI(204, "POST", "/devices/"+id+"/unenroll", nil, nil)
	}
	must(t, e.app.Services.Sweep(t.Context(), time.Now().Add(time.Hour)))
	for _, id := range []string{md.ID, wd.ID} {
		if st := e.device(id).Status; st != core.DeviceStatusUnenrolling {
			t.Errorf("%s finished before the timeout: %s", id, st)
		}
	}
	must(t, e.app.Services.Sweep(t.Context(), time.Now().Add(73*time.Hour)))
	for _, id := range []string{md.ID, wd.ID} {
		got := e.device(id)
		if got.Status != core.DeviceStatusUnenrolled {
			t.Errorf("%s after the sweep: %s, want unenrolled", id, got.Status)
		}
		for _, c := range e.commands(id) {
			if c.Type == core.CommandUnenroll && c.Status != core.CommandCanceled {
				t.Errorf("unenroll command of %s left %s", id, c.Status)
			}
		}
	}
	var audit list[core.AuditEvent]
	e.mustAPI(200, "GET", "/audit?action=device.unenrolled&limit=100", nil, &audit)
	timedOut := 0
	for _, ev := range audit.Items {
		if ev.Details["reason"] == core.UnenrollReasonAdmin+"_timeout" {
			timedOut++
		}
	}
	if timedOut != 2 {
		t.Errorf("device.unenrolled with reason admin_timeout: %d (%s)", timedOut, dump(audit.Items))
	}
	// Both identities are now rejected.
	if st, _ := m.put(m.Profile.ServerURL, map[string]any{"UDID": m.UDID, "Status": "Idle"}); st != 401 {
		t.Errorf("Mac connect after the sweep: %d", st)
	}
	w.startSession()
	if st, _, _ := w.post(nil, w.firstMessage()); st != 401 {
		t.Errorf("Windows session after the sweep: %d", st)
	}
}
