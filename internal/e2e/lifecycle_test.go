package e2e

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// TestMacOSLifecycle covers token refresh, the user channel, cancel,
// re-enrollment and admin unenroll/delete.
func TestMacOSLifecycle(t *testing.T) {
	e := newEnv(t)
	m, d := enrollMac(t, e)

	// A later TokenUpdate (token rotation) does not re-queue inventory.
	m.tokenUpdate()
	if cmd := m.idle(); cmd != nil {
		t.Errorf("TokenUpdate refresh queued %v", requestType(cmd))
	}
	// New push credentials are used for the next push.
	n := e.apns.count()
	var c core.Command
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "ProfileList"}, &c)
	if p := e.apns.waitPush(t, n, m.PushMagic); p.PushMagic != m.PushMagic {
		t.Errorf("push used stale PushMagic")
	}
	// Cancel before delivery: never delivered.
	e.mustAPI(204, "POST", "/commands/"+c.ID+"/cancel", nil, nil)
	if cmd := m.idle(); cmd != nil {
		t.Errorf("canceled command delivered: %v", cmd)
	}
	if st := e.command(c.ID).Status; st != core.CommandCanceled {
		t.Errorf("canceled status %s", st)
	}

	// APNs failing the push (a temporary 500) does not fail the admin
	// request; the device still gets the command on its next connect. (A
	// 410 would clear the push token, see below.)
	e.apns.failWith.Store(500)
	var c2 core.Command
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "SecurityInfo"}, &c2)
	e.apns.failWith.Store(0)
	if cmd := m.idle(); cmd == nil || cmd["CommandUUID"] != c2.ID {
		t.Fatalf("command not delivered after a failed push: %v", cmd)
	} else if next := m.ack(cmd); next != nil {
		t.Fatalf("unexpected %v", next)
	}
	if dev, err := e.app.Store.GetDevice(t.Context(), d.ID); err != nil || !dev.Apple.HasPushToken() {
		t.Fatalf("a temporary APNs failure cleared the push token (%v)", err)
	}

	// 410 Unregistered: the admin request still succeeds, the token is
	// cleared (no further pushes) until the next TokenUpdate.
	e.apns.failWith.Store(410)
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "SecurityInfo"}, &c2)
	e.apns.failWith.Store(0)
	if dev, err := e.app.Store.GetDevice(t.Context(), d.ID); err != nil || dev.Apple.HasPushToken() {
		t.Fatalf("APNs 410 did not clear the push token (%v)", err)
	}
	var tokAudit list[core.AuditEvent]
	e.mustAPI(200, "GET", "/audit?action=device.push_token_invalid&target_id="+d.ID, nil, &tokAudit)
	if len(tokAudit.Items) != 1 {
		t.Errorf("push_token_invalid audit events: %d", len(tokAudit.Items))
	}
	if cmd := m.idle(); cmd == nil || cmd["CommandUUID"] != c2.ID {
		t.Fatalf("command not delivered after a 410 push: %v", cmd)
	} else if next := m.ack(cmd); next != nil {
		t.Fatalf("unexpected %v", next)
	}
	m.tokenUpdate() // new push credentials
	if cmd := m.idle(); cmd != nil {
		t.Errorf("TokenUpdate after 410 queued %v", requestType(cmd))
	}

	// User channel: UserAuthenticate declined, user TokenUpdate ignored,
	// user-channel connect gets nothing.
	if st, _ := m.put(m.Profile.CheckInURL, map[string]any{"MessageType": "UserAuthenticate", "UDID": m.UDID, "UserID": "501", "UserShortName": "ada"}); st != 410 {
		t.Errorf("UserAuthenticate: %d, want 410", st)
	}
	if st, _ := m.put(m.Profile.CheckInURL, map[string]any{"MessageType": "TokenUpdate", "UDID": m.UDID, "UserID": "501", "Topic": e.topic,
		"Token": []byte("usertoken"), "PushMagic": "user-magic"}); st != 200 {
		t.Errorf("user TokenUpdate: %d", st)
	}
	n = e.apns.count()
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "ProfileList"}, &c)
	if cmd := m.connect(map[string]any{"Status": "Idle", "UserID": "501"}); cmd != nil {
		t.Errorf("user channel got a device command")
	}
	if cmd := m.idle(); cmd == nil || cmd["CommandUUID"] != c.ID {
		t.Errorf("device channel did not get the queued command: %v", cmd)
	} else {
		m.ack(cmd)
	}
	e.apns.waitPush(t, n, m.PushMagic) // still the device-channel credentials
	e.apns.mu.Lock()
	for _, p := range e.apns.pushes[n:] {
		if p.PushMagic == "user-magic" {
			t.Errorf("user-channel TokenUpdate replaced device push credentials")
		}
	}
	e.apns.mu.Unlock()

	// Re-enrollment of the same Mac with a new token and a new identity:
	// refused while the current identity is valid (takeover protection)...
	tok := e.createToken(core.PlatformMacOS, 1)
	m2 := newMac(e)
	m2.UDID, m2.Serial = m.UDID, m.Serial
	m2.downloadProfile(tok.AppleEnrollURL)
	m2.scepEnroll(tok.Secret)
	if st, b := m2.put(m2.Profile.CheckInURL, map[string]any{"MessageType": "Authenticate", "Topic": e.topic, "UDID": m2.UDID, "SerialNumber": m2.Serial}); st != 401 && st != 403 {
		t.Fatalf("re-enrollment without approval: %d %s", st, b)
	}
	if cmd := m.idle(); cmd != nil { // the enrolled identity keeps working
		t.Fatalf("unexpected %v", cmd)
	}
	// ...and allowed once an admin approved it.
	var approved core.Device
	e.mustAPI(200, "POST", "/devices/"+d.ID+"/allow-reenroll", nil, &approved)
	if approved.ID != d.ID {
		t.Fatalf("allow-reenroll answered %s", dump(approved))
	}
	m2.scepEnroll(tok.Secret) // the refused certificate may have been revoked
	m2.authenticate()
	m2.tokenUpdate()
	got := map[string]bool{}
	for cmd := m2.idle(); cmd != nil; cmd = m2.ack(cmd) {
		got[requestType(cmd)] = true
	}
	if !got["DeviceInformation"] {
		t.Errorf("re-enrollment did not queue inventory: %v", got)
	}
	d2 := e.findDevice(core.PlatformMacOS, m.UDID)
	if d2.ID != d.ID {
		t.Errorf("re-enrollment created a new device %s (was %s)", d2.ID, d.ID)
	}
	var enr list[core.Enrollment]
	e.mustAPI(200, "GET", "/devices/"+d.ID+"/enrollments", nil, &enr)
	if len(enr.Items) != 2 {
		t.Errorf("enrollments %s", dump(enr.Items))
	}
	// The old identity no longer authenticates.
	if st, _ := m.put(m.Profile.ServerURL, map[string]any{"UDID": m.UDID, "Status": "Idle"}); st != 401 {
		t.Errorf("old identity after re-enrollment: %d, want 401", st)
	}

	// Audit trail: admin and device actors.
	var audit list[core.AuditEvent]
	e.mustAPI(200, "GET", "/audit?target_type=device&target_id="+d.ID+"&limit=500", nil, &audit)
	actors := map[string]bool{}
	actions := map[string]bool{}
	for _, ev := range audit.Items {
		actors[ev.Actor] = true
		actions[ev.Action] = true
	}
	if !actions["device.enrolled"] || !actions["device.takeover_refused"] || !actions["device.reenroll_allowed"] {
		t.Errorf("audit actions %v", actions)
	}
	e.mustAPI(200, "GET", "/audit?action=command.queued&limit=500", nil, &audit)
	foundAdmin := false
	for _, ev := range audit.Items {
		if ev.Actor == "api:bootstrap" {
			foundAdmin = true
		}
	}
	if !foundAdmin {
		t.Errorf("no command.queued by api:bootstrap: %s", dump(audit.Items))
	}

	// Admin unenroll is graceful: the device is told to remove the
	// enrollment profile; its acknowledgement finishes the unenroll.
	e.mustAPI(204, "POST", "/devices/"+d.ID+"/unenroll", nil, nil)
	if st := e.device(d.ID).Status; st != core.DeviceStatusUnenrolling {
		t.Errorf("status after admin unenroll %s, want unenrolling", st)
	}
	cmd := m2.idle()
	if requestType(cmd) != "RemoveProfile" {
		t.Fatalf("admin unenroll delivered %v, want RemoveProfile", cmd)
	}
	if id, _ := cmd["Command"].(map[string]any)["Identifier"].(string); id != "com.ordinode.enroll" {
		t.Errorf("RemoveProfile identifier %q, want the enrollment profile", id)
	}
	if next := m2.ack(cmd); next != nil {
		t.Errorf("unexpected command after RemoveProfile: %v", next)
	}
	if st := e.device(d.ID).Status; st != core.DeviceStatusUnenrolled {
		t.Errorf("status after RemoveProfile ack %s, want unenrolled", st)
	}
	if st, _ := m2.put(m2.Profile.ServerURL, map[string]any{"UDID": m2.UDID, "Status": "Idle"}); st != 401 {
		t.Errorf("connect after admin unenroll: %d, want 401", st)
	}
	// Delete -> 404.
	e.mustAPI(204, "DELETE", "/devices/"+d.ID, nil, nil)
	e.mustAPI(404, "GET", "/devices/"+d.ID, nil, nil)
}

func TestWindowsLifecycle(t *testing.T) {
	e := newEnv(t)
	w, d := enrollWindows(t, e)

	// DeviceID comparison is case-insensitive (SyncML vs WSTEP).
	lower := *w
	lower.DeviceID = strings.ToLower(w.DeviceID)
	lower.runSession(nil)
	w.session = lower.session // the PC's session counter moved on

	// Several commands queued at once are delivered in one session, in order.
	var a, b core.Command
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/restart", nil, &a)
	var refresh list[core.Command]
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/refresh-inventory", nil, &refresh)
	e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "WindowsRaw", "windows_ops": []map[string]any{
		{"verb": "Get", "loc_uri": "./DevDetail/Ext/Microsoft/OSPlatform"},
	}}, &b)
	ops := w.runSession(nil)
	if len(ops) < 3 || ops[0].LocURI != "./Device/Vendor/MSFT/Reboot/RebootNow" || ops[len(ops)-1].LocURI != "./DevDetail/Ext/Microsoft/OSPlatform" {
		t.Errorf("ops order %+v", ops)
	}
	for _, id := range []string{a.ID, b.ID, refresh.Items[0].ID} {
		if st := e.command(id).Status; st != core.CommandAcknowledged {
			t.Errorf("command %s status %s", id, st)
		}
	}
	raw := e.command(b.ID)
	if len(raw.WindowsResults) != 1 || raw.WindowsResults[0].Data != "Windows 11 Pro" {
		t.Errorf("raw results %s", dump(raw.WindowsResults))
	}

	// Re-enrollment: same DeviceID, new token, new key. Refused while the
	// current certificate is valid, allowed after admin approval.
	tok := e.createToken(core.PlatformWindows, 1)
	w2 := newWin(e)
	w2.DeviceID, w2.HWDevID = w.DeviceID, w.HWDevID
	_, enrollURL := w2.discover()
	if st, b := w2.requestSecurityToken(enrollURL, tok.Secret); st != 500 || !strings.Contains(string(b), "Authentication") {
		t.Fatalf("re-enrollment without approval: %d %s", st, b)
	}
	if ops := w.runSession(nil); len(ops) != 0 { // the enrolled PC keeps working
		t.Fatalf("unexpected ops %+v", ops)
	}
	e.mustAPI(200, "POST", "/devices/"+d.ID+"/allow-reenroll", nil, nil)
	w2.enroll(tok.Secret)
	w2.session = w.session
	w2.runSession(nil)
	if d2 := e.findDevice(core.PlatformWindows, w.DeviceID); d2.ID != d.ID {
		t.Errorf("re-enrollment created a new device")
	}
	w.startSession()
	if st, _, _ := w.post(nil, w.firstMessage()); st != 401 {
		t.Errorf("old certificate after re-enrollment: %d, want 401", st)
	}

	// Unenroll alert 1226 from the device.
	w2.startSession()
	st, m, raw2 := w2.post(nil, `<Alert><CmdID>1</CmdID><Data>1226</Data><Item><Meta><Type xmlns="syncml:metinf">com.microsoft:mdm.unenrollment.userrequest</Type><Format xmlns="syncml:metinf">int</Format></Meta><Data>1</Data></Item></Alert><Final/>`)
	if st != 200 || len(m.commands()) != 0 {
		t.Fatalf("unenroll alert: %d %s", st, raw2)
	}
	if got := e.device(d.ID); got.Status != core.DeviceStatusUnenrolled {
		t.Errorf("status after unenroll alert %s", got.Status)
	}
	w2.startSession()
	if st, _, _ := w2.post(nil, w2.firstMessage()); st != 401 {
		t.Errorf("session after unenroll: %d, want 401", st)
	}
}

// TestBehindProxy runs both platforms with TLS terminated by a reverse
// proxy that forwards the client certificate in a header.
func TestBehindProxy(t *testing.T) {
	e := newEnvWith(t, true, nil)
	m, md := enrollMac(t, e)
	w, wd := enrollWindows(t, e)
	if md.Status != core.DeviceStatusEnrolled || wd.Model != "Surface Laptop 5" {
		t.Errorf("devices %s %s", dump(md), dump(wd))
	}
	var c core.Command
	e.mustAPI(201, "POST", "/devices/"+md.ID+"/actions/lock", map[string]any{"pin": "654321"}, &c)
	if cmd := m.idle(); requestType(cmd) != "DeviceLock" {
		t.Fatalf("got %v", cmd)
	} else if m.ack(cmd) != nil {
		t.Fatal("unexpected command")
	}
	e.mustAPI(201, "POST", "/devices/"+wd.ID+"/actions/wipe", nil, &c)
	if ops := w.runSession(nil); len(ops) != 1 || ops[0].LocURI != "./Device/Vendor/MSFT/RemoteWipe/doWipe" {
		t.Fatalf("wipe ops %+v", ops)
	}
	if st := e.command(c.ID).Status; st != core.CommandAcknowledged {
		t.Errorf("wipe status %s", st)
	}

	// A client cannot forge the header: the proxy overwrites it.
	w.startSession()
	pemCert := "-----BEGIN CERTIFICATE-----\n" + base64Std(w.Cert.Raw) + "\n-----END CERTIFICATE-----\n"
	doc := `<?xml version="1.0" encoding="utf-8"?><SyncML xmlns="SYNCML:SYNCML1.2">` + w.hdr() + `<SyncBody>` + w.firstMessage() + `</SyncBody></SyncML>`
	st, _, b := e.do(e.client, "POST", w.MgmtURL, syncMLContentType, []byte(doc), map[string][]string{proxyCertHeader: {url.QueryEscape(pemCert)}})
	if st != 401 {
		t.Errorf("forged client-cert header: %d %s", st, b)
	}

	// A client that reaches the backend directly (bypassing the proxy) and
	// sends the victim's certificate header is rejected without the proxy
	// secret, or with a wrong one.
	direct := &http.Client{Timeout: 30 * time.Second}
	backendMgmt := e.backendURL + core.PathWindowsManagement
	for name, secret := range map[string][]string{"no secret": nil, "wrong secret": {"not-the-proxy-secret-0123"}, "empty secret": {""}} {
		w.startSession()
		doc := `<?xml version="1.0" encoding="utf-8"?><SyncML xmlns="SYNCML:SYNCML1.2">` + w.hdr() + `<SyncBody>` + w.firstMessage() + `</SyncBody></SyncML>`
		hdr := http.Header{proxyCertHeader: {url.QueryEscape(pemCert)}}
		if secret != nil {
			hdr[proxySecretHeader] = secret
		}
		if st, _, b := e.do(direct, "POST", backendMgmt, syncMLContentType, []byte(doc), hdr); st != 401 {
			t.Errorf("direct request with the victim's cert header, %s: %d %s", name, st, b)
		}
	}
	// Control: the same request with the real secret is what the proxy
	// sends, and is accepted (the secret is what makes the header trusted).
	w.startSession()
	doc = `<?xml version="1.0" encoding="utf-8"?><SyncML xmlns="SYNCML:SYNCML1.2">` + w.hdr() + `<SyncBody>` + w.firstMessage() + `</SyncBody></SyncML>`
	if st, _, b := e.do(direct, "POST", backendMgmt, syncMLContentType, []byte(doc),
		http.Header{proxyCertHeader: {url.QueryEscape(pemCert)}, proxySecretHeader: {proxySecret}}); st != 200 {
		t.Errorf("request with the proxy secret: %d %s", st, b)
	}
	// The device still works through the proxy.
	if ops := w.runSession(nil); len(ops) != 0 {
		t.Errorf("ops %+v", ops)
	}
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
