package e2e

import (
	"encoding/hex"
	"net/url"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// enrollMac runs the whole macOS enrollment (token -> profile -> SCEP ->
// Authenticate -> TokenUpdate -> push) and drains the initial commands.
func enrollMac(t *testing.T, e *env) (*macDevice, core.Device) {
	t.Helper()
	tok := e.createToken(core.PlatformMacOS, 1)
	if !strings.HasPrefix(tok.AppleEnrollURL, e.baseURL+core.PathAppleEnroll+"?token=") {
		t.Fatalf("apple_enroll_url %q", tok.AppleEnrollURL)
	}
	m := newMac(e)
	p := m.downloadProfile(tok.AppleEnrollURL)
	if p.SCEPURL != e.baseURL+core.PathSCEP || p.Challenge != tok.Secret {
		t.Fatalf("SCEP payload: url %q challenge ok=%v", p.SCEPURL, p.Challenge == tok.Secret)
	}
	if p.ServerURL != e.baseURL+core.PathAppleConnect || p.CheckInURL != e.baseURL+core.PathAppleCheckin {
		t.Fatalf("MDM payload URLs %q %q", p.ServerURL, p.CheckInURL)
	}
	if p.Topic != e.topic || !p.SignMessage || p.IdentityUUID == "" || p.IdentityUUID != p.SCEPUUID {
		t.Fatalf("MDM payload: topic %q sign %v identity %q scep %q", p.Topic, p.SignMessage, p.IdentityUUID, p.SCEPUUID)
	}
	if len(p.RootCerts) != 1 || !p.RootCerts[0].Equal(e.caCert) {
		t.Fatalf("root payload missing or wrong (%d)", len(p.RootCerts))
	}

	m.scepEnroll(p.Challenge)
	m.authenticate()
	n := e.apns.count()
	m.tokenUpdate()
	ps := e.apns.waitPush(t, n, m.PushMagic)
	if ps.PushMagic != m.PushMagic || ps.Token != hex.EncodeToString(m.Token) || ps.Topic != e.topic || ps.PushType != "mdm" {
		t.Fatalf("push %+v, want magic %s token %x topic %s", ps, m.PushMagic, m.Token, e.topic)
	}

	// Initial inventory commands.
	got := map[string]bool{}
	cmd := m.idle()
	for i := 0; cmd != nil; i++ {
		if i > 20 {
			t.Fatal("too many initial commands")
		}
		got[requestType(cmd)] = true
		cmd = m.ack(cmd)
	}
	for _, want := range []string{"DeviceInformation", "SecurityInfo", "InstalledApplicationList", "ProfileList"} {
		if !got[want] {
			t.Errorf("initial command %s not received (got %v)", want, got)
		}
	}
	if cmd := m.idle(); cmd != nil {
		t.Fatalf("Idle with empty queue returned %v", cmd)
	}
	d := e.findDevice(core.PlatformMacOS, m.UDID)
	return m, d
}

func TestMacOSFlow(t *testing.T) {
	e := newEnv(t)

	// Info reports push as configured with our topic.
	var info struct {
		APNsTopic      string `json:"apns_topic"`
		PushConfigured bool   `json:"push_configured"`
		ServerURL      string `json:"server_url"`
	}
	e.mustAPI(200, "GET", "/info", nil, &info)
	if !info.PushConfigured || info.APNsTopic != e.topic || info.ServerURL != e.baseURL {
		t.Errorf("info %+v", info)
	}

	m, d := enrollMac(t, e)

	// The push came over TLS with the push certificate.
	e.apns.mu.Lock()
	if len(e.apns.certSeen) == 0 || !e.apns.certSeen[0].Equal(e.pushKey) {
		t.Error("APNs push did not present the push certificate")
	}
	e.apns.mu.Unlock()

	// Device and parsed inventory via the API.
	if d.Status != core.DeviceStatusEnrolled || d.SerialNumber != m.Serial || d.Model != "Mac14,2" || d.OSVersion != "14.5" {
		t.Errorf("device after inventory: %s", dump(d))
	}
	if d.DeviceName != "Ada's MacBook Air" {
		t.Errorf("device name %q not updated from DeviceInformation", d.DeviceName)
	}
	if d.EnrolledAt == nil || d.LastSeenAt == nil || d.CertFingerprint == "" || d.EnrollmentTokenID == "" {
		t.Errorf("device timestamps/identity: %s", dump(d))
	}
	if d.Apple == nil || d.Apple.Topic != e.topic || d.Apple.UDID != m.UDID || d.Apple.TokenUpdatedAt == nil {
		t.Errorf("apple state %+v", d.Apple)
	}
	var di *core.InventorySnapshot
	var sec *core.InventorySnapshot
	var apps *core.InventorySnapshot
	inv := e.inventory(d.ID)
	for i := range inv {
		switch inv[i].Source {
		case core.CommandDeviceInformation:
			di = &inv[i]
		case core.CommandSecurityInfo:
			sec = &inv[i]
		case core.CommandInstalledApplicationList:
			apps = &inv[i]
		}
	}
	if di == nil || di.SerialNumber != m.Serial || di.WiFiMAC != "a4:83:e7:11:22:33" || di.StorageTotalBytes != 494380000000 ||
		di.Manufacturer != "Apple" || di.OSName != "macOS" || len(di.EthernetMACs) != 1 {
		t.Errorf("DeviceInformation snapshot: %s", dump(di))
	}
	if sec == nil || sec.FileVaultEnabled == nil || !*sec.FileVaultEnabled || sec.FirewallEnabled == nil || !*sec.FirewallEnabled {
		t.Errorf("SecurityInfo snapshot: %s", dump(sec))
	}
	if apps == nil || len(apps.InstalledApps) != 1 || apps.InstalledApps[0].Identifier != "com.apple.Safari" {
		t.Errorf("apps snapshot: %s", dump(apps))
	}

	// The single-use token is consumed: the profile can no longer be
	// downloaded with it.
	var tokens list[core.EnrollmentToken]
	e.mustAPI(200, "GET", "/enrollment-tokens", nil, &tokens)
	if len(tokens.Items) != 1 || tokens.Items[0].Uses != 1 {
		t.Errorf("token uses: %s", dump(tokens.Items))
	}
	if st, _, _ := e.do(e.client, "GET", appleURL(e.baseURL, core.PathAppleEnroll, url.Values{"token": {m.Profile.Challenge}}), "", nil, nil); st != 403 {
		t.Errorf("profile download with consumed token: %d, want 403", st)
	}

	t.Run("ForeignCARejected", func(t *testing.T) {
		foreign := testutil.NewCA(t)
		cert, key := foreign.IssueClientRSA(t, m.UDID)
		for _, u := range []string{m.Profile.CheckInURL, m.Profile.ServerURL} {
			st, body := m.putSigned(u, map[string]any{"MessageType": "Authenticate", "UDID": m.UDID, "Topic": e.topic, "Status": "Idle"}, cert, key)
			if st != 401 {
				t.Errorf("%s with foreign-CA signature: %d %s", u, st, body)
			}
		}
		// No signature at all (and no client cert).
		if st, _ := m.putSigned(m.Profile.ServerURL, map[string]any{"UDID": m.UDID, "Status": "Idle"}, nil, nil); st != 401 {
			t.Errorf("unsigned connect: %d", st)
		}
		// Valid identity, wrong UDID.
		if st, _ := m.put(m.Profile.ServerURL, map[string]any{"UDID": "SOMEONE-ELSE", "Status": "Idle"}); st != 401 {
			t.Errorf("connect with another UDID: %d", st)
		}
		// A signature over a different body.
		if st, _, _ := e.do(e.client, "PUT", m.Profile.ServerURL, "", []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>UDID</key><string>`+m.UDID+`</string><key>Status</key><string>Idle</string></dict></plist>`),
			map[string][]string{"Mdm-Signature": {signWith(t, m.Cert, m.Key, []byte("other"))}}); st != 401 {
			t.Errorf("connect with mismatched signature: %d", st)
		}
	})

	t.Run("Lock", func(t *testing.T) {
		n := e.apns.count()
		var cmd core.Command
		e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/lock", map[string]any{"pin": "123456", "message": "Lost Mac"}, &cmd)
		if cmd.Status != core.CommandQueued || cmd.Type != core.CommandDeviceLock {
			t.Fatalf("lock command %s", dump(cmd))
		}
		ps := e.apns.waitPush(t, n, m.PushMagic)
		if ps.PushMagic != m.PushMagic {
			t.Errorf("lock push magic %q", ps.PushMagic)
		}
		got := m.idle()
		if got == nil || requestType(got) != "DeviceLock" || got["CommandUUID"] != cmd.ID {
			t.Fatalf("expected DeviceLock %s, got %v", cmd.ID, got)
		}
		c := got["Command"].(map[string]any)
		if c["PIN"] != "123456" || c["Message"] != "Lost Mac" {
			t.Errorf("DeviceLock payload %v", c)
		}
		if st := e.command(cmd.ID).Status; st != core.CommandSent {
			t.Errorf("status after delivery %s", st)
		}
		if next := m.ack(got); next != nil {
			t.Fatalf("unexpected command after lock: %v", next)
		}
		if st := e.command(cmd.ID).Status; st != core.CommandAcknowledged {
			t.Errorf("lock status %s, want acknowledged", st)
		}
		// Invalid PIN is a 400.
		if st, b := e.api("POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "DeviceLock", "pin": "12ab"}, nil); st != 400 {
			t.Errorf("bad PIN: %d %s", st, b)
		}
	})

	t.Run("NotNow", func(t *testing.T) {
		var a, b core.Command
		e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "DeviceInformation"}, &a)
		e.mustAPI(201, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "ProfileList"}, &b)
		got := m.idle()
		if got == nil || got["CommandUUID"] != a.ID {
			t.Fatalf("first command %v, want %s", got, a.ID)
		}
		got = m.connect(map[string]any{"Status": "NotNow", "CommandUUID": a.ID})
		if got == nil || got["CommandUUID"] != b.ID {
			t.Fatalf("after NotNow got %v, want %s", got, b.ID)
		}
		if st := e.command(a.ID).Status; st != core.CommandNotNow {
			t.Errorf("NotNow'd command status %s", st)
		}
		if next := m.ack(got); next != nil {
			t.Fatalf("NotNow'd command re-offered in the same session: %v", next)
		}
		// Next Idle retries it.
		got = m.idle()
		if got == nil || got["CommandUUID"] != a.ID {
			t.Fatalf("NotNow'd command not retried after Idle: %v", got)
		}
		if next := m.ack(got); next != nil {
			t.Fatalf("unexpected %v", next)
		}
		if st := e.command(a.ID).Status; st != core.CommandAcknowledged {
			t.Errorf("retried command status %s", st)
		}
		if c := e.command(a.ID); c.Attempts != 2 {
			t.Errorf("attempts %d, want 2", c.Attempts)
		}
	})

	t.Run("Error", func(t *testing.T) {
		var c core.Command
		e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/restart", nil, &c)
		got := m.idle()
		if got == nil || requestType(got) != "RestartDevice" {
			t.Fatalf("got %v", got)
		}
		next := m.connect(map[string]any{"Status": "Error", "CommandUUID": c.ID, "ErrorChain": []any{
			map[string]any{"ErrorCode": int64(12021), "ErrorDomain": "MCMDMErrorDomain", "LocalizedDescription": "Not allowed", "USEnglishDescription": "Not allowed"},
		}})
		if next != nil {
			t.Fatalf("unexpected %v", next)
		}
		got2 := e.command(c.ID)
		if got2.Status != core.CommandError || !strings.Contains(got2.ErrorMessage, "Not allowed") {
			t.Errorf("error command %s", dump(got2))
		}
	})

	t.Run("CheckOut", func(t *testing.T) {
		st, b := m.put(m.Profile.CheckInURL, map[string]any{"MessageType": "CheckOut", "UDID": m.UDID, "Topic": e.topic})
		if st != 200 {
			t.Fatalf("CheckOut: %d %s", st, b)
		}
		if got := e.device(d.ID); got.Status != core.DeviceStatusUnenrolled {
			t.Errorf("status after CheckOut %s", got.Status)
		}
		if st, _ := m.put(m.Profile.ServerURL, map[string]any{"UDID": m.UDID, "Status": "Idle"}); st != 401 {
			t.Errorf("connect after CheckOut: %d, want 401", st)
		}
	})
}

func TestMacOSBadChallenge(t *testing.T) {
	e := newEnv(t)
	tok := e.createToken(core.PlatformMacOS, 1)
	m := newMac(e)
	m.downloadProfile(tok.AppleEnrollURL)
	if _, status, failInfo := m.scepRequest("wrong-challenge"); status != "2" || failInfo != "2" {
		t.Errorf("bad challenge: pkiStatus %q failInfo %q, want FAILURE/badRequest", status, failInfo)
	}
	// SCEP retries with the right challenge succeed (SCEP does not consume
	// the token) and Authenticate consumes it.
	m.scepEnroll(tok.Secret)
	m2 := newMac(e)
	m2.Profile = m.Profile
	m2.scepEnroll(tok.Secret)
	m.authenticate()
	// Second device with the same exhausted single-use token cannot bind.
	st, _ := m2.put(m.Profile.CheckInURL, map[string]any{"MessageType": "Authenticate", "UDID": m2.UDID, "Topic": e.topic})
	if st != 401 && st != 403 {
		t.Errorf("Authenticate with exhausted token: %d", st)
	}
}
