package e2e

import (
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// enrollWindows enrolls a simulated PC and runs the first OMA-DM session.
func enrollWindows(t *testing.T, e *env) (*winDevice, core.Device) {
	t.Helper()
	tok := e.createToken(core.PlatformWindows, 1)
	if !strings.HasPrefix(tok.WindowsEnrollURL, "ms-device-enrollment:?") {
		t.Errorf("windows_enroll_url %q", tok.WindowsEnrollURL)
	}
	w := newWin(e)
	w.enroll(tok.Secret)

	d := e.findDevice(core.PlatformWindows, w.DeviceID)
	if d.Status != core.DeviceStatusEnrolled || d.Windows == nil || d.Windows.HWDevID != w.HWDevID {
		t.Fatalf("device after WSTEP: %s", dump(d))
	}

	// First session: DeviceInformation Gets.
	ops := w.runSession(nil)
	gets := map[string]bool{}
	for _, op := range ops {
		if op.Verb == "Get" {
			gets[op.LocURI] = true
		}
	}
	for _, want := range []string{"./DevInfo/Man", "./DevInfo/Mod", "./DevDetail/SwV", "./DevDetail/Ext/Microsoft/DNSComputerName"} {
		if !gets[want] {
			t.Errorf("first session did not Get %s (got %v)", want, gets)
		}
	}
	return w, e.device(d.ID)
}

func TestWindowsFlow(t *testing.T) {
	e := newEnv(t)
	w, d := enrollWindows(t, e)

	// Inventory via API.
	if d.Model != "Surface Laptop 5" || d.OSVersion != "10.0.22631.3880" || d.DeviceName != "DESKTOP-E2E01" || d.SerialNumber != "0F12345678" {
		t.Errorf("device after inventory: %s", dump(d))
	}
	if d.EnrolledAt == nil || d.LastSeenAt == nil || d.CertFingerprint == "" || d.Windows.EnrollmentType != "Device" ||
		d.Windows.DeviceType != "CIMClient_Windows" || d.Windows.EnrolledUser != "enroll@127.0.0.1" {
		t.Errorf("device identity/context: %s", dump(d))
	}
	var enr list[core.Enrollment]
	e.mustAPI(200, "GET", "/devices/"+d.ID+"/enrollments", nil, &enr)
	if len(enr.Items) != 1 || enr.Items[0].CertFingerprint != d.CertFingerprint {
		t.Errorf("enrollments %s", dump(enr.Items))
	}
	// Newest first: the DeviceInformation result is newer than the
	// DevInfo-only snapshot (Extra only) of the first session's Replace.
	var snap *core.InventorySnapshot
	inv := e.inventory(d.ID)
	for i := range inv {
		if inv[i].Source == core.CommandDeviceInformation {
			snap = &inv[i]
			break
		}
	}
	if snap == nil || snap.Manufacturer != "Microsoft Corporation" || snap.OSName != "Windows 11 Pro" ||
		snap.StorageTotalBytes != 476940<<20 || snap.MemoryBytes != 16384<<20 || snap.WiFiMAC == "" {
		t.Errorf("inventory snapshot: %s", dump(snap))
	}
	for _, c := range e.commands(d.ID) {
		if c.Type == core.CommandDeviceInformation && c.Status != core.CommandAcknowledged {
			t.Errorf("DeviceInformation status %s", c.Status)
		}
	}

	// An empty session: only Status + Final.
	if ops := w.runSession(nil); len(ops) != 0 {
		t.Errorf("idle session received %v", ops)
	}

	t.Run("Wipe", func(t *testing.T) {
		var c core.Command
		e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/wipe", nil, &c)
		ops := w.runSession(nil)
		if len(ops) != 1 || ops[0].Verb != "Exec" || ops[0].LocURI != "./Device/Vendor/MSFT/RemoteWipe/doWipe" {
			t.Fatalf("wipe ops %+v", ops)
		}
		if st := e.command(c.ID).Status; st != core.CommandAcknowledged {
			t.Errorf("wipe status %s", st)
		}
	})

	t.Run("Lock", func(t *testing.T) {
		// Remote lock is not supported on Windows: rejected, nothing queued.
		e.mustAPI(400, "POST", "/devices/"+d.ID+"/commands", map[string]any{"type": "DeviceLock"}, nil)
		e.mustAPI(400, "POST", "/devices/"+d.ID+"/actions/lock", map[string]any{"pin": "123456"}, nil)
		if ops := w.runSession(nil); len(ops) != 0 {
			t.Fatalf("ops after a rejected lock %+v", ops)
		}
	})

	t.Run("FailedOp", func(t *testing.T) {
		var c core.Command
		e.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/restart", nil, &c)
		w.runSession(func(opSeen) int { return 500 })
		got := e.command(c.ID)
		if got.Status != core.CommandError || !strings.Contains(got.ErrorMessage, "500") {
			t.Errorf("failed restart: %s", dump(got))
		}
	})

	t.Run("NoClientCert", func(t *testing.T) {
		w.startSession()
		st, _, b := w.post(e.client, w.firstMessage())
		if st != 401 {
			t.Errorf("OMA-DM without client cert: %d %s", st, b)
		}
	})

	t.Run("WrongDeviceID", func(t *testing.T) {
		other := *w
		other.DeviceID = "00000000000000000000000000000000"
		other.startSession()
		st, _, b := other.post(nil, other.firstMessage())
		if st != 401 {
			t.Errorf("OMA-DM with another DeviceID: %d %s", st, b)
		}
	})

	t.Run("ForeignCert", func(t *testing.T) {
		// A cert from a different CA with the same CN.
		foreign := newEnv(t)
		w2 := newWin(foreign)
		w2.DeviceID = w.DeviceID
		w2.enroll(foreign.createToken(core.PlatformWindows, 1).Secret)
		w3 := *w
		w3.Cert, w3.Key = w2.Cert, w2.Key
		w3.startSession()
		if st, _, b := w3.post(nil, w3.firstMessage()); st != 401 {
			t.Errorf("OMA-DM with a foreign-CA cert: %d %s", st, b)
		}
	})
}

func TestWindowsTokenErrors(t *testing.T) {
	e := newEnv(t)
	tok := e.createToken(core.PlatformWindows, 1)
	w := newWin(e)
	policyURL, enrollURL := w.discover()

	isAuthFault := func(st int, body []byte) bool {
		return st == 500 && strings.Contains(xmlText(t, body, "Value")+" "+strings.Join(xmlTexts(t, body, "Value"), " "), "Authentication") &&
			len(xmlTexts(t, body, "Fault")) == 1
	}
	if st, b := w.getPolicies(policyURL, "not-the-secret"); !isAuthFault(st, b) {
		t.Errorf("GetPolicies wrong token: %d %s", st, b)
	}
	if st, b := w.requestSecurityToken(enrollURL, "not-the-secret"); !isAuthFault(st, b) {
		t.Errorf("RST wrong token: %d %s", st, b)
	}
	// A macOS token is not valid for Windows.
	mac := e.createToken(core.PlatformMacOS, 0)
	if st, b := w.getPolicies(policyURL, mac.Secret); !isAuthFault(st, b) {
		t.Errorf("GetPolicies with a macOS token: %d %s", st, b)
	}

	w.enroll(tok.Secret)
	// One-time token is consumed.
	w2 := newWin(e)
	if st, b := w2.requestSecurityToken(enrollURL, tok.Secret); !isAuthFault(st, b) {
		t.Errorf("reused one-time token: %d %s", st, b)
	}
	if st, b := w2.getPolicies(policyURL, tok.Secret); !isAuthFault(st, b) {
		t.Errorf("GetPolicies with consumed token: %d %s", st, b)
	}
	var tt core.EnrollmentToken
	e.mustAPI(200, "GET", "/enrollment-tokens/"+tok.Token.ID, nil, &tt)
	if tt.Uses != 1 {
		t.Errorf("token uses %d", tt.Uses)
	}
}
