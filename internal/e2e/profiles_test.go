package e2e

import (
	"bytes"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
)

func TestProfiles(t *testing.T) {
	e := newEnv(t)
	m, md := enrollMac(t, e)
	w, wd := enrollWindows(t, e)

	t.Run("macOS", func(t *testing.T) {
		mobileconfig, err := plist.Marshal(map[string]any{
			"PayloadType":        "Configuration",
			"PayloadVersion":     1,
			"PayloadIdentifier":  "com.example.e2e.dock",
			"PayloadUUID":        core.NewID(),
			"PayloadDisplayName": "Dock settings",
			"PayloadContent": []any{map[string]any{
				"PayloadType":       "com.apple.dock",
				"PayloadVersion":    1,
				"PayloadIdentifier": "com.example.e2e.dock.payload",
				"PayloadUUID":       core.NewID(),
				"autohide":          true,
			}},
		})
		must(t, err)
		var p core.Profile
		e.mustAPI(201, "POST", "/profiles", core.ProfileInput{Name: "Dock", Platform: core.PlatformMacOS, MobileConfig: mobileconfig}, &p)
		if p.Identifier != "com.example.e2e.dock" || p.Version != 1 {
			t.Fatalf("profile %s", dump(p))
		}
		n := e.apns.count()
		var a core.Assignment
		e.mustAPI(201, "PUT", "/profiles/"+p.ID+"/assignments/"+md.ID, nil, &a)
		if a.Status != core.AssignmentPending || a.LastCommandID == "" {
			t.Fatalf("assignment %s", dump(a))
		}
		e.apns.waitPush(t, n, m.PushMagic)
		cmd := m.idle()
		if requestType(cmd) != "InstallProfile" || cmd["CommandUUID"] != a.LastCommandID {
			t.Fatalf("expected InstallProfile %s, got %v", a.LastCommandID, cmd)
		}
		payload, _ := cmd["Command"].(map[string]any)["Payload"].([]byte)
		if !bytes.Equal(payload, mobileconfig) {
			t.Errorf("InstallProfile Payload differs from the uploaded profile (%d vs %d bytes)", len(payload), len(mobileconfig))
		}
		if next := m.ack(cmd); next != nil {
			t.Fatalf("unexpected %v", next)
		}
		as := e.assignments(md.ID)
		if len(as) != 1 || as[0].Status != core.AssignmentInstalled || as[0].InstalledVersion != 1 {
			t.Errorf("assignment after ack %s", dump(as))
		}
		if st := e.command(a.LastCommandID).Status; st != core.CommandAcknowledged {
			t.Errorf("InstallProfile status %s", st)
		}

		// Update -> version 2 re-sent; then unassign -> RemoveProfile.
		e.mustAPI(200, "PUT", "/profiles/"+p.ID, core.ProfileInput{Name: "Dock v2", MobileConfig: mobileconfig}, &p)
		if p.Version != 2 {
			t.Errorf("version after update %d", p.Version)
		}
		cmd = m.idle()
		if requestType(cmd) != "InstallProfile" {
			t.Fatalf("update not re-sent: %v", cmd)
		}
		m.ack(cmd)
		if as := e.assignments(md.ID); as[0].InstalledVersion != 2 {
			t.Errorf("installed version %d", as[0].InstalledVersion)
		}
		e.mustAPI(204, "DELETE", "/profiles/"+p.ID+"/assignments/"+md.ID, nil, nil)
		cmd = m.idle()
		c, _ := cmd["Command"].(map[string]any)
		if requestType(cmd) != "RemoveProfile" || c["Identifier"] != "com.example.e2e.dock" {
			t.Fatalf("expected RemoveProfile, got %v", cmd)
		}
		m.ack(cmd)

		// A raw .mobileconfig upload works too.
		st, _, b := e.do(e.client, "POST", e.baseURL+"/api/v1/profiles?name=Raw", "application/x-apple-aspen-config", mobileconfig,
			map[string][]string{"Authorization": {"Bearer " + adminToken}})
		if st != 201 {
			t.Errorf("raw mobileconfig upload: %d %s", st, b)
		}
	})

	t.Run("Windows", func(t *testing.T) {
		const uri = "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength"
		var p core.Profile
		e.mustAPI(201, "POST", "/profiles", core.ProfileInput{Name: "Password", Platform: core.PlatformWindows,
			WindowsItems: []core.ProfileItem{{LocURI: uri, Format: "int", Data: "8"}}}, &p)
		var a core.Assignment
		e.mustAPI(201, "PUT", "/profiles/"+p.ID+"/assignments/"+wd.ID, nil, &a)
		ops := w.runSession(nil)
		if len(ops) != 1 || ops[0].Verb != "Replace" || ops[0].LocURI != uri || ops[0].Data != "8" || ops[0].Format != "int" {
			t.Fatalf("profile ops %+v", ops)
		}
		as := e.assignments(wd.ID)
		if len(as) != 1 || as[0].Status != core.AssignmentInstalled || as[0].InstalledVersion != 1 {
			t.Errorf("assignment %s", dump(as))
		}

		// A failing install marks the assignment failed.
		e.mustAPI(200, "PUT", "/profiles/"+p.ID, core.ProfileInput{Name: "Password", WindowsItems: []core.ProfileItem{{LocURI: uri, Format: "int", Data: "12"}}}, nil)
		w.runSession(func(opSeen) int { return 405 })
		if as := e.assignments(wd.ID); as[0].Status != core.AssignmentFailed {
			t.Errorf("assignment after failed install %s", dump(as))
		}

		// Unassign -> Delete.
		e.mustAPI(204, "DELETE", "/profiles/"+p.ID+"/assignments/"+wd.ID, nil, nil)
		ops = w.runSession(nil)
		if len(ops) != 1 || ops[0].Verb != "Delete" || ops[0].LocURI != uri {
			t.Fatalf("unassign ops %+v", ops)
		}

		// Assigning a Windows profile to a Mac is rejected.
		if st, b := e.api("PUT", "/profiles/"+p.ID+"/assignments/"+md.ID, nil, nil); st/100 == 2 {
			t.Errorf("cross-platform assignment accepted: %d %s", st, b)
		}
	})
}

// TestProfileDeleteFanOut: deleting an installed profile removes it from
// every assigned device.
func TestProfileDeleteFanOut(t *testing.T) {
	e := newEnv(t)
	m, md := enrollMac(t, e)
	w, wd := enrollWindows(t, e)
	mc, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1,
		"PayloadIdentifier": "com.example.del", "PayloadUUID": core.NewID(), "PayloadContent": []any{}})
	must(t, err)
	var pm, pw core.Profile
	e.mustAPI(201, "POST", "/profiles", core.ProfileInput{Name: "Del", Platform: core.PlatformMacOS, MobileConfig: mc}, &pm)
	const uri = "./Device/Vendor/MSFT/Policy/Config/Experience/AllowCortana"
	e.mustAPI(201, "POST", "/profiles", core.ProfileInput{Name: "Del", Platform: core.PlatformWindows,
		WindowsItems: []core.ProfileItem{{LocURI: uri, Format: "int", Data: "0"}}}, &pw)
	e.mustAPI(201, "PUT", "/profiles/"+pm.ID+"/assignments/"+md.ID, nil, nil)
	e.mustAPI(201, "PUT", "/profiles/"+pw.ID+"/assignments/"+wd.ID, nil, nil)
	m.ack(m.idle())
	w.runSession(nil)

	e.mustAPI(204, "DELETE", "/profiles/"+pm.ID, nil, nil)
	e.mustAPI(204, "DELETE", "/profiles/"+pw.ID, nil, nil)
	cmd := m.idle()
	if requestType(cmd) != "RemoveProfile" || cmd["Command"].(map[string]any)["Identifier"] != "com.example.del" {
		t.Fatalf("expected RemoveProfile, got %v", cmd)
	}
	if m.ack(cmd) != nil {
		t.Fatal("unexpected command")
	}
	ops := w.runSession(nil)
	if len(ops) != 1 || ops[0].Verb != "Delete" || ops[0].LocURI != uri {
		t.Fatalf("ops %+v", ops)
	}
	if as := e.assignments(md.ID); len(as) != 0 {
		t.Errorf("assignments left %s", dump(as))
	}
}
