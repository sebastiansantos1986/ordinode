package omadm

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func winProfile(items ...core.ProfileItem) *core.Profile {
	return &core.Profile{ID: "p1", Platform: core.PlatformWindows, WindowsItems: items}
}

func TestBuildCommand(t *testing.T) {
	items := []core.ProfileItem{
		{LocURI: PolicyLocURI("DeviceLock", "MinDevicePasswordLength"), Format: "int", Type: "text/plain", Data: "8"},
		{LocURI: "./Device/Vendor/MSFT/Policy/Config/Experience/AllowCamera", Verb: core.VerbAdd, Format: "int", Data: "0"},
	}
	tests := []struct {
		name    string
		req     core.CommandRequest
		profile *core.Profile
		want    []core.WindowsOp
	}{
		{"unenroll", core.CommandRequest{Type: core.CommandUnenroll}, nil, []core.WindowsOp{
			{Verb: core.VerbExec, LocURI: "./Vendor/MSFT/DMClient/Unenroll", Format: "chr", Type: "text/plain", Data: "mdm"},
		}},
		{"erase", core.CommandRequest{Type: core.CommandEraseDevice}, nil, []core.WindowsOp{
			{Verb: core.VerbExec, LocURI: LocURIRemoteWipe, Format: "chr", Type: "text/plain"},
		}},
		{"restart", core.CommandRequest{Type: core.CommandRestartDevice}, nil, []core.WindowsOp{
			{Verb: core.VerbExec, LocURI: LocURIRebootNow, Format: "null"},
		}},
		{"install", core.CommandRequest{Type: core.CommandInstallProfile, ProfileID: "p1"}, winProfile(items...), []core.WindowsOp{
			{Verb: core.VerbReplace, LocURI: items[0].LocURI, Format: "int", Type: "text/plain", Data: "8"},
			{Verb: core.VerbAdd, LocURI: items[1].LocURI, Format: "int", Data: "0"},
		}},
		{"remove reverse", core.CommandRequest{Type: core.CommandRemoveProfile, ProfileID: "p1"}, winProfile(items...), []core.WindowsOp{
			{Verb: core.VerbDelete, LocURI: items[1].LocURI},
			{Verb: core.VerbDelete, LocURI: items[0].LocURI},
		}},
		{"raw", core.CommandRequest{Type: core.CommandWindowsRaw, WindowsOps: []core.WindowsOp{
			{Verb: "get", LocURI: PolicyResultLocURI("DeviceLock", "DevicePasswordEnabled")},
			ReplacePolicyOp("DeviceLock", "MaxInactivityTimeDeviceLock", "int", "5"),
			{Verb: core.VerbExec, LocURI: LocURIRemoteWipeProtected, Format: "chr", Type: "text/plain"},
		}}, nil, []core.WindowsOp{
			{Verb: core.VerbGet, LocURI: "./Device/Vendor/MSFT/Policy/Result/DeviceLock/DevicePasswordEnabled"},
			{Verb: core.VerbReplace, LocURI: "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MaxInactivityTimeDeviceLock", Format: "int", Type: "text/plain", Data: "5"},
			{Verb: core.VerbExec, LocURI: "./Device/Vendor/MSFT/RemoteWipe/doWipeProtected", Format: "chr", Type: "text/plain"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &core.Command{ID: "c", Platform: core.PlatformWindows, Type: tt.req.Type}
			if err := NewPlatform().BuildCommand(cmd, tt.req, tt.profile); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(cmd.WindowsOps, tt.want) {
				t.Fatalf("ops =\n%+v\nwant\n%+v", cmd.WindowsOps, tt.want)
			}
		})
	}
}

func TestBuildDeviceInformation(t *testing.T) {
	cmd := &core.Command{Type: core.CommandDeviceInformation}
	if err := NewPlatform().BuildCommand(cmd, core.CommandRequest{Type: core.CommandDeviceInformation}, nil); err != nil {
		t.Fatal(err)
	}
	if len(cmd.WindowsOps) != len(DeviceInformationLocURIs) {
		t.Fatalf("ops = %d", len(cmd.WindowsOps))
	}
	for i, op := range cmd.WindowsOps {
		if op.Verb != core.VerbGet || op.LocURI != DeviceInformationLocURIs[i] || op.Format != "" || op.Data != "" {
			t.Errorf("op %d = %+v", i, op)
		}
	}
}

func TestBuildCommandInvalid(t *testing.T) {
	tests := []struct {
		name    string
		req     core.CommandRequest
		profile *core.Profile
	}{
		{"apple only", core.CommandRequest{Type: core.CommandSecurityInfo}, nil},
		{"unknown", core.CommandRequest{Type: "Bogus"}, nil},
		{"install without profile", core.CommandRequest{Type: core.CommandInstallProfile}, nil},
		{"remove without profile", core.CommandRequest{Type: core.CommandRemoveProfile}, nil},
		{"install mac profile", core.CommandRequest{Type: core.CommandInstallProfile}, &core.Profile{Platform: core.PlatformMacOS, WindowsItems: []core.ProfileItem{{LocURI: "./a", Format: "int", Data: "1"}}}},
		{"install empty profile", core.CommandRequest{Type: core.CommandInstallProfile}, winProfile()},
		{"install bad verb", core.CommandRequest{Type: core.CommandInstallProfile}, winProfile(core.ProfileItem{LocURI: "./a", Verb: "Exec", Format: "int"})},
		{"raw empty", core.CommandRequest{Type: core.CommandWindowsRaw}, nil},
		{"raw bad verb", core.CommandRequest{Type: core.CommandWindowsRaw, WindowsOps: []core.WindowsOp{{Verb: "Sync", LocURI: "./a"}}}, nil},
		{"raw bad uri", core.CommandRequest{Type: core.CommandWindowsRaw, WindowsOps: []core.WindowsOp{{Verb: "Get", LocURI: "Vendor/MSFT"}}}, nil},
		{"raw empty uri", core.CommandRequest{Type: core.CommandWindowsRaw, WindowsOps: []core.WindowsOp{{Verb: "Get", LocURI: "./"}}}, nil},
		{"raw bad format", core.CommandRequest{Type: core.CommandWindowsRaw, WindowsOps: []core.WindowsOp{{Verb: "Replace", LocURI: "./a", Format: "weird"}}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &core.Command{Type: tt.req.Type}
			err := NewPlatform().BuildCommand(cmd, tt.req, tt.profile)
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestDeviceLockUnsupportedAndUnenrollProviderID(t *testing.T) {
	cmd := &core.Command{Type: core.CommandDeviceLock}
	err := NewPlatform().BuildCommand(cmd, core.CommandRequest{Type: core.CommandDeviceLock, PIN: "123456"}, nil)
	if !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "device lock is not supported on Windows") || cmd.WindowsOps != nil {
		t.Fatalf("lock: %v %+v", err, cmd.WindowsOps)
	}
	for _, typ := range NewPlatform().SupportedCommands() {
		if typ == core.CommandDeviceLock {
			t.Error("DeviceLock advertised as supported")
		}
	}
	p := NewPlatformWithProviderID(" Contoso-MDM ")
	cmd = &core.Command{Type: core.CommandUnenroll}
	if err := p.BuildCommand(cmd, core.CommandRequest{Type: core.CommandUnenroll}, nil); err != nil {
		t.Fatal(err)
	}
	if len(cmd.WindowsOps) != 1 || cmd.WindowsOps[0].Data != "Contoso-MDM" || cmd.WindowsOps[0].Verb != core.VerbExec {
		t.Errorf("unenroll ops %+v", cmd.WindowsOps)
	}
}

func TestSupportedCommandsAllBuild(t *testing.T) {
	p := NewPlatform()
	if p.Platform() != core.PlatformWindows {
		t.Fatal("platform")
	}
	prof := winProfile(core.ProfileItem{LocURI: "./a", Format: "int", Data: "1"})
	for _, typ := range p.SupportedCommands() {
		req := core.CommandRequest{Type: typ}
		var pr *core.Profile
		switch typ {
		case core.CommandInstallProfile, core.CommandRemoveProfile:
			pr = prof
		case core.CommandWindowsRaw:
			req.WindowsOps = []core.WindowsOp{{Verb: core.VerbGet, LocURI: "./DevInfo/Man"}}
		case core.CommandInstallAgent:
			req.AgentInstall = testAgentInstall()
		}
		cmd := &core.Command{Type: typ}
		if err := p.BuildCommand(cmd, req, pr); err != nil || len(cmd.WindowsOps) == 0 {
			t.Errorf("%s: err=%v ops=%d", typ, err, len(cmd.WindowsOps))
		}
	}
}

func TestValidateProfile(t *testing.T) {
	tests := []struct {
		name  string
		items []core.ProfileItem
		ok    bool
	}{
		{"ok int", []core.ProfileItem{{LocURI: "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength", Format: "int", Data: " 6 "}}, true},
		{"ok all formats", []core.ProfileItem{
			{LocURI: "./a", Format: "chr", Data: "x"},
			{LocURI: "./b", Format: "BOOL", Data: "True"},
			{LocURI: "./c", Format: "b64", Data: "aGVs bG8="},
			{LocURI: "./d", Format: "xml", Data: "<a/>"},
			{LocURI: "./e", Verb: "add", Format: "int", Data: "1"},
		}, true},
		{"empty", nil, false},
		{"bad uri", []core.ProfileItem{{LocURI: "Vendor/x", Format: "int", Data: "1"}}, false},
		{"uri space", []core.ProfileItem{{LocURI: "./a b", Format: "int", Data: "1"}}, false},
		{"dup", []core.ProfileItem{{LocURI: "./a", Format: "int", Data: "1"}, {LocURI: "./a", Format: "int", Data: "2"}}, false},
		{"bad format", []core.ProfileItem{{LocURI: "./a", Format: "node"}}, false},
		{"missing format", []core.ProfileItem{{LocURI: "./a", Data: "1"}}, false},
		{"bad int", []core.ProfileItem{{LocURI: "./a", Format: "int", Data: "x"}}, false},
		{"bad bool", []core.ProfileItem{{LocURI: "./a", Format: "bool", Data: "1"}}, false},
		{"bad b64", []core.ProfileItem{{LocURI: "./a", Format: "b64", Data: "!!"}}, false},
		{"bad verb", []core.ProfileItem{{LocURI: "./a", Verb: "Delete", Format: "int", Data: "1"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := winProfile(tt.items...)
			err := NewPlatform().ValidateProfile(p)
			if tt.ok != (err == nil) {
				t.Fatalf("err = %v, ok want %v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err %v does not wrap ErrInvalid", err)
			}
			if err == nil {
				for _, it := range p.WindowsItems {
					if it.Verb != core.VerbReplace && it.Verb != core.VerbAdd {
						t.Errorf("verb not normalized: %+v", it)
					}
					if it.Format != strings.ToLower(it.Format) {
						t.Errorf("format not normalized: %+v", it)
					}
				}
			}
		})
	}
	if err := NewPlatform().ValidateProfile(&core.Profile{Platform: core.PlatformMacOS, WindowsItems: []core.ProfileItem{{LocURI: "./a", Format: "int", Data: "1"}}}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("mac profile: %v", err)
	}
	if err := NewPlatform().ValidateProfile(nil); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("nil profile: %v", err)
	}
}

func deviceInfoCommand(t *testing.T, data map[string]string, status map[string]int) *core.Command {
	t.Helper()
	cmd := &core.Command{ID: "c1", Type: core.CommandDeviceInformation}
	if err := NewPlatform().BuildCommand(cmd, core.CommandRequest{Type: cmd.Type}, nil); err != nil {
		t.Fatal(err)
	}
	for _, op := range cmd.WindowsOps {
		r := core.WindowsOpResult{LocURI: op.LocURI, Status: 404}
		if v, ok := data[op.LocURI]; ok {
			r.Status, r.Data, r.Format = 200, v, "chr"
		}
		if s, ok := status[op.LocURI]; ok {
			r.Status = s
		}
		cmd.WindowsResults = append(cmd.WindowsResults, r)
	}
	return cmd
}

func TestParseResultDeviceInformation(t *testing.T) {
	data := map[string]string{
		"./DevInfo/DevId":          "6F2B",
		"./DevInfo/Man":            "Microsoft Corporation",
		"./DevInfo/Mod":            "Surface Laptop 5",
		"./DevDetail/SwV":          "10.0.22631.4460",
		"./DevDetail/HwV":          "1.0",
		"./DevDetail/FwV":          "UEFI 21.0",
		LocURIDNSComputerName:      "DESKTOP-ABC",
		LocURIExtDeviceName:        "ignored",
		LocURIOSPlatform:           "Windows 11 Pro",
		LocURITotalStorage:         "475000",
		LocURITotalRAM:             "16384",
		LocURISMBIOSSerialNumber:   "0F33XYZ",
		LocURIWLANMACAddress:       "AA:BB:CC:DD:EE:FF",
		LocURIFirewallStatus:       "0",
		LocURIEncryptionCompliance: "1",
		LocURIProcessorArch:        "9",
	}
	cmd := deviceInfoCommand(t, data, map[string]int{"./DevInfo/DmV": 500})
	s, err := NewPlatform().ParseResult(cmd)
	if err != nil || s == nil {
		t.Fatalf("snapshot %v err %v", s, err)
	}
	want := core.InventorySnapshot{
		DeviceName: "DESKTOP-ABC", SerialNumber: "0F33XYZ", Manufacturer: "Microsoft Corporation",
		Model: "Surface Laptop 5", OSName: "Windows 11 Pro", OSVersion: "10.0.22631.4460",
		HardwareVersion: "1.0", FirmwareVersion: "UEFI 21.0",
		StorageTotalBytes: 475000 << 20, MemoryBytes: 16384 << 20, WiFiMAC: "AA:BB:CC:DD:EE:FF",
	}
	got := *s
	got.Extra, got.FirewallEnabled, got.DiskEncryptionEnabled = nil, nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("snapshot =\n%+v\nwant\n%+v", got, want)
	}
	if s.FirewallEnabled == nil || !*s.FirewallEnabled || s.DiskEncryptionEnabled == nil || !*s.DiskEncryptionEnabled {
		t.Errorf("security flags: fw=%v bl=%v", s.FirewallEnabled, s.DiskEncryptionEnabled)
	}
	if !reflect.DeepEqual(s.Extra, data) {
		t.Errorf("extra = %v (404/500 must be excluded)", s.Extra)
	}
}

func TestParseResultFallbacksAndFlags(t *testing.T) {
	cmd := deviceInfoCommand(t, map[string]string{
		LocURIExtDeviceName: "LAPTOP-1", LocURIFirewallStatus: "1", LocURIEncryptionCompliance: "0",
		LocURITotalRAM: "8192.5", LocURITotalStorage: "junk",
	}, nil)
	s, _ := NewPlatform().ParseResult(cmd)
	if s.DeviceName != "LAPTOP-1" {
		t.Errorf("device name fallback = %q", s.DeviceName)
	}
	if s.FirewallEnabled == nil || *s.FirewallEnabled || s.DiskEncryptionEnabled == nil || *s.DiskEncryptionEnabled {
		t.Error("expected false flags")
	}
	if s.MemoryBytes != int64(8192.5*(1<<20)) || s.StorageTotalBytes != 0 {
		t.Errorf("mem %d storage %d", s.MemoryBytes, s.StorageTotalBytes)
	}
	cmd = deviceInfoCommand(t, map[string]string{LocURIFirewallStatus: "4"}, nil)
	s, _ = NewPlatform().ParseResult(cmd)
	if s.FirewallEnabled != nil || s.DiskEncryptionEnabled != nil {
		t.Error("not applicable must stay nil")
	}
}

func TestParseResultOtherTypes(t *testing.T) {
	raw := &core.Command{Type: core.CommandWindowsRaw,
		WindowsOps: []core.WindowsOp{
			{Verb: core.VerbGet, LocURI: "./a"}, {Verb: core.VerbReplace, LocURI: "./b"}, {Verb: core.VerbGet, LocURI: "./c"},
		},
		WindowsResults: []core.WindowsOpResult{
			{LocURI: "./a", Status: 200, Data: "1"}, {LocURI: "./b", Status: 200}, {LocURI: "./c", Status: 404},
		}}
	s, err := NewPlatform().ParseResult(raw)
	if err != nil || s == nil || !reflect.DeepEqual(s.Extra, map[string]string{"./a": "1"}) {
		t.Fatalf("raw: %+v %v", s, err)
	}
	raw.WindowsResults[0].Status = 404
	if s, err := NewPlatform().ParseResult(raw); s != nil || err != nil {
		t.Errorf("raw without successful Get: %+v %v", s, err)
	}
	for _, typ := range []core.CommandType{core.CommandDeviceLock, core.CommandInstallProfile, core.CommandEraseDevice} {
		if s, err := NewPlatform().ParseResult(&core.Command{Type: typ, WindowsResults: []core.WindowsOpResult{{Status: 200}}}); s != nil || err != nil {
			t.Errorf("%s: %+v %v", typ, s, err)
		}
	}
}

func testAgentInstall() *core.AgentInstallRequest {
	return &core.AgentInstallRequest{
		Package: core.AgentPackage{Platform: core.PlatformWindows, Version: "2.0.0.0", URL: "https://dl.example.com/a.msi",
			SHA256: strings.Repeat("ab", 32), SizeBytes: 10, ProductCode: "{AF9257BA-6BBD-4624-AA9B-0182D50292C3}"},
		ServerURL: "https://mdm.example.com", EnrollmentSecret: "ticket:0123456789abcdefABCDEF",
	}
}

// TestBuildAgentInstall covers the routing of the agent-install command
// types to internal/agentinstall (M4 file-level grant).
func TestBuildAgentInstall(t *testing.T) {
	p := NewPlatform()
	cmd := &core.Command{Type: core.CommandInstallAgent}
	if err := p.BuildCommand(cmd, core.CommandRequest{Type: core.CommandInstallAgent, AgentInstall: testAgentInstall()}, nil); err != nil {
		t.Fatal(err)
	}
	if len(cmd.WindowsOps) != 2 || cmd.WindowsOps[0].Verb != core.VerbAdd || cmd.WindowsOps[1].Verb != core.VerbExec ||
		!strings.HasSuffix(cmd.WindowsOps[1].LocURI, "/DownloadInstall") || cmd.WindowsOps[1].Format != "xml" {
		t.Fatalf("ops = %+v", cmd.WindowsOps)
	}
	for name, req := range map[string]core.CommandRequest{
		"no agent_install":  {Type: core.CommandInstallAgent},
		"config on windows": {Type: core.CommandInstallAgentConfig, AgentInstall: testAgentInstall()},
	} {
		cmd := &core.Command{Type: req.Type}
		if err := p.BuildCommand(cmd, req, nil); !errors.Is(err, core.ErrInvalid) || cmd.WindowsOps != nil {
			t.Errorf("%s: err=%v ops=%v", name, err, cmd.WindowsOps)
		}
	}
	for _, typ := range p.SupportedCommands() {
		if typ == core.CommandInstallAgentConfig {
			t.Error("InstallAgentConfig advertised on Windows")
		}
	}
}
