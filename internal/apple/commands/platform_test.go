package commands

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func decodeCommand(t *testing.T, payload []byte) (string, map[string]any) {
	t.Helper()
	var top map[string]any
	err := plist.Unmarshal(payload, &top)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
	uuid, _ := top["CommandUUID"].(string)
	cmd, _ := top["Command"].(map[string]any)
	return uuid, cmd
}

func TestPlatformBasics(t *testing.T) {
	p := NewPlatform()
	if p.Platform() != core.PlatformMacOS {
		t.Fatal(p.Platform())
	}
	if len(p.SupportedCommands()) != 12 {
		t.Fatalf("supported = %v", p.SupportedCommands())
	}
	for _, ct := range p.SupportedCommands() {
		if ct == core.CommandWindowsRaw {
			t.Fatal("WindowsRaw must not be supported")
		}
	}
}

func TestPlatformBuildCommand(t *testing.T) {
	mc := readFixture(t, "profile.mobileconfig")
	stored := &core.Profile{ID: "p1", Platform: core.PlatformMacOS, Identifier: "com.example.wifi", MobileConfig: mc}
	tests := []struct {
		name    string
		req     core.CommandRequest
		profile *core.Profile
		want    map[string]any
	}{
		{"DeviceInformation", core.CommandRequest{Type: core.CommandDeviceInformation},
			nil, map[string]any{"RequestType": "DeviceInformation", "Queries": toAny(DefaultDeviceInformationQueries)}},
		{"DeviceInformation queries", core.CommandRequest{Type: core.CommandDeviceInformation, Queries: []string{"UDID"}},
			nil, map[string]any{"RequestType": "DeviceInformation", "Queries": []any{"UDID"}}},
		{"SecurityInfo", core.CommandRequest{Type: core.CommandSecurityInfo}, nil, map[string]any{"RequestType": "SecurityInfo"}},
		{"InstalledApplicationList", core.CommandRequest{Type: core.CommandInstalledApplicationList, ManagedOnly: true},
			nil, map[string]any{"RequestType": "InstalledApplicationList", "ManagedAppsOnly": true}},
		{"ProfileList", core.CommandRequest{Type: core.CommandProfileList}, nil, map[string]any{"RequestType": "ProfileList"}},
		{"InstallProfile", core.CommandRequest{Type: core.CommandInstallProfile, ProfileID: "p1"},
			stored, map[string]any{"RequestType": "InstallProfile", "Payload": mc}},
		{"RemoveProfile stored", core.CommandRequest{Type: core.CommandRemoveProfile, ProfileID: "p1"},
			stored, map[string]any{"RequestType": "RemoveProfile", "Identifier": "com.example.wifi"}},
		{"RemoveProfile by identifier", core.CommandRequest{Type: core.CommandRemoveProfile, ProfileIdentifier: "com.other"},
			nil, map[string]any{"RequestType": "RemoveProfile", "Identifier": "com.other"}},
		{"DeviceLock", core.CommandRequest{Type: core.CommandDeviceLock, PIN: "123456", Message: "Lost", PhoneNumber: "555"},
			nil, map[string]any{"RequestType": "DeviceLock", "PIN": "123456", "Message": "Lost", "PhoneNumber": "555"}},
		{"EraseDevice", core.CommandRequest{Type: core.CommandEraseDevice, PIN: "000111"},
			nil, map[string]any{"RequestType": "EraseDevice", "PIN": "000111"}},
		{"RestartDevice", core.CommandRequest{Type: core.CommandRestartDevice}, nil, map[string]any{"RequestType": "RestartDevice"}},
		{"Unenroll", core.CommandRequest{Type: core.CommandUnenroll, ProfileIdentifier: "com.ordinode.enroll"},
			nil, map[string]any{"RequestType": "RemoveProfile", "Identifier": "com.ordinode.enroll"}},
		{"Unenroll ignores profile", core.CommandRequest{Type: core.CommandUnenroll, ProfileIdentifier: "com.ordinode.enroll"},
			stored, map[string]any{"RequestType": "RemoveProfile", "Identifier": "com.ordinode.enroll"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &core.Command{ID: testUUID, DeviceID: "d1", Platform: core.PlatformMacOS, Type: tc.req.Type}
			err := NewPlatform().BuildCommand(cmd, tc.req, tc.profile)
			testutil.SkipIfNotImplemented(t, err)
			if err != nil {
				t.Fatal(err)
			}
			uuid, got := decodeCommand(t, cmd.ApplePayload)
			if uuid != testUUID {
				t.Fatalf("CommandUUID = %q", uuid)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Command = %#v\nwant %#v", got, tc.want)
			}
		})
	}
}

func TestPlatformBuildCommandErrors(t *testing.T) {
	winProfile := &core.Profile{ID: "w", Platform: core.PlatformWindows, Identifier: "x", MobileConfig: []byte("<x/>")}
	tests := []struct {
		name    string
		req     core.CommandRequest
		profile *core.Profile
	}{
		{"WindowsRaw", core.CommandRequest{Type: core.CommandWindowsRaw}, nil},
		{"unknown", core.CommandRequest{Type: "Shutdown"}, nil},
		{"empty type", core.CommandRequest{}, nil},
		{"InstallProfile without profile", core.CommandRequest{Type: core.CommandInstallProfile}, nil},
		{"InstallProfile empty mobileconfig", core.CommandRequest{Type: core.CommandInstallProfile, ProfileID: "p"},
			&core.Profile{ID: "p", Platform: core.PlatformMacOS}},
		{"InstallProfile windows profile", core.CommandRequest{Type: core.CommandInstallProfile, ProfileID: "w"}, winProfile},
		{"RemoveProfile nothing", core.CommandRequest{Type: core.CommandRemoveProfile}, nil},
		{"Unenroll without enrollment profile identifier", core.CommandRequest{Type: core.CommandUnenroll}, nil},
		{"DeviceLock bad PIN", core.CommandRequest{Type: core.CommandDeviceLock, PIN: "12ab56"}, nil},
		{"EraseDevice bad PIN", core.CommandRequest{Type: core.CommandEraseDevice, PIN: "12345"}, nil},
		{"InstallAgent without agent_install", core.CommandRequest{Type: core.CommandInstallAgent}, nil},
		{"InstallAgentConfig without agent_install", core.CommandRequest{Type: core.CommandInstallAgentConfig}, nil},
		{"InstallAgent windows package", core.CommandRequest{Type: core.CommandInstallAgent,
			AgentInstall: &core.AgentInstallRequest{Package: core.AgentPackage{Platform: core.PlatformWindows}}}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &core.Command{ID: testUUID, Platform: core.PlatformMacOS, Type: tc.req.Type}
			err := NewPlatform().BuildCommand(cmd, tc.req, tc.profile)
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if cmd.ApplePayload != nil {
				t.Fatal("payload set on error")
			}
		})
	}
	if err := NewPlatform().BuildCommand(nil, core.CommandRequest{Type: core.CommandSecurityInfo}, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("nil cmd: %v", err)
	}
	cmd := &core.Command{Type: core.CommandSecurityInfo}
	if err := NewPlatform().BuildCommand(cmd, core.CommandRequest{Type: core.CommandSecurityInfo}, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("empty ID: %v", err)
	}
}

func TestPlatformParseResult(t *testing.T) {
	p := NewPlatform()
	for _, ct := range []core.CommandType{core.CommandDeviceLock, core.CommandEraseDevice, core.CommandRestartDevice,
		core.CommandInstallProfile, core.CommandRemoveProfile, core.CommandUnenroll} {
		s, err := p.ParseResult(&core.Command{Type: ct, Result: []byte("anything")})
		if s != nil || err != nil {
			t.Errorf("%s: (%v, %v), want (nil, nil)", ct, s, err)
		}
	}
	if _, err := p.ParseResult(nil); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("nil: %v", err)
	}
	if _, err := p.ParseResult(&core.Command{Type: core.CommandProfileList}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("empty result: %v", err)
	}
	cases := []struct {
		ct      core.CommandType
		fixture string
		check   func(*core.InventorySnapshot) bool
	}{
		{core.CommandDeviceInformation, "device_information.plist", func(s *core.InventorySnapshot) bool { return s.SerialNumber == "C02XK1JFJG5H" }},
		{core.CommandSecurityInfo, "security_info.plist", func(s *core.InventorySnapshot) bool {
			return eqBoolPtr(s.FileVaultEnabled, boolp(true)) && eqBoolPtr(s.DiskEncryptionEnabled, boolp(true))
		}},
		{core.CommandInstalledApplicationList, "installed_application_list.plist", func(s *core.InventorySnapshot) bool { return len(s.InstalledApps) == 3 }},
		{core.CommandProfileList, "profile_list.plist", func(s *core.InventorySnapshot) bool { return len(s.Profiles) == 3 }},
	}
	for _, tc := range cases {
		t.Run(string(tc.ct), func(t *testing.T) {
			s, err := p.ParseResult(&core.Command{Type: tc.ct, Result: readFixture(t, tc.fixture)})
			testutil.SkipIfNotImplemented(t, err)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(s) {
				t.Fatalf("snapshot = %#v", s)
			}
		})
	}
}

func TestValidateMobileConfigDict(t *testing.T) {
	tests := []struct {
		name string
		m    map[string]any
		id   string
	}{
		{"ok", map[string]any{"PayloadType": "Configuration", "PayloadIdentifier": "com.a"}, "com.a"},
		{"wrong type", map[string]any{"PayloadType": "com.apple.wifi.managed", "PayloadIdentifier": "com.a"}, ""},
		{"no type", map[string]any{"PayloadIdentifier": "com.a"}, ""},
		{"no identifier", map[string]any{"PayloadType": "Configuration"}, ""},
		{"non-string identifier", map[string]any{"PayloadType": "Configuration", "PayloadIdentifier": int64(1)}, ""},
	}
	for _, tc := range tests {
		id, err := validateMobileConfigDict(tc.m)
		if tc.id != "" && (err != nil || id != tc.id) {
			t.Errorf("%s: (%q, %v)", tc.name, id, err)
		}
		if tc.id == "" && !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", tc.name, err)
		}
	}
}

func TestProfileIdentifierPlain(t *testing.T) {
	mc := readFixture(t, "profile.mobileconfig")
	for name, b := range map[string][]byte{
		"plain":            mc,
		"bom + whitespace": append([]byte("\xEF\xBB\xBF\n  "), mc...),
	} {
		t.Run(name, func(t *testing.T) {
			id, err := ProfileIdentifier(b)
			testutil.SkipIfNotImplemented(t, err)
			if err != nil || id != "com.example.wifi" {
				t.Fatalf("(%q, %v)", id, err)
			}
		})
	}
}

func TestProfileIdentifierSigned(t *testing.T) {
	mc := readFixture(t, "profile.mobileconfig")
	ca := testutil.NewCA(t)
	cert, key := ca.IssueClientRSA(t, "profile signer")
	signed, err := cms.Sign(mc, cert, key, nil)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ProfileIdentifier(signed)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil || id != "com.example.wifi" {
		t.Fatalf("(%q, %v)", id, err)
	}
	p := &core.Profile{Platform: core.PlatformMacOS, MobileConfig: signed}
	if err := NewPlatform().ValidateProfile(p); err != nil || p.Identifier != "com.example.wifi" {
		t.Fatalf("ValidateProfile: %v, identifier %q", err, p.Identifier)
	}
}

func TestProfileIdentifierErrors(t *testing.T) {
	tests := map[string][]byte{
		"empty":       nil,
		"whitespace":  []byte(" \n"),
		"binary":      []byte("bplist00\x00\x01"),
		"text":        []byte("PayloadIdentifier=com.a"),
		"no ident":    []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string></dict></plist>`),
		"array root":  []byte(`<plist version="1.0"><array/></plist>`),
		"bad der":     {0x30, 0x03, 0x01, 0x01},
		"broken xml":  []byte("<plist><dict><key>"),
		"json object": []byte(`{"PayloadIdentifier":"x"}`),
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ProfileIdentifier(b)
			testutil.SkipIfNotImplemented(t, err)
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestPlatformValidateProfile(t *testing.T) {
	p := NewPlatform()
	if err := p.ValidateProfile(nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("nil: %v", err)
	}
	if err := p.ValidateProfile(&core.Profile{Platform: core.PlatformMacOS}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("empty: %v", err)
	}
	if err := p.ValidateProfile(&core.Profile{Platform: core.PlatformWindows, MobileConfig: []byte("<x/>")}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("windows: %v", err)
	}
	prof := &core.Profile{Platform: core.PlatformMacOS, MobileConfig: readFixture(t, "profile.mobileconfig")}
	err := p.ValidateProfile(prof)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil || prof.Identifier != "com.example.wifi" {
		t.Fatalf("ValidateProfile: %v, identifier %q", err, prof.Identifier)
	}
	payload := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>PayloadType</key><string>com.apple.wifi.managed</string>` +
		`<key>PayloadIdentifier</key><string>x</string></dict></plist>`)
	if err := p.ValidateProfile(&core.Profile{Platform: core.PlatformMacOS, MobileConfig: payload}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("non-Configuration: %v", err)
	}
}

func TestPlatformConcurrent(t *testing.T) {
	p := NewPlatform()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := &core.Command{ID: core.NewID(), Type: core.CommandDeviceLock}
			_ = p.BuildCommand(cmd, core.CommandRequest{Type: core.CommandDeviceLock, PIN: "123456"}, nil)
			_, _ = deviceInformationFromMap(map[string]any{"QueryResponses": map[string]any{"OSVersion": "14"}})
		}()
	}
	wg.Wait()
}

// TestPlatformBuildAgentInstall covers the routing of the two agent-install
// command types to internal/agentinstall (M4 file-level grant).
func TestPlatformBuildAgentInstall(t *testing.T) {
	ai := &core.AgentInstallRequest{
		Package: core.AgentPackage{Platform: core.PlatformMacOS, Version: "2.0.0", URL: "https://dl.example.com/a.pkg",
			SHA256: strings.Repeat("ab", 32), SizeBytes: 10, BundleIdentifier: "com.ordinode.agent"},
		ServerURL: "https://mdm.example.com", EnrollmentSecret: "ticket:0123456789abcdefABCDEF",
	}
	for typ, want := range map[core.CommandType]string{
		core.CommandInstallAgent:       "InstallEnterpriseApplication",
		core.CommandInstallAgentConfig: "InstallProfile",
	} {
		cmd := &core.Command{ID: testUUID, Platform: core.PlatformMacOS, Type: typ}
		if err := NewPlatform().BuildCommand(cmd, core.CommandRequest{Type: typ, AgentInstall: ai}, nil); err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		uuid, got := decodeCommand(t, cmd.ApplePayload)
		if uuid != testUUID || got["RequestType"] != want {
			t.Errorf("%s: uuid=%q RequestType=%v", typ, uuid, got["RequestType"])
		}
		if typ == core.CommandInstallAgent && strings.Contains(string(cmd.ApplePayload), ai.EnrollmentSecret) {
			t.Error("InstallAgent payload carries the enrollment secret")
		}
	}
}
