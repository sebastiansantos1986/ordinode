package commands

import (
	"errors"
	"reflect"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// parseBoth runs a mapping function on the fixture decoded by the test-only
// decoder, and the public parser on the raw bytes (skipped while plist is a
// stub), checking both with the same assertions.
func parseBoth(t *testing.T, fixture string,
	fromMap func(map[string]any) (*core.InventorySnapshot, error),
	parse func([]byte) (*core.InventorySnapshot, error),
	check func(t *testing.T, s *core.InventorySnapshot)) {
	t.Helper()
	t.Run("mapping", func(t *testing.T) {
		s, err := fromMap(fixtureMap(t, fixture))
		if err != nil {
			t.Fatal(err)
		}
		check(t, s)
	})
	t.Run("plist", func(t *testing.T) {
		s, err := parse(readFixture(t, fixture))
		testutil.SkipIfNotImplemented(t, err)
		if err != nil {
			t.Fatal(err)
		}
		check(t, s)
	})
}

func TestParseDeviceInformationFixture(t *testing.T) {
	parseBoth(t, "device_information.plist", deviceInformationFromMap, ParseDeviceInformation,
		func(t *testing.T, s *core.InventorySnapshot) {
			want := core.InventorySnapshot{
				DeviceName:            "Alice's MacBook Pro",
				SerialNumber:          "C02XK1JFJG5H",
				Manufacturer:          "Apple",
				Model:                 "Mac14,2",
				ModelName:             "MacBook Air",
				OSName:                "macOS",
				OSVersion:             "14.5",
				BuildVersion:          "23F79",
				StorageTotalBytes:     494_380_000_000,
				StorageFreeBytes:      412_530_000_000,
				WiFiMAC:               "f0:18:98:aa:bb:00",
				BluetoothMAC:          "f0:18:98:aa:bb:01",
				EthernetMACs:          []string{"36:e2:a1:00:10:01", "36:e2:a1:00:10:02"},
				IsSupervised:          boolp(true),
				ActivationLockEnabled: boolp(false),
				Extra: map[string]string{
					"ProductName": "Mac14,2",
					"UDID":        "A1B2C3D4-0000-1111-2222-333344445555",
					"IsMultiUser": "false",
					"MDMOptions":  "map[ActivationLockAllowedWhileSupervised:true]",
				},
			}
			if !reflect.DeepEqual(*s, want) {
				t.Fatalf("snapshot =\n%#v\nwant\n%#v", *s, want)
			}
		})
}

func TestDeviceInformationVariations(t *testing.T) {
	tests := []struct {
		name  string
		qr    any
		check func(t *testing.T, s *core.InventorySnapshot)
	}{
		{
			name: "integer capacity and int bools",
			qr: map[string]any{
				"DeviceCapacity": int64(256), "AvailableDeviceCapacity": uint64(100),
				"IsSupervised": int64(0), "IsActivationLockEnabled": int64(1),
			},
			check: func(t *testing.T, s *core.InventorySnapshot) {
				if s.StorageTotalBytes != 256e9 || s.StorageFreeBytes != 100e9 {
					t.Errorf("capacity = %d/%d", s.StorageTotalBytes, s.StorageFreeBytes)
				}
				if !eqBoolPtr(s.IsSupervised, boolp(false)) || !eqBoolPtr(s.ActivationLockEnabled, boolp(true)) {
					t.Errorf("bools = %s/%s", fmtBoolPtr(s.IsSupervised), fmtBoolPtr(s.ActivationLockEnabled))
				}
			},
		},
		{
			name: "string capacity, legacy EthernetMAC, merged with EthernetMACs",
			qr: map[string]any{
				"DeviceCapacity": "63.9", "EthernetMAC": "AA:BB:CC:00:00:01",
				"EthernetMACs": []any{"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"},
			},
			check: func(t *testing.T, s *core.InventorySnapshot) {
				if s.StorageTotalBytes != 63_900_000_000 {
					t.Errorf("total = %d", s.StorageTotalBytes)
				}
				want := []string{"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"}
				if !reflect.DeepEqual(s.EthernetMACs, want) {
					t.Errorf("macs = %v", s.EthernetMACs)
				}
			},
		},
		{
			name: "missing keys leave zero values",
			qr:   map[string]any{"OSVersion": "15.1"},
			check: func(t *testing.T, s *core.InventorySnapshot) {
				if s.OSVersion != "15.1" || s.IsSupervised != nil || s.StorageTotalBytes != 0 ||
					s.EthernetMACs != nil || s.Extra != nil {
					t.Errorf("snapshot = %#v", s)
				}
				if s.Manufacturer != "Apple" || s.OSName != "macOS" {
					t.Errorf("manufacturer/os = %q/%q", s.Manufacturer, s.OSName)
				}
			},
		},
		{
			name: "no QueryResponses",
			qr:   nil,
			check: func(t *testing.T, s *core.InventorySnapshot) {
				if s.DeviceName != "" || s.Extra != nil {
					t.Errorf("snapshot = %#v", s)
				}
			},
		},
		{
			name: "wrong-typed values go to Extra",
			qr: map[string]any{
				"DeviceName": []any{"x"}, "IsSupervised": "maybe", "DeviceCapacity": -1.0,
			},
			check: func(t *testing.T, s *core.InventorySnapshot) {
				if s.DeviceName != "" || s.IsSupervised != nil || s.StorageTotalBytes != 0 {
					t.Errorf("snapshot = %#v", s)
				}
				want := map[string]string{"DeviceName": "[x]", "IsSupervised": "maybe", "DeviceCapacity": "-1"}
				if !reflect.DeepEqual(s.Extra, want) {
					t.Errorf("extra = %#v", s.Extra)
				}
			},
		},
		{
			name: "iPhone product name",
			qr:   map[string]any{"ProductName": "iPhone15,2", "Model": "MQ9T3LL/A"},
			check: func(t *testing.T, s *core.InventorySnapshot) {
				if s.OSName != "iOS" || s.Model != "MQ9T3LL/A" {
					t.Errorf("os/model = %q/%q", s.OSName, s.Model)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string]any{"Status": "Acknowledged"}
			if tc.qr != nil {
				m["QueryResponses"] = tc.qr
			}
			s, err := deviceInformationFromMap(m)
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, s)
		})
	}
	if _, err := deviceInformationFromMap(map[string]any{"QueryResponses": "nope"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("non-dict QueryResponses: err = %v", err)
	}
}

func TestParseSecurityInfoFixture(t *testing.T) {
	parseBoth(t, "security_info.plist", securityInfoFromMap, ParseSecurityInfo,
		func(t *testing.T, s *core.InventorySnapshot) {
			want := core.InventorySnapshot{
				FileVaultEnabled:                 boolp(true),
				DiskEncryptionEnabled:            boolp(true),
				FirewallEnabled:                  boolp(true),
				SystemIntegrityProtectionEnabled: boolp(true),
				PasscodePresent:                  boolp(false),
				Extra: map[string]string{
					"AuthenticatedRootVolumeEnabled":        "true",
					"FDE_HasInstitutionalRecoveryKey":       "false",
					"FDE_HasPersonalRecoveryKey":            "true",
					"FirewallSettings.AllowSigned":          "true",
					"FirewallSettings.BlockAllIncoming":     "false",
					"FirewallSettings.StealthMode":          "false",
					"FirmwarePasswordStatus.PasswordExists": "false",
					"SecureBoot.SecureBootLevel":            "full",
				},
			}
			if !reflect.DeepEqual(*s, want) {
				t.Fatalf("snapshot =\n%#v\nwant\n%#v", *s, want)
			}
		})
}

func TestSecurityInfoVariations(t *testing.T) {
	tests := []struct {
		name               string
		si                 map[string]any
		fde, fw, sip, pass *bool
	}{
		{"empty", map[string]any{}, nil, nil, nil, nil},
		{"int bools", map[string]any{"FDE_Enabled": int64(1), "SystemIntegrityProtectionEnabled": int64(0),
			"FirewallSettings": map[string]any{"FirewallEnabled": int64(1)}}, boolp(true), boolp(true), boolp(false), nil},
		{"firewall missing enabled", map[string]any{"FirewallSettings": map[string]any{"StealthMode": true}},
			nil, nil, nil, nil},
		{"passcode only", map[string]any{"PasscodePresent": true}, nil, nil, nil, boolp(true)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := securityInfoFromMap(map[string]any{"SecurityInfo": tc.si})
			if err != nil {
				t.Fatal(err)
			}
			if !eqBoolPtr(s.FileVaultEnabled, tc.fde) || !eqBoolPtr(s.DiskEncryptionEnabled, tc.fde) || !eqBoolPtr(s.FirewallEnabled, tc.fw) ||
				!eqBoolPtr(s.SystemIntegrityProtectionEnabled, tc.sip) || !eqBoolPtr(s.PasscodePresent, tc.pass) {
				t.Fatalf("got fde=%s fw=%s sip=%s pass=%s", fmtBoolPtr(s.FileVaultEnabled),
					fmtBoolPtr(s.FirewallEnabled), fmtBoolPtr(s.SystemIntegrityProtectionEnabled), fmtBoolPtr(s.PasscodePresent))
			}
		})
	}
	s, err := securityInfoFromMap(map[string]any{"Status": "Acknowledged"})
	if err != nil || s.FileVaultEnabled != nil {
		t.Fatalf("missing SecurityInfo: %v %#v", err, s)
	}
	if _, err := securityInfoFromMap(map[string]any{"SecurityInfo": []any{}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("non-dict SecurityInfo: err = %v", err)
	}
}

func TestParseInstalledApplicationListFixture(t *testing.T) {
	parseBoth(t, "installed_application_list.plist", installedApplicationListFromMap, ParseInstalledApplicationList,
		func(t *testing.T, s *core.InventorySnapshot) {
			want := []core.InstalledApp{
				{Name: "Safari", Identifier: "com.apple.Safari", Version: "19618.2.12.11.6", ShortVersion: "17.5", SizeBytes: 1203451904},
				{Name: "Visual Studio Code", Identifier: "com.microsoft.VSCode", Version: "1.90.0", ShortVersion: "1.90.0", SizeBytes: 52428800},
				{Name: "org.example.NoName", Identifier: "org.example.NoName"},
			}
			if !reflect.DeepEqual(s.InstalledApps, want) {
				t.Fatalf("apps =\n%#v\nwant\n%#v", s.InstalledApps, want)
			}
			if s.Profiles != nil || s.Extra != nil || s.Manufacturer != "" {
				t.Fatalf("unexpected fields: %#v", s)
			}
		})
}

func TestInstalledApplicationListVariations(t *testing.T) {
	s, err := installedApplicationListFromMap(map[string]any{"InstalledApplicationList": []any{}})
	if err != nil || s.InstalledApps == nil || len(s.InstalledApps) != 0 {
		t.Fatalf("empty list: %v %#v (want non-nil empty)", err, s.InstalledApps)
	}
	s, err = installedApplicationListFromMap(map[string]any{})
	if err != nil || s.InstalledApps != nil {
		t.Fatalf("missing list: %v %#v", err, s.InstalledApps)
	}
	s, err = installedApplicationListFromMap(map[string]any{"InstalledApplicationList": []any{
		"junk", map[string]any{}, map[string]any{"Name": "X", "BundleSize": "12", "Version": int64(3)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []core.InstalledApp{{Name: "X", Version: "3", SizeBytes: 12}}
	if !reflect.DeepEqual(s.InstalledApps, want) {
		t.Fatalf("apps = %#v", s.InstalledApps)
	}
	if _, err := installedApplicationListFromMap(map[string]any{"InstalledApplicationList": "x"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("non-array: err = %v", err)
	}
}

func TestParseProfileListFixture(t *testing.T) {
	parseBoth(t, "profile_list.plist", profileListFromMap, ParseProfileList,
		func(t *testing.T, s *core.InventorySnapshot) {
			want := []core.InstalledProfile{
				{Identifier: "com.example.mdm.enroll", DisplayName: "MDM Enrollment", UUID: "3F2504E0-4F89-11D3-9A0C-0305E82C3301", Version: 1, IsManaged: true},
				{Identifier: "com.example.wifi", DisplayName: "Wi-Fi (user installed)", UUID: "6B29FC40-CA47-1067-B31D-00DD010662DA", Version: 2, IsManaged: false},
				{Identifier: "com.example.legacy", DisplayName: "Legacy (no IsManaged key)", UUID: "11111111-2222-3333-4444-555555555555", Version: 3, IsManaged: true},
			}
			if !reflect.DeepEqual(s.Profiles, want) {
				t.Fatalf("profiles =\n%#v\nwant\n%#v", s.Profiles, want)
			}
		})
}

func TestProfileListVariations(t *testing.T) {
	s, err := profileListFromMap(map[string]any{"ProfileList": []any{
		map[string]any{"PayloadDisplayName": "no identifier"},
		42,
		map[string]any{"PayloadIdentifier": "a", "PayloadVersion": "7", "IsManaged": int64(0)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []core.InstalledProfile{{Identifier: "a", Version: 7, IsManaged: false}}
	if !reflect.DeepEqual(s.Profiles, want) {
		t.Fatalf("profiles = %#v", s.Profiles)
	}
	s, err = profileListFromMap(map[string]any{"ProfileList": []any{}})
	if err != nil || s.Profiles == nil {
		t.Fatalf("empty list: %v %#v", err, s.Profiles)
	}
	if _, err := profileListFromMap(map[string]any{"ProfileList": map[string]any{}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("non-array: err = %v", err)
	}
}

func TestResponseFromFixtures(t *testing.T) {
	tests := []struct {
		fixture    string
		identifier string
		status     string
		core       core.CommandStatus
		ok         bool
		errMsg     string
	}{
		{"device_information.plist", "A1B2C3D4-0000-1111-2222-333344445555", "Acknowledged", core.CommandAcknowledged, true, ""},
		{"error_response.plist", "A1B2C3D4-0000-1111-2222-333344445555", "Error", core.CommandError, true,
			"MCProfileErrorDomain 4001: The profile could not be installed.; MCInstallationErrorDomain 2003: The payload is malformed."},
		{"notnow_user_enrollment.plist", "E5F1A9C0-1234-4ABC-9DEF-0123456789AB", "NotNow", core.CommandNotNow, true, ""},
	}
	for _, tc := range tests {
		check := func(t *testing.T, r *Response) {
			if r.Identifier() != tc.identifier || r.Status != tc.status || r.CommandUUID == "" {
				t.Fatalf("response = %#v", r)
			}
			st, ok := r.CoreStatus()
			if st != tc.core || ok != tc.ok {
				t.Fatalf("CoreStatus = %q,%v", st, ok)
			}
			if got := r.ErrorMessage(); got != tc.errMsg {
				t.Fatalf("ErrorMessage = %q, want %q", got, tc.errMsg)
			}
		}
		t.Run(tc.fixture+"/mapping", func(t *testing.T) {
			r, err := responseFromMap(fixtureMap(t, tc.fixture))
			if err != nil {
				t.Fatal(err)
			}
			check(t, r)
		})
		t.Run(tc.fixture+"/plist", func(t *testing.T) {
			r, err := ParseResponse(readFixture(t, tc.fixture))
			testutil.SkipIfNotImplemented(t, err)
			if err != nil {
				t.Fatal(err)
			}
			check(t, r)
		})
	}
}

func TestResponseFromMapEdgeCases(t *testing.T) {
	if _, err := responseFromMap(map[string]any{"UDID": "x"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("missing Status: err = %v", err)
	}
	r, err := responseFromMap(map[string]any{
		"UDID": "u", "Status": "CommandFormatError", "UserID": "user-1",
		"ErrorChain": []any{"junk", map[string]any{"ErrorCode": 12.0, "ErrorDomain": "D", "LocalizedDescription": "L"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.UserID != "user-1" || len(r.ErrorChain) != 1 || r.ErrorChain[0].ErrorCode != 12 || r.ErrorMessage() != "D 12: L" {
		t.Fatalf("response = %#v", r)
	}
	if st, ok := r.CoreStatus(); st != core.CommandError || !ok {
		t.Fatalf("CoreStatus = %q %v", st, ok)
	}
	r, _ = responseFromMap(map[string]any{"UDID": "u", "Status": "Idle"})
	if _, ok := r.CoreStatus(); ok {
		t.Fatal("Idle must not map to a core status")
	}
}

func TestParsersRejectGarbage(t *testing.T) {
	parsers := map[string]func([]byte) error{
		"ParseResponse":                 func(b []byte) error { _, err := ParseResponse(b); return err },
		"ParseDeviceInformation":        func(b []byte) error { _, err := ParseDeviceInformation(b); return err },
		"ParseSecurityInfo":             func(b []byte) error { _, err := ParseSecurityInfo(b); return err },
		"ParseInstalledApplicationList": func(b []byte) error { _, err := ParseInstalledApplicationList(b); return err },
		"ParseProfileList":              func(b []byte) error { _, err := ParseProfileList(b); return err },
	}
	inputs := map[string][]byte{
		"empty":      nil,
		"not xml":    []byte("hello"),
		"array root": []byte(`<?xml version="1.0"?><plist version="1.0"><array/></plist>`),
	}
	for pn, p := range parsers {
		for in, b := range inputs {
			t.Run(pn+"/"+in, func(t *testing.T) {
				err := p(b)
				testutil.SkipIfNotImplemented(t, err)
				if !errors.Is(err, core.ErrInvalid) {
					t.Fatalf("err = %v, want ErrInvalid", err)
				}
			})
		}
	}
}
