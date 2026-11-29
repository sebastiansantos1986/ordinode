package commands

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

const testUUID = "6F1D3C2B-9A8E-4F70-B1C2-D3E4F5A6B7C8"

func TestValidatePIN(t *testing.T) {
	tests := []struct {
		pin string
		ok  bool
	}{
		{"", true},
		{"123456", true},
		{"000000", true},
		{"12345", false},
		{"1234567", false},
		{"12345a", false},
		{"12 456", false},
		{"１２３４５６", false}, // full-width digits
		{"-12345", false},
	}
	for _, tc := range tests {
		err := ValidatePIN(tc.pin)
		if tc.ok && err != nil {
			t.Errorf("ValidatePIN(%q) = %v, want nil", tc.pin, err)
		}
		if !tc.ok && !errors.Is(err, core.ErrInvalid) {
			t.Errorf("ValidatePIN(%q) = %v, want ErrInvalid", tc.pin, err)
		}
	}
}

// builderCase describes one builder: the expected Command dict.
type builderCase struct {
	name  string
	build func(uuid string) ([]byte, error)
	dict  func() (map[string]any, error) // unexported dict builder (nil = trivial)
	want  map[string]any                 // expected Command dict as decoded by plist
}

func builderCases() []builderCase {
	mc := []byte("<plist><dict/></plist>\n")
	return []builderCase{
		{
			name:  "DeviceInformation default",
			build: func(u string) ([]byte, error) { return DeviceInformation(u, nil) },
			dict:  func() (map[string]any, error) { return deviceInformationDict(nil) },
			want:  map[string]any{"RequestType": "DeviceInformation", "Queries": toAny(DefaultDeviceInformationQueries)},
		},
		{
			name:  "DeviceInformation custom",
			build: func(u string) ([]byte, error) { return DeviceInformation(u, []string{"UDID", "OSVersion"}) },
			dict:  func() (map[string]any, error) { return deviceInformationDict([]string{"UDID", "OSVersion"}) },
			want:  map[string]any{"RequestType": "DeviceInformation", "Queries": []any{"UDID", "OSVersion"}},
		},
		{
			name:  "SecurityInfo",
			build: SecurityInfo,
			want:  map[string]any{"RequestType": "SecurityInfo"},
		},
		{
			name:  "InstalledApplicationList all",
			build: func(u string) ([]byte, error) { return InstalledApplicationList(u, false) },
			dict:  func() (map[string]any, error) { return installedApplicationListDict(false), nil },
			want:  map[string]any{"RequestType": "InstalledApplicationList"},
		},
		{
			name:  "InstalledApplicationList managed",
			build: func(u string) ([]byte, error) { return InstalledApplicationList(u, true) },
			dict:  func() (map[string]any, error) { return installedApplicationListDict(true), nil },
			want:  map[string]any{"RequestType": "InstalledApplicationList", "ManagedAppsOnly": true},
		},
		{
			name:  "ProfileList",
			build: ProfileList,
			want:  map[string]any{"RequestType": "ProfileList"},
		},
		{
			name:  "InstallProfile",
			build: func(u string) ([]byte, error) { return InstallProfile(u, mc) },
			dict:  func() (map[string]any, error) { return installProfileDict(mc) },
			want:  map[string]any{"RequestType": "InstallProfile", "Payload": mc},
		},
		{
			name:  "RemoveProfile",
			build: func(u string) ([]byte, error) { return RemoveProfile(u, "com.example.wifi") },
			dict:  func() (map[string]any, error) { return removeProfileDict("com.example.wifi") },
			want:  map[string]any{"RequestType": "RemoveProfile", "Identifier": "com.example.wifi"},
		},
		{
			name:  "DeviceLock full",
			build: func(u string) ([]byte, error) { return DeviceLock(u, "123456", "Lost <Mac> & found", "+1 555 0100") },
			dict:  func() (map[string]any, error) { return deviceLockDict("123456", "Lost <Mac> & found", "+1 555 0100") },
			want: map[string]any{"RequestType": "DeviceLock", "PIN": "123456",
				"Message": "Lost <Mac> & found", "PhoneNumber": "+1 555 0100"},
		},
		{
			name:  "DeviceLock bare",
			build: func(u string) ([]byte, error) { return DeviceLock(u, "", "", "") },
			dict:  func() (map[string]any, error) { return deviceLockDict("", "", "") },
			want:  map[string]any{"RequestType": "DeviceLock"},
		},
		{
			name:  "EraseDevice PIN",
			build: func(u string) ([]byte, error) { return EraseDevice(u, "654321") },
			dict:  func() (map[string]any, error) { return eraseDeviceDict(EraseOptions{PIN: "654321"}) },
			want:  map[string]any{"RequestType": "EraseDevice", "PIN": "654321"},
		},
		{
			name:  "EraseDevice bare",
			build: func(u string) ([]byte, error) { return EraseDevice(u, "") },
			dict:  func() (map[string]any, error) { return eraseDeviceDict(EraseOptions{}) },
			want:  map[string]any{"RequestType": "EraseDevice"},
		},
		{
			name: "EraseDevice obliteration",
			build: func(u string) ([]byte, error) {
				return EraseDeviceWithOptions(u, EraseOptions{ObliterationBehavior: ObliterationDoNotObliterate})
			},
			dict: func() (map[string]any, error) {
				return eraseDeviceDict(EraseOptions{ObliterationBehavior: ObliterationDoNotObliterate})
			},
			want: map[string]any{"RequestType": "EraseDevice", "ObliterationBehavior": "DoNotObliterate"},
		},
		{
			name:  "RestartDevice",
			build: RestartDevice,
			want:  map[string]any{"RequestType": "RestartDevice"},
		},
	}
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i := range s {
		out[i] = s[i]
	}
	return out
}

// normalize converts []string to []any so dict-level maps compare with
// decoded ones.
func normalize(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if s, ok := v.([]string); ok {
			v = toAny(s)
		}
		out[k] = v
	}
	return out
}

func TestCommandDicts(t *testing.T) {
	for _, tc := range builderCases() {
		if tc.dict == nil {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			d, err := tc.dict()
			if err != nil {
				t.Fatal(err)
			}
			if got := normalize(d); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("dict = %#v\nwant %#v", got, tc.want)
			}
		})
	}
}

func TestBuildersRoundTrip(t *testing.T) {
	for _, tc := range builderCases() {
		t.Run(tc.name, func(t *testing.T) {
			b, err := tc.build(testUUID)
			testutil.SkipIfNotImplemented(t, err)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(b, []byte("<plist")) {
				t.Fatalf("not an XML plist: %s", b)
			}
			var top map[string]any
			err = plist.Unmarshal(b, &top)
			testutil.SkipIfNotImplemented(t, err)
			if err != nil {
				t.Fatalf("unmarshal: %v\n%s", err, b)
			}
			if len(top) != 2 || top["CommandUUID"] != testUUID {
				t.Fatalf("envelope = %#v", top)
			}
			cmd, ok := top["Command"].(map[string]any)
			if !ok {
				t.Fatalf("Command = %T", top["Command"])
			}
			if !reflect.DeepEqual(cmd, tc.want) {
				t.Fatalf("Command = %#v\nwant %#v", cmd, tc.want)
			}
		})
	}
}

func TestBuilderErrors(t *testing.T) {
	tests := []struct {
		name string
		fn   func() ([]byte, error)
	}{
		{"empty uuid", func() ([]byte, error) { return SecurityInfo("") }},
		{"empty uuid restart", func() ([]byte, error) { return RestartDevice("") }},
		{"empty query", func() ([]byte, error) { return DeviceInformation(testUUID, []string{"UDID", ""}) }},
		{"empty payload", func() ([]byte, error) { return InstallProfile(testUUID, nil) }},
		{"empty identifier", func() ([]byte, error) { return RemoveProfile(testUUID, "") }},
		{"lock short PIN", func() ([]byte, error) { return DeviceLock(testUUID, "1234", "", "") }},
		{"lock alpha PIN", func() ([]byte, error) { return DeviceLock(testUUID, "abcdef", "msg", "") }},
		{"erase long PIN", func() ([]byte, error) { return EraseDevice(testUUID, "1234567") }},
		{"erase bad obliteration", func() ([]byte, error) {
			return EraseDeviceWithOptions(testUUID, EraseOptions{ObliterationBehavior: "Sometimes"})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := tc.fn()
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if b != nil {
				t.Fatalf("payload = %q, want nil", b)
			}
		})
	}
}

func TestInstallProfileDictCopiesPayload(t *testing.T) {
	mc := []byte("abc")
	d, err := installProfileDict(mc)
	if err != nil {
		t.Fatal(err)
	}
	mc[0] = 'X'
	if string(d["Payload"].([]byte)) != "abc" {
		t.Fatal("payload aliased caller's slice")
	}
}

func TestDefaultQueriesNotMutated(t *testing.T) {
	before := append([]string(nil), DefaultDeviceInformationQueries...)
	d, _ := deviceInformationDict(nil)
	q := d["Queries"].([]string)
	q[0] = "Changed"
	if !reflect.DeepEqual(before, DefaultDeviceInformationQueries) {
		t.Fatal("DefaultDeviceInformationQueries mutated through builder result")
	}
}
