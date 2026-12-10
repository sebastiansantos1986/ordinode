package intune

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const fileDevice = `{"id": "d1", "deviceName": "ACME-LT-0001", "serialNumber": "acm-123 45", "operatingSystem": "Windows",
 "osVersion": "10.0.26100.7171", "complianceState": "Compliant", "isEncrypted": true,
 "lastSyncDateTime": "2026-12-01T08:00:00Z", "enrolledDateTime": "2025-01-01T00:00:00Z",
 "userPrincipalName": "Ava.Lee@acme.example", "userDisplayName": "Ava Lee", "model": "Latitude 7450",
 "manufacturer": "Dell Inc.", "managedDeviceOwnerType": "company"}`

func TestFileConnector(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intune.json")
	doc := `{
	  "managedDevices": [` + fileDevice + `,
	    {"id": "d2", "deviceName": "ACME-MB-0002", "serialNumber": "ACM2", "operatingSystem": "macOS", "osVersion": "26.1"},
	    {"id": "p1", "deviceName": "phone", "operatingSystem": "iOS"}],
	  "detectedApps": {"d1": [{"displayName": "Google Chrome", "version": "142.0.7444.176", "publisher": "Google LLC"}, {"displayName": ""}]},
	  "deviceRunStates": [{"managedDevice": {"id": "d1"}, "preRemediationDetectionScriptOutput": "ORDINODE_KBS: KB5068861 kb5066835", "lastStateUpdateDateTime": "2026-12-01T06:00:00Z"}],
	  "groups": [{"displayName": "GRP-Acme-Finance", "members": ["ava.lee@acme.example"]}, {"displayName": "GRP-Acme-All-Staff", "members": ["Ava.Lee@acme.example", "bo@acme.example"]}]
	}`
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := NewFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind() != core.SourceIntune || !strings.HasSuffix(c.Label(), "(file)") {
		t.Fatal(c.Label())
	}
	recs, err := c.Collect(context.Background(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("records = %d (phones are skipped as live)", len(recs))
	}
	// Same normalization as a live sync.
	v, _ := connectors.DecodeJSON([]byte(fileDevice))
	want := normalizeDevice(v, []core.SourceApp{{Name: "Google Chrome", Version: "142.0.7444.176", Publisher: "Google LLC"}}, true)
	want.Raw = connectors.RedactJSON(json.RawMessage(fileDevice))
	want.KBsCollected, want.ReportedKBs = true, []string{"KB5068861", "KB5066835"}
	got := recs[0]
	at := got.ReportedKBsAt
	got.ReportedKBsAt = nil
	if !reflect.DeepEqual(got, want) || at == nil {
		t.Fatalf("record\n got %+v\nwant %+v", got, want)
	}
	if recs[0].SerialNumber != "ACM12345" || recs[0].User.Email != "ava.lee@acme.example" || recs[0].Compliance != "compliant" {
		t.Fatalf("record = %+v", recs[0])
	}
	if recs[1].AppsCollected || recs[1].Platform != "macos" {
		t.Fatalf("device without detectedApps: %+v", recs[1])
	}
	states := map[string]core.SourceCapability{}
	for _, cp := range c.Capabilities() {
		states[cp.Name] = cp
	}
	if states["devices"].State != core.SourceStateOK || states["apps"].Count != 1 || states["kb_reports"].Count != 1 || states["groups"].Count != 2 {
		t.Fatalf("caps = %+v", states)
	}

	g, err := c.ResolveGroups(context.Background(), []core.GroupCondition{{Op: "starts_with", Value: "grp-acme-"}, {Op: "=", Value: "Nope"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g["ava.lee@acme.example"], []string{"GRP-Acme-All-Staff", "GRP-Acme-Finance"}) || len(g["bo@acme.example"]) != 1 {
		t.Fatalf("groups = %v", g)
	}
	if g, _ := c.ResolveGroups(context.Background(), []core.GroupCondition{{Op: "contains", Value: "finance"}}); len(g) != 1 {
		t.Fatalf("contains = %v", g)
	}

	// Without apps, KB reports or groups those capabilities are disabled.
	if err := os.WriteFile(path, []byte(`{"value": [`+fileDevice+`]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	recs, err = c.Collect(context.Background(), false, nil)
	if err != nil || len(recs) != 1 || recs[0].AppsCollected || recs[0].KBsCollected {
		t.Fatal(recs, err)
	}
	for _, cp := range c.Capabilities() {
		if cp.Name != "devices" && cp.State != core.SourceStateDisabled {
			t.Errorf("%s: %s", cp.Name, cp.State)
		}
	}
	if err := os.WriteFile(path, []byte(`{"managedDevices": [], "detectedApps": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Collect(context.Background(), false, nil); err == nil || !strings.Contains(err.Error(), "detectedApps") {
		t.Fatal(err)
	}
}
