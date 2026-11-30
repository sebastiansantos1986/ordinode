package connectors

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestRedact(t *testing.T) {
	in := map[string]any{
		"client_secret_thing": "x", "Password": "p", "accessToken": "t", "recovery_key": "k",
		"recoveryKey": "k2", "privateKey": "pk", "hostname": "WIN-1",
		"nested": map[string]any{"refresh_token": "r", "ok": 1},
		"list":   []any{map[string]any{"secret": "s", "name": "n"}},
	}
	out := Redact(in).(map[string]any)
	for _, k := range []string{"client_secret_thing", "Password", "accessToken", "recovery_key", "recoveryKey", "privateKey"} {
		if out[k] != "[redacted]" {
			t.Errorf("%s = %v", k, out[k])
		}
	}
	if out["hostname"] != "WIN-1" || out["nested"].(map[string]any)["refresh_token"] != "[redacted]" ||
		out["list"].([]any)[0].(map[string]any)["secret"] != "[redacted]" {
		t.Fatalf("out = %v", out)
	}
	if in["Password"] != "p" {
		t.Fatal("input modified")
	}

	arr := make([]any, 20)
	for i := range arr {
		arr[i] = i
	}
	cut := Redact(arr).([]any)
	if len(cut) != 16 || cut[15] != "… 5 more" {
		t.Fatalf("cut = %v", cut)
	}

	// Structs are converted through JSON.
	type rec struct {
		Token string `json:"token"`
		Name  string `json:"name"`
	}
	b, _ := json.Marshal(Redact(rec{Token: "abc", Name: "n"}))
	if string(b) != `{"name":"n","token":"[redacted]"}` {
		t.Fatal(string(b))
	}
	if RedactJSON(json.RawMessage(`{"a":`)) != nil {
		t.Fatal("invalid JSON must give nil")
	}
	if got := string(RedactJSON(json.RawMessage(`{"apiToken":"x","n":12345678901234567890}`))); got != `{"apiToken":"[redacted]","n":12345678901234567890}` {
		t.Fatal(got)
	}
}

func TestCapabilityStatsSamplesAndRestore(t *testing.T) {
	c := NewCapability("hosts", "Hosts", "Hosts: Read")
	if s := c.Snapshot(); s.State != core.SourceStateNotRun || s.Name != "hosts" {
		t.Fatalf("%+v", s)
	}
	saved := core.SourceCapability{Name: "hosts", State: "ok", Count: 9, Fields: []core.FieldStat{{Field: "x"}}}
	c.Restore(saved)
	if s := c.Snapshot(); s.Count != 9 || s.Label != "Hosts" {
		t.Fatalf("restored %+v", s)
	}
	c.Begin()
	if s := c.Snapshot(); s.State != StateRunning || s.Count != 0 {
		t.Fatalf("after Begin %+v", s)
	}
	for i := 0; i < 4; i++ {
		rec := map[string]any{
			"kernel_version": "10.0.26100.1", "client_secret_thing": "x",
			"tags": []any{"a", "b"}, "empty": "", "none": nil, "list0": []any{},
			"deep": map[string]any{"a": map[string]any{"b": map[string]any{"c": 1}}},
		}
		if i%2 == 0 {
			rec["half"] = true
		}
		c.Observe(rec)
	}
	c.Observe(json.RawMessage(`{"kernel_version":"10.0.1"}`))
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	c.SetSyncMode("full")
	c.Finish(core.SourceStateOK, "", at)
	s := c.Snapshot()
	if s.State != "ok" || s.Count != 5 || s.SyncMode != "full" || s.SyncedAt == nil || !s.SyncedAt.Equal(at) {
		t.Fatalf("%+v", s)
	}
	fields := map[string]core.FieldStat{}
	for _, f := range s.Fields {
		fields[f.Field] = f
	}
	if f := fields["kernel_version"]; f.Filled != 5 || f.Pct != 100 || f.Example != "10.0.26100.1" {
		t.Errorf("kernel_version %+v", f)
	}
	if f := fields["half"]; f.Filled != 2 || f.Pct != 40 || f.Example != "true" {
		t.Errorf("half %+v", f)
	}
	if f := fields["tags[]"]; f.Filled != 4 || f.Example != "a" {
		t.Errorf("tags %+v", f)
	}
	if _, ok := fields["deep.a.b"]; !ok {
		t.Errorf("depth-3 object path missing: %v", s.Fields)
	}
	for _, k := range []string{"empty", "none", "list0[]", "deep.a.b.c"} {
		if _, ok := fields[k]; ok {
			t.Errorf("%s must not be counted", k)
		}
	}
	for i := 1; i < len(s.Fields); i++ {
		if s.Fields[i-1].Field > s.Fields[i].Field {
			t.Fatal("fields not sorted")
		}
	}
	if len(s.Samples) != 3 || !strings.Contains(string(s.Samples[0]), `"client_secret_thing":"[redacted]"`) {
		t.Fatalf("samples %s", s.Samples)
	}
	// Restore is ignored once the capability has run.
	c.Restore(saved)
	if c.Snapshot().Count != 5 {
		t.Fatal("restore after run must be ignored")
	}
}

// Review F2-6: extension attributes carry their secret in name/value(s).
func TestRedactSecretExtensionAttributes(t *testing.T) {
	raw := `{"id":"1","extensionAttributes":[
		{"definitionId":"1","name":"LAPS Password","values":["hunter2"]},
		{"definitionId":"2","name":"FileVault Recovery Key","value":"ABCD-EFGH"},
		{"name":"api token","values":["tk-999"]},
		{"name":"Device PIN","value":"1234"},
		{"name":"Department","values":["Finance"]},
		{"name":"Shipping zone","value":"EU"}],
		"extension_attributes":[{"id":5,"name":"Client Secret","type":"String","value":"cs"}]}`
	out := string(RedactJSON(json.RawMessage(raw)))
	for _, secret := range []string{"hunter2", "ABCD-EFGH", "tk-999", "1234", `"cs"`} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %s kept: %s", secret, out)
		}
	}
	for _, keep := range []string{"Finance", "EU", "LAPS Password"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("%s removed: %s", keep, out)
		}
	}
	c := NewCapability("inventory", "Inventory", "x")
	c.Observe(json.RawMessage(raw))
	b, _ := json.Marshal(c.Snapshot())
	if strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "ABCD-EFGH") {
		t.Fatalf("secret in capability status: %s", b)
	}
}
