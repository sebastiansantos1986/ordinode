package jamf

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// The file holds a computers-inventory page; records are exactly what the
// live connector's normalization produces, and the file is re-read on
// every Collect.
func TestFileConnector(t *testing.T) {
	raw, err := os.ReadFile("testdata/computer.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := NormalizeComputer(raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "jamf.json")
	page := `{"totalCount": 2, "results": [` + string(raw) + `, "not an object"]}`
	if err := os.WriteFile(path, []byte(page), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := NewFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind() != core.SourceJamf || !strings.HasSuffix(c.Label(), "(file)") {
		t.Fatal(c.Kind(), c.Label())
	}
	var progress []string
	recs, err := c.Collect(context.Background(), false, func(s string) { progress = append(progress, s) })
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || !reflect.DeepEqual(recs[0], want) {
		t.Fatalf("records = %+v", recs)
	}
	if recs[0].SerialNumber != "C02XYZ123" || !recs[0].AppsCollected || recs[0].Raw == nil {
		t.Fatalf("record = %+v", recs[0])
	}
	caps := c.Capabilities()
	if len(caps) != 1 || caps[0].State != core.SourceStateOK || caps[0].Count != 1 || !strings.Contains(caps[0].SyncMode, "jamf.json") {
		t.Fatalf("caps = %+v", caps)
	}
	if b, _ := json.Marshal(caps); strings.Contains(string(b), "PERSONAL-RECOVERY-KEY") {
		t.Fatal("secret in capability samples")
	}

	// A bare array works too, and changes are picked up.
	if err := os.WriteFile(path, []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	if recs, err := c.Collect(context.Background(), true, nil); err != nil || len(recs) != 0 {
		t.Fatal(recs, err)
	}
	// Errors: missing file, not JSON, no results.
	for content, msg := range map[string]string{"": "does not exist", "{": "not a JSON object", `{"x": 1}`: `no "results"`, `{"results": 3}`: "not a JSON array"} {
		os.Remove(path)
		if content != "" {
			os.WriteFile(path, []byte(content), 0o644)
		}
		if _, err := c.Collect(context.Background(), false, nil); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: err = %v", content, err)
		}
		if c.Capabilities()[0].State != core.SourceStateError {
			t.Errorf("%q: state %s", content, c.Capabilities()[0].State)
		}
	}
	if _, err := NewFile("relative.json"); err == nil {
		t.Fatal("relative path accepted")
	}
}
