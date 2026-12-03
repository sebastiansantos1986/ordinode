package posture

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestEncryption(t *testing.T) {
	y, n := true, false
	devs := []core.FleetDevice{
		{ID: "m1", Hostname: "mac-ok", Platform: "macos", Encrypted: &y, Sources: map[core.SourceKind]core.SourcePresence{core.SourceJamf: {Encrypted: &y, EncryptionState: "encrypted"}, core.SourceIntune: {Encrypted: &y}}},
		{ID: "m2", Hostname: "mac-bad", Platform: "macos", Encrypted: &n, Sources: map[core.SourceKind]core.SourcePresence{core.SourceJamf: {Encrypted: &n, EncryptionState: "not_encrypted"}}},
		{ID: "m3", Hostname: "mac-going", Platform: "macos", Encrypted: &n, Sources: map[core.SourceKind]core.SourcePresence{core.SourceJamf: {Encrypted: &n, EncryptionState: "encrypting"}}},
		{ID: "m4", Hostname: "mac-split", Platform: "macos", Encrypted: &y, Sources: map[core.SourceKind]core.SourcePresence{core.SourceJamf: {Encrypted: &y, EncryptionState: "encrypted"}, core.SourceIntune: {Encrypted: &n}}},
		{ID: "w1", Hostname: "pc-ok", Platform: "windows", Encrypted: &y, Sources: map[core.SourceKind]core.SourcePresence{core.SourceIntune: {Encrypted: &y}}},
		{ID: "w2", Hostname: "pc-unknown", Platform: "windows", Sources: map[core.SourceKind]core.SourcePresence{core.SourceCrowdStrike: {}}},
	}
	r, err := Encryption(devs, EncryptionQuery{})
	if err != nil {
		t.Fatal(err)
	}
	a := r.All
	if a.Total != 6 || a.Encrypted != 3 || a.NotEncrypted != 1 || a.InProgress != 1 || a.Unknown != 1 || a.Disagree != 1 || a.Pct == nil || *a.Pct != 60 {
		t.Fatalf("all %+v pct %v", a, *a.Pct)
	}
	if r.Rows[0].Computer != "mac-split" || r.Rows[1].Computer != "mac-bad" {
		t.Fatalf("order %v %v", r.Rows[0].Computer, r.Rows[1].Computer)
	}
	if r.BySource[core.SourceJamf].Total != 4 || r.BySource[core.SourceIntune].NotEncrypted != 1 {
		t.Fatalf("by source %+v %+v", r.BySource[core.SourceJamf], r.BySource[core.SourceIntune])
	}
	for q, want := range map[EncryptionQuery]int{{Status: "not_encrypted"}: 1, {Status: "disagree"}: 1, {Platform: "windows"}: 2, {Source: "intune"}: 3, {Search: "pc-"}: 2, {Status: "in_progress"}: 1} {
		r, _ := Encryption(devs, q)
		if r.Total != want {
			t.Errorf("%+v: %d, want %d", q, r.Total, want)
		}
	}
	var buf bytes.Buffer
	if err := WriteEncryptionCSV(devs, EncryptionQuery{Status: "disagree"}, nil, &buf); err != nil || !strings.Contains(buf.String(), "mac-split,,macOS,,,FileVault,Encrypted,Encrypted,Not encrypted,Yes") {
		t.Fatalf("csv %q %v", buf.String(), err)
	}
	if _, err := Encryption(devs, EncryptionQuery{Status: "bogus"}); err == nil {
		t.Fatal("bad status accepted")
	}
}
