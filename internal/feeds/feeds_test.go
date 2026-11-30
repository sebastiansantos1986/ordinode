package feeds

import (
	"context"
	"os"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// Skeleton tests: they exercise the contract and skip while the package is
// an architect stub. Module M1 replaces them with the required tests listed
// in doc.go.

func TestParseSOFAFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/sofa-macos-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	sofa, err := ParseSOFA(data)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
	if sofa[26].Latest != "26.7.3" {
		t.Fatalf("latest 26 = %q", sofa[26].Latest)
	}
	if got := MacCVEsFor("26.7.3", sofa); len(got) != 0 {
		t.Fatalf("current Mac has %d CVEs", len(got))
	}
	if got := MacCVEsFor("12.7.6", sofa); got != nil {
		t.Fatal("unknown major must be nil")
	}
}

func TestDisabledNeverRefreshes(t *testing.T) {
	s, err := New(Config{Enabled: false})
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if s.Ready() || s.Due() {
		t.Fatal("disabled feeds must be neither ready nor due")
	}
}
