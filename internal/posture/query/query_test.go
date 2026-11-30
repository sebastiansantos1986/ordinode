package query

import (
	"errors"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestErrorWrapsInvalid(t *testing.T) {
	err := error(&Error{Msg: "Expected an operator", Position: 4})
	if !errors.Is(err, core.ErrInvalid) || err.Error() != "Expected an operator (at character 5)" {
		t.Fatal(err)
	}
}

func TestParseAndRun(t *testing.T) {
	q, err := Parse(`e/ Device f/ Platform = windows f/ LastSeenAt < 7d`)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-48 * time.Hour)
	devices := []core.FleetDevice{
		{ID: "a", Platform: "windows", LastCheckIn: &seen},
		{ID: "b", Platform: "macos", LastCheckIn: &seen},
	}
	if got := Run(q, devices, now); len(got) != 1 || got[0] != 0 {
		t.Fatalf("Run = %v", got)
	}
}
