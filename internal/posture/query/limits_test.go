package query

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Review F2-1: valueStop rescanned a whitespace run from every position,
// so a long run of spaces made Parse quadratic (150 KB took ~15 s).
func TestValueStopLinearOnLongWhitespace(t *testing.T) {
	in := []rune("a" + strings.Repeat(" ", 400_000) + "x")
	start := time.Now()
	if got := valueStop(in, 0); got != -1 {
		t.Fatalf("valueStop = %d", got)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("valueStop over 400k spaces took %v (quadratic)", d)
	}
	// Semantics unchanged: whitespace before a term still stops the value.
	in = []rune("abc   f/ Name = x")
	if got := valueStop(in, 0); got != 3 {
		t.Fatalf("stop = %d, want 3", got)
	}
	in = []rune("abc    or  f/ Name = x")
	if got := valueStop(in, 0); got != 3 {
		t.Fatalf("stop before OR = %d, want 3", got)
	}
}

func TestParseRejectsOversizedQueryQuickly(t *testing.T) {
	for _, q := range []string{
		"e/ Device f/ Name = a" + strings.Repeat(" ", 1<<20) + "x",
		"e/ Device " + strings.Repeat("(", 1<<19) + "f/ Name = a" + strings.Repeat(")", 1<<19),
	} {
		start := time.Now()
		_, err := Parse(q)
		if err == nil || !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "too long") {
			t.Fatalf("err = %v", err)
		}
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Fatalf("1 MB query took %v", d)
		}
	}
	ok := "e/ Device f/ Name = a" + strings.Repeat(" ", MaxQueryLength-30) + "x"
	if _, err := Parse(ok); err != nil {
		t.Fatalf("query under the limit: %v", err)
	}
	start := time.Now()
	if _, err := Parse("e/ Device f/ Name = a" + strings.Repeat(" ", MaxQueryLength) + "x"); err == nil {
		t.Fatal("query over the limit accepted")
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("took %v", d)
	}
}

func TestParseAndRunHonourContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ParseContext(ctx, "e/ Device f/ Platform = windows"); !errors.Is(err, context.Canceled) {
		t.Fatalf("parse err = %v", err)
	}
	q, err := Parse("e/ Device f/ Platform = windows")
	if err != nil {
		t.Fatal(err)
	}
	devices := make([]core.FleetDevice, 5000)
	if _, err := RunContext(ctx, q, devices, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("run err = %v", err)
	}
	got, err := RunContext(context.Background(), q, []core.FleetDevice{fleetDevice("A", nil)}, now)
	if err != nil || len(got) != 1 {
		t.Fatalf("run = %v %v", got, err)
	}
}

func BenchmarkParseOneMegabyte(b *testing.B) {
	q := "e/ Device f/ Name = a" + strings.Repeat(" ", 1<<20) + "x"
	for i := 0; i < b.N; i++ {
		if _, err := Parse(q); err == nil {
			b.Fatal("accepted")
		}
	}
}

func BenchmarkParseMaxLengthWhitespace(b *testing.B) {
	q := "e/ Device f/ Name = a" + strings.Repeat(" ", MaxQueryLength-30) + "x"
	for i := 0; i < b.N; i++ {
		if _, err := Parse(q); err != nil {
			b.Fatal(err)
		}
	}
}
