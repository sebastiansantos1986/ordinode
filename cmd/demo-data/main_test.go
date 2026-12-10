package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/demodata"
)

func clock(s string) func() time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return func() time.Time { return t }
}

func runOK(t *testing.T, now func() time.Time, args ...string) {
	t.Helper()
	if err := run(args, io.Discard, now); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
}

func meta(t *testing.T, dir string) *demodata.Meta {
	t.Helper()
	m, err := demodata.ReadMeta(dir)
	if err != nil || m == nil {
		t.Fatal(m, err)
	}
	return m
}

func TestModes(t *testing.T) {
	now := clock("2026-12-10T05:30:00Z")
	dir := t.TempDir()
	if err := run([]string{"-out", dir, "-advance"}, io.Discard, now); err == nil {
		t.Fatal("-advance without a previous run accepted")
	}
	runOK(t, now, "-out", dir, "-seed", "42", "-start", "2026-12-01")
	if m := meta(t, dir); m.Day != 0 || m.Seed != 42 || m.Start != "2026-12-01" {
		t.Fatalf("%+v", m)
	}
	runOK(t, now, "-out", dir, "-advance")
	runOK(t, now, "-out", dir, "-advance")
	if m := meta(t, dir); m.Day != 2 || m.Seed != 42 {
		t.Fatalf("%+v", m)
	}
	advanced, _ := os.ReadFile(filepath.Join(dir, demodata.CrowdStrikeFile))

	// -day 2 elsewhere gives the same files.
	other := t.TempDir()
	runOK(t, now, "-out", other, "-seed", "42", "-start", "2026-12-01", "-day", "2")
	direct, _ := os.ReadFile(filepath.Join(other, demodata.CrowdStrikeFile))
	if !bytes.Equal(advanced, direct) {
		t.Fatal("-advance twice != -day 2")
	}

	// -today: days since start, idempotent.
	runOK(t, now, "-out", dir, "-today")
	runOK(t, now, "-out", dir, "-today")
	if m := meta(t, dir); m.Day != 9 {
		t.Fatalf("today: %+v", m)
	}
	// A conflicting seed is refused while continuing a fleet.
	if err := run([]string{"-out", dir, "-today", "-seed", "1"}, io.Discard, now); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatal(err)
	}
	if err := run([]string{"-out", dir, "-day", "1", "-advance"}, io.Discard, now); err == nil {
		t.Fatal("two modes accepted")
	}
	if err := run([]string{"-seed", "1"}, io.Discard, now); err == nil {
		t.Fatal("missing -out accepted")
	}
}

// Without -start and without a previous run, day 0 is today (UTC).
func TestDefaultStart(t *testing.T) {
	dir := t.TempDir()
	runOK(t, clock("2026-12-10T23:59:00-05:00"), "-out", dir, "-q")
	if m := meta(t, dir); m.Start != "2026-12-11" || m.Day != 0 {
		t.Fatalf("%+v", m)
	}
}
