package commands

import (
	"math"
	"testing"
	"time"
)

func TestAsBool(t *testing.T) {
	tests := []struct {
		in     any
		want   bool
		wantOK bool
	}{
		{true, true, true}, {false, false, true},
		{int64(1), true, true}, {int64(0), false, true}, {uint64(2), true, true},
		{1.0, true, true}, {0.0, false, true},
		{"true", true, true}, {"YES", true, true}, {"0", false, true}, {"no", false, true},
		{"maybe", false, false}, {nil, false, false}, {[]any{}, false, false},
	}
	for _, tc := range tests {
		got, ok := asBool(tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("asBool(%#v) = %v,%v want %v,%v", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestAsInt64(t *testing.T) {
	tests := []struct {
		in     any
		want   int64
		wantOK bool
	}{
		{int64(5), 5, true}, {uint64(7), 7, true}, {uint64(math.MaxUint64), 0, false},
		{3.6, 4, true}, {"42", 42, true}, {" 1.5e3 ", 1500, true}, {int(9), 9, true},
		{"x", 0, false}, {true, 0, false}, {nil, 0, false}, {math.NaN(), 0, false}, {1e300, 0, false},
	}
	for _, tc := range tests {
		got, ok := asInt64(tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("asInt64(%#v) = %v,%v want %v,%v", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestGBToBytes(t *testing.T) {
	tests := []struct {
		in     any
		want   int64
		wantOK bool
	}{
		{494.38, 494_380_000_000, true},
		{int64(256), 256_000_000_000, true},
		{"1.5", 1_500_000_000, true},
		{0.0, 0, true},
		{-1.0, 0, false},
		{"abc", 0, false},
		{1e20, 0, false},
	}
	for _, tc := range tests {
		got, ok := gbToBytes(tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("gbToBytes(%#v) = %v,%v want %v,%v", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestAsString(t *testing.T) {
	tests := []struct {
		in     any
		want   string
		wantOK bool
	}{
		{"a", "a", true}, {int64(14), "14", true}, {14.5, "14.5", true},
		{true, "", false}, {nil, "", false}, {[]byte("x"), "", false},
	}
	for _, tc := range tests {
		got, ok := asString(tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("asString(%#v) = %q,%v", tc.in, got, ok)
		}
	}
}

func TestAsStrings(t *testing.T) {
	if got := asStrings("a"); len(got) != 1 || got[0] != "a" {
		t.Error(got)
	}
	if got := asStrings(""); got != nil {
		t.Error(got)
	}
	if got := asStrings([]any{"a", "", int64(1), true}); len(got) != 2 || got[1] != "1" {
		t.Error(got)
	}
	if got := asStrings([]string{"x", "y"}); len(got) != 2 {
		t.Error(got)
	}
	if got := asStrings(5); got != nil {
		t.Error(got)
	}
}

func TestRender(t *testing.T) {
	ts := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		in   any
		want string
	}{
		{"s", "s"}, {true, "true"}, {int64(3), "3"}, {2.5, "2.5"}, {[]byte("hi"), "aGk="},
		{ts, "2024-06-01T12:00:00Z"}, {nil, ""},
		{map[string]any{"b": int64(2), "a": true}, "map[a:true b:2]"},
		{[]any{"x", int64(1)}, "[x 1]"},
	}
	for _, tc := range tests {
		if got := render(tc.in); got != tc.want {
			t.Errorf("render(%#v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
