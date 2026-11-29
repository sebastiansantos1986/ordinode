package plist

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

// buildBplist assembles a binary plist from pre-encoded objects (object i
// is objs[i]; refs are 1 byte) with the given top object.
func buildBplist(objs [][]byte, top int) []byte {
	out := []byte(bplistMagic)
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = len(out)
		out = append(out, o...)
	}
	tableOff := len(out)
	for _, off := range offsets {
		out = append(out, byte(off>>8), byte(off))
	}
	trailer := make([]byte, 32)
	trailer[6] = 2 // offset int size
	trailer[7] = 1 // ref size
	binary.BigEndian.PutUint64(trailer[8:], uint64(len(objs)))
	binary.BigEndian.PutUint64(trailer[16:], uint64(top))
	binary.BigEndian.PutUint64(trailer[24:], uint64(tableOff))
	return append(out, trailer...)
}

func f64(f float64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, math.Float64bits(f))
	return b
}

func TestBinaryMisc(t *testing.T) {
	var got map[string]any
	if err := Unmarshal(readFixture(t, "misc.bplist"), &got); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 20)
	for i := range data {
		data[i] = byte(i)
	}
	want := map[string]any{
		"Big":   uint64(math.MaxUint64),
		"Neg":   int64(-42),
		"Small": int64(7),
		"U16":   "héllo ✓ 😀",
		"Arr":   []any{int64(1), "two", []any{3.5, true}},
		"Empty": map[string]any{},
		"Data":  data,
		"When":  time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		"Real":  1.25,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
}

func TestBinaryHandBuilt(t *testing.T) {
	type S struct {
		Name  string
		Count int32
		Ok    bool
		F     float32
		When  time.Time
		Null  string
		Lst   []int
		UID   uint64
	}
	objs := [][]byte{
		// 0: dict with 8 entries: keys 1..8, values 9..16
		{0xD8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		append([]byte{0x54}, "Name"...),
		append([]byte{0x55}, "Count"...),
		append([]byte{0x52}, "Ok"...),
		append([]byte{0x51}, "F"...),
		append([]byte{0x54}, "When"...),
		append([]byte{0x54}, "Null"...),
		append([]byte{0x53}, "Lst"...),
		append([]byte{0x53}, "UID"...),
		// 9: UTF-16 string "hé" with extended length marker (0x6F, int 0x10 2)
		{0x6F, 0x10, 0x02, 0x00, 'h', 0x00, 0xE9},
		{0x11, 0x01, 0x00},                 // 10: int16 256
		{0x09},                             // 11: true
		{0x22, 0x3F, 0xC0, 0x00, 0x00},     // 12: float32 1.5
		append([]byte{0x33}, f64(60.5)...), // 13: date 2001-01-01T00:01:00.5Z
		{0x00},                             // 14: null
		{0xA2, 10, 10},                     // 15: array [256, 256] (shared refs)
		{0x81, 0x01, 0x02},                 // 16: UID 258
	}
	var s S
	s.Null = "untouched"
	if err := Unmarshal(buildBplist(objs, 0), &s); err != nil {
		t.Fatal(err)
	}
	want := S{Name: "hé", Count: 256, Ok: true, F: 1.5,
		When: time.Date(2001, 1, 1, 0, 1, 0, 500_000_000, time.UTC), Null: "untouched",
		Lst: []int{256, 256}, UID: 258}
	if !reflect.DeepEqual(s, want) {
		t.Errorf("got  %+v\nwant %+v", s, want)
	}
}

func TestBinaryErrors(t *testing.T) {
	str := append([]byte{0x51}, 'k')
	tests := map[string][]byte{
		"magic only":        []byte("bplist00"),
		"other version":     []byte("bplist15" + string(make([]byte, 40))),
		"zero objects":      buildBplist(nil, 0),
		"top out of range":  buildBplist([][]byte{{0x09}}, 5),
		"unknown marker":    buildBplist([][]byte{{0x70}}, 0),
		"truncated int":     buildBplist([][]byte{{0x13, 0x00}}, 0),
		"bad ref":           buildBplist([][]byte{{0xA1, 0x07}}, 0),
		"cycle":             buildBplist([][]byte{{0xA1, 0x00}}, 0),
		"non-string key":    buildBplist([][]byte{{0xD1, 1, 1}, {0x10, 0x01}}, 0),
		"huge string len":   buildBplist([][]byte{{0x5F, 0x13, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}, 0),
		"huge array len":    buildBplist([][]byte{{0xAF, 0x13, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}, 0),
		"huge dict len":     buildBplist([][]byte{{0xDF, 0x13, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, str}, 0),
		"bad length marker": buildBplist([][]byte{{0x5F, 0x20, 0x01}}, 0),
		"nan date":          buildBplist([][]byte{append([]byte{0x33}, f64(math.NaN())...)}, 0),
	}
	// Corrupt trailer: offset table beyond file.
	bad := buildBplist([][]byte{{0x09}}, 0)
	binary.BigEndian.PutUint64(bad[len(bad)-8:], 1<<40)
	tests["table offset out of range"] = bad
	bad2 := buildBplist([][]byte{{0x09}}, 0)
	bad2[len(bad2)-32+6] = 0
	tests["zero offset size"] = bad2
	bad3 := buildBplist([][]byte{{0x09}}, 0)
	binary.BigEndian.PutUint64(bad3[len(bad3)-24:], 1<<62)
	tests["object count too large"] = bad3

	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			var v any
			err := Unmarshal(in, &v)
			if !errors.Is(err, ErrBinaryPlist) {
				t.Errorf("want ErrBinaryPlist, got %v (v=%#v)", err, v)
			}
		})
	}
}

// Exponential fan-out through shared references must be bounded.
func TestBinaryReferenceBomb(t *testing.T) {
	// obj i is an array of 8 refs to obj i+1; last is a true.
	const levels = 12
	var objs [][]byte
	for i := 0; i < levels; i++ {
		n := byte(i + 1)
		objs = append(objs, []byte{0xA8, n, n, n, n, n, n, n, n})
	}
	objs = append(objs, []byte{0x09})
	var v any
	if err := Unmarshal(buildBplist(objs, 0), &v); !errors.Is(err, ErrBinaryPlist) {
		t.Errorf("want ErrBinaryPlist, got %v", err)
	}
}

func TestBinaryTypeMismatch(t *testing.T) {
	var n int
	err := Unmarshal(readFixture(t, "authenticate.bplist"), &n)
	var te *UnmarshalTypeError
	if !errors.As(err, &te) {
		t.Errorf("want UnmarshalTypeError, got %v", err)
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, n := range []string{"authenticate.plist", "tokenupdate.bplist", "misc.bplist"} {
		b, err := readFixtureF(n)
		if err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte("<plist><dict><key>a</key><array><integer>1</integer></array></dict></plist>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var v any
		if err := Unmarshal(data, &v); err != nil {
			return
		}
		b, err := Marshal(v)
		if err != nil {
			return // e.g. nil elements from binary null in arrays
		}
		var w any
		if err := Unmarshal(b, &w); err != nil {
			t.Fatalf("re-decode of marshaled output failed: %v\n%s", err, b)
		}
	})
}

func readFixtureF(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join("testdata", name))
}

// buildAmplifiedBplist returns a binary plist whose top object is an array
// of n references (2-byte refs) to a single data object of size bytes.
func buildAmplifiedBplist(n, size int) []byte {
	out := []byte(bplistMagic)
	dataOff := len(out)
	// data object: 0x4F, int marker 0x12 (4-byte length), length, payload
	out = append(out, 0x4F, 0x12, byte(size>>24), byte(size>>16), byte(size>>8), byte(size))
	out = append(out, make([]byte, size)...)
	arrOff := len(out)
	out = append(out, 0xAF, 0x11, byte(n>>8), byte(n))
	for i := 0; i < n; i++ {
		out = append(out, 0, 0) // ref to object 0
	}
	tableOff := len(out)
	for _, off := range []int{dataOff, arrOff} {
		out = binary.BigEndian.AppendUint32(out, uint32(off))
	}
	trailer := make([]byte, 32)
	trailer[6] = 4
	trailer[7] = 2
	binary.BigEndian.PutUint64(trailer[8:], 2)
	binary.BigEndian.PutUint64(trailer[16:], 1)
	binary.BigEndian.PutUint64(trailer[24:], uint64(tableOff))
	return append(out, trailer...)
}

// Many references to one large object must not amplify ~1 MiB of input into
// gigabytes of decoded output.
func TestBinaryDecodedSizeAmplification(t *testing.T) {
	in := buildAmplifiedBplist(2000, 1<<20)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var v any
	err := Unmarshal(in, &v)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrBinaryPlist) {
		t.Errorf("want ErrBinaryPlist, got %v", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 64<<20 {
		t.Errorf("decoding allocated %d MiB for a %d KiB input", got>>20, len(in)>>10)
	}
	// A few references to a large object are still fine.
	v = nil
	if err := Unmarshal(buildAmplifiedBplist(3, 1<<20), &v); err != nil {
		t.Fatalf("legit shared refs: %v", err)
	}
	if a, ok := v.([]any); !ok || len(a) != 3 || len(a[2].([]byte)) != 1<<20 {
		t.Fatalf("unexpected decode %T", v)
	}
}
