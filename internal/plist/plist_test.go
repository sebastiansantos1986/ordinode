package plist

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- helpers ----------

func wrap(body string) []byte {
	return []byte(xmlHeader + body + "\n</plist>\n")
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal(%T): %v", v, err)
	}
	return b
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---------- types used in tests ----------

type Inner struct {
	Name  string
	Count int `plist:"count"`
}

type Base struct {
	ID      string `plist:"ID"`
	Shadow  string `plist:"Shadow"`
	Version int
}

type base2 struct {
	Hidden string
	Extra  string
}

type AllTypes struct {
	S       string            `plist:"S"`
	B       bool              `plist:"B"`
	I       int               `plist:"I"`
	I8      int8              `plist:"I8"`
	I16     int16             `plist:"I16"`
	I32     int32             `plist:"I32"`
	I64     int64             `plist:"I64"`
	U       uint              `plist:"U"`
	U8      uint8             `plist:"U8"`
	U16     uint16            `plist:"U16"`
	U32     uint32            `plist:"U32"`
	U64     uint64            `plist:"U64"`
	F32     float32           `plist:"F32"`
	F64     float64           `plist:"F64"`
	T       time.Time         `plist:"T"`
	Data    []byte            `plist:"Data"`
	Strs    []string          `plist:"Strs"`
	Arr     [3]int            `plist:"Arr"`
	Inner   Inner             `plist:"Inner"`
	PInner  *Inner            `plist:"PInner"`
	Inners  []Inner           `plist:"Inners"`
	Map     map[string]int    `plist:"Map"`
	MapAny  map[string]any    `plist:"MapAny"`
	Any     any               `plist:"Any"`
	PStr    *string           `plist:"PStr"`
	PBool   *bool             `plist:"PBool"`
	Nested  map[string][]bool `plist:"Nested"`
	Untag   string
	Skipped string `plist:"-"`
	private string //nolint:unused
}

type Embedding struct {
	Base
	*base2
	Shadow string `plist:"Shadow"` // shallower wins over Base.Shadow
	Own    string
}

type Omit struct {
	S   string         `plist:"S,omitempty"`
	B   bool           `plist:"B,omitempty"`
	I   int            `plist:"I,omitempty"`
	U   uint           `plist:"U,omitempty"`
	F   float64        `plist:"F,omitempty"`
	T   time.Time      `plist:"T,omitempty"`
	D   []byte         `plist:"D,omitempty"`
	L   []string       `plist:"L,omitempty"`
	M   map[string]int `plist:"M,omitempty"`
	P   *int           `plist:"P,omitempty"`
	A   any            `plist:"A,omitempty"`
	GoN string         `plist:",omitempty"`
	Kep int            `plist:"Kept"`
	NP  *string        // nil pointer always omitted
}

type Status string

type Named struct {
	Status Status            `plist:"Status"`
	Codes  map[Status]uint16 `plist:"Codes"`
}

// ---------- Marshal ----------

func TestMarshalExactOutput(t *testing.T) {
	v := struct {
		Command struct {
			RequestType string
			Queries     []string
		}
		CommandUUID string
		Empty       []int
		EmptyMap    map[string]string
		Flag        bool
	}{CommandUUID: "abc"}
	v.Command.RequestType = "DeviceInformation"
	v.Command.Queries = []string{"UDID", "OSVersion"}
	want := xmlHeader + `<dict>
	<key>Command</key>
	<dict>
		<key>RequestType</key>
		<string>DeviceInformation</string>
		<key>Queries</key>
		<array>
			<string>UDID</string>
			<string>OSVersion</string>
		</array>
	</dict>
	<key>CommandUUID</key>
	<string>abc</string>
	<key>Empty</key>
	<array/>
	<key>EmptyMap</key>
	<dict/>
	<key>Flag</key>
	<false/>
</dict>
</plist>
`
	got := string(mustMarshal(t, v))
	if got != want {
		t.Errorf("Marshal output mismatch\n got:\n%s\nwant:\n%s", got, want)
	}
}

func TestMarshalScalars(t *testing.T) {
	ts := time.Date(2024, 4, 2, 11, 15, 42, 999, time.FixedZone("CEST", 2*3600))
	tests := []struct {
		name string
		in   any
		want string
	}{
		{"string", "hi", "<string>hi</string>"},
		{"empty string", "", "<string></string>"},
		{"escape", `a<b & c>"d'`, "<string>a&lt;b &amp; c&gt;\"d'</string>"},
		{"newline kept, cr ref", "a\nb\r\tc", "<string>a\nb&#xD;\tc</string>"},
		{"control char replaced", "a\x01b", "<string>a�b</string>"},
		{"invalid utf8 replaced", "a\xffb", "<string>a�b</string>"},
		{"unicode", "Jane’s ✓ 😀", "<string>Jane’s ✓ 😀</string>"},
		{"true", true, "<true/>"},
		{"false", false, "<false/>"},
		{"int", -42, "<integer>-42</integer>"},
		{"int64 min", int64(math.MinInt64), "<integer>-9223372036854775808</integer>"},
		{"uint64 max", uint64(math.MaxUint64), "<integer>18446744073709551615</integer>"},
		{"uint8", uint8(255), "<integer>255</integer>"},
		{"float", 3.5, "<real>3.5</real>"},
		{"float integral", 2.0, "<real>2</real>"},
		{"float32", float32(0.1), "<real>0.1</real>"},
		{"nan", math.NaN(), "<real>nan</real>"},
		{"+inf", math.Inf(1), "<real>+infinity</real>"},
		{"-inf", math.Inf(-1), "<real>-infinity</real>"},
		{"date utc second precision", ts, "<date>2024-04-02T09:15:42Z</date>"},
		{"data", []byte("hello"), "<data>aGVsbG8=</data>"},
		{"empty data", []byte{}, "<data></data>"},
		{"pointer", func() *int { i := 5; return &i }(), "<integer>5</integer>"},
		{"named string", Status("Idle"), "<string>Idle</string>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := string(mustMarshal(t, tt.in))
			want := xmlHeader + tt.want + "\n</plist>\n"
			if got != want {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestMarshalErrors(t *testing.T) {
	var nilPtr *Inner
	tests := []struct {
		name string
		in   any
	}{
		{"nil", nil},
		{"nil pointer", nilPtr},
		{"chan", make(chan int)},
		{"func field", struct{ F func() }{F: func() {}}},
		{"int map key", map[int]string{1: "a"}},
		{"nil in array", []any{1, nil}},
		{"complex", complex(1, 2)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Marshal(tt.in); err == nil {
				t.Errorf("Marshal(%#v): expected error", tt.in)
			}
		})
	}
}

func TestMarshalCycle(t *testing.T) {
	type node struct {
		Next *node
	}
	n := &node{}
	n.Next = n
	if _, err := Marshal(n); err == nil {
		t.Fatal("expected error for cyclic value")
	}
}

func TestMarshalMapSortedAndNilOmitted(t *testing.T) {
	got := string(mustMarshal(t, map[string]any{"b": 1, "a": "x", "c": nil, "A": true}))
	want := xmlHeader + `<dict>
	<key>A</key>
	<true/>
	<key>a</key>
	<string>x</string>
	<key>b</key>
	<integer>1</integer>
</dict>
</plist>
`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestMarshalKeyEscaped(t *testing.T) {
	got := string(mustMarshal(t, map[string]string{"a<&>b": "v"}))
	if !strings.Contains(got, "<key>a&lt;&amp;&gt;b</key>") {
		t.Errorf("key not escaped:\n%s", got)
	}
	var back map[string]string
	if err := Unmarshal([]byte(got), &back); err != nil || back["a<&>b"] != "v" {
		t.Errorf("round trip: %v %v", back, err)
	}
}

func TestMarshalOutputIsValidXML(t *testing.T) {
	b := mustMarshal(t, map[string]any{"x": "<&>]]>", "y": []any{1, 2.5, "z"}})
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		_, err := d.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("invalid XML: %v\n%s", err, b)
		}
	}
}

func TestOmitEmpty(t *testing.T) {
	got := string(mustMarshal(t, Omit{}))
	want := xmlHeader + `<dict>
	<key>Kept</key>
	<integer>0</integer>
</dict>
</plist>
`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}

	p := 0
	full := Omit{S: "s", B: true, I: -1, U: 1, F: 0.5, T: time.Unix(0, 0), D: []byte{0}, L: []string{""},
		M: map[string]int{"k": 0}, P: &p, A: 0, GoN: "g", Kep: 1}
	out := string(mustMarshal(t, full))
	for _, k := range []string{"S", "B", "I", "U", "F", "T", "D", "L", "M", "P", "A", "GoN", "Kept"} {
		if !strings.Contains(out, "<key>"+k+"</key>") {
			t.Errorf("key %s missing from\n%s", k, out)
		}
	}
	if strings.Contains(out, "<key>NP</key>") {
		t.Error("nil pointer field should be omitted")
	}
	var back Omit
	if err := Unmarshal([]byte(out), &back); err != nil {
		t.Fatal(err)
	}
	if back.P == nil || *back.P != 0 || back.A != int64(0) || !back.T.Equal(time.Unix(0, 0)) {
		t.Errorf("round trip mismatch: %+v", back)
	}
}

// ---------- round trips ----------

func fullValue() AllTypes {
	s := "pointed"
	bt := true
	return AllTypes{
		S: "str <&> ’", B: true,
		I: -1, I8: math.MinInt8, I16: math.MaxInt16, I32: math.MinInt32, I64: math.MaxInt64,
		U: 1, U8: math.MaxUint8, U16: math.MaxUint16, U32: math.MaxUint32, U64: math.MaxUint64,
		F32: 1.5, F64: -2.25e100,
		T:      time.Date(2024, 4, 2, 9, 15, 42, 0, time.UTC),
		Data:   []byte{0, 1, 2, 0xff, 0xfe},
		Strs:   []string{"a", "", "c"},
		Arr:    [3]int{1, 2, 3},
		Inner:  Inner{Name: "in", Count: 3},
		PInner: &Inner{Name: "p"},
		Inners: []Inner{{Name: "x"}, {Count: 9}},
		Map:    map[string]int{"one": 1, "two": 2},
		MapAny: map[string]any{
			"s": "v", "i": int64(-3), "u": uint64(math.MaxUint64), "f": 0.5, "b": false,
			"t": time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), "d": []byte("x"),
			"a": []any{"x", int64(1)}, "m": map[string]any{"k": "v"},
		},
		Any:    []any{map[string]any{"deep": []any{true}}},
		PStr:   &s,
		PBool:  &bt,
		Nested: map[string][]bool{"x": {true, false}},
		Untag:  "untagged",
	}
}

func TestRoundTripAllTypes(t *testing.T) {
	in := fullValue()
	in.Skipped = "must not appear"
	b := mustMarshal(t, in)
	if bytes.Contains(b, []byte("must not appear")) || bytes.Contains(b, []byte("Skipped")) {
		t.Errorf(`plist:"-" field was encoded`)
	}
	if !bytes.Contains(b, []byte("<key>Untag</key>")) {
		t.Errorf("untagged field should use Go name")
	}
	var out AllTypes
	if err := Unmarshal(b, &out); err != nil {
		t.Fatalf("Unmarshal: %v\n%s", err, b)
	}
	in.Skipped = ""
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch\n in: %#v\nout: %#v", in, out)
	}
}

func TestRoundTripGeneric(t *testing.T) {
	tests := []any{
		"s", true, int64(-5), uint64(math.MaxUint64), 1.25,
		time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC),
		[]byte("bytes"), []any{}, map[string]any{},
		[]any{int64(1), []any{"nested", map[string]any{"k": []byte{1}}}},
		map[string]any{"a": map[string]any{"b": map[string]any{"c": int64(1)}}},
	}
	for _, in := range tests {
		b := mustMarshal(t, in)
		var out any
		if err := Unmarshal(b, &out); err != nil {
			t.Fatalf("Unmarshal(%#v): %v", in, err)
		}
		if !reflect.DeepEqual(in, out) {
			t.Errorf("generic round trip: in %#v out %#v", in, out)
		}
	}
}

func TestEmbedded(t *testing.T) {
	in := Embedding{Base: Base{ID: "id", Shadow: "deep", Version: 2}, base2: &base2{Hidden: "h", Extra: "e"},
		Shadow: "top", Own: "own"}
	b := string(mustMarshal(t, in))
	for _, k := range []string{"ID", "Version", "Hidden", "Extra", "Own"} {
		if !strings.Contains(b, "<key>"+k+"</key>") {
			t.Errorf("embedded key %s missing:\n%s", k, b)
		}
	}
	if strings.Count(b, "<key>Shadow</key>") != 1 || !strings.Contains(b, "<string>top</string>") ||
		strings.Contains(b, "deep") {
		t.Errorf("shadowing wrong:\n%s", b)
	}
	if strings.Contains(b, "<key>Base</key>") {
		t.Errorf("embedded struct not flattened:\n%s", b)
	}
	// nil embedded pointer: its fields are skipped.
	in.base2 = nil
	b2 := string(mustMarshal(t, in))
	if strings.Contains(b2, "Hidden") {
		t.Errorf("nil embedded pointer fields encoded:\n%s", b2)
	}

	// decode: unexported embedded pointer cannot be allocated -> error names key.
	var out Embedding
	err := Unmarshal([]byte(b), &out)
	if err == nil || !strings.Contains(err.Error(), "Hidden") {
		t.Errorf("expected error for unexported embedded pointer, got %v", err)
	}
	// With it pre-allocated decoding works.
	out = Embedding{base2: &base2{}}
	if err := Unmarshal([]byte(b), &out); err != nil {
		t.Fatal(err)
	}
	if out.ID != "id" || out.Version != 2 || out.Shadow != "top" || out.Base.Shadow != "" ||
		out.Hidden != "h" || out.Extra != "e" || out.Own != "own" {
		t.Errorf("embedded decode: %+v %+v", out, out.base2)
	}
}

type EmbPtr struct {
	*Inner
	Top string
}

type Conflict struct {
	A
	B
}
type A struct{ X, OnlyA string }
type B struct{ X, OnlyB string }

type TaggedEmbed struct {
	Inner `plist:"Sub"`
}

func TestEmbeddedVariants(t *testing.T) {
	var e EmbPtr
	if err := Unmarshal(wrap("<dict><key>Name</key><string>n</string><key>Top</key><string>t</string></dict>"), &e); err != nil {
		t.Fatal(err)
	}
	if e.Inner == nil || e.Name != "n" || e.Top != "t" {
		t.Errorf("exported embedded pointer not allocated: %+v", e)
	}

	c := Conflict{A{X: "a", OnlyA: "oa"}, B{X: "b", OnlyB: "ob"}}
	b := string(mustMarshal(t, c))
	if strings.Contains(b, "<key>X</key>") || !strings.Contains(b, "OnlyA") || !strings.Contains(b, "OnlyB") {
		t.Errorf("ambiguous field should be dropped:\n%s", b)
	}

	te := TaggedEmbed{Inner{Name: "x"}}
	b = string(mustMarshal(t, te))
	if !strings.Contains(b, "<key>Sub</key>") || !strings.Contains(b, "<key>Name</key>") {
		t.Errorf("tagged embedded should nest:\n%s", b)
	}
	var te2 TaggedEmbed
	if err := Unmarshal([]byte(b), &te2); err != nil || te2.Name != "x" {
		t.Errorf("tagged embedded decode: %+v %v", te2, err)
	}
}

func TestNamedTypes(t *testing.T) {
	in := Named{Status: "NotNow", Codes: map[Status]uint16{"a": 1}}
	var out Named
	if err := Unmarshal(mustMarshal(t, in), &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("got %+v want %+v", out, in)
	}
}

// ---------- Unmarshal ----------

func TestUnmarshalTolerance(t *testing.T) {
	type msg struct {
		MessageType string
		Token       []byte
		N           int
	}
	want := msg{MessageType: "TokenUpdate", Token: []byte("hello world!"), N: 3}
	inputs := map[string]string{
		"canonical": xmlHeader + `<dict><key>MessageType</key><string>TokenUpdate</string>
<key>Token</key><data>aGVsbG8gd29ybGQh</data><key>N</key><integer>3</integer></dict></plist>`,
		"no header": `<plist version="1.0"><dict><key>MessageType</key><string>TokenUpdate</string>
<key>Token</key><data>aGVsbG8gd29ybGQh</data><key>N</key><integer>3</integer></dict></plist>`,
		"bare dict": `<dict><key>MessageType</key><string>TokenUpdate</string>
<key>Token</key><data>aGVsbG8gd29ybGQh</data><key>N</key><integer> 3 </integer></dict>`,
		"bom + comments + unknown keys + odd whitespace": "\xef\xbb\xbf" + `<?xml version="1.0" encoding="utf-8"?>
<!-- leading comment -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <!-- inside -->
  <dict>
    <key>Unknown</key>
    <dict><key>deep</key><array><true/><date>2024-01-01T00:00:00Z</date></array></dict>
    <key>MessageType</key><!-- c --><string>TokenUpdate</string>
    <key>Token</key>
    <data>
		aGVs bG8g
		d29y
		bGQh
    </data>
    <key>N</key><real>3.0</real>
    <key>AlsoUnknown</key><string/>
  </dict>
</plist>
<!-- trailing comment -->
`,
		"unpadded base64 and hex integer": `<dict><key>MessageType</key><string>TokenUpdate</string>
<key>Token</key><data>aGVsbG8gd29ybGQh</data><key>N</key><integer>0x3</integer></dict>`,
		"CRLF line endings": strings.ReplaceAll(xmlHeader, "\n", "\r\n") + "<dict>\r\n\t<key>MessageType</key>\r\n\t<string>TokenUpdate</string>\r\n<key>Token</key><data>aGVsbG8g\r\nd29ybGQh</data><key>N</key><integer>3</integer></dict></plist>\r\n",
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			var got msg
			if err := Unmarshal([]byte(in), &got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v want %+v", got, want)
			}
		})
	}
}

func TestUnmarshalMissingKeyLeavesField(t *testing.T) {
	v := struct{ A, B string }{"keepA", "keepB"}
	if err := Unmarshal(wrap("<dict><key>B</key><string>new</string></dict>"), &v); err != nil {
		t.Fatal(err)
	}
	if v.A != "keepA" || v.B != "new" {
		t.Errorf("got %+v", v)
	}
}

func TestUnmarshalCaseSensitive(t *testing.T) {
	v := struct{ UDID string }{}
	if err := Unmarshal(wrap("<dict><key>udid</key><string>x</string></dict>"), &v); err != nil {
		t.Fatal(err)
	}
	if v.UDID != "" {
		t.Errorf("keys must match case-sensitively, got %q", v.UDID)
	}
}

func TestUnmarshalScalarsIntoAny(t *testing.T) {
	tests := []struct {
		body string
		want any
	}{
		{"<string>a &amp; &lt;b&gt; &#x41;</string>", "a & <b> A"},
		{"<string><![CDATA[<raw>&]]></string>", "<raw>&"},
		{"<string/>", ""},
		{"<true/>", true},
		{"<false/>", false},
		{"<integer>-9223372036854775808</integer>", int64(math.MinInt64)},
		{"<integer>9223372036854775807</integer>", int64(math.MaxInt64)},
		{"<integer>9223372036854775808</integer>", uint64(1 << 63)},
		{"<integer>18446744073709551615</integer>", uint64(math.MaxUint64)},
		{"<integer>+7</integer>", int64(7)},
		{"<integer>-0x10</integer>", int64(-16)},
		{"<real>1e3</real>", 1000.0},
		{"<real>-0.5</real>", -0.5},
		{"<real>+infinity</real>", math.Inf(1)},
		{"<real>-inf</real>", math.Inf(-1)},
		{"<date>2024-04-02T09:15:42Z</date>", time.Date(2024, 4, 2, 9, 15, 42, 0, time.UTC)},
		{"<date>2024-04-02T11:15:42+02:00</date>", time.Date(2024, 4, 2, 9, 15, 42, 0, time.UTC)},
		{"<date>2024-04-02T09:15:42</date>", time.Date(2024, 4, 2, 9, 15, 42, 0, time.UTC)},
		{"<data></data>", []byte{}},
		{"<data>\n\tAAEC\n\t</data>", []byte{0, 1, 2}},
		{"<array/>", []any{}},
		{"<dict/>", map[string]any{}},
		{"<dict><key>k</key><string>1</string><key>k</key><string>2</string></dict>", map[string]any{"k": "2"}},
	}
	for _, tt := range tests {
		t.Run(tt.body, func(t *testing.T) {
			var got any
			if err := Unmarshal(wrap(tt.body), &got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %#v (%T) want %#v (%T)", got, got, tt.want, tt.want)
			}
		})
	}
	var nan any
	if err := Unmarshal(wrap("<real>nan</real>"), &nan); err != nil || !math.IsNaN(nan.(float64)) {
		t.Errorf("nan: %v %v", nan, err)
	}
}

func TestUnmarshalIntoMapAndPointers(t *testing.T) {
	var m map[string]any
	if err := Unmarshal(wrap("<dict><key>a</key><integer>1</integer><key>b</key><array><string>x</string></array></dict>"), &m); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m, map[string]any{"a": int64(1), "b": []any{"x"}}) {
		t.Errorf("got %#v", m)
	}
	// existing map is merged into
	m2 := map[string]int{"keep": 1}
	if err := Unmarshal(wrap("<dict><key>n</key><integer>2</integer></dict>"), &m2); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m2, map[string]int{"keep": 1, "n": 2}) {
		t.Errorf("got %#v", m2)
	}
	var pp **Inner
	if err := Unmarshal(wrap("<dict><key>Name</key><string>x</string></dict>"), &pp); err != nil {
		t.Fatal(err)
	}
	if pp == nil || *pp == nil || (*pp).Name != "x" {
		t.Errorf("pointer chain not allocated")
	}
	var arr [2]byte
	if err := Unmarshal(wrap("<data>AAE=</data>"), &arr); err != nil || arr != [2]byte{0, 1} {
		t.Errorf("data into [2]byte: %v %v", arr, err)
	}
	var short [3]string
	short[2] = "stale"
	if err := Unmarshal(wrap("<array><string>a</string></array>"), &short); err != nil || short != [3]string{"a", "", ""} {
		t.Errorf("short array: %v %v", short, err)
	}
	var f float32
	if err := Unmarshal(wrap("<integer>3</integer>"), &f); err != nil || f != 3 {
		t.Errorf("integer into float: %v %v", f, err)
	}
	var u uint8
	if err := Unmarshal(wrap("<real>200</real>"), &u); err != nil || u != 200 {
		t.Errorf("integral real into uint8: %v %v", u, err)
	}
}

type stringer interface{ String() string }

func TestUnmarshalTypeErrors(t *testing.T) {
	type S struct {
		Command struct {
			RequestType string
		}
		Items []int
	}
	tests := []struct {
		name    string
		body    string
		target  any
		wantKey string
	}{
		{"string into int", "<dict><key>Command</key><dict><key>RequestType</key><integer>1</integer></dict></dict>", new(S), "Command.RequestType"},
		{"bad array element", "<dict><key>Items</key><array><integer>1</integer><string>x</string></array></dict>", new(S), "Items[1]"},
		{"dict into slice", "<dict><key>Items</key><dict/></dict>", new(S), "Items"},
		{"array into struct", "<array/>", new(S), "<root>"},
		{"overflow int8", "<integer>128</integer>", new(int8), "<root>"},
		{"negative into uint", "<integer>-1</integer>", new(uint), "<root>"},
		{"uint64 into int64", "<integer>18446744073709551615</integer>", new(int64), "<root>"},
		{"fractional real into int", "<real>1.5</real>", new(int), "<root>"},
		{"bool into string", "<true/>", new(string), "<root>"},
		{"string into bool", "<string>true</string>", new(bool), "<root>"},
		{"string into time", "<string>2024</string>", new(time.Time), "<root>"},
		{"date into string", "<date>2024-01-01T00:00:00Z</date>", new(string), "<root>"},
		{"string into []byte", "<string>abc</string>", new([]byte), "<root>"},
		{"data into []int", "<data>AA==</data>", new([]int), "<root>"},
		{"int-keyed map", "<dict/>", new(map[int]string), "<root>"},
		{"non-empty interface", "<string>x</string>", new(stringer), "<root>"},
		{"too long array", "<array><integer>1</integer><integer>2</integer></array>", new([1]int), "<root>"},
		{"data length mismatch", "<data>AAE=</data>", new([3]byte), "<root>"},
		{"overflow float32", "<real>1e300</real>", new(float32), "<root>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Unmarshal(wrap(tt.body), tt.target)
			var te *UnmarshalTypeError
			if !errors.As(err, &te) {
				t.Fatalf("expected *UnmarshalTypeError, got %v", err)
			}
			if te.Path != tt.wantKey || !strings.Contains(err.Error(), tt.wantKey) {
				t.Errorf("path = %q, want %q (err %v)", te.Path, tt.wantKey, err)
			}
		})
	}
}

func TestUnmarshalSyntaxErrors(t *testing.T) {
	tests := map[string]string{
		"empty":               "",
		"whitespace":          "   \n",
		"not xml":             "hello",
		"unclosed dict":       xmlHeader + "<dict><key>a</key><string>b</string>",
		"mismatched":          xmlHeader + "<dict></array></plist>",
		"value without key":   xmlHeader + "<dict><string>b</string></dict></plist>",
		"key without value":   xmlHeader + "<dict><key>a</key></dict></plist>",
		"unknown element":     xmlHeader + "<foo/></plist>",
		"bad integer":         xmlHeader + "<integer>12a</integer></plist>",
		"empty integer":       xmlHeader + "<integer/></plist>",
		"integer overflow":    xmlHeader + "<integer>18446744073709551616</integer></plist>",
		"negative overflow":   xmlHeader + "<integer>-9223372036854775809</integer></plist>",
		"bad real":            xmlHeader + "<real>x</real></plist>",
		"bad date":            xmlHeader + "<date>yesterday</date></plist>",
		"bad base64":          xmlHeader + "<data>!!!!</data></plist>",
		"element in string":   xmlHeader + "<string>a<b/></string></plist>",
		"two root values":     xmlHeader + "<string>a</string><string>b</string></plist>",
		"empty plist":         xmlHeader + "</plist>",
		"trailing element":    xmlHeader + "<string>a</string></plist><extra/>",
		"text in dict":        xmlHeader + "<dict>junk<key>a</key><string>b</string></dict></plist>",
		"unsupported charset": `<?xml version="1.0" encoding="ISO-8859-1"?><plist><string>a</string></plist>`,
		"deep nesting":        strings.Repeat("<array>", 1000) + strings.Repeat("</array>", 1000),
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			var v any
			if err := Unmarshal([]byte(in), &v); err == nil {
				t.Errorf("expected error, got %#v", v)
			}
		})
	}
}

func TestUnmarshalBadTarget(t *testing.T) {
	var s string
	for _, target := range []any{nil, s, (*string)(nil)} {
		if err := Unmarshal(wrap("<string>a</string>"), target); err == nil {
			t.Errorf("Unmarshal into %T: expected error", target)
		}
	}
}

// ---------- Apple fixtures ----------

type checkin struct {
	MessageType           string
	Topic                 string
	UDID                  string
	EnrollmentID          string `plist:",omitempty"`
	SerialNumber          string
	Model                 string
	ModelName             string
	ProductName           string
	OSVersion             string
	BuildVersion          string
	DeviceName            string
	IMEI                  string
	Token                 []byte
	PushMagic             string
	UnlockToken           []byte
	AwaitingConfiguration *bool
}

func TestAppleAuthenticate(t *testing.T) {
	for _, name := range []string{"authenticate.plist", "authenticate.bplist"} {
		t.Run(name, func(t *testing.T) {
			var m checkin
			if err := Unmarshal(readFixture(t, name), &m); err != nil {
				t.Fatal(err)
			}
			want := checkin{
				MessageType:  "Authenticate",
				Topic:        "com.apple.mgmt.External.2b7e5f3c-1d4a-4c8e-9f61-0a3b5c7d9e11",
				UDID:         "8A5F3E21-4B6C-5D7E-9F01-23456789ABCD",
				SerialNumber: "C02XK1ABJGH5", Model: "Mac15,6", ModelName: "MacBook Pro",
				ProductName: "Mac15,6", OSVersion: "14.4.1", BuildVersion: "23E224",
				DeviceName: "Jane’s MacBook Pro & Co",
			}
			if !reflect.DeepEqual(m, want) {
				t.Errorf("got  %+v\nwant %+v", m, want)
			}
		})
	}
}

func TestAppleTokenUpdate(t *testing.T) {
	wantToken, _ := hex.DecodeString("e600f79af8520dc5e9dbe8d0e59b1287a5459fd986376b985256ef03a6d280e4")
	for _, name := range []string{"tokenupdate.plist", "tokenupdate.bplist"} {
		t.Run(name, func(t *testing.T) {
			var m checkin
			if err := Unmarshal(readFixture(t, name), &m); err != nil {
				t.Fatal(err)
			}
			if m.MessageType != "TokenUpdate" || m.PushMagic != "5D2E8C4A-7B1F-4E3D-A9C6-0F8B2D4E6A13" ||
				m.UDID != "8A5F3E21-4B6C-5D7E-9F01-23456789ABCD" {
				t.Errorf("fields: %+v", m)
			}
			if !bytes.Equal(m.Token, wantToken) {
				t.Errorf("Token = %x", m.Token)
			}
			if len(m.UnlockToken) != 108 || !bytes.HasPrefix(m.UnlockToken, []byte("VERS\x00\x00\x00\x04")) {
				t.Errorf("UnlockToken = %x", m.UnlockToken)
			}
			if m.AwaitingConfiguration == nil || *m.AwaitingConfiguration {
				t.Errorf("AwaitingConfiguration = %v", m.AwaitingConfiguration)
			}
			// re-encode and decode again: stable.
			var again checkin
			if err := Unmarshal(mustMarshal(t, m), &again); err != nil || !reflect.DeepEqual(m, again) {
				t.Errorf("re-encode mismatch: %v", err)
			}
		})
	}
}

func TestAppleDeviceInformation(t *testing.T) {
	type osUpdate struct {
		AutoCheckEnabled   *bool
		PreviousScanDate   time.Time
		PreviousScanResult int
	}
	type queryResponses struct {
		AvailableDeviceCapacity float64
		DeviceCapacity          float64
		DeviceName              string
		IsSupervised            *bool
		IsActivationLockEnabled *bool
		LastCloudBackupDate     time.Time
		OSVersion               string
		SerialNumber            string
		WiFiMAC                 string
		OSUpdateSettings        osUpdate
	}
	type response struct {
		CommandUUID    string
		Status         string
		UDID           string
		QueryResponses queryResponses
	}
	for _, name := range []string{"deviceinformation.plist", "deviceinformation.bplist"} {
		t.Run(name, func(t *testing.T) {
			data := readFixture(t, name)
			var r response
			if err := Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			q := r.QueryResponses
			if r.Status != "Acknowledged" || r.CommandUUID != "0f9c2b4e-6a8d-4c1e-b3f5-7d9e1a2c4b6f" ||
				q.DeviceName != "Jane’s MacBook Pro" || q.OSVersion != "14.4.1" || q.SerialNumber != "C02XK1ABJGH5" ||
				q.WiFiMAC != "a4:83:e7:65:43:21" {
				t.Errorf("fields: %+v", r)
			}
			if q.DeviceCapacity != 494.38375091552734 || q.AvailableDeviceCapacity != 412.36712646484375 {
				t.Errorf("capacity: %v %v", q.DeviceCapacity, q.AvailableDeviceCapacity)
			}
			if q.IsSupervised == nil || !*q.IsSupervised || q.IsActivationLockEnabled == nil || *q.IsActivationLockEnabled {
				t.Errorf("bools: %v %v", q.IsSupervised, q.IsActivationLockEnabled)
			}
			if !q.LastCloudBackupDate.Equal(time.Date(2024, 4, 2, 9, 15, 42, 0, time.UTC)) ||
				!q.OSUpdateSettings.PreviousScanDate.Equal(time.Date(2024, 4, 3, 7, 0, 12, 0, time.UTC)) {
				t.Errorf("dates: %v %v", q.LastCloudBackupDate, q.OSUpdateSettings.PreviousScanDate)
			}
			if q.OSUpdateSettings.AutoCheckEnabled == nil || !*q.OSUpdateSettings.AutoCheckEnabled {
				t.Errorf("nested dict not decoded")
			}

			var generic map[string]any
			if err := Unmarshal(data, &generic); err != nil {
				t.Fatal(err)
			}
			qr, ok := generic["QueryResponses"].(map[string]any)
			if !ok {
				t.Fatalf("QueryResponses is %T", generic["QueryResponses"])
			}
			if _, ok := qr["MDMOptions"].(map[string]any); !ok {
				t.Errorf("MDMOptions = %#v", qr["MDMOptions"])
			}
			if v, ok := qr["OSUpdateSettings"].(map[string]any)["PreviousScanResult"].(int64); !ok || v != 0 {
				t.Errorf("PreviousScanResult = %#v", qr["OSUpdateSettings"])
			}
		})
	}
}

// XML and binary forms of each fixture decode to identical generic trees.
func TestFixturesXMLEqualsBinary(t *testing.T) {
	for _, n := range []string{"authenticate", "tokenupdate", "deviceinformation"} {
		var x, b any
		if err := Unmarshal(readFixture(t, n+".plist"), &x); err != nil {
			t.Fatal(err)
		}
		if err := Unmarshal(readFixture(t, n+".bplist"), &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(x, b) {
			t.Errorf("%s: xml %#v\nbinary %#v", n, x, b)
		}
		// generic re-marshal round trip
		var again any
		if err := Unmarshal(mustMarshal(t, x), &again); err != nil || !reflect.DeepEqual(x, again) {
			t.Errorf("%s: re-marshal mismatch %v", n, err)
		}
	}
}

// ---------- concurrency ----------

func TestConcurrentUse(t *testing.T) {
	in := fullValue()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				b, err := Marshal(in)
				if err != nil {
					t.Error(err)
					return
				}
				var out AllTypes
				if err := Unmarshal(b, &out); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
