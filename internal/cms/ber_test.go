package cms

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBERToDER(t *testing.T) {
	long := bytes.Repeat([]byte{0x55}, 300)
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"primitive passthrough", "02 01 05", "02 01 05"},
		{"der sequence passthrough", "30 06 02 01 01 04 01 aa", "30 06 02 01 01 04 01 aa"},
		{"indefinite sequence", "30 80 02 01 01 00 00", "30 03 02 01 01"},
		{"nested indefinite", "30 80 31 80 02 01 07 00 00 00 00", "30 05 31 03 02 01 07"},
		{"constructed octet string", "24 80 04 02 aa bb 04 01 cc 00 00", "04 03 aa bb cc"},
		{"definite constructed octet string", "24 07 04 02 aa bb 04 01 cc", "04 03 aa bb cc"},
		{"nested constructed octet string", "24 80 24 80 04 01 01 00 00 04 01 02 00 00", "04 02 01 02"},
		{"context tag indefinite (explicit)", "a0 80 04 01 ff 00 00", "a0 03 04 01 ff"},
		{"implicit constructed [0] kept constructed", "a0 80 04 01 01 04 01 02 00 00", "a0 06 04 01 01 04 01 02"},
		{"non-minimal long length", "04 81 02 aa bb", "04 02 aa bb"},
		{"non-minimal 4-byte length", "04 84 00 00 00 01 aa", "04 01 aa"},
		{"constructed printable string", "33 80 13 02 41 42 13 01 43 00 00", "13 03 41 42 43"},
		{"constructed bit string", "23 80 03 02 00 aa 03 02 04 b0 00 00", "03 03 04 aa b0"},
		{"empty indefinite", "30 80 00 00", "30 00"},
		{"trailing zero padding", "02 01 05 00 00", "02 01 05"},
		{"high tag number", "bf 81 00 80 02 01 01 00 00", "bf 81 00 03 02 01 01"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BERToDER(unhex(t, tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if want := unhex(t, tc.want); !bytes.Equal(got, want) {
				t.Fatalf("got % x, want % x", got, want)
			}
		})
	}
	t.Run("long content length encoding", func(t *testing.T) {
		in := append([]byte{0x24, 0x80, 0x04, 0x81, 200}, long[:200]...)
		in = append(in, 0x04, 100)
		in = append(in, long[200:]...)
		in = append(in, 0, 0)
		got, err := BERToDER(in)
		if err != nil {
			t.Fatal(err)
		}
		want := append([]byte{0x04, 0x82, 0x01, 0x2c}, long...)
		if !bytes.Equal(got, want) {
			t.Fatalf("got % x...", got[:8])
		}
	})
}

func TestBERToDERErrors(t *testing.T) {
	cases := map[string]string{
		"empty":                  "",
		"one byte":               "30",
		"truncated content":      "04 05 aa",
		"missing eoc":            "30 80 02 01 01",
		"indefinite primitive":   "04 80 aa 00 00",
		"stray eoc":              "00 00",
		"bad segment type":       "24 80 02 01 01 00 00",
		"truncated long length":  "04 82 01",
		"too long length":        "04 85 01 00 00 00 00",
		"trailing garbage":       "02 01 05 ff",
		"child overruns parent":  "30 03 02 05 01 02 03 04 05",
		"truncated high tag":     "bf 81",
		"bit string bad segment": "23 80 03 02 04 aa 03 02 00 bb 00 00",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if out, err := BERToDER(unhex(t, in)); err == nil {
				t.Fatalf("accepted, got % x", out)
			}
		})
	}
	t.Run("deep nesting", func(t *testing.T) {
		var b []byte
		for range 200 {
			b = append(b, 0x30, 0x80)
		}
		for range 200 {
			b = append(b, 0, 0)
		}
		if _, err := BERToDER(b); err == nil {
			t.Fatal("accepted excessive nesting")
		}
	})
}

// A hand-built BER (indefinite length, segmented content) SignedData must
// verify the same as its DER form.
func TestBERSignedDataEquivalence(t *testing.T) {
	_, fx := signers(t)
	content := []byte("segmented content for BER test")
	der, err := Sign(content, fx[0].cert, fx[0].key, nil)
	if err != nil {
		t.Fatal(err)
	}
	ber := toIndefinite(t, der)
	if bytes.Equal(ber, der) {
		t.Fatal("conversion did nothing")
	}
	norm, err := BERToDER(ber)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(norm, der) {
		t.Fatal("normalised BER differs from original DER")
	}
	sd, err := Verify(ber)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sd.Content, content) {
		t.Fatal("content mismatch")
	}
}

// toIndefinite re-encodes the ContentInfo, [0], SignedData and
// encapContentInfo wrappers with indefinite lengths and splits eContent into
// a constructed OCTET STRING.
func toIndefinite(t *testing.T, der []byte) []byte {
	t.Helper()
	inner, err := unwrapContentInfo(der, OIDSignedData)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := parseHeader(inner)
	body := inner[h.hdrLen:]
	// fields: version, digestAlgorithms, encapContentInfo, rest...
	var fields [][]byte
	for len(body) > 0 {
		fh, err := parseHeader(body)
		if err != nil {
			t.Fatal(err)
		}
		n := fh.hdrLen + fh.length
		fields = append(fields, body[:n])
		body = body[n:]
	}
	encap := fields[2]
	eh, _ := parseHeader(encap)
	eb := encap[eh.hdrLen:]
	oh, _ := parseHeader(eb)
	oid := eb[:oh.hdrLen+oh.length]
	wrapper := eb[oh.hdrLen+oh.length:]
	wh, _ := parseHeader(wrapper)
	os := wrapper[wh.hdrLen:]
	osh, _ := parseHeader(os)
	data := os[osh.hdrLen:]
	half := len(data) / 2
	seg := indef(0x24, tlv(0x04, data[:half]), tlv(0x04, data[half:]))
	newEncap := indef(0x30, oid, indef(0xA0, seg))
	sdParts := append([][]byte{fields[0], fields[1], newEncap}, fields[3:]...)
	sd := indef(0x30, sdParts...)
	return indef(0x30, rawOID(OIDSignedData).FullBytes, indef(0xA0, sd))
}

func indef(tag byte, parts ...[]byte) []byte {
	out := []byte{tag, 0x80}
	for _, p := range parts {
		out = append(out, p...)
	}
	return append(out, 0, 0)
}
