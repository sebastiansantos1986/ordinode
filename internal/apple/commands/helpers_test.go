package commands

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testDecodePlist is a minimal, test-only XML plist decoder producing the
// same dynamic types as internal/plist (string, bool, int64, float64,
// time.Time, []byte, map[string]any, []any). It lets the fixture mapping
// tests run while internal/plist may still be a stub.
func testDecodePlist(data []byte) (any, error) {
	d := xml.NewDecoder(strings.NewReader(string(data)))
	d.Strict = false
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local == "plist" {
				continue
			}
			return testDecodeValue(d, se)
		}
	}
}

func testText(d *xml.Decoder) (string, error) {
	var sb strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			sb.Write(t)
		case xml.EndElement:
			return sb.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("unexpected <%s>", t.Name.Local)
		}
	}
}

func testDecodeValue(d *xml.Decoder, se xml.StartElement) (any, error) {
	switch se.Name.Local {
	case "true", "false":
		if err := d.Skip(); err != nil {
			return nil, err
		}
		return se.Name.Local == "true", nil
	case "string":
		return testText(d)
	case "integer":
		s, err := testText(d)
		if err != nil {
			return nil, err
		}
		return strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	case "real":
		s, err := testText(d)
		if err != nil {
			return nil, err
		}
		return strconv.ParseFloat(strings.TrimSpace(s), 64)
	case "date":
		s, err := testText(d)
		if err != nil {
			return nil, err
		}
		return time.Parse(time.RFC3339, strings.TrimSpace(s))
	case "data":
		s, err := testText(d)
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	case "array":
		out := []any{}
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				v, err := testDecodeValue(d, t)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			case xml.EndElement:
				return out, nil
			}
		}
	case "dict":
		out := map[string]any{}
		key := ""
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local == "key" {
					if key, err = testText(d); err != nil {
						return nil, err
					}
					continue
				}
				v, err := testDecodeValue(d, t)
				if err != nil {
					return nil, err
				}
				out[key] = v
			case xml.EndElement:
				return out, nil
			}
		}
	}
	return nil, fmt.Errorf("unknown element <%s>", se.Name.Local)
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixtureMap decodes a fixture with the test-only decoder.
func fixtureMap(t *testing.T, name string) map[string]any {
	t.Helper()
	v, err := testDecodePlist(readFixture(t, name))
	if err != nil && err != io.EOF {
		t.Fatalf("decode %s: %v", name, err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: root is %T", name, v)
	}
	return m
}

func TestTestDecodePlistSanity(t *testing.T) {
	v, err := testDecodePlist([]byte(`<plist version="1.0"><dict><key>a</key><integer>3</integer>` +
		`<key>b</key><array><true/><real>1.5</real><data>aGk=
</data></array></dict></plist>`))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["a"] != int64(3) {
		t.Fatalf("a = %#v", m["a"])
	}
	arr := m["b"].([]any)
	if arr[0] != true || arr[1] != 1.5 || string(arr[2].([]byte)) != "hi" {
		t.Fatalf("b = %#v", arr)
	}
}

func boolp(b bool) *bool { return &b }

func eqBoolPtr(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func fmtBoolPtr(b *bool) string {
	if b == nil {
		return "nil"
	}
	return strconv.FormatBool(*b)
}
