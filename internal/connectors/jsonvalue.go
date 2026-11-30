package connectors

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Helpers for reading loosely typed vendor JSON decoded with DecodeJSON.
// They mirror the JavaScript the connectors were ported from: missing keys
// and wrong types read as "absent" instead of failing the whole record.

// Get walks objects by key and returns the value at path (nil if absent).
func Get(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// Present reports whether v is neither nil nor absent (JS "?? " semantics).
func Present(v any) bool { return v != nil }

// Coalesce returns the first present value (JS a ?? b ?? c).
func Coalesce(vals ...any) any {
	for _, v := range vals {
		if v != nil {
			return v
		}
	}
	return nil
}

// Str converts a scalar to its string form ("" for nil, objects, arrays).
func Str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

// StrAt is Str(Get(v, path...)).
func StrAt(v any, path ...string) string { return Str(Get(v, path...)) }

// Truthy is JavaScript truthiness.
func Truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		f, err := x.Float64()
		return err == nil && f != 0
	case float64:
		return x != 0
	}
	return true
}

// Number converts v to a float (JS Number(): numeric strings count).
func Number(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

// Bool returns a *bool for a JSON boolean, nil otherwise.
func Bool(v any) *bool {
	if b, ok := v.(bool); ok {
		return &b
	}
	return nil
}

// Time parses the timestamp formats the vendors use (RFC 3339 with or
// without fraction, without zone = UTC). Zero/placeholder dates -> nil.
func Time(v any) *time.Time {
	s := strings.TrimSpace(Str(v))
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			if t.Year() <= 1970 {
				return nil
			}
			u := t.UTC()
			return &u
		}
	}
	return nil
}

// Raws returns the elements of a JSON array that are objects, re-encoded
// as raw JSON (nil when v is not an array).
func Raws(v any) []json.RawMessage {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]json.RawMessage, 0, len(arr))
	for _, item := range arr {
		b, err := json.Marshal(item)
		if err == nil {
			out = append(out, b)
		}
	}
	return out
}
