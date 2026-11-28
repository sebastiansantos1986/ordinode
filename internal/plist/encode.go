package plist

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"
)

const xmlHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`

const maxEncodeDepth = 1000

var (
	timeType  = reflect.TypeOf(time.Time{})
	bytesType = reflect.TypeOf([]byte(nil))
)

type encoder struct {
	buf   bytes.Buffer
	depth int
}

func marshal(v any) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("plist: cannot marshal nil value")
	}
	e := &encoder{}
	e.buf.WriteString(xmlHeader)
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil, fmt.Errorf("plist: cannot marshal nil %s", rv.Type())
		}
		rv = rv.Elem()
	}
	if err := e.value(rv, 0, "<root>"); err != nil {
		return nil, err
	}
	e.buf.WriteString("</plist>\n")
	return e.buf.Bytes(), nil
}

func (e *encoder) indent(n int) {
	for i := 0; i < n; i++ {
		e.buf.WriteByte('\t')
	}
}

func (e *encoder) simple(level int, tag, text string) {
	e.indent(level)
	e.buf.WriteByte('<')
	e.buf.WriteString(tag)
	e.buf.WriteByte('>')
	e.buf.WriteString(text)
	e.buf.WriteString("</")
	e.buf.WriteString(tag)
	e.buf.WriteString(">\n")
}

// deref follows pointers and interfaces; ok is false for a nil.
func deref(v reflect.Value) (reflect.Value, bool) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return v, false
		}
		v = v.Elem()
	}
	return v, v.IsValid()
}

func (e *encoder) value(v reflect.Value, level int, path string) error {
	e.depth++
	defer func() { e.depth-- }()
	if e.depth > maxEncodeDepth {
		return fmt.Errorf("plist: %s: nesting too deep (cycle?)", path)
	}
	if v.Type() == timeType {
		t := v.Interface().(time.Time)
		e.simple(level, "date", t.UTC().Format("2006-01-02T15:04:05Z"))
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		e.simple(level, "string", escapeString(v.String()))
	case reflect.Bool:
		e.indent(level)
		if v.Bool() {
			e.buf.WriteString("<true/>\n")
		} else {
			e.buf.WriteString("<false/>\n")
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		e.simple(level, "integer", strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		e.simple(level, "integer", strconv.FormatUint(v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		e.simple(level, "real", formatReal(v.Float(), v.Type().Bits()))
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			e.simple(level, "data", base64.StdEncoding.EncodeToString(v.Bytes()))
			return nil
		}
		return e.array(v, level, path)
	case reflect.Array:
		return e.array(v, level, path)
	case reflect.Map:
		return e.mapDict(v, level, path)
	case reflect.Struct:
		return e.structDict(v, level, path)
	case reflect.Pointer, reflect.Interface:
		ev, ok := deref(v)
		if !ok {
			return fmt.Errorf("plist: %s: cannot encode nil value", path)
		}
		return e.value(ev, level, path)
	default:
		return fmt.Errorf("plist: %s: unsupported type %s", path, v.Type())
	}
	return nil
}

func formatReal(f float64, bits int) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "+infinity"
	case math.IsInf(f, -1):
		return "-infinity"
	}
	return strconv.FormatFloat(f, 'g', -1, bits)
}

func (e *encoder) array(v reflect.Value, level int, path string) error {
	if v.Len() == 0 {
		e.indent(level)
		e.buf.WriteString("<array/>\n")
		return nil
	}
	e.indent(level)
	e.buf.WriteString("<array>\n")
	for i := 0; i < v.Len(); i++ {
		p := path + "[" + strconv.Itoa(i) + "]"
		ev, ok := deref(v.Index(i))
		if !ok {
			return fmt.Errorf("plist: %s: cannot encode nil array element", p)
		}
		if err := e.value(ev, level+1, p); err != nil {
			return err
		}
	}
	e.indent(level)
	e.buf.WriteString("</array>\n")
	return nil
}

func (e *encoder) key(level int, k string) {
	e.simple(level, "key", escapeString(k))
}

func (e *encoder) mapDict(v reflect.Value, level int, path string) error {
	if v.Type().Key().Kind() != reflect.String {
		return fmt.Errorf("plist: %s: map key type %s is not a string", path, v.Type().Key())
	}
	type kv struct {
		k string
		v reflect.Value
	}
	var items []kv
	iter := v.MapRange()
	for iter.Next() {
		ev, ok := deref(iter.Value())
		if !ok {
			continue // nil values are omitted
		}
		items = append(items, kv{iter.Key().String(), ev})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].k < items[j].k })
	if len(items) == 0 {
		e.indent(level)
		e.buf.WriteString("<dict/>\n")
		return nil
	}
	e.indent(level)
	e.buf.WriteString("<dict>\n")
	for _, it := range items {
		e.key(level+1, it.k)
		if err := e.value(it.v, level+1, path+"."+it.k); err != nil {
			return err
		}
	}
	e.indent(level)
	e.buf.WriteString("</dict>\n")
	return nil
}

func (e *encoder) structDict(v reflect.Value, level int, path string) error {
	fields := cachedFields(v.Type())
	type kv struct {
		k string
		v reflect.Value
	}
	items := make([]kv, 0, len(fields))
	for _, f := range fields {
		fv, ok := fieldByIndex(v, f.index)
		if !ok {
			continue // nil embedded pointer
		}
		if f.omitEmpty && isEmpty(fv) {
			continue
		}
		dv, ok := deref(fv)
		if !ok {
			continue // nil pointer / interface fields are omitted
		}
		items = append(items, kv{f.name, dv})
	}
	if len(items) == 0 {
		e.indent(level)
		e.buf.WriteString("<dict/>\n")
		return nil
	}
	e.indent(level)
	e.buf.WriteString("<dict>\n")
	for _, it := range items {
		e.key(level+1, it.k)
		if err := e.value(it.v, level+1, path+"."+it.k); err != nil {
			return err
		}
	}
	e.indent(level)
	e.buf.WriteString("</dict>\n")
	return nil
}

// fieldByIndex is like reflect.Value.FieldByIndex but reports false instead
// of panicking on a nil embedded pointer.
func fieldByIndex(v reflect.Value, index []int) (reflect.Value, bool) {
	for i, x := range index {
		if i > 0 && v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		v = v.Field(x)
	}
	return v, true
}

func isEmpty(v reflect.Value) bool {
	if v.Type() == timeType {
		return v.Interface().(time.Time).IsZero()
	}
	switch v.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Array:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Pointer, reflect.Interface:
		return v.IsNil()
	}
	return false
}

// escapeString escapes XML special characters. Characters that XML 1.0
// cannot represent (most C0 controls, invalid UTF-8) become U+FFFD; '\r' is
// written as a character reference so it survives XML newline normalization.
func escapeString(s string) string {
	var b bytes.Buffer
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '\r':
			b.WriteString("&#xD;")
		case r == utf8.RuneError && size == 1:
			b.WriteRune('�')
		case !isXMLChar(r):
			b.WriteRune('�')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isXMLChar(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}
