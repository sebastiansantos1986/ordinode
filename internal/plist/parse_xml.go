package plist

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

// The parsers produce a generic tree using exactly the types documented for
// decoding into any: string, bool, int64, uint64, float64, time.Time, []byte,
// map[string]any, []any. A nil entry (binary "null") is also possible.

const maxParseDepth = 512

// parseXML parses an XML property list into the generic tree.
func parseXML(data []byte) (any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	d.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "utf-8", "utf8", "us-ascii", "ascii":
			return input, nil
		}
		return nil, fmt.Errorf("plist: unsupported charset %q", charset)
	}
	p := &xmlParser{d: d}
	start, err := p.nextStart()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("plist: no property list found in input")
		}
		return nil, err
	}
	var v any
	if start.Name.Local == "plist" {
		inner, err := p.nextStart()
		if err == errEndElement {
			return nil, fmt.Errorf("plist: empty <plist> element")
		}
		if err != nil {
			return nil, err
		}
		if v, err = p.value(inner, 0); err != nil {
			return nil, err
		}
		// expect </plist>
		if _, err := p.nextStart(); err != errEndElement {
			if err == nil {
				return nil, fmt.Errorf("plist: <plist> must contain exactly one value")
			}
			return nil, err
		}
	} else {
		// Tolerate a bare value without the <plist> wrapper.
		if v, err = p.value(start, 0); err != nil {
			return nil, err
		}
	}
	// Ensure the remainder is well formed (trailing comments/whitespace ok).
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return nil, fmt.Errorf("plist: unexpected element <%s> after property list", t.Name.Local)
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, fmt.Errorf("plist: unexpected text after property list")
			}
		}
	}
	return v, nil
}

type xmlParser struct {
	d *xml.Decoder
}

var errEndElement = errors.New("plist: unexpected end element")

// nextStart skips whitespace, comments, directives and processing
// instructions and returns the next start element. It returns errEndElement
// if an end element comes first.
func (p *xmlParser) nextStart() (xml.StartElement, error) {
	for {
		tok, err := p.d.Token()
		if err != nil {
			if err == io.EOF {
				return xml.StartElement{}, io.EOF
			}
			return xml.StartElement{}, fmt.Errorf("plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.EndElement:
			return xml.StartElement{}, errEndElement
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return xml.StartElement{}, fmt.Errorf("plist: unexpected text %q", truncate(string(t)))
			}
		}
	}
}

// text reads character data up to the matching end element. Nested
// elements are an error; comments are skipped.
func (p *xmlParser) text(name string) (string, error) {
	var b strings.Builder
	for {
		tok, err := p.d.Token()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return "", fmt.Errorf("plist: <%s>: %w", name, err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("plist: unexpected element <%s> inside <%s>", t.Name.Local, name)
		}
	}
}

func truncate(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func (p *xmlParser) value(start xml.StartElement, depth int) (any, error) {
	if depth > maxParseDepth {
		return nil, fmt.Errorf("plist: nesting too deep")
	}
	name := start.Name.Local
	switch name {
	case "dict":
		return p.dict(depth)
	case "array":
		return p.array(depth)
	case "string":
		return p.text(name)
	case "key":
		// Not a value, but tolerate it as a string (CoreFoundation does).
		return p.text(name)
	case "true", "false":
		if _, err := p.text(name); err != nil {
			return nil, err
		}
		return name == "true", nil
	case "integer":
		s, err := p.text(name)
		if err != nil {
			return nil, err
		}
		return parseInteger(s)
	case "real":
		s, err := p.text(name)
		if err != nil {
			return nil, err
		}
		return parseReal(s)
	case "date":
		s, err := p.text(name)
		if err != nil {
			return nil, err
		}
		return parseDate(s)
	case "data":
		s, err := p.text(name)
		if err != nil {
			return nil, err
		}
		return parseData(s)
	}
	return nil, fmt.Errorf("plist: unknown element <%s>", name)
}

func (p *xmlParser) dict(depth int) (any, error) {
	m := map[string]any{}
	for {
		start, err := p.nextStart()
		if err == errEndElement {
			return m, nil
		}
		if err != nil {
			if err == io.EOF {
				err = fmt.Errorf("plist: <dict>: %w", io.ErrUnexpectedEOF)
			}
			return nil, err
		}
		if start.Name.Local != "key" {
			return nil, fmt.Errorf("plist: expected <key> in <dict>, got <%s>", start.Name.Local)
		}
		key, err := p.text("key")
		if err != nil {
			return nil, err
		}
		vs, err := p.nextStart()
		if err == errEndElement {
			return nil, fmt.Errorf("plist: key %q has no value", key)
		}
		if err != nil {
			if err == io.EOF {
				err = fmt.Errorf("plist: <dict>: %w", io.ErrUnexpectedEOF)
			}
			return nil, err
		}
		v, err := p.value(vs, depth+1)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
}

func (p *xmlParser) array(depth int) (any, error) {
	a := []any{}
	for {
		start, err := p.nextStart()
		if err == errEndElement {
			return a, nil
		}
		if err != nil {
			if err == io.EOF {
				err = fmt.Errorf("plist: <array>: %w", io.ErrUnexpectedEOF)
			}
			return nil, err
		}
		v, err := p.value(start, depth+1)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
	}
}

// parseInteger returns int64, or uint64 for values above MaxInt64. Decimal
// and 0x-prefixed hexadecimal are accepted, as by CoreFoundation.
func parseInteger(s string) (any, error) {
	s = strings.TrimSpace(s)
	neg := false
	body := s
	if strings.HasPrefix(body, "-") {
		neg, body = true, body[1:]
	} else if strings.HasPrefix(body, "+") {
		body = body[1:]
	}
	base := 10
	if strings.HasPrefix(body, "0x") || strings.HasPrefix(body, "0X") {
		base, body = 16, body[2:]
	}
	if body == "" || strings.HasPrefix(body, "-") || strings.HasPrefix(body, "+") {
		return nil, fmt.Errorf("plist: invalid integer %q", s)
	}
	u, err := strconv.ParseUint(body, base, 64)
	if err != nil {
		return nil, fmt.Errorf("plist: invalid integer %q", s)
	}
	if neg {
		if u > 1<<63 {
			return nil, fmt.Errorf("plist: integer %q out of range", s)
		}
		return -int64(u), nil // -(1<<63) wraps correctly
	}
	if u > math.MaxInt64 {
		return u, nil
	}
	return int64(u), nil
}

func parseReal(s string) (float64, error) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "nan":
		return math.NaN(), nil
	case "inf", "+inf", "infinity", "+infinity":
		return math.Inf(1), nil
	case "-inf", "-infinity":
		return math.Inf(-1), nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("plist: invalid real %q", s)
	}
	return f, nil
}

func parseDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("plist: invalid date %q", s)
}

// parseData decodes base64 ignoring all whitespace (Apple wraps lines and
// indents them with tabs). Missing padding is tolerated.
func parseData(s string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r', '\f', '\v':
			return -1
		}
		return r
	}, s)
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "="))
	if err != nil {
		return nil, fmt.Errorf("plist: invalid base64 in <data>: %w", err)
	}
	return b, nil
}
