package cms

import (
	"errors"
	"fmt"
)

// maxBERDepth bounds recursion while normalising untrusted input.
const maxBERDepth = 64

var errBER = errors.New("cms: malformed BER")

// BERToDER normalises a single BER-encoded ASN.1 element to DER-style
// encoding: indefinite lengths become definite minimal lengths, long-form
// lengths are minimised, and constructed (segmented) universal string types
// such as OCTET STRING are flattened into one primitive value. The order of
// SET elements is preserved (signatures over them refer to the sender's
// order). Trailing bytes after the element are ignored only if they are all
// zero (some senders pad); otherwise an error is returned. Input that is
// already DER is returned unchanged (byte-for-byte equal).
func BERToDER(ber []byte) ([]byte, error) {
	out, rest, err := normalize(ber, 0)
	if err != nil {
		return nil, err
	}
	for _, b := range rest {
		if b != 0 {
			return nil, fmt.Errorf("%w: %d trailing bytes", errBER, len(rest))
		}
	}
	return out, nil
}

// header is a parsed identifier + length.
type header struct {
	id          []byte // identifier octets as encoded
	class       int
	constructed bool
	tag         int
	indefinite  bool
	length      int // content length if !indefinite
	hdrLen      int // identifier + length octets
}

func parseHeader(b []byte) (header, error) {
	var h header
	if len(b) < 2 {
		return h, fmt.Errorf("%w: truncated header", errBER)
	}
	i := 0
	first := b[0]
	h.class = int(first >> 6)
	h.constructed = first&0x20 != 0
	tag := int(first & 0x1f)
	i++
	if tag == 0x1f {
		tag = 0
		for {
			if i >= len(b) {
				return h, fmt.Errorf("%w: truncated tag", errBER)
			}
			c := b[i]
			i++
			if tag > 1<<23 {
				return h, fmt.Errorf("%w: tag too large", errBER)
			}
			tag = tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
	}
	h.tag = tag
	h.id = b[:i]
	if i >= len(b) {
		return h, fmt.Errorf("%w: truncated length", errBER)
	}
	l := b[i]
	i++
	switch {
	case l < 0x80:
		h.length = int(l)
	case l == 0x80:
		if !h.constructed {
			return h, fmt.Errorf("%w: indefinite length on primitive", errBER)
		}
		h.indefinite = true
	default:
		n := int(l & 0x7f)
		if n > 4 || n == 0x7f {
			return h, fmt.Errorf("%w: length too long", errBER)
		}
		if i+n > len(b) {
			return h, fmt.Errorf("%w: truncated length", errBER)
		}
		v := 0
		for _, c := range b[i : i+n] {
			v = v<<8 | int(c)
		}
		if v < 0 || v > 1<<30 {
			return h, fmt.Errorf("%w: length too large", errBER)
		}
		h.length = v
		i += n
	}
	h.hdrLen = i
	if !h.indefinite && len(b)-i < h.length {
		return h, fmt.Errorf("%w: content exceeds input (%d > %d)", errBER, h.length, len(b)-i)
	}
	return h, nil
}

// isStringTag reports universal types whose constructed form is a
// concatenation of primitive segments.
func isStringTag(tag int) bool {
	switch tag {
	case 3, 4, // BIT STRING, OCTET STRING
		12, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30:
		return true
	}
	return false
}

func normalize(b []byte, depth int) (out, rest []byte, err error) {
	if depth > maxBERDepth {
		return nil, nil, fmt.Errorf("%w: nesting too deep", errBER)
	}
	h, err := parseHeader(b)
	if err != nil {
		return nil, nil, err
	}
	if h.class == 0 && h.tag == 0 {
		return nil, nil, fmt.Errorf("%w: unexpected end-of-contents", errBER)
	}
	body := b[h.hdrLen:]
	if !h.constructed {
		content := body[:h.length]
		return encodeTLV(h.id, content), body[h.length:], nil
	}

	var children [][]byte
	if h.indefinite {
		for {
			if len(body) < 2 {
				return nil, nil, fmt.Errorf("%w: missing end-of-contents", errBER)
			}
			if body[0] == 0 && body[1] == 0 {
				body = body[2:]
				break
			}
			child, r, err := normalize(body, depth+1)
			if err != nil {
				return nil, nil, err
			}
			children = append(children, child)
			body = r
		}
		rest = body
	} else {
		inner := body[:h.length]
		rest = body[h.length:]
		for len(inner) > 0 {
			child, r, err := normalize(inner, depth+1)
			if err != nil {
				return nil, nil, err
			}
			children = append(children, child)
			inner = r
		}
	}

	if h.class == 0 && isStringTag(h.tag) {
		content, err := flattenSegments(children, h.tag)
		if err != nil {
			return nil, nil, err
		}
		id := append([]byte(nil), h.id...)
		id[0] &^= 0x20
		return encodeTLV(id, content), rest, nil
	}
	var content []byte
	for _, c := range children {
		content = append(content, c...)
	}
	return encodeTLV(h.id, content), rest, nil
}

// flattenSegments joins the primitive segments (already normalised, so
// primitive) of a constructed string.
func flattenSegments(children [][]byte, tag int) ([]byte, error) {
	var content []byte
	var unused byte
	for i, c := range children {
		h, err := parseHeader(c)
		if err != nil {
			return nil, err
		}
		if h.class != 0 || h.tag != tag || h.constructed {
			return nil, fmt.Errorf("%w: bad segment in constructed string", errBER)
		}
		seg := c[h.hdrLen : h.hdrLen+h.length]
		if tag == 3 { // BIT STRING: each segment starts with an unused-bits octet
			if len(seg) == 0 {
				return nil, fmt.Errorf("%w: empty BIT STRING segment", errBER)
			}
			if i < len(children)-1 && seg[0] != 0 {
				return nil, fmt.Errorf("%w: unused bits in non-final BIT STRING segment", errBER)
			}
			unused = seg[0]
			seg = seg[1:]
		}
		content = append(content, seg...)
	}
	if tag == 3 {
		content = append([]byte{unused}, content...)
	}
	return content, nil
}

func encodeTLV(id, content []byte) []byte {
	out := make([]byte, 0, len(id)+6+len(content))
	out = append(out, id...)
	out = appendLength(out, len(content))
	return append(out, content...)
}

func appendLength(out []byte, n int) []byte {
	if n < 0x80 {
		return append(out, byte(n))
	}
	var tmp [8]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte(n)
		n >>= 8
	}
	out = append(out, 0x80|byte(len(tmp)-i))
	return append(out, tmp[i:]...)
}

// tlv builds a DER element with a single-octet identifier.
func tlv(tag byte, parts ...[]byte) []byte {
	var content []byte
	for _, p := range parts {
		content = append(content, p...)
	}
	return encodeTLV([]byte{tag}, content)
}
