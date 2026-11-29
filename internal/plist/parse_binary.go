package plist

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"
	"unicode/utf16"
)

// Binary property list ("bplist00") reader, after CoreFoundation's
// CFBinaryPList.c. Every structural problem is reported wrapped in
// ErrBinaryPlist.

const bplistMagic = "bplist00"

// appleEpoch is the reference date of binary plist dates (2001-01-01 UTC).
var appleEpoch = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

type bplist struct {
	data       []byte
	offsets    []uint64
	refSize    int
	inProgress []bool // cycle detection
	budget     int    // remaining object visits (guards against shared-reference blowup)
	bytes      uint64 // remaining decoded-output bytes (guards against size amplification)
}

// Decoded output may be at most decodedBytesFactor times the input size plus
// decodedBytesSlack. Without this bound, many references to one large
// data/string object turn ~1 MiB of input into gigabytes of allocations
// (each reference decodes to its own copy). Legitimate plists share mostly
// small objects (dict keys), which fit comfortably.
const (
	decodedBytesFactor = 8
	decodedBytesSlack  = 1 << 20
)

// charge accounts for n bytes of decoded output.
func (b *bplist) charge(n uint64) error {
	if n > b.bytes {
		b.bytes = 0
		return bperr("decoded size exceeds limit")
	}
	b.bytes -= n
	return nil
}

func bperr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrBinaryPlist}, args...)...)
}

func parseBinary(data []byte) (any, error) {
	if len(data) < len(bplistMagic)+32 {
		return nil, bperr("truncated")
	}
	trailer := data[len(data)-32:]
	offIntSize := int(trailer[6])
	refSize := int(trailer[7])
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	tableOffset := binary.BigEndian.Uint64(trailer[24:32])
	body := uint64(len(data) - 32)

	if offIntSize < 1 || offIntSize > 8 || refSize < 1 || refSize > 8 {
		return nil, bperr("invalid trailer sizes")
	}
	if numObjects == 0 || topObject >= numObjects {
		return nil, bperr("invalid object count")
	}
	if tableOffset < uint64(len(bplistMagic)) || tableOffset > body ||
		numObjects > (body-tableOffset)/uint64(offIntSize) {
		return nil, bperr("offset table out of range")
	}
	if refSize < 8 && numObjects > 1<<(8*uint(refSize)) {
		return nil, bperr("object references too small")
	}
	b := &bplist{data: data[:body], refSize: refSize}
	b.offsets = make([]uint64, numObjects)
	for i := range b.offsets {
		pos := tableOffset + uint64(i*offIntSize)
		off := readUint(data[pos : pos+uint64(offIntSize)])
		if off < uint64(len(bplistMagic)) || off >= tableOffset {
			return nil, bperr("object %d offset out of range", i)
		}
		b.offsets[i] = off
	}
	b.inProgress = make([]bool, numObjects)
	b.budget = 1<<20 + 64*int(numObjects)
	b.bytes = decodedBytesFactor*uint64(len(data)) + decodedBytesSlack
	return b.object(topObject, 0)
}

func readUint(p []byte) uint64 {
	var v uint64
	for _, c := range p {
		v = v<<8 | uint64(c)
	}
	return v
}

// need returns data[off:off+n] or an error.
func (b *bplist) need(off, n uint64) ([]byte, error) {
	if off > uint64(len(b.data)) || n > uint64(len(b.data))-off {
		return nil, bperr("object data out of range")
	}
	return b.data[off : off+n], nil
}

// count decodes the length of a variable-sized object whose marker low
// nibble is nib, returning the length and the offset of its content.
func (b *bplist) count(off uint64, nib byte) (uint64, uint64, error) {
	if nib != 0x0f {
		return uint64(nib), off + 1, nil
	}
	hdr, err := b.need(off+1, 1)
	if err != nil {
		return 0, 0, err
	}
	if hdr[0]&0xf0 != 0x10 || hdr[0]&0x0f > 3 {
		return 0, 0, bperr("invalid length marker")
	}
	size := uint64(1) << (hdr[0] & 0x0f)
	p, err := b.need(off+2, size)
	if err != nil {
		return 0, 0, err
	}
	return readUint(p), off + 2 + size, nil
}

func (b *bplist) object(ref uint64, depth int) (any, error) {
	if ref >= uint64(len(b.offsets)) {
		return nil, bperr("object reference %d out of range", ref)
	}
	if depth > maxParseDepth {
		return nil, bperr("nesting too deep")
	}
	if b.budget--; b.budget < 0 {
		return nil, bperr("too many object references")
	}
	if b.inProgress[ref] {
		return nil, bperr("object reference cycle")
	}
	off := b.offsets[ref]
	m, err := b.need(off, 1)
	if err != nil {
		return nil, err
	}
	marker := m[0]
	hi, lo := marker>>4, marker&0x0f
	switch hi {
	case 0x0:
		switch marker {
		case 0x00, 0x0f:
			return nil, nil
		case 0x08:
			return false, nil
		case 0x09:
			return true, nil
		}
	case 0x1: // integer, 2^lo bytes
		if lo > 4 {
			break
		}
		size := uint64(1) << lo
		p, err := b.need(off+1, size)
		if err != nil {
			return nil, err
		}
		switch size {
		case 8:
			return int64(binary.BigEndian.Uint64(p)), nil
		case 16:
			// 128-bit: CF writes uint64 values > MaxInt64 this way.
			hiw, low := binary.BigEndian.Uint64(p[:8]), binary.BigEndian.Uint64(p[8:])
			switch {
			case hiw == 0 && low > math.MaxInt64:
				return low, nil
			case hiw == 0:
				return int64(low), nil
			case hiw == math.MaxUint64 && low > math.MaxInt64:
				return int64(low), nil
			}
			return nil, bperr("128-bit integer out of range")
		default: // 1, 2, 4 bytes are unsigned
			return int64(readUint(p)), nil
		}
	case 0x2: // real
		switch lo {
		case 2:
			p, err := b.need(off+1, 4)
			if err != nil {
				return nil, err
			}
			return float64(math.Float32frombits(binary.BigEndian.Uint32(p))), nil
		case 3:
			p, err := b.need(off+1, 8)
			if err != nil {
				return nil, err
			}
			return math.Float64frombits(binary.BigEndian.Uint64(p)), nil
		}
	case 0x3: // date
		if marker != 0x33 {
			break
		}
		p, err := b.need(off+1, 8)
		if err != nil {
			return nil, err
		}
		secs := math.Float64frombits(binary.BigEndian.Uint64(p))
		if math.IsNaN(secs) || math.IsInf(secs, 0) || math.Abs(secs) > 1e17 {
			return nil, bperr("invalid date")
		}
		whole, frac := math.Modf(secs)
		return appleEpoch.Add(time.Duration(whole) * time.Second).
			Add(time.Duration(frac * float64(time.Second))).UTC(), nil
	case 0x4: // data
		n, start, err := b.count(off, lo)
		if err != nil {
			return nil, err
		}
		p, err := b.need(start, n)
		if err != nil {
			return nil, err
		}
		if err := b.charge(n); err != nil {
			return nil, err
		}
		return append([]byte{}, p...), nil
	case 0x5: // ASCII string
		n, start, err := b.count(off, lo)
		if err != nil {
			return nil, err
		}
		p, err := b.need(start, n)
		if err != nil {
			return nil, err
		}
		if err := b.charge(n); err != nil {
			return nil, err
		}
		return string(p), nil
	case 0x6: // UTF-16BE string, n code units
		n, start, err := b.count(off, lo)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(b.data))/2 {
			return nil, bperr("string length out of range")
		}
		p, err := b.need(start, 2*n)
		if err != nil {
			return nil, err
		}
		// uint16 scratch + up to 3 UTF-8 bytes per code unit
		if err := b.charge(5 * n); err != nil {
			return nil, err
		}
		u := make([]uint16, n)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(p[2*i:])
		}
		return string(utf16.Decode(u)), nil
	case 0x8: // UID (keyed archives); exposed as an unsigned integer
		p, err := b.need(off+1, uint64(lo)+1)
		if err != nil {
			return nil, err
		}
		if lo > 7 {
			return nil, bperr("UID too large")
		}
		return readUint(p), nil
	case 0xA, 0xC: // array, set
		n, start, err := b.count(off, lo)
		if err != nil {
			return nil, err
		}
		refs, err := b.refs(start, n)
		if err != nil {
			return nil, err
		}
		if err := b.charge(16 * n); err != nil { // interface slots
			return nil, err
		}
		b.inProgress[ref] = true
		defer func() { b.inProgress[ref] = false }()
		a := make([]any, len(refs))
		for i, r := range refs {
			if a[i], err = b.object(r, depth+1); err != nil {
				return nil, err
			}
		}
		return a, nil
	case 0xD: // dict: n key refs then n value refs
		n, start, err := b.count(off, lo)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(b.data)) {
			return nil, bperr("dict size out of range")
		}
		refs, err := b.refs(start, 2*n)
		if err != nil {
			return nil, err
		}
		if err := b.charge(48 * n); err != nil { // map entry overhead
			return nil, err
		}
		b.inProgress[ref] = true
		defer func() { b.inProgress[ref] = false }()
		d := make(map[string]any, n)
		for i := uint64(0); i < n; i++ {
			k, err := b.object(refs[i], depth+1)
			if err != nil {
				return nil, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, bperr("dict key is %T, not a string", k)
			}
			v, err := b.object(refs[n+i], depth+1)
			if err != nil {
				return nil, err
			}
			d[ks] = v
		}
		return d, nil
	}
	return nil, bperr("unknown object marker 0x%02x", marker)
}

func (b *bplist) refs(start, n uint64) ([]uint64, error) {
	if n > uint64(len(b.data))/uint64(b.refSize) {
		return nil, bperr("collection size out of range")
	}
	p, err := b.need(start, n*uint64(b.refSize))
	if err != nil {
		return nil, err
	}
	refs := make([]uint64, n)
	for i := range refs {
		refs[i] = readUint(p[i*b.refSize : (i+1)*b.refSize])
	}
	return refs, nil
}
