package plist

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
)

// ErrBinaryPlist is returned (wrapped) by Unmarshal for binary ("bplist00")
// input that is malformed or uses features this package does not decode.
// Well-formed binary property lists are decoded like XML ones.
var ErrBinaryPlist = errors.New("plist: invalid or unsupported binary property list")

// Marshal returns the XML property list encoding of v. v must be a value
// whose top level encodes to a dict, array or scalar (any supported type).
func Marshal(v any) ([]byte, error) {
	return marshal(v)
}

// Unmarshal parses an XML property list into the value pointed to by v
// (a non-nil pointer). See the package documentation for the mapping.
func Unmarshal(data []byte, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("plist: Unmarshal requires a non-nil pointer, got %T", v)
	}
	var (
		tree any
		err  error
	)
	if bytes.HasPrefix(data, []byte(bplistMagic)) {
		tree, err = parseBinary(data)
	} else if bytes.HasPrefix(data, []byte("bplist")) {
		return fmt.Errorf("%w: unsupported version %q", ErrBinaryPlist, data[:min(len(data), 8)])
	} else {
		tree, err = parseXML(data)
	}
	if err != nil {
		return err
	}
	return assign(rv.Elem(), tree, "")
}
