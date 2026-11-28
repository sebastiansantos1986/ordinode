package plist

import (
	"errors"
	"fmt"
)

// ErrBinaryPlist is returned by Unmarshal for binary ("bplist00") input.
var ErrBinaryPlist = errors.New("plist: binary property lists are not supported")

// Marshal returns the XML property list encoding of v. v must be a value
// whose top level encodes to a dict, array or scalar (any supported type).
func Marshal(v any) ([]byte, error) {
	return nil, fmt.Errorf("plist.Marshal: %w", errors.ErrUnsupported)
}

// Unmarshal parses an XML property list into the value pointed to by v
// (a non-nil pointer). See the package documentation for the mapping.
func Unmarshal(data []byte, v any) error {
	return fmt.Errorf("plist.Unmarshal: %w", errors.ErrUnsupported)
}
