// Package plist encodes and decodes Apple XML property lists
// (<?xml ...?><!DOCTYPE plist ...><plist version="1.0">...</plist>).
//
// OWNER: implementer #1. Imports: standard library only (no internal packages).
//
// Go <-> plist mapping (both directions):
//
//	string                    <string>
//	bool                      <true/> / <false/>
//	int, int8..int64          <integer>
//	uint, uint8..uint64       <integer>
//	float32, float64          <real>
//	time.Time                 <date> (RFC 3339, UTC, second precision: 2006-01-02T15:04:05Z)
//	[]byte                    <data> (base64; decoding must tolerate whitespace/newlines)
//	struct                    <dict> (exported fields; see tags)
//	map[string]T              <dict> (Marshal emits keys sorted)
//	[]T, [N]T                 <array>
//	pointer                   the pointee; nil pointer / nil interface fields are omitted
//	any (interface{})         dynamic value; when DECODING into any the result types are:
//	                          string, bool, int64 (uint64 if > MaxInt64), float64,
//	                          time.Time, []byte, map[string]any, []any
//
// Struct tags: `plist:"Key"`, `plist:"Key,omitempty"`, `plist:"-"` (skip),
// `plist:",omitempty"` (Go field name as key). Untagged exported fields use the
// Go field name as key. Anonymous (embedded) struct fields are flattened like
// encoding/json. omitempty omits false, 0, "", nil, empty slice/map, zero time.
//
// Unmarshal: unknown keys are ignored; a missing key leaves the field
// untouched; <integer> into a float field and <real> with integral value into
// an int field are accepted; type mismatches return an error naming the key.
// Unmarshal accepts input with or without the XML header/DOCTYPE and a
// UTF-8 BOM. Binary plists ("bplist00") are decoded with the same mapping
// (binary null leaves the destination untouched; UIDs decode as uint64);
// malformed or unsupported binary input returns an error wrapping
// ErrBinaryPlist. Decoding a
// <dict> into a struct is case-sensitive on keys.
//
// Marshal emits the standard header, DOCTYPE and <plist version="1.0">,
// tab-indented, with XML special characters escaped.
package plist
