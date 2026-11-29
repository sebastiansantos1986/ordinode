# internal/plist — implementer notes

## Binary plists (deviation from the original doc.go stub)

The stub's doc comment said binary ("bplist00") input returns
`ErrBinaryPlist`. Per the coordinator's instruction, `Unmarshal` now decodes
well-formed binary plists with the same Go mapping as XML (binary `null`
leaves the destination untouched; UIDs decode as `uint64`; sets as arrays).
`ErrBinaryPlist` is still the sentinel: malformed/unsupported binary input
(and any "bplistNN" other than 00) returns an error wrapping it, so callers
testing `errors.Is(err, plist.ErrBinaryPlist)` for garbage binary input keep
working. doc.go was updated accordingly; no exported signature changed.
`Marshal` only emits XML.

## Additions (exported, additive)

* `*UnmarshalTypeError{Path, Value, Type, Msg}` — returned for type
  mismatches; `Path` is a key path like `QueryResponses.OSVersion` or
  `Items[3]` (`<root>` for the top level).

## Behaviour details

* Marshal: `[]byte` (and any slice of a uint8 kind) → `<data>` single-line
  base64; `[N]byte` encodes as an `<array>` but decodes from either `<data>`
  or `<array>`. nil elements inside arrays are an error; nil map values and
  nil pointer/interface struct fields are omitted. Strings: `& < >` escaped,
  `\r` written as `&#xD;`, characters XML 1.0 cannot carry (C0 controls,
  invalid UTF-8) replaced by U+FFFD. NaN/±Inf as `nan`/`+infinity`/`-infinity`.
* Unmarshal: integers may be decimal or 0x-hex; dates accept RFC 3339 (any
  offset, converted to UTC) and the offset-less form; `<data>` ignores all
  whitespace and tolerates missing padding; non-UTF-8 charsets are rejected.
  Nesting depth limited to 512; binary decoding guards against cycles,
  out-of-range offsets/lengths and shared-reference blowups.
* Embedded struct promotion follows encoding/json rules (shallowest wins,
  then tagged, else the ambiguous name is dropped). Decoding into an
  embedded *unexported* nil pointer struct is an error (cannot allocate).

## Decoded-size budget (fix agent C)

Binary decoding charges every decoded data/string byte (UTF-16 strings 5
bytes per code unit) and every array slot (16 B) / dict entry (48 B)
against a budget of `8 * len(input) + 1 MiB`; exceeding it returns an error
wrapping `ErrBinaryPlist`. This stops "many references to one large object"
amplification (2000 refs to a 1 MiB data object used to allocate ~2 GB).
mdmserver additionally refuses binary plists on device endpoints (415).
