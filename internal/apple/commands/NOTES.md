# internal/apple/commands — implementer notes

## Additions (exported, non-contract)

- `ValidatePIN(pin string) error`: empty or exactly 6 ASCII digits, else `core.ErrInvalid`.
- `EraseOptions{PIN, ObliterationBehavior}` + `EraseDeviceWithOptions(uuid, opts)` and the
  `Obliteration*` constants (`Default`, `DoNotObliterate`, `ObliterateWithWarning`, `Always`).
  The contract `EraseDevice(uuid, pin)` has no ObliterationBehavior parameter and
  `core.CommandRequest` has no field for it, so `Platform.BuildCommand` never sets it.
  If the API ever needs it, core.CommandRequest must grow a field (architect decision).

## Behaviour decisions

- Builders reject an empty `uuid` (CommandUUID) with `core.ErrInvalid`. `DeviceLock`
  omits PIN/Message/PhoneNumber when empty; `EraseDevice` omits PIN when empty.
- Parsers decode to `map[string]any` and map tolerantly (unexported `*FromMap` functions
  are unit-tested directly): ints/reals/numeric strings are interchangeable, booleans may
  be `<true/>`, integers or "true"/"yes"/"1". A value of the wrong type is put into
  `Extra` instead of the typed field. A missing result key yields an empty snapshot; a
  result key of the wrong container type (e.g. `ProfileList` not an array) is `ErrInvalid`.
- DeviceInformation: `Manufacturer` = "Apple", `OSName` derived from ProductName/Model
  (macOS unless iPhone/iPad/AppleTV/Watch/RealityDevice). Both `EthernetMACs` (array) and
  the legacy `EthernetMAC` (string) are accepted and merged (deduplicated, case-insensitive).
  Every QueryResponses key not mapped to a typed field (including `UDID`, `ProductName`)
  goes into `Extra`, rendered with `%v` (maps with sorted keys, []byte as base64, dates RFC 3339).
- SecurityInfo: unmapped keys go to `Extra`; nested dicts are flattened as `Parent.Child`.
- InstalledApplicationList / ProfileList: a present-but-empty array gives a non-nil empty
  slice ("reported, none"); entries without Name+Identifier / PayloadIdentifier are skipped;
  an app without Name uses its Identifier as Name. `IsManaged` absent -> true.
- Platform.ParseResult returns `ErrInvalid` for an inventory command with empty `Result`.
- ProfileIdentifier: XML plist (optional UTF-8 BOM/leading whitespace) or DER/BER
  CMS SignedData (first byte 0x30) via `cms.Parse`; binary plists are rejected.
  ProfileIdentifier only requires PayloadIdentifier; ValidateProfile additionally requires
  `PayloadType == "Configuration"`.
- Errors from a not-yet-implemented plist/cms are propagated (wrapping
  `errors.ErrUnsupported`) instead of being reported as ErrInvalid.

## Tests

`helpers_test.go` contains a tiny test-only XML plist decoder so every fixture in
`testdata/` is checked through the mapping functions even without internal/plist; the
same assertions are repeated through the public parsers with the real plist package
(skipped via `testutil.SkipIfNotImplemented` while it is a stub).

## Fix agent C additions

- `CommandUnenroll` -> `RemoveProfile(req.ProfileIdentifier)` (the enrollment
  profile's PayloadIdentifier, filled by core; empty -> ErrInvalid; any
  stored profile argument is ignored). ParseResult returns (nil, nil) for it.
  It is in SupportedCommands, so core's admin unenroll is now graceful on macOS.
- SecurityInfo `FDE_Enabled` sets both `DiskEncryptionEnabled` and the
  deprecated `FileVaultEnabled`.
