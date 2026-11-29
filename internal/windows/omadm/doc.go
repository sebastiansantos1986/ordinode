// Package omadm implements the Windows OMA-DM management endpoint
// ([MS-MDM], OMA-DM 1.2 SyncML representation/protocol) and the Windows
// core.PlatformCommands (command -> CSP operation mapping, result parsing).
//
// OWNER: implementer #8.
// Imports allowed: standard library, mdm/internal/core, mdm/internal/pki,
// mdm/internal/identity.
//
// SyncML types (SyncML, SyncHdr, SyncBody, Status, Results, Alert, Get, Add,
// Replace, Delete, Exec, Item, Meta, ...) are private to this package (or
// exported at the implementer's discretion — no other package uses them).
// Namespace: SyncML:SYNCML1.2 on <SyncML>, syncml:metinf on <Meta> children.
// Content-Type in and out: application/vnd.syncml.dm+xml.
//
// Request handling (core.PathWindowsManagement, POST only):
//  1. Identity: cfg.ClientCerts.ClientCert(r) -> cfg.CA.Verify -> fingerprint.
//     Failure -> 401 (no body).
//  2. Devices.Identify(ctx, windows, fingerprint, "") BEFORE parsing
//     (ErrUnauthorized -> 401), so unbound certs never reach the parser.
//  3. Parse SyncML (limits: see NOTES.md; too complex -> 413, malformed ->
//     400). SyncHdr Source/LocURI must EqualFold Device.Identifier (else
//     401). Context gets core.WithActor("device:"+id).
//  4. Session state: one live session per device (a new SessionID replaces
//     the old one; requests of a device are serialized), in memory with TTL
//     cfg.SessionTTL: next server MsgID, next CmdID, and the in-flight map
//     (MsgID, CmdID) -> (command ID, op index).
//  5. Response SyncHdr: VerDTD 1.2, VerProto DM/1.2, same SessionID, MsgID =
//     server message counter (starting at 1), Target/LocURI = DeviceID,
//     Source/LocURI = JoinURL(ServerURL, PathWindowsManagement).
//  6. Response SyncBody, CmdIDs starting at 1 per message:
//     a. Status for SyncHdr (CmdRef 0, Cmd "SyncHdr", MsgRef = client MsgID,
//     Data 200).
//     b. Status 200 for every client Alert/Replace/Add/Exec/Get/Results
//     (MsgRef, CmdRef = its CmdID, Cmd name). Client Status elements are
//     never acknowledged.
//     c. Client Alerts: 1201 (client-initiated session), 1200 (server
//     initiated), 1224 (generic, com.microsoft/MDM/LoginStatus): just
//     Status 200. 1226 with Meta Type
//     "com.microsoft:mdm.unenrollment.userrequest" ->
//     Devices.Unenroll(id, "unenroll_alert"); no commands are sent.
//     d. Client Status/Results with MsgRef/CmdRef matching the in-flight map
//     update the op's WindowsOpResult (Status Data, Results Item
//     Meta/Format and Data). When every op of a command has a status:
//     Commands.ReportResult with Status acknowledged if every op status
//     is 2xx (for CommandDeviceInformation and WindowsRaw Gets, 404/405
//     /406 also count as success: node unsupported), else error with
//     ErrorMessage listing "<LocURI>: <code>" of failures.
//     e. Commands.PendingForDevice(id, cfg.MaxCommandsPerMessage); skip any
//     command already in flight in this session; append one SyncML
//     element per WindowsOp (Get/Add/Replace/Delete/Exec with Item
//     Target/LocURI, Meta Format/Type, Data) and record them in flight.
//     f. <Final/>.
//     The session ends naturally when our message carries only Status
//     elements (no new commands): the device then stops.
//
// Result parsing (ParseResult for CommandDeviceInformation), LocURI ->
// snapshot field:
//
//	./DevDetail/Ext/Microsoft/DNSComputerName  -> DeviceName
//	./DevDetail/Ext/Microsoft/SMBIOSSerialNumber -> SerialNumber
//	./DevInfo/Man                              -> Manufacturer
//	./DevInfo/Mod                              -> Model
//	./DevDetail/Ext/Microsoft/OSPlatform       -> OSName
//	./DevDetail/SwV                            -> OSVersion
//	./DevDetail/HwV, ./DevDetail/FwV           -> HardwareVersion, FirmwareVersion
//	./DevDetail/Ext/Microsoft/TotalStorage     -> StorageTotalBytes (MB * 1<<20)
//	./DevDetail/Ext/Microsoft/TotalRAM         -> MemoryBytes (MB * 1<<20)
//	./DevDetail/Ext/WLANMACAddress             -> WiFiMAC
//	every successful Get                       -> Extra[LocURI] = Data
//
// CommandWindowsRaw with at least one successful Get -> snapshot with only
// Extra. Other types -> (nil, nil).
package omadm
