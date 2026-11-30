// Package agentinstall builds the MDM payloads that install the Ordinode
// Agent on MDM-managed devices (core.CommandInstallAgentConfig and
// core.CommandInstallAgent). It is pure (no I/O).
//
//	macOS  InstallEnterpriseApplication with an inline Manifest:
//	       {items:[{assets:[{kind:"software-package", url, sha256-size,
//	       sha256s:[...]}], metadata:{kind:"software", title:"Ordinode Agent",
//	       bundle-identifier, bundle-version}}]}; the pkg must be a signed
//	       distribution package (Developer ID Installer, notarized).
//	       InstallAgentConfig: InstallProfile of a generated, unsigned
//	       .mobileconfig with one com.apple.ManagedClient.preferences payload
//	       for domain AgentPreferenceDomain (ServerURL, EnrollmentToken).
//	Windows ./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/{ProductCode}/DownloadInstall:
//	       Add (Format node) then Exec with Format xml and the MsiInstallJob
//	       document (ContentURL, FileHash = upper-case SHA-256, CommandLine
//	       "/quiet SERVERURL=<url> ENROLLMENTTOKEN=<secret>", TimeOut 10,
//	       RetryCount 3, RetryInterval 5). All XML values escaped.
//
// OWNER: module M4 "agentapi + agents". Imports allowed: standard library,
// internal/core, internal/plist.
//
// Wiring (M4 file-level grant): internal/apple/commands/platform.go routes
// CommandInstallAgent / CommandInstallAgentConfig to ApplePayload, and
// internal/windows/omadm/platform.go routes CommandInstallAgent to
// WindowsOps (CommandInstallAgentConfig -> ErrInvalid on Windows); both add
// the types to SupportedCommands and update their platform tests (the
// apple test pins the count 10 -> 12, omadm requires every supported type
// to build). Until then Enqueue rejects the types with ErrInvalid.
//
// The "secret" these builders embed is, for MDM-driven installs, an install
// TICKET ("ticket:<random>"), not an agent enrollment token: see
// internal/agentapi/NOTES.md ("Install tickets") for why a viewer who reads
// the stored command payload cannot silently use it.
//
// Required tests: plist round trip of both Apple payloads (plist.Unmarshal),
// SHA-256 / URL / ProductCode validation, XML escaping of the command line
// (a token or URL containing <&"> cannot break the MsiInstallJob), Windows
// ops order and formats.
package agentinstall
