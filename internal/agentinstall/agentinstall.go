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
// Required tests: plist round trip of both Apple payloads (plist.Unmarshal),
// SHA-256 / URL / ProductCode validation, XML escaping of the command line
// (a token or URL containing <&"> cannot break the MsiInstallJob), Windows
// ops order and formats.
package agentinstall

import "github.com/sebastiansantos1986/ordinode/internal/core"

// AgentPreferenceDomain is the managed-preferences domain the macOS agent
// reads (ServerURL, EnrollmentToken) and the agent bundle identifier.
const AgentPreferenceDomain = "com.ordinode.agent"

// ValidatePackage checks an AgentPackage for its platform (https URL,
// 64-hex SHA256, SizeBytes > 0; macOS BundleIdentifier; Windows ProductCode
// "{8-4-4-4-12}"). Errors wrap core.ErrInvalid.
func ValidatePackage(p core.AgentPackage) error { return core.ErrNotImplemented }

// ApplePayload builds the complete command plist (CommandUUID = cmdID) for
// CommandInstallAgent or CommandInstallAgentConfig.
func ApplePayload(cmdID string, typ core.CommandType, req core.AgentInstallRequest) ([]byte, error) {
	return nil, core.ErrNotImplemented
}

// AgentConfigProfile returns the unsigned .mobileconfig carrying the agent
// enrollment settings (PayloadIdentifier AgentPreferenceDomain + ".config").
func AgentConfigProfile(serverURL, enrollmentSecret, organization string) ([]byte, error) {
	return nil, core.ErrNotImplemented
}

// WindowsOps builds the OMA-DM operations for CommandInstallAgent.
func WindowsOps(req core.AgentInstallRequest) ([]core.WindowsOp, error) {
	return nil, core.ErrNotImplemented
}
