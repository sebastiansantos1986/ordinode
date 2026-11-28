// Package commands builds Apple MDM command plists and parses command
// responses into core inventory types. It also provides the macOS
// core.PlatformCommands implementation (NewPlatform).
//
// OWNER: implementer #6.
// Imports allowed: standard library, mdm/internal/core, mdm/internal/plist,
// mdm/internal/cms (only cms.Parse, to read the content of signed
// .mobileconfig files in ValidateProfile).
//
// Command plist layout (Apple "Commands and Queries"):
//
//	<dict>
//	  <key>CommandUUID</key><string>{uuid}</string>
//	  <key>Command</key><dict><key>RequestType</key><string>{Type}</string> ...params</dict>
//	</dict>
//
// Builders and their parameters:
//
//	DeviceInformation        Queries []string (DefaultDeviceInformationQueries if empty)
//	SecurityInfo             -
//	InstalledApplicationList ManagedAppsOnly bool (only when true)
//	ProfileList              -
//	InstallProfile           Payload <data> (the .mobileconfig bytes verbatim)
//	RemoveProfile            Identifier string
//	DeviceLock               PIN (6 digits, optional), Message, PhoneNumber (optional, omitted if empty)
//	EraseDevice              PIN (6 digits, optional; omitted if empty)
//	RestartDevice            -
//
// PIN validation: empty or exactly 6 ASCII digits, else error wrapping core.ErrInvalid.
//
// Response parsing (Apple "Command responses"): every response dict carries
// UDID (or EnrollmentID), CommandUUID, Status ("Acknowledged", "Error",
// "CommandFormatError", "NotNow", "Idle") and optionally ErrorChain.
// Result-specific keys: DeviceInformation -> QueryResponses dict;
// SecurityInfo -> SecurityInfo dict (FDE_Enabled, FirewallSettings.FirewallEnabled,
// SystemIntegrityProtectionEnabled, PasscodePresent); InstalledApplicationList ->
// InstalledApplicationList array (Name, Identifier, Version, ShortVersion,
// BundleSize); ProfileList -> ProfileList array (PayloadIdentifier,
// PayloadDisplayName, PayloadUUID, PayloadVersion, IsManaged? absent -> true).
// DeviceCapacity / AvailableDeviceCapacity are GB (float): bytes = GB*1e9.
package commands
