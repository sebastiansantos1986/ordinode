package commands

import "mdm/internal/core"

// Platform is the macOS core.PlatformCommands implementation.
//
// BuildCommand mapping (cmd.ID is the CommandUUID):
//
//	CommandDeviceInformation        -> DeviceInformation(req.Queries)
//	CommandSecurityInfo             -> SecurityInfo
//	CommandInstalledApplicationList -> InstalledApplicationList(req.ManagedOnly)
//	CommandProfileList              -> ProfileList
//	CommandInstallProfile           -> InstallProfile(profile.MobileConfig)   (profile required)
//	CommandRemoveProfile            -> RemoveProfile(profile.Identifier, or req.ProfileIdentifier)
//	CommandDeviceLock               -> DeviceLock(req.PIN, req.Message, req.PhoneNumber)
//	CommandEraseDevice              -> EraseDevice(req.PIN)
//	CommandRestartDevice            -> RestartDevice
//	anything else                   -> core.ErrInvalid
//
// ParseResult: DeviceInformation/SecurityInfo/InstalledApplicationList/
// ProfileList -> the corresponding Parse* on cmd.Result; others (nil, nil).
// ValidateProfile: ProfileIdentifier(p.MobileConfig) -> p.Identifier.
type Platform struct{}

var _ core.PlatformCommands = Platform{}

// NewPlatform returns the macOS PlatformCommands.
func NewPlatform() Platform { return Platform{} }

func (Platform) Platform() core.Platform { return core.PlatformMacOS }

func (Platform) SupportedCommands() []core.CommandType {
	return []core.CommandType{
		core.CommandDeviceInformation, core.CommandSecurityInfo, core.CommandInstalledApplicationList,
		core.CommandProfileList, core.CommandInstallProfile, core.CommandRemoveProfile,
		core.CommandDeviceLock, core.CommandEraseDevice, core.CommandRestartDevice,
	}
}

func (Platform) BuildCommand(cmd *core.Command, req core.CommandRequest, profile *core.Profile) error {
	return notImpl("Platform.BuildCommand")
}

func (Platform) ParseResult(cmd *core.Command) (*core.InventorySnapshot, error) {
	return nil, notImpl("Platform.ParseResult")
}

func (Platform) ValidateProfile(p *core.Profile) error {
	return notImpl("Platform.ValidateProfile")
}
