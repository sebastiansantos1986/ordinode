package commands

import (
	"fmt"

	"github.com/sebastiansantos1986/ordinode/internal/agentinstall"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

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
//	CommandUnenroll                 -> RemoveProfile(req.ProfileIdentifier): the
//	                                   enrollment profile's PayloadIdentifier
//	                                   (required; removing it removes every
//	                                   managed profile and the MDM payload)
//	CommandInstallAgentConfig       -> agentinstall.ApplePayload (InstallProfile of the
//	                                   generated com.ordinode.agent managed-preferences
//	                                   profile; req.AgentInstall required)
//	CommandInstallAgent             -> agentinstall.ApplePayload (InstallEnterpriseApplication
//	                                   with an inline manifest; req.AgentInstall required)
//	anything else                   -> core.ErrInvalid
//
// ParseResult: DeviceInformation/SecurityInfo/InstalledApplicationList/
// ProfileList -> the corresponding Parse* on cmd.Result; others (including
// Unenroll, whose result is a plain Acknowledged/Error) (nil, nil).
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
		core.CommandUnenroll, core.CommandInstallAgentConfig, core.CommandInstallAgent,
	}
}

func checkProfilePlatform(profile *core.Profile) error {
	if profile != nil && profile.Platform != "" && profile.Platform != core.PlatformMacOS {
		return fmt.Errorf("commands: profile %q is for platform %q: %w", profile.ID, profile.Platform, core.ErrInvalid)
	}
	return nil
}

func (Platform) BuildCommand(cmd *core.Command, req core.CommandRequest, profile *core.Profile) error {
	if cmd == nil {
		return fmt.Errorf("commands: nil command: %w", core.ErrInvalid)
	}
	typ := req.Type
	if typ == "" {
		typ = cmd.Type
	}
	var (
		payload []byte
		err     error
	)
	switch typ {
	case core.CommandDeviceInformation:
		payload, err = DeviceInformation(cmd.ID, req.Queries)
	case core.CommandSecurityInfo:
		payload, err = SecurityInfo(cmd.ID)
	case core.CommandInstalledApplicationList:
		payload, err = InstalledApplicationList(cmd.ID, req.ManagedOnly)
	case core.CommandProfileList:
		payload, err = ProfileList(cmd.ID)
	case core.CommandInstallProfile:
		if profile == nil {
			return fmt.Errorf("commands: InstallProfile requires a stored profile: %w", core.ErrInvalid)
		}
		if err := checkProfilePlatform(profile); err != nil {
			return err
		}
		payload, err = InstallProfile(cmd.ID, profile.MobileConfig)
	case core.CommandRemoveProfile:
		if err := checkProfilePlatform(profile); err != nil {
			return err
		}
		ident := req.ProfileIdentifier
		if profile != nil {
			ident = profile.Identifier
			if ident == "" && len(profile.MobileConfig) > 0 {
				if ident, err = ProfileIdentifier(profile.MobileConfig); err != nil {
					return err
				}
			}
		}
		payload, err = RemoveProfile(cmd.ID, ident)
	case core.CommandDeviceLock:
		payload, err = DeviceLock(cmd.ID, req.PIN, req.Message, req.PhoneNumber)
	case core.CommandEraseDevice:
		payload, err = EraseDevice(cmd.ID, req.PIN)
	case core.CommandRestartDevice:
		payload, err = RestartDevice(cmd.ID)
	case core.CommandUnenroll:
		// Always the enrollment profile identifier; never a stored profile.
		if req.ProfileIdentifier == "" {
			return fmt.Errorf("commands: Unenroll requires the enrollment profile identifier: %w", core.ErrInvalid)
		}
		payload, err = RemoveProfile(cmd.ID, req.ProfileIdentifier)
	case core.CommandInstallAgentConfig, core.CommandInstallAgent:
		if req.AgentInstall == nil {
			return fmt.Errorf("commands: %s requires agent_install: %w", typ, core.ErrInvalid)
		}
		payload, err = agentinstall.ApplePayload(cmd.ID, typ, *req.AgentInstall)
	default:
		return fmt.Errorf("commands: unsupported macOS command type %q: %w", typ, core.ErrInvalid)
	}
	if err != nil {
		return err
	}
	cmd.ApplePayload = payload
	return nil
}

func (Platform) ParseResult(cmd *core.Command) (*core.InventorySnapshot, error) {
	if cmd == nil {
		return nil, fmt.Errorf("commands: nil command: %w", core.ErrInvalid)
	}
	var parse func([]byte) (*core.InventorySnapshot, error)
	switch cmd.Type {
	case core.CommandDeviceInformation:
		parse = ParseDeviceInformation
	case core.CommandSecurityInfo:
		parse = ParseSecurityInfo
	case core.CommandInstalledApplicationList:
		parse = ParseInstalledApplicationList
	case core.CommandProfileList:
		parse = ParseProfileList
	default:
		return nil, nil
	}
	if len(cmd.Result) == 0 {
		return nil, fmt.Errorf("commands: %s result is empty: %w", cmd.Type, core.ErrInvalid)
	}
	return parse(cmd.Result)
}

func (Platform) ValidateProfile(p *core.Profile) error {
	if p == nil {
		return fmt.Errorf("commands: nil profile: %w", core.ErrInvalid)
	}
	if err := checkProfilePlatform(p); err != nil {
		return err
	}
	if len(p.MobileConfig) == 0 {
		return fmt.Errorf("commands: profile has no mobileconfig: %w", core.ErrInvalid)
	}
	id, err := validateMobileConfig(p.MobileConfig)
	if err != nil {
		return err
	}
	p.Identifier = id
	return nil
}
