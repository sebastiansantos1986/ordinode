package omadm

import (
	"fmt"

	"mdm/internal/core"
)

// Well-known LocURIs.
const (
	LocURIRebootNow             = "./Device/Vendor/MSFT/Reboot/RebootNow"
	LocURIRemoteWipe            = "./Device/Vendor/MSFT/RemoteWipe/doWipe"
	LocURIDevicePasswordEnabled = "./Device/Vendor/MSFT/Policy/Config/DeviceLock/DevicePasswordEnabled"
)

// DeviceInformationLocURIs are the Gets sent for CommandDeviceInformation, in order.
var DeviceInformationLocURIs = []string{
	"./DevInfo/DevId",
	"./DevInfo/Man",
	"./DevInfo/Mod",
	"./DevInfo/Lang",
	"./DevInfo/DmV",
	"./DevDetail/SwV",
	"./DevDetail/HwV",
	"./DevDetail/FwV",
	"./DevDetail/OEM",
	"./DevDetail/DevTyp",
	"./DevDetail/Ext/Microsoft/DNSComputerName",
	"./DevDetail/Ext/Microsoft/OSPlatform",
	"./DevDetail/Ext/Microsoft/TotalStorage",
	"./DevDetail/Ext/Microsoft/TotalRAM",
	"./DevDetail/Ext/Microsoft/SMBIOSSerialNumber",
	"./DevDetail/Ext/WLANMACAddress",
}

// Platform is the Windows core.PlatformCommands implementation.
//
// BuildCommand mapping -> cmd.WindowsOps:
//
//	CommandDeviceInformation -> Get each of DeviceInformationLocURIs
//	CommandInstallProfile    -> per ProfileItem: {Verb (default Replace), LocURI, Format, Type, Data}
//	CommandRemoveProfile     -> per ProfileItem in reverse order: {Delete, LocURI}
//	CommandDeviceLock        -> {Replace, LocURIDevicePasswordEnabled, "int", "text/plain", "0"},
//	                            {Exec, LocURIRebootNow, "null", "", ""}
//	CommandEraseDevice       -> {Exec, LocURIRemoteWipe, "chr", "text/plain", ""}
//	CommandRestartDevice     -> {Exec, LocURIRebootNow, "null", "", ""}
//	CommandWindowsRaw        -> req.WindowsOps verbatim (validated: known verb,
//	                            LocURI starts with "./", non-empty)
//	anything else            -> core.ErrInvalid
type Platform struct{}

var _ core.PlatformCommands = Platform{}

// NewPlatform returns the Windows PlatformCommands.
func NewPlatform() Platform { return Platform{} }

func (Platform) Platform() core.Platform { return core.PlatformWindows }

func (Platform) SupportedCommands() []core.CommandType {
	return []core.CommandType{
		core.CommandDeviceInformation, core.CommandInstallProfile, core.CommandRemoveProfile,
		core.CommandDeviceLock, core.CommandEraseDevice, core.CommandRestartDevice,
		core.CommandWindowsRaw,
	}
}

func (Platform) BuildCommand(cmd *core.Command, req core.CommandRequest, profile *core.Profile) error {
	return fmt.Errorf("omadm.Platform.BuildCommand: %w", core.ErrNotImplemented)
}

func (Platform) ParseResult(cmd *core.Command) (*core.InventorySnapshot, error) {
	return nil, fmt.Errorf("omadm.Platform.ParseResult: %w", core.ErrNotImplemented)
}

func (Platform) ValidateProfile(p *core.Profile) error {
	return fmt.Errorf("omadm.Platform.ValidateProfile: %w", core.ErrNotImplemented)
}
