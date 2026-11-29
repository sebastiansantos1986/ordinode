package commands

import (
	"errors"
	"fmt"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
)

// Apple RequestType values (equal to the core.CommandType names for the
// commands we support).
const (
	RequestDeviceInformation        = "DeviceInformation"
	RequestSecurityInfo             = "SecurityInfo"
	RequestInstalledApplicationList = "InstalledApplicationList"
	RequestProfileList              = "ProfileList"
	RequestInstallProfile           = "InstallProfile"
	RequestRemoveProfile            = "RemoveProfile"
	RequestDeviceLock               = "DeviceLock"
	RequestEraseDevice              = "EraseDevice"
	RequestRestartDevice            = "RestartDevice"
)

// Response Status values.
const (
	StatusAcknowledged       = "Acknowledged"
	StatusError              = "Error"
	StatusCommandFormatError = "CommandFormatError"
	StatusNotNow             = "NotNow"
	StatusIdle               = "Idle"
)

// DefaultDeviceInformationQueries is used when no queries are given.
var DefaultDeviceInformationQueries = []string{
	"DeviceName", "OSVersion", "BuildVersion", "ModelName", "Model", "ProductName",
	"SerialNumber", "UDID", "DeviceCapacity", "AvailableDeviceCapacity",
	"WiFiMAC", "BluetoothMAC", "EthernetMACs", "IsSupervised", "IsActivationLockEnabled",
}

// EraseDevice ObliterationBehavior values (macOS 12+, Apple "EraseDeviceCommand").
const (
	ObliterationDefault               = "Default"
	ObliterationDoNotObliterate       = "DoNotObliterate"
	ObliterationObliterateWithWarning = "ObliterateWithWarning"
	ObliterationAlways                = "Always"
)

// EraseOptions are the optional parameters of EraseDeviceWithOptions.
type EraseOptions struct {
	// PIN: empty or exactly 6 ASCII digits.
	PIN string
	// ObliterationBehavior: "" (omitted) or one of the Obliteration* constants.
	ObliterationBehavior string
}

// envelope is the top-level command plist.
type envelope struct {
	CommandUUID string         `plist:"CommandUUID"`
	Command     map[string]any `plist:"Command"`
}

// marshalCommand wraps the Command dict into the full command plist.
func marshalCommand(uuid string, cmd map[string]any, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	if uuid == "" {
		return nil, fmt.Errorf("commands: empty CommandUUID: %w", core.ErrInvalid)
	}
	b, err := plist.Marshal(envelope{CommandUUID: uuid, Command: cmd})
	if err != nil {
		return nil, fmt.Errorf("commands: marshal %v: %w", cmd["RequestType"], err)
	}
	return b, nil
}

// ValidatePIN checks a macOS lock/erase PIN: empty or exactly 6 ASCII
// digits. Errors wrap core.ErrInvalid.
func ValidatePIN(pin string) error {
	if pin == "" {
		return nil
	}
	if len(pin) != 6 {
		return fmt.Errorf("commands: PIN must be exactly 6 digits: %w", core.ErrInvalid)
	}
	for i := 0; i < len(pin); i++ {
		if pin[i] < '0' || pin[i] > '9' {
			return fmt.Errorf("commands: PIN must contain only digits 0-9: %w", core.ErrInvalid)
		}
	}
	return nil
}

func request(rt string) map[string]any { return map[string]any{"RequestType": rt} }

// --- Command dict builders (no plist encoding; used by the exported builders).

func deviceInformationDict(queries []string) (map[string]any, error) {
	if len(queries) == 0 {
		queries = DefaultDeviceInformationQueries
	}
	q := make([]string, 0, len(queries))
	for _, s := range queries {
		if s == "" {
			return nil, fmt.Errorf("commands: empty DeviceInformation query name: %w", core.ErrInvalid)
		}
		q = append(q, s)
	}
	d := request(RequestDeviceInformation)
	d["Queries"] = q
	return d, nil
}

func installedApplicationListDict(managedOnly bool) map[string]any {
	d := request(RequestInstalledApplicationList)
	if managedOnly {
		d["ManagedAppsOnly"] = true
	}
	return d
}

func installProfileDict(mobileconfig []byte) (map[string]any, error) {
	if len(mobileconfig) == 0 {
		return nil, fmt.Errorf("commands: InstallProfile: empty payload: %w", core.ErrInvalid)
	}
	d := request(RequestInstallProfile)
	d["Payload"] = append([]byte(nil), mobileconfig...)
	return d, nil
}

func removeProfileDict(identifier string) (map[string]any, error) {
	if identifier == "" {
		return nil, fmt.Errorf("commands: RemoveProfile: empty identifier: %w", core.ErrInvalid)
	}
	d := request(RequestRemoveProfile)
	d["Identifier"] = identifier
	return d, nil
}

func deviceLockDict(pin, message, phoneNumber string) (map[string]any, error) {
	if err := ValidatePIN(pin); err != nil {
		return nil, err
	}
	d := request(RequestDeviceLock)
	if pin != "" {
		d["PIN"] = pin
	}
	if message != "" {
		d["Message"] = message
	}
	if phoneNumber != "" {
		d["PhoneNumber"] = phoneNumber
	}
	return d, nil
}

func eraseDeviceDict(opts EraseOptions) (map[string]any, error) {
	if err := ValidatePIN(opts.PIN); err != nil {
		return nil, err
	}
	d := request(RequestEraseDevice)
	if opts.PIN != "" {
		d["PIN"] = opts.PIN
	}
	switch opts.ObliterationBehavior {
	case "":
	case ObliterationDefault, ObliterationDoNotObliterate, ObliterationObliterateWithWarning, ObliterationAlways:
		d["ObliterationBehavior"] = opts.ObliterationBehavior
	default:
		return nil, fmt.Errorf("commands: unknown ObliterationBehavior %q: %w", opts.ObliterationBehavior, core.ErrInvalid)
	}
	return d, nil
}

// --- Builders: each returns the complete command plist. uuid becomes CommandUUID.

// DeviceInformation builds a DeviceInformation command with the given
// Queries (DefaultDeviceInformationQueries when empty).
func DeviceInformation(uuid string, queries []string) ([]byte, error) {
	d, err := deviceInformationDict(queries)
	return marshalCommand(uuid, d, err)
}

// SecurityInfo builds a SecurityInfo command.
func SecurityInfo(uuid string) ([]byte, error) {
	return marshalCommand(uuid, request(RequestSecurityInfo), nil)
}

// InstalledApplicationList builds an InstalledApplicationList command;
// ManagedAppsOnly is included only when true.
func InstalledApplicationList(uuid string, managedOnly bool) ([]byte, error) {
	return marshalCommand(uuid, installedApplicationListDict(managedOnly), nil)
}

// ProfileList builds a ProfileList command.
func ProfileList(uuid string) ([]byte, error) {
	return marshalCommand(uuid, request(RequestProfileList), nil)
}

// InstallProfile builds an InstallProfile command whose Payload <data> is
// the .mobileconfig bytes verbatim.
func InstallProfile(uuid string, mobileconfig []byte) ([]byte, error) {
	d, err := installProfileDict(mobileconfig)
	return marshalCommand(uuid, d, err)
}

// RemoveProfile builds a RemoveProfile command for the given
// PayloadIdentifier.
func RemoveProfile(uuid string, identifier string) ([]byte, error) {
	d, err := removeProfileDict(identifier)
	return marshalCommand(uuid, d, err)
}

// DeviceLock builds a DeviceLock command. pin is optional (6 digits);
// message and phoneNumber are omitted when empty.
func DeviceLock(uuid, pin, message, phoneNumber string) ([]byte, error) {
	d, err := deviceLockDict(pin, message, phoneNumber)
	return marshalCommand(uuid, d, err)
}

// EraseDevice builds an EraseDevice command. pin is optional (6 digits).
func EraseDevice(uuid, pin string) ([]byte, error) {
	return EraseDeviceWithOptions(uuid, EraseOptions{PIN: pin})
}

// EraseDeviceWithOptions builds an EraseDevice command with an optional PIN
// and ObliterationBehavior.
func EraseDeviceWithOptions(uuid string, opts EraseOptions) ([]byte, error) {
	d, err := eraseDeviceDict(opts)
	return marshalCommand(uuid, d, err)
}

// RestartDevice builds a RestartDevice command.
func RestartDevice(uuid string) ([]byte, error) {
	return marshalCommand(uuid, request(RequestRestartDevice), nil)
}

// decodeDict decodes an XML plist whose root is a <dict>. Decoding errors
// wrap core.ErrInvalid, except a not-implemented plist package whose
// errors.ErrUnsupported is propagated unchanged.
func decodeDict(what string, body []byte) (map[string]any, error) {
	if len(body) == 0 {
		return nil, fmt.Errorf("commands: %s: empty body: %w", what, core.ErrInvalid)
	}
	var v any
	if err := plist.Unmarshal(body, &v); err != nil {
		if errors.Is(err, errors.ErrUnsupported) {
			return nil, fmt.Errorf("commands: %s: %w", what, err)
		}
		return nil, fmt.Errorf("commands: %s: %w: %w", what, core.ErrInvalid, err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("commands: %s: root is %T, not a dict: %w", what, v, core.ErrInvalid)
	}
	return m, nil
}
