package commands

import (
	"fmt"

	"mdm/internal/core"
)

func notImpl(fn string) error { return fmt.Errorf("commands.%s: %w", fn, core.ErrNotImplemented) }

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

// --- Builders: each returns the complete command plist. uuid becomes CommandUUID.

func DeviceInformation(uuid string, queries []string) ([]byte, error) {
	return nil, notImpl("DeviceInformation")
}
func SecurityInfo(uuid string) ([]byte, error) { return nil, notImpl("SecurityInfo") }
func InstalledApplicationList(uuid string, managedOnly bool) ([]byte, error) {
	return nil, notImpl("InstalledApplicationList")
}
func ProfileList(uuid string) ([]byte, error) { return nil, notImpl("ProfileList") }
func InstallProfile(uuid string, mobileconfig []byte) ([]byte, error) {
	return nil, notImpl("InstallProfile")
}
func RemoveProfile(uuid string, identifier string) ([]byte, error) {
	return nil, notImpl("RemoveProfile")
}
func DeviceLock(uuid, pin, message, phoneNumber string) ([]byte, error) {
	return nil, notImpl("DeviceLock")
}
func EraseDevice(uuid, pin string) ([]byte, error) { return nil, notImpl("EraseDevice") }
func RestartDevice(uuid string) ([]byte, error)    { return nil, notImpl("RestartDevice") }

// --- Response parsing

// ErrorChainItem is one element of a response ErrorChain.
type ErrorChainItem struct {
	ErrorCode            int    `plist:"ErrorCode"`
	ErrorDomain          string `plist:"ErrorDomain"`
	LocalizedDescription string `plist:"LocalizedDescription"`
	USEnglishDescription string `plist:"USEnglishDescription,omitempty"`
}

// Response is the envelope common to every connect-endpoint report.
type Response struct {
	UDID         string           `plist:"UDID,omitempty"`
	EnrollmentID string           `plist:"EnrollmentID,omitempty"`
	UserID       string           `plist:"UserID,omitempty"` // non-empty => user channel
	CommandUUID  string           `plist:"CommandUUID,omitempty"`
	Status       string           `plist:"Status"`
	ErrorChain   []ErrorChainItem `plist:"ErrorChain,omitempty"`
}

// Identifier returns UDID, or EnrollmentID when UDID is empty.
func (r *Response) Identifier() string {
	if r.UDID != "" {
		return r.UDID
	}
	return r.EnrollmentID
}

// ErrorMessage flattens ErrorChain into one line:
// "domain code: description; domain code: description". "" if none.
func (r *Response) ErrorMessage() string {
	s := ""
	for i, e := range r.ErrorChain {
		if i > 0 {
			s += "; "
		}
		desc := e.USEnglishDescription
		if desc == "" {
			desc = e.LocalizedDescription
		}
		s += fmt.Sprintf("%s %d: %s", e.ErrorDomain, e.ErrorCode, desc)
	}
	return s
}

// CoreStatus maps Status to core: Acknowledged -> CommandAcknowledged,
// Error|CommandFormatError -> CommandError, NotNow -> CommandNotNow.
// ok == false for Idle or unknown values.
func (r *Response) CoreStatus() (core.CommandStatus, bool) {
	switch r.Status {
	case StatusAcknowledged:
		return core.CommandAcknowledged, true
	case StatusError, StatusCommandFormatError:
		return core.CommandError, true
	case StatusNotNow:
		return core.CommandNotNow, true
	}
	return "", false
}

// ParseResponse decodes the common envelope of a connect request body.
func ParseResponse(body []byte) (*Response, error) {
	return nil, notImpl("ParseResponse")
}

// Result parsers: body is the full response plist. They fill only content
// fields of the snapshot (not ID/DeviceID/CommandID/Source/CollectedAt).

func ParseDeviceInformation(body []byte) (*core.InventorySnapshot, error) {
	return nil, notImpl("ParseDeviceInformation")
}
func ParseSecurityInfo(body []byte) (*core.InventorySnapshot, error) {
	return nil, notImpl("ParseSecurityInfo")
}
func ParseInstalledApplicationList(body []byte) (*core.InventorySnapshot, error) {
	return nil, notImpl("ParseInstalledApplicationList")
}
func ParseProfileList(body []byte) (*core.InventorySnapshot, error) {
	return nil, notImpl("ParseProfileList")
}

// ProfileIdentifier returns the top-level PayloadIdentifier of a
// .mobileconfig (XML plist, or CMS SignedData wrapping one). Errors wrap
// core.ErrInvalid.
func ProfileIdentifier(mobileconfig []byte) (string, error) {
	return "", notImpl("ProfileIdentifier")
}
