package commands

import (
	"fmt"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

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
// A body that is not a plist dict, or lacks Status, yields an error
// wrapping core.ErrInvalid.
func ParseResponse(body []byte) (*Response, error) {
	m, err := decodeDict("ParseResponse", body)
	if err != nil {
		return nil, err
	}
	return responseFromMap(m)
}

func str(m map[string]any, key string) string {
	s, _ := asString(m[key])
	return s
}

func responseFromMap(m map[string]any) (*Response, error) {
	r := &Response{
		UDID:         str(m, "UDID"),
		EnrollmentID: str(m, "EnrollmentID"),
		UserID:       str(m, "UserID"),
		CommandUUID:  str(m, "CommandUUID"),
		Status:       str(m, "Status"),
	}
	if r.Status == "" {
		return nil, fmt.Errorf("commands: response without Status: %w", core.ErrInvalid)
	}
	if arr, ok := asArray(m["ErrorChain"]); ok {
		for _, e := range arr {
			d, ok := asDict(e)
			if !ok {
				continue
			}
			code, _ := asInt64(d["ErrorCode"])
			r.ErrorChain = append(r.ErrorChain, ErrorChainItem{
				ErrorCode:            int(code),
				ErrorDomain:          str(d, "ErrorDomain"),
				LocalizedDescription: str(d, "LocalizedDescription"),
				USEnglishDescription: str(d, "USEnglishDescription"),
			})
		}
	}
	return r, nil
}

// Result parsers: body is the full response plist. They fill only content
// fields of the snapshot (not ID/DeviceID/CommandID/Source/CollectedAt).
// Missing or unknown keys are tolerated; a body that is not a plist dict
// yields an error wrapping core.ErrInvalid.

// ParseDeviceInformation maps QueryResponses into a snapshot.
func ParseDeviceInformation(body []byte) (*core.InventorySnapshot, error) {
	m, err := decodeDict("ParseDeviceInformation", body)
	if err != nil {
		return nil, err
	}
	return deviceInformationFromMap(m)
}

// ParseSecurityInfo maps the SecurityInfo dict into a snapshot.
func ParseSecurityInfo(body []byte) (*core.InventorySnapshot, error) {
	m, err := decodeDict("ParseSecurityInfo", body)
	if err != nil {
		return nil, err
	}
	return securityInfoFromMap(m)
}

// ParseInstalledApplicationList maps the InstalledApplicationList array.
func ParseInstalledApplicationList(body []byte) (*core.InventorySnapshot, error) {
	m, err := decodeDict("ParseInstalledApplicationList", body)
	if err != nil {
		return nil, err
	}
	return installedApplicationListFromMap(m)
}

// ParseProfileList maps the ProfileList array.
func ParseProfileList(body []byte) (*core.InventorySnapshot, error) {
	m, err := decodeDict("ParseProfileList", body)
	if err != nil {
		return nil, err
	}
	return profileListFromMap(m)
}

// osNameForProduct derives the OS family from ProductName/Model.
func osNameForProduct(product string) string {
	switch {
	case strings.HasPrefix(product, "iPhone"), strings.HasPrefix(product, "iPod"):
		return "iOS"
	case strings.HasPrefix(product, "iPad"):
		return "iPadOS"
	case strings.HasPrefix(product, "AppleTV"):
		return "tvOS"
	case strings.HasPrefix(product, "Watch"):
		return "watchOS"
	case strings.HasPrefix(product, "RealityDevice"):
		return "visionOS"
	}
	return "macOS"
}

func deviceInformationFromMap(m map[string]any) (*core.InventorySnapshot, error) {
	qr, ok := asDict(m["QueryResponses"])
	if !ok {
		if v, present := m["QueryResponses"]; present && v != nil {
			return nil, fmt.Errorf("commands: QueryResponses is %T, not a dict: %w", v, core.ErrInvalid)
		}
		qr = map[string]any{}
	}
	s := &core.InventorySnapshot{Manufacturer: "Apple"}
	product := ""
	for k, v := range qr {
		handled := true
		switch k {
		case "DeviceName":
			s.DeviceName, handled = asString(v)
		case "SerialNumber":
			s.SerialNumber, handled = asString(v)
		case "Model":
			s.Model, handled = asString(v)
		case "ModelName":
			s.ModelName, handled = asString(v)
		case "OSVersion":
			s.OSVersion, handled = asString(v)
		case "BuildVersion":
			s.BuildVersion, handled = asString(v)
		case "ProductName":
			// No dedicated snapshot field: keep it in Extra too, use it for OSName.
			product, _ = asString(v)
			handled = false
		case "DeviceCapacity":
			s.StorageTotalBytes, handled = gbToBytes(v)
		case "AvailableDeviceCapacity":
			s.StorageFreeBytes, handled = gbToBytes(v)
		case "WiFiMAC":
			s.WiFiMAC, handled = asString(v)
		case "BluetoothMAC":
			s.BluetoothMAC, handled = asString(v)
		case "EthernetMACs", "EthernetMAC":
			// handled after the loop, in a deterministic order
		case "IsSupervised":
			s.IsSupervised = asBoolPtr(v)
			handled = s.IsSupervised != nil
		case "IsActivationLockEnabled":
			s.ActivationLockEnabled = asBoolPtr(v)
			handled = s.ActivationLockEnabled != nil
		default:
			handled = false
		}
		if !handled {
			setExtra(s, k, v)
		}
	}
	for _, k := range []string{"EthernetMACs", "EthernetMAC"} {
		for _, mac := range asStrings(qr[k]) {
			if !containsString(s.EthernetMACs, mac) {
				s.EthernetMACs = append(s.EthernetMACs, mac)
			}
		}
	}
	if product == "" {
		product = s.Model
	}
	s.OSName = osNameForProduct(product)
	return s, nil
}

func containsString(list []string, s string) bool {
	for _, e := range list {
		if strings.EqualFold(e, s) {
			return true
		}
	}
	return false
}

func setExtra(s *core.InventorySnapshot, k string, v any) {
	if s.Extra == nil {
		s.Extra = map[string]string{}
	}
	s.Extra[k] = render(v)
}

func securityInfoFromMap(m map[string]any) (*core.InventorySnapshot, error) {
	si, ok := asDict(m["SecurityInfo"])
	if !ok {
		if v, present := m["SecurityInfo"]; present && v != nil {
			return nil, fmt.Errorf("commands: SecurityInfo is %T, not a dict: %w", v, core.ErrInvalid)
		}
		si = map[string]any{}
	}
	s := &core.InventorySnapshot{}
	for k, v := range si {
		switch k {
		case "FDE_Enabled":
			if s.FileVaultEnabled = asBoolPtr(v); s.FileVaultEnabled == nil {
				setExtra(s, k, v)
			} else {
				fde := *s.FileVaultEnabled
				s.DiskEncryptionEnabled = &fde
			}
		case "SystemIntegrityProtectionEnabled":
			if s.SystemIntegrityProtectionEnabled = asBoolPtr(v); s.SystemIntegrityProtectionEnabled == nil {
				setExtra(s, k, v)
			}
		case "PasscodePresent":
			if s.PasscodePresent = asBoolPtr(v); s.PasscodePresent == nil {
				setExtra(s, k, v)
			}
		case "FirewallSettings":
			fw, ok := asDict(v)
			if !ok {
				setExtra(s, k, v)
				continue
			}
			for fk, fv := range fw {
				if fk == "FirewallEnabled" {
					if s.FirewallEnabled = asBoolPtr(fv); s.FirewallEnabled != nil {
						continue
					}
				}
				setExtra(s, k+"."+fk, fv)
			}
		default:
			if d, ok := asDict(v); ok {
				for dk, dv := range d {
					setExtra(s, k+"."+dk, dv)
				}
				continue
			}
			setExtra(s, k, v)
		}
	}
	return s, nil
}

func installedApplicationListFromMap(m map[string]any) (*core.InventorySnapshot, error) {
	s := &core.InventorySnapshot{}
	v, present := m["InstalledApplicationList"]
	if !present || v == nil {
		return s, nil
	}
	arr, ok := asArray(v)
	if !ok {
		return nil, fmt.Errorf("commands: InstalledApplicationList is %T, not an array: %w", v, core.ErrInvalid)
	}
	s.InstalledApps = make([]core.InstalledApp, 0, len(arr))
	for _, e := range arr {
		d, ok := asDict(e)
		if !ok {
			continue
		}
		app := core.InstalledApp{
			Name:         str(d, "Name"),
			Identifier:   str(d, "Identifier"),
			Version:      str(d, "Version"),
			ShortVersion: str(d, "ShortVersion"),
		}
		if n, ok := asInt64(d["BundleSize"]); ok && n > 0 {
			app.SizeBytes = n
		}
		if app.Name == "" {
			app.Name = app.Identifier
		}
		if app.Name == "" {
			continue
		}
		s.InstalledApps = append(s.InstalledApps, app)
	}
	return s, nil
}

func profileListFromMap(m map[string]any) (*core.InventorySnapshot, error) {
	s := &core.InventorySnapshot{}
	v, present := m["ProfileList"]
	if !present || v == nil {
		return s, nil
	}
	arr, ok := asArray(v)
	if !ok {
		return nil, fmt.Errorf("commands: ProfileList is %T, not an array: %w", v, core.ErrInvalid)
	}
	s.Profiles = make([]core.InstalledProfile, 0, len(arr))
	for _, e := range arr {
		d, ok := asDict(e)
		if !ok {
			continue
		}
		p := core.InstalledProfile{
			Identifier:  str(d, "PayloadIdentifier"),
			DisplayName: str(d, "PayloadDisplayName"),
			UUID:        str(d, "PayloadUUID"),
			IsManaged:   true,
		}
		if p.Identifier == "" {
			continue
		}
		if n, ok := asInt64(d["PayloadVersion"]); ok {
			p.Version = int(n)
		}
		if b, ok := asBool(d["IsManaged"]); ok {
			p.IsManaged = b
		}
		s.Profiles = append(s.Profiles, p)
	}
	return s, nil
}
