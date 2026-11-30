package omadm

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/agentinstall"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Well-known LocURIs.
const (
	LocURIRebootNow             = "./Device/Vendor/MSFT/Reboot/RebootNow"
	LocURIRemoteWipe            = "./Device/Vendor/MSFT/RemoteWipe/doWipe"
	LocURIDevicePasswordEnabled = "./Device/Vendor/MSFT/Policy/Config/DeviceLock/DevicePasswordEnabled"
	// LocURIDMClientUnenroll: Exec with the enrollment's ProviderID as chr
	// data makes the device remove its MDM enrollment (DMClient CSP).
	LocURIDMClientUnenroll = "./Vendor/MSFT/DMClient/Unenroll"
)

// DefaultProviderID is the DMClient ProviderID used by NewPlatform (same as
// windows/enroll.DefaultProviderID).
const DefaultProviderID = "mdm"

// Additional LocURIs (helpers; not part of the frozen contract).
const (
	// LocURIRemoteWipeProtected wipes and keeps the device from booting
	// into an unmanaged state if the wipe is interrupted (send via WindowsRaw).
	LocURIRemoteWipeProtected = "./Device/Vendor/MSFT/RemoteWipe/doWipeProtected"
	// PolicyConfigPrefix / PolicyResultPrefix are the Policy CSP roots (device scope).
	PolicyConfigPrefix = "./Device/Vendor/MSFT/Policy/Config/"
	PolicyResultPrefix = "./Device/Vendor/MSFT/Policy/Result/"

	LocURIDNSComputerName      = "./DevDetail/Ext/Microsoft/DNSComputerName"
	LocURIExtDeviceName        = "./DevDetail/Ext/Microsoft/DeviceName"
	LocURISMBIOSSerialNumber   = "./DevDetail/Ext/Microsoft/SMBIOSSerialNumber"
	LocURIOSPlatform           = "./DevDetail/Ext/Microsoft/OSPlatform"
	LocURITotalStorage         = "./DevDetail/Ext/Microsoft/TotalStorage"
	LocURITotalRAM             = "./DevDetail/Ext/Microsoft/TotalRAM"
	LocURIProcessorArch        = "./DevDetail/Ext/Microsoft/ProcessorArchitecture"
	LocURIWLANMACAddress       = "./DevDetail/Ext/WLANMACAddress"
	LocURIFirewallStatus       = "./Vendor/MSFT/DeviceStatus/Firewall/Status"
	LocURIAntivirusStatus      = "./Vendor/MSFT/DeviceStatus/Antivirus/Status"
	LocURIAntivirusSigStatus   = "./Vendor/MSFT/DeviceStatus/Antivirus/SignatureStatus"
	LocURIEncryptionCompliance = "./Vendor/MSFT/DeviceStatus/Compliance/EncryptionCompliance"
)

// DeviceInformationLocURIs are the Gets sent for CommandDeviceInformation, in order.
//
// The first 16 entries are the architect's list; the remaining entries
// (DeviceName, ProcessorArchitecture, DeviceStatus CSP) were appended by the
// implementer. Nodes unsupported by a device answer 404, which counts as
// success for DeviceInformation.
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
	LocURIExtDeviceName,
	LocURIProcessorArch,
	LocURIFirewallStatus,
	LocURIAntivirusStatus,
	LocURIAntivirusSigStatus,
	LocURIEncryptionCompliance,
}

// PolicyLocURI returns the Policy CSP Config node of area/policy, e.g.
// PolicyLocURI("DeviceLock", "MinDevicePasswordLength").
func PolicyLocURI(area, policy string) string { return PolicyConfigPrefix + area + "/" + policy }

// PolicyResultLocURI returns the Policy CSP Result node of area/policy.
func PolicyResultLocURI(area, policy string) string { return PolicyResultPrefix + area + "/" + policy }

// GetPolicyOp builds a Get of the effective (Result) value of a policy.
func GetPolicyOp(area, policy string) core.WindowsOp {
	return core.WindowsOp{Verb: core.VerbGet, LocURI: PolicyResultLocURI(area, policy)}
}

// ReplacePolicyOp builds a Replace of a policy Config value.
func ReplacePolicyOp(area, policy, format, data string) core.WindowsOp {
	return core.WindowsOp{Verb: core.VerbReplace, LocURI: PolicyLocURI(area, policy),
		Format: format, Type: "text/plain", Data: data}
}

// Platform is the Windows core.PlatformCommands implementation.
//
// BuildCommand mapping -> cmd.WindowsOps:
//
//	CommandDeviceInformation -> Get each of DeviceInformationLocURIs
//	CommandInstallProfile    -> per ProfileItem: {Verb (default Replace), LocURI, Format, Type, Data}
//	CommandRemoveProfile     -> per ProfileItem in reverse order: {Delete, LocURI}
//	CommandDeviceLock        -> core.ErrInvalid (not supported on Windows in this version)
//	CommandUnenroll          -> {Exec, LocURIDMClientUnenroll, "chr", "text/plain", <ProviderID>}
//	CommandEraseDevice       -> {Exec, LocURIRemoteWipe, "chr", "text/plain", ""}
//	CommandRestartDevice     -> {Exec, LocURIRebootNow, "null", "", ""}
//	CommandWindowsRaw        -> req.WindowsOps verbatim (validated: known verb,
//	                            LocURI starts with "./", non-empty)
//	CommandInstallAgent      -> agentinstall.WindowsOps (EnterpriseDesktopAppManagement
//	                            MSI DownloadInstall: Add node + Exec MsiInstallJob;
//	                            req.AgentInstall required)
//	CommandInstallAgentConfig-> core.ErrInvalid (macOS only; the MSI command line
//	                            carries the server URL and ticket on Windows)
//	anything else            -> core.ErrInvalid
type Platform struct {
	providerID string // "" = DefaultProviderID
}

var _ core.PlatformCommands = Platform{}

// NewPlatform returns the Windows PlatformCommands (ProviderID "mdm").
func NewPlatform() Platform { return Platform{} }

// NewPlatformWithProviderID returns the Windows PlatformCommands for the
// DMClient ProviderID configured in the enrollment WAP document
// (config windows_provider_id); it is the data of the Unenroll Exec.
func NewPlatformWithProviderID(providerID string) Platform {
	return Platform{providerID: strings.TrimSpace(providerID)}
}

// ProviderID returns the DMClient ProviderID used for CommandUnenroll.
func (p Platform) ProviderID() string {
	if p.providerID == "" {
		return DefaultProviderID
	}
	return p.providerID
}

// Platform implements core.PlatformCommands.
func (Platform) Platform() core.Platform { return core.PlatformWindows }

// SupportedCommands implements core.PlatformCommands.
func (Platform) SupportedCommands() []core.CommandType {
	return []core.CommandType{
		core.CommandDeviceInformation, core.CommandInstallProfile, core.CommandRemoveProfile,
		core.CommandEraseDevice, core.CommandRestartDevice,
		core.CommandWindowsRaw, core.CommandUnenroll, core.CommandInstallAgent,
	}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("omadm: "+format+": %w", append(a, core.ErrInvalid)...)
}

// BuildCommand implements core.PlatformCommands.
func (p Platform) BuildCommand(cmd *core.Command, req core.CommandRequest, profile *core.Profile) error {
	if cmd == nil {
		return invalid("nil command")
	}
	typ := req.Type
	if typ == "" {
		typ = cmd.Type
	}
	var ops []core.WindowsOp
	switch typ {
	case core.CommandDeviceInformation:
		for _, u := range DeviceInformationLocURIs {
			ops = append(ops, core.WindowsOp{Verb: core.VerbGet, LocURI: u})
		}
	case core.CommandInstallProfile, core.CommandRemoveProfile:
		if profile == nil {
			return invalid("%s requires a stored profile", typ)
		}
		if profile.Platform != "" && profile.Platform != core.PlatformWindows {
			return invalid("profile %s is for platform %q", profile.ID, profile.Platform)
		}
		if len(profile.WindowsItems) == 0 {
			return invalid("profile %s has no windows items", profile.ID)
		}
		if typ == core.CommandInstallProfile {
			for i, it := range profile.WindowsItems {
				verb, err := normalizeItemVerb(it.Verb)
				if err != nil {
					return fmt.Errorf("item %d: %w", i, err)
				}
				if !strings.HasPrefix(it.LocURI, "./") {
					return invalid("item %d: LocURI %q must start with ./", i, it.LocURI)
				}
				ops = append(ops, core.WindowsOp{Verb: verb, LocURI: it.LocURI, Format: it.Format, Type: it.Type, Data: it.Data})
			}
		} else {
			for i := len(profile.WindowsItems) - 1; i >= 0; i-- {
				it := profile.WindowsItems[i]
				if !strings.HasPrefix(it.LocURI, "./") {
					return invalid("item %d: LocURI %q must start with ./", i, it.LocURI)
				}
				ops = append(ops, core.WindowsOp{Verb: core.VerbDelete, LocURI: it.LocURI})
			}
		}
	case core.CommandDeviceLock:
		return invalid("device lock is not supported on Windows")
	case core.CommandUnenroll:
		ops = []core.WindowsOp{{Verb: core.VerbExec, LocURI: LocURIDMClientUnenroll, Format: "chr", Type: "text/plain", Data: p.ProviderID()}}
	case core.CommandEraseDevice:
		ops = []core.WindowsOp{{Verb: core.VerbExec, LocURI: LocURIRemoteWipe, Format: "chr", Type: "text/plain"}}
	case core.CommandRestartDevice:
		ops = []core.WindowsOp{{Verb: core.VerbExec, LocURI: LocURIRebootNow, Format: "null"}}
	case core.CommandWindowsRaw:
		if len(req.WindowsOps) == 0 {
			return invalid("WindowsRaw requires windows_ops")
		}
		for i, op := range req.WindowsOps {
			verb, ok := canonicalVerb(op.Verb)
			if !ok {
				return invalid("op %d: unknown verb %q", i, op.Verb)
			}
			if !strings.HasPrefix(op.LocURI, "./") || len(op.LocURI) < 3 {
				return invalid("op %d: LocURI %q must start with ./", i, op.LocURI)
			}
			if op.Format != "" && !knownFormats[op.Format] {
				return invalid("op %d: unknown format %q", i, op.Format)
			}
			op.Verb = verb
			ops = append(ops, op)
		}
	case core.CommandInstallAgent:
		if req.AgentInstall == nil {
			return invalid("InstallAgent requires agent_install")
		}
		built, err := agentinstall.WindowsOps(*req.AgentInstall)
		if err != nil {
			return err
		}
		ops = built
	case core.CommandInstallAgentConfig:
		return invalid("InstallAgentConfig is macOS only (Windows passes the settings on the MSI command line)")
	default:
		return invalid("unsupported command type %q for windows", typ)
	}
	cmd.WindowsOps = ops
	return nil
}

var knownFormats = map[string]bool{
	"int": true, "chr": true, "bool": true, "b64": true, "xml": true,
	"bin": true, "float": true, "date": true, "time": true, "node": true, "null": true,
}

// profileFormats are the formats accepted in ProfileItems.
var profileFormats = map[string]bool{"int": true, "chr": true, "bool": true, "b64": true, "xml": true}

func canonicalVerb(v string) (string, bool) {
	for _, k := range []string{core.VerbGet, core.VerbAdd, core.VerbReplace, core.VerbDelete, core.VerbExec} {
		if strings.EqualFold(v, k) {
			return k, true
		}
	}
	return "", false
}

func normalizeItemVerb(v string) (string, error) {
	switch {
	case v == "" || strings.EqualFold(v, core.VerbReplace):
		return core.VerbReplace, nil
	case strings.EqualFold(v, core.VerbAdd):
		return core.VerbAdd, nil
	}
	return "", invalid("verb %q not allowed in a profile (Replace or Add)", v)
}

// ValidateProfile implements core.PlatformCommands.
func (Platform) ValidateProfile(p *core.Profile) error {
	if p == nil {
		return invalid("nil profile")
	}
	if p.Platform != "" && p.Platform != core.PlatformWindows {
		return invalid("profile platform %q is not windows", p.Platform)
	}
	if len(p.WindowsItems) == 0 {
		return invalid("windows profile needs at least one item")
	}
	seen := map[string]bool{}
	for i := range p.WindowsItems {
		it := &p.WindowsItems[i]
		it.LocURI = strings.TrimSpace(it.LocURI)
		if !strings.HasPrefix(it.LocURI, "./") || len(it.LocURI) < 3 {
			return invalid("item %d: LocURI %q must start with ./", i, it.LocURI)
		}
		if strings.ContainsAny(it.LocURI, " \t\r\n<>&") {
			return invalid("item %d: LocURI %q contains invalid characters", i, it.LocURI)
		}
		if seen[it.LocURI] {
			return invalid("item %d: duplicate LocURI %q", i, it.LocURI)
		}
		seen[it.LocURI] = true
		verb, err := normalizeItemVerb(it.Verb)
		if err != nil {
			return fmt.Errorf("item %d: %w", i, err)
		}
		it.Verb = verb
		it.Format = strings.ToLower(strings.TrimSpace(it.Format))
		if !profileFormats[it.Format] {
			return invalid("item %d: format %q (want int, chr, bool, b64 or xml)", i, it.Format)
		}
		switch it.Format {
		case "int":
			if _, err := strconv.ParseInt(strings.TrimSpace(it.Data), 10, 64); err != nil {
				return invalid("item %d: %q is not an int", i, it.Data)
			}
			it.Data = strings.TrimSpace(it.Data)
		case "bool":
			d := strings.ToLower(strings.TrimSpace(it.Data))
			if d != "true" && d != "false" {
				return invalid("item %d: %q is not a bool (true/false)", i, it.Data)
			}
			it.Data = d
		case "b64":
			if _, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(it.Data), "")); err != nil {
				return invalid("item %d: data is not base64", i)
			}
		}
	}
	return nil
}

// ParseResult implements core.PlatformCommands. See doc.go for the mapping.
func (Platform) ParseResult(cmd *core.Command) (*core.InventorySnapshot, error) {
	if cmd == nil {
		return nil, nil
	}
	switch cmd.Type {
	case core.CommandDeviceInformation:
		return parseDeviceInformation(cmd), nil
	case core.CommandWindowsRaw:
		extra := successfulGets(cmd)
		if len(extra) == 0 {
			return nil, nil
		}
		return &core.InventorySnapshot{Extra: extra}, nil
	}
	return nil, nil
}

// successfulGets returns LocURI -> Data for every 2xx result of a Get op.
func successfulGets(cmd *core.Command) map[string]string {
	out := map[string]string{}
	for i, r := range cmd.WindowsResults {
		if i < len(cmd.WindowsOps) && cmd.WindowsOps[i].Verb != core.VerbGet {
			continue
		}
		if r.Status < 200 || r.Status > 299 {
			continue
		}
		u := r.LocURI
		if u == "" && i < len(cmd.WindowsOps) {
			u = cmd.WindowsOps[i].LocURI
		}
		if u == "" {
			continue
		}
		out[u] = r.Data
	}
	return out
}

// mbToBytes parses a MB count ("475000" or "475000.5") into bytes.
func mbToBytes(s string) int64 {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n << 20
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		return int64(f * (1 << 20))
	}
	return 0
}

func boolPtr(b bool) *bool { return &b }

func parseDeviceInformation(cmd *core.Command) *core.InventorySnapshot {
	extra := successfulGets(cmd)
	// Case-insensitive lookup (devices echo LocURIs as sent, but be lenient).
	get := func(u string) string {
		if v, ok := extra[u]; ok {
			return strings.TrimSpace(v)
		}
		for k, v := range extra {
			if strings.EqualFold(k, u) {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	s := &core.InventorySnapshot{
		DeviceName:      get(LocURIDNSComputerName),
		SerialNumber:    get(LocURISMBIOSSerialNumber),
		Manufacturer:    get("./DevInfo/Man"),
		Model:           get("./DevInfo/Mod"),
		OSName:          get(LocURIOSPlatform),
		OSVersion:       get("./DevDetail/SwV"),
		HardwareVersion: get("./DevDetail/HwV"),
		FirmwareVersion: get("./DevDetail/FwV"),
		WiFiMAC:         get(LocURIWLANMACAddress),
	}
	if s.DeviceName == "" {
		s.DeviceName = get(LocURIExtDeviceName)
	}
	s.StorageTotalBytes = mbToBytes(get(LocURITotalStorage))
	s.MemoryBytes = mbToBytes(get(LocURITotalRAM))
	// DeviceStatus/Firewall/Status: 0 on, 1 disabled, 2 partially, 3 temporarily
	// not monitoring all networks, 4 not applicable.
	switch get(LocURIFirewallStatus) {
	case "0", "2", "3":
		s.FirewallEnabled = boolPtr(true)
	case "1":
		s.FirewallEnabled = boolPtr(false)
	}
	// DeviceStatus/Compliance/EncryptionCompliance: 1 encrypted (BitLocker), 0 not.
	switch get(LocURIEncryptionCompliance) {
	case "1":
		s.DiskEncryptionEnabled = boolPtr(true)
	case "0":
		s.DiskEncryptionEnabled = boolPtr(false)
	}
	if len(extra) > 0 {
		s.Extra = extra
	}
	return s
}
