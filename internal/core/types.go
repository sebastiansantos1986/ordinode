package core

import "time"

// JSON tags on these types ARE the admin REST API wire format (internal/api
// returns them directly; web/ consumes them). Fields tagged `json:"-"` are
// secrets and are never exposed over the API.
//
// Time conventions: all times are UTC. Required timestamps are time.Time;
// optional ones are *time.Time (nil = not set / null in JSON).
// []byte fields are base64 (standard encoding) in JSON.

// ---------------------------------------------------------------------------
// Platform & device

// Platform identifies the management protocol family of a device.
type Platform string

const (
	PlatformMacOS   Platform = "macos"   // Apple MDM protocol
	PlatformWindows Platform = "windows" // MS-MDE2 enrollment + OMA-DM (MS-MDM)
)

// Valid reports whether p is a known platform.
func (p Platform) Valid() bool { return p == PlatformMacOS || p == PlatformWindows }

// DeviceStatus is the enrollment lifecycle state of a device.
//
//	macOS:   Authenticate -> pending; first TokenUpdate -> enrolled; CheckOut -> unenrolled
//	Windows: WSTEP enrollment success -> enrolled; unenroll alert (1226
//	         com.microsoft:mdm.unenrollment.userrequest) -> unenrolled
//
//	admin unenroll of an enrolled device -> unenrolling (CommandUnenroll
//	         queued) -> unenrolled when that command is answered, when the
//	         device checks out / sends the unenroll alert, or after the
//	         unenroll timeout (Services.Sweep)
//
// A device in status unenrolled is rejected by DeviceService.Identify.
// Re-enrollment (new Authenticate / WSTEP request for the same Identifier)
// moves it back to pending/enrolled and keeps the same Device.ID. A device
// that is pending/enrolled/unenrolling and bound to an unrevoked certificate
// can only be re-enrolled with another certificate after an admin approved
// it (ReenrollApprover.AllowReenroll); otherwise the attempt is refused with
// ErrUnauthorized (device takeover protection).
type DeviceStatus string

const (
	DeviceStatusPending     DeviceStatus = "pending"
	DeviceStatusEnrolled    DeviceStatus = "enrolled"
	DeviceStatusUnenrolling DeviceStatus = "unenrolling"
	DeviceStatusUnenrolled  DeviceStatus = "unenrolled"
)

// Valid reports whether s is a known device status.
func (s DeviceStatus) Valid() bool {
	switch s {
	case DeviceStatusPending, DeviceStatusEnrolled, DeviceStatusUnenrolling, DeviceStatusUnenrolled,
		DeviceStatusUnmanaged: // agent-only device (types_agent.go)
		return true
	}
	return false
}

// Device is the current state of a managed device.
//
// Identity rules:
//   - Identifier is the platform's stable device identifier and is unique per
//     Platform. macOS: the UDID (device channel), or the EnrollmentID for
//     Apple User Enrollment where no UDID is sent. Windows: the MDM DeviceID
//     (WSTEP AdditionalContext "DeviceID"; equals the SyncHdr Source LocURI of
//     every OMA-DM message). Windows comparisons are case-insensitive
//     (strings.EqualFold); values are stored as received.
//   - CertFingerprint is core.CertFingerprint of the identity certificate the
//     device currently authenticates with (SCEP-issued on macOS, WSTEP-issued
//     on Windows). Unique across devices when non-empty.
//   - Exactly one of Apple / Windows is non-nil, matching Platform. Stores
//     persist and return them accordingly.
type Device struct {
	ID                string       `json:"id"`
	Platform          Platform     `json:"platform"`
	Status            DeviceStatus `json:"status"`
	Identifier        string       `json:"identifier"`
	SerialNumber      string       `json:"serial_number"`
	DeviceName        string       `json:"device_name"`
	Model             string       `json:"model"`
	OSVersion         string       `json:"os_version"`
	EnrollmentTokenID string       `json:"enrollment_token_id,omitempty"`
	CertFingerprint   string       `json:"cert_fingerprint,omitempty"`

	Apple   *AppleDeviceState   `json:"apple,omitempty"`
	Windows *WindowsDeviceState `json:"windows,omitempty"`

	// ReenrollAllowedUntil: an admin approved one re-enrollment of this
	// device with a new certificate until this time (one-shot; cleared when
	// used). nil = not approved.
	ReenrollAllowedUntil *time.Time `json:"reenroll_allowed_until,omitempty"`
	// UnenrollRequestedAt / UnenrollReason are set while Status is
	// unenrolling (admin unenroll waiting for the device).
	UnenrollRequestedAt *time.Time `json:"unenroll_requested_at,omitempty"`
	UnenrollReason      string     `json:"unenroll_reason,omitempty"`

	EnrolledAt *time.Time `json:"enrolled_at,omitempty"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// AppleDeviceState holds Apple MDM protocol state (device channel only; the
// user channel is not supported in the MVP).
type AppleDeviceState struct {
	UDID         string `json:"udid,omitempty"`          // Authenticate.UDID (empty for User Enrollment)
	EnrollmentID string `json:"enrollment_id,omitempty"` // Authenticate.EnrollmentID (User Enrollment only)
	Topic        string `json:"topic"`                   // APNs topic sent by the device (must equal push cert UID)
	ProductName  string `json:"product_name,omitempty"`  // e.g. "Mac14,2"
	BuildVersion string `json:"build_version,omitempty"`
	// From TokenUpdate. Token is the raw APNs device token (TokenUpdate.Token
	// <data>, sent hex-encoded to APNs). UnlockToken is only sent by some
	// devices; a TokenUpdate without UnlockToken must NOT clear a stored one.
	Token                 []byte     `json:"-"`
	PushMagic             string     `json:"-"`
	UnlockToken           []byte     `json:"-"`
	AwaitingConfiguration bool       `json:"awaiting_configuration"`
	TokenUpdatedAt        *time.Time `json:"token_updated_at,omitempty"`
}

// HasPushToken reports whether the device can be woken via APNs.
func (a *AppleDeviceState) HasPushToken() bool {
	return a != nil && len(a.Token) > 0 && a.PushMagic != ""
}

// WindowsDeviceState holds Windows enrollment metadata (from the WSTEP
// RequestSecurityToken AdditionalContext and UsernameToken).
type WindowsDeviceState struct {
	HWDevID        string `json:"hw_dev_id,omitempty"`       // AdditionalContext "HWDevID"
	EnrollmentType string `json:"enrollment_type,omitempty"` // AdditionalContext "EnrollmentType": "Full" | "Device"
	DeviceType     string `json:"device_type,omitempty"`     // AdditionalContext "DeviceType", e.g. "CIMClient_Windows"
	OSEdition      string `json:"os_edition,omitempty"`      // AdditionalContext "OSEdition"
	EnrolledUser   string `json:"enrolled_user,omitempty"`   // UsernameToken Username (informational only)
}

// DeviceFilter selects devices for listing. Zero fields do not filter.
// Results are ordered by CreatedAt descending, then ID.
type DeviceFilter struct {
	Platform Platform     `json:"platform,omitempty"`
	Status   DeviceStatus `json:"status,omitempty"`
	// Search is a case-insensitive substring match against DeviceName,
	// SerialNumber and Identifier.
	Search string `json:"search,omitempty"`
	Page   Page   `json:"page"`
}

// Page is offset pagination. Use Normalize before applying.
type Page struct {
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// Pagination bounds.
const (
	DefaultPageLimit = 50
	MaxPageLimit     = 500
)

// Normalize returns p with Limit defaulted (<=0 -> DefaultPageLimit), capped
// at MaxPageLimit, and Offset clamped to >= 0.
func (p Page) Normalize() Page {
	if p.Limit <= 0 {
		p.Limit = DefaultPageLimit
	}
	if p.Limit > MaxPageLimit {
		p.Limit = MaxPageLimit
	}
	if p.Offset < 0 {
		p.Offset = 0
	}
	return p
}

// ---------------------------------------------------------------------------
// Enrollment

// EnrollmentToken authorizes enrollment. macOS: its secret is the SCEP
// challenge embedded in the enrollment profile. Windows: its secret is the
// password entered by the user (OnPremise auth policy).
//
// Validity: not revoked, not expired (ExpiresAt nil or in the future), and
// MaxUses == 0 (unlimited) or Uses < MaxUses, and Platform == "" (any) or the
// requesting platform.
//
// Uses is incremented exactly once per device enrollment binding: on macOS
// in EnrollmentService.AppleAuthenticate (when a device is newly bound to
// this token), on Windows in EnrollmentService.WindowsEnroll. SCEP only
// checks validity (so SCEP retries do not burn uses).
type EnrollmentToken struct {
	ID          string     `json:"id"`
	SecretHash  string     `json:"-"` // core.HashSecret(secret); the secret itself is never stored
	Description string     `json:"description"`
	Platform    Platform   `json:"platform,omitempty"` // "" = any platform
	MaxUses     int        `json:"max_uses"`           // 0 = unlimited
	Uses        int        `json:"uses"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// CreateEnrollmentTokenRequest is the input to EnrollmentService.CreateToken.
type CreateEnrollmentTokenRequest struct {
	Description string     `json:"description"`
	Platform    Platform   `json:"platform,omitempty"`
	MaxUses     int        `json:"max_uses"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// Enrollment is one enrollment episode of a device (history). A device has
// at most one active (EndedAt == nil) enrollment.
type Enrollment struct {
	ID                string     `json:"id"`
	DeviceID          string     `json:"device_id"`
	Platform          Platform   `json:"platform"`
	EnrollmentTokenID string     `json:"enrollment_token_id,omitempty"`
	CertFingerprint   string     `json:"cert_fingerprint"`
	StartedAt         time.Time  `json:"started_at"`
	EndedAt           *time.Time `json:"ended_at,omitempty"`
	EndReason         string     `json:"end_reason,omitempty"` // "checkout", "reenrolled", "unenroll_alert", "deleted", ...
}

// AppleAuthenticate is the parsed Authenticate check-in message.
type AppleAuthenticate struct {
	UDID         string
	EnrollmentID string
	Topic        string
	SerialNumber string
	Model        string // e.g. "MacBookPro18,3" or "Mac14,2"
	ModelName    string // e.g. "MacBook Pro"
	ProductName  string
	OSVersion    string
	BuildVersion string
	DeviceName   string
	IMEI         string
	MEID         string
}

// Identifier returns UDID, or EnrollmentID when UDID is empty.
func (a AppleAuthenticate) Identifier() string {
	if a.UDID != "" {
		return a.UDID
	}
	return a.EnrollmentID
}

// AppleTokenUpdate is the parsed TokenUpdate check-in message (device channel).
type AppleTokenUpdate struct {
	Topic                 string
	Token                 []byte
	PushMagic             string
	UnlockToken           []byte // nil if absent
	AwaitingConfiguration bool
}

// WindowsEnrollment is what internal/windows/enroll extracts from a WSTEP
// RequestSecurityToken, after issuing the device certificate.
type WindowsEnrollment struct {
	TokenSecret    string // UsernameToken Password (enrollment token secret)
	Username       string // UsernameToken Username
	DeviceID       string // AdditionalContext "DeviceID" -> Device.Identifier
	HWDevID        string
	DeviceName     string // AdditionalContext "DeviceName" (may be empty)
	OSVersion      string // AdditionalContext "OSVersion"
	OSEdition      string
	DeviceType     string
	EnrollmentType string
	// CertDER is the DER of the device certificate we just issued.
	CertDER []byte
}

// ---------------------------------------------------------------------------
// Certificates (issued by internal/pki)

// CertTemplate names a certificate profile used by pki.CA.
type CertTemplate string

const (
	CertTemplateAppleIdentity  CertTemplate = "apple-identity"  // SCEP-issued macOS identity (clientAuth)
	CertTemplateWindowsDevice  CertTemplate = "windows-device"  // WSTEP-issued Windows device cert (clientAuth)
	CertTemplateTLSServer      CertTemplate = "tls-server"      // HTTPS server cert (serverAuth)
	CertTemplateProfileSigning CertTemplate = "profile-signing" // signs .mobileconfig (digitalSignature)
)

// Certificate records every certificate issued by our CA.
type Certificate struct {
	Serial            string       `json:"serial"`      // core.SerialString; primary key
	Fingerprint       string       `json:"fingerprint"` // core.CertFingerprint(DER); unique
	Template          CertTemplate `json:"template"`
	Subject           string       `json:"subject"` // x509 Subject.String()
	NotBefore         time.Time    `json:"not_before"`
	NotAfter          time.Time    `json:"not_after"`
	EnrollmentTokenID string       `json:"enrollment_token_id,omitempty"` // token whose challenge/password authorized issuance
	DeviceID          string       `json:"device_id,omitempty"`           // bound later by the service layer
	DER               []byte       `json:"-"`
	RevokedAt         *time.Time   `json:"revoked_at,omitempty"`
	CreatedAt         time.Time    `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Commands

// CommandType is a logical, cross-platform command name. The platform's
// PlatformCommands implementation maps it to an Apple RequestType or to a
// list of OMA-DM operations.
type CommandType string

const (
	// Both platforms.
	CommandDeviceInformation CommandType = "DeviceInformation" // Apple DeviceInformation / Win DevDetail+DevInfo Gets
	CommandInstallProfile    CommandType = "InstallProfile"    // Apple InstallProfile / Win Replace|Add of ProfileItems
	CommandRemoveProfile     CommandType = "RemoveProfile"     // Apple RemoveProfile / Win Delete of ProfileItems
	CommandDeviceLock        CommandType = "DeviceLock"        // Apple DeviceLock (macOS only: Windows has no remote lock; Enqueue -> ErrInvalid)
	CommandEraseDevice       CommandType = "EraseDevice"       // Apple EraseDevice / Win RemoteWipe/doWipe
	CommandRestartDevice     CommandType = "RestartDevice"     // Apple RestartDevice / Win Reboot/RebootNow

	// macOS only.
	CommandSecurityInfo             CommandType = "SecurityInfo"
	CommandInstalledApplicationList CommandType = "InstalledApplicationList"
	CommandProfileList              CommandType = "ProfileList"

	// Windows only: arbitrary OMA-DM operations given in CommandRequest.WindowsOps
	// (used for Policy CSP Get/Replace and anything not modeled above).
	CommandWindowsRaw CommandType = "WindowsRaw"

	// CommandUnenroll removes management from the device itself, so managed
	// payloads do not stay behind after an admin unenroll.
	// Apple: RemoveProfile of the enrollment profile's PayloadIdentifier
	// (CommandRequest.ProfileIdentifier; removing it removes every managed
	// profile). Windows: Exec ./Vendor/MSFT/DMClient/Unenroll with the
	// ProviderID as data.
	CommandUnenroll CommandType = "Unenroll"
)

// CommandStatus is the lifecycle state of a queued command.
//
//	queued -> sent -> acknowledged | error | notnow
//	notnow -> sent (redelivered later) ...
//	queued | sent | notnow -> canceled (admin)
//
// Deliverable statuses (eligible for NextForDevice/PendingForDevice): queued,
// sent (sent but never answered, e.g. connection dropped), notnow.
// Terminal: acknowledged, error, canceled.
type CommandStatus string

const (
	CommandQueued       CommandStatus = "queued"
	CommandSent         CommandStatus = "sent"
	CommandAcknowledged CommandStatus = "acknowledged"
	CommandError        CommandStatus = "error"
	CommandNotNow       CommandStatus = "notnow"
	CommandCanceled     CommandStatus = "canceled"
)

// Terminal reports whether s is a final status.
func (s CommandStatus) Terminal() bool {
	return s == CommandAcknowledged || s == CommandError || s == CommandCanceled
}

// Command is one queued instruction for one device.
type Command struct {
	ID       string        `json:"id"`  // == Apple CommandUUID
	Seq      int64         `json:"seq"` // assigned by Store.CreateCommand; strictly increasing; queue order
	DeviceID string        `json:"device_id"`
	Platform Platform      `json:"platform"`
	Type     CommandType   `json:"type"`
	Status   CommandStatus `json:"status"`
	// ProfileID is set for InstallProfile/RemoveProfile built from a stored
	// profile. Not a foreign key (the profile may be deleted later).
	ProfileID string `json:"profile_id,omitempty"`

	// ApplePayload (macOS): the complete command plist sent as the connect
	// response body: <dict> CommandUUID=<ID>, Command=<dict RequestType=...> </dict>.
	ApplePayload []byte `json:"apple_payload,omitempty"`
	// WindowsOps (Windows): OMA-DM operations, sent in order within one
	// SyncML message (one SyncML command element per op).
	WindowsOps []WindowsOp `json:"windows_ops,omitempty"`

	// Result (macOS): raw response plist of the device's report for this command.
	Result []byte `json:"result,omitempty"`
	// WindowsResults (Windows): one entry per WindowsOps element, same order.
	WindowsResults []WindowsOpResult `json:"windows_results,omitempty"`
	// ErrorMessage: human-readable error (Apple ErrorChain flattened, or
	// failing OMA-DM status codes).
	ErrorMessage string `json:"error_message,omitempty"`

	Attempts    int        `json:"attempts"` // number of times delivered
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	SentAt      *time.Time `json:"sent_at,omitempty"` // last delivery
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// OMA-DM verbs used in WindowsOp.Verb.
const (
	VerbGet     = "Get"
	VerbAdd     = "Add"
	VerbReplace = "Replace"
	VerbDelete  = "Delete"
	VerbExec    = "Exec"
)

// WindowsOp is one OMA-DM command on one node.
type WindowsOp struct {
	Verb   string `json:"verb"`             // VerbGet|VerbAdd|VerbReplace|VerbDelete|VerbExec
	LocURI string `json:"loc_uri"`          // Target LocURI, e.g. "./Device/Vendor/MSFT/Reboot/RebootNow"
	Format string `json:"format,omitempty"` // Meta Format: "int","chr","bool","b64","xml","node","null"; "" for Get/Delete
	Type   string `json:"type,omitempty"`   // Meta Type, e.g. "text/plain"; optional
	Data   string `json:"data,omitempty"`   // Item Data; "" when none
}

// WindowsOpResult is the outcome of one WindowsOp.
type WindowsOpResult struct {
	LocURI string `json:"loc_uri"`
	Status int    `json:"status"`           // SyncML Status Data, e.g. 200, 202, 404, 405, 500
	Format string `json:"format,omitempty"` // from Results Meta (Get only)
	Data   string `json:"data,omitempty"`   // from Results Item Data (Get only)
}

// CommandRequest is the input to CommandService.Enqueue (also the JSON body
// of POST /api/v1/devices/{id}/commands). Only the fields relevant to Type
// are used.
type CommandRequest struct {
	Type CommandType `json:"type"`
	// DeviceLock (macOS only): required 6-digit PIN, optional Message,
	// PhoneNumber. EraseDevice: optional PIN (macOS; 6 digits when given;
	// required on Intel Macs without T2). On Windows PIN, Message and
	// PhoneNumber must be empty (Enqueue -> ErrInvalid).
	PIN         string `json:"pin,omitempty"`
	Message     string `json:"message,omitempty"`
	PhoneNumber string `json:"phone_number,omitempty"`
	// InstallProfile/RemoveProfile: ID of a stored Profile.
	ProfileID string `json:"profile_id,omitempty"`
	// RemoveProfile (macOS) without a stored profile: PayloadIdentifier.
	ProfileIdentifier string `json:"profile_identifier,omitempty"`
	// DeviceInformation (macOS): query names; empty = default set.
	Queries []string `json:"queries,omitempty"`
	// InstalledApplicationList (macOS): only managed apps.
	ManagedOnly bool `json:"managed_only,omitempty"`
	// WindowsRaw: the operations to send verbatim.
	WindowsOps []WindowsOp `json:"windows_ops,omitempty"`
	// InstallAgent / InstallAgentConfig (types_agent.go). Not accepted from
	// the admin API body (the API rejects it: use
	// POST /devices/{id}/actions/install-agent, which goes through
	// AgentDeployer.Deploy).
	AgentInstall *AgentInstallRequest `json:"agent_install,omitempty"`
}

// CommandResult is reported by a protocol front-end when a device answers.
type CommandResult struct {
	CommandID string
	DeviceID  string
	// Status must be CommandAcknowledged, CommandError or CommandNotNow.
	Status         CommandStatus
	Raw            []byte            // macOS: full response plist body
	WindowsResults []WindowsOpResult // Windows: one per op, same order as Command.WindowsOps
	ErrorMessage   string
}

// CommandFilter selects commands. Results ordered by Seq descending (newest first).
type CommandFilter struct {
	DeviceID string          `json:"device_id,omitempty"`
	Statuses []CommandStatus `json:"statuses,omitempty"` // empty = all
	Type     CommandType     `json:"type,omitempty"`
	// ProfileID: only commands with this Command.ProfileID.
	ProfileID string `json:"profile_id,omitempty"`
	Page      Page   `json:"page"`
}

// ---------------------------------------------------------------------------
// Profiles

// Profile is a named configuration for one platform.
type Profile struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"` // unique per platform
	Description string   `json:"description"`
	Platform    Platform `json:"platform"`
	// Identifier (macOS): top-level PayloadIdentifier of MobileConfig, filled
	// by PlatformCommands.ValidateProfile; used by RemoveProfile.
	Identifier string `json:"identifier,omitempty"`
	// MobileConfig (macOS): the .mobileconfig as uploaded (XML plist, or
	// CMS-signed XML plist). Sent verbatim in InstallProfile.Payload.
	MobileConfig []byte `json:"mobileconfig,omitempty"`
	// WindowsItems (Windows): nodes to set, in order.
	WindowsItems []ProfileItem `json:"windows_items,omitempty"`
	// Version starts at 1 and increments on every Update.
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ProfileItem is one Windows CSP setting. Install sends <Verb> (default
// Replace) with Format/Type/Data; removal sends Delete on LocURI.
type ProfileItem struct {
	LocURI string `json:"loc_uri"`        // e.g. "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength"
	Verb   string `json:"verb,omitempty"` // VerbReplace (default) or VerbAdd
	Format string `json:"format"`         // "int","chr","bool","b64","xml"
	Type   string `json:"type,omitempty"`
	Data   string `json:"data"`
}

// ProfileInput is the input to ProfileService.Create/Update.
type ProfileInput struct {
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	Platform     Platform      `json:"platform"` // ignored on Update (platform is immutable)
	MobileConfig []byte        `json:"mobileconfig,omitempty"`
	WindowsItems []ProfileItem `json:"windows_items,omitempty"`
}

// ProfileFilter selects profiles. Results ordered by Name ascending.
type ProfileFilter struct {
	Platform Platform `json:"platform,omitempty"`
	Page     Page     `json:"page"`
}

// AssignmentStatus tracks delivery of an assigned profile.
type AssignmentStatus string

const (
	AssignmentPending   AssignmentStatus = "pending"   // install command queued/sent
	AssignmentInstalled AssignmentStatus = "installed" // install command acknowledged
	AssignmentFailed    AssignmentStatus = "failed"    // install command errored
)

// Assignment binds a profile to a device. Primary key (ProfileID, DeviceID).
type Assignment struct {
	ProfileID        string           `json:"profile_id"`
	DeviceID         string           `json:"device_id"`
	Status           AssignmentStatus `json:"status"`
	InstalledVersion int              `json:"installed_version"` // Profile.Version last acknowledged; 0 = never
	LastCommandID    string           `json:"last_command_id,omitempty"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// AssignmentFilter selects assignments; at least one field should be set.
// Results ordered by CreatedAt ascending.
type AssignmentFilter struct {
	ProfileID string `json:"profile_id,omitempty"`
	DeviceID  string `json:"device_id,omitempty"`
}

// ---------------------------------------------------------------------------
// Inventory

// InventorySnapshot is a (possibly partial) inventory report produced from
// one command result. Zero values / nil pointers / nil slices mean "not
// reported by this command". Snapshots are append-only.
type InventorySnapshot struct {
	ID          string      `json:"id"`
	DeviceID    string      `json:"device_id"`
	CommandID   string      `json:"command_id,omitempty"`
	Source      CommandType `json:"source"` // command type that produced it
	CollectedAt time.Time   `json:"collected_at"`

	// Hardware / OS (both platforms).
	DeviceName      string `json:"device_name,omitempty"`
	SerialNumber    string `json:"serial_number,omitempty"`
	Manufacturer    string `json:"manufacturer,omitempty"` // Win ./DevInfo/Man; "Apple" on macOS
	Model           string `json:"model,omitempty"`        // Apple Model / Win ./DevInfo/Mod
	ModelName       string `json:"model_name,omitempty"`   // Apple ModelName
	OSName          string `json:"os_name,omitempty"`      // "macOS" / Win ./DevDetail/Ext/Microsoft/OSPlatform
	OSVersion       string `json:"os_version,omitempty"`   // Apple OSVersion / Win ./DevDetail/SwV
	BuildVersion    string `json:"build_version,omitempty"`
	HardwareVersion string `json:"hardware_version,omitempty"` // Win ./DevDetail/HwV
	FirmwareVersion string `json:"firmware_version,omitempty"` // Win ./DevDetail/FwV

	StorageTotalBytes int64 `json:"storage_total_bytes,omitempty"` // Apple DeviceCapacity (GB*1e9) / Win TotalStorage (MB*1<<20)
	StorageFreeBytes  int64 `json:"storage_free_bytes,omitempty"`  // Apple AvailableDeviceCapacity
	MemoryBytes       int64 `json:"memory_bytes,omitempty"`        // Win ./DevDetail/Ext/Microsoft/TotalRAM (MB*1<<20)

	WiFiMAC      string   `json:"wifi_mac,omitempty"`
	BluetoothMAC string   `json:"bluetooth_mac,omitempty"`
	EthernetMACs []string `json:"ethernet_macs,omitempty"`

	// Security (nil = not reported).
	IsSupervised          *bool `json:"is_supervised,omitempty"`
	ActivationLockEnabled *bool `json:"activation_lock_enabled,omitempty"`
	// DiskEncryptionEnabled: full-disk encryption of the system volume
	// (macOS FileVault: SecurityInfo FDE_Enabled; Windows BitLocker).
	DiskEncryptionEnabled *bool `json:"disk_encryption_enabled,omitempty"`
	// Deprecated: use DiskEncryptionEnabled. Populated for macOS only (the
	// service copies DiskEncryptionEnabled into it for macOS snapshots and
	// fills DiskEncryptionEnabled from it when a parser only sets this).
	FileVaultEnabled                 *bool `json:"filevault_enabled,omitempty"`
	FirewallEnabled                  *bool `json:"firewall_enabled,omitempty"` // SecurityInfo FirewallSettings.FirewallEnabled
	SystemIntegrityProtectionEnabled *bool `json:"sip_enabled,omitempty"`      // SecurityInfo SystemIntegrityProtectionEnabled
	PasscodePresent                  *bool `json:"passcode_present,omitempty"`

	InstalledApps []InstalledApp     `json:"installed_apps,omitempty"`
	Profiles      []InstalledProfile `json:"profiles,omitempty"`

	// Extra carries every other reported value. macOS: query name -> value
	// rendered with fmt "%v". Windows: LocURI -> Data for every Get result.
	Extra map[string]string `json:"extra,omitempty"`
}

// InstalledApp is one entry of InstalledApplicationList.
type InstalledApp struct {
	Name         string `json:"name"`
	Identifier   string `json:"identifier,omitempty"` // bundle id
	Version      string `json:"version,omitempty"`
	ShortVersion string `json:"short_version,omitempty"`
	SizeBytes    int64  `json:"size_bytes,omitempty"` // BundleSize
	// Publisher / InstallSource are filled by agent inventory only
	// (InventorySourceAgent); MDM parsers leave them empty.
	Publisher     string `json:"publisher,omitempty"`
	InstallSource string `json:"install_source,omitempty"`
}

// InstalledProfile is one entry of ProfileList.
type InstalledProfile struct {
	Identifier  string `json:"identifier"`
	DisplayName string `json:"display_name,omitempty"`
	UUID        string `json:"uuid,omitempty"`
	Version     int    `json:"version,omitempty"`
	IsManaged   bool   `json:"is_managed"`
}

// ---------------------------------------------------------------------------
// Audit & API tokens

// AuditEvent is an append-only record of a state change.
//
// Action vocabulary (dot-separated, lowercase):
//
//	device.enrolled device.reenrolled device.unenrolled device.deleted
//	device.unenrolling device.reenroll_allowed device.takeover_refused
//	device.certificate_renewed device.push_token_invalid
//	command.queued command.canceled command.completed command.failed
//	profile.created profile.updated profile.deleted profile.assigned profile.unassigned
//	enrollment_token.created enrollment_token.revoked
//	api_token.created api_token.revoked
//	user.created user.updated user.disabled user.enabled user.deleted
//	user.login user.login_failed user.locked user.logout
//	user.password_changed user.password_reset
//
// PatchOps merge (fleet posture, patching, Ordinode Agent):
//
//	device.adopted device.adoption_refused
//	agent.enrolled agent.enroll_failed agent.renewed agent.replaced
//	agent.revoked agent.deleted agent.policy_updated
//	agent.deployment_updated agent.deploy_queued
//	agent.link_pending agent.link_approved agent.link_rejected agent.linked
//	agent_token.created agent_token.revoked
//	notification.queued notification.settings_updated
//	catalog.saved catalog.deleted remediation.drafted
//	update_plan.saved update_plan.deleted
//	posture.rules_saved posture.patches_saved dashboard.saved dashboard.deleted
//	source.sync_requested feeds.refresh_requested
//
// Target types: "device","command","profile","enrollment_token",
// "api_token","user", and for the merge "agent","agent_token",
// "notification","catalog_entry","remediation","update_plan","dashboard",
// "source","settings". Secrets never go into Details.
type AuditEvent struct {
	ID         string            `json:"id"`
	Time       time.Time         `json:"time"`
	Actor      string            `json:"actor"` // see ActorFromContext
	Action     string            `json:"action"`
	TargetType string            `json:"target_type"` // see the target types above
	TargetID   string            `json:"target_id"`
	Details    map[string]string `json:"details,omitempty"`
}

// AuditFilter selects audit events. Results ordered by Time descending, then ID.
type AuditFilter struct {
	TargetType string     `json:"target_type,omitempty"`
	TargetID   string     `json:"target_id,omitempty"`
	Actor      string     `json:"actor,omitempty"`
	Action     string     `json:"action,omitempty"`
	Since      *time.Time `json:"since,omitempty"` // Time >= Since
	Page       Page       `json:"page"`
}

// APIToken authenticates admin API calls (Authorization: Bearer <secret>).
type APIToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`      // unique
	TokenHash  string     `json:"-"`         // core.HashSecret(secret); unique
	Prefix     string     `json:"prefix"`    // first 6 chars of the secret, for display
	ReadOnly   bool       `json:"read_only"` // acts as a viewer (reports, Power BI)
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Console users & sessions

// Role is the permission level of a console user.
//
//	admin   everything (API token management included)
//	viewer  read-only: GET requests only, except changing their own
//	        password and signing out
type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return r == RoleAdmin || r == RoleViewer }

// User is a person who signs in to the admin console with a username and
// password. Usernames are unique case-insensitively; services store them
// lowercased (NormalizeUsername) and Username is immutable.
type User struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Role        Role   `json:"role"`
	// PasswordHash is "pbkdf2-sha256$<iterations>$<b64 salt>$<b64 key>"
	// (HashPassword). Never exposed.
	PasswordHash string     `json:"-"`
	Disabled     bool       `json:"disabled"`
	CreatedAt    time.Time  `json:"created_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	// FailedAttempts counts consecutive failed sign-ins (reset on success).
	FailedAttempts int `json:"failed_attempts"`
	// LockedUntil: sign-in is refused until this time (lockout).
	LockedUntil       *time.Time `json:"locked_until,omitempty"`
	PasswordChangedAt time.Time  `json:"password_changed_at"`
}

// CreateUserInput is the input to UserService.Create / CreateFirstAdmin.
type CreateUserInput struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Role        Role   `json:"role"`
	Password    string `json:"password"`
}

// UpdateUserInput changes the non-nil fields of a user.
type UpdateUserInput struct {
	DisplayName *string `json:"display_name,omitempty"`
	Role        *Role   `json:"role,omitempty"`
	Disabled    *bool   `json:"disabled,omitempty"`
}

// Session is a signed-in console session. The browser holds a random
// 32-byte token (core.RandomSecret) in a cookie; the store only keeps
// ID = HashSecret(token), so a database leak does not leak sessions.
//
// A session is valid while now < ExpiresAt (absolute lifetime, fixed at
// creation) and now < LastSeenAt + idle timeout (sliding).
type Session struct {
	ID         string    `json:"-"`
	UserID     string    `json:"user_id"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IP         string    `json:"ip,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
}
