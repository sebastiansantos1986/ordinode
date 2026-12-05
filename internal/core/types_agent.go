package core

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Ordinode Agent (ported from PatchOps' agent loop; see docs/merge-patchops.md)
//
// The agent is a second, optional management channel next to MDM. It runs
// on the device (agents/windows: PowerShell + scheduled task as SYSTEM;
// agents/macos: root LaunchDaemon ordinode-agentd), enrolls ONCE with a short-lived
// AgentEnrollmentToken plus a PKCS#10 CSR, receives a client certificate
// issued by Ordinode's CA (template CertTemplateAgentIdentity), and then
// authenticates every call under PathAgentPrefix with that certificate
// (mTLS, or the proxy client-cert header mode of internal/identity). There
// is no shared secret and no bearer token for agents.
//
// Device unification: an Agent always belongs to exactly one Device
// (Agent.DeviceID). On enrollment the agent service links it to
//  1. the device the token is bound to (AgentEnrollmentToken.DeviceID), else
//  2. the newest Device with the same platform and NormalizeSerial(serial)
//     (Store.ListDevicesBySerial), else
//  3. a new Device with Status DeviceStatusUnmanaged and Identifier
//     AgentDeviceIdentifier(serial or agent ID).
// When an MDM enrollment later arrives for a serial that has an unmanaged
// agent-only device, the core enrollment service adopts that Device (see
// EnrollmentService doc in services_fleet.go, "Adoption").

// DeviceStatusUnmanaged marks a Device known only through the Ordinode
// Agent (no MDM channel). It is never returned by DeviceService.Identify
// (there is no MDM certificate) and commands cannot be enqueued for it
// (CommandService.Enqueue -> ErrConflict, as for any non-enrolled device).
// MDM enrollment of the same platform+serial moves it to pending/enrolled
// in place (same Device.ID).
const DeviceStatusUnmanaged DeviceStatus = "unmanaged"

// AgentDeviceIdentifierPrefix prefixes Device.Identifier of agent-only
// devices so they can never collide with an Apple UDID / EnrollmentID or a
// Windows MDM DeviceID.
const AgentDeviceIdentifierPrefix = "agent:"

// AgentDeviceIdentifier returns the Device.Identifier used for an agent-only
// device: AgentDeviceIdentifierPrefix + NormalizeSerial(serial), or + the
// agent ID when the serial is a placeholder.
func AgentDeviceIdentifier(serial, agentID string) string {
	if s := NormalizeSerial(serial); s != "" {
		return AgentDeviceIdentifierPrefix + s
	}
	return AgentDeviceIdentifierPrefix + agentID
}

// CertTemplateAgentIdentity is the certificate profile of an Ordinode Agent
// client certificate (clientAuth, server-chosen subject
// CN=AgentCertCommonName(agentID), no SANs, validity
// AgentCertValidity). Issued only by the agent service via
// pki.CA.IssueFromCSR; verified on every agent request with the CA and the
// template (an MDM identity certificate is never accepted on the agent API,
// and an agent certificate never identifies an MDM device).
const CertTemplateAgentIdentity CertTemplate = "agent-identity"

// AgentCertValidity is the lifetime of an agent certificate. Agents renew
// (POST PathAgentRenew) when less than a third of it remains.
const AgentCertValidity = 90 * 24 * time.Hour

// AgentCertCommonName is the subject CN of an agent certificate.
func AgentCertCommonName(agentID string) string { return "ordinode-agent:" + agentID }

// AgentStatus is the lifecycle state of an agent registration.
type AgentStatus string

const (
	AgentStatusActive  AgentStatus = "active"  // certificate valid; requests accepted
	AgentStatusRevoked AgentStatus = "revoked" // admin revoked or replaced; requests -> 401
)

// Agent is one enrolled Ordinode Agent installation.
//
// Uniqueness: CertFingerprint (current certificate) is unique when
// non-empty. At most one ACTIVE agent per DeviceID: enrolling a new agent
// for a device that already has an active one revokes the old one (status
// revoked, certificate revoked, audit "agent.replaced"). Hostname,
// Platform, SerialNumber and AgentVersion are as last reported.
type Agent struct {
	ID                string      `json:"id"`
	DeviceID          string      `json:"device_id"`
	Platform          Platform    `json:"platform"`
	SerialNumber      string      `json:"serial_number"`
	Hostname          string      `json:"hostname"`
	AgentVersion      string      `json:"agent_version"`
	Status            AgentStatus `json:"status"`
	CertFingerprint   string      `json:"cert_fingerprint,omitempty"`
	CertSerial        string      `json:"cert_serial,omitempty"`
	CertNotAfter      *time.Time  `json:"cert_not_after,omitempty"`
	EnrollmentTokenID string      `json:"enrollment_token_id,omitempty"`
	// TrustSerial (copied from the token at enrollment): posture matches
	// this agent to other sources by its reported serial number.
	TrustSerial bool `json:"trust_serial"`
	// Health is the latest heartbeat (zero value until the first one).
	Health     AgentHealth `json:"health"`
	EnrolledAt time.Time   `json:"enrolled_at"`
	LastSeenAt *time.Time  `json:"last_seen_at,omitempty"`
	RevokedAt  *time.Time  `json:"revoked_at,omitempty"`
	// PendingLink is set while the agent waits for an admin to confirm
	// which device it belongs to (serial-spoofing protection, see
	// internal/agentapi/links.go): it enrolled with an unbound token and
	// claimed the serial of an existing device, so it reports to a
	// separate agent-only placeholder device (DeviceID) meanwhile. nil
	// once approved, or for agents that never needed approval.
	PendingLink *AgentPendingLink `json:"pending_link,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// AgentPendingLink is an agent's unconfirmed claim to an existing device.
type AgentPendingLink struct {
	// CandidateDeviceID is the existing device whose serial the agent
	// reported (not a foreign key: the device may be deleted meanwhile).
	CandidateDeviceID string `json:"candidate_device_id"`
	// ClaimedSerial is the serial number the agent reported.
	ClaimedSerial string    `json:"claimed_serial"`
	RequestedAt   time.Time `json:"requested_at"`
}

// AgentHealth is the state reported by the latest heartbeat.
type AgentHealth struct {
	AssignedUser   string     `json:"assigned_user,omitempty"`
	Model          string     `json:"model,omitempty"`
	Architecture   string     `json:"architecture,omitempty"` // "arm64" | "x86_64" | other as reported
	DiskEncrypted  *bool      `json:"disk_encrypted,omitempty"`
	UptimeSeconds  *int64     `json:"uptime_seconds,omitempty"`
	LastRebootAt   *time.Time `json:"last_reboot_at,omitempty"`
	RebootPending  *bool      `json:"reboot_pending,omitempty"`
	BatteryPercent *int       `json:"battery_percent,omitempty"`
	Online         *bool      `json:"online,omitempty"`
	// InstalledKBs: Windows hotfix IDs ("KB5032190"), normalized with
	// NormalizeKB, deduplicated, at most MaxAgentKBs. nil = not reported.
	InstalledKBs   []string             `json:"installed_kbs,omitempty"`
	InstalledKBsAt *time.Time           `json:"installed_kbs_at,omitempty"`
	Security       *AgentSecurity       `json:"security,omitempty"`
	PendingUpdates []AgentPendingUpdate `json:"pending_updates,omitempty"`
	UpdatesAt      *time.Time           `json:"updates_at,omitempty"`
	Compliance     *AgentCompliance     `json:"compliance,omitempty"`
}

// AgentSecurity is the security state an agent reads on the device (nil
// = not reported / not applicable on the platform).
type AgentSecurity struct {
	Firewall      *bool `json:"firewall,omitempty"`
	Gatekeeper    *bool `json:"gatekeeper,omitempty"` // macOS
	SIP           *bool `json:"sip,omitempty"`        // macOS System Integrity Protection
	SecureBoot    *bool `json:"secure_boot,omitempty"`
	TPM           *bool `json:"tpm,omitempty"`            // Windows: TPM present and ready
	Antivirus     *bool `json:"antivirus,omitempty"`      // Windows: Defender real-time protection on
	AutoLogin     *bool `json:"auto_login,omitempty"`     // automatic login enabled
	SignaturesAge *int  `json:"signatures_age,omitempty"` // Windows: Defender signature age in days
}

// AgentPendingUpdate is one OS update the device offers but has not
// installed (macOS softwareupdate, Windows Update).
type AgentPendingUpdate struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Restart  bool   `json:"restart,omitempty"`
	Security bool   `json:"security,omitempty"`
}

// AgentCompliance is the result of the last compliance check the agent
// ran (macOS: the Ordinode mSCP check script of the policy's baseline).
type AgentCompliance struct {
	Baseline  string     `json:"baseline"`
	MacOS     string     `json:"macos,omitempty"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Checked   int        `json:"checked"`
	Failed    []string   `json:"failed"`
}

// Agent limits for the blocks above.
const (
	MaxAgentPendingUpdates = 100
	MaxAgentFailedRules    = 600
)

// AgentFilter selects agents. Results ordered by CreatedAt descending, then ID.
type AgentFilter struct {
	Platform Platform    `json:"platform,omitempty"`
	Status   AgentStatus `json:"status,omitempty"`
	DeviceID string      `json:"device_id,omitempty"`
	// PendingLink: only agents with a PendingLink.
	PendingLink bool `json:"pending_link,omitempty"`
	// Search: case-insensitive substring of Hostname, SerialNumber or ID.
	Search string `json:"search,omitempty"`
	Page   Page   `json:"page"`
}

// AgentEnrollmentToken authorizes agent enrollment. It is deliberately a
// separate entity from the MDM EnrollmentToken: an agent token can never be
// used as a SCEP challenge / WSTEP password and vice versa.
//
// Validity at time t: RevokedAt == nil, t < ExpiresAt (always set: tokens are
// short-lived, see DefaultAgentTokenTTL / MaxAgentTokenTTL), MaxUses == 0 or
// Uses < MaxUses, Platform == "" or the enrolling platform, and when DeviceID
// is set the agent is linked to exactly that device.
type AgentEnrollmentToken struct {
	ID          string   `json:"id"`
	SecretHash  string   `json:"-"` // HashSecret(secret)
	Description string   `json:"description"`
	Platform    Platform `json:"platform,omitempty"` // "" = any
	// DeviceID binds the token to one device (MDM-driven agent install:
	// AgentDeployer creates a single-use token bound to the device).
	DeviceID string `json:"device_id,omitempty"`
	MaxUses  int    `json:"max_uses"` // 0 = unlimited (only for unbound tokens)
	Uses     int    `json:"uses"`
	// TrustSerial: agents enrolled with this token are matched to devices
	// from Jamf / Intune / CrowdStrike by the serial number they report
	// (fleet rollouts). Anyone holding the token can claim a serial.
	TrustSerial bool       `json:"trust_serial"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// Agent enrollment token lifetimes.
const (
	DefaultAgentTokenTTL = 24 * time.Hour
	MaxAgentTokenTTL     = 30 * 24 * time.Hour
	// DeployAgentTokenTTL is the lifetime of the device-bound single-use token
	// created by AgentDeployer.Deploy.
	DeployAgentTokenTTL = 7 * 24 * time.Hour
)

// CreateAgentTokenRequest is the input to AgentService.CreateToken.
// ExpiresAt nil -> now + DefaultAgentTokenTTL; must be in the future and at
// most now + MaxAgentTokenTTL (else ErrInvalid). MaxUses >= 0.
type CreateAgentTokenRequest struct {
	Description string     `json:"description"`
	Platform    Platform   `json:"platform,omitempty"`
	DeviceID    string     `json:"device_id,omitempty"`
	MaxUses     int        `json:"max_uses"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TrustSerial bool       `json:"trust_serial"`
}

// ---------------------------------------------------------------------------
// Agent API wire types (JSON bodies under PathAgentPrefix)

// Limits applied by the agent service to everything an agent sends (PatchOps
// agentHeartbeat / agentInventory "clip" rules). Longer strings are cut,
// longer lists truncated; NUL bytes and invalid UTF-8 are removed.
const (
	MaxAgentSoftware     = 5000
	MaxAgentKBs          = 2000
	MaxAgentStringLen    = 200 // names, publishers, hostnames, users
	MaxAgentVersionLen   = 80  // app versions
	MaxAgentShortLen     = 40  // OS version/build, timestamps, agent version
	MaxAgentRequestBytes = 8 << 20
	// MaxAgentRequestArrayItems bounds every JSON array of an agent request
	// body before it is decoded (an 8 MiB body of "{}," would otherwise
	// decode to millions of elements); MaxAgentSoftwareItems is the bound
	// of AgentInventory.Software. Longer requests are refused (413).
	MaxAgentRequestArrayItems = 20000
	MaxAgentSoftwareItems     = 20000
	// MaxAgentJSONStringBytes bounds every JSON string of an agent request
	// (raw, before unescaping; a CSR is about 22 KB of base64).
	MaxAgentJSONStringBytes = 64 << 10
)

// AgentEnrollRequest is the body of POST PathAgentEnroll. It is the only
// agent call without a client certificate.
type AgentEnrollRequest struct {
	// Token is the AgentEnrollmentToken secret (shown once at creation).
	Token string `json:"token"`
	// CSR is a DER PKCS#10 certificate request (base64 in JSON) signed by a
	// key generated on the device (ECDSA P-256 or RSA >= 2048). The subject
	// and extensions are ignored; the server chooses them.
	CSR          []byte   `json:"csr"`
	Platform     Platform `json:"platform"`
	SerialNumber string   `json:"serial_number"`
	Hostname     string   `json:"hostname"`
	Model        string   `json:"model,omitempty"`
	Architecture string   `json:"architecture,omitempty"`
	AssignedUser string   `json:"assigned_user,omitempty"`
	AgentVersion string   `json:"agent_version"`
}

// AgentEnrollResult is the response of enroll and renew.
type AgentEnrollResult struct {
	Agent    Agent  `json:"agent"`
	DeviceID string `json:"device_id"`
	// Certificate is the issued client certificate (DER, base64 in JSON).
	Certificate []byte `json:"certificate"`
	// CACertificates is the chain to trust for the agent API (DER each):
	// Ordinode's CA certificate. Agents pin it for TLS when the server
	// certificate is issued by that CA (tls_auto).
	CACertificates [][]byte    `json:"ca_certificates"`
	Policy         AgentPolicy `json:"policy"`
}

// AgentRenewRequest is the body of POST PathAgentRenew (authenticated by the
// current, still valid agent certificate).
type AgentRenewRequest struct {
	CSR []byte `json:"csr"`
}

// AgentHeartbeat is the body of POST PathAgentHeartbeat. Only the fields an
// agent owns are accepted (never IDs, status or enrollment state).
type AgentHeartbeat struct {
	SeenAt         *time.Time           `json:"seen_at,omitempty"`
	Hostname       string               `json:"hostname,omitempty"`
	Model          string               `json:"model,omitempty"`
	Architecture   string               `json:"architecture,omitempty"`
	AssignedUser   string               `json:"assigned_user,omitempty"`
	AgentVersion   string               `json:"agent_version,omitempty"`
	DiskEncrypted  *bool                `json:"disk_encrypted,omitempty"`
	UptimeSeconds  *int64               `json:"uptime_seconds,omitempty"`
	LastRebootAt   *time.Time           `json:"last_reboot_at,omitempty"`
	RebootPending  *bool                `json:"reboot_pending,omitempty"`
	BatteryPercent *int                 `json:"battery_percent,omitempty"`
	Online         *bool                `json:"online,omitempty"`
	InstalledKBs   []string             `json:"installed_kbs,omitempty"`
	InstalledKBsAt *time.Time           `json:"installed_kbs_at,omitempty"`
	Security       *AgentSecurity       `json:"security,omitempty"`
	PendingUpdates []AgentPendingUpdate `json:"pending_updates,omitempty"`
	UpdatesAt      *time.Time           `json:"updates_at,omitempty"`
	Compliance     *AgentCompliance     `json:"compliance,omitempty"`
}

// AgentHeartbeatResult is the heartbeat response.
type AgentHeartbeatResult struct {
	Accepted bool        `json:"accepted"`
	Policy   AgentPolicy `json:"policy"`
	// RenewCertificate tells the agent to call PathAgentRenew now.
	RenewCertificate bool `json:"renew_certificate"`
}

// AgentOS is the OS block of an inventory upload.
type AgentOS struct {
	Name    string `json:"name"`              // "Windows 11", "macOS"
	Version string `json:"version"`           // Windows "10.0.<build>.<ubr>", macOS "26.1"
	Build   string `json:"build,omitempty"`   // Windows feature build, macOS build "25B78"
	Release string `json:"release,omitempty"` // Windows DisplayVersion "24H2"
	Edition string `json:"edition,omitempty"` // "Microsoft Windows 11 Enterprise"
}

// AgentSoftware is one installed application reported by the agent.
type AgentSoftware struct {
	Name             string `json:"name"`
	Version          string `json:"version,omitempty"`
	Publisher        string `json:"publisher,omitempty"`
	InstallSource    string `json:"install_source,omitempty"`    // "machine" | "user" | "applications" ...
	BundleIdentifier string `json:"bundle_identifier,omitempty"` // macOS bundle id; Windows uninstall key name / product code
}

// AgentInventory is the body of POST PathAgentInventory.
type AgentInventory struct {
	CapturedAt *time.Time      `json:"captured_at,omitempty"`
	OS         *AgentOS        `json:"os,omitempty"`
	Software   []AgentSoftware `json:"software"`
}

// AgentInventoryResult is the inventory response.
type AgentInventoryResult struct {
	Accepted      bool `json:"accepted"`
	SoftwareCount int  `json:"software_count"`
}

// InventorySourceAgent is InventorySnapshot.Source for snapshots produced by
// an agent inventory upload (MDM snapshots carry the CommandType that
// produced them). Agent snapshots fill DeviceName, SerialNumber, Model,
// Manufacturer, OSName, OSVersion, BuildVersion, DiskEncryptionEnabled,
// InstalledApps (Name, Identifier=BundleIdentifier, Version, Publisher,
// InstallSource) and Extra ("os_release", "os_edition", "architecture",
// "assigned_user", "agent_id", "agent_version").
const InventorySourceAgent CommandType = "Agent"

// AgentPolicy is the console-managed agent behaviour (PatchOps
// /api/settings/agent). Bounds are enforced by AgentService.SetPolicy:
// InventoryIntervalSeconds 60..86400 (default 900), NotificationPollSeconds
// 5..300 (default 15).
type AgentPolicy struct {
	InventoryIntervalSeconds int  `json:"inventory_interval_seconds"`
	NotificationPollSeconds  int  `json:"notification_poll_seconds"`
	AllowCustomPopups        bool `json:"allow_custom_popups"`
	AllowSystemNotifications bool `json:"allow_system_notifications"`
	// ComplianceBaseline: the mSCP baseline Mac agents check daily
	// ("" = off; e.g. "cis_lvl1").
	ComplianceBaseline string `json:"compliance_baseline"`
	// Version changes whenever the policy is saved (opaque, e.g. "pol_<n>").
	Version string `json:"version"`
}

// DefaultAgentPolicy returns the PatchOps defaults.
func DefaultAgentPolicy() AgentPolicy {
	return AgentPolicy{InventoryIntervalSeconds: 900, NotificationPollSeconds: 15,
		AllowCustomPopups: true, AllowSystemNotifications: true, Version: "pol_1"}
}

// ---------------------------------------------------------------------------
// MDM-driven agent installation (hook + command types; packages come later)

// AgentPackage describes a signed agent installer the MDM can push.
// macOS: a Developer-ID-signed distribution .pkg (InstallEnterpriseApplication
// requires a signed product archive). Windows: a signed MSI
// (EnterpriseDesktopAppManagement). SHA256 is the lowercase hex digest of the
// file at URL; URL must be https.
type AgentPackage struct {
	Platform  Platform `json:"platform"`
	Version   string   `json:"version"`
	URL       string   `json:"url"`
	SHA256    string   `json:"sha256"`
	SizeBytes int64    `json:"size_bytes"`
	// macOS: bundle identifier and version of the app inside the pkg
	// (manifest metadata), and the Developer ID Team ID that signed it.
	BundleIdentifier string `json:"bundle_identifier,omitempty"`
	TeamID           string `json:"team_id,omitempty"`
	// Windows: MSI ProductCode GUID "{...}" (the EnterpriseDesktopAppManagement
	// node name) and the Authenticode publisher subject.
	ProductCode string `json:"product_code,omitempty"`
	Publisher   string `json:"publisher,omitempty"`
}

// AgentDeploymentSettings controls MDM-driven agent installation.
type AgentDeploymentSettings struct {
	// AutoInstall: when a device finishes MDM enrollment (EnrollmentHook),
	// AgentDeployer.Deploy runs for it if a package for its platform is set.
	AutoInstall bool          `json:"auto_install"`
	MacOS       *AgentPackage `json:"macos,omitempty"`
	Windows     *AgentPackage `json:"windows,omitempty"`
}

// Command types for MDM-driven agent installation. Payload builders live in
// internal/agentinstall; apple/commands and windows/omadm route these types
// to them (file-level grant to the agentapi module, see
// docs/merge-patchops.md).
const (
	// CommandInstallAgentConfig (macOS only) installs a generated
	// configuration profile with a com.ordinode.agent managed-preferences
	// payload (ServerURL, EnrollmentToken) so the agent can enroll. Windows:
	// ErrInvalid (the token travels in the MSI command line instead).
	CommandInstallAgentConfig CommandType = "InstallAgentConfig"
	// CommandInstallAgent installs the agent package.
	// macOS: InstallEnterpriseApplication with an inline Manifest
	// (software-package asset URL + sha256, bundle metadata).
	// Windows: Add + Exec of
	// ./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/{ProductCode}/DownloadInstall
	// with an MsiInstallJob (ContentURL, FileHash = SHA256, CommandLine
	// "/quiet SERVERURL=<url> ENROLLMENTTOKEN=<secret>").
	CommandInstallAgent CommandType = "InstallAgent"
)

// AgentInstallRequest is CommandRequest.AgentInstall for the two command
// types above. EnrollmentSecret is what the agent sends as its enrollment
// token. AgentDeployer.Deploy stores the commands with
// AgentInstallSecretPlaceholder only; the real, per-delivery install ticket
// is put in by a CommandDeliveryRenderer when the command is handed to the
// device, so it never appears in a stored command, the admin API or the
// audit log.
type AgentInstallRequest struct {
	Package          AgentPackage `json:"package"`
	ServerURL        string       `json:"server_url"`
	EnrollmentSecret string       `json:"enrollment_secret"`
}

// AgentInstallSecretPlaceholder is the EnrollmentSecret of stored agent
// install commands. It is a syntactically valid ticket that is never
// accepted by the agent service.
const AgentInstallSecretPlaceholder = "ticket:issued-at-delivery"

// CommandDeliveryRenderer fills in secrets that must not be stored in a
// command. CommandService.NextForDevice / PendingForDevice call it (without
// holding any lock) for every command they hand to a device; when it
// returns a request, the command is rebuilt with it by the platform's
// PlatformCommands.BuildCommand for this one delivery. The rebuilt payload
// is never stored. nil, nil: deliver the command as stored. An
// EnrollmentHook that also implements this interface is used as renderer.
type CommandDeliveryRenderer interface {
	RenderCommandForDelivery(ctx context.Context, cmd *Command) (*CommandRequest, error)
}

// InventorySnapshotPruner is implemented by stores that can delete
// inventory snapshots (agent snapshot retention, purge of the data of a
// replayed install ticket). Optional: callers type-assert the Store.
type InventorySnapshotPruner interface {
	// DeleteInventorySnapshots deletes the listed snapshots of deviceID;
	// unknown IDs are ignored.
	DeleteInventorySnapshots(ctx context.Context, deviceID string, ids []string) error
	// PruneInventorySnapshots keeps the keep newest (CollectedAt, then ID
	// as ListInventorySnapshots orders) snapshots of deviceID with the given
	// source and deletes the others. Returns the number deleted.
	PruneInventorySnapshots(ctx context.Context, deviceID string, source CommandType, keep int) (int, error)
}

// PostureInventoryLister is implemented by stores that can return the
// inventory a posture snapshot build reads in one call instead of one
// ListInventorySnapshots call per device (issue #12: 1,600 round trips).
// Optional: callers type-assert the Store and fall back to
// ListInventorySnapshots.
type PostureInventoryLister interface {
	// PostureInventory maps Device.ID to exactly the snapshots
	// ListInventorySnapshots(ctx, id, Page{Limit: window}) returns (same
	// order, same fields), for every device except unenrolled devices
	// without an active agent (posture never reads those), with one
	// difference: InstalledApps, the bulk of a snapshot, is kept only on
	//   - the first snapshot with Source InventorySourceAgent, and
	//   - the first other snapshot whose Source is
	//     CommandInstalledApplicationList or that has apps,
	// which are the only app lists posture reads (posture.MDMRecords,
	// posture.AgentRecords); it is nil on the others.
	PostureInventory(ctx context.Context, window int) (map[string][]InventorySnapshot, error)
}

// PostureAppsKept reports, for list in ListInventorySnapshots order, which
// snapshots keep InstalledApps under PostureInventoryLister's rule.
func PostureAppsKept(list []InventorySnapshot) []bool {
	keep := make([]bool, len(list))
	agent, other := false, false
	for i := range list {
		switch {
		case list[i].Source == InventorySourceAgent:
			if !agent {
				keep[i], agent = true, true
			}
		case !other && (list[i].Source == CommandInstalledApplicationList || len(list[i].InstalledApps) > 0):
			keep[i], other = true, true
		}
	}
	return keep
}

// SortInventorySnapshots orders snapshots as ListInventorySnapshots does:
// CollectedAt descending, then ID ascending.
func SortInventorySnapshots(list []InventorySnapshot) {
	sort.Slice(list, func(i, j int) bool {
		a, b := &list[i], &list[j]
		if !a.CollectedAt.Equal(b.CollectedAt) {
			return a.CollectedAt.After(b.CollectedAt)
		}
		return a.ID < b.ID
	})
}

// AgentSnapshotsRetained is the number of agent inventory snapshots kept
// per device (InventorySnapshotPruner).
const AgentSnapshotsRetained = 10

var installTicketRe = regexp.MustCompile(`ticket:[A-Za-z0-9_\-.]+`)

// RedactInstallTickets replaces every install ticket ("ticket:<secret>") in
// s with "ticket:REDACTED". Used on audit details and command payloads
// shown by the admin API.
func RedactInstallTickets(s string) string {
	if !strings.Contains(s, "ticket:") {
		return s
	}
	return installTicketRe.ReplaceAllString(s, "ticket:REDACTED")
}
