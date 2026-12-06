package core

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Wire and storage types of the fleet-posture / patch-management features
// ported from PatchOps. JSON tags ARE the admin REST API format (snake_case,
// matching the PatchOps API where a PatchOps field existed, so the ported
// console code needs few renames). Dates without time are "YYYY-MM-DD"
// strings (server-local calendar day, as in PatchOps).

// ---------------------------------------------------------------------------
// Sources (MDM, agent and read-only external systems)

// SourceKind names where a device record came from.
type SourceKind string

const (
	SourceMDM         SourceKind = "mdm"         // Ordinode MDM inventory (Device + MDM inventory snapshots)
	SourceAgent       SourceKind = "agent"       // Ordinode Agent (Agent + agent inventory snapshots)
	SourceIntune      SourceKind = "intune"      // Microsoft Intune (Graph, read-only)
	SourceJamf        SourceKind = "jamf"        // Jamf Pro (read-only)
	SourceCrowdStrike SourceKind = "crowdstrike" // CrowdStrike Falcon (read-only)
)

// ExternalSourceKinds are the read-only connector sources, in display order.
var ExternalSourceKinds = []SourceKind{SourceCrowdStrike, SourceJamf, SourceIntune}

// Valid reports whether k is a known source.
func (k SourceKind) Valid() bool {
	switch k {
	case SourceMDM, SourceAgent, SourceIntune, SourceJamf, SourceCrowdStrike:
		return true
	}
	return false
}

// External reports whether k is a read-only external connector source.
func (k SourceKind) External() bool {
	return k == SourceIntune || k == SourceJamf || k == SourceCrowdStrike
}

// SourceOS is the OS block of a SourceRecord.
type SourceOS struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Build   string `json:"build,omitempty"`
}

// SourceUser is the primary user of a device as a source reports it.
type SourceUser struct {
	Name  string `json:"name"`
	Email string `json:"email"` // email or UPN, lower-cased for group matching
}

// SourceSecurity holds optional security flags (nil = not reported).
type SourceSecurity struct {
	SIP        *bool `json:"sip,omitempty"`        // Jamf
	Gatekeeper *bool `json:"gatekeeper,omitempty"` // Jamf
	Firewall   *bool `json:"firewall,omitempty"`   // Jamf, Ordinode MDM SecurityInfo
	Jailbroken *bool `json:"jailbroken,omitempty"` // Intune
	// Ordinode Agent only:
	SecureBoot *bool `json:"secure_boot,omitempty"`
	Antivirus  *bool `json:"antivirus,omitempty"` // Windows Defender real-time protection
	TPM        *bool `json:"tpm,omitempty"`
	AutoLogin  *bool `json:"auto_login,omitempty"`
}

// SourceApp is one installed application as a source reports it.
type SourceApp struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Publisher     string `json:"publisher,omitempty"`
	BundleID      string `json:"bundle_id,omitempty"`
	InstallSource string `json:"install_source,omitempty"`
	// Path is where the app is installed (CrowdStrike installation_paths,
	// Jamf path); several paths are joined with "; ".
	Path string `json:"path,omitempty"`
}

// ExtensionAttribute is a Jamf extension attribute value.
type ExtensionAttribute struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// SensorInfo is CrowdStrike Falcon sensor state.
type SensorInfo struct {
	Version     string   `json:"version"`
	RFM         bool     `json:"rfm"`       // reduced functionality mode
	Status      string   `json:"status"`    // Falcon host status
	Contained   bool     `json:"contained"` // network-contained (or pending)
	ProductType string   `json:"product_type,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// Vulnerability is one open CVE on a device (CrowdStrike Spotlight, or OS
// CVEs derived from the Apple SOFA / Microsoft MSRC feeds, enriched with
// CISA KEV).
type Vulnerability struct {
	CVE string `json:"cve"`
	// Source is who found it on the device: VulnSourceCrowdStrike (vendor
	// scan) or VulnSourceOrdinode (Ordinode's own scanner, docs/
	// vuln-scanner.md). Sources, after the posture merge, lists every
	// source that found it.
	Source  string   `json:"source,omitempty"`
	Sources []string `json:"sources,omitempty"`
	// Feed is the public data an Ordinode finding comes from: "nvd"
	// (apps), "apple" (macOS, SOFA) or "microsoft" (Windows, MSRC).
	Feed     string   `json:"feed,omitempty"`
	Severity string   `json:"severity"`
	Score    *float64 `json:"score,omitempty"` // CVSS base score
	ExPRT    string   `json:"exprt,omitempty"`
	Exploit  string   `json:"exploit,omitempty"` // "Unproven" | "Available" | "Easily accessible" | "Actively used"
	KEV      bool     `json:"kev"`
	// EPSS: probability (0..1) of exploitation in the next 30 days
	// (FIRST EPSS); nil when the CVE is not scored or below the kept floor.
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	Product        string   `json:"product,omitempty"`
	// App is the catalog product of an NVD app CVE ("Google Chrome");
	// AppName the installed app name it was found on.
	App         string     `json:"app,omitempty"`
	AppName     string     `json:"app_name,omitempty"`
	Status      string     `json:"status,omitempty"`
	Remediation []string   `json:"remediation,omitempty"`
	KBs         []string   `json:"kbs,omitempty"`
	FixedIn     string     `json:"fixed_in,omitempty"`
	FirstSeen   *time.Time `json:"first_seen,omitempty"`
	Description string     `json:"description,omitempty"`
	URL         string     `json:"url,omitempty"`
}

// Vulnerability sources.
const (
	VulnSourceCrowdStrike = "crowdstrike"
	VulnSourceOrdinode    = "ordinode"
)

// SourceRecord is one device as one source reports it, normalized to the
// shared shape (PatchOps' connector record). Ordinode MDM devices and agents
// are converted to SourceRecords (Source mdm / agent) by the posture engine;
// external connectors return them from Collect and the source service stores
// them (Store.ReplaceSourceRecords).
//
// Collected flags distinguish "not collected" from "collected, empty".
type SourceRecord struct {
	Source       SourceKind `json:"source"`
	SourceID     string     `json:"source_id"`
	Hostname     string     `json:"hostname"`
	SerialNumber string     `json:"serial_number"`
	Platform     string     `json:"platform"` // "macos" | "windows" | "ios" | "android" | "linux" | "other"
	Model        string     `json:"model,omitempty"`
	// ModelIdentifier is Apple's hardware model identifier ("Mac14,2",
	// "MacBookPro18,3") when the source reports one (Jamf, Ordinode MDM).
	ModelIdentifier string     `json:"model_identifier,omitempty"`
	Manufacturer    string     `json:"manufacturer,omitempty"`
	Architecture    string     `json:"architecture,omitempty"`
	OS              SourceOS   `json:"os"`
	OSApproximate   bool       `json:"os_approximate,omitempty"` // partial version (CrowdStrike); precise sources win
	User            SourceUser `json:"user"`
	LastCheckIn     *time.Time `json:"last_check_in,omitempty"`
	EnrolledAt      *time.Time `json:"enrolled_at,omitempty"`
	Managed         *bool      `json:"managed,omitempty"`
	Compliance      string     `json:"compliance,omitempty"` // Intune complianceState lower-cased; "" / "unknown" elsewhere
	Encrypted       *bool      `json:"encrypted,omitempty"`
	// EncryptionState is the source's own disk encryption state when it has
	// more than yes/no: encrypted | not_encrypted | encrypting | decrypting
	// (Jamf FileVault). Empty when the source only reports Encrypted.
	EncryptionState string         `json:"encryption_state,omitempty"`
	Security        SourceSecurity `json:"security"`
	Ownership       string         `json:"ownership,omitempty"`

	AppsCollected bool        `json:"apps_collected"`
	Apps          []SourceApp `json:"apps,omitempty"`

	KBsCollected  bool       `json:"kbs_collected"`
	ReportedKBs   []string   `json:"reported_kbs,omitempty"`
	ReportedKBsAt *time.Time `json:"reported_kbs_at,omitempty"`

	ExtensionAttributes []ExtensionAttribute `json:"extension_attributes,omitempty"`
	Sensor              *SensorInfo          `json:"sensor,omitempty"`

	// Ordinode Agent only.
	LastRebootAt    *time.Time           `json:"last_reboot_at,omitempty"`
	PendingUpdates  []AgentPendingUpdate `json:"pending_updates,omitempty"`
	UpdatesAt       *time.Time           `json:"updates_at,omitempty"`
	AgentCompliance *AgentCompliance     `json:"agent_compliance,omitempty"`

	VulnerabilitiesCollected bool            `json:"vulnerabilities_collected"`
	Vulnerabilities          []Vulnerability `json:"vulnerabilities,omitempty"`

	// Raw is the source's original record with secrets redacted (shown in
	// the device panel and Data sources). Never sent to agents; may be
	// dropped by the store when larger than 64 KiB.
	Raw json.RawMessage `json:"raw,omitempty"`

	// TrustSerial: an Ordinode Agent record that may be matched to other
	// sources by its serial number (agent enrolled with a serial-matching
	// token).
	TrustSerial bool `json:"trust_serial,omitempty"`
}

// ComplianceEAName is the extension attribute carrying an Ordinode
// compliance check result (from Jamf, or from the Ordinode Agent).
const ComplianceEAName = "Ordinode Compliance"

// ComplianceEAValue formats a compliance result like the Jamf extension
// attribute script does.
func ComplianceEAValue(c AgentCompliance) string {
	at := ""
	if c.CheckedAt != nil {
		at = c.CheckedAt.UTC().Format(time.RFC3339)
	}
	return "ordinode-compliance v1 baseline=" + c.Baseline + " macos=" + c.MacOS + " checked_at=" + at +
		" checked=" + strconv.Itoa(c.Checked) + " failed=" + strings.Join(c.Failed, ",")
}

// Source states (SourceStatus.State, SourceCapability.State).
const (
	SourceStateNotConfigured = "not_configured"
	SourceStatePending       = "pending"
	SourceStateSyncing       = "syncing"
	SourceStateOK            = "ok"
	SourceStateStale         = "stale" // last sync failed; serving the previous records
	SourceStateError         = "error"
	SourceStateDisabled      = "disabled"
	SourceStateNoPermission  = "no_permission"
	SourceStateNotRun        = "not_run"
)

// FieldStat is the fill rate of one field across a capability's raw records.
type FieldStat struct {
	Field   string  `json:"field"`
	Filled  int     `json:"filled"`
	Pct     float64 `json:"pct"`
	Example string  `json:"example,omitempty"`
}

// SourceCapability is one API capability of a connector (e.g. Intune
// "devices", "kb_reports", "groups"; CrowdStrike "hosts", "apps",
// "vulnerabilities"; feeds "apple", "microsoft", "kev") with its permission
// state, counts, field fill rates and up to 3 redacted sample records.
type SourceCapability struct {
	Name     string            `json:"name"`
	Label    string            `json:"label"`
	Scope    string            `json:"scope"` // permission / scope it needs
	State    string            `json:"state"`
	Count    int               `json:"count"`
	Error    string            `json:"error,omitempty"`
	SyncedAt *time.Time        `json:"synced_at,omitempty"`
	SyncMode string            `json:"sync_mode,omitempty"` // "incremental" | "full" | "unchanged (not downloaded)" ...
	Fields   []FieldStat       `json:"fields,omitempty"`
	Samples  []json.RawMessage `json:"samples,omitempty"`
}

// SourceStatus is the state of one source as Data sources shows it.
type SourceStatus struct {
	Source       SourceKind         `json:"source"`
	Label        string             `json:"label"`
	Configured   bool               `json:"configured"`
	State        string             `json:"state"`
	DeviceCount  int                `json:"device_count"`
	SyncedAt     *time.Time         `json:"synced_at,omitempty"`
	AttemptedAt  *time.Time         `json:"attempted_at,omitempty"`
	Error        string             `json:"error,omitempty"`
	Progress     string             `json:"progress,omitempty"`
	Capabilities []SourceCapability `json:"capabilities,omitempty"`
}

// SourceState is the persisted per-source sync state (Store.PutSourceState):
// the last status and the connector's opaque incremental-sync state (e.g.
// Intune per-device app cache keys, CrowdStrike "changed since" cursors).
// Never contains credentials or tokens.
type SourceState struct {
	Source         SourceKind   `json:"source"`
	Status         SourceStatus `json:"status"`
	ConnectorState []byte       `json:"connector_state,omitempty"`
	UpdatedAt      time.Time    `json:"updated_at"`
}

// SyncRequest is the input to SourceService.Sync.
type SyncRequest struct {
	Source SourceKind `json:"source,omitempty"` // "" = every configured external source
	Full   bool       `json:"full"`             // ignore incremental state
	// Wait blocks until the sync finished (API: POST /posture/sync).
	// Otherwise the sync runs in the background and Sync returns at once.
	Wait bool `json:"wait"`
}

// GroupCondition is a group reference found in a query
// (r/ ( e/ User r/ ( e/ Group f/ Name <Op> <Value> ) )).
type GroupCondition struct {
	Op    string `json:"op"` // "=" | "starts_with" | "contains"
	Value string `json:"value"`
}

// UserGroups maps a lower-cased user email/UPN to the names of the Entra ID
// groups the user belongs to (directly or nested).
type UserGroups map[string][]string

// ---------------------------------------------------------------------------
// Public vulnerability feeds

// FeedKind names a public feed.
type FeedKind string

const (
	FeedApple     FeedKind = "apple"     // SOFA macOS data feed
	FeedMicrosoft FeedKind = "microsoft" // MSRC CVRF security updates
	FeedKEV       FeedKind = "kev"       // CISA Known Exploited Vulnerabilities
	// Threat-intel feeds (IntelService; not in FeedKinds).
	FeedNVD  FeedKind = "nvd"  // NIST NVD: CVEs of common third-party apps
	FeedEPSS FeedKind = "epss" // FIRST EPSS exploit probability
)

// IntelFeedKinds lists the IntelService feeds.
var IntelFeedKinds = []FeedKind{FeedNVD, FeedEPSS}

// Vulnerability priorities (CVESummary.Priority, Recommendation.Priority).
const (
	PriorityFixNow    = "fix_now"    // risk >= 80 (actively exploited, or critical and likely)
	PriorityThisWeek  = "this_week"  // risk >= 60
	PriorityThisMonth = "this_month" // risk >= 35
	PriorityWatch     = "watch"
)

// EPSSScore is one FIRST EPSS score.
type EPSSScore struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// IntelProduct is one third-party app Ordinode checks against NVD.
type IntelProduct struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	CPEs []string `json:"cpes"` // "vendor:product"
	CVEs int      `json:"cves"`
}

// Recommendation is one ranked fix ("Update Google Chrome on 212 Macs").
type Recommendation struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // "app" | "os"
	Platform string `json:"platform"`
	Product  string `json:"product"`
	Title    string `json:"title"`
	Why      string `json:"why"`
	// Target is the version that fixes every listed CVE on every device
	// ("" when no source gives one: follow Remediation).
	Target      string   `json:"target,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Devices     int      `json:"devices"`
	CVEs        int      `json:"cves"`
	Exploited   int      `json:"exploited"` // KEV or actively used
	Critical    int      `json:"critical"`
	MaxEPSS     *float64 `json:"max_epss,omitempty"`
	Risk        int      `json:"risk"`  // highest CVE risk
	Score       float64  `json:"score"` // ranking: risk weighted by reach
	Priority    string   `json:"priority"`
	TopCVEs     []string `json:"top_cves"`
	Sources     []string `json:"sources"`
	Feeds       []string `json:"feeds,omitempty"` // public data of Ordinode's findings
	// Query lists the affected devices (Ordinode search).
	Query string `json:"query,omitempty"`
	// PlanApp is the update-plan Software clause (apps only).
	PlanApp string `json:"plan_app,omitempty"`
	// WorstDevices: the devices with the most CVEs of this fix (up to 8);
	// Outdated counts the devices 3+ major versions behind Target.
	WorstDevices []RecDevice `json:"worst_devices"`
	Outdated     int         `json:"outdated"`
}

// RecDevice is one device of a Recommendation.
type RecDevice struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	User     string `json:"user,omitempty"`
	Version  string `json:"version,omitempty"`
	CVEs     int    `json:"cves"`
	Outdated bool   `json:"outdated"`
}

// FeedKinds lists every feed.
var FeedKinds = []FeedKind{FeedApple, FeedMicrosoft, FeedKEV}

// FeedState is the persisted copy of one feed (Store.PutFeedState): the
// conditional-GET validators and the parsed, compact data (feed-specific
// JSON owned by internal/feeds), so a restart serves data at once and
// unchanged feeds are not downloaded again.
type FeedState struct {
	Kind         FeedKind         `json:"kind"`
	ETag         string           `json:"etag,omitempty"`
	LastModified string           `json:"last_modified,omitempty"`
	FetchedAt    *time.Time       `json:"fetched_at,omitempty"`
	Capability   SourceCapability `json:"capability"`
	Data         json.RawMessage  `json:"data,omitempty"`
	UpdatedAt    time.Time        `json:"updated_at"`
}

// OSBaselines are the vendor-published latest OS versions.
type OSBaselines struct {
	// MacLatestByMajor: macOS major -> latest ProductVersion (SOFA).
	MacLatestByMajor map[int]string `json:"mac_latest_by_major,omitempty"`
	// WinLatestUBRByBuild: Windows feature build -> newest fixed UBR (MSRC).
	WinLatestUBRByBuild map[int]int `json:"win_latest_ubr_by_build,omitempty"`
	// MacModelMajors: lower-cased Mac model identifier ("mac14,2") and
	// marketing name ("macbook air (m2, 2022)") -> the macOS majors that
	// support it (SOFA SupportedModels), newest first. nil = no model data.
	MacModelMajors map[string][]int `json:"mac_model_majors,omitempty"`
}

// KEVEntry is one CISA KEV catalog entry.
type KEVEntry struct {
	CVE        string `json:"cve"`
	Vendor     string `json:"vendor,omitempty"`
	Product    string `json:"product,omitempty"`
	DateAdded  string `json:"date_added,omitempty"`
	DueDate    string `json:"due_date,omitempty"`
	Ransomware bool   `json:"ransomware"`
}

// ---------------------------------------------------------------------------
// Posture (merged fleet view + checks)

// SourcePresence is what one source says about a merged device.
type SourcePresence struct {
	ID          string      `json:"id"`
	LastCheckIn *time.Time  `json:"last_check_in,omitempty"`
	Managed     *bool       `json:"managed,omitempty"`
	Compliance  string      `json:"compliance,omitempty"`
	OSVersion   string      `json:"os_version,omitempty"`
	Sensor      *SensorInfo `json:"sensor,omitempty"`
	// Encrypted / EncryptionState are what this source reports about disk
	// encryption (Jamf FileVault, Intune isEncrypted).
	Encrypted       *bool  `json:"encrypted,omitempty"`
	EncryptionState string `json:"encryption_state,omitempty"`
	// Unconfirmed (Ordinode Agent only): the agent joined this device by
	// an unconfirmed serial claim (FleetDevice.AgentJoin AgentJoinClaim).
	// It is listed as seen, but it is not agent coverage and its data is
	// not used.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// PostureIssue is one failed check on a device.
type PostureIssue struct {
	ID       string `json:"id"`  // e.g. not_encrypted, os_unsupported, stale, apps_outdated, cves, software_missing
	Key      string `json:"key"` // aggregation key (id, or id + ":" + title)
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

// AppBehind is an installed app below its target version.
type AppBehind struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	TargetVersion string `json:"target_version"`
	TargetSource  string `json:"target_source"` // "approved_baseline" | "fleet_newest"
	Severity      string `json:"severity"`
}

// AppMatch names the app (or OS) that satisfied a rule.
type AppMatch struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// RuleResult is a device's outcome for one SoftwareRule.
type RuleResult struct {
	RuleID       string    `json:"rule_id"`
	Name         string    `json:"name"`
	Kind         string    `json:"kind"` // "software" | "os"
	Mode         string    `json:"mode"` // "required" | "prohibited"
	Severity     string    `json:"severity"`
	DetectSource string    `json:"detect_source,omitempty"`
	Status       string    `json:"status"` // "installed" | "missing" | "unknown" (not_applicable results are dropped)
	Match        *AppMatch `json:"match,omitempty"`
}

// PatchState is a device's status for one Windows update (tracked KB, or a
// KB CrowdStrike Spotlight recommends).
type PatchState struct {
	KB            string   `json:"kb"`
	Title         string   `json:"title"`
	Severity      string   `json:"severity"`
	Status        string   `json:"status"`           // "installed" | "missing" | "unknown"
	Method        string   `json:"method,omitempty"` // "build" | "reported" | "spotlight"
	RequiredBuild string   `json:"required_build,omitempty"`
	CVEs          []string `json:"cves,omitempty"`
}

// VulnSummary counts a device's open CVEs.
type VulnSummary struct {
	Total     int      `json:"total"`
	Critical  int      `json:"critical"`
	High      int      `json:"high"`
	Medium    int      `json:"medium"`
	Low       int      `json:"low"`
	Exploited int      `json:"exploited"`
	MaxScore  *float64 `json:"max_score,omitempty"`
}

// FleetDevice is one physical device after correlating every source by
// serial number + platform (hostname as fallback), plus its evaluation.
//
// ID: the Ordinode Device.ID when an Ordinode Device (MDM and/or agent)
// exists for it, otherwise "ext:" + Key. DeviceID is the Ordinode Device.ID
// or "". Key is the correlation key: "sn:" + NormalizeSerial, else
// "host:" + short lower-case hostname, else "src:<kind>:<source_id>".
type FleetDevice struct {
	ID           string `json:"id"`
	DeviceID     string `json:"device_id,omitempty"`
	Key          string `json:"key"`
	Hostname     string `json:"hostname"`
	SerialNumber string `json:"serial_number"`
	Platform     string `json:"platform"`
	Model        string `json:"model"`
	// ModelIdentifier: Apple model identifier (Jamf, Ordinode MDM), "" if unknown.
	ModelIdentifier string   `json:"model_identifier,omitempty"`
	Manufacturer    string   `json:"manufacturer"`
	Architecture    string   `json:"architecture"`
	OS              SourceOS `json:"os"`
	// OSSource is the source whose OS version the device shows.
	OSSource    SourceKind     `json:"os_source,omitempty"`
	User        SourceUser     `json:"user"`
	UserGroups  []string       `json:"user_groups,omitempty"`
	LastCheckIn *time.Time     `json:"last_check_in,omitempty"`
	Ownership   string         `json:"ownership,omitempty"`
	Encrypted   *bool          `json:"encrypted,omitempty"`
	Compliance  string         `json:"compliance,omitempty"`
	Security    SourceSecurity `json:"security"`
	// Reported by the Ordinode Agent.
	LastRebootAt         *time.Time           `json:"last_reboot_at,omitempty"`
	PendingUpdates       []AgentPendingUpdate `json:"pending_updates,omitempty"`
	UpdatesAt            *time.Time           `json:"updates_at,omitempty"`
	AgentCompliance      *AgentCompliance     `json:"agent_compliance,omitempty"`
	JamfManaged          *bool                `json:"jamf_managed,omitempty"`
	MDMStatus            DeviceStatus         `json:"mdm_status,omitempty"` // Ordinode Device.Status
	CrowdStrike          *SensorInfo          `json:"crowdstrike,omitempty"`
	CrowdStrikeReporting bool                 `json:"crowdstrike_reporting"`
	// CrowdStrikeConnected: the CrowdStrike source is configured and has
	// synced (fleet-wide state, copied onto every device by posture.Compute)
	// so a device without a Falcon record is really missing the sensor.
	CrowdStrikeConnected bool                           `json:"crowdstrike_connected"`
	ExtensionAttributes  []ExtensionAttribute           `json:"extension_attributes,omitempty"`
	Sources              map[SourceKind]SourcePresence  `json:"sources"`
	Apps                 []SourceApp                    `json:"apps,omitempty"`
	AppsSource           SourceKind                     `json:"apps_source,omitempty"` // "" = no app inventory
	Vulnerabilities      []Vulnerability                `json:"vulnerabilities,omitempty"`
	ReportedKBs          []string                       `json:"reported_kbs,omitempty"`
	ReportedKBsAt        *time.Time                     `json:"reported_kbs_at,omitempty"`
	Raw                  map[SourceKind]json.RawMessage `json:"raw,omitempty"` // redacted; only in GET /posture/devices/{id}
	// AgentJoin: how the Ordinode Agent of an agent-only device joined
	// this device's Jamf / Intune / CrowdStrike record by serial number
	// (posture.Merge): AgentJoinTrusted (serial-matching token: the agent
	// fills gaps) or AgentJoinClaim (unbound token, hostname match only:
	// counted once, but the agent's data is not used and agent actions
	// such as popups skip the device). "" = not joined that way.
	AgentJoin string `json:"agent_join,omitempty"`
	// Conflicts lists fields where the Ordinode Agent reports something
	// else than the device's other sources. On an MDM-managed device the
	// agent never overrides MDM's OS and app data; its value is shown here.
	// Also an "os_version" rollback: the most recent report of any source
	// is lower than the OS version used.
	Conflicts []SourceConflict `json:"conflicts,omitempty"`

	// Evaluation.
	OSStatus string `json:"os_status"` // current | update_available | older_release | below_minimum | unsupported | unknown
	// MacOSUpdate: which macOS release fixes this Mac (Macs only).
	MacOSUpdate    *MacOSUpdate   `json:"macos_update,omitempty"`
	CheckInAgeDays *float64       `json:"check_in_age_days,omitempty"`
	Issues         []PostureIssue `json:"issues"`
	AppsBehind     []AppBehind    `json:"apps_behind,omitempty"`
	Rules          []RuleResult   `json:"software,omitempty"`
	Patches        []PatchState   `json:"patches,omitempty"`
	VulnSummary    *VulnSummary   `json:"vuln_summary,omitempty"`
	RiskScore      int            `json:"risk_score"`
	RiskLevel      string         `json:"risk_level"` // critical | high | medium | low | healthy
}

// macOS update states (MacOSUpdate.Status).
const (
	MacUpToDate       = "up_to_date"      // on the latest security release of a supported major
	MacSecurityUpdate = "security_update" // a newer release of the same (supported) major exists
	MacMajorUpgrade   = "major_upgrade"   // the major no longer gets security fixes; the hardware can (or may) run a newer one
	MacUnsupported    = "unsupported"     // the hardware cannot run any macOS that still gets security fixes
	MacUpdateUnknown  = "unknown"         // no OS version or no release data
)

// MacOSUpdate says which macOS release fixes a Mac's OS vulnerabilities
// (posture, issue #27; read-only: nothing is installed). It reuses the
// posture OS baselines (SOFA latest per major, else the newest version in
// the fleet) and the device's OS CVEs (Apple feed, CrowdStrike).
type MacOSUpdate struct {
	Status        string     `json:"status"`
	Current       string     `json:"current"`
	CurrentSource SourceKind `json:"current_source,omitempty"`
	Major         int        `json:"major,omitempty"`
	// MajorSupported: the major still gets security fixes from Apple (the
	// newest three majors); nil when the newest major is not known.
	MajorSupported *bool `json:"major_supported,omitempty"`
	// SecurityTarget: latest release of the same major, when newer.
	SecurityTarget string `json:"security_target,omitempty"`
	// MajorTarget: latest release of the newest major this Mac can run
	// (newest major when the hardware is unknown), when it is a newer major.
	// Never the Target of a Mac whose hardware is unknown (CheckHardware).
	MajorTarget string `json:"major_target,omitempty"`
	// Target: the release to move to (SecurityTarget, or MajorTarget when
	// the major is no longer supported and the hardware is known to run
	// it). "" when up to date or unknown.
	Target string `json:"target,omitempty"`
	// TargetFrom: "apple" (SOFA feed) or "fleet" (newest version seen on
	// other Macs, when the feed is not loaded).
	TargetFrom string `json:"target_from,omitempty"`
	// CVEsClosed / ExploitedClosed: open OS CVEs on this Mac that moving to
	// Target closes, and how many are actively exploited (CISA KEV or
	// Apple's "may have been actively exploited").
	CVEsClosed      int `json:"cves_closed"`
	ExploitedClosed int `json:"exploited_closed"`
	// Hardware: supported (can run a macOS that still gets security
	// fixes), unsupported, or unknown (model not in the SOFA model list).
	// An identifier older than every listed model of its family
	// ("MacBookPro11,1") is unsupported with HardwareMaxMajor one below the
	// oldest major the list covers.
	Hardware         string `json:"hardware"`
	HardwareMaxMajor int    `json:"hardware_max_major,omitempty"`
	// HardwareModel: the model identifier or marketing name the hardware
	// support was found by ("MacBookPro14,1").
	HardwareModel string `json:"hardware_model,omitempty"`
	// CheckHardware: the Mac is on a major Apple no longer fixes and its
	// model is unknown, so Target stays on its own major (a newer major
	// may not install); MajorTarget is the newest macOS if it does.
	CheckHardware bool `json:"check_hardware,omitempty"`
}

// SourceConflict is one field whose value differs between sources of a
// FleetDevice. Values maps each disagreeing source to its value; Used is
// the source whose value the device shows.
//
// Field "serial_claim" (with Reason) marks an Ordinode Agent of an
// agent-only device that reports the serial number of a Jamf / Intune /
// CrowdStrike record but was NOT merged into it (posture.Merge; listed on
// both devices), or was merged only by an unconfirmed claim (Reason
// "unconfirmed", AgentJoinClaim). Values holds each side's serial number
// and Used is the external source.
type SourceConflict struct {
	Field  string                `json:"field"` // "os_version" | "encrypted" | "apps" | "hostname" | "serial_number" | "serial_claim"
	Used   SourceKind            `json:"used"`
	Values map[SourceKind]string `json:"values"`
	// Note: "rollback" when the device's most recent OS report is lower
	// than the version used (reimage, restore or stale source).
	Note string `json:"note,omitempty"`
	// Reason (serial_claim only): "ambiguous" (two or more agents report
	// the serial), "uncorroborated" (no hostname agreement, or only the
	// model without a serial-matching token, or another platform) or
	// "unconfirmed" (joined by hostname without a serial-matching token:
	// the agent's data is not used).
	Reason string `json:"reason,omitempty"`
}

// FleetDevice.AgentJoin values.
const (
	AgentJoinTrusted = "trusted"
	AgentJoinClaim   = "claim"
)

// AgentActionable reports whether the device has the Ordinode Agent: it
// has an agent record, and the agent did not join by an unconfirmed claim
// (AgentJoinClaim). It is the one test for agent coverage ("With agent",
// "No Ordinode Agent", the HasAgent query field, OS updates "managed by")
// and for agent actions (popups, notifications). A claim-joined agent is
// still listed among the sources, marked SourcePresence.Unconfirmed.
func (d *FleetDevice) AgentActionable() bool {
	_, ok := d.Sources[SourceAgent]
	return ok && d.AgentJoin != AgentJoinClaim
}

// FleetDeviceSummary is the list form of FleetDevice (PatchOps
// deviceListItem): no apps, raw, CVE list, extension attributes or patches.
type FleetDeviceSummary struct {
	ID              string                        `json:"id"`
	Key             string                        `json:"key,omitempty"` // stable merge key (static groups)
	DeviceID        string                        `json:"device_id,omitempty"`
	Hostname        string                        `json:"hostname"`
	SerialNumber    string                        `json:"serial_number"`
	Platform        string                        `json:"platform"`
	Model           string                        `json:"model"`
	OS              SourceOS                      `json:"os"`
	User            SourceUser                    `json:"user"`
	LastCheckIn     *time.Time                    `json:"last_check_in,omitempty"`
	Encrypted       *bool                         `json:"encrypted,omitempty"`
	Compliance      string                        `json:"compliance,omitempty"`
	MDMStatus       DeviceStatus                  `json:"mdm_status,omitempty"`
	Sources         map[SourceKind]SourcePresence `json:"sources"`
	OSStatus        string                        `json:"os_status"`
	Issues          []PostureIssue                `json:"issues"` // Detail omitted
	RiskScore       int                           `json:"risk_score"`
	RiskLevel       string                        `json:"risk_level"`
	AppCount        int                           `json:"app_count"`
	AppsBehindCount int                           `json:"apps_behind_count"`
	AppsBehindNames []string                      `json:"apps_behind_names,omitempty"`
	PatchesMissing  int                           `json:"patches_missing"`
	VulnSummary     *VulnSummary                  `json:"vuln_summary,omitempty"`
}

// PostureSummary is the executive summary. Percentages are nil when the
// denominator is 0; Score is nil for an empty fleet.
type PostureSummary struct {
	Score          *int           `json:"score"`
	Devices        int            `json:"devices"`
	MacOS          int            `json:"macos"`
	Windows        int            `json:"windows"`
	HealthyPct     *float64       `json:"healthy_pct"`
	EncryptedPct   *float64       `json:"encrypted_pct"`
	CompliantPct   *float64       `json:"compliant_pct"`
	OSCurrentPct   *float64       `json:"os_current_pct"`
	CheckedIn7dPct *float64       `json:"checked_in_7d_pct"`
	AppsCurrentPct *float64       `json:"apps_current_pct"`
	ByRisk         map[string]int `json:"by_risk"` // critical, high, medium, low, healthy
}

// PostureCoverage counts devices per source.
type PostureCoverage struct {
	InMDM                int `json:"in_mdm"` // Ordinode MDM (pending/enrolled/unenrolling)
	WithAgent            int `json:"with_agent"`
	InJamf               int `json:"in_jamf"`
	InIntune             int `json:"in_intune"`
	InCrowdStrike        int `json:"in_crowdstrike"`
	CrowdStrikeReporting int `json:"crowdstrike_reporting"`
	JamfAndIntune        int `json:"jamf_and_intune"`
	MacsMissingJamf      int `json:"macs_missing_jamf"`
	PCsMissingIntune     int `json:"pcs_missing_intune"`
	WithoutAgent         int `json:"without_agent"`
	AppInventory         int `json:"app_inventory"`
}

// RiskType aggregates one issue key across the fleet.
type RiskType struct {
	ID        string         `json:"id"`
	Title     string         `json:"title"`
	Severity  string         `json:"severity"`
	Count     int            `json:"count"`
	Platforms map[string]int `json:"platforms"`
}

// OSVersionCount is one row of the OS distribution.
type OSVersionCount struct {
	Version string `json:"version"`
	Name    string `json:"name"`
	Count   int    `json:"count"`
	Status  string `json:"status"`
}

// VersionCount counts installs of one app version.
type VersionCount struct {
	Version string `json:"version"`
	Count   int    `json:"count"`
}

// AppSummary is one application across the fleet (outdated-apps table).
type AppSummary struct {
	Name          string         `json:"name"`
	Platform      string         `json:"platform"`
	Installs      int            `json:"installs"`
	Behind        int            `json:"behind"`
	CurrentPct    *float64       `json:"current_pct"`
	TargetVersion string         `json:"target_version"`
	TargetSource  string         `json:"target_source"`
	Watchlisted   bool           `json:"watchlisted"`
	Severity      string         `json:"severity"` // highest severity among devices behind, or "none"
	Versions      []VersionCount `json:"versions"`
}

// PostureBaselines is the OS baseline summary shown on Posture.
type PostureBaselines struct {
	MacOSLatest         string `json:"macos_latest,omitempty"`
	MacOSMinimum        string `json:"macos_minimum,omitempty"`
	WindowsLatest       string `json:"windows_latest,omitempty"`
	WindowsMinimumBuild int    `json:"windows_minimum_build"`
	Published           bool   `json:"published"` // vendor feeds were used
}

// RuleTally counts rule outcomes per platform.
type RuleTally map[string]map[string]int // platform -> status -> count

// SoftwareRuleView is a rule with its fleet tally and plain-English texts.
type SoftwareRuleView struct {
	SoftwareRule
	Tally      RuleTally         `json:"tally"`
	ScopeText  string            `json:"scope_text,omitempty"`
	DetectText map[string]string `json:"detect_text,omitempty"` // platform -> text
}

// PatchTally is a tracked patch with fleet counts.
type PatchTally struct {
	TrackedPatch
	Tally map[string]int `json:"tally"` // installed, missing, unknown, reported
}

// CVESummary is one CVE across the fleet.
type CVESummary struct {
	CVE      string   `json:"cve"`
	Severity string   `json:"severity"`
	Score    *float64 `json:"score,omitempty"`
	ExPRT    string   `json:"exprt,omitempty"`
	Exploit  string   `json:"exploit,omitempty"`
	KEV      bool     `json:"kev"`
	EPSS     *float64 `json:"epss,omitempty"`
	// Risk (0..100) combines exploitation (KEV, EPSS) and severity;
	// Priority is its band (PriorityFixNow ... PriorityWatch).
	Risk        int      `json:"risk"`
	Priority    string   `json:"priority"`
	Products    []string `json:"products,omitempty"`
	Sources     []string `json:"sources,omitempty"`
	Feeds       []string `json:"feeds,omitempty"` // public data of Ordinode's findings ("nvd", "apple", "microsoft")
	Devices     int      `json:"devices"`
	FixedIn     string   `json:"fixed_in,omitempty"`
	Remediation []string `json:"remediation,omitempty"`
	KBs         []string `json:"kbs,omitempty"`
}

// VulnAggregate summarizes CVEs across the fleet.
type VulnAggregate struct {
	DevicesReporting int          `json:"devices_reporting"`
	Unique           int          `json:"unique"`
	Total            int          `json:"total"`
	List             []CVESummary `json:"list"`
}

// PostureSnapshot is one full posture computation (cached by the posture
// service until inputs change or 5 minutes pass).
type PostureSnapshot struct {
	GeneratedAt        time.Time                   `json:"generated_at"`
	Summary            PostureSummary              `json:"summary"`
	Coverage           PostureCoverage             `json:"coverage"`
	Baselines          PostureBaselines            `json:"baselines"`
	TopRisks           []RiskType                  `json:"top_risks"`
	Rules              []SoftwareRuleView          `json:"software"`
	Patches            []PatchTally                `json:"patches"`
	KBReportingDevices int                         `json:"kb_reporting_devices"`
	Vulnerabilities    VulnAggregate               `json:"vulnerabilities"`
	Recommendations    []Recommendation            `json:"recommendations"`
	OS                 map[string][]OSVersionCount `json:"os"`
	Apps               []AppSummary                `json:"apps"`
	Devices            []FleetDevice               `json:"devices"`
}

// PostureHistoryPoint is one day of the posture trend (kept 180 days).
type PostureHistoryPoint struct {
	Date     string `json:"date"`
	Score    int    `json:"score"`
	Devices  int    `json:"devices"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
}

// PostureOverview is GET /api/v1/posture.
type PostureOverview struct {
	GeneratedAt   time.Time                   `json:"generated_at"`
	Syncing       bool                        `json:"syncing"`
	FeedsProgress string                      `json:"feeds_progress,omitempty"`
	Settings      PostureSettings             `json:"settings"`
	Sources       []SourceStatus              `json:"sources"`
	Summary       PostureSummary              `json:"summary"`
	Coverage      PostureCoverage             `json:"coverage"`
	Baselines     PostureBaselines            `json:"baselines"`
	TopRisks      []RiskType                  `json:"top_risks"`
	OS            map[string][]OSVersionCount `json:"os"`
	Apps          []AppSummary                `json:"apps"` // first 200
	Trend         []PostureHistoryPoint       `json:"trend"`
	Devices       []FleetDeviceSummary        `json:"devices"`
}

// PostureSummaryView is GET /api/v1/posture/summary: everything the Home
// dashboard and the Posture page render except the device list (which is
// paged by GET /api/v1/posture/devices). It is a few kilobytes where
// PostureOverview carries every device. The snapshot-derived part is cached
// with the posture snapshot; Syncing, FeedsProgress and Sources are live.
type PostureSummaryView struct {
	GeneratedAt   time.Time                   `json:"generated_at"`
	Syncing       bool                        `json:"syncing"`
	FeedsProgress string                      `json:"feeds_progress,omitempty"`
	Settings      PostureSettings             `json:"settings"`
	Sources       []SourceStatus              `json:"sources"`
	Summary       PostureSummary              `json:"summary"`
	Coverage      PostureCoverage             `json:"coverage"`
	Baselines     PostureBaselines            `json:"baselines"`
	TopRisks      []RiskType                  `json:"top_risks"` // first 8 (Posture shows 8, Home 5)
	OS            map[string][]OSVersionCount `json:"os"`
	// OSStatus counts devices per platform and os_status
	// (platform -> current | update_available | ... -> devices).
	OSStatus      map[string]map[string]int `json:"os_status"`
	Unencrypted   int                       `json:"unencrypted"`    // encrypted == false
	NonCompliant  int                       `json:"noncompliant"`   // compliance noncompliant, conflict or error
	OSUnsupported int                       `json:"os_unsupported"` // os_status unsupported
	// BehindInstalls sums AppSummary.Behind over every app.
	BehindInstalls int `json:"behind_installs"`
	// AppsBehind: the apps with installs behind target among the first 200
	// ranked apps (PostureOverview.Apps), without the version breakdown.
	AppsBehind []AppBehindRow `json:"apps_behind"`
	// AppNames: sorted distinct names of those 200 apps (app-path export).
	AppNames []string              `json:"app_names"`
	Trend    []PostureHistoryPoint `json:"trend"`
}

// AppBehindRow is one row of the Posture page's outdated-applications table
// (AppSummary without Versions and CurrentPct).
type AppBehindRow struct {
	Name          string `json:"name"`
	Platform      string `json:"platform"`
	Installs      int    `json:"installs"`
	Behind        int    `json:"behind"`
	TargetVersion string `json:"target_version"`
	TargetSource  string `json:"target_source"`
	Watchlisted   bool   `json:"watchlisted"`
	Severity      string `json:"severity"`
}

// FleetDeviceFilter selects merged devices for GET /api/v1/posture/devices
// (the Posture page's device table). Empty fields match everything.
type FleetDeviceFilter struct {
	// Search: case-insensitive substring of hostname, serial number, user
	// name or email, model, OS version, outdated app names or issue titles.
	Search   string
	Platform string // macos | windows
	Risk     string // critical | high | medium | low | healthy
	// Source: mdm | agent | intune | jamf | crowdstrike (the device is seen
	// by that source) or no-agent (no Ordinode Agent).
	Source string
	Issue  string // PostureIssue.Key or ID
	// App / AppPlatform: devices with this app (exact name) behind target,
	// on AppPlatform when set.
	App         string
	AppPlatform string
	Page        Page
}

// FleetDevicePage is one page of FleetDeviceSummary in snapshot order
// (risk score descending, then hostname): the list envelope plus counts.
type FleetDevicePage struct {
	Items      []FleetDeviceSummary `json:"items"`
	NextOffset *int                 `json:"next_offset"`
	Count      int                  `json:"count"` // devices matching the filter
	Total      int                  `json:"total"` // devices in the fleet
	// IssueTitle is the top-risk title of the Issue filter (when known).
	IssueTitle  string    `json:"issue_title,omitempty"`
	GeneratedAt time.Time `json:"generated_at"`
}

// PostureSettings are the tunables (PatchOps POSTURE_* env vars; in Ordinode
// config keys posture_* / MDM_POSTURE_*).
type PostureSettings struct {
	StaleDays          int    `json:"stale_days"`          // default 14
	SyncMinutes        int    `json:"sync_minutes"`        // default 30, min 5
	MinMacOS           string `json:"min_macos,omitempty"` // flag Macs below (high)
	LatestMacOS        string `json:"latest_macos,omitempty"`
	MinWindowsBuild    int    `json:"min_windows_build"` // default 22000
	LatestWindowsBuild int    `json:"latest_windows_build,omitempty"`
}

// VulnerabilityReport is GET /api/v1/posture/vulnerabilities.
type VulnerabilityReport struct {
	GeneratedAt  time.Time        `json:"generated_at"`
	Source       SourceCapability `json:"source"` // CrowdStrike Spotlight capability
	Feeds        []FeedStatus     `json:"feeds"`
	FeedsLoading bool             `json:"feeds_loading"`
	Summary      VulnAggregate    `json:"summary"` // List = every CVE
	// Intel: NVD / EPSS feed states; Recommendations: ranked fixes.
	Intel           []FeedStatus     `json:"intel"`
	IntelLoading    bool             `json:"intel_loading"`
	IntelProgress   string           `json:"intel_progress,omitempty"`
	Recommendations []Recommendation `json:"recommendations"`
	// Comparison: Ordinode's scanner against CrowdStrike on the devices
	// both cover (nil without CrowdStrike vulnerability data).
	Comparison *ScannerComparison `json:"comparison,omitempty"`
}

// ScannerComparison counts device+CVE findings of Ordinode's scanner and
// of CrowdStrike Spotlight on the devices that have both (an app
// inventory and a CrowdStrike sensor), to judge false positives and
// negatives.
type ScannerComparison struct {
	Devices      int `json:"devices"`
	Both         int `json:"both"`
	OrdinodeOnly int `json:"ordinode_only"`
	// CrowdStrikeOnly counts CrowdStrike findings for products Ordinode
	// scans (OS, curated apps) that Ordinode did not find; NotCovered
	// those for products it does not scan.
	CrowdStrikeOnly int                     `json:"crowdstrike_only"`
	NotCovered      int                     `json:"not_covered"`
	Products        []ScannerProductCompare `json:"products"` // most disagreement first (max 15)
}

// ScannerProductCompare is ScannerComparison for one product ("Google
// Chrome", "macOS 15", "Windows build 26100").
type ScannerProductCompare struct {
	Product         string `json:"product"`
	Both            int    `json:"both"`
	OrdinodeOnly    int    `json:"ordinode_only"`
	CrowdStrikeOnly int    `json:"crowdstrike_only"`
}

// FeedStatus is the state of one public feed.
type FeedStatus struct {
	Kind FeedKind `json:"kind"`
	SourceCapability
}

// ---------------------------------------------------------------------------
// Device rules, tracked patches, dashboards, queries

// Rule kinds and modes.
const (
	RuleKindSoftware   = "software"
	RuleKindOS         = "os"
	RuleModeRequired   = "required"
	RuleModeProhibited = "prohibited"
)

// SoftwareRule is a required/prohibited software rule or an OS requirement
// (PatchOps fleet-config sanitizeSoftwareRule). Detect holds per-platform
// query conditions: for kind software an App clause
// ("e/ Software f/ Name contains \"Okta Verify\""), for kind os a Device
// query ("e/ Device f/ OSBuild >= 26100"). Scope is an optional Device query.
//
// MacOS / Windows are PatchOps' legacy name patterns ("Okta Verify",
// "com.okta.mobile"). They are accepted on input (API bodies and stored
// settings) and converted by posture.SanitizeSoftwareRule into a Detect
// condition for a platform that has none; a sanitized rule never carries
// them (Detect is authoritative, so clearing a platform's condition in the
// console cannot be undone by stale patterns).
type SoftwareRule struct {
	ID           string            `json:"id"` // "rule_..." (generated when absent)
	Kind         string            `json:"kind"`
	Name         string            `json:"name"` // unique case-insensitively
	Mode         string            `json:"mode"`
	Severity     string            `json:"severity"`
	Scope        string            `json:"scope,omitempty"`
	Detect       map[string]string `json:"detect"` // "macos" / "windows" -> condition
	DetectSource RuleDetectSource  `json:"detect_source,omitempty"`
	Platforms    map[string]bool   `json:"platforms"`
	MacOS        RulePatterns      `json:"macos,omitempty"`   // legacy input only
	Windows      RulePatterns      `json:"windows,omitempty"` // legacy input only
}

// RuleDetectSource says whether a reporting CrowdStrike Falcon sensor
// counts as "installed" for a software rule. It is a tri-state:
//
//   - DetectSourceUnset ("", JSON absent): inferred: required rules whose
//     name mentions CrowdStrike/Falcon use the sensor, others do not;
//   - DetectSourceCrowdStrike ("crowdstrike"): use the sensor;
//   - DetectSourceOff ("off"): never use the sensor, even for a
//     Falcon-named rule.
//
// When decoding JSON, null (PatchOps' explicit opt-out), "off", "none"
// (the value stored before the tri-state existed) and any other unknown
// string mean DetectSourceOff.
type RuleDetectSource string

// RuleDetectSource values.
const (
	DetectSourceUnset       RuleDetectSource = ""
	DetectSourceCrowdStrike RuleDetectSource = "crowdstrike"
	DetectSourceOff         RuleDetectSource = "off"
)

// UnmarshalJSON implements the tri-state decoding described on
// RuleDetectSource.
func (d *RuleDetectSource) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*d = DetectSourceOff
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("detect_source: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		*d = DetectSourceUnset
	case string(DetectSourceCrowdStrike):
		*d = DetectSourceCrowdStrike
	default:
		*d = DetectSourceOff
	}
	return nil
}

// RulePatterns is a legacy PatchOps name-pattern list: a JSON array of
// strings, or one comma-separated string.
type RulePatterns []string

// UnmarshalJSON accepts an array of strings, a comma-separated string or
// null.
func (p *RulePatterns) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*p = nil
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		*p = list
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("name patterns: want a list of strings or a comma-separated string")
	}
	*p = strings.Split(s, ",")
	return nil
}

// TrackedPatch is a Windows update tracked by build number inference
// (Builds: "26100.7171" = on feature build 26100 the KB is present from UBR
// 7171) and/or exact KB reports.
type TrackedPatch struct {
	KB       string   `json:"kb"`
	Title    string   `json:"title,omitempty"`
	Builds   []string `json:"builds"`
	Severity string   `json:"severity"`
	Released string   `json:"released,omitempty"` // YYYY-MM-DD
}

// Widget types and tones.
var (
	WidgetTypes = []string{"donut", "bars", "meters", "breakdown", "trend", "number", "table"}
	WidgetTones = []string{"good", "bad", "warn", "neutral"}
	// WidgetSizes: "small" (a third of the row), "medium" (half), "wide"
	// (the full row) and "normal", the size of widgets saved before sizes
	// could be chosen (laid out as before: auto-fill columns, tables and
	// trends the full row; the layout editor starts them as medium / wide).
	WidgetSizes = []string{"normal", "small", "medium", "wide"}
)

// WidgetSeries is one query of a widget.
type WidgetSeries struct {
	Label string `json:"label"`
	Query string `json:"query"`
	Tone  string `json:"tone"`
}

// Widget is one dashboard tile.
type Widget struct {
	ID      string         `json:"id"` // "w_..."
	Title   string         `json:"title"`
	Type    string         `json:"type"`
	GroupBy string         `json:"group_by,omitempty"` // breakdown only; a Device field
	Size    string         `json:"size,omitempty"`     // WidgetSizes; "normal" = legacy layout
	Series  []WidgetSeries `json:"series"`
}

// Dashboard is a saved reporting view.
type Dashboard struct {
	ID      string   `json:"id"` // "dash_..."
	Name    string   `json:"name"`
	Widgets []Widget `json:"widgets"`
}

// DashboardRef lists a dashboard.
type DashboardRef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	WidgetCount int    `json:"widget_count"`
}

// TrendPoint is one day of a query count.
type TrendPoint struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

// GroupCount is one bucket of a breakdown.
type GroupCount struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// SeriesData is an evaluated widget series.
type SeriesData struct {
	WidgetSeries
	Count       int                  `json:"count"`
	Description string               `json:"description,omitempty"`
	Trend       []TrendPoint         `json:"trend,omitempty"`
	Change      *int                 `json:"change,omitempty"`
	ChangeSince string               `json:"change_since,omitempty"`
	Devices     []FleetDeviceSummary `json:"devices,omitempty"` // table widgets (first series, 50 rows)
	Groups      []GroupCount         `json:"groups,omitempty"`  // breakdown widgets (first series)
}

// WidgetData is an evaluated widget.
type WidgetData struct {
	Widget
	Series  []SeriesData `json:"series"`
	Warning string       `json:"warning,omitempty"`
	Error   string       `json:"error,omitempty"`
}

// DashboardData is GET /api/v1/posture/dashboards/{id}.
type DashboardData struct {
	GeneratedAt time.Time    `json:"generated_at"`
	Dashboard   DashboardRef `json:"dashboard"`
	Widgets     []WidgetData `json:"widgets"`
}

// QueryRequest runs a fleet query (Cyclops-style e/ f/ r/ syntax).
type QueryRequest struct {
	Query   string `json:"query"`
	GroupBy string `json:"group_by,omitempty"`
	Limit   int    `json:"limit,omitempty"` // default 100, max 1000
}

// QueryResult is the answer to a QueryRequest.
type QueryResult struct {
	Count       int                  `json:"count"`
	Total       int                  `json:"total"`
	Devices     []FleetDeviceSummary `json:"devices"`
	Description string               `json:"description,omitempty"`
	Warning     string               `json:"warning,omitempty"`
	Groups      []GroupCount         `json:"groups,omitempty"`
}

// QueryParse is the builder's text -> tree conversion. Errors are data
// (OK false, Error, Position) so the editor can show them inline.
type QueryParse struct {
	OK          bool            `json:"ok"`
	Clauses     json.RawMessage `json:"clauses,omitempty"` // internal/posture/query AST as JSON
	Description string          `json:"description,omitempty"`
	Error       string          `json:"error,omitempty"`
	Position    *int            `json:"position,omitempty"`
	// Expanded is the search in the e/ f/ r/ language it runs as
	// (Ordinode search is translated; e/ queries are returned as is).
	Expanded string `json:"expanded,omitempty"`
}

// SearchField documents one field of Ordinode search (autocomplete).
type SearchField struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Desc     string   `json:"desc"`
	Examples []string `json:"examples,omitempty"`
}

// QueryField documents one field of a query entity.
type QueryField struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"` // string | number | version | date | bool | list
	Description string   `json:"description"`
	Operators   []string `json:"operators"`
	Suggestions []string `json:"suggestions,omitempty"`
}

// QueryEntity documents one query entity.
type QueryEntity struct {
	Description string       `json:"description"`
	Fields      []QueryField `json:"fields"`
	Relations   []string     `json:"relations,omitempty"`
}

// SuggestedWidget is a ready-made widget offered by "Add widget".
type SuggestedWidget struct {
	Rule   string `json:"rule,omitempty"`
	Widget Widget `json:"widget"`
}

// AppNameCount feeds the builder's app-name picker.
type AppNameCount struct {
	Name    string `json:"name"`
	Devices int    `json:"devices"`
}

// KBReporting describes exact installed-KB reporting coverage.
type KBReporting struct {
	Configured bool   `json:"configured"`
	Devices    int    `json:"devices"`
	Error      string `json:"error,omitempty"`
}

// FleetConfigSummary is GET /api/v1/posture/config (Device rules + Explore).
type FleetConfigSummary struct {
	SoftwareRules    []SoftwareRuleView        `json:"software_rules"`
	AppNames         map[string][]AppNameCount `json:"app_names"` // platform -> top 1500
	TrackedPatches   []PatchTally              `json:"tracked_patches"`
	KBReporting      KBReporting               `json:"kb_reporting"`
	Dashboards       []DashboardRef            `json:"dashboards"`
	Reference        map[string]QueryEntity    `json:"reference"`
	SearchFields     []SearchField             `json:"search_fields"`
	SuggestedWidgets []SuggestedWidget         `json:"suggested_widgets"`
}

// RulePreview is a dry run of an unsaved rule.
type RulePreview struct {
	Rule     SoftwareRule                    `json:"rule"`
	Tally    RuleTally                       `json:"tally"`
	Examples map[string][]RulePreviewExample `json:"examples"` // status -> up to 5
}

// RulePreviewExample is one device in a RulePreview.
type RulePreviewExample struct {
	ID       string    `json:"id"`
	Hostname string    `json:"hostname"`
	Platform string    `json:"platform"`
	Match    *AppMatch `json:"match,omitempty"`
}

// ---------------------------------------------------------------------------
// Patch catalog, findings, remediation drafts

// CatalogEntry is an administrator-approved baseline version of one app.
// Identity = SoftwareIdentity(platform, name, identifier, identifier) and is
// unique; saving an entry with an existing identity updates it.
type CatalogEntry struct {
	ID              string    `json:"id"`
	Identity        string    `json:"identity"`
	Platform        Platform  `json:"platform"`
	Name            string    `json:"name"`       // <= 120 chars
	Identifier      string    `json:"identifier"` // bundle id / product code, <= 180 chars
	ApprovedVersion string    `json:"approved_version"`
	Severity        string    `json:"severity"` // default medium
	Source          string    `json:"source"`   // "administrator_baseline"
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// CatalogInput is the body of POST /api/v1/catalog.
type CatalogInput struct {
	Platform        Platform `json:"platform"`
	Name            string   `json:"name"`
	Identifier      string   `json:"identifier"`
	ApprovedVersion string   `json:"approved_version"`
	Severity        string   `json:"severity,omitempty"`
}

// Finding statuses.
const (
	FindingOutdated  = "outdated"
	FindingCompliant = "compliant"
	FindingUnmanaged = "unmanaged"
	// FindingStatusAll is the FindingFilter.Status value that selects
	// every status (it is never a Finding.Status).
	FindingStatusAll = "all"
)

// Finding is one installed app on one device compared with the catalog
// (PatchOps assessDevice).
type Finding struct {
	DeviceID         string `json:"device_id"` // FleetDevice.ID
	Hostname         string `json:"hostname"`
	Platform         string `json:"platform"`
	SoftwareName     string `json:"software_name"`
	Identity         string `json:"identity"`
	InstalledVersion string `json:"installed_version"`
	CatalogID        string `json:"catalog_id,omitempty"`
	ApprovedVersion  string `json:"approved_version,omitempty"`
	Severity         string `json:"severity,omitempty"`
	Status           string `json:"status"`
}

// FindingFilter selects findings. Status "" = outdated only (the Findings
// screen); "all" = every status.
type FindingFilter struct {
	Platform  string `json:"platform,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Status    string `json:"status,omitempty"`
	DeviceID  string `json:"device_id,omitempty"`
	CatalogID string `json:"catalog_id,omitempty"`
	Page      Page   `json:"page"`
}

// DevicePatchSummary is a device's patch_summary.
type DevicePatchSummary struct {
	Installed       int    `json:"installed"`
	Managed         int    `json:"managed"`
	Outdated        int    `json:"outdated"`
	Compliant       int    `json:"compliant"`
	HighestSeverity string `json:"highest_severity"` // critical | high | medium | none
}

// DevicePatchReport is GET /api/v1/devices/{id}/patches.
type DevicePatchReport struct {
	DeviceID     string             `json:"device_id"`
	Summary      DevicePatchSummary `json:"summary"`
	Software     []Finding          `json:"software"`
	Remediations []Remediation      `json:"remediations"`
}

// Remediation execution modes / statuses / types. Only simulation exists:
// a draft can never download, elevate, install or restart anything.
const (
	RemediationModeSimulation = "simulation"
	RemediationStatusDraft    = "draft"
	RemediationTypeInstallPkg = "install_approved_package"
)

// Remediation is a typed, simulation-only remediation draft.
type Remediation struct {
	ID               string    `json:"id"`
	DeviceID         string    `json:"device_id"` // FleetDevice.ID
	CatalogID        string    `json:"catalog_id"`
	SoftwareName     string    `json:"software_name"`
	InstalledVersion string    `json:"installed_version"`
	TargetVersion    string    `json:"target_version"`
	Type             string    `json:"type"`
	Status           string    `json:"status"`
	ExecutionMode    string    `json:"execution_mode"`
	CreatedBy        string    `json:"created_by,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// CreateRemediationRequest is the body of POST /api/v1/remediations. The
// app must be outdated against the catalog (else ErrInvalid).
type CreateRemediationRequest struct {
	DeviceID  string `json:"device_id"`
	CatalogID string `json:"catalog_id"`
}

// RemediationFilter selects remediations (CreatedAt descending).
type RemediationFilter struct {
	DeviceID string `json:"device_id,omitempty"`
	Page     Page   `json:"page"`
}

// ---------------------------------------------------------------------------
// Update plans (rings / campaigns)

// Update plan statuses.
const (
	PlanStatusDraft  = "draft"
	PlanStatusActive = "active"
	PlanStatusPaused = "paused"
	PlanStatusDone   = "done"
)

// PlanRing is one deployment ring. Devices is a Device query; "" means
// "everyone not in an earlier ring". Start/Deadline are YYYY-MM-DD or "".
type PlanRing struct {
	Name     string `json:"name"`
	Devices  string `json:"devices,omitempty"`
	Start    string `json:"start,omitempty"`
	Deadline string `json:"deadline,omitempty"`
	// Deployment is set by Ordinode when the ring is deployed through a
	// management tool (Jamf). Clients cannot set it: saving a plan keeps
	// the stored value of the ring with the same name.
	Deployment *RingDeployment `json:"deployment,omitempty"`
}

// Ring deployment states.
const (
	DeploymentDeployed = "deployed"
	DeploymentStopped  = "stopped"
)

// RingDeployment records what Ordinode created in Jamf for a ring.
type RingDeployment struct {
	Tool          string    `json:"tool"` // "jamf"
	AppTitleID    string    `json:"app_title_id"`
	AppTitle      string    `json:"app_title"`
	AppVersion    string    `json:"app_version,omitempty"`
	StaticGroupID string    `json:"static_group_id,omitempty"`
	SmartGroupID  string    `json:"smart_group_id,omitempty"`
	DeploymentID  string    `json:"deployment_id,omitempty"`
	GroupName     string    `json:"group_name,omitempty"`
	Computers     int       `json:"computers"`
	State         string    `json:"state"`
	By            string    `json:"by,omitempty"`
	At            time.Time `json:"at"`
}

// AppTitle is a title a management tool can deploy (Jamf App Catalog).
type AppTitle struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	BundleID  string `json:"bundle_id,omitempty"`
	Publisher string `json:"publisher,omitempty"`
}

// AppDeployRequest deploys one app title to a set of Jamf computers.
type AppDeployRequest struct {
	Name        string          // group and deployment name in Jamf
	AppTitleID  string          // Jamf App Catalog title
	ComputerIDs []string        // Jamf computer IDs
	Existing    *RingDeployment // previous deployment of the ring (reused)
}

// AppDeployer deploys apps through a management tool (Jamf App Installers).
type AppDeployer interface {
	SearchAppTitles(ctx context.Context, q string) ([]AppTitle, error)
	DeployApp(ctx context.Context, req AppDeployRequest) (*RingDeployment, error)
	StopAppDeployment(ctx context.Context, deploymentID string) error
	// AppDeploymentStatus is the tool's own installation summary (counts by state).
	AppDeploymentStatus(ctx context.Context, deploymentID string) (map[string]any, error)
}

// UpdatePlan rolls a software update out in rings and tracks it from
// inventory. Ordinode does not install anything for a plan (PatchOps
// update-plans.mjs): the admin deploys with their tool of choice and devices
// move from pending to updated when inventory reports TargetVersion or newer.
type UpdatePlan struct {
	ID            string     `json:"id"`   // "plan_..."
	Name          string     `json:"name"` // unique case-insensitively, <= 80
	App           string     `json:"app"`  // App clause, e.g. e/ Software f/ Name = "Google Chrome"
	Platform      string     `json:"platform,omitempty"`
	TargetVersion string     `json:"target_version"`
	Owner         string     `json:"owner,omitempty"`
	Notes         string     `json:"notes,omitempty"`
	Status        string     `json:"status"`
	Rings         []PlanRing `json:"rings"` // 1..6
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// PlanCounts counts devices of a ring/plan.
type PlanCounts struct {
	Updated int `json:"updated"`
	Pending int `json:"pending"`
	NoData  int `json:"no_data"`
}

// PlanMember is one device of a ring.
type PlanMember struct {
	DeviceID string     `json:"id"`
	Hostname string     `json:"hostname"`
	Platform string     `json:"platform"`
	User     string     `json:"user,omitempty"`
	Version  string     `json:"version,omitempty"`
	Status   string     `json:"status"` // updated | pending | no_data
	LastSeen *time.Time `json:"last_seen,omitempty"`
}

// RingProgress is an evaluated ring.
type RingProgress struct {
	PlanRing
	Counts   PlanCounts   `json:"counts"`
	Total    int          `json:"total"`
	Pct      *float64     `json:"pct"`
	DaysLeft *int         `json:"days_left"`
	State    string       `json:"state"` // empty | done | overdue | upcoming | in_progress
	Members  []PlanMember `json:"members,omitempty"`
}

// PlanTotals are plan-wide counts.
type PlanTotals struct {
	PlanCounts
	Total int      `json:"total"`
	Pct   *float64 `json:"pct"`
}

// PlanHistoryPoint is one day of plan progress (kept 120 days).
type PlanHistoryPoint struct {
	Date    string `json:"date"`
	Updated int    `json:"updated"`
	Pending int    `json:"pending"`
}

// UpdatePlanProgress is an evaluated plan.
type UpdatePlanProgress struct {
	UpdatePlan
	Rings       []RingProgress     `json:"rings"`
	Totals      PlanTotals         `json:"totals"`
	State       string             `json:"state"` // draft | paused | done | complete | overdue | on_track
	CurrentRing string             `json:"current_ring,omitempty"`
	History     []PlanHistoryPoint `json:"history,omitempty"`
}

// PlanSuggestion is an outdated app to start a plan from.
type PlanSuggestion struct {
	Name          string `json:"name"`
	Platform      string `json:"platform"`
	TargetVersion string `json:"target_version"`
	Behind        int    `json:"behind"`
	Installs      int    `json:"installs"`
}

// UpdatePlansData is GET /api/v1/update-plans.
type UpdatePlansData struct {
	GeneratedAt time.Time            `json:"generated_at"`
	Plans       []UpdatePlanProgress `json:"plans"`
	Suggestions []PlanSuggestion     `json:"suggestions"`
}

// ---------------------------------------------------------------------------
// Evidence reports

// EvidenceRequest selects an evidence report. Kind "posture" (fleet
// snapshot: every device, risk, issues) or "update_plan" (PlanID required:
// every ring member with before/after version from inventory history and
// the notification actions recorded for that device).
type EvidenceRequest struct {
	Kind   string `json:"kind"`
	PlanID string `json:"plan_id,omitempty"`
}

// EvidenceRow is one device line of an evidence report.
type EvidenceRow struct {
	DeviceID      string     `json:"device_id"`
	Hostname      string     `json:"hostname"`
	Platform      string     `json:"platform"`
	Ring          string     `json:"ring,omitempty"`
	BeforeVersion string     `json:"before_version,omitempty"`
	AfterVersion  string     `json:"after_version,omitempty"`
	Status        string     `json:"status"`
	Evidence      string     `json:"evidence"` // e.g. "agent inventory 2026-11-30T10:00Z; notification acknowledged"
	ObservedAt    *time.Time `json:"observed_at,omitempty"`
}

// EvidenceReport is GET /api/v1/reports/evidence (JSON; ?format=csv gives
// the rows as CSV with formula neutralisation).
type EvidenceReport struct {
	ID            string         `json:"id"`
	Kind          string         `json:"kind"`
	Title         string         `json:"title"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Organization  string         `json:"organization,omitempty"`
	Summary       map[string]int `json:"summary"`
	Notifications map[string]int `json:"notifications,omitempty"` // sent, delivered, acknowledged, deferred
	Rows          []EvidenceRow  `json:"rows"`
}

// ---------------------------------------------------------------------------
// End-user notifications (PUSH-style, simulation only)

// NotificationSettings is the white-label appearance of agent popups
// (PatchOps /api/settings/notifications). Sanitized by
// NotificationService.SetSettings: AccentColor "#RRGGBB" (else previous),
// PopupWidth 420..720, MaxDeferrals 0..10, Presentation custom|system,
// Position center|top_right|..., strings <= 200.
type NotificationSettings struct {
	Presentation          string `json:"presentation"`
	AppName               string `json:"app_name"`
	Organization          string `json:"organization"`
	AccentColor           string `json:"accent_color"`
	Symbol                string `json:"symbol"`
	PopupWidth            int    `json:"popup_width"`
	Position              string `json:"position"`
	Sound                 string `json:"sound"`
	PrimaryLabel          string `json:"primary_label"`
	SecondaryLabel        string `json:"secondary_label"`
	ShowClose             bool   `json:"show_close"`
	MaxDeferrals          int    `json:"max_deferrals"`
	RequireDeferralReason bool   `json:"require_deferral_reason"`
	SupportEmail          string `json:"support_email"`
	SupportPhone          string `json:"support_phone"`
	HelpURL               string `json:"help_url"`
	// Logo is the organization's icon on popups: "" (agent default),
	// "sf:<SF Symbol>" or "icon:<id>" (icon library).
	Logo string `json:"logo,omitempty"`
}

// DefaultNotificationSettings returns the PatchOps defaults, rebranded.
func DefaultNotificationSettings() NotificationSettings {
	return NotificationSettings{Presentation: "custom", AppName: "Ordinode Security Updates",
		Organization: "Your Organization", AccentColor: "#2563EB", Symbol: "arrow.down.circle.fill",
		PopupWidth: 540, Position: "center", Sound: "Funk", PrimaryLabel: "Install Now",
		SecondaryLabel: "Remind Me Later", ShowClose: true, MaxDeferrals: 3}
}

// Notification statuses and the only execution mode.
const (
	NotificationQueued         = "queued"
	NotificationDelivered      = "delivered"
	NotificationAcknowledged   = "acknowledged"
	NotificationModeSimulation = "simulation"
	NotificationModeLive       = "live"
)

// NotificationActions are the allowlisted user actions; anything else ->
// ErrInvalid. All are recorded only (simulation): nothing is installed,
// scheduled or restarted.
var NotificationActions = []string{"install_now", "schedule", "defer", "restart", "details", "dismiss"}

// AgentNotification is a popup queued for one device's agent.
type AgentNotification struct {
	ID           string               `json:"id"`
	DeviceID     string               `json:"device_id"`
	Title        string               `json:"title"`        // <= 120
	Subtitle     string               `json:"subtitle"`     // <= 120
	Body         string               `json:"body"`         // <= 500
	Category     string               `json:"category"`     // "ORDINODE_UPDATE"
	Presentation string               `json:"presentation"` // custom | system
	Appearance   NotificationSettings `json:"appearance"`
	Mode         string               `json:"mode"` // "simulation" (PatchOps) | "live" (popup rules)
	RuleID       string               `json:"rule_id,omitempty"`
	// Live popups: what the primary button does (ok | url | restart).
	PrimaryAction string `json:"primary_action,omitempty"`
	Button        string `json:"button,omitempty"`
	URL           string `json:"url,omitempty"`
	// Icon: "sf:<SF Symbol>" or "img:<sha256>" (download from
	// /agent/download/icons/<sha256> and check the hash); "" = default.
	Icon           string     `json:"icon,omitempty"`
	Style          string     `json:"style,omitempty"`    // alert | toast
	Position       string     `json:"position,omitempty"` // toast corner
	Status         string     `json:"status"`
	Action         string     `json:"action,omitempty"`
	CreatedBy      string     `json:"created_by,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	DeliveredAt    *time.Time `json:"delivered_at,omitempty"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
}

// CreateNotificationRequest is the body of POST /api/v1/notifications.
type CreateNotificationRequest struct {
	DeviceID string `json:"device_id"`
	// Popup rules (live popups): Mode "live", the primary button's action.
	Live         bool                  `json:"-"`
	RuleID       string                `json:"-"`
	Action       string                `json:"-"`
	Button       string                `json:"-"`
	URL          string                `json:"-"`
	Icon         string                `json:"-"` // resolved: "sf:<symbol>" | "img:<sha256>"
	Style        string                `json:"-"`
	Position     string                `json:"-"`
	Title        string                `json:"title"`
	Subtitle     string                `json:"subtitle,omitempty"`
	Body         string                `json:"body"`
	Presentation string                `json:"presentation,omitempty"`
	Appearance   *NotificationSettings `json:"appearance,omitempty"`
}

// NotificationFilter selects notifications (CreatedAt descending).
type NotificationFilter struct {
	DeviceID string   `json:"device_id,omitempty"`
	Statuses []string `json:"statuses,omitempty"`
	Page     Page     `json:"page"`
}

// NotificationActionInput is the agent's report of a user action
// (POST PathAgentNotificationAction). ActionID is the agent-generated
// idempotency key (UUID).
type NotificationActionInput struct {
	ActionID string `json:"action_id"`
	Action   string `json:"action"`
}

// NotificationAction is a recorded user action (idempotent by ActionID).
type NotificationAction struct {
	ActionID       string    `json:"action_id"`
	NotificationID string    `json:"notification_id"`
	DeviceID       string    `json:"device_id"`
	AgentID        string    `json:"agent_id"`
	Platform       Platform  `json:"platform"`
	Action         string    `json:"action"`
	Mode           string    `json:"mode"` // "simulation"
	ReceivedAt     time.Time `json:"received_at"`
}

// NotificationActionFilter selects actions (ReceivedAt descending).
type NotificationActionFilter struct {
	DeviceID       string `json:"device_id,omitempty"`
	NotificationID string `json:"notification_id,omitempty"`
	Page           Page   `json:"page"`
}

// ---------------------------------------------------------------------------
// Generic persisted settings and daily metric series

// Setting keys (Store.GetSetting / PutSetting). Values are the JSON of the
// indicated type.
const (
	SettingSoftwareRules        = "posture.software_rules"   // []SoftwareRule
	SettingTrackedPatches       = "posture.tracked_patches"  // []TrackedPatch
	SettingDashboards           = "posture.dashboards"       // []Dashboard
	SettingAgentPolicy          = "agent.policy"             // AgentPolicy
	SettingAgentDeployment      = "agent.deployment"         // AgentDeploymentSettings
	SettingNotificationSettings = "notifications.appearance" // NotificationSettings
)

// Metric series names (Store.PutMetricPoint). Query series are
// MetricSeriesQueryPrefix + hex SHA-256 of the whitespace-normalized query;
// plan series are MetricSeriesPlanPrefix + plan ID.
const (
	MetricSeriesPosture     = "posture"
	MetricSeriesQueryPrefix = "query:"
	MetricSeriesPlanPrefix  = "plan:"
)

// MetricPoint is one day of a series. Value is series-specific JSON
// (PostureHistoryPoint, {"count":n}, PlanHistoryPoint).
type MetricPoint struct {
	Series string          `json:"series"`
	Date   string          `json:"date"` // YYYY-MM-DD
	Value  json.RawMessage `json:"value"`
}

// ---------------------------------------------------------------------------
// Compliance (macOS Security Compliance Project baselines)

// ComplianceBaseline is one benchmark (CIS Level 1, NIST 800-53 Moderate…)
// with its rule count per supported macOS major version.
type ComplianceBaseline struct {
	ID    string         `json:"id"`
	Title string         `json:"title"`
	Rules map[string]int `json:"rules"` // "26" -> rules
}

// Compliance rule enforcement and status values.
const (
	EnforceProfile = "profile" // a configuration profile sets it
	EnforceScript  = "script"  // checked by script; fixed by script or by hand
	EnforceManual  = "manual"  // organizational / manual review
	EnforceNone    = "inherent"
)

// ComplianceRule is one rule of a baseline with the fleet's results.
type ComplianceRule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Section     string   `json:"section"`
	Discussion  string   `json:"discussion,omitempty"`
	Enforcement string   `json:"enforcement"`
	Severity    string   `json:"severity,omitempty"`
	CIS         []string `json:"cis,omitempty"`
	NIST        []string `json:"nist,omitempty"`
	Value       string   `json:"value,omitempty"` // organization-defined value for this baseline
	ValueHint   string   `json:"value_hint,omitempty"`
	Fix         string   `json:"fix,omitempty"`
	Check       string   `json:"check,omitempty"`
	Expected    string   `json:"expected,omitempty"`
	// Scored false: inherent / permanent / not applicable rules.
	Scored  bool `json:"scored"`
	Pass    int  `json:"pass"`
	Fail    int  `json:"fail"`
	Unknown int  `json:"unknown"`
	// Source of the results: "script" (Ordinode compliance check via Jamf),
	// "inventory" (Jamf security fields) or "" (none).
	Source string `json:"source,omitempty"`
}

// ComplianceDevice is one Mac's score in a report.
type ComplianceDevice struct {
	ID        string     `json:"id"`
	Hostname  string     `json:"hostname"`
	User      string     `json:"user,omitempty"`
	OS        string     `json:"os"`
	Source    string     `json:"source"` // "script" | "inventory" | ""
	Pass      int        `json:"pass"`
	Fail      int        `json:"fail"`
	Score     *float64   `json:"score,omitempty"` // pass / (pass + fail)
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Failed    []string   `json:"failed,omitempty"` // up to 50 rule IDs
}

// ComplianceReport is GET /compliance/report.
type ComplianceReport struct {
	GeneratedAt   time.Time          `json:"generated_at"`
	Baseline      ComplianceBaseline `json:"baseline"`
	MacOS         string             `json:"macos"`
	MacsByVersion map[string]int     `json:"macs_by_version"`
	Macs          int                `json:"macs"`            // Macs on this macOS version
	ScriptMacs    int                `json:"script_macs"`     // with Ordinode compliance results for this baseline
	Score         *float64           `json:"score,omitempty"` // passing checks / known checks
	RulesPassing  int                `json:"rules_passing"`   // pass on every Mac with a result
	RulesFailing  int                `json:"rules_failing"`
	RulesUnknown  int                `json:"rules_unknown"`
	Profiles      int                `json:"profiles"` // profiles the baseline needs
	Rules         []ComplianceRule   `json:"rules"`
	Devices       []ComplianceDevice `json:"devices"`
	Source        string             `json:"source"` // attribution
	EAName        string             `json:"ea_name"`
	// Partial: no Mac has check script results yet (score from Jamf
	// inventory only); JamfSetup: one-click setup is available.
	Partial   bool `json:"partial"`
	JamfSetup bool `json:"jamf_setup"`
}

// ComplianceService serves the macOS compliance baselines.
type ComplianceService interface {
	Baselines() []ComplianceBaseline
	Report(ctx context.Context, baseline, macos string) (*ComplianceReport, error)
	// Profiles returns a zip of .mobileconfig files enforcing the
	// baseline's profile rules (only: limit to these rule IDs).
	Profiles(baseline, macos string, only []string) (data []byte, filename string, err error)
	// Script returns the compliance check script (kind "check") or the
	// Jamf extension attribute that reports its results (kind "ea").
	Script(baseline, macos, kind string) (text, filename string, err error)
	// JamfGroups / SetupJamf create the objects in Jamf Pro (admin only;
	// ErrNotImplemented when no deployer is configured).
	JamfGroups(ctx context.Context) ([]JamfGroup, error)
	SetupJamf(ctx context.Context, req ComplianceSetupRequest) (*ComplianceSetupResult, error)
	// Windows: Intune security baselines (ErrNotImplemented without Intune).
	Windows(ctx context.Context, refresh bool) (*WindowsComplianceReport, error)
	WindowsPolicyDevices(ctx context.Context, policyID string) ([]PolicyDeviceState, error)
	CreateWindowsBaseline(ctx context.Context, templateID string) (*WindowsBaselineCreateResult, error)
}

// JamfGroup is one Jamf Pro computer group.
type JamfGroup struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Smart bool   `json:"smart"`
}

// ComplianceDeployer creates the compliance objects in a management tool
// (Jamf Pro). Every Upsert finds the object by name and updates it, or
// creates it; created reports which.
type ComplianceDeployer interface {
	ComputerGroups(ctx context.Context) ([]JamfGroup, error)
	UpsertScript(ctx context.Context, name, contents, notes string) (id string, created bool, err error)
	UpsertExtensionAttribute(ctx context.Context, name, description, script string) (id string, created bool, err error)
	UpsertProfile(ctx context.Context, name, description string, mobileconfig []byte, groupID string) (id string, created bool, err error)
	UpsertPolicy(ctx context.Context, name, scriptID, groupID string) (id string, created bool, err error)
	ConsoleURL() string
}

// ComplianceSetupRequest is POST /compliance/jamf/setup.
type ComplianceSetupRequest struct {
	Baseline string `json:"baseline"`
	MacOS    string `json:"macos"`
	// GroupID scopes the check policy (required) and, with ScopeProfiles,
	// the profiles; otherwise profiles are uploaded unscoped.
	GroupID       string   `json:"group_id"`
	ScopeProfiles bool     `json:"scope_profiles"`
	Profiles      bool     `json:"profiles"` // upload the profiles
	Check         bool     `json:"check"`    // script + extension attribute + policy
	Rules         []string `json:"rules,omitempty"`
}

// ComplianceSetupItem is one object setup created or updated.
type ComplianceSetupItem struct {
	Kind   string `json:"kind"` // script | extension_attribute | policy | profile
	Name   string `json:"name"`
	ID     string `json:"id,omitempty"`
	Action string `json:"action"` // created | updated | failed
	Error  string `json:"error,omitempty"`
	URL    string `json:"url,omitempty"`
}

// ComplianceSetupResult is the result of a setup run.
type ComplianceSetupResult struct {
	Items  []ComplianceSetupItem `json:"items"`
	Failed int                   `json:"failed"`
}

// ---------------------------------------------------------------------------
// Windows compliance (Intune security baselines)

// WindowsBaselineTemplate is an Intune security baseline template
// (Microsoft's recommended values), e.g. "Security Baseline for Windows 10
// and later", version "24H2".
type WindowsBaselineTemplate struct {
	ID          string `json:"id"`
	BaseID      string `json:"base_id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	Settings    int    `json:"settings"`
	Platform    string `json:"platform"`
}

// PolicyStatusCounts are an Intune policy's device states.
type PolicyStatusCounts struct {
	Succeeded     int `json:"succeeded"`
	Error         int `json:"error"`
	Conflict      int `json:"conflict"`
	NotApplicable int `json:"not_applicable"`
	InProgress    int `json:"in_progress"`
}

// WindowsBaselinePolicy is a security baseline policy in Intune.
type WindowsBaselinePolicy struct {
	ID              string              `json:"id"`
	Name            string              `json:"name"`
	Description     string              `json:"description,omitempty"`
	TemplateID      string              `json:"template_id"`
	TemplateName    string              `json:"template_name"`
	TemplateVersion string              `json:"template_version"`
	Settings        int                 `json:"settings"`
	Assigned        bool                `json:"assigned"`
	Modified        *time.Time          `json:"modified,omitempty"`
	Status          *PolicyStatusCounts `json:"status,omitempty"`
	URL             string              `json:"url,omitempty"`
}

// PolicyDeviceState is one device's state for an Intune policy.
type PolicyDeviceState struct {
	DeviceID   string     `json:"device_id"` // Intune device ID
	DeviceName string     `json:"device_name"`
	User       string     `json:"user,omitempty"`
	Status     string     `json:"status"` // as Intune reports it
	Updated    *time.Time `json:"updated,omitempty"`
}

// IntuneBaselines reads and creates Intune security baselines.
type IntuneBaselines interface {
	BaselineTemplates(ctx context.Context) ([]WindowsBaselineTemplate, error)
	BaselinePolicies(ctx context.Context) ([]WindowsBaselinePolicy, error)
	PolicyDevices(ctx context.Context, policyID string) ([]PolicyDeviceState, error)
	// CreateBaseline creates (or, by name, finds) an unassigned baseline
	// policy with every setting at the template's recommended value.
	CreateBaseline(ctx context.Context, templateID, name, description string) (policyID string, settings int, skipped int, created bool, err error)
}

// WindowsComplianceReport is GET /compliance/windows.
type WindowsComplianceReport struct {
	Templates   []WindowsBaselineTemplate `json:"templates"`
	Policies    []WindowsBaselinePolicy   `json:"policies"`
	PCs         int                       `json:"pcs"`
	CanCreate   bool                      `json:"can_create"`
	GeneratedAt time.Time                 `json:"generated_at"`
	Errors      []string                  `json:"errors,omitempty"`
}

// WindowsBaselineCreateResult is POST /compliance/windows/baselines.
type WindowsBaselineCreateResult struct {
	PolicyID string `json:"policy_id"`
	Name     string `json:"name"`
	Settings int    `json:"settings"`
	Skipped  int    `json:"skipped"`
	Created  bool   `json:"created"`
	URL      string `json:"url"`
}

// ---------------------------------------------------------------------------
// Windows app updates (Intune Remediations + winget)

// DirectoryGroup is an Entra ID group (Remediation assignment target).
type DirectoryGroup struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// WindowsPackage is the winget package suggested for a plan's app.
type WindowsPackage struct {
	WingetID string `json:"winget_id"` // "" = none known: the admin types it
	Product  string `json:"product,omitempty"`
	AppMatch string `json:"app_match"` // installed display name the check looks for
}

// WindowsDeployRequest creates or updates one ring's Remediation.
type WindowsDeployRequest struct {
	Name          string // Remediation display name
	WingetID      string
	AppMatch      string // display name prefix in Programs and Features
	TargetVersion string
	GroupID       string
	GroupName     string
	Existing      *RingDeployment
}

// WindowsAppDeployer deploys app updates through Intune Remediations.
type WindowsAppDeployer interface {
	SearchGroups(ctx context.Context, q string) ([]DirectoryGroup, error)
	DeployRemediation(ctx context.Context, req WindowsDeployRequest) (*RingDeployment, error)
	StopRemediation(ctx context.Context, id string) error
	RemediationStatus(ctx context.Context, id string) (map[string]any, error)
}

// WindowsRingDeploy is POST .../rings/{ring}/deploy-windows.
type WindowsRingDeploy struct {
	WingetID         string `json:"winget_id"`
	GroupID          string `json:"group_id"`
	GroupName        string `json:"group_name"`
	ConfirmComputers int    `json:"confirm_computers"`
}
