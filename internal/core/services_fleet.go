package core

import (
	"context"
	"io"
)

// Service interfaces of the features ported from PatchOps. Unlike the MDM
// services (implemented in this package, service_*.go), each of these is
// implemented in its own module package and injected into Services by the
// server wiring (internal/server):
//
//	AgentService, NotificationService, AgentDeployer -> internal/agentapi (agentapi.NewService)
//	SourceService                                   -> internal/connectors (connectors.NewService)
//	FeedService                                     -> internal/feeds (feeds.New)
//	PostureService                                  -> internal/posture (posture.NewService)
//	PatchService                                    -> internal/patching (patching.NewService)
//
// Any of them may be nil in Services (feature off): the admin API then
// answers 501 not_implemented for its routes. Every state change is audited
// through AuditService with the actor from ActorFromContext; the audit
// actions are listed in docs/merge-patchops.md ("Audit vocabulary").

// EnrollmentHook is notified by the core EnrollmentService after a device
// becomes enrolled at the start of an enrollment episode (macOS: the first
// TokenUpdate after Authenticate; Windows: WindowsEnroll success). Calls are
// best effort and synchronous after the store writes; errors are logged and
// never returned to the device. Registered via Deps.EnrollmentHooks.
type EnrollmentHook interface {
	DeviceEnrolled(ctx context.Context, d *Device) error
}

// AgentService manages agent enrollment tokens, agent enrollment (CSR ->
// client certificate), agent identity and the data agents upload.
type AgentService interface {
	// CreateToken creates an agent enrollment token and returns its secret
	// (RandomSecret, shown once). See CreateAgentTokenRequest for bounds.
	// DeviceID, when set, must exist (ErrNotFound) and forces MaxUses 1.
	CreateToken(ctx context.Context, req CreateAgentTokenRequest) (*AgentEnrollmentToken, string, error)
	ListTokens(ctx context.Context, p Page) ([]AgentEnrollmentToken, error)
	RevokeToken(ctx context.Context, id string) error

	// Enroll validates and consumes the token (ErrTokenInvalid), checks the
	// platform and the CSR (ErrInvalid: unparsable, bad signature, RSA <
	// 2048, curve other than P-256/P-384), links or creates the Device (see
	// types_agent.go "Device unification"), revokes any previous active
	// agent of that device ("agent.replaced"), issues a
	// CertTemplateAgentIdentity certificate (CN AgentCertCommonName,
	// validity AgentCertValidity), records the Agent (status active) and
	// returns the certificate, the CA chain and the current policy. On any
	// failure after the token was consumed the use is released and an
	// issued certificate revoked. Audited "agent.enrolled".
	Enroll(ctx context.Context, req AgentEnrollRequest) (*AgentEnrollResult, error)
	// Renew issues a new certificate for an active agent authenticated by
	// its current certificate and revokes the old one ("agent.renewed").
	Renew(ctx context.Context, agentID string, req AgentRenewRequest) (*AgentEnrollResult, error)
	// Identify resolves an agent by the fingerprint of a client certificate
	// that the caller already verified with the CA (and template).
	// Unknown fingerprint or revoked agent -> ErrUnauthorized. Updates
	// LastSeenAt (best effort).
	Identify(ctx context.Context, fingerprint string) (*Agent, error)

	// Heartbeat sanitizes hb (limits in types_agent.go), stores it as
	// Agent.Health (+ Hostname/AgentVersion), touches the agent and its
	// Device (LastSeenAt) and returns the policy.
	Heartbeat(ctx context.Context, agentID string, hb AgentHeartbeat) (*AgentHeartbeatResult, error)
	// Inventory sanitizes inv and stores it as an InventorySnapshot with
	// Source InventorySourceAgent on the agent's device. For DeviceStatusUnmanaged
	// devices it also copies DeviceName, SerialNumber, Model, OSVersion into
	// the Device; for MDM devices it only fills empty Device fields (MDM
	// stays authoritative).
	Inventory(ctx context.Context, agentID string, inv AgentInventory) (*AgentInventoryResult, error)

	Get(ctx context.Context, id string) (*Agent, error)
	List(ctx context.Context, f AgentFilter) ([]Agent, error)
	// Revoke sets status revoked and revokes the certificate ("agent.revoked").
	Revoke(ctx context.Context, id string) error
	// Delete revokes then deletes the registration ("agent.deleted"). An
	// agent-only Device without any remaining agent is deleted too.
	Delete(ctx context.Context, id string) error

	// Policy / SetPolicy read and write SettingAgentPolicy (bounded; Version
	// bumped on save; "agent.policy_updated").
	Policy(ctx context.Context) (*AgentPolicy, error)
	SetPolicy(ctx context.Context, p AgentPolicy) (*AgentPolicy, error)
}

// NotificationService queues PUSH-style end-user notifications for agents
// and records the user's choice. (Method names are distinct from
// AgentService's so one type can implement both.) Simulation only: no action ever installs,
// schedules, defers anything real or restarts a device.
type NotificationService interface {
	Settings(ctx context.Context) (*NotificationSettings, error)
	// SetSettings sanitizes and stores SettingNotificationSettings.
	SetSettings(ctx context.Context, s NotificationSettings) (*NotificationSettings, error)
	// CreateNotification queues a notification for a device that has an active agent
	// (ErrConflict otherwise; ErrNotFound for an unknown device; ErrInvalid
	// for empty title/body). Appearance = settings overlaid with req.Appearance.
	CreateNotification(ctx context.Context, req CreateNotificationRequest) (*AgentNotification, error)
	ListNotifications(ctx context.Context, f NotificationFilter) ([]AgentNotification, error)
	// Pending returns the queued notifications of the agent's device.
	Pending(ctx context.Context, agentID string) ([]AgentNotification, error)
	// Ack marks a notification of the agent's device delivered
	// (ErrNotFound if it belongs to another device).
	Ack(ctx context.Context, agentID, notificationID string) error
	// RecordAction records a user action for a notification of the agent's
	// device. Allowlisted actions only (ErrInvalid). Idempotent by ActionID:
	// a repeated ActionID returns the stored action and duplicate = true.
	// The notification becomes acknowledged with Action set.
	RecordAction(ctx context.Context, agentID, notificationID string, in NotificationActionInput) (a *NotificationAction, duplicate bool, err error)
	ListActions(ctx context.Context, f NotificationActionFilter) ([]NotificationAction, error)
}

// AgentDeployer installs the agent on MDM-managed devices. Implemented by
// the agent service; also registered as an EnrollmentHook (auto-install).
type AgentDeployer interface {
	DeploymentSettings(ctx context.Context) (*AgentDeploymentSettings, error)
	// SetDeploymentSettings validates packages (https URL, 64-hex SHA256,
	// size > 0, ProductCode "{GUID}" on Windows, BundleIdentifier on macOS)
	// and stores SettingAgentDeployment ("agent.deployment_updated").
	SetDeploymentSettings(ctx context.Context, s AgentDeploymentSettings) (*AgentDeploymentSettings, error)
	// Deploy creates a device-bound single-use agent token (TTL
	// DeployAgentTokenTTL) and enqueues, through CommandService, macOS:
	// CommandInstallAgentConfig then CommandInstallAgent; Windows:
	// CommandInstallAgent. ErrConflict if the device is not enrolled in MDM,
	// ErrInvalid if no package is configured for its platform.
	Deploy(ctx context.Context, deviceID string) ([]Command, error)
}

// SourceService runs the read-only external connectors (Intune, Jamf,
// CrowdStrike), stores what they return and exposes their status.
type SourceService interface {
	// Statuses returns one status per external source (configured or not),
	// in ExternalSourceKinds order.
	Statuses(ctx context.Context) ([]SourceStatus, error)
	// Status returns one source with its capabilities (ErrNotFound for an
	// unknown kind).
	Status(ctx context.Context, source SourceKind) (*SourceStatus, error)
	// Sync runs due syncs (or forced ones, see SyncRequest). A failure keeps
	// the previous records (state "stale") and is reported in the status,
	// not returned, unless nothing could be started (ErrInvalid for an
	// unknown/unconfigured source).
	Sync(ctx context.Context, req SyncRequest) error
	// Syncing reports whether any sync is running.
	Syncing() bool
	// Records returns every stored external record.
	Records(ctx context.Context) ([]SourceRecord, error)
	// UserGroups resolves Entra ID group membership for the conditions
	// (Intune connector; nil map and no error when Intune is not configured).
	UserGroups(ctx context.Context, wanted []GroupCondition) (UserGroups, error)
}

// SourceConnector is implemented by each read-only connector
// (internal/connectors/intune, jamf, crowdstrike). Connectors never write
// to the external system and never log or return credentials.
type SourceConnector interface {
	Kind() SourceKind
	Label() string
	// Collect returns the full current record set (incremental connectors
	// merge changes into their state first). progress receives short human
	// texts ("Hosts 2,000 of 4,512") and may be nil.
	Collect(ctx context.Context, full bool, progress func(string)) ([]SourceRecord, error)
	// Capabilities returns the per-capability state of the last Collect.
	Capabilities() []SourceCapability
	// ExportState / ImportState persist incremental-sync state
	// (SourceState.ConnectorState). Never includes credentials or tokens.
	ExportState() ([]byte, error)
	ImportState(state []byte) error
}

// GroupResolver is optionally implemented by a SourceConnector (Intune).
type GroupResolver interface {
	ResolveGroups(ctx context.Context, wanted []GroupCondition) (UserGroups, error)
}

// FeedService provides the public vulnerability feeds (Apple SOFA, MSRC,
// CISA KEV). Methods other than Refresh/Statuses never do I/O.
type FeedService interface {
	// Refresh downloads feeds that are due (force: all), using conditional
	// GETs, persisting FeedState. Per-feed failures are recorded in the
	// status; the previous data keeps being served.
	Refresh(ctx context.Context, force bool) error
	Due() bool
	Refreshing() bool
	// Progress is a short text while refreshing ("Microsoft security data:
	// month 3 of 12"), else "".
	Progress() string
	Statuses(ctx context.Context) ([]FeedStatus, error)
	// Ready reports whether any feed has data.
	Ready() bool
	Baselines() OSBaselines
	// OSVulnerabilities returns the OS CVEs fixed in releases newer than
	// osVersion (macOS: same major; Windows: same feature build, higher UBR),
	// KEV-enriched; nil when no feed covers the platform/version. Source
	// is VulnSourceOrdinode, Feed "apple" or "microsoft".
	OSVulnerabilities(platform, osName, osVersion string) []Vulnerability
	// KEV looks a CVE up in the CISA catalog.
	KEV(cve string) (KEVEntry, bool)
}

// IntelService provides third-party app CVEs (NIST NVD, for a curated
// product catalog) and EPSS exploit probabilities. Methods other than
// Refresh/Statuses never do I/O.
type IntelService interface {
	Refresh(ctx context.Context, force bool) error
	Due() bool
	Refreshing() bool
	Progress() string
	Statuses(ctx context.Context) ([]FeedStatus, error)
	Ready() bool
	// AppVulnerabilities returns the NVD CVEs affecting this installed app
	// version on this platform (nil when the app is not a curated product,
	// internal/vulnscan). Source is VulnSourceOrdinode, Feed "nvd".
	AppVulnerabilities(platform string, app SourceApp) []Vulnerability
	EPSS(cve string) (EPSSScore, bool)
	Products() []IntelProduct
}

// PostureService merges every source into FleetDevices, evaluates the
// checks, and serves Posture, Explore, Dashboards, Vulnerabilities and
// Device rules.
type PostureService interface {
	// Snapshot returns the cached posture without waiting for a rebuild
	// (it may be a few minutes old; see internal/posture readSnapshot).
	// fresh builds a new one and waits for it. Builds also record the
	// daily posture and query history.
	Snapshot(ctx context.Context, fresh bool) (*PostureSnapshot, error)
	Overview(ctx context.Context) (*PostureOverview, error)
	// Summary is Overview without the device list (Home and Posture
	// pages), cached with the snapshot.
	Summary(ctx context.Context) (*PostureSummaryView, error)
	// Devices pages the merged devices matching f (ErrInvalid for an
	// unknown platform, risk or source, or a search over 200 bytes).
	Devices(ctx context.Context, f FleetDeviceFilter) (*FleetDevicePage, error)
	// Device returns one FleetDevice by FleetDevice.ID or Ordinode
	// Device.ID, with redacted raw records. ErrNotFound if absent.
	Device(ctx context.Context, id string) (*FleetDevice, error)
	// ExportCSV writes the posture CSV (columns as PatchOps; cells starting
	// with = + - @ TAB CR are prefixed with ').
	ExportCSV(ctx context.Context, w io.Writer) error
	Vulnerabilities(ctx context.Context) (*VulnerabilityReport, error)

	// Query runs a fleet query; syntax errors -> error wrapping ErrInvalid
	// (message includes the character position).
	Query(ctx context.Context, req QueryRequest) (*QueryResult, error)
	Parse(ctx context.Context, query string) (*QueryParse, error)

	Config(ctx context.Context) (*FleetConfigSummary, error)
	SaveSoftwareRules(ctx context.Context, rules []SoftwareRule) ([]SoftwareRule, error)
	PreviewSoftwareRule(ctx context.Context, rule SoftwareRule) (*RulePreview, error)
	SaveTrackedPatches(ctx context.Context, patches []TrackedPatch) ([]TrackedPatch, error)

	ListDashboards(ctx context.Context) ([]DashboardRef, error)
	// SaveDashboard creates (empty ID) or replaces a dashboard; every series
	// query must parse (ErrInvalid). At most 50 dashboards.
	SaveDashboard(ctx context.Context, d Dashboard) (*Dashboard, error)
	DeleteDashboard(ctx context.Context, id string) error
	DashboardData(ctx context.Context, id string) (*DashboardData, error)
}

// PatchService manages the patch catalog, findings, simulation-only
// remediation drafts, update plans (rings) and evidence reports.
type PatchService interface {
	ListCatalog(ctx context.Context) ([]CatalogEntry, error)
	// SaveCatalogEntry upserts by identity ("catalog.saved"). ErrInvalid
	// for a bad platform or empty name / identifier / approved_version.
	SaveCatalogEntry(ctx context.Context, in CatalogInput) (*CatalogEntry, error)
	DeleteCatalogEntry(ctx context.Context, id string) error

	Findings(ctx context.Context, f FindingFilter) ([]Finding, error)
	// DevicePatches accepts a FleetDevice.ID or an Ordinode Device.ID.
	DevicePatches(ctx context.Context, deviceID string) (*DevicePatchReport, error)

	// CreateRemediation creates a simulation-only draft for an outdated
	// app (ErrInvalid if not outdated; ErrNotFound for unknown device or
	// catalog entry). Audited "remediation.drafted".
	CreateRemediation(ctx context.Context, req CreateRemediationRequest) (*Remediation, error)
	ListRemediations(ctx context.Context, f RemediationFilter) ([]Remediation, error)

	// UpdatePlans evaluates every plan and records one history point per
	// plan per day (120 kept).
	UpdatePlans(ctx context.Context) (*UpdatePlansData, error)
	UpdatePlan(ctx context.Context, id string, withMembers bool) (*UpdatePlanProgress, error)
	// SaveUpdatePlan validates (ErrInvalid with a readable message) and
	// creates (empty ID) or replaces a plan. At most 50 plans.
	SaveUpdatePlan(ctx context.Context, p UpdatePlan) (*UpdatePlan, error)
	PreviewUpdatePlan(ctx context.Context, p UpdatePlan) (*UpdatePlanProgress, error)
	DeleteUpdatePlan(ctx context.Context, id string) error
	// PlanMembersCSV writes every member of every ring of a plan.
	PlanMembersCSV(ctx context.Context, id string, w io.Writer) error

	Evidence(ctx context.Context, req EvidenceRequest) (*EvidenceReport, error)
	EvidenceCSV(ctx context.Context, req EvidenceRequest, w io.Writer) error
}

// RingDeployPreview is what deploying a ring would do.
type RingDeployPreview struct {
	Ring       string          `json:"ring"`
	Tool       string          `json:"tool"`
	Computers  int             `json:"computers"` // Macs that would get the app
	Skipped    map[string]int  `json:"skipped"`   // reason -> count
	Members    []PlanMember    `json:"members"`
	Deployment *RingDeployment `json:"deployment,omitempty"`
}

// PlanDeployService deploys update plan rings through a management tool.
// Every call is admin-only and audited; DeployRing requires the caller to
// pass the Mac count it confirmed (ErrConflict when the ring changed).
type PlanDeployService interface {
	DeployTitles(ctx context.Context, q string) ([]AppTitle, error)
	PreviewRingDeploy(ctx context.Context, planID string, ring int) (*RingDeployPreview, error)
	DeployRing(ctx context.Context, planID string, ring int, appTitleID string, confirmCount int) (*RingDeployment, error)
	StopRing(ctx context.Context, planID string, ring int) (*RingDeployment, error)
	RingDeployStatus(ctx context.Context, planID string, ring int) (map[string]any, error)
	// Windows (Intune Remediations + winget); ErrNotImplemented when off.
	WindowsPackage(ctx context.Context, planID string) (*WindowsPackage, error)
	EntraGroups(ctx context.Context, q string) ([]DirectoryGroup, error)
	PreviewWindowsRing(ctx context.Context, planID string, ring int) (*RingDeployPreview, error)
	DeployWindowsRing(ctx context.Context, planID string, ring int, req WindowsRingDeploy) (*RingDeployment, error)
}
