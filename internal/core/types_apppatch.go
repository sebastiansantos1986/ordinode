package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// ---------------------------------------------------------------------------
// Third-party app patching through the Ordinode Agent (internal/apppatch,
// catalog internal/appcatalog, design docs/plans/app-patching.md).
//
// A PatchJob asks ONE agent to update ONE catalog app to TargetVersion.
// The job carries everything the agent needs (download URL on an
// allow-listed host, expected signer, installer type and arguments from
// the catalog), resolved by the server at creation; the agent verifies it
// again on its side. Jobs are created only for devices whose Ordinode Agent
// is actionable (FleetDevice.AgentActionable: never a claim join) and whose
// agent is active and has no pending link.

// PatchJob statuses.
const (
	PatchQueued    = "queued"    // waiting for the agent
	PatchRunning   = "running"   // the agent is working on it (Phase says what)
	PatchDeferred  = "deferred"  // the user chose "Later"; offered again after NotBefore
	PatchSubmitted = "submitted" // handed to Jamf / Intune; done when inventory shows the version
	PatchSucceeded = "succeeded"
	PatchFailed    = "failed"
	PatchCanceled  = "canceled"
	PatchExpired   = "expired" // not picked up in time (agent offline)
)

// PatchJobOpen lists the statuses of a job that is not finished.
var PatchJobOpen = []string{PatchQueued, PatchRunning, PatchDeferred, PatchSubmitted}

// PatchJob modes.
const (
	PatchModeNow    = "now"    // admin "Patch now": no deferral, the app is closed after a short warning
	PatchModePolicy = "policy" // patch policy: the user may defer up to MaxDeferrals until Deadline
)

// PatchJob delivery (Via).
const (
	PatchViaAgent  = "agent"
	PatchViaJamf   = "jamf"   // off unless the admin allowed it for the Jamf connector
	PatchViaIntune = "intune" // off unless the admin allowed it for the Intune connector
)

// PatchJob is one app update on one device.
type PatchJob struct {
	ID       string `json:"id"`
	DeviceID string `json:"device_id"` // Ordinode Device.ID (the agent's device)
	AgentID  string `json:"agent_id,omitempty"`
	// FleetDeviceID is the posture FleetDevice.ID the admin picked.
	FleetDeviceID string `json:"fleet_device_id,omitempty"`
	// DeviceKey is the FleetDevice.Key (static group membership, opt-in).
	DeviceKey string `json:"device_key,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	Platform  string `json:"platform"`
	AppID     string `json:"app_id"` // catalog entry ID (platform-specific)
	AppName   string `json:"app_name"`
	Mode      string `json:"mode"`
	Via       string `json:"via"`
	Status    string `json:"status"`
	// Phase (running): downloading | verifying | waiting_for_user |
	// closing_app | installing | checking.
	Phase    string `json:"phase,omitempty"`
	Progress int    `json:"progress,omitempty"` // 0..100
	// FromVersion is the installed version when the job was created.
	FromVersion      string `json:"from_version,omitempty"`
	TargetVersion    string `json:"target_version"`
	InstalledVersion string `json:"installed_version,omitempty"`
	// Resolved at creation from the catalog and vendor discovery.
	DownloadURL string `json:"download_url,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	// Deferrals.
	Deferrals    int        `json:"deferrals"`
	MaxDeferrals int        `json:"max_deferrals"`
	Deadline     *time.Time `json:"deadline,omitempty"`
	NotBefore    *time.Time `json:"not_before,omitempty"`
	// Attempts counts the times the agent started the job.
	Attempts       int    `json:"attempts"`
	ErrorCode      string `json:"error_code,omitempty"`
	Message        string `json:"message,omitempty"`
	RebootRequired bool   `json:"reboot_required,omitempty"`
	// External (Via jamf / intune): what was done in the tool.
	External string `json:"external,omitempty"`

	CreatedBy  string     `json:"created_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
}

// PatchJobFilter selects jobs (empty fields match everything).
type PatchJobFilter struct {
	AppID    string // entry ID or app family prefix match is done by the service
	DeviceID string
	AgentID  string
	Statuses []string
	Page
}

// PatchJobStore stores patch jobs. Implemented by the memory and
// PostgreSQL stores (a separate interface so FleetStore fakes stay valid).
type PatchJobStore interface {
	CreatePatchJob(ctx context.Context, j *PatchJob) error
	GetPatchJob(ctx context.Context, id string) (*PatchJob, error)
	// UpdatePatchJob replaces the job (ErrNotFound when missing).
	UpdatePatchJob(ctx context.Context, j *PatchJob) error
	// ListPatchJobs: newest first (created_at DESC, id ASC).
	ListPatchJobs(ctx context.Context, f PatchJobFilter) ([]PatchJob, error)
}

// CreatePatchJobsRequest is POST /api/v1/patching/jobs.
type CreatePatchJobsRequest struct {
	AppID string `json:"app_id"` // catalog entry ID or app family ("google-chrome")
	// DeviceIDs: FleetDevice.ID or Ordinode Device.ID values; the JSON
	// value may also be the string "all_vulnerable" (every device with the
	// app below the latest version), the same as AllVulnerable.
	DeviceIDs     []string `json:"-"`
	AllVulnerable bool     `json:"-"`
	Mode          string   `json:"mode"`          // now | policy (default now)
	Via           string   `json:"via,omitempty"` // agent (default) | jamf | intune
	// Confirm (optional): the number of devices the admin saw in the
	// preview; the request fails with 409 when it changed.
	Confirm *int `json:"confirm,omitempty"`
}

// PatchJobSkip is a device the request could not create a job for.
type PatchJobSkip struct {
	DeviceID string `json:"device_id"`
	Hostname string `json:"hostname,omitempty"`
	// Reason: not_found | no_agent | agent_unconfirmed | agent_inactive |
	// agent_pending_link | platform | not_installed | up_to_date |
	// already_queued | no_version_data | not_in_tool.
	Reason string `json:"reason"`
}

// PatchJobsResult is the answer of POST /api/v1/patching/jobs (and of
// /preview, with Created empty and WouldCreate filled).
type PatchJobsResult struct {
	App           string            `json:"app"`
	TargetVersion map[string]string `json:"target_version"` // platform -> version
	Created       []PatchJob        `json:"created"`
	WouldCreate   int               `json:"would_create"`
	Skipped       []PatchJobSkip    `json:"skipped"`
	SkippedCounts map[string]int    `json:"skipped_counts"`
}

// PatchJobReport is POST /agent/v1/patch-jobs/{id}/report.
type PatchJobReport struct {
	Status           string `json:"status"` // running | deferred | succeeded | failed
	Phase            string `json:"phase,omitempty"`
	Progress         int    `json:"progress,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	ErrorCode        string `json:"error_code,omitempty"`
	Message          string `json:"message,omitempty"`
	RebootRequired   bool   `json:"reboot_required,omitempty"`
}

// AgentPatchJob is what GET /agent/v1/patch-jobs/next returns: the job and
// the catalog instructions for it. The agent re-checks every field against
// its own rules (https, its own host allow-list, installer type, argument
// vocabulary) and never runs anything else.
type AgentPatchJob struct {
	ID            string `json:"id"`
	AppID         string `json:"app_id"`
	Name          string `json:"name"`
	Mode          string `json:"mode"`
	TargetVersion string `json:"target_version"`
	DownloadURL   string `json:"download_url"`
	SHA256        string `json:"sha256,omitempty"`
	MaxBytes      int64  `json:"max_bytes"`
	// Installer: type msi | exe | pkg | dmg | zip, Args (exe),
	// MSIProperties (msi), SuccessCodes.
	Installer AgentPatchInstaller `json:"installer"`
	// Signer: Windows Authenticode simple names; macOS Team ID.
	SignerSubjects []string `json:"signer_subjects,omitempty"`
	TeamID         string   `json:"team_id,omitempty"`
	// Detection.
	DisplayName string   `json:"display_name,omitempty"` // Windows regex
	Publisher   string   `json:"publisher,omitempty"`    // Windows regex
	BundleID    string   `json:"bundle_id,omitempty"`    // macOS
	AppPath     string   `json:"app_path,omitempty"`     // macOS
	Arch        []string `json:"arch,omitempty"`
	Processes   []string `json:"processes,omitempty"`
	Close       string   `json:"close"` // never | prompt
	// Prompt: may the user defer, and until when.
	CanDefer      bool       `json:"can_defer"`
	DeferralsLeft int        `json:"deferrals_left"`
	Deadline      *time.Time `json:"deadline,omitempty"`
	PromptTitle   string     `json:"prompt_title"`
	PromptBody    string     `json:"prompt_body"`
}

// AgentPatchInstaller is the installer part of AgentPatchJob.
type AgentPatchInstaller struct {
	Type          string   `json:"type"`
	Args          []string `json:"args,omitempty"`
	MSIProperties []string `json:"msi_properties,omitempty"`
	SuccessCodes  []int    `json:"success_codes,omitempty"`
}

// PatchSettings are the app patching settings (admin only).
type PatchSettings struct {
	// Opt-in (Shield): agents get patch jobs only on devices listed here,
	// directly (OptInDevices: FleetDevice.ID, Device.ID or FleetDevice.Key)
	// or through a static computer group (OptInGroups), or on every device
	// when OptInAll is on. Default: none. Checked when a job is created AND
	// when the agent asks for it (a device taken off the list gets nothing:
	// its open jobs fail not_opted_in). Agents can still refuse on their
	// side (-DisablePatching / --no-patching).
	OptInAll     bool     `json:"opt_in_all"`
	OptInDevices []string `json:"opt_in_devices,omitempty"`
	OptInGroups  []string `json:"opt_in_groups,omitempty"`
	// Per-connector consent to deploy through the management tool. Both
	// default to false and are also gated by the server flags
	// MDM_JAMF_DEPLOY / MDM_INTUNE_WRITE. Turning one on is audited.
	AllowJamfDeploy   bool `json:"allow_jamf_deploy"`
	AllowIntuneDeploy bool `json:"allow_intune_deploy"`
	// JamfPolicies maps a catalog app (entry ID) to the Jamf Pro policy
	// that installs it; IntuneGroups maps a catalog app to the Entra group
	// an Intune Win32 app is assigned to. Configured by the admin.
	JamfPolicies map[string]JamfPatchPolicy  `json:"jamf_policies,omitempty"`
	IntuneGroups map[string]IntunePatchGroup `json:"intune_groups,omitempty"`
	// Policy-mode defaults.
	MaxDeferrals int       `json:"max_deferrals"` // default 3
	DeadlineDays int       `json:"deadline_days"` // default 3
	DeferHours   int       `json:"defer_hours"`   // default 4: a deferral offers the job again after this
	ExpireDays   int       `json:"expire_days"`   // default 14
	UpdatedBy    string    `json:"updated_by,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
	// Read-only: whether the server flags allow the tools at all.
	JamfAvailable   bool `json:"jamf_available"`
	IntuneAvailable bool `json:"intune_available"`
}

// JamfPatchPolicy is the Jamf Pro side of a catalog app.
type JamfPatchPolicy struct {
	// PolicyID is the Jamf Pro policy that installs the app; it must be
	// scoped to GroupID (a static computer group Ordinode adds Macs to).
	PolicyID int `json:"policy_id"`
	GroupID  int `json:"group_id"`
}

// IntunePatchGroup is the Intune side of a catalog app: an Entra group the
// admin assigned the app's Win32 app (required) to; Ordinode adds the PCs.
type IntunePatchGroup struct {
	GroupID string `json:"group_id"`
}

// PatchCatalogApp is one row of GET /api/v1/patching/apps.
type PatchCatalogApp struct {
	ID        string `json:"id"`
	App       string `json:"app"`
	Name      string `json:"name"`
	Publisher string `json:"publisher"`
	Platform  string `json:"platform"`
	Installer string `json:"installer"`
	Signer    string `json:"signer"`
	Verified  string `json:"verified,omitempty"`
	Notes     string `json:"notes,omitempty"`
	// Latest is filled when discovery ran (?latest=1).
	LatestVersion string `json:"latest_version,omitempty"`
	LatestError   string `json:"latest_error,omitempty"`
}

// AppPatchService is the app patching service (internal/apppatch).
type AppPatchService interface {
	Catalog(ctx context.Context, latest bool) ([]PatchCatalogApp, error)
	PreviewJobs(ctx context.Context, req CreatePatchJobsRequest) (*PatchJobsResult, error)
	CreateJobs(ctx context.Context, req CreatePatchJobsRequest) (*PatchJobsResult, error)
	ListJobs(ctx context.Context, f PatchJobFilter) ([]PatchJob, error)
	GetJob(ctx context.Context, id string) (*PatchJob, error)
	CancelJob(ctx context.Context, id string) (*PatchJob, error)
	Settings(ctx context.Context) (*PatchSettings, error)
	SaveSettings(ctx context.Context, in PatchSettings) (*PatchSettings, error)

	// Agent side (agentapi; the agent is already authenticated).
	NextJob(ctx context.Context, agent *Agent) (*AgentPatchJob, error) // nil, nil = nothing to do
	ReportJob(ctx context.Context, agent *Agent, jobID string, r PatchJobReport) (*PatchJob, error)
}

// UnmarshalJSON reads device_ids as an array of IDs or the string
// "all_vulnerable" (also accepted: "all_vulnerable": true).
func (r *CreatePatchJobsRequest) UnmarshalJSON(b []byte) error {
	type plain CreatePatchJobsRequest
	var aux struct {
		plain
		DeviceIDs     json.RawMessage `json:"device_ids"`
		AllVulnerable bool            `json:"all_vulnerable"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return fmt.Errorf("%v: %w", err, ErrInvalid)
	}
	*r = CreatePatchJobsRequest(aux.plain)
	r.AllVulnerable = aux.AllVulnerable
	raw := bytes.TrimSpace(aux.DeviceIDs)
	switch {
	case len(raw) == 0 || string(raw) == "null":
	case raw[0] == '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		if s != "all_vulnerable" {
			return fmt.Errorf("device_ids: a list of device IDs or \"all_vulnerable\": %w", ErrInvalid)
		}
		r.AllVulnerable = true
	default:
		if err := json.Unmarshal(raw, &r.DeviceIDs); err != nil {
			return fmt.Errorf("device_ids: %v: %w", err, ErrInvalid)
		}
	}
	return nil
}

// MarshalJSON writes device_ids back ("all_vulnerable" or the list).
func (r CreatePatchJobsRequest) MarshalJSON() ([]byte, error) {
	type plain CreatePatchJobsRequest
	var ids any = r.DeviceIDs
	if r.AllVulnerable {
		ids = "all_vulnerable"
	}
	return json.Marshal(struct {
		plain
		DeviceIDs any `json:"device_ids"`
	}{plain(r), ids})
}
