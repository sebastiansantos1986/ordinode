package core

import (
	"context"
	"time"
)

// ---------------------------------------------------------------------------
// Computer groups and end-user popup rules (internal/popups).

// Computer group kinds.
const (
	GroupSmart  = "smart"  // members = computers matching Query (Ordinode search)
	GroupStatic = "static" // members = Members (FleetDevice keys), chosen by an admin
)

// Limits.
const (
	MaxComputerGroups = 200
	MaxGroupMembers   = 10000
	MaxPopupRules     = 100
	MaxPopupTitle     = 120
	MaxPopupBody      = 1000
)

// ComputerGroup is a smart (saved search) or static (hand-picked) group of
// computers. Members of a static group are FleetDevice.Key values, which
// stay the same across syncs.
type ComputerGroup struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Kind        string    `json:"kind"`
	Query       string    `json:"query,omitempty"`
	Members     []string  `json:"members,omitempty"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Computed when listed.
	Count *int `json:"count,omitempty"`
}

// GroupMember is one computer of a group (list view).
type GroupMember struct {
	Key          string     `json:"key"`
	ID           string     `json:"id"`
	Hostname     string     `json:"hostname"`
	SerialNumber string     `json:"serial_number,omitempty"`
	Platform     string     `json:"platform"`
	User         string     `json:"user,omitempty"`
	LastCheckIn  *time.Time `json:"last_check_in,omitempty"`
	HasAgent     bool       `json:"has_agent"`
}

// Popup checks (PopupRule.Check).
const (
	CheckReboot      = "reboot"      // not restarted for Threshold days
	CheckCrowdStrike = "crowdstrike" // CrowdStrike Falcon missing or not reporting
	CheckAppMissing  = "app_missing" // no app whose name contains App
	CheckEncryption  = "encryption"  // FileVault / BitLocker off
	CheckFirewall    = "firewall"    // firewall off
	CheckOSUpdates   = "os_updates"  // OS updates waiting (Threshold = at least N)
	CheckOSOutdated  = "os_outdated" // OS older than the fleet baseline
	CheckCompliance  = "compliance"  // at least Threshold compliance rules failing
	CheckQuery       = "query"       // custom Ordinode search
	CheckNone        = "none"        // every computer of the scope (announcements)
)

// PopupChecks lists the checks in display order.
var PopupChecks = []string{CheckReboot, CheckCrowdStrike, CheckAppMissing, CheckEncryption, CheckFirewall,
	CheckOSUpdates, CheckOSOutdated, CheckCompliance, CheckQuery, CheckNone}

// Popup button actions (PopupRule.Action).
const (
	PopupActionOK      = "ok"      // primary button just closes the popup
	PopupActionURL     = "url"     // primary button opens URL
	PopupActionRestart = "restart" // primary button restarts the computer (user's choice)
)

// PopupRule shows a popup to the signed-in user of every computer in scope
// that fails the check, through the Ordinode Agent, at most once every
// RepeatHours while it keeps failing.
type PopupRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Check     string `json:"check"`
	Threshold int    `json:"threshold,omitempty"`
	App       string `json:"app,omitempty"`
	Query     string `json:"query,omitempty"`
	// Platform: "" (all), "macos" or "windows".
	Platform string `json:"platform,omitempty"`
	GroupID  string `json:"group_id,omitempty"` // "" = all computers
	Title    string `json:"title"`
	Body     string `json:"body"`
	Action   string `json:"action"`
	Button   string `json:"button,omitempty"` // primary button label
	URL      string `json:"url,omitempty"`
	// Icon: "" = the organization's logo (Notification appearance), "sf:<SF
	// Symbol>" or "icon:<id>" (icon library).
	Icon string `json:"icon,omitempty"`
	// Style: "alert" (default) or "toast" (compact, like a notification).
	// Position: one of PopupPositions ("" = center for alerts, top_right
	// for toasts). Message (Body) may use Markdown.
	Style    string `json:"style,omitempty"`
	Position string `json:"position,omitempty"`
	// RepeatHours: 1..720 (default 24).
	RepeatHours int       `json:"repeat_hours"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Status, maintained by the evaluator.
	LastRunAt *time.Time `json:"last_run_at,omitempty"`
	Failing   int        `json:"failing"`  // computers in scope failing the check at the last run
	Sent      int        `json:"sent"`     // popups queued in total
	NoAgent   int        `json:"no_agent"` // failing computers without an Ordinode Agent at the last run
}

// Popup styles.
const (
	PopupStyleAlert = "alert"
	PopupStyleToast = "toast"
)

// PopupPositions are where a popup can appear (on the display the user is
// working on). Alerts default to center, toasts to top_right.
var PopupPositions = []string{"top_right", "top_left", "bottom_right", "bottom_left", "top", "bottom", "left", "right", "center"}

// Icon library limits.
const (
	MaxPopupIcons     = 100
	MaxPopupIconBytes = 256 << 10
	MaxPopupIconSide  = 1024
)

// PopupIcon is an image in the icon library (PNG or JPEG), used for popups
// and the organization logo. Agents download it by SHA-256 from
// /agent/download/icons/<sha256> (public, content-addressed).
type PopupIcon struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	SHA256      string    `json:"sha256"`
	ContentType string    `json:"content_type"`
	Size        int       `json:"size"`
	Width       int       `json:"width"`
	Height      int       `json:"height"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	URL         string    `json:"url"` // /agent/download/icons/<sha256>
}

// AddPopupIconRequest is the body of POST /popup-icons (Data: base64 PNG or
// JPEG, at most MaxPopupIconBytes, at most MaxPopupIconSide pixels a side).
type AddPopupIconRequest struct {
	Name string `json:"name"`
	Data string `json:"data"`
}

// PopupPreview is who a rule would reach now.
type PopupPreview struct {
	Failing   int           `json:"failing"`
	WithAgent int           `json:"with_agent"`
	NoAgent   int           `json:"no_agent"`
	Computers []GroupMember `json:"computers"` // at most 200, with agents first
	Title     string        `json:"title"`     // with placeholders filled for the first computer
	Body      string        `json:"body"`
}

// PopupSendResult is the outcome of sending a rule now.
type PopupSendResult struct {
	Queued  int `json:"queued"`
	NoAgent int `json:"no_agent"`
	Failed  int `json:"failed"`
}

// PopupService manages computer groups and popup rules.
type PopupService interface {
	ListGroups(ctx context.Context) ([]ComputerGroup, error)
	GetGroup(ctx context.Context, id string) (*ComputerGroup, error)
	SaveGroup(ctx context.Context, g ComputerGroup) (*ComputerGroup, error) // empty ID creates
	DeleteGroup(ctx context.Context, id string) error
	GroupMembers(ctx context.Context, id string) ([]GroupMember, error)

	ListRules(ctx context.Context) ([]PopupRule, error)
	SaveRule(ctx context.Context, r PopupRule) (*PopupRule, error) // empty ID creates
	DeleteRule(ctx context.Context, id string) error
	Preview(ctx context.Context, r PopupRule) (*PopupPreview, error)
	// SendNow queues the rule's popup for every failing computer with an
	// agent, ignoring RepeatHours (the rule need not be saved or enabled).
	SendNow(ctx context.Context, r PopupRule) (*PopupSendResult, error)
	// Evaluate runs every enabled rule once (the background loop).
	Evaluate(ctx context.Context) error

	ListIcons(ctx context.Context) ([]PopupIcon, error)
	AddIcon(ctx context.Context, req AddPopupIconRequest) (*PopupIcon, error)
	DeleteIcon(ctx context.Context, id string) error
	// IconImage returns an icon's bytes and content type by SHA-256
	// (ErrNotFound when no icon has it).
	IconImage(ctx context.Context, sha256 string) ([]byte, string, error)
}
