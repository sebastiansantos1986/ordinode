package core

import (
	"context"
	"time"
)

// FleetStore is the persistence contract for the features ported from
// PatchOps. It is a SEPARATE interface from Store (so existing hand-written
// Store fakes keep compiling); the real stores (internal/store/memory and
// internal/store/postgres) implement both, and FullStore is what the server
// passes to the new services. Every general rule of Store applies (copies in
// and out, ErrNotFound / ErrConflict, UTC timestamps, List* normalize Page
// and never return ErrNotFound).
//
// Cascades: deleting a Device (Store.DeleteDevice) also deletes its agents,
// agent notifications and notification actions, and remediations whose
// DeviceID equals the Device.ID. Source records, catalog entries, update
// plans, settings, metric points and feed states are independent.
type FleetStore interface {
	// --- Device correlation ---

	// ListDevicesBySerial returns devices of platform whose
	// NormalizeSerial(SerialNumber) equals NormalizeSerial(serial), newest
	// UpdatedAt first. Empty result (not ErrNotFound) when none, and always
	// empty when NormalizeSerial(serial) == "".
	ListDevicesBySerial(ctx context.Context, platform Platform, serial string) ([]Device, error)

	// --- Agent enrollment tokens ---

	// CreateAgentToken: ErrConflict on duplicate ID or SecretHash.
	CreateAgentToken(ctx context.Context, t *AgentEnrollmentToken) error
	GetAgentToken(ctx context.Context, id string) (*AgentEnrollmentToken, error)
	GetAgentTokenBySecretHash(ctx context.Context, secretHash string) (*AgentEnrollmentToken, error)
	// ListAgentTokens orders by CreatedAt descending, then ID.
	ListAgentTokens(ctx context.Context, p Page) ([]AgentEnrollmentToken, error)
	// RevokeAgentToken sets RevokedAt = at if not already revoked.
	RevokeAgentToken(ctx context.Context, id string, at time.Time) error
	// ConsumeAgentToken atomically checks validity at `at` (not revoked,
	// at < ExpiresAt, MaxUses == 0 || Uses < MaxUses) and increments Uses,
	// setting LastUsedAt. ErrNotFound if absent, ErrTokenInvalid if invalid.
	ConsumeAgentToken(ctx context.Context, id string, at time.Time) error
	// ReleaseAgentToken gives back one use (Uses--, not below 0).
	ReleaseAgentToken(ctx context.Context, id string) error

	// --- Agents ---

	// CreateAgent: ErrConflict on duplicate ID or non-empty CertFingerprint;
	// ErrNotFound if DeviceID does not exist.
	CreateAgent(ctx context.Context, a *Agent) error
	GetAgent(ctx context.Context, id string) (*Agent, error)
	// GetAgentByCertFingerprint looks up the CURRENT certificate fingerprint
	// (exact); "" -> ErrNotFound.
	GetAgentByCertFingerprint(ctx context.Context, fingerprint string) (*Agent, error)
	// UpdateAgent replaces every mutable column (all but ID, CreatedAt);
	// same uniqueness rules as CreateAgent. DeviceID may change (adoption).
	UpdateAgent(ctx context.Context, a *Agent) error
	// TouchAgent sets LastSeenAt = at (and nothing else).
	TouchAgent(ctx context.Context, id string, at time.Time) error
	ListAgents(ctx context.Context, f AgentFilter) ([]Agent, error)
	DeleteAgent(ctx context.Context, id string) error

	// --- External source records and sync state ---

	// ReplaceSourceRecords atomically replaces every stored record of source
	// with records (a full snapshot; incremental connectors merge in memory
	// first). ErrInvalid if source is not External(). Records whose Source
	// differs from source are rejected with ErrInvalid.
	ReplaceSourceRecords(ctx context.Context, source SourceKind, records []SourceRecord) error
	// ListSourceRecords returns the records of source, or of every external
	// source when source == "", ordered by (Source, SourceID).
	ListSourceRecords(ctx context.Context, source SourceKind) ([]SourceRecord, error)
	// GetSourceState: ErrNotFound if never saved.
	GetSourceState(ctx context.Context, source SourceKind) (*SourceState, error)
	PutSourceState(ctx context.Context, s *SourceState) error

	// --- Public feeds ---

	// GetFeedState: ErrNotFound if never saved.
	GetFeedState(ctx context.Context, kind FeedKind) (*FeedState, error)
	PutFeedState(ctx context.Context, s *FeedState) error

	// --- Patch catalog ---

	// CreateCatalogEntry: ErrConflict on duplicate ID or Identity.
	CreateCatalogEntry(ctx context.Context, e *CatalogEntry) error
	GetCatalogEntry(ctx context.Context, id string) (*CatalogEntry, error)
	GetCatalogEntryByIdentity(ctx context.Context, identity string) (*CatalogEntry, error)
	// UpdateCatalogEntry replaces all columns but ID and CreatedAt.
	UpdateCatalogEntry(ctx context.Context, e *CatalogEntry) error
	DeleteCatalogEntry(ctx context.Context, id string) error
	// ListCatalogEntries orders by Name (case-insensitive), then ID. All rows.
	ListCatalogEntries(ctx context.Context) ([]CatalogEntry, error)

	// --- Remediation drafts ---

	// CreateRemediation: ErrConflict on duplicate ID. DeviceID is a
	// FleetDevice.ID and is NOT a foreign key (external-only devices).
	CreateRemediation(ctx context.Context, r *Remediation) error
	ListRemediations(ctx context.Context, f RemediationFilter) ([]Remediation, error)

	// --- Update plans ---

	// CreateUpdatePlan: ErrConflict on duplicate ID or Name (case-insensitive).
	CreateUpdatePlan(ctx context.Context, p *UpdatePlan) error
	GetUpdatePlan(ctx context.Context, id string) (*UpdatePlan, error)
	// UpdateUpdatePlan replaces all columns but ID and CreatedAt.
	UpdateUpdatePlan(ctx context.Context, p *UpdatePlan) error
	DeleteUpdatePlan(ctx context.Context, id string) error
	// ListUpdatePlans orders by CreatedAt ascending, then ID. All rows.
	ListUpdatePlans(ctx context.Context) ([]UpdatePlan, error)

	// --- Agent notifications ---

	// CreateNotification: ErrNotFound if DeviceID does not exist.
	CreateNotification(ctx context.Context, n *AgentNotification) error
	GetNotification(ctx context.Context, id string) (*AgentNotification, error)
	// UpdateNotification replaces Status, Action, DeliveredAt, AcknowledgedAt.
	UpdateNotification(ctx context.Context, n *AgentNotification) error
	ListNotifications(ctx context.Context, f NotificationFilter) ([]AgentNotification, error)
	// AddNotificationAction: ErrConflict if ActionID exists (idempotency).
	AddNotificationAction(ctx context.Context, a *NotificationAction) error
	GetNotificationAction(ctx context.Context, actionID string) (*NotificationAction, error)
	ListNotificationActions(ctx context.Context, f NotificationActionFilter) ([]NotificationAction, error)

	// --- Settings (JSON values) ---

	// GetSetting: ErrNotFound if unset.
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error

	// --- Daily metric series ---

	// PutMetricPoint upserts (Series, Date).
	PutMetricPoint(ctx context.Context, p MetricPoint) error
	// ListMetricPoints returns the series ordered by Date ascending,
	// restricted to Date >= since when since != "".
	ListMetricPoints(ctx context.Context, series, since string) ([]MetricPoint, error)
	// PruneMetricPoints keeps the newest keep points of series.
	PruneMetricPoints(ctx context.Context, series string, keep int) error
	// DeleteMetricSeries removes every point of series.
	DeleteMetricSeries(ctx context.Context, series string) error
}

// FullStore is the store the server builds: the MDM Store plus FleetStore
// (both implemented by memory.Store and postgres.Store).
type FullStore interface {
	Store
	FleetStore
}

// SourceRecordCounter is implemented by stores that can count a source's
// records without loading them. connectors.Service uses it at start for
// the device count: loading every record (apps and vulnerabilities of the
// whole tenant) only to count them cost hundreds of MB at startup.
type SourceRecordCounter interface {
	CountSourceRecords(ctx context.Context, source SourceKind) (int, error)
}
