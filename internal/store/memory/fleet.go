// Architect stubs for core.FleetStore (PatchOps merge). OWNER: store+migrations
// module (see docs/merge-patchops.md, module M5). Replace every stub with the
// real in-memory implementation (same locking, deep-copy and ordering rules as
// the MDM tables) and extend DeleteDevice with the FleetStore cascades.
package memory

import (
	"context"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var _ core.FleetStore = (*Store)(nil)

// ListDevicesBySerial implements core.FleetStore (architect stub; store module).
func (*Store) ListDevicesBySerial(_ context.Context, _ core.Platform, _ string) ([]core.Device, error) {
	return nil, core.ErrNotImplemented
}

// CreateAgentToken implements core.FleetStore (architect stub; store module).
func (*Store) CreateAgentToken(_ context.Context, _ *core.AgentEnrollmentToken) error {
	return core.ErrNotImplemented
}

// GetAgentToken implements core.FleetStore (architect stub; store module).
func (*Store) GetAgentToken(_ context.Context, _ string) (*core.AgentEnrollmentToken, error) {
	return nil, core.ErrNotImplemented
}

// GetAgentTokenBySecretHash implements core.FleetStore (architect stub; store module).
func (*Store) GetAgentTokenBySecretHash(_ context.Context, _ string) (*core.AgentEnrollmentToken, error) {
	return nil, core.ErrNotImplemented
}

// ListAgentTokens implements core.FleetStore (architect stub; store module).
func (*Store) ListAgentTokens(_ context.Context, _ core.Page) ([]core.AgentEnrollmentToken, error) {
	return nil, core.ErrNotImplemented
}

// RevokeAgentToken implements core.FleetStore (architect stub; store module).
func (*Store) RevokeAgentToken(_ context.Context, _ string, _ time.Time) error {
	return core.ErrNotImplemented
}

// ConsumeAgentToken implements core.FleetStore (architect stub; store module).
func (*Store) ConsumeAgentToken(_ context.Context, _ string, _ time.Time) error {
	return core.ErrNotImplemented
}

// ReleaseAgentToken implements core.FleetStore (architect stub; store module).
func (*Store) ReleaseAgentToken(_ context.Context, _ string) error {
	return core.ErrNotImplemented
}

// CreateAgent implements core.FleetStore (architect stub; store module).
func (*Store) CreateAgent(_ context.Context, _ *core.Agent) error {
	return core.ErrNotImplemented
}

// GetAgent implements core.FleetStore (architect stub; store module).
func (*Store) GetAgent(_ context.Context, _ string) (*core.Agent, error) {
	return nil, core.ErrNotImplemented
}

// GetAgentByCertFingerprint implements core.FleetStore (architect stub; store module).
func (*Store) GetAgentByCertFingerprint(_ context.Context, _ string) (*core.Agent, error) {
	return nil, core.ErrNotImplemented
}

// UpdateAgent implements core.FleetStore (architect stub; store module).
func (*Store) UpdateAgent(_ context.Context, _ *core.Agent) error {
	return core.ErrNotImplemented
}

// TouchAgent implements core.FleetStore (architect stub; store module).
func (*Store) TouchAgent(_ context.Context, _ string, _ time.Time) error {
	return core.ErrNotImplemented
}

// ListAgents implements core.FleetStore (architect stub; store module).
func (*Store) ListAgents(_ context.Context, _ core.AgentFilter) ([]core.Agent, error) {
	return nil, core.ErrNotImplemented
}

// DeleteAgent implements core.FleetStore (architect stub; store module).
func (*Store) DeleteAgent(_ context.Context, _ string) error {
	return core.ErrNotImplemented
}

// ReplaceSourceRecords implements core.FleetStore (architect stub; store module).
func (*Store) ReplaceSourceRecords(_ context.Context, _ core.SourceKind, _ []core.SourceRecord) error {
	return core.ErrNotImplemented
}

// ListSourceRecords implements core.FleetStore (architect stub; store module).
func (*Store) ListSourceRecords(_ context.Context, _ core.SourceKind) ([]core.SourceRecord, error) {
	return nil, core.ErrNotImplemented
}

// GetSourceState implements core.FleetStore (architect stub; store module).
func (*Store) GetSourceState(_ context.Context, _ core.SourceKind) (*core.SourceState, error) {
	return nil, core.ErrNotImplemented
}

// PutSourceState implements core.FleetStore (architect stub; store module).
func (*Store) PutSourceState(_ context.Context, _ *core.SourceState) error {
	return core.ErrNotImplemented
}

// GetFeedState implements core.FleetStore (architect stub; store module).
func (*Store) GetFeedState(_ context.Context, _ core.FeedKind) (*core.FeedState, error) {
	return nil, core.ErrNotImplemented
}

// PutFeedState implements core.FleetStore (architect stub; store module).
func (*Store) PutFeedState(_ context.Context, _ *core.FeedState) error {
	return core.ErrNotImplemented
}

// CreateCatalogEntry implements core.FleetStore (architect stub; store module).
func (*Store) CreateCatalogEntry(_ context.Context, _ *core.CatalogEntry) error {
	return core.ErrNotImplemented
}

// GetCatalogEntry implements core.FleetStore (architect stub; store module).
func (*Store) GetCatalogEntry(_ context.Context, _ string) (*core.CatalogEntry, error) {
	return nil, core.ErrNotImplemented
}

// GetCatalogEntryByIdentity implements core.FleetStore (architect stub; store module).
func (*Store) GetCatalogEntryByIdentity(_ context.Context, _ string) (*core.CatalogEntry, error) {
	return nil, core.ErrNotImplemented
}

// UpdateCatalogEntry implements core.FleetStore (architect stub; store module).
func (*Store) UpdateCatalogEntry(_ context.Context, _ *core.CatalogEntry) error {
	return core.ErrNotImplemented
}

// DeleteCatalogEntry implements core.FleetStore (architect stub; store module).
func (*Store) DeleteCatalogEntry(_ context.Context, _ string) error {
	return core.ErrNotImplemented
}

// ListCatalogEntries implements core.FleetStore (architect stub; store module).
func (*Store) ListCatalogEntries(_ context.Context) ([]core.CatalogEntry, error) {
	return nil, core.ErrNotImplemented
}

// CreateRemediation implements core.FleetStore (architect stub; store module).
func (*Store) CreateRemediation(_ context.Context, _ *core.Remediation) error {
	return core.ErrNotImplemented
}

// ListRemediations implements core.FleetStore (architect stub; store module).
func (*Store) ListRemediations(_ context.Context, _ core.RemediationFilter) ([]core.Remediation, error) {
	return nil, core.ErrNotImplemented
}

// CreateUpdatePlan implements core.FleetStore (architect stub; store module).
func (*Store) CreateUpdatePlan(_ context.Context, _ *core.UpdatePlan) error {
	return core.ErrNotImplemented
}

// GetUpdatePlan implements core.FleetStore (architect stub; store module).
func (*Store) GetUpdatePlan(_ context.Context, _ string) (*core.UpdatePlan, error) {
	return nil, core.ErrNotImplemented
}

// UpdateUpdatePlan implements core.FleetStore (architect stub; store module).
func (*Store) UpdateUpdatePlan(_ context.Context, _ *core.UpdatePlan) error {
	return core.ErrNotImplemented
}

// DeleteUpdatePlan implements core.FleetStore (architect stub; store module).
func (*Store) DeleteUpdatePlan(_ context.Context, _ string) error {
	return core.ErrNotImplemented
}

// ListUpdatePlans implements core.FleetStore (architect stub; store module).
func (*Store) ListUpdatePlans(_ context.Context) ([]core.UpdatePlan, error) {
	return nil, core.ErrNotImplemented
}

// CreateNotification implements core.FleetStore (architect stub; store module).
func (*Store) CreateNotification(_ context.Context, _ *core.AgentNotification) error {
	return core.ErrNotImplemented
}

// GetNotification implements core.FleetStore (architect stub; store module).
func (*Store) GetNotification(_ context.Context, _ string) (*core.AgentNotification, error) {
	return nil, core.ErrNotImplemented
}

// UpdateNotification implements core.FleetStore (architect stub; store module).
func (*Store) UpdateNotification(_ context.Context, _ *core.AgentNotification) error {
	return core.ErrNotImplemented
}

// ListNotifications implements core.FleetStore (architect stub; store module).
func (*Store) ListNotifications(_ context.Context, _ core.NotificationFilter) ([]core.AgentNotification, error) {
	return nil, core.ErrNotImplemented
}

// AddNotificationAction implements core.FleetStore (architect stub; store module).
func (*Store) AddNotificationAction(_ context.Context, _ *core.NotificationAction) error {
	return core.ErrNotImplemented
}

// GetNotificationAction implements core.FleetStore (architect stub; store module).
func (*Store) GetNotificationAction(_ context.Context, _ string) (*core.NotificationAction, error) {
	return nil, core.ErrNotImplemented
}

// ListNotificationActions implements core.FleetStore (architect stub; store module).
func (*Store) ListNotificationActions(_ context.Context, _ core.NotificationActionFilter) ([]core.NotificationAction, error) {
	return nil, core.ErrNotImplemented
}

// GetSetting implements core.FleetStore (architect stub; store module).
func (*Store) GetSetting(_ context.Context, _ string) ([]byte, error) {
	return nil, core.ErrNotImplemented
}

// PutSetting implements core.FleetStore (architect stub; store module).
func (*Store) PutSetting(_ context.Context, _ string, _ []byte, _ time.Time) error {
	return core.ErrNotImplemented
}

// PutMetricPoint implements core.FleetStore (architect stub; store module).
func (*Store) PutMetricPoint(_ context.Context, _ core.MetricPoint) error {
	return core.ErrNotImplemented
}

// ListMetricPoints implements core.FleetStore (architect stub; store module).
func (*Store) ListMetricPoints(_ context.Context, series, _ string) ([]core.MetricPoint, error) {
	return nil, core.ErrNotImplemented
}

// PruneMetricPoints implements core.FleetStore (architect stub; store module).
func (*Store) PruneMetricPoints(_ context.Context, _ string, _ int) error {
	return core.ErrNotImplemented
}

// DeleteMetricSeries implements core.FleetStore (architect stub; store module).
func (*Store) DeleteMetricSeries(_ context.Context, _ string) error {
	return core.ErrNotImplemented
}
