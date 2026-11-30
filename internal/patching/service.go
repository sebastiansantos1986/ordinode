package patching

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Store is the subset of core.FleetStore the patching service uses.
type Store interface {
	CreateCatalogEntry(ctx context.Context, e *core.CatalogEntry) error
	GetCatalogEntry(ctx context.Context, id string) (*core.CatalogEntry, error)
	GetCatalogEntryByIdentity(ctx context.Context, identity string) (*core.CatalogEntry, error)
	UpdateCatalogEntry(ctx context.Context, e *core.CatalogEntry) error
	DeleteCatalogEntry(ctx context.Context, id string) error
	ListCatalogEntries(ctx context.Context) ([]core.CatalogEntry, error)
	CreateRemediation(ctx context.Context, r *core.Remediation) error
	ListRemediations(ctx context.Context, f core.RemediationFilter) ([]core.Remediation, error)
	CreateUpdatePlan(ctx context.Context, p *core.UpdatePlan) error
	GetUpdatePlan(ctx context.Context, id string) (*core.UpdatePlan, error)
	UpdateUpdatePlan(ctx context.Context, p *core.UpdatePlan) error
	DeleteUpdatePlan(ctx context.Context, id string) error
	ListUpdatePlans(ctx context.Context) ([]core.UpdatePlan, error)
	ListNotificationActions(ctx context.Context, f core.NotificationActionFilter) ([]core.NotificationAction, error)
	ListInventorySnapshots(ctx context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error)
	PutMetricPoint(ctx context.Context, p core.MetricPoint) error
	ListMetricPoints(ctx context.Context, series, since string) ([]core.MetricPoint, error)
	PruneMetricPoints(ctx context.Context, series string, keep int) error
	DeleteMetricSeries(ctx context.Context, series string) error
}

// Config configures NewService.
type Config struct {
	Store        Store               // required
	Posture      core.PostureService // required (device data)
	Audit        core.AuditService   // nil = not audited (tests)
	Organization string              // evidence report header (config org_name)
	Location     *time.Location      // calendar of plan days (nil -> time.Local)
	Clock        core.Clock
	IDs          core.IDGenerator
	Log          *slog.Logger
}

// Service implements core.PatchService.
type Service struct {
	cfg Config
}

var _ core.PatchService = (*Service)(nil)

// NewService validates cfg (Store and Posture required -> ErrInvalid).
func NewService(cfg Config) (*Service, error) { return nil, core.ErrNotImplemented }

// ListCatalog implements core.PatchService.
func (s *Service) ListCatalog(ctx context.Context) ([]core.CatalogEntry, error) {
	return nil, core.ErrNotImplemented
}

// SaveCatalogEntry implements core.PatchService.
func (s *Service) SaveCatalogEntry(ctx context.Context, in core.CatalogInput) (*core.CatalogEntry, error) {
	return nil, core.ErrNotImplemented
}

// DeleteCatalogEntry implements core.PatchService.
func (s *Service) DeleteCatalogEntry(ctx context.Context, id string) error {
	return core.ErrNotImplemented
}

// Findings implements core.PatchService.
func (s *Service) Findings(ctx context.Context, f core.FindingFilter) ([]core.Finding, error) {
	return nil, core.ErrNotImplemented
}

// DevicePatches implements core.PatchService.
func (s *Service) DevicePatches(ctx context.Context, deviceID string) (*core.DevicePatchReport, error) {
	return nil, core.ErrNotImplemented
}

// CreateRemediation implements core.PatchService.
func (s *Service) CreateRemediation(ctx context.Context, req core.CreateRemediationRequest) (*core.Remediation, error) {
	return nil, core.ErrNotImplemented
}

// ListRemediations implements core.PatchService.
func (s *Service) ListRemediations(ctx context.Context, f core.RemediationFilter) ([]core.Remediation, error) {
	return nil, core.ErrNotImplemented
}

// UpdatePlans implements core.PatchService.
func (s *Service) UpdatePlans(ctx context.Context) (*core.UpdatePlansData, error) {
	return nil, core.ErrNotImplemented
}

// UpdatePlan implements core.PatchService.
func (s *Service) UpdatePlan(ctx context.Context, id string, withMembers bool) (*core.UpdatePlanProgress, error) {
	return nil, core.ErrNotImplemented
}

// SaveUpdatePlan implements core.PatchService.
func (s *Service) SaveUpdatePlan(ctx context.Context, p core.UpdatePlan) (*core.UpdatePlan, error) {
	return nil, core.ErrNotImplemented
}

// PreviewUpdatePlan implements core.PatchService.
func (s *Service) PreviewUpdatePlan(ctx context.Context, p core.UpdatePlan) (*core.UpdatePlanProgress, error) {
	return nil, core.ErrNotImplemented
}

// DeleteUpdatePlan implements core.PatchService.
func (s *Service) DeleteUpdatePlan(ctx context.Context, id string) error {
	return core.ErrNotImplemented
}

// PlanMembersCSV implements core.PatchService.
func (s *Service) PlanMembersCSV(ctx context.Context, id string, w io.Writer) error {
	return core.ErrNotImplemented
}

// Evidence implements core.PatchService.
func (s *Service) Evidence(ctx context.Context, req core.EvidenceRequest) (*core.EvidenceReport, error) {
	return nil, core.ErrNotImplemented
}

// EvidenceCSV implements core.PatchService.
func (s *Service) EvidenceCSV(ctx context.Context, req core.EvidenceRequest, w io.Writer) error {
	return core.ErrNotImplemented
}
