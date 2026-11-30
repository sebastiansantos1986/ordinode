package posture

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Store is the subset of core.FullStore the posture service reads/writes.
type Store interface {
	ListDevices(ctx context.Context, f core.DeviceFilter) ([]core.Device, error)
	ListInventorySnapshots(ctx context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error)
	ListAgents(ctx context.Context, f core.AgentFilter) ([]core.Agent, error)
	ListCatalogEntries(ctx context.Context) ([]core.CatalogEntry, error)
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
	PutMetricPoint(ctx context.Context, p core.MetricPoint) error
	ListMetricPoints(ctx context.Context, series, since string) ([]core.MetricPoint, error)
	PruneMetricPoints(ctx context.Context, series string, keep int) error
}

// Config configures NewService.
type Config struct {
	Store    Store                // required
	Sources  core.SourceService   // nil = no external sources
	Feeds    core.FeedService     // nil = no public feeds
	Audit    core.AuditService    // nil = not audited (tests)
	Settings core.PostureSettings // zero fields -> defaults (14 days, 30 min, build 22000)
	// Location is the calendar of daily history points (nil -> time.Local).
	Location *time.Location
	Clock    core.Clock // nil -> core.SystemClock{}
	IDs      core.IDGenerator
	Log      *slog.Logger
}

// Service implements core.PostureService.
type Service struct {
	cfg Config
}

var _ core.PostureService = (*Service)(nil)

// NewService validates cfg (Store required -> ErrInvalid).
func NewService(cfg Config) (*Service, error) { return nil, core.ErrNotImplemented }

// Invalidate drops the cached snapshot (called by the server after a source
// sync or feed refresh finishes).
func (s *Service) Invalidate() {}

// Snapshot implements core.PostureService.
func (s *Service) Snapshot(ctx context.Context, fresh bool) (*core.PostureSnapshot, error) {
	return nil, core.ErrNotImplemented
}

// Overview implements core.PostureService.
func (s *Service) Overview(ctx context.Context) (*core.PostureOverview, error) {
	return nil, core.ErrNotImplemented
}

// Device implements core.PostureService.
func (s *Service) Device(ctx context.Context, id string) (*core.FleetDevice, error) {
	return nil, core.ErrNotImplemented
}

// ExportCSV implements core.PostureService.
func (s *Service) ExportCSV(ctx context.Context, w io.Writer) error { return core.ErrNotImplemented }

// Vulnerabilities implements core.PostureService.
func (s *Service) Vulnerabilities(ctx context.Context) (*core.VulnerabilityReport, error) {
	return nil, core.ErrNotImplemented
}

// Query implements core.PostureService.
func (s *Service) Query(ctx context.Context, req core.QueryRequest) (*core.QueryResult, error) {
	return nil, core.ErrNotImplemented
}

// Parse implements core.PostureService.
func (s *Service) Parse(ctx context.Context, q string) (*core.QueryParse, error) {
	return nil, core.ErrNotImplemented
}

// Config implements core.PostureService.
func (s *Service) Config(ctx context.Context) (*core.FleetConfigSummary, error) {
	return nil, core.ErrNotImplemented
}

// SaveSoftwareRules implements core.PostureService.
func (s *Service) SaveSoftwareRules(ctx context.Context, rules []core.SoftwareRule) ([]core.SoftwareRule, error) {
	return nil, core.ErrNotImplemented
}

// PreviewSoftwareRule implements core.PostureService.
func (s *Service) PreviewSoftwareRule(ctx context.Context, rule core.SoftwareRule) (*core.RulePreview, error) {
	return nil, core.ErrNotImplemented
}

// SaveTrackedPatches implements core.PostureService.
func (s *Service) SaveTrackedPatches(ctx context.Context, p []core.TrackedPatch) ([]core.TrackedPatch, error) {
	return nil, core.ErrNotImplemented
}

// ListDashboards implements core.PostureService.
func (s *Service) ListDashboards(ctx context.Context) ([]core.DashboardRef, error) {
	return nil, core.ErrNotImplemented
}

// SaveDashboard implements core.PostureService.
func (s *Service) SaveDashboard(ctx context.Context, d core.Dashboard) (*core.Dashboard, error) {
	return nil, core.ErrNotImplemented
}

// DeleteDashboard implements core.PostureService.
func (s *Service) DeleteDashboard(ctx context.Context, id string) error {
	return core.ErrNotImplemented
}

// DashboardData implements core.PostureService.
func (s *Service) DashboardData(ctx context.Context, id string) (*core.DashboardData, error) {
	return nil, core.ErrNotImplemented
}
