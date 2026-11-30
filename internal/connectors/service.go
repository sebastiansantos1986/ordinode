package connectors

import (
	"context"
	"log/slog"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Store is the subset of core.FleetStore the source service uses.
type Store interface {
	ReplaceSourceRecords(ctx context.Context, source core.SourceKind, records []core.SourceRecord) error
	ListSourceRecords(ctx context.Context, source core.SourceKind) ([]core.SourceRecord, error)
	GetSourceState(ctx context.Context, source core.SourceKind) (*core.SourceState, error)
	PutSourceState(ctx context.Context, s *core.SourceState) error
}

// Config configures NewService.
type Config struct {
	Store Store // required
	// Connectors are the configured sources (at most one per kind).
	// Unconfigured kinds are reported as not_configured.
	Connectors []core.SourceConnector
	Interval   time.Duration // 0 -> 30m; minimum 5m
	RetryAfter time.Duration // after a failure; 0 -> 5m
	// OnSynced is called after a source stored new records (may be nil).
	OnSynced func(source core.SourceKind)
	Clock    core.Clock
	Log      *slog.Logger
}

// Service implements core.SourceService.
type Service struct {
	cfg Config
}

var _ core.SourceService = (*Service)(nil)

// NewService validates cfg (Store required; duplicate kinds -> ErrInvalid).
func NewService(cfg Config) (*Service, error) { return nil, core.ErrNotImplemented }

// Start loads stored records/states and runs the background scheduler
// until ctx is canceled or the returned stop function is called (stop waits
// for running syncs to observe cancellation).
func (s *Service) Start(ctx context.Context) (stop func()) { return func() {} }

// Statuses implements core.SourceService.
func (s *Service) Statuses(ctx context.Context) ([]core.SourceStatus, error) {
	return nil, core.ErrNotImplemented
}

// Status implements core.SourceService.
func (s *Service) Status(ctx context.Context, source core.SourceKind) (*core.SourceStatus, error) {
	return nil, core.ErrNotImplemented
}

// Sync implements core.SourceService.
func (s *Service) Sync(ctx context.Context, req core.SyncRequest) error {
	return core.ErrNotImplemented
}

// Syncing implements core.SourceService.
func (s *Service) Syncing() bool { return false }

// Records implements core.SourceService.
func (s *Service) Records(ctx context.Context) ([]core.SourceRecord, error) {
	return nil, core.ErrNotImplemented
}

// UserGroups implements core.SourceService.
func (s *Service) UserGroups(ctx context.Context, wanted []core.GroupCondition) (core.UserGroups, error) {
	return nil, core.ErrNotImplemented
}
