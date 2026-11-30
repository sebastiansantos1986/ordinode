package feeds

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// URLs are the feed endpoints. Tests point them at an httptest server.
type URLs struct {
	SOFA        []string // tried in order
	MSRCUpdates string
	KEV         string
}

// DefaultURLs returns the production endpoints.
func DefaultURLs() URLs {
	return URLs{
		SOFA: []string{
			"https://sofafeed.macadmins.io/v1/macos_data_feed.json",
			"https://raw.githubusercontent.com/macadmins/sofa/main/v1/macos_data_feed.json",
		},
		MSRCUpdates: "https://api.msrc.microsoft.com/cvrf/v3.0/updates",
		KEV:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	}
}

// StateStore is the subset of core.FleetStore the feeds use.
type StateStore interface {
	GetFeedState(ctx context.Context, kind core.FeedKind) (*core.FeedState, error)
	PutFeedState(ctx context.Context, s *core.FeedState) error
}

// Config configures New.
type Config struct {
	// Enabled false: every capability is "disabled", Refresh is a no-op and
	// nothing ever touches the network (config posture_cve_feeds=false).
	Enabled bool
	Store   StateStore   // nil -> state kept in memory only
	HTTP    *http.Client // nil -> client with a 180s timeout
	URLs    URLs         // zero -> DefaultURLs()
	// MSRCMonths: monthly MSRC documents indexed (1..36, 0 -> 12).
	MSRCMonths int
	// RefreshInterval: 0 -> 24h, minimum 1h.
	RefreshInterval time.Duration
	UserAgent       string     // "" -> "Ordinode (+https://github.com/sebastiansantos1986/ordinode)"
	Clock           core.Clock // nil -> core.SystemClock{}
	Log             *slog.Logger
}

// Service implements core.FeedService.
type Service struct {
	cfg Config
}

var _ core.FeedService = (*Service)(nil)

// New validates cfg (ErrInvalid for MSRCMonths outside 0..36).
func New(cfg Config) (*Service, error) { return nil, core.ErrNotImplemented }

// Load restores persisted state from Config.Store (call once at startup,
// before the first Refresh). Missing state is not an error.
func (s *Service) Load(ctx context.Context) error { return core.ErrNotImplemented }

// Refresh implements core.FeedService.
func (s *Service) Refresh(ctx context.Context, force bool) error { return core.ErrNotImplemented }

// Due implements core.FeedService.
func (s *Service) Due() bool { return false }

// Refreshing implements core.FeedService.
func (s *Service) Refreshing() bool { return false }

// Progress implements core.FeedService.
func (s *Service) Progress() string { return "" }

// Statuses implements core.FeedService.
func (s *Service) Statuses(ctx context.Context) ([]core.FeedStatus, error) {
	return nil, core.ErrNotImplemented
}

// Ready implements core.FeedService.
func (s *Service) Ready() bool { return false }

// Baselines implements core.FeedService.
func (s *Service) Baselines() core.OSBaselines { return core.OSBaselines{} }

// OSVulnerabilities implements core.FeedService.
func (s *Service) OSVulnerabilities(platform, osName, osVersion string) []core.Vulnerability {
	return nil
}

// KEV implements core.FeedService.
func (s *Service) KEV(cve string) (core.KEVEntry, bool) { return core.KEVEntry{}, false }
