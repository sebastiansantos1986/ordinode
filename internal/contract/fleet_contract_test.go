package contract

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/agentapi"
	"github.com/sebastiansantos1986/ordinode/internal/agentinstall"
	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/crowdstrike"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/intune"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/jamf"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/feeds"
	"github.com/sebastiansantos1986/ordinode/internal/patching"
	"github.com/sebastiansantos1986/ordinode/internal/posture"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
	"github.com/sebastiansantos1986/ordinode/internal/store/postgres"
)

// PatchOps merge contracts (docs/merge-patchops.md). OWNER: architect.

// Interfaces.
var (
	_ core.FleetStore = (*memory.Store)(nil)
	_ core.FleetStore = (*postgres.Store)(nil)
	_ core.FullStore  = (*memory.Store)(nil)
	_ core.FullStore  = (*postgres.Store)(nil)

	_ feeds.StateStore         = core.FullStore(nil)
	_ posture.Store            = core.FullStore(nil)
	_ patching.Store           = core.FullStore(nil)
	_ connectors.Store         = core.FullStore(nil)
	_ core.FeedService         = (*feeds.Service)(nil)
	_ core.PostureService      = (*posture.Service)(nil)
	_ core.PatchService        = (*patching.Service)(nil)
	_ core.SourceService       = (*connectors.Service)(nil)
	_ core.SourceConnector     = (*intune.Connector)(nil)
	_ core.GroupResolver       = (*intune.Connector)(nil)
	_ core.SourceConnector     = (*jamf.Connector)(nil)
	_ core.SourceConnector     = (*crowdstrike.Connector)(nil)
	_ core.AgentService        = (*agentapi.Service)(nil)
	_ core.AgentDeployer       = (*agentapi.Service)(nil)
	_ core.EnrollmentHook      = (*agentapi.Service)(nil)
	_ http.Handler             = (*agentapi.Handler)(nil)
	_ core.NotificationService = (*agentapi.Service)(nil)
)

// Constructors and pure functions.
var (
	_ func(feeds.Config) (*feeds.Service, error)              = feeds.New
	_ func(context.Context) error                             = (*feeds.Service)(nil).Load
	_ func([]byte) (feeds.SOFAData, error)                    = feeds.ParseSOFA
	_ func(string, feeds.SOFAData) []feeds.MacCVE             = feeds.MacCVEsFor
	_ func([]byte) ([]feeds.MSRCRow, error)                   = feeds.ParseCVRF
	_ func(...[]feeds.MSRCRow) feeds.MSRCIndex                = feeds.IndexMSRC
	_ func(string, feeds.MSRCIndex) []feeds.WindowsCVE        = feeds.WindowsCVEsFor
	_ func([]byte) (map[string]core.KEVEntry, error)          = feeds.ParseKEV
	_ func([]byte, time.Time, int) ([]feeds.MSRCMonth, error) = feeds.ParseMSRCUpdates

	_ func(string) (query.Query, error)                          = query.Parse
	_ func(string, string) (*query.Clause, error)                = query.ParseEntityClause
	_ func(query.Query, []core.FleetDevice, time.Time) []int     = query.Run
	_ func(*query.Clause, core.SourceApp, time.Time) bool        = query.MatchApp
	_ func(query.Query, *core.FleetDevice, time.Time) bool       = query.MatchDevice
	_ func(*core.FleetDevice, string, time.Time) (string, error) = query.GroupValue
	_ func() map[string]core.QueryEntity                         = query.Reference
	_ func([]string) []core.GroupCondition                       = query.ReferencedGroups

	_ func(posture.Config) (*posture.Service, error)                               = posture.NewService
	_ func([]core.SourceRecord, posture.Input) (*core.PostureSnapshot, error)      = posture.Compute
	_ func([]core.SourceRecord, map[string]string) []core.FleetDevice              = posture.Merge
	_ func([]core.Device, map[string][]core.InventorySnapshot) []core.SourceRecord = posture.MDMRecords
	_ func([]core.Agent, map[string]*core.InventorySnapshot) []core.SourceRecord   = posture.AgentRecords
	_ func(core.SoftwareRule) (core.SoftwareRule, error)                           = posture.SanitizeSoftwareRule
	_ func(core.SoftwareRule, *core.FleetDevice, time.Time) core.RuleResult        = posture.EvaluateSoftwareRule
	_ func(core.TrackedPatch, *core.FleetDevice) core.PatchState                   = posture.EvaluateTrackedPatch
	_ func(core.Dashboard) (core.Dashboard, error)                                 = posture.SanitizeDashboard
	_ func(*core.FleetDevice) core.FleetDeviceSummary                              = posture.Summarize

	_ func(patching.Config) (*patching.Service, error)                                                       = patching.NewService
	_ func(*core.FleetDevice, []core.CatalogEntry) ([]core.Finding, core.DevicePatchSummary)                 = patching.Assess
	_ func(core.UpdatePlan) (core.UpdatePlan, error)                                                         = patching.SanitizeUpdatePlan
	_ func(core.UpdatePlan, []core.FleetDevice, time.Time, *time.Location) (*core.UpdatePlanProgress, error) = patching.EvaluateUpdatePlan

	_ func(connectors.Config) (*connectors.Service, error)     = connectors.NewService
	_ func(context.Context) func()                             = (*connectors.Service)(nil).Start
	_ func(intune.Config) (*intune.Connector, error)           = intune.New
	_ func(jamf.Config) (*jamf.Connector, error)               = jamf.New
	_ func(crowdstrike.Config) (*crowdstrike.Connector, error) = crowdstrike.New

	_ func(agentapi.ServiceConfig) (*agentapi.Service, error) = agentapi.NewService
	_ func(agentapi.HandlerConfig) (*agentapi.Handler, error) = agentapi.NewHandler
	_ func(*http.ServeMux)                                    = (*agentapi.Handler)(nil).Register

	_ func(core.AgentPackage) error                                            = agentinstall.ValidatePackage
	_ func(string, core.CommandType, core.AgentInstallRequest) ([]byte, error) = agentinstall.ApplePayload
	_ func(core.AgentInstallRequest) ([]core.WindowsOp, error)                 = agentinstall.WindowsOps

	_ func(core.PostureService, context.Context, io.Writer) error = core.PostureService.ExportCSV
)
