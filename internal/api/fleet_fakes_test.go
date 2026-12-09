package api

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Fakes of the PatchOps-merge services. Each returns canned values, records
// the calls it got, and returns err (when set) from every method.

type callLog struct {
	mu    sync.Mutex
	calls []string
}

func (c *callLog) add(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, fmt.Sprintf(format, args...))
}

func (c *callLog) has(s string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.calls {
		if x == s {
			return true
		}
	}
	return false
}

// --- posture ---

type fakePosture struct {
	callLog
	err      error
	queryErr error
	snap     *core.PostureSnapshot // nil = empty
}

func (f *fakePosture) Snapshot(_ context.Context, fresh bool) (*core.PostureSnapshot, error) {
	f.add("Snapshot(%v)", fresh)
	if f.snap != nil {
		return f.snap, f.err
	}
	return &core.PostureSnapshot{}, f.err
}
func (f *fakePosture) Overview(context.Context) (*core.PostureOverview, error) {
	f.add("Overview")
	if f.err != nil {
		return nil, f.err
	}
	return &core.PostureOverview{}, nil
}
func (f *fakePosture) Summary(context.Context) (*core.PostureSummaryView, error) {
	f.add("Summary")
	if f.err != nil {
		return nil, f.err
	}
	return &core.PostureSummaryView{TopRisks: []core.RiskType{{ID: "disk_unencrypted", Count: 3}}}, nil
}
func (f *fakePosture) Devices(_ context.Context, fl core.FleetDeviceFilter) (*core.FleetDevicePage, error) {
	f.add("Devices(%s,%s,%s,%s,%s,%s,%s,%d,%d)", fl.Search, fl.Platform, fl.Risk, fl.Source, fl.Issue, fl.App, fl.AppPlatform, fl.Page.Limit, fl.Page.Offset)
	if f.err != nil {
		return nil, f.err
	}
	next := fl.Page.Offset + 1
	return &core.FleetDevicePage{Items: []core.FleetDeviceSummary{{ID: "fd1"}}, NextOffset: &next, Count: 5, Total: 9}, nil
}
func (f *fakePosture) Device(_ context.Context, id string) (*core.FleetDevice, error) {
	f.add("Device(%s)", id)
	if f.err != nil {
		return nil, f.err
	}
	return &core.FleetDevice{ID: id}, nil
}
func (f *fakePosture) ExportCSV(_ context.Context, w io.Writer) error {
	if f.err != nil {
		return f.err
	}
	_, err := io.WriteString(w, "Device,Score\nmac1,90\n")
	return err
}
func (f *fakePosture) Vulnerabilities(context.Context) (*core.VulnerabilityReport, error) {
	return &core.VulnerabilityReport{}, f.err
}
func (f *fakePosture) DiagnoseVulnerabilities(_ context.Context, req core.VulnDiagnoseRequest) (*core.VulnDiagnosis, error) {
	f.add("Diagnose(%s|%s|%s|%s|%d)", req.Device, req.Product, req.Bucket, req.CVE, req.Limit)
	return &core.VulnDiagnosis{DeviceID: req.Device, Findings: []core.VulnDiagnosisFinding{}}, f.err
}
func (f *fakePosture) Query(_ context.Context, req core.QueryRequest) (*core.QueryResult, error) {
	f.add("Query(%s|%s|%d)", req.Query, req.GroupBy, req.Limit)
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	return &core.QueryResult{}, f.err
}
func (f *fakePosture) Parse(_ context.Context, q string) (*core.QueryParse, error) {
	return &core.QueryParse{OK: true}, f.err
}
func (f *fakePosture) Config(context.Context) (*core.FleetConfigSummary, error) {
	return &core.FleetConfigSummary{}, f.err
}
func (f *fakePosture) SaveSoftwareRules(_ context.Context, rules []core.SoftwareRule) ([]core.SoftwareRule, error) {
	f.add("SaveSoftwareRules(%d)", len(rules))
	return rules, f.err
}
func (f *fakePosture) PreviewSoftwareRule(context.Context, core.SoftwareRule) (*core.RulePreview, error) {
	return &core.RulePreview{}, f.err
}
func (f *fakePosture) SaveTrackedPatches(_ context.Context, p []core.TrackedPatch) ([]core.TrackedPatch, error) {
	return p, f.err
}
func (f *fakePosture) ListDashboards(context.Context) ([]core.DashboardRef, error) {
	return []core.DashboardRef{{ID: "x1", Name: "Main"}}, f.err
}
func (f *fakePosture) SaveDashboard(_ context.Context, d core.Dashboard) (*core.Dashboard, error) {
	f.add("SaveDashboard(%s)", d.ID)
	if d.ID == "" {
		d.ID = "dash_new"
	}
	return &d, f.err
}
func (f *fakePosture) DeleteDashboard(_ context.Context, id string) error { return f.err }
func (f *fakePosture) DashboardData(_ context.Context, id string) (*core.DashboardData, error) {
	return &core.DashboardData{}, f.err
}

// --- sources / feeds ---

type fakeSources struct {
	callLog
	err error
}

func (f *fakeSources) Statuses(context.Context) ([]core.SourceStatus, error) {
	return []core.SourceStatus{{Source: core.SourceJamf, Label: "Jamf Pro", Configured: true}}, f.err
}
func (f *fakeSources) Status(_ context.Context, k core.SourceKind) (*core.SourceStatus, error) {
	return &core.SourceStatus{Source: k}, f.err
}
func (f *fakeSources) Sync(_ context.Context, req core.SyncRequest) error {
	f.add("Sync(%s,%v,%v)", req.Source, req.Full, req.Wait)
	return f.err
}
func (f *fakeSources) Syncing() bool                                        { return false }
func (f *fakeSources) Records(context.Context) ([]core.SourceRecord, error) { return nil, f.err }
func (f *fakeSources) UserGroups(context.Context, []core.GroupCondition) (core.UserGroups, error) {
	return nil, f.err
}

type fakeFeeds struct {
	callLog
	err error
}

func (f *fakeFeeds) Refresh(_ context.Context, force bool) error {
	f.add("Refresh(%v)", force)
	return f.err
}
func (f *fakeFeeds) Due() bool                   { return false }
func (f *fakeFeeds) Refreshing() bool            { return false }
func (f *fakeFeeds) Progress() string            { return "" }
func (f *fakeFeeds) Ready() bool                 { return true }
func (f *fakeFeeds) Baselines() core.OSBaselines { return core.OSBaselines{} }
func (f *fakeFeeds) Statuses(context.Context) ([]core.FeedStatus, error) {
	return []core.FeedStatus{{Kind: "kev"}}, f.err
}
func (f *fakeFeeds) OSVulnerabilities(string, string, string) []core.Vulnerability { return nil }
func (f *fakeFeeds) KEV(string) (core.KEVEntry, bool)                              { return core.KEVEntry{}, false }

// --- patching ---

type fakePatching struct {
	callLog
	err      error
	findings []core.Finding
}

func (f *fakePatching) ListCatalog(context.Context) ([]core.CatalogEntry, error) { return nil, f.err }
func (f *fakePatching) SaveCatalogEntry(_ context.Context, in core.CatalogInput) (*core.CatalogEntry, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &core.CatalogEntry{ID: "cat1", Name: in.Name}, nil
}
func (f *fakePatching) DeleteCatalogEntry(context.Context, string) error { return f.err }
func (f *fakePatching) Findings(_ context.Context, fl core.FindingFilter) ([]core.Finding, error) {
	f.add("Findings(%s,%s,%d,%d)", fl.Platform, fl.Status, fl.Page.Limit, fl.Page.Offset)
	return f.findings, f.err
}
func (f *fakePatching) DevicePatches(context.Context, string) (*core.DevicePatchReport, error) {
	return &core.DevicePatchReport{}, f.err
}
func (f *fakePatching) CreateRemediation(context.Context, core.CreateRemediationRequest) (*core.Remediation, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &core.Remediation{ID: "rem1"}, nil
}
func (f *fakePatching) ListRemediations(context.Context, core.RemediationFilter) ([]core.Remediation, error) {
	return nil, f.err
}
func (f *fakePatching) UpdatePlans(context.Context) (*core.UpdatePlansData, error) {
	return &core.UpdatePlansData{}, f.err
}
func (f *fakePatching) UpdatePlan(_ context.Context, id string, members bool) (*core.UpdatePlanProgress, error) {
	f.add("UpdatePlan(%s,%v)", id, members)
	return &core.UpdatePlanProgress{}, f.err
}
func (f *fakePatching) SaveUpdatePlan(_ context.Context, p core.UpdatePlan) (*core.UpdatePlan, error) {
	f.add("SaveUpdatePlan(%s)", p.ID)
	if p.ID == "" {
		p.ID = "plan_new"
	}
	return &p, f.err
}
func (f *fakePatching) PreviewUpdatePlan(context.Context, core.UpdatePlan) (*core.UpdatePlanProgress, error) {
	return &core.UpdatePlanProgress{}, f.err
}
func (f *fakePatching) DeleteUpdatePlan(context.Context, string) error { return f.err }
func (f *fakePatching) PlanMembersCSV(_ context.Context, id string, w io.Writer) error {
	if f.err != nil {
		return f.err
	}
	_, err := io.WriteString(w, "Ring,Device\n")
	return err
}
func (f *fakePatching) Evidence(_ context.Context, req core.EvidenceRequest) (*core.EvidenceReport, error) {
	f.add("Evidence(%s,%s)", req.Kind, req.PlanID)
	return &core.EvidenceReport{}, f.err
}
func (f *fakePatching) EvidenceCSV(_ context.Context, req core.EvidenceRequest, w io.Writer) error {
	f.add("EvidenceCSV(%s,%s)", req.Kind, req.PlanID)
	if f.err != nil {
		return f.err
	}
	_, err := io.WriteString(w, "Section,Value\n")
	return err
}

// --- agents (AgentService + NotificationService + AgentDeployer) ---

type fakeAgents struct {
	callLog
	err    error
	agents []core.Agent
}

func (f *fakeAgents) CreateToken(_ context.Context, req core.CreateAgentTokenRequest) (*core.AgentEnrollmentToken, string, error) {
	if f.err != nil {
		return nil, "", f.err
	}
	return &core.AgentEnrollmentToken{ID: "atok1", Platform: req.Platform, DeviceID: req.DeviceID}, "s3cr'et", nil
}
func (f *fakeAgents) ListTokens(context.Context, core.Page) ([]core.AgentEnrollmentToken, error) {
	return nil, f.err
}
func (f *fakeAgents) RevokeToken(context.Context, string) error { return f.err }
func (f *fakeAgents) Enroll(context.Context, core.AgentEnrollRequest) (*core.AgentEnrollResult, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeAgents) Renew(context.Context, string, core.AgentRenewRequest) (*core.AgentEnrollResult, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeAgents) Identify(context.Context, string) (*core.Agent, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeAgents) Heartbeat(context.Context, string, core.AgentHeartbeat) (*core.AgentHeartbeatResult, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeAgents) Inventory(context.Context, string, core.AgentInventory) (*core.AgentInventoryResult, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeAgents) Get(_ context.Context, id string) (*core.Agent, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &core.Agent{ID: id}, nil
}
func (f *fakeAgents) List(_ context.Context, fl core.AgentFilter) ([]core.Agent, error) {
	f.add("List(%s,%s,%s)", fl.DeviceID, fl.Status, fl.Search)
	var out []core.Agent
	for _, a := range f.agents {
		if (fl.DeviceID == "" || a.DeviceID == fl.DeviceID) && (fl.Status == "" || a.Status == fl.Status) {
			out = append(out, a)
		}
	}
	return out, f.err
}
func (f *fakeAgents) Revoke(_ context.Context, id string) error {
	f.add("Revoke(%s)", id)
	return f.err
}
func (f *fakeAgents) Delete(context.Context, string) error { return f.err }
func (f *fakeAgents) Policy(context.Context) (*core.AgentPolicy, error) {
	p := core.DefaultAgentPolicy()
	return &p, f.err
}
func (f *fakeAgents) SetPolicy(_ context.Context, p core.AgentPolicy) (*core.AgentPolicy, error) {
	return &p, f.err
}

func (f *fakeAgents) Settings(context.Context) (*core.NotificationSettings, error) {
	return &core.NotificationSettings{}, f.err
}
func (f *fakeAgents) SetSettings(_ context.Context, s core.NotificationSettings) (*core.NotificationSettings, error) {
	return &s, f.err
}
func (f *fakeAgents) CreateNotification(context.Context, core.CreateNotificationRequest) (*core.AgentNotification, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &core.AgentNotification{ID: "n1"}, nil
}
func (f *fakeAgents) ListNotifications(_ context.Context, fl core.NotificationFilter) ([]core.AgentNotification, error) {
	f.add("ListNotifications(%v)", fl.Statuses)
	return nil, f.err
}
func (f *fakeAgents) Pending(context.Context, string) ([]core.AgentNotification, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeAgents) Ack(context.Context, string, string) error { return core.ErrNotImplemented }
func (f *fakeAgents) RecordAction(context.Context, string, string, core.NotificationActionInput) (*core.NotificationAction, bool, error) {
	return nil, false, core.ErrNotImplemented
}
func (f *fakeAgents) ListActions(context.Context, core.NotificationActionFilter) ([]core.NotificationAction, error) {
	return nil, f.err
}

func (f *fakeAgents) DeploymentSettings(context.Context) (*core.AgentDeploymentSettings, error) {
	return &core.AgentDeploymentSettings{}, f.err
}
func (f *fakeAgents) SetDeploymentSettings(_ context.Context, s core.AgentDeploymentSettings) (*core.AgentDeploymentSettings, error) {
	return &s, f.err
}
func (f *fakeAgents) Deploy(_ context.Context, id string) ([]core.Command, error) {
	f.add("Deploy(%s)", id)
	if f.err != nil {
		return nil, f.err
	}
	return []core.Command{{ID: "c1", DeviceID: id, Type: core.CommandInstallAgent}}, nil
}

var (
	_ core.PostureService      = (*fakePosture)(nil)
	_ core.SourceService       = (*fakeSources)(nil)
	_ core.FeedService         = (*fakeFeeds)(nil)
	_ core.PatchService        = (*fakePatching)(nil)
	_ core.AgentService        = (*fakeAgents)(nil)
	_ core.NotificationService = (*fakeAgents)(nil)
	_ core.AgentDeployer       = (*fakeAgents)(nil)
)

type fakePlanDeploy struct{}

func (fakePlanDeploy) DeployTitles(context.Context, string) ([]core.AppTitle, error) { return nil, nil }
func (fakePlanDeploy) PreviewRingDeploy(context.Context, string, int) (*core.RingDeployPreview, error) {
	return &core.RingDeployPreview{}, nil
}
func (fakePlanDeploy) DeployRing(context.Context, string, int, string, int) (*core.RingDeployment, error) {
	return &core.RingDeployment{}, nil
}
func (fakePlanDeploy) StopRing(context.Context, string, int) (*core.RingDeployment, error) {
	return &core.RingDeployment{}, nil
}
func (fakePlanDeploy) RingDeployStatus(context.Context, string, int) (map[string]any, error) {
	return map[string]any{}, nil
}

type fakeComplianceDeployer struct{}

func (fakeComplianceDeployer) ComputerGroups(context.Context) ([]core.JamfGroup, error) {
	return nil, nil
}
func (fakeComplianceDeployer) UpsertScript(context.Context, string, string, string) (string, bool, error) {
	return "1", true, nil
}
func (fakeComplianceDeployer) UpsertExtensionAttribute(context.Context, string, string, string) (string, bool, error) {
	return "2", true, nil
}
func (fakeComplianceDeployer) UpsertProfile(context.Context, string, string, []byte, string) (string, bool, error) {
	return "3", true, nil
}
func (fakeComplianceDeployer) UpsertPolicy(context.Context, string, string, string) (string, bool, error) {
	return "4", true, nil
}
func (fakeComplianceDeployer) ConsoleURL() string { return "https://jamf.example" }

type fakeIntuneBaselines struct{}

func (fakeIntuneBaselines) BaselineTemplates(context.Context) ([]core.WindowsBaselineTemplate, error) {
	return []core.WindowsBaselineTemplate{{ID: "66df8dce-0166-4b82-92f7-1f74e3ca17a3_4", Name: "Security Baseline for Windows 10 and later", Version: "24H2"}}, nil
}
func (fakeIntuneBaselines) BaselinePolicies(context.Context) ([]core.WindowsBaselinePolicy, error) {
	return nil, nil
}
func (fakeIntuneBaselines) PolicyDevices(context.Context, string) ([]core.PolicyDeviceState, error) {
	return nil, nil
}
func (fakeIntuneBaselines) CreateBaseline(context.Context, string, string, string) (string, int, int, bool, error) {
	return "p1", 300, 0, true, nil
}

func (fakePlanDeploy) WindowsPackage(context.Context, string) (*core.WindowsPackage, error) {
	return &core.WindowsPackage{WingetID: "Google.Chrome", AppMatch: "Google Chrome"}, nil
}
func (fakePlanDeploy) EntraGroups(context.Context, string) ([]core.DirectoryGroup, error) {
	return nil, nil
}
func (fakePlanDeploy) PreviewWindowsRing(context.Context, string, int) (*core.RingDeployPreview, error) {
	return &core.RingDeployPreview{}, nil
}
func (fakePlanDeploy) DeployWindowsRing(context.Context, string, int, core.WindowsRingDeploy) (*core.RingDeployment, error) {
	return &core.RingDeployment{}, nil
}

// fakeAppPatch answers every AppPatchService call with something valid.
type fakeAppPatch struct{}

func (fakeAppPatch) Catalog(context.Context, bool) ([]core.PatchCatalogApp, error) {
	return []core.PatchCatalogApp{{ID: "google-chrome-win", App: "google-chrome", Name: "Google Chrome", Platform: "windows"}}, nil
}
func (fakeAppPatch) PreviewJobs(_ context.Context, r core.CreatePatchJobsRequest) (*core.PatchJobsResult, error) {
	return &core.PatchJobsResult{App: r.AppID, WouldCreate: 1}, nil
}
func (fakeAppPatch) CreateJobs(_ context.Context, r core.CreatePatchJobsRequest) (*core.PatchJobsResult, error) {
	if r.AppID == "" || (!r.AllVulnerable && len(r.DeviceIDs) == 0) {
		return nil, fmt.Errorf("app_id and device_ids: %w", core.ErrInvalid)
	}
	return &core.PatchJobsResult{App: r.AppID, Created: []core.PatchJob{{ID: "j1", AppID: r.AppID}}}, nil
}
func (fakeAppPatch) ListJobs(_ context.Context, f core.PatchJobFilter) ([]core.PatchJob, error) {
	return []core.PatchJob{{ID: "j1", AppID: f.AppID}}, nil
}
func (fakeAppPatch) GetJob(_ context.Context, id string) (*core.PatchJob, error) {
	return &core.PatchJob{ID: id}, nil
}
func (fakeAppPatch) CancelJob(_ context.Context, id string) (*core.PatchJob, error) {
	return &core.PatchJob{ID: id, Status: core.PatchCanceled}, nil
}
func (fakeAppPatch) Settings(context.Context) (*core.PatchSettings, error) {
	return &core.PatchSettings{}, nil
}
func (fakeAppPatch) SaveSettings(_ context.Context, in core.PatchSettings) (*core.PatchSettings, error) {
	return &in, nil
}
func (fakeAppPatch) NextJob(context.Context, *core.Agent) (*core.AgentPatchJob, error) {
	return nil, nil
}
func (fakeAppPatch) ReportJob(context.Context, *core.Agent, string, core.PatchJobReport) (*core.PatchJob, error) {
	return nil, core.ErrNotFound
}
