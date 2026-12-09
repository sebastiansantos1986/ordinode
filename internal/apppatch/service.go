// Package apppatch implements core.AppPatchService: third-party app
// patching ("Patch now", "Bulk patch", patch policies) through the
// Ordinode Agent, with the catalog of internal/appcatalog. Design:
// docs/plans/app-patching.md.
//
// The server decides WHAT to install (a catalog entry, the vendor's latest
// version found by discovery on allow-listed hosts) and for WHICH devices;
// the agent decides nothing else: it downloads only from its own built-in
// host list, verifies the signer the catalog names (and the SHA-256 when
// the vendor publishes one), runs only the catalog's installer type with
// arguments from a fixed vocabulary, and reports back.
//
// Safety rules (Shield):
//   - jobs go only to devices whose Ordinode Agent is actionable
//     (FleetDevice.AgentActionable: a claim-joined agent never gets one),
//     whose agent is active, has no pending link and still belongs to the
//     device;
//   - an agent only ever sees and reports its own jobs (agent ID and device
//     ID must both match); terminal jobs cannot change;
//   - the agent's success report is self-reported: posture keeps using
//     inventory, and a job only says what the agent claimed;
//   - Jamf / Intune delivery needs BOTH the server flag (MDM_JAMF_DEPLOY /
//     MDM_INTUNE_WRITE, which also configures the deployer) AND the admin's
//     per-connector setting (PatchSettings.AllowJamfDeploy /
//     AllowIntuneDeploy, default false, audited).
//
// Imports allowed: standard library, internal/core, internal/appcatalog.
package apppatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/appcatalog"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SettingKey stores PatchSettings.
const SettingKey = "apppatch.settings"

// Limits.
const (
	MaxDevicesPerRequest = 5000
	MaxAuditDevices      = 50
	// StaleRunning: a running job without a report for this long is
	// offered again (the agent crashed or the PC restarted).
	StaleRunning = 2 * time.Hour
	MaxAttempts  = 3
)

// Store is what the service needs from the store.
type Store interface {
	core.PatchJobStore
	GetAgent(ctx context.Context, id string) (*core.Agent, error)
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
}

// Posture returns the merged fleet.
type Posture interface {
	Snapshot(ctx context.Context, fresh bool) (*core.PostureSnapshot, error)
}

// Discoverer finds the latest version of a catalog entry.
type Discoverer interface {
	LatestVersion(ctx context.Context, entryID string) (*appcatalog.Latest, error)
}

// JamfDeployer triggers the admin's Jamf patch policy
// (jamf.Connector.TriggerPatchPolicy).
type JamfDeployer interface {
	TriggerPatchPolicy(ctx context.Context, policyID, groupID int, computerIDs []string) (string, error)
}

// Groups reads computer groups (popups.Service) for the opt-in list.
type Groups interface {
	GetGroup(ctx context.Context, id string) (*core.ComputerGroup, error)
}

// IntuneDeployer adds PCs to the Entra group of the admin's Intune Win32
// app (intune.Connector.AddPCsToPatchGroup).
type IntuneDeployer interface {
	AddPCsToPatchGroup(ctx context.Context, groupID string, managedDeviceIDs []string) (string, []string, error)
}

// Config configures New.
type Config struct {
	Store    Store               // required
	Posture  Posture             // required
	Catalog  *appcatalog.Catalog // required
	Discover Discoverer          // required
	// Jamf / Intune: set by the server ONLY when the server flag allows
	// writing to the tool (MDM_JAMF_DEPLOY / MDM_INTUNE_WRITE) and the
	// connector is configured. nil = that path is unavailable, whatever
	// the settings say.
	Jamf   JamfDeployer
	Intune IntuneDeployer
	// Groups resolves PatchSettings.OptInGroups (static groups); nil = no
	// group opt-in (settings that name groups are refused).
	Groups Groups
	Audit  core.AuditService
	Clock  core.Clock
	IDs    core.IDGenerator
	Log    *slog.Logger
}

// Service implements core.AppPatchService.
type Service struct {
	cfg Config
	mu  sync.Mutex // serializes job creation, job changes (reports, cancel) and settings writes
}

var _ core.AppPatchService = (*Service)(nil)

// New validates cfg.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Posture == nil || cfg.Catalog == nil || cfg.Discover == nil {
		return nil, fmt.Errorf("apppatch: Store, Posture, Catalog and Discover are required: %w", core.ErrInvalid)
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.IDs == nil {
		cfg.IDs = core.RandomIDs{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

// invalidf / conflictf: the message reaches the admin (or the agent) as is.
func invalidf(format string, args ...any) error {
	return fmt.Errorf(format+": %w", append(args, core.ErrInvalid)...)
}

func conflictf(format string, args ...any) error {
	return fmt.Errorf(format+": %w", append(args, core.ErrConflict)...)
}

func (s *Service) audit(ctx context.Context, action, typ, id string, details map[string]string) {
	if s.cfg.Audit == nil {
		return
	}
	if err := s.cfg.Audit.Record(ctx, core.AuditEvent{Action: action, TargetType: typ, TargetID: id, Details: details}); err != nil {
		s.cfg.Log.Warn("apppatch: audit failed", "action", action, "err", err)
	}
}

// --- settings ---------------------------------------------------------------------------------------------------

func defaults(p *core.PatchSettings) {
	if p.MaxDeferrals == 0 {
		p.MaxDeferrals = 3
	}
	if p.DeadlineDays == 0 {
		p.DeadlineDays = 3
	}
	if p.DeferHours == 0 {
		p.DeferHours = 4
	}
	if p.ExpireDays == 0 {
		p.ExpireDays = 14
	}
}

func (s *Service) settings(ctx context.Context) (*core.PatchSettings, error) {
	var p core.PatchSettings
	b, err := s.cfg.Store.GetSetting(ctx, SettingKey)
	switch {
	case errors.Is(err, core.ErrNotFound):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &p); err != nil {
			return nil, fmt.Errorf("apppatch: stored settings: %v", err)
		}
	}
	defaults(&p)
	p.JamfAvailable, p.IntuneAvailable = s.cfg.Jamf != nil, s.cfg.Intune != nil
	return &p, nil
}

// Settings implements core.AppPatchService.
func (s *Service) Settings(ctx context.Context) (*core.PatchSettings, error) { return s.settings(ctx) }

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// SaveSettings implements core.AppPatchService.
func (s *Service) SaveSettings(ctx context.Context, in core.PatchSettings) (*core.PatchSettings, error) {
	switch {
	case in.MaxDeferrals < 0 || in.MaxDeferrals > 10:
		return nil, invalidf("max_deferrals must be 0..10")
	case in.DeadlineDays < 0 || in.DeadlineDays > 30:
		return nil, invalidf("deadline_days must be 1..30")
	case in.DeferHours < 0 || in.DeferHours > 72:
		return nil, invalidf("defer_hours must be 1..72")
	case in.ExpireDays < 0 || in.ExpireDays > 90:
		return nil, invalidf("expire_days must be 1..90")
	}
	for id, m := range in.JamfPolicies {
		e, ok := s.cfg.Catalog.Get(id)
		if !ok || e.Platform != appcatalog.PlatformMacOS {
			return nil, invalidf("jamf_policies: %q is not a macOS catalog app", id)
		}
		if m.PolicyID <= 0 || m.GroupID <= 0 {
			return nil, invalidf("jamf_policies[%s]: policy_id and group_id are required", id)
		}
	}
	if len(in.OptInDevices) > core.MaxGroupMembers || len(in.OptInGroups) > 100 {
		return nil, invalidf("opt-in: at most %d devices and 100 groups", core.MaxGroupMembers)
	}
	in.OptInDevices = cleanIDs(in.OptInDevices)
	in.OptInGroups = cleanIDs(in.OptInGroups)
	for _, id := range in.OptInGroups {
		if s.cfg.Groups == nil {
			return nil, invalidf("opt_in_groups: computer groups are not available on this server")
		}
		g, err := s.cfg.Groups.GetGroup(ctx, id)
		if errors.Is(err, core.ErrNotFound) {
			return nil, invalidf("opt_in_groups: no group %q", id)
		} else if err != nil {
			return nil, err
		}
		if g.Kind != core.GroupStatic {
			// A smart group follows inventory the devices report themselves.
			return nil, invalidf("opt_in_groups: %q is a smart group; use a static group (hand-picked computers)", g.Name)
		}
	}
	for id, g := range in.IntuneGroups {
		e, ok := s.cfg.Catalog.Get(id)
		if !ok || e.Platform != appcatalog.PlatformWindows {
			return nil, invalidf("intune_groups: %q is not a Windows catalog app", id)
		}
		if !guidRE.MatchString(g.GroupID) {
			return nil, invalidf("intune_groups[%s]: group_id must be an Entra group ID", id)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.settings(ctx)
	if err != nil {
		return nil, err
	}
	in.JamfAvailable, in.IntuneAvailable = false, false // computed, never stored
	in.UpdatedBy, in.UpdatedAt = core.ActorFromContext(ctx), s.now()
	defaults(&in)
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Store.PutSetting(ctx, SettingKey, b, in.UpdatedAt); err != nil {
		return nil, err
	}
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	if old.AllowJamfDeploy != in.AllowJamfDeploy {
		s.audit(ctx, "patch_settings.jamf_deploy_"+onOff(in.AllowJamfDeploy), "patch_settings", "jamf", nil)
	}
	if old.AllowIntuneDeploy != in.AllowIntuneDeploy {
		s.audit(ctx, "patch_settings.intune_deploy_"+onOff(in.AllowIntuneDeploy), "patch_settings", "intune", nil)
	}
	if old.OptInAll != in.OptInAll {
		s.audit(ctx, "patch_settings.opt_in_all_"+onOff(in.OptInAll), "patch_settings", "apppatch", nil)
	}
	s.audit(ctx, "patch_settings.saved", "patch_settings", "apppatch", map[string]string{
		"max_deferrals": strconv.Itoa(in.MaxDeferrals), "deadline_days": strconv.Itoa(in.DeadlineDays),
		"jamf_deploy": onOff(in.AllowJamfDeploy), "intune_deploy": onOff(in.AllowIntuneDeploy),
		"jamf_policies": strconv.Itoa(len(in.JamfPolicies)), "intune_groups": strconv.Itoa(len(in.IntuneGroups)),
		"opt_in_all": onOff(in.OptInAll), "opt_in_devices": strconv.Itoa(len(in.OptInDevices)), "opt_in_groups": strings.Join(in.OptInGroups, ",")})
	return s.settings(ctx)
}

func cleanIDs(ids []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 200 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// optIn is the resolved opt-in list.
type optIn struct {
	all bool
	ids map[string]bool // FleetDevice.ID, Device.ID or FleetDevice.Key
}

func (s *Service) loadOptIn(ctx context.Context, set *core.PatchSettings) (*optIn, error) {
	o := &optIn{all: set.OptInAll, ids: map[string]bool{}}
	for _, id := range set.OptInDevices {
		o.ids[id] = true
	}
	for _, gid := range set.OptInGroups {
		if s.cfg.Groups == nil {
			break
		}
		g, err := s.cfg.Groups.GetGroup(ctx, gid)
		if errors.Is(err, core.ErrNotFound) {
			continue // deleted group: its devices are no longer opted in
		} else if err != nil {
			return nil, err
		}
		if g.Kind != core.GroupStatic {
			continue
		}
		for _, k := range g.Members {
			o.ids[k] = true
		}
	}
	return o, nil
}

func (o *optIn) has(fleetID, deviceID, key string) bool {
	if o.all {
		return true
	}
	for _, id := range []string{fleetID, deviceID, key} {
		if id != "" && o.ids[id] {
			return true
		}
	}
	return false
}

// --- catalog ------------------------------------------------------------------------------------------------------

// Catalog implements core.AppPatchService.
func (s *Service) Catalog(ctx context.Context, latest bool) ([]core.PatchCatalogApp, error) {
	var out []core.PatchCatalogApp
	for _, e := range s.cfg.Catalog.Entries() {
		a := core.PatchCatalogApp{ID: e.ID, App: e.App, Name: e.Name, Publisher: e.Publisher, Platform: e.Platform,
			Installer: e.Installer.Type, Verified: e.Verified, Notes: e.Notes}
		if e.Platform == appcatalog.PlatformWindows {
			a.Signer = strings.Join(e.Signer.Subjects, ", ")
		} else {
			a.Signer = "Team ID " + e.Signer.TeamID
		}
		if latest {
			if l, err := s.cfg.Discover.LatestVersion(ctx, e.ID); err != nil {
				a.LatestError = publicError(err)
			} else {
				a.LatestVersion = l.Version
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// publicError strips the package prefixes of a discovery error.
func publicError(err error) string {
	m := err.Error()
	m = strings.TrimPrefix(m, appcatalog.ErrDiscovery.Error()+": ")
	if len(m) > 300 {
		m = m[:300]
	}
	return m
}

// --- jobs: admin side ---------------------------------------------------------------------------------------------

// installedVersion returns the highest version of the entry's app on the
// device ("" when not installed) and whether the device has app data.
func installedVersion(d *core.FleetDevice, cat *appcatalog.Catalog, e *appcatalog.Entry) (string, bool) {
	best := ""
	for _, a := range d.Apps {
		m := cat.MatchApp(a, d.Platform)
		if m == nil || m.ID != e.ID || strings.TrimSpace(a.Version) == "" {
			continue
		}
		if best == "" || core.CompareVersions(a.Version, best) > 0 {
			best = strings.TrimSpace(a.Version)
		}
	}
	return best, d.AppsSource != ""
}

type plan struct {
	req     core.CreatePatchJobsRequest
	res     core.PatchJobsResult
	jobs    []core.PatchJob
	tool    []string // computer IDs in the tool (jamf / intune), aligned with jobs
	entries map[string]*appcatalog.Entry
}

func (p *plan) skip(d *core.FleetDevice, id, reason string) {
	sk := core.PatchJobSkip{DeviceID: id, Reason: reason}
	if d != nil {
		sk.DeviceID, sk.Hostname = d.ID, d.Hostname
	}
	p.res.Skipped = append(p.res.Skipped, sk)
	p.res.SkippedCounts[reason]++
}

func normalize(req *core.CreatePatchJobsRequest) error {
	req.AppID = strings.TrimSpace(req.AppID)
	if req.Mode == "" {
		req.Mode = core.PatchModeNow
	}
	if req.Via == "" {
		req.Via = core.PatchViaAgent
	}
	switch {
	case req.AppID == "":
		return invalidf("app_id is required")
	case req.Mode != core.PatchModeNow && req.Mode != core.PatchModePolicy:
		return invalidf("mode must be now or policy")
	case req.Via != core.PatchViaAgent && req.Via != core.PatchViaJamf && req.Via != core.PatchViaIntune:
		return invalidf("via must be agent, jamf or intune")
	case !req.AllVulnerable && len(req.DeviceIDs) == 0:
		return invalidf(`device_ids: give device IDs or "all_vulnerable"`)
	case req.AllVulnerable && len(req.DeviceIDs) > 0:
		return invalidf(`device_ids: either IDs or "all_vulnerable", not both`)
	case len(req.DeviceIDs) > MaxDevicesPerRequest:
		return invalidf("at most %d devices per request", MaxDevicesPerRequest)
	}
	seen := map[string]bool{}
	ids := req.DeviceIDs[:0:0]
	for _, id := range req.DeviceIDs {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 200 || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	req.DeviceIDs = ids
	return nil
}

// toolReady checks the Jamf / Intune gates: server flag (deployer set) AND
// the admin's per-connector consent AND a mapping for the app.
func (s *Service) toolReady(set *core.PatchSettings, via string, e *appcatalog.Entry) error {
	switch via {
	case core.PatchViaJamf:
		if s.cfg.Jamf == nil {
			return fmt.Errorf("deploying through Jamf is not available on this server (MDM_JAMF_DEPLOY is off or Jamf is not configured): %w", core.ErrNotImplemented)
		}
		if !set.AllowJamfDeploy {
			return conflictf(`deploying through Jamf is turned off: an admin must turn on "Allow Ordinode to deploy through Jamf" in Settings › App patching`)
		}
		if e != nil {
			if m, ok := set.JamfPolicies[e.ID]; !ok || m.PolicyID <= 0 || m.GroupID <= 0 {
				return conflictf("no Jamf policy is set for %s (Settings › App patching › Jamf)", e.Name)
			}
		}
	case core.PatchViaIntune:
		if s.cfg.Intune == nil {
			return fmt.Errorf("deploying through Intune is not available on this server (MDM_INTUNE_WRITE is off or Intune is not configured): %w", core.ErrNotImplemented)
		}
		if !set.AllowIntuneDeploy {
			return conflictf(`deploying through Intune is turned off: an admin must turn on "Allow Ordinode to deploy through Intune" in Settings › App patching`)
		}
		if e != nil {
			if g, ok := set.IntuneGroups[e.ID]; !ok || g.GroupID == "" {
				return conflictf("no Intune group is set for %s (Settings › App patching › Intune)", e.Name)
			}
		}
	}
	return nil
}

func (s *Service) plan(ctx context.Context, req core.CreatePatchJobsRequest) (*plan, *core.PatchSettings, error) {
	if err := normalize(&req); err != nil {
		return nil, nil, err
	}
	cat := s.cfg.Catalog
	if !cat.Known(req.AppID) {
		return nil, nil, fmt.Errorf("%q is not in the app catalog: %w", req.AppID, core.ErrNotFound)
	}
	set, err := s.settings(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := s.toolReady(set, req.Via, nil); err != nil {
		return nil, nil, err
	}
	snap, err := s.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	var opt *optIn
	if req.Via == core.PatchViaAgent {
		if opt, err = s.loadOptIn(ctx, set); err != nil {
			return nil, nil, err
		}
	}
	p := &plan{req: req, entries: map[string]*appcatalog.Entry{},
		res: core.PatchJobsResult{App: req.AppID, TargetVersion: map[string]string{}, Created: []core.PatchJob{}, Skipped: []core.PatchJobSkip{}, SkippedCounts: map[string]int{}}}

	var devices []*core.FleetDevice
	if req.AllVulnerable {
		for i := range snap.Devices {
			devices = append(devices, &snap.Devices[i])
		}
	} else {
		byID := map[string]*core.FleetDevice{}
		for i := range snap.Devices {
			d := &snap.Devices[i]
			byID[d.ID] = d
			if d.DeviceID != "" {
				if _, ok := byID[d.DeviceID]; !ok {
					byID[d.DeviceID] = d
				}
			}
		}
		for _, id := range req.DeviceIDs {
			d, ok := byID[id]
			if !ok {
				p.skip(nil, id, "not_found")
				continue
			}
			devices = append(devices, d)
		}
	}

	latest := map[string]*appcatalog.Latest{}
	open := map[string]map[string]bool{} // entry -> device key -> open job
	now := s.now()
	for _, d := range devices {
		plat := d.Platform
		e, ok := cat.Resolve(req.AppID, plat)
		if !ok {
			if !req.AllVulnerable {
				p.skip(d, "", "platform")
			}
			continue
		}
		installed, hasData := installedVersion(d, cat, e)
		if installed == "" {
			if !req.AllVulnerable {
				if hasData {
					p.skip(d, "", "not_installed")
				} else {
					p.skip(d, "", "no_version_data")
				}
			}
			continue
		}
		if err := s.toolReady(set, req.Via, e); err != nil {
			return nil, nil, err
		}
		l, ok := latest[e.ID]
		if !ok {
			if l, err = s.cfg.Discover.LatestVersion(ctx, e.ID); err != nil {
				return nil, nil, conflictf("could not find the latest version of %s: %s", e.Name, publicError(err))
			}
			latest[e.ID] = l
			p.entries[e.ID] = e
			p.res.TargetVersion[e.Platform] = l.Version
		}
		if core.CompareVersions(installed, l.Version) >= 0 {
			if !req.AllVulnerable {
				p.skip(d, "", "up_to_date")
			}
			continue
		}
		if open[e.ID] == nil {
			js, err := s.cfg.Store.ListPatchJobs(ctx, core.PatchJobFilter{AppID: e.ID, Statuses: core.PatchJobOpen})
			if err != nil {
				return nil, nil, err
			}
			open[e.ID] = map[string]bool{}
			for _, j := range js {
				open[e.ID][j.FleetDeviceID] = true
				if j.DeviceID != "" {
					open[e.ID]["dev:"+j.DeviceID] = true
				}
			}
		}
		if open[e.ID][d.ID] || (d.DeviceID != "" && open[e.ID]["dev:"+d.DeviceID]) {
			p.skip(d, "", "already_queued")
			continue
		}
		job := core.PatchJob{
			FleetDeviceID: d.ID, DeviceKey: d.Key, DeviceID: d.DeviceID, Hostname: d.Hostname, Platform: e.Platform,
			AppID: e.ID, AppName: e.Name, Mode: req.Mode, Via: req.Via, Status: core.PatchQueued,
			FromVersion: installed, TargetVersion: l.Version, DownloadURL: l.DownloadURL, SHA256: l.SHA256,
			CreatedBy: core.ActorFromContext(ctx), CreatedAt: now, UpdatedAt: now,
			ExpiresAt: now.Add(time.Duration(set.ExpireDays) * 24 * time.Hour),
		}
		if req.Mode == core.PatchModePolicy {
			job.MaxDeferrals = set.MaxDeferrals
			dl := now.Add(time.Duration(set.DeadlineDays) * 24 * time.Hour)
			job.Deadline = &dl
		}
		toolID := ""
		switch req.Via {
		case core.PatchViaAgent:
			if !opt.has(d.ID, d.DeviceID, d.Key) {
				p.skip(d, "", "not_opted_in")
				continue
			}
			reason, agent := s.agentFor(ctx, d)
			if reason != "" {
				p.skip(d, "", reason)
				continue
			}
			job.AgentID, job.DeviceID = agent.ID, agent.DeviceID
		case core.PatchViaJamf:
			if toolID = d.Sources[core.SourceJamf].ID; toolID == "" {
				p.skip(d, "", "not_in_tool")
				continue
			}
		case core.PatchViaIntune:
			if toolID = d.Sources[core.SourceIntune].ID; toolID == "" {
				p.skip(d, "", "not_in_tool")
				continue
			}
		}
		p.jobs = append(p.jobs, job)
		p.tool = append(p.tool, toolID)
	}
	p.res.WouldCreate = len(p.jobs)
	sort.SliceStable(p.res.Skipped, func(i, j int) bool { return p.res.Skipped[i].Reason < p.res.Skipped[j].Reason })
	return p, set, nil
}

// agentFor returns the device's actionable, active, linked agent, or the
// reason there is none.
func (s *Service) agentFor(ctx context.Context, d *core.FleetDevice) (string, *core.Agent) {
	src, ok := d.Sources[core.SourceAgent]
	if !ok || src.ID == "" {
		return "no_agent", nil
	}
	if !d.AgentActionable() {
		return "agent_unconfirmed", nil // claim join: maybe a spoofer
	}
	a, err := s.cfg.Store.GetAgent(ctx, src.ID)
	if err != nil {
		return "no_agent", nil
	}
	switch {
	case a.Status != core.AgentStatusActive || a.DeviceID == "":
		return "agent_inactive", nil
	case a.PendingLink != nil:
		return "agent_pending_link", nil
	case d.DeviceID != "" && a.DeviceID != d.DeviceID:
		return "agent_unconfirmed", nil
	case !strings.EqualFold(string(a.Platform), d.Platform):
		return "platform", nil
	}
	return "", a
}

// PreviewJobs implements core.AppPatchService.
func (s *Service) PreviewJobs(ctx context.Context, req core.CreatePatchJobsRequest) (*core.PatchJobsResult, error) {
	p, _, err := s.plan(ctx, req)
	if err != nil {
		return nil, err
	}
	return &p.res, nil
}

// CreateJobs implements core.AppPatchService.
func (s *Service) CreateJobs(ctx context.Context, req core.CreatePatchJobsRequest) (*core.PatchJobsResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, set, err := s.plan(ctx, req)
	if err != nil {
		return nil, err
	}
	if req.Confirm != nil && *req.Confirm != len(p.jobs) {
		return nil, conflictf("%d devices need the update now (you confirmed %d); review and confirm again", len(p.jobs), *req.Confirm)
	}
	if len(p.jobs) == 0 {
		return &p.res, nil
	}
	// Jamf / Intune: hand the computers to the tool first, per app entry.
	if p.req.Via != core.PatchViaAgent {
		if err := s.deployThroughTool(ctx, set, p); err != nil {
			return nil, err
		}
	}
	devs := make([]string, 0, MaxAuditDevices)
	for i := range p.jobs {
		j := &p.jobs[i]
		j.ID = s.cfg.IDs.NewID()
		if err := s.cfg.Store.CreatePatchJob(ctx, j); err != nil {
			if errors.Is(err, core.ErrNotFound) { // device deleted meanwhile
				p.skip(nil, j.FleetDeviceID, "not_found")
				continue
			}
			return nil, err
		}
		p.res.Created = append(p.res.Created, *j)
		if len(devs) < MaxAuditDevices {
			devs = append(devs, j.FleetDeviceID)
		}
	}
	p.res.WouldCreate = len(p.res.Created)
	target := []string{}
	for plat, v := range p.res.TargetVersion {
		target = append(target, plat+"="+v)
	}
	sort.Strings(target)
	s.audit(ctx, "patch_job.created", "app", p.req.AppID, map[string]string{
		"jobs": strconv.Itoa(len(p.res.Created)), "mode": p.req.Mode, "via": p.req.Via,
		"all_vulnerable": strconv.FormatBool(p.req.AllVulnerable), "target": strings.Join(target, " "),
		"devices": strings.Join(devs, ",")})
	return &p.res, nil
}

func (s *Service) deployThroughTool(ctx context.Context, set *core.PatchSettings, p *plan) error {
	byEntry := map[string][]int{}
	for i, j := range p.jobs {
		byEntry[j.AppID] = append(byEntry[j.AppID], i)
	}
	for entryID, idx := range byEntry {
		ids := make([]string, len(idx))
		for k, i := range idx {
			ids[k] = p.tool[i]
		}
		var ext string
		var failed []string
		var err error
		switch p.req.Via {
		case core.PatchViaJamf:
			m := set.JamfPolicies[entryID]
			ext, err = s.cfg.Jamf.TriggerPatchPolicy(ctx, m.PolicyID, m.GroupID, ids)
		case core.PatchViaIntune:
			ext, failed, err = s.cfg.Intune.AddPCsToPatchGroup(ctx, set.IntuneGroups[entryID].GroupID, ids)
		}
		if err != nil {
			s.audit(ctx, "patch_job.tool_failed", "app", entryID, map[string]string{"via": p.req.Via, "computers": strconv.Itoa(len(ids)), "error": err.Error()})
			if errors.Is(err, core.ErrInvalid) || errors.Is(err, core.ErrConflict) {
				return err
			}
			return conflictf("%s refused the request: %v", p.req.Via, err)
		}
		bad := map[string]bool{}
		for _, f := range failed {
			bad[f] = true
		}
		now := s.now()
		for k, i := range idx {
			j := &p.jobs[i]
			j.External = ext
			if bad[ids[k]] {
				j.Status, j.ErrorCode, j.Message, j.FinishedAt = core.PatchFailed, "not_in_tool", "the PC is not joined to Entra ID", &now
				continue
			}
			j.Status = core.PatchSubmitted
		}
		s.audit(ctx, "patch_job.tool_deployed", "app", entryID, map[string]string{"via": p.req.Via, "computers": strconv.Itoa(len(ids)), "external": ext})
	}
	return nil
}

// ListJobs implements core.AppPatchService. AppID may be an entry ID or
// an app family (both platforms).
func (s *Service) ListJobs(ctx context.Context, f core.PatchJobFilter) ([]core.PatchJob, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	if _, isEntry := s.cfg.Catalog.Get(f.AppID); f.AppID == "" || isEntry {
		return s.cfg.Store.ListPatchJobs(ctx, f)
	}
	if !s.cfg.Catalog.Known(f.AppID) {
		return []core.PatchJob{}, nil
	}
	var out []core.PatchJob
	for _, plat := range []string{appcatalog.PlatformWindows, appcatalog.PlatformMacOS} {
		e, ok := s.cfg.Catalog.Resolve(f.AppID, plat)
		if !ok {
			continue
		}
		g := f
		g.AppID, g.Offset, g.Limit = e.ID, 0, f.Offset+f.Limit
		js, err := s.cfg.Store.ListPatchJobs(ctx, g)
		if err != nil {
			return nil, err
		}
		out = append(out, js...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	lo := min(f.Offset, len(out))
	hi := min(lo+f.Limit, len(out))
	return out[lo:hi], nil
}

// GetJob implements core.AppPatchService.
func (s *Service) GetJob(ctx context.Context, id string) (*core.PatchJob, error) {
	return s.cfg.Store.GetPatchJob(ctx, id)
}

func terminal(st string) bool {
	switch st {
	case core.PatchSucceeded, core.PatchFailed, core.PatchCanceled, core.PatchExpired:
		return true
	}
	return false
}

// CancelJob implements core.AppPatchService. A job the agent is already
// installing finishes on the device; its later report is refused.
func (s *Service) CancelJob(ctx context.Context, id string) (*core.PatchJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.cfg.Store.GetPatchJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if terminal(j.Status) {
		return nil, conflictf("the job is already %s", j.Status)
	}
	now := s.now()
	j.Status, j.UpdatedAt, j.FinishedAt, j.Message = core.PatchCanceled, now, &now, "canceled by "+core.ActorFromContext(ctx)
	if err := s.cfg.Store.UpdatePatchJob(ctx, j); err != nil {
		return nil, err
	}
	s.audit(ctx, "patch_job.canceled", "patch_job", j.ID, map[string]string{"app": j.AppID, "device": j.FleetDeviceID})
	return j, nil
}

// Reconcile expires jobs that were not picked up in time and completes
// Jamf / Intune jobs from inventory. The server runs it every few minutes.
func (s *Service) Reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	js, err := s.cfg.Store.ListPatchJobs(ctx, core.PatchJobFilter{Statuses: core.PatchJobOpen, Page: core.Page{Limit: 100000}})
	if err != nil {
		return err
	}
	now := s.now()
	var snap *core.PostureSnapshot
	byID := map[string]*core.FleetDevice{}
	for i := range js {
		j := &js[i]
		if now.After(j.ExpiresAt) && j.Status != core.PatchRunning {
			j.Status, j.UpdatedAt, j.FinishedAt, j.ErrorCode = core.PatchExpired, now, &now, "expired"
			j.Message = "not done before " + j.ExpiresAt.Format(time.RFC3339)
			if err := s.cfg.Store.UpdatePatchJob(ctx, j); err != nil {
				return err
			}
			continue
		}
		if j.Status != core.PatchSubmitted {
			continue
		}
		if snap == nil {
			if snap, err = s.cfg.Posture.Snapshot(ctx, false); err != nil {
				return err
			}
			for k := range snap.Devices {
				byID[snap.Devices[k].ID] = &snap.Devices[k]
			}
		}
		d := byID[j.FleetDeviceID]
		e, ok := s.cfg.Catalog.Get(j.AppID)
		if d == nil || !ok {
			continue
		}
		if v, _ := installedVersion(d, s.cfg.Catalog, e); v != "" && core.CompareVersions(v, j.TargetVersion) >= 0 {
			j.Status, j.InstalledVersion, j.UpdatedAt, j.FinishedAt = core.PatchSucceeded, v, now, &now
			j.Message = "inventory shows " + v
			if err := s.cfg.Store.UpdatePatchJob(ctx, j); err != nil {
				return err
			}
		}
	}
	return nil
}
