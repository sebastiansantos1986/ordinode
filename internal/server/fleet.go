package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/agentapi"
	"github.com/sebastiansantos1986/ordinode/internal/api"
	"github.com/sebastiansantos1986/ordinode/internal/appcatalog"
	"github.com/sebastiansantos1986/ordinode/internal/apppatch"
	"github.com/sebastiansantos1986/ordinode/internal/compliance"
	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/crowdstrike"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/intune"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/jamf"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/feeds"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
	"github.com/sebastiansantos1986/ordinode/internal/patching"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/popups"
	"github.com/sebastiansantos1986/ordinode/internal/posture"
)

// Wiring of the features merged from PatchOps (docs/merge-patchops.md §4):
// public feeds, read-only connectors, posture, patching and the Ordinode
// Agent. Each module service is optional: a constructor that is still a stub
// (core.ErrNotImplemented) or a store without FleetStore leaves the
// feature off (its admin routes answer 501). Real configuration errors fail
// the start.

// DefaultFeedCheckInterval is how often the scheduler asks the feeds
// whether a refresh is due.
const DefaultFeedCheckInterval = 10 * time.Minute

// fleet holds the module services and their background work.
// popupEvery is how often popup rules are evaluated.
const popupEvery = 5 * time.Minute

type fleet struct {
	feeds      *feeds.Service
	intel      *intel.Service
	compliance *compliance.Service
	sources    *connectors.Service
	posture    *posture.Service
	patching   *patching.Service
	planDeploy *patching.Deployer
	agents     *agentapi.Service
	popups     *popups.Service
	appPatch   *apppatch.Service // nil unless MDM_APP_PATCHING
	connectors []core.SourceConnector

	log           *slog.Logger
	checkInterval time.Duration

	refreshNow chan struct{} // manual "refresh feeds now" (buffered 1)
	intelNow   chan struct{} // same, for the intel feeds
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	stopSync   func()
	stopOnce   sync.Once
}

// lateHook lets core call the agent service's EnrollmentHook although the
// agent service is built after core.Services (it needs the CommandService).
type lateHook struct {
	mu sync.RWMutex
	h  core.EnrollmentHook
}

func (l *lateHook) set(h core.EnrollmentHook) {
	l.mu.Lock()
	l.h = h
	l.mu.Unlock()
}

// DeviceEnrolled implements core.EnrollmentHook.
func (l *lateHook) DeviceEnrolled(ctx context.Context, d *core.Device) error {
	l.mu.RLock()
	h := l.h
	l.mu.RUnlock()
	if h == nil {
		return nil
	}
	return h.DeviceEnrolled(ctx, d)
}

// RenderCommandForDelivery implements core.CommandDeliveryRenderer
// (delivery-time agent install tickets) when the agent service does.
func (l *lateHook) RenderCommandForDelivery(ctx context.Context, c *core.Command) (*core.CommandRequest, error) {
	l.mu.RLock()
	h := l.h
	l.mu.RUnlock()
	r, ok := h.(core.CommandDeliveryRenderer)
	if !ok {
		return nil, nil
	}
	return r.RenderCommandForDelivery(ctx, c)
}

// notReady reports whether err is a not-yet-implemented module (logged,
// feature left off) as opposed to a real error.
func notReady(log *slog.Logger, what string, err error) bool {
	if errors.Is(err, core.ErrNotImplemented) {
		log.Warn("feature not available in this build; its API answers 501", "feature", what)
		return true
	}
	return false
}

// buildConnectors creates the configured read-only connectors. Credentials
// go straight from config into the connector configs and are never logged.
func buildConnectors(cfg *config.Config, opts Options, log *slog.Logger) ([]core.SourceConnector, error) {
	var out []core.SourceConnector
	add := func(name string, build func() (core.SourceConnector, error)) error {
		c, err := build()
		if err != nil {
			if notReady(log, name+" connector", err) {
				return nil
			}
			// Connector errors never contain credentials (M3 rule).
			return fmt.Errorf("%s connector: %w", name, err)
		}
		out = append(out, c)
		return nil
	}
	if cfg.FileSourcesConfigured() {
		// File sources (synthetic demo data, docs/DEMO-DATA.md). Config
		// validation guarantees no live connector setting is present; the
		// early return makes sure no live connector is ever built here.
		// The file connectors are not *jamf.Connector / *intune.Connector,
		// so none of the Jamf / Intune write paths below can be wired.
		if p := cfg.CrowdStrikeFilePath(); p != "" {
			if err := add("crowdstrike file", func() (core.SourceConnector, error) {
				return crowdstrike.NewFile(crowdstrike.FileConfig{Path: p, IncludeServers: cfg.CrowdStrikeIncludeServers})
			}); err != nil {
				return nil, err
			}
		}
		if p := cfg.JamfFilePath(); p != "" {
			if err := add("jamf file", func() (core.SourceConnector, error) { return jamf.NewFile(p) }); err != nil {
				return nil, err
			}
		}
		if p := cfg.IntuneFilePath(); p != "" {
			if err := add("intune file", func() (core.SourceConnector, error) { return intune.NewFile(p) }); err != nil {
				return nil, err
			}
		}
		log.Info("sources read local files; the live Jamf, Intune and CrowdStrike connectors are off",
			"jamf_file", cfg.JamfFilePath(), "intune_file", cfg.IntuneFilePath(), "crowdstrike_file", cfg.CrowdStrikeFilePath())
		return out, nil
	}
	if cfg.CrowdStrikeConfigured() {
		if err := add("crowdstrike", func() (core.SourceConnector, error) {
			c, err := crowdstrike.New(crowdstrike.Config{
				ClientID: cfg.CrowdStrikeClientID, ClientSecret: cfg.CrowdStrikeClientSecret,
				Cloud: cfg.CrowdStrikeCloud, BaseURL: cfg.CrowdStrikeBaseURL,
				IncludeServers: cfg.CrowdStrikeIncludeServers, CollectApps: cfg.CrowdStrikeApps,
				CollectVulnerabilities: cfg.CrowdStrikeVulnerabilities,
				FullSyncInterval:       time.Duration(cfg.CrowdStrikeFullSyncHours) * time.Hour,
			})
			if err != nil {
				return nil, err
			}
			return c, nil
		}); err != nil {
			return nil, err
		}
	}
	if cfg.JamfConfigured() {
		if err := add("jamf", func() (core.SourceConnector, error) {
			c, err := jamf.New(jamf.Config{
				URL: cfg.JamfURL, ClientID: cfg.JamfClientID, ClientSecret: cfg.JamfClientSecret,
				Username: cfg.JamfUsername, Password: cfg.JamfPassword, PageSize: cfg.JamfPageSize,
			})
			if err != nil {
				return nil, err
			}
			return c, nil
		}); err != nil {
			return nil, err
		}
	}
	if cfg.IntuneConfigured() {
		if err := add("intune", func() (core.SourceConnector, error) {
			c, err := intune.New(intune.Config{
				TenantID: cfg.IntuneTenantID, ClientID: cfg.IntuneClientID, ClientSecret: cfg.IntuneClientSecret,
				IncludeApps: cfg.IntuneIncludeApps, AppConcurrency: cfg.IntuneAppConcurrency, KBScriptID: cfg.IntuneKBScriptID,
				GraphURL: opts.IntuneGraphURL, GraphBetaURL: opts.IntuneGraphBetaURL, LoginURL: opts.IntuneLoginURL,
			})
			if err != nil {
				return nil, err
			}
			return c, nil
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// fleetDeps are the inputs of newFleet.
type fleetDeps struct {
	cfg   *config.Config
	opts  Options
	log   *slog.Logger
	store core.Store
	ca    pki.CA
	svcs  *core.Services
	hook  *lateHook
}

// newFleet builds the module services and sets them on d.svcs.
func newFleet(ctx context.Context, d fleetDeps) (*fleet, error) {
	cfg, log := d.cfg, d.log
	f := &fleet{log: log, checkInterval: d.opts.FeedCheckInterval, refreshNow: make(chan struct{}, 1), intelNow: make(chan struct{}, 1)}
	if f.checkInterval <= 0 {
		f.checkInterval = DefaultFeedCheckInterval
	}
	fs, ok := d.store.(core.FullStore)
	if !ok {
		log.Warn("the store does not implement the fleet tables; posture, patching, sources and agents are off")
		return f, nil
	}
	loc, err := cfg.PostureLocation()
	if err != nil {
		return nil, fmt.Errorf("posture_timezone: %w", err)
	}

	// Public vulnerability feeds.
	fsvc, err := feeds.New(feeds.Config{
		Enabled: cfg.CVEFeeds, Store: fs, HTTP: d.opts.FeedsHTTPClient, URLs: d.opts.FeedURLs,
		MSRCMonths: cfg.CVEMSRCMonths, RefreshInterval: time.Duration(cfg.CVERefreshHours) * time.Hour,
		Log: log.With("component", "feeds"),
	})
	switch {
	case err == nil:
		if lerr := fsvc.Load(ctx); lerr != nil && !errors.Is(lerr, core.ErrNotImplemented) {
			log.Warn("feeds: stored state not loaded; feeds start empty", "err", lerr)
		}
		f.feeds = fsvc
	case notReady(log, "vulnerability feeds", err):
	default:
		return nil, fmt.Errorf("feeds: %w", err)
	}

	// Threat-intel feeds (NVD app CVEs, EPSS).
	f.intel = intel.New(intel.Config{
		Enabled: cfg.IntelFeeds && cfg.CVEFeeds, Store: fs, HTTP: d.opts.FeedsHTTPClient, URLs: d.opts.IntelURLs,
		NVDAPIKey: cfg.NVDAPIKey, RefreshInterval: time.Duration(cfg.CVERefreshHours) * time.Hour,
		Log: log.With("component", "intel"),
	})
	if lerr := f.intel.Load(ctx); lerr != nil && !errors.Is(lerr, core.ErrNotImplemented) {
		log.Warn("intel: stored state not loaded; intel feeds start empty", "err", lerr)
	}

	// Read-only connectors.
	conns, err := buildConnectors(cfg, d.opts, log.With("component", "connectors"))
	if err != nil {
		return nil, err
	}
	conns = append(conns, d.opts.ExtraConnectors...)
	f.connectors = conns
	ssvc, err := connectors.NewService(connectors.Config{
		Store: fs, Connectors: conns, Interval: time.Duration(cfg.PostureSyncMinutes) * time.Minute,
		OnSynced: func(core.SourceKind) { f.invalidatePosture() },
		Log:      log.With("component", "connectors"),
	})
	switch {
	case err == nil:
		f.sources = ssvc
	case notReady(log, "external sources", err):
	default:
		return nil, fmt.Errorf("connectors: %w", err)
	}

	// Posture.
	pcfg := posture.Config{
		Store: fs, Audit: d.svcs.Audit, Location: loc, Log: log.With("component", "posture"),
		Settings: core.PostureSettings{
			StaleDays: cfg.PostureStaleDays, SyncMinutes: cfg.PostureSyncMinutes,
			MinMacOS: cfg.PostureMinMacOS, LatestMacOS: cfg.PostureLatestMacOS,
			MinWindowsBuild: cfg.PostureMinWindowsBuild, LatestWindowsBuild: cfg.PostureLatestWindowsBuild,
		},
	}
	if f.sources != nil {
		pcfg.Sources = f.sources
	}
	if f.feeds != nil {
		pcfg.Feeds = f.feeds
	}
	if f.intel != nil {
		pcfg.Intel = f.intel
	}
	psvc, err := posture.NewService(pcfg)
	switch {
	case err == nil:
		f.posture = psvc
	case notReady(log, "posture", err):
	default:
		return nil, fmt.Errorf("posture: %w", err)
	}

	// Compliance baselines (embedded catalog; device data from posture).
	if f.posture != nil {
		ccfg := compliance.Config{Posture: f.posture, Organization: cfg.OrgName, Audit: d.svcs.Audit}
		if cfg.JamfDeploy {
			for _, c := range conns {
				if jc, ok := c.(*jamf.Connector); ok {
					ccfg.Deployer = jc
				}
			}
		}
		for _, c := range conns {
			if ic, ok := c.(*intune.Connector); ok {
				ccfg.Intune, ccfg.IntuneWrite = ic, cfg.IntuneWrite
			}
		}
		csvc, cerr := compliance.New(ccfg)
		if cerr != nil {
			return nil, fmt.Errorf("compliance: %w", cerr)
		}
		f.compliance = csvc
	}

	// Patching (needs posture for device data).
	if f.posture != nil {
		tsvc, err := patching.NewService(patching.Config{
			Store: fs, Posture: f.posture, Audit: d.svcs.Audit, Organization: cfg.OrgName,
			Location: loc, Log: log.With("component", "patching"),
		})
		switch {
		case err == nil:
			f.patching = tsvc
			var mac core.AppDeployer
			var win core.WindowsAppDeployer
			for _, c := range conns {
				if jc, ok := c.(*jamf.Connector); ok && cfg.JamfDeploy {
					mac = jc
					log.Info("update plans can deploy to Macs through Jamf App Installers")
				}
				if ic, ok := c.(*intune.Connector); ok && cfg.IntuneWrite {
					win = ic
					log.Info("update plans can deploy to Windows through Intune Remediations")
				}
			}
			if cfg.JamfDeploy && mac == nil {
				log.Warn("MDM_JAMF_DEPLOY is set but Jamf is not configured; Mac deployments stay off")
			}
			if cfg.IntuneWrite && win == nil {
				log.Warn("MDM_INTUNE_WRITE is set but Intune is not configured; Windows deployments stay off")
			}
			if d := patching.NewDeployer(tsvc, mac, win); d != nil {
				f.planDeploy = d
			}
		case notReady(log, "patching", err):
		default:
			return nil, fmt.Errorf("patching: %w", err)
		}
	}

	// Ordinode Agent services.
	if cfg.AgentAPI {
		asvc, err := agentapi.NewService(agentapi.ServiceConfig{
			Store: fs, CA: d.ca, Commands: d.svcs.Commands, Audit: d.svcs.Audit,
			ServerURL: cfg.ServerURL, Organization: cfg.OrgName, Log: log.With("component", "agent"),
		})
		switch {
		case err == nil:
			f.agents = asvc
			if d.hook != nil {
				d.hook.set(asvc)
			}
		case notReady(log, "agent", err):
		default:
			return nil, fmt.Errorf("agent service: %w", err)
		}
	}

	// Computer groups and popup rules (popups need the agent service).
	if f.posture != nil {
		pcfg := popups.Config{Store: fs, Posture: f.posture, Audit: d.svcs.Audit, Log: log.With("component", "popups")}
		if f.agents != nil {
			pcfg.Notifier = f.agents
		}
		if p, err := popups.New(pcfg); err == nil {
			f.popups = p
		} else {
			return nil, fmt.Errorf("popups: %w", err)
		}
	}

	// Third-party app patching through the agent (MDM_APP_PATCHING).
	if cfg.AppPatching {
		if err := f.buildAppPatch(cfg, &d, fs, log); err != nil {
			return nil, err
		}
	}

	// Never store typed nil pointers in the service interfaces.
	if f.feeds != nil {
		d.svcs.Feeds = f.feeds
	}
	if f.sources != nil {
		d.svcs.Sources = f.sources
	}
	if f.posture != nil {
		d.svcs.Posture = f.posture
	}
	if f.compliance != nil {
		d.svcs.Compliance = f.compliance
	}
	if f.patching != nil {
		d.svcs.Patching = f.patching
		if f.planDeploy != nil {
			d.svcs.PlanDeploy = f.planDeploy
		}
	}
	if f.agents != nil {
		d.svcs.Agents, d.svcs.Notifications, d.svcs.AgentDeploy = f.agents, f.agents, f.agents
	}
	if f.popups != nil {
		d.svcs.Popups = f.popups
	}
	if f.appPatch != nil {
		d.svcs.AppPatch = f.appPatch
	}
	return f, nil
}

// buildAppPatch builds the app patching service. Jamf / Intune delivery is
// wired only when their server flags allow writes (MDM_JAMF_DEPLOY /
// MDM_INTUNE_WRITE); the admin must still turn it on per connector.
func (f *fleet) buildAppPatch(cfg *config.Config, d *fleetDeps, fs core.FleetStore, log *slog.Logger) error {
	ps, ok := fs.(apppatch.Store)
	if !ok || f.posture == nil || f.agents == nil {
		log.Warn("MDM_APP_PATCHING is set but the store, posture or the agent API is unavailable; app patching stays off")
		return nil
	}
	cat, err := appcatalog.Default()
	if err != nil {
		return fmt.Errorf("app catalog: %w", err)
	}
	pc := apppatch.Config{Store: ps, Posture: f.posture, Catalog: cat,
		Discover: &appcatalog.Discoverer{Catalog: cat},
		Audit:    d.svcs.Audit, Log: log.With("component", "apppatch")}
	if f.popups != nil {
		pc.Groups = f.popups // static computer groups for the opt-in list
	}
	// Jamf / Intune writes need MDM_APP_PATCHING_TOOLS as well as the
	// connector's own write flag (shared with update plans / baselines).
	for _, c := range f.connectors {
		if jc, ok := c.(*jamf.Connector); ok && cfg.JamfDeploy && cfg.AppPatchingTools {
			pc.Jamf = jc
		}
		if ic, ok := c.(*intune.Connector); ok && cfg.IntuneWrite && cfg.AppPatchingTools {
			pc.Intune = ic
		}
	}
	svc, err := apppatch.New(pc)
	if err != nil {
		return fmt.Errorf("app patching: %w", err)
	}
	f.appPatch = svc
	log.Info("app patching through the Ordinode Agent is on", "catalog_apps", len(cat.Apps), "catalog_sha256", cat.SHA256(),
		"jamf_available", pc.Jamf != nil, "intune_available", pc.Intune != nil)
	return nil
}

func (f *fleet) invalidatePosture() {
	if f != nil && f.posture != nil {
		f.posture.Invalidate()
	}
}

// requestFeedRefresh is api.Config.RefreshFeeds: it wakes the scheduler,
// which runs a forced refresh within the server lifecycle.
func (f *fleet) requestFeedRefresh() {
	select {
	case f.refreshNow <- struct{}{}:
	default: // one already pending
	}
	select {
	case f.intelNow <- struct{}{}:
	default:
	}
}

// start runs the background work until stop: the connector scheduler
// (connectors.Service.Start), the posture snapshot refresher
// (posture.Service.Run) and the feeds refresher (due check at start
// and every checkInterval, forced refreshes on request; each refresh
// invalidates the posture cache).
func (f *fleet) start() {
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	if f.sources != nil {
		f.stopSync = f.sources.Start(ctx)
	}
	if f.posture != nil {
		// Build the posture snapshot now and keep it fresh in the
		// background, so no page load waits for a build (issue #12).
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.posture.Run(ctx)
		}()
	}
	if f.popups != nil && f.agents != nil {
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			t := time.NewTicker(popupEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := f.popups.Evaluate(ctx); err != nil && ctx.Err() == nil {
						f.log.Warn("popup rules failed", "err", err)
					}
					if f.appPatch != nil {
						if err := f.appPatch.Reconcile(ctx); err != nil && ctx.Err() == nil {
							f.log.Warn("patch job reconcile failed", "err", err)
						}
					}
				}
			}
		}()
	}
	if f.intel != nil {
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			refresh := func(force bool) {
				if f.intel.Refreshing() {
					return
				}
				if err := f.intel.Refresh(ctx, force); err != nil && ctx.Err() == nil {
					f.log.Warn("intel refresh failed", "err", err)
				}
				f.invalidatePosture()
			}
			if f.intel.Due() {
				refresh(false)
			}
			t := time.NewTicker(f.checkInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-f.intelNow:
					refresh(true)
				case <-t.C:
					if f.intel.Due() {
						refresh(false)
					}
				}
			}
		}()
	}
	if f.feeds == nil {
		return
	}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		refresh := func(force bool) {
			if f.feeds.Refreshing() {
				return
			}
			if err := f.feeds.Refresh(ctx, force); err != nil && ctx.Err() == nil && !errors.Is(err, core.ErrNotImplemented) {
				f.log.Warn("feeds refresh failed", "err", err)
			}
			f.invalidatePosture()
		}
		if f.feeds.Due() {
			refresh(false)
		}
		t := time.NewTicker(f.checkInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-f.refreshNow:
				refresh(true)
			case <-t.C:
				if f.feeds.Due() {
					refresh(false)
				}
			}
		}
	}()
}

// stop cancels the background work and waits for it.
func (f *fleet) stop() {
	if f == nil {
		return
	}
	f.stopOnce.Do(func() {
		if f.cancel != nil {
			f.cancel()
		}
		if f.stopSync != nil {
			f.stopSync()
		}
		f.wg.Wait()
	})
}

// agentHandler returns the /agent/v1/ handler: the agent API, or a JSON 501
// when the agent service is unavailable. nil when the agent API is off.
func agentHandler(cfg *config.Config, svcs *core.Services, ca pki.CA, certs identity.Extractor, log *slog.Logger) (http.Handler, error) {
	if !cfg.AgentAPI {
		return nil, nil
	}
	if svcs.Agents != nil {
		h, err := agentapi.NewHandler(agentapi.HandlerConfig{
			Agents: svcs.Agents, Notifications: svcs.Notifications, Patches: svcs.AppPatch, CA: ca,
			ClientCerts: certs, ClientIP: clientIPFunc(certs), Log: log.With("component", "agent-api"),
			ComplianceScript: func(baseline, macos string) (string, error) {
				if svcs.Compliance == nil {
					return "", core.ErrNotImplemented
				}
				text, _, err := svcs.Compliance.Script(baseline, macos, "check")
				return text, err
			},
		})
		if err == nil {
			return h, nil
		}
		if !notReady(log, "agent API handler", err) {
			return nil, fmt.Errorf("agent api: %w", err)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotImplemented)
		_, _ = w.Write([]byte(`{"error":{"code":"not_implemented","message":"the agent API is not available on this server"}}` + "\n"))
	}), nil
}

// agentLinks adapts agentapi's LinkApprover to api.AgentLinkService.
type agentLinks struct {
	svc *agentapi.Service
}

func (l agentLinks) PendingLinks(ctx context.Context) ([]api.PendingAgentLink, error) {
	in, err := l.svc.PendingLinks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]api.PendingAgentLink, 0, len(in))
	for _, p := range in {
		out = append(out, api.PendingAgentLink{
			AgentID: p.AgentID, DeviceID: p.DeviceID, CandidateDeviceID: p.CandidateDeviceID,
			Platform: p.Platform, ClaimedSerial: p.ClaimedSerial, Hostname: p.Hostname, CreatedAt: p.CreatedAt,
		})
	}
	return out, nil
}

func (l agentLinks) ApproveLink(ctx context.Context, agentID, deviceID string) (*core.Agent, error) {
	return l.svc.ApproveLink(ctx, agentID, deviceID)
}

// RejectLink refuses a pending link: the agent registration is revoked
// and deleted and its placeholder device removed (audited
// "agent.link_rejected" and "agent.deleted").
func (l agentLinks) RejectLink(ctx context.Context, agentID string) error {
	return l.svc.RejectLink(ctx, agentID)
}

var _ api.AgentLinkService = agentLinks{}
