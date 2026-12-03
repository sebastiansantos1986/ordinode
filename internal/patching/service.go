package patching

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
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
	ListNotifications(ctx context.Context, f core.NotificationFilter) ([]core.AgentNotification, error)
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
//
// Safety: nothing here downloads, executes, elevates, installs, restarts,
// enqueues MDM commands or talks to agents. Remediations are simulation-only
// drafts; update plans only read inventory. The one exception is Deployer
// (deploy.go), which deploys a ring through Jamf when an admin confirms it.
type Service struct {
	cfg Config
}

var _ core.PatchService = (*Service)(nil)

// Maximum suggestions returned by UpdatePlans (PatchOps).
const maxSuggestions = 300

// NewService validates cfg (Store and Posture required -> ErrInvalid).
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("patching: store required: %w", core.ErrInvalid)
	}
	if cfg.Posture == nil {
		return nil, fmt.Errorf("patching: posture service required: %w", core.ErrInvalid)
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.IDs == nil {
		cfg.IDs = core.RandomIDs{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Service{cfg: cfg}, nil
}

func isNotImplemented(err error) bool { return errors.Is(err, core.ErrNotImplemented) }

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

func (s *Service) audit(ctx context.Context, action, targetType, targetID string, details map[string]string) {
	if s.cfg.Audit == nil {
		return
	}
	if err := s.cfg.Audit.Record(ctx, core.AuditEvent{Action: action, TargetType: targetType, TargetID: targetID, Details: details}); err != nil {
		s.cfg.Log.Warn("patching: audit failed", "action", action, "err", err)
	}
}

// ---------------------------------------------------------------------------
// Catalog

// ListCatalog implements core.PatchService.
func (s *Service) ListCatalog(ctx context.Context) ([]core.CatalogEntry, error) {
	list, err := s.cfg.Store.ListCatalogEntries(ctx)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []core.CatalogEntry{}
	}
	return list, nil
}

// SaveCatalogEntry implements core.PatchService.
func (s *Service) SaveCatalogEntry(ctx context.Context, in core.CatalogInput) (*core.CatalogEntry, error) {
	clean, identity, err := SanitizeCatalogInput(in)
	if err != nil {
		return nil, err
	}
	now := s.now()
	existing, err := s.cfg.Store.GetCatalogEntryByIdentity(ctx, identity)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	e := &core.CatalogEntry{
		Identity:        identity,
		Platform:        clean.Platform,
		Name:            clean.Name,
		Identifier:      clean.Identifier,
		ApprovedVersion: clean.ApprovedVersion,
		Severity:        clean.Severity,
		Source:          CatalogSourceAdministrator,
		UpdatedAt:       now,
	}
	if existing != nil {
		e.ID, e.CreatedAt = existing.ID, existing.CreatedAt
		err = s.cfg.Store.UpdateCatalogEntry(ctx, e)
	} else {
		e.ID, e.CreatedAt = "cat_"+s.cfg.IDs.NewID(), now
		err = s.cfg.Store.CreateCatalogEntry(ctx, e)
	}
	if err != nil {
		return nil, err
	}
	s.audit(ctx, "catalog.saved", "catalog_entry", e.ID, map[string]string{
		"identity": e.Identity, "name": e.Name, "approved_version": e.ApprovedVersion, "severity": e.Severity})
	return e, nil
}

// DeleteCatalogEntry implements core.PatchService.
func (s *Service) DeleteCatalogEntry(ctx context.Context, id string) error {
	e, err := s.cfg.Store.GetCatalogEntry(ctx, id)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.DeleteCatalogEntry(ctx, id); err != nil {
		return err
	}
	s.audit(ctx, "catalog.deleted", "catalog_entry", id, map[string]string{"identity": e.Identity, "name": e.Name})
	return nil
}

// ---------------------------------------------------------------------------
// Findings and remediation drafts

// Findings implements core.PatchService. FindingFilter.DeviceID accepts a
// FleetDevice.ID or an Ordinode Device.ID.
func (s *Service) Findings(ctx context.Context, f core.FindingFilter) ([]core.Finding, error) {
	snap, err := s.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	catalog, err := s.cfg.Store.ListCatalogEntries(ctx)
	if err != nil {
		return nil, err
	}
	var all []core.Finding
	for i := range snap.Devices {
		d := &snap.Devices[i]
		if f.DeviceID != "" && d.ID != f.DeviceID && d.DeviceID != f.DeviceID {
			continue
		}
		findings, _ := Assess(d, catalog)
		all = append(all, findings...)
	}
	ff := f
	ff.DeviceID = ""
	return page(filterFindings(all, ff), f.Page), nil
}

// DevicePatches implements core.PatchService.
func (s *Service) DevicePatches(ctx context.Context, deviceID string) (*core.DevicePatchReport, error) {
	d, err := s.cfg.Posture.Device(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	catalog, err := s.cfg.Store.ListCatalogEntries(ctx)
	if err != nil {
		return nil, err
	}
	findings, sum := Assess(d, catalog)
	rems, err := s.cfg.Store.ListRemediations(ctx, core.RemediationFilter{DeviceID: d.ID, Page: core.Page{Limit: core.MaxPageLimit}})
	if err != nil {
		return nil, err
	}
	if rems == nil {
		rems = []core.Remediation{}
	}
	return &core.DevicePatchReport{DeviceID: d.ID, Summary: sum, Software: findings, Remediations: rems}, nil
}

// CreateRemediation implements core.PatchService. The draft is recorded
// only: execution mode is always simulation and nothing is ever sent to the
// device.
func (s *Service) CreateRemediation(ctx context.Context, req core.CreateRemediationRequest) (*core.Remediation, error) {
	if strings.TrimSpace(req.DeviceID) == "" || strings.TrimSpace(req.CatalogID) == "" {
		return nil, invalidf("device_id and catalog_id are required")
	}
	entry, err := s.cfg.Store.GetCatalogEntry(ctx, req.CatalogID)
	if err != nil {
		return nil, err
	}
	d, err := s.cfg.Posture.Device(ctx, req.DeviceID)
	if err != nil {
		return nil, err
	}
	findings, _ := Assess(d, []core.CatalogEntry{*entry})
	var hit *core.Finding
	for i := range findings {
		if findings[i].CatalogID != entry.ID || findings[i].Status != core.FindingOutdated {
			continue
		}
		// Several copies of the app: draft for the oldest one.
		if hit == nil || core.CompareVersions(findings[i].InstalledVersion, hit.InstalledVersion) < 0 {
			hit = &findings[i]
		}
	}
	if hit == nil {
		return nil, invalidf("%s is not outdated on this device", entry.Name)
	}
	r := &core.Remediation{
		ID:               "rem_" + s.cfg.IDs.NewID(),
		DeviceID:         d.ID,
		CatalogID:        entry.ID,
		SoftwareName:     hit.SoftwareName,
		InstalledVersion: hit.InstalledVersion,
		TargetVersion:    entry.ApprovedVersion,
		Type:             core.RemediationTypeInstallPkg,
		Status:           core.RemediationStatusDraft,
		ExecutionMode:    core.RemediationModeSimulation,
		CreatedBy:        core.ActorFromContext(ctx),
		CreatedAt:        s.now(),
	}
	if err := s.cfg.Store.CreateRemediation(ctx, r); err != nil {
		return nil, err
	}
	s.audit(ctx, "remediation.drafted", "remediation", r.ID, map[string]string{
		"device_id": r.DeviceID, "catalog_id": r.CatalogID, "software": r.SoftwareName,
		"installed_version": r.InstalledVersion, "target_version": r.TargetVersion, "execution_mode": r.ExecutionMode})
	return r, nil
}

// ListRemediations implements core.PatchService.
func (s *Service) ListRemediations(ctx context.Context, f core.RemediationFilter) ([]core.Remediation, error) {
	f.Page = f.Page.Normalize()
	list, err := s.cfg.Store.ListRemediations(ctx, f)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []core.Remediation{}
	}
	return list, nil
}

// ---------------------------------------------------------------------------
// Update plans

func planSeries(id string) string { return core.MetricSeriesPlanPrefix + id }

// evaluateStored evaluates a stored plan; a plan whose conditions no longer
// parse is returned with empty rings (and logged) instead of failing the
// whole list.
func (s *Service) evaluateStored(p core.UpdatePlan, devices []core.FleetDevice, now time.Time) (*core.UpdatePlanProgress, error) {
	res, err := EvaluateUpdatePlan(p, devices, now, s.cfg.Location)
	if err == nil {
		return res, nil
	}
	if !errors.Is(err, core.ErrInvalid) {
		return nil, err
	}
	s.cfg.Log.Warn("patching: stored update plan does not evaluate", "plan", p.ID, "err", err)
	res = &core.UpdatePlanProgress{UpdatePlan: p, State: p.Status, Rings: make([]core.RingProgress, len(p.Rings))}
	for i, r := range p.Rings {
		res.Rings[i] = core.RingProgress{PlanRing: r, State: RingEmpty}
	}
	if p.Status == core.PlanStatusActive {
		res.State = PlanOnTrack
	}
	return res, nil
}

// recordHistory stores today's point of a plan (only when it changed),
// keeps planHistoryMax points and returns the series.
func (s *Service) recordHistory(ctx context.Context, res *core.UpdatePlanProgress, now time.Time) {
	series := planSeries(res.ID)
	today := localDate(now, s.cfg.Location)
	points, err := s.cfg.Store.ListMetricPoints(ctx, series, "")
	if err != nil {
		s.cfg.Log.Warn("patching: plan history", "plan", res.ID, "err", err)
		return
	}
	point := core.PlanHistoryPoint{Date: today, Updated: res.Totals.Updated, Pending: res.Totals.Pending}
	history := make([]core.PlanHistoryPoint, 0, len(points)+1)
	changed := true
	for _, mp := range points {
		var hp core.PlanHistoryPoint
		if err := json.Unmarshal(mp.Value, &hp); err != nil {
			continue
		}
		hp.Date = mp.Date
		if hp.Date == today {
			changed = hp.Updated != point.Updated || hp.Pending != point.Pending
			continue
		}
		history = append(history, hp)
	}
	history = append(history, point)
	if len(history) > planHistoryMax {
		history = history[len(history)-planHistoryMax:]
	}
	res.History = history
	if !changed {
		return
	}
	raw, _ := json.Marshal(point)
	if err := s.cfg.Store.PutMetricPoint(ctx, core.MetricPoint{Series: series, Date: today, Value: raw}); err != nil {
		s.cfg.Log.Warn("patching: plan history", "plan", res.ID, "err", err)
		return
	}
	if err := s.cfg.Store.PruneMetricPoints(ctx, series, planHistoryMax); err != nil {
		s.cfg.Log.Warn("patching: plan history prune", "plan", res.ID, "err", err)
	}
}

// UpdatePlans implements core.PatchService.
func (s *Service) UpdatePlans(ctx context.Context) (*core.UpdatePlansData, error) {
	snap, err := s.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	plans, err := s.cfg.Store.ListUpdatePlans(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := &core.UpdatePlansData{GeneratedAt: snap.GeneratedAt, Plans: []core.UpdatePlanProgress{}, Suggestions: []core.PlanSuggestion{}}
	for _, p := range plans {
		res, err := s.evaluateStored(p, snap.Devices, now)
		if err != nil {
			return nil, err
		}
		s.recordHistory(ctx, res, now)
		stripMembers(res)
		out.Plans = append(out.Plans, *res)
	}
	for _, a := range snap.Apps {
		if a.Behind <= 0 {
			continue
		}
		out.Suggestions = append(out.Suggestions, core.PlanSuggestion{Name: a.Name, Platform: a.Platform,
			TargetVersion: a.TargetVersion, Behind: a.Behind, Installs: a.Installs})
		if len(out.Suggestions) == maxSuggestions {
			break
		}
	}
	return out, nil
}

// UpdatePlan implements core.PatchService.
func (s *Service) UpdatePlan(ctx context.Context, id string, withMembers bool) (*core.UpdatePlanProgress, error) {
	p, err := s.cfg.Store.GetUpdatePlan(ctx, id)
	if err != nil {
		return nil, err
	}
	snap, err := s.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	now := s.now()
	res, err := s.evaluateStored(*p, snap.Devices, now)
	if err != nil {
		return nil, err
	}
	s.recordHistory(ctx, res, now)
	if !withMembers {
		stripMembers(res)
	}
	return res, nil
}

// SaveUpdatePlan implements core.PatchService. An empty ID creates a plan;
// a non-empty ID must name an existing plan (ErrNotFound).
func (s *Service) SaveUpdatePlan(ctx context.Context, in core.UpdatePlan) (*core.UpdatePlan, error) {
	var existing *core.UpdatePlan
	if in.ID != "" {
		e, err := s.cfg.Store.GetUpdatePlan(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		existing = e
	}
	in.CreatedAt, in.UpdatedAt = time.Time{}, time.Time{}
	p, err := SanitizeUpdatePlan(in)
	if err != nil {
		return nil, err
	}
	// Deployments are written only by the Deployer: keep the stored ones
	// (matched by ring name) and ignore anything the client sent.
	if existing != nil {
		for i := range p.Rings {
			for _, old := range existing.Rings {
				if old.Deployment != nil && strings.EqualFold(old.Name, p.Rings[i].Name) {
					p.Rings[i].Deployment = old.Deployment
				}
			}
		}
	}
	plans, err := s.cfg.Store.ListUpdatePlans(ctx)
	if err != nil {
		return nil, err
	}
	for _, other := range plans {
		if (existing == nil || other.ID != existing.ID) && strings.EqualFold(other.Name, p.Name) {
			return nil, &conflictError{msg: fmt.Sprintf("A plan named %q already exists", p.Name)}
		}
	}
	now := s.now()
	p.UpdatedAt = now
	if existing != nil {
		p.ID, p.CreatedAt = existing.ID, existing.CreatedAt
		err = s.cfg.Store.UpdateUpdatePlan(ctx, &p)
	} else {
		if len(plans) >= maxPlans {
			return nil, &conflictError{msg: fmt.Sprintf("At most %d update plans; delete one first", maxPlans)}
		}
		p.ID, p.CreatedAt = newPlanID(), now
		err = s.cfg.Store.CreateUpdatePlan(ctx, &p)
	}
	if err != nil {
		return nil, err
	}
	s.audit(ctx, "update_plan.saved", "update_plan", p.ID, map[string]string{
		"name": p.Name, "target_version": p.TargetVersion, "status": p.Status})
	return &p, nil
}

// PreviewUpdatePlan implements core.PatchService (dry run of an unsaved
// plan; nothing is stored).
func (s *Service) PreviewUpdatePlan(ctx context.Context, in core.UpdatePlan) (*core.UpdatePlanProgress, error) {
	p, err := SanitizeUpdatePlan(in)
	if err != nil {
		return nil, err
	}
	snap, err := s.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	res, err := EvaluateUpdatePlan(p, snap.Devices, s.now(), s.cfg.Location)
	if err != nil {
		return nil, err
	}
	stripMembers(res)
	return res, nil
}

// DeleteUpdatePlan implements core.PatchService (its history goes too).
func (s *Service) DeleteUpdatePlan(ctx context.Context, id string) error {
	p, err := s.cfg.Store.GetUpdatePlan(ctx, id)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.DeleteUpdatePlan(ctx, id); err != nil {
		return err
	}
	if err := s.cfg.Store.DeleteMetricSeries(ctx, planSeries(id)); err != nil {
		s.cfg.Log.Warn("patching: delete plan history", "plan", id, "err", err)
	}
	s.audit(ctx, "update_plan.deleted", "update_plan", id, map[string]string{"name": p.Name})
	return nil
}

// PlanMembersCSV implements core.PatchService (columns as the PatchOps
// console export: device,user,ring,version,status,last_seen).
func (s *Service) PlanMembersCSV(ctx context.Context, id string, w io.Writer) error {
	res, err := s.UpdatePlan(ctx, id, true)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"device", "user", "ring", "version", "status", "last_seen"})
	for _, r := range res.Rings {
		for _, m := range r.Members {
			last := ""
			if m.LastSeen != nil {
				last = m.LastSeen.UTC().Format(time.RFC3339)
			}
			_ = cw.Write(neutralizeRow([]string{m.Hostname, m.User, r.Name, m.Version, m.Status, last}))
		}
	}
	cw.Flush()
	return cw.Error()
}

func neutralizeRow(row []string) []string {
	for i := range row {
		row[i] = NeutralizeCSVCell(row[i])
	}
	return row
}
