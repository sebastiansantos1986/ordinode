package patching

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Deployer deploys update plan rings through a management tool (Jamf App
// Installers). It is the only part of patching that changes devices, and
// only when an admin asks for one ring at a time with the Mac count they
// confirmed.
type Deployer struct {
	svc  *Service
	tool core.AppDeployer
}

var _ core.PlanDeployService = (*Deployer)(nil)

// NewDeployer returns nil when tool is nil.
func NewDeployer(svc *Service, tool core.AppDeployer) *Deployer {
	if svc == nil || tool == nil {
		return nil
	}
	return &Deployer{svc: svc, tool: tool}
}

// toolError keeps core error kinds and turns anything else (an HTTP error
// from Jamf) into a readable conflict, so the message reaches the admin.
func toolError(err error) error {
	if err == nil {
		return nil
	}
	for _, k := range []error{core.ErrInvalid, core.ErrNotFound, core.ErrConflict, core.ErrUnauthorized, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, k) {
			return err
		}
	}
	return fmt.Errorf("%w: %v", core.ErrConflict, err)
}

// DeployTitles implements core.PlanDeployService.
func (d *Deployer) DeployTitles(ctx context.Context, q string) ([]core.AppTitle, error) {
	t, err := d.tool.SearchAppTitles(ctx, q)
	return t, toolError(err)
}

// ringTargets returns the ring's Macs that have the plan's app below the
// target version and a Jamf computer ID.
func (d *Deployer) ringTargets(ctx context.Context, planID string, ring int) (*core.UpdatePlan, *core.RingDeployPreview, []string, error) {
	p, err := d.svc.cfg.Store.GetUpdatePlan(ctx, planID)
	if err != nil {
		return nil, nil, nil, err
	}
	if ring < 0 || ring >= len(p.Rings) {
		return nil, nil, nil, fmt.Errorf("%w: ring %d does not exist", core.ErrNotFound, ring+1)
	}
	snap, err := d.svc.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, nil, nil, err
	}
	res, err := EvaluateUpdatePlan(*p, snap.Devices, d.svc.now(), d.svc.cfg.Location)
	if err != nil {
		return nil, nil, nil, err
	}
	byID := make(map[string]*core.FleetDevice, len(snap.Devices))
	for i := range snap.Devices {
		byID[snap.Devices[i].ID] = &snap.Devices[i]
	}
	pv := &core.RingDeployPreview{Ring: p.Rings[ring].Name, Tool: "jamf", Skipped: map[string]int{}, Members: []core.PlanMember{}, Deployment: p.Rings[ring].Deployment}
	var ids []string
	for _, m := range res.Rings[ring].Members {
		dev := byID[m.DeviceID]
		switch {
		case m.Platform != string(core.PlatformMacOS):
			pv.Skipped["not a Mac (deploy Windows through Intune)"]++
		case m.Status == MemberUpdated:
			pv.Skipped["already on the target version"]++
		case m.Status != MemberPending:
			pv.Skipped["no version data"]++
		case dev == nil || dev.Sources[core.SourceJamf].ID == "":
			pv.Skipped["not in Jamf"]++
		default:
			ids = append(ids, dev.Sources[core.SourceJamf].ID)
			pv.Members = append(pv.Members, m)
		}
	}
	sort.Strings(ids)
	pv.Computers = len(ids)
	return p, pv, ids, nil
}

// PreviewRingDeploy implements core.PlanDeployService.
func (d *Deployer) PreviewRingDeploy(ctx context.Context, planID string, ring int) (*core.RingDeployPreview, error) {
	_, pv, _, err := d.ringTargets(ctx, planID, ring)
	return pv, err
}

func groupName(p *core.UpdatePlan, ring int) string {
	n := "Ordinode · " + p.Name + " · " + p.Rings[ring].Name
	if len(n) > 180 {
		n = n[:180]
	}
	return n
}

// DeployRing implements core.PlanDeployService.
func (d *Deployer) DeployRing(ctx context.Context, planID string, ring int, appTitleID string, confirm int) (*core.RingDeployment, error) {
	appTitleID = strings.TrimSpace(appTitleID)
	if appTitleID == "" {
		return nil, fmt.Errorf("%w: choose the app from the Jamf App Catalog", core.ErrInvalid)
	}
	p, pv, ids, err := d.ringTargets(ctx, planID, ring)
	if err != nil {
		return nil, err
	}
	if p.Status == core.PlanStatusPaused || p.Status == core.PlanStatusDone {
		return nil, fmt.Errorf("%w: the plan is %s; set it active to deploy", core.ErrConflict, p.Status)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: no Macs in this ring need the update", core.ErrInvalid)
	}
	if confirm != len(ids) {
		return nil, fmt.Errorf("%w: the ring now has %d Macs to update (you confirmed %d); review and confirm again", core.ErrConflict, len(ids), confirm)
	}
	dep, err := d.tool.DeployApp(ctx, core.AppDeployRequest{Name: groupName(p, ring), AppTitleID: appTitleID, ComputerIDs: ids, Existing: p.Rings[ring].Deployment})
	if err != nil {
		d.svc.audit(ctx, "update_plan.deploy_failed", "update_plan", p.ID, map[string]string{"ring": pv.Ring, "tool": "jamf", "error": err.Error()})
		return nil, toolError(err)
	}
	dep.By = core.ActorFromContext(ctx)
	if err := d.saveDeployment(ctx, p.ID, ring, dep); err != nil {
		return nil, err
	}
	d.svc.audit(ctx, "update_plan.deployed", "update_plan", p.ID, map[string]string{
		"ring": pv.Ring, "tool": "jamf", "app": dep.AppTitle, "app_version": dep.AppVersion,
		"computers": strconv.Itoa(dep.Computers), "jamf_deployment": dep.DeploymentID, "jamf_group": dep.GroupName})
	return dep, nil
}

// StopRing implements core.PlanDeployService.
func (d *Deployer) StopRing(ctx context.Context, planID string, ring int) (*core.RingDeployment, error) {
	p, err := d.svc.cfg.Store.GetUpdatePlan(ctx, planID)
	if err != nil {
		return nil, err
	}
	if ring < 0 || ring >= len(p.Rings) || p.Rings[ring].Deployment == nil {
		return nil, fmt.Errorf("%w: this ring has not been deployed", core.ErrNotFound)
	}
	dep := *p.Rings[ring].Deployment
	if err := d.tool.StopAppDeployment(ctx, dep.DeploymentID); err != nil {
		return nil, toolError(err)
	}
	dep.State = core.DeploymentStopped
	dep.By = core.ActorFromContext(ctx)
	dep.At = d.svc.now().UTC()
	if err := d.saveDeployment(ctx, p.ID, ring, &dep); err != nil {
		return nil, err
	}
	d.svc.audit(ctx, "update_plan.deploy_stopped", "update_plan", p.ID, map[string]string{"ring": p.Rings[ring].Name, "tool": "jamf", "jamf_deployment": dep.DeploymentID})
	return &dep, nil
}

// RingDeployStatus implements core.PlanDeployService.
func (d *Deployer) RingDeployStatus(ctx context.Context, planID string, ring int) (map[string]any, error) {
	p, err := d.svc.cfg.Store.GetUpdatePlan(ctx, planID)
	if err != nil {
		return nil, err
	}
	if ring < 0 || ring >= len(p.Rings) || p.Rings[ring].Deployment == nil {
		return nil, fmt.Errorf("%w: this ring has not been deployed", core.ErrNotFound)
	}
	st, err := d.tool.AppDeploymentStatus(ctx, p.Rings[ring].Deployment.DeploymentID)
	return st, toolError(err)
}

// saveDeployment stores dep on the ring (re-reading the plan so a
// concurrent edit is not lost).
func (d *Deployer) saveDeployment(ctx context.Context, planID string, ring int, dep *core.RingDeployment) error {
	p, err := d.svc.cfg.Store.GetUpdatePlan(ctx, planID)
	if err != nil {
		return err
	}
	if ring >= len(p.Rings) {
		return fmt.Errorf("%w: the plan's rings changed", core.ErrConflict)
	}
	p.Rings[ring].Deployment = dep
	p.UpdatedAt = d.svc.now()
	return d.svc.cfg.Store.UpdateUpdatePlan(ctx, p)
}
