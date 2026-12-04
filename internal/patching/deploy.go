package patching

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
)

// Deployer deploys update plan rings through a management tool (Jamf App
// Installers). It is the only part of patching that changes devices, and
// only when an admin asks for one ring at a time with the Mac count they
// confirmed.
type Deployer struct {
	svc  *Service
	tool core.AppDeployer        // Macs: Jamf App Installers (nil = off)
	win  core.WindowsAppDeployer // PCs: Intune Remediations (nil = off)
}

var _ core.PlanDeployService = (*Deployer)(nil)

// NewDeployer returns nil when neither tool is set.
func NewDeployer(svc *Service, tool core.AppDeployer, win core.WindowsAppDeployer) *Deployer {
	if svc == nil || (tool == nil && win == nil) {
		return nil
	}
	return &Deployer{svc: svc, tool: tool, win: win}
}

func (d *Deployer) macOn() error {
	if d.tool == nil {
		return fmt.Errorf("%w: deploying to Macs through Jamf is turned off; set MDM_JAMF_DEPLOY=true", core.ErrNotImplemented)
	}
	return nil
}

func (d *Deployer) winOn() error {
	if d.win == nil {
		return fmt.Errorf("%w: deploying to Windows through Intune is turned off; set MDM_INTUNE_WRITE=true", core.ErrNotImplemented)
	}
	return nil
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
	if err := d.macOn(); err != nil {
		return nil, err
	}
	t, err := d.tool.SearchAppTitles(ctx, q)
	return t, toolError(err)
}

// ringTargets returns the ring's Macs that have the plan's app below the
// target version and a Jamf computer ID.
func (d *Deployer) ringTargets(ctx context.Context, planID string, ring int, platform string) (*core.UpdatePlan, *core.RingDeployPreview, []string, error) {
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
	tool, src, other, notIn := "jamf", core.SourceJamf, "not a Mac (deploy Windows through Intune)", "not in Jamf"
	if platform == string(core.PlatformWindows) {
		tool, src, other, notIn = "intune", core.SourceIntune, "not a Windows PC (deploy Macs through Jamf)", "not in Intune"
	}
	pv := &core.RingDeployPreview{Ring: p.Rings[ring].Name, Tool: tool, Skipped: map[string]int{}, Members: []core.PlanMember{}, Deployment: p.Rings[ring].Deployment}
	var ids []string
	for _, m := range res.Rings[ring].Members {
		dev := byID[m.DeviceID]
		switch {
		case m.Platform != platform:
			pv.Skipped[other]++
		case m.Status == MemberUpdated:
			pv.Skipped["already on the target version"]++
		case m.Status != MemberPending:
			pv.Skipped["no version data"]++
		case dev == nil || dev.Sources[src].ID == "":
			pv.Skipped[notIn]++
		default:
			ids = append(ids, dev.Sources[src].ID)
			pv.Members = append(pv.Members, m)
		}
	}
	sort.Strings(ids)
	pv.Computers = len(ids)
	return p, pv, ids, nil
}

// PreviewRingDeploy implements core.PlanDeployService.
func (d *Deployer) PreviewRingDeploy(ctx context.Context, planID string, ring int) (*core.RingDeployPreview, error) {
	if err := d.macOn(); err != nil {
		return nil, err
	}
	_, pv, _, err := d.ringTargets(ctx, planID, ring, string(core.PlatformMacOS))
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
	if err := d.macOn(); err != nil {
		return nil, err
	}
	if appTitleID == "" {
		return nil, fmt.Errorf("%w: choose the app from the Jamf App Catalog", core.ErrInvalid)
	}
	p, pv, ids, err := d.ringTargets(ctx, planID, ring, string(core.PlatformMacOS))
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
	if dep.Tool == "intune" {
		if err := d.winOn(); err != nil {
			return nil, err
		}
		if err := d.win.StopRemediation(ctx, dep.DeploymentID); err != nil {
			return nil, toolError(err)
		}
	} else {
		if err := d.macOn(); err != nil {
			return nil, err
		}
		if err := d.tool.StopAppDeployment(ctx, dep.DeploymentID); err != nil {
			return nil, toolError(err)
		}
	}
	dep.State = core.DeploymentStopped
	dep.By = core.ActorFromContext(ctx)
	dep.At = d.svc.now().UTC()
	if err := d.saveDeployment(ctx, p.ID, ring, &dep); err != nil {
		return nil, err
	}
	d.svc.audit(ctx, "update_plan.deploy_stopped", "update_plan", p.ID, map[string]string{"ring": p.Rings[ring].Name, "tool": firstNonEmpty(dep.Tool, "jamf"), "deployment": dep.DeploymentID})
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
	dep := p.Rings[ring].Deployment
	if dep.Tool == "intune" {
		if err := d.winOn(); err != nil {
			return nil, err
		}
		st, err := d.win.RemediationStatus(ctx, dep.DeploymentID)
		return st, toolError(err)
	}
	if err := d.macOn(); err != nil {
		return nil, err
	}
	st, err := d.tool.AppDeploymentStatus(ctx, dep.DeploymentID)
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

// planAppMatch returns the installed-app name a plan tracks (the quoted
// value of its Software clause: `e/ Software f/ Name = "Google Chrome"`).
func planAppMatch(p *core.UpdatePlan) string {
	if i := strings.Index(p.App, `"`); i >= 0 {
		if j := strings.Index(p.App[i+1:], `"`); j > 0 {
			return strings.TrimSpace(p.App[i+1 : i+1+j])
		}
	}
	return ""
}

// WindowsPackage implements core.PlanDeployService.
func (d *Deployer) WindowsPackage(ctx context.Context, planID string) (*core.WindowsPackage, error) {
	if err := d.winOn(); err != nil {
		return nil, err
	}
	p, err := d.svc.cfg.Store.GetUpdatePlan(ctx, planID)
	if err != nil {
		return nil, err
	}
	m := planAppMatch(p)
	id, product := intel.WingetID(m)
	return &core.WindowsPackage{WingetID: id, Product: product, AppMatch: m}, nil
}

// EntraGroups implements core.PlanDeployService.
func (d *Deployer) EntraGroups(ctx context.Context, q string) ([]core.DirectoryGroup, error) {
	if err := d.winOn(); err != nil {
		return nil, err
	}
	g, err := d.win.SearchGroups(ctx, q)
	return g, toolError(err)
}

// PreviewWindowsRing implements core.PlanDeployService.
func (d *Deployer) PreviewWindowsRing(ctx context.Context, planID string, ring int) (*core.RingDeployPreview, error) {
	if err := d.winOn(); err != nil {
		return nil, err
	}
	_, pv, _, err := d.ringTargets(ctx, planID, ring, string(core.PlatformWindows))
	return pv, err
}

// DeployWindowsRing implements core.PlanDeployService: one Intune
// Remediation for the ring, assigned to the chosen Entra group. The PCs it
// updates are the group's PCs below the target version; the preview count
// the admin confirms is the ring's PCs that need it.
func (d *Deployer) DeployWindowsRing(ctx context.Context, planID string, ring int, req core.WindowsRingDeploy) (*core.RingDeployment, error) {
	if err := d.winOn(); err != nil {
		return nil, err
	}
	p, pv, ids, err := d.ringTargets(ctx, planID, ring, string(core.PlatformWindows))
	if err != nil {
		return nil, err
	}
	if p.Status == core.PlanStatusPaused || p.Status == core.PlanStatusDone {
		return nil, fmt.Errorf("%w: the plan is %s; set it active to deploy", core.ErrConflict, p.Status)
	}
	if strings.TrimSpace(p.TargetVersion) == "" {
		return nil, fmt.Errorf("%w: the plan has no target version", core.ErrInvalid)
	}
	m := planAppMatch(p)
	if m == "" {
		return nil, fmt.Errorf("%w: the plan's Software must name the app in quotes (e/ Software f/ Name = \"Google Chrome\")", core.ErrInvalid)
	}
	if req.ConfirmComputers != len(ids) {
		return nil, fmt.Errorf("%w: the ring now has %d PCs to update (you confirmed %d); review and confirm again", core.ErrConflict, len(ids), req.ConfirmComputers)
	}
	dep, err := d.win.DeployRemediation(ctx, core.WindowsDeployRequest{Name: groupName(p, ring), WingetID: strings.TrimSpace(req.WingetID), AppMatch: m,
		TargetVersion: strings.TrimSpace(p.TargetVersion), GroupID: strings.TrimSpace(req.GroupID), GroupName: strings.TrimSpace(req.GroupName), Existing: p.Rings[ring].Deployment})
	if err != nil {
		d.svc.audit(ctx, "update_plan.deploy_failed", "update_plan", p.ID, map[string]string{"ring": pv.Ring, "tool": "intune", "error": err.Error()})
		return nil, toolError(err)
	}
	dep.Computers = len(ids)
	dep.By = core.ActorFromContext(ctx)
	if err := d.saveDeployment(ctx, p.ID, ring, dep); err != nil {
		return nil, err
	}
	d.svc.audit(ctx, "update_plan.deployed", "update_plan", p.ID, map[string]string{
		"ring": pv.Ring, "tool": "intune", "app": m, "winget": dep.AppTitleID, "target": dep.AppVersion,
		"pcs": strconv.Itoa(dep.Computers), "remediation": dep.DeploymentID, "entra_group": dep.GroupName})
	return dep, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
