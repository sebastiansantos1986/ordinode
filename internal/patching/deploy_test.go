package patching

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

type fakeDeployTool struct {
	reqs    []core.AppDeployRequest
	stopped []string
	fail    error
}

func (f *fakeDeployTool) SearchAppTitles(context.Context, string) ([]core.AppTitle, error) {
	return []core.AppTitle{{ID: "0BF", Name: "Google Chrome", Version: "143.0.1"}}, nil
}
func (f *fakeDeployTool) DeployApp(_ context.Context, r core.AppDeployRequest) (*core.RingDeployment, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	f.reqs = append(f.reqs, r)
	return &core.RingDeployment{Tool: "jamf", AppTitleID: r.AppTitleID, AppTitle: "Google Chrome", DeploymentID: "d1", SmartGroupID: "s1", StaticGroupID: "g1",
		GroupName: r.Name, Computers: len(r.ComputerIDs), State: core.DeploymentDeployed}, nil
}
func (f *fakeDeployTool) StopAppDeployment(_ context.Context, id string) error {
	f.stopped = append(f.stopped, id)
	return nil
}
func (f *fakeDeployTool) AppDeploymentStatus(context.Context, string) (map[string]any, error) {
	return map[string]any{"installed": 1}, nil
}

func TestDeployRing(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	mac := func(id, host, ver, jamfID string) core.FleetDevice {
		d := core.FleetDevice{ID: id, Hostname: host, Platform: "macos", LastCheckIn: &now, AppsSource: core.SourceJamf,
			Apps: []core.SourceApp{{Name: "Google Chrome", Version: ver}}, Sources: map[core.SourceKind]core.SourcePresence{}}
		if jamfID != "" {
			d.Sources[core.SourceJamf] = core.SourcePresence{ID: jamfID}
		}
		return d
	}
	devs := []core.FleetDevice{
		mac("a", "mac-a", "142.0", "11"),   // needs it
		mac("b", "mac-b", "143.0.1", "12"), // already updated
		mac("c", "mac-c", "141.0", ""),     // not in Jamf
		{ID: "w", Hostname: "pc-w", Platform: "windows", LastCheckIn: &now, Apps: []core.SourceApp{{Name: "Google Chrome", Version: "140"}}},
	}
	env := newEnv(t, now, devs, nil)
	p, err := env.svc.SaveUpdatePlan(context.Background(), core.UpdatePlan{Name: "Chrome 143", App: `e/ Software f/ Name = "Google Chrome"`, TargetVersion: "143.0",
		Rings: []core.PlanRing{{Name: "Pilot"}}})
	if err != nil {
		t.Fatal(err)
	}
	tool := &fakeDeployTool{}
	d := NewDeployer(env.svc, tool, nil)
	ctx := core.WithActor(context.Background(), "user:admin")

	pv, err := d.PreviewRingDeploy(ctx, p.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if pv.Computers != 1 || pv.Members[0].Hostname != "mac-a" || pv.Skipped["not in Jamf"] != 1 || pv.Skipped["already on the target version"] != 1 || pv.Skipped["not a Mac (deploy Windows through Intune)"] != 1 {
		t.Fatalf("preview %+v", pv)
	}
	if _, err := d.DeployRing(ctx, p.ID, 0, "0BF", 3); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("a stale confirmation must be refused: %v", err)
	}
	if len(tool.reqs) != 0 {
		t.Fatal("nothing may be deployed without a matching confirmation")
	}
	dep, err := d.DeployRing(ctx, p.ID, 0, "0BF", 1)
	if err != nil {
		t.Fatal(err)
	}
	if dep.By != "user:admin" || len(tool.reqs) != 1 || len(tool.reqs[0].ComputerIDs) != 1 || tool.reqs[0].ComputerIDs[0] != "11" || tool.reqs[0].Name != "Ordinode · Chrome 143 · Pilot" {
		t.Fatalf("deploy %+v %+v", dep, tool.reqs)
	}
	// Editing the plan keeps the deployment; a client cannot forge one.
	stored, _ := env.store.GetUpdatePlan(context.Background(), p.ID)
	edit := *stored
	edit.Rings = []core.PlanRing{{Name: "Pilot", Deployment: &core.RingDeployment{DeploymentID: "forged"}}, {Name: "Everyone"}}
	if _, err := env.svc.SaveUpdatePlan(ctx, edit); err != nil {
		t.Fatal(err)
	}
	stored, _ = env.store.GetUpdatePlan(context.Background(), p.ID)
	if stored.Rings[0].Deployment == nil || stored.Rings[0].Deployment.DeploymentID != "d1" || stored.Rings[1].Deployment != nil {
		t.Fatalf("deployment not preserved: %+v", stored.Rings)
	}
	// Redeploy passes the previous objects back for reuse.
	if _, err := d.DeployRing(ctx, p.ID, 0, "0BF", 1); err != nil || tool.reqs[1].Existing == nil || tool.reqs[1].Existing.DeploymentID != "d1" {
		t.Fatalf("redeploy %v %+v", err, tool.reqs)
	}
	st, err := d.StopRing(ctx, p.ID, 0)
	if err != nil || st.State != core.DeploymentStopped || tool.stopped[0] != "d1" {
		t.Fatalf("stop %+v %v", st, err)
	}
	if _, err := d.StopRing(ctx, p.ID, 1); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("stopping an undeployed ring: %v", err)
	}
	acts := env.audit.actions()
	want := map[string]bool{"update_plan.deployed": false, "update_plan.deploy_stopped": false}
	for _, a := range acts {
		if _, ok := want[a]; ok {
			want[a] = true
		}
	}
	for a, ok := range want {
		if !ok {
			t.Errorf("audit %s missing: %v", a, acts)
		}
	}
	// Paused plans do not deploy.
	stored, _ = env.store.GetUpdatePlan(context.Background(), p.ID)
	stored.Status = core.PlanStatusPaused
	_ = env.store.UpdateUpdatePlan(context.Background(), stored)
	if _, err := d.DeployRing(ctx, p.ID, 0, "0BF", 1); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("paused plan deployed: %v", err)
	}
}

type fakeWinTool struct {
	reqs    []core.WindowsDeployRequest
	stopped []string
}

func (f *fakeWinTool) SearchGroups(context.Context, string) ([]core.DirectoryGroup, error) {
	return []core.DirectoryGroup{{ID: "g", Name: "Pilot PCs"}}, nil
}
func (f *fakeWinTool) DeployRemediation(_ context.Context, r core.WindowsDeployRequest) (*core.RingDeployment, error) {
	f.reqs = append(f.reqs, r)
	return &core.RingDeployment{Tool: "intune", AppTitleID: r.WingetID, AppTitle: r.AppMatch, AppVersion: r.TargetVersion, DeploymentID: "rem1",
		StaticGroupID: r.GroupID, GroupName: r.GroupName, State: core.DeploymentDeployed}, nil
}
func (f *fakeWinTool) StopRemediation(_ context.Context, id string) error {
	f.stopped = append(f.stopped, id)
	return nil
}
func (f *fakeWinTool) RemediationStatus(context.Context, string) (map[string]any, error) {
	return map[string]any{"updated": 3}, nil
}

func TestDeployWindowsRing(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	pc := func(id, ver, intuneID string) core.FleetDevice {
		d := core.FleetDevice{ID: id, Hostname: id, Platform: "windows", LastCheckIn: &now, AppsSource: core.SourceCrowdStrike,
			Apps: []core.SourceApp{{Name: "7-Zip", Version: ver}}, Sources: map[core.SourceKind]core.SourcePresence{}}
		if intuneID != "" {
			d.Sources[core.SourceIntune] = core.SourcePresence{ID: intuneID}
		}
		return d
	}
	devs := []core.FleetDevice{pc("pc-a", "24.08", "i1"), pc("pc-b", "26.03", "i2"), pc("pc-c", "23.01", "")}
	env := newEnv(t, now, devs, nil)
	ctx := core.WithActor(context.Background(), "user:admin")
	p, err := env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{Name: "7-Zip", App: `e/ Software f/ Name = "7-Zip"`, TargetVersion: "26.03", Rings: []core.PlanRing{{Name: "Pilot"}}})
	if err != nil {
		t.Fatal(err)
	}
	win := &fakeWinTool{}
	if NewDeployer(env.svc, nil, nil) != nil {
		t.Fatal("no tools: no deployer")
	}
	d := NewDeployer(env.svc, nil, win)
	if _, err := d.PreviewRingDeploy(ctx, p.ID, 0); !errors.Is(err, core.ErrNotImplemented) {
		t.Fatal("Mac deploys are off without Jamf")
	}
	pkg, err := d.WindowsPackage(ctx, p.ID)
	if err != nil || pkg.WingetID != "7zip.7zip" || pkg.AppMatch != "7-Zip" {
		t.Fatalf("%v %+v", err, pkg)
	}
	pv, err := d.PreviewWindowsRing(ctx, p.ID, 0)
	if err != nil || pv.Computers != 1 || pv.Tool != "intune" || pv.Skipped["not in Intune"] != 1 || pv.Skipped["already on the target version"] != 1 {
		t.Fatalf("%v %+v", err, pv)
	}
	if _, err := d.DeployWindowsRing(ctx, p.ID, 0, core.WindowsRingDeploy{WingetID: "7zip.7zip", GroupID: "g", ConfirmComputers: 2}); !errors.Is(err, core.ErrConflict) {
		t.Fatal("stale confirmation")
	}
	dep, err := d.DeployWindowsRing(ctx, p.ID, 0, core.WindowsRingDeploy{WingetID: "7zip.7zip", GroupID: "g", GroupName: "Pilot PCs", ConfirmComputers: 1})
	if err != nil || dep.Computers != 1 || dep.By != "user:admin" || win.reqs[0].TargetVersion != "26.03" || win.reqs[0].AppMatch != "7-Zip" || win.reqs[0].Name != "Ordinode · 7-Zip · Pilot" {
		t.Fatalf("%v %+v %+v", err, dep, win.reqs)
	}
	st, err := d.RingDeployStatus(ctx, p.ID, 0)
	if err != nil || st["updated"] != 3 {
		t.Fatalf("status %v %v", st, err)
	}
	if s, err := d.StopRing(ctx, p.ID, 0); err != nil || s.State != core.DeploymentStopped || win.stopped[0] != "rem1" {
		t.Fatalf("stop %v %+v", err, s)
	}
}
