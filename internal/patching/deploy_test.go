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
	d := NewDeployer(env.svc, tool)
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
