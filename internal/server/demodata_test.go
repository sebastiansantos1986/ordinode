package server

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/apppatch"
	"github.com/sebastiansantos1986/ordinode/internal/config"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/crowdstrike"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/intune"
	"github.com/sebastiansantos1986/ordinode/internal/connectors/jamf"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/demodata"
	"github.com/sebastiansantos1986/ordinode/internal/posture"
)

func writeDemoData(t *testing.T, day int) string {
	t.Helper()
	dir := t.TempDir()
	out, err := demodata.Generate(demodata.Options{Seed: 7, Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Day: day})
	if err != nil {
		t.Fatal(err)
	}
	if err := demodata.WriteDir(dir, out); err != nil {
		t.Fatal(err)
	}
	return dir
}

// MDM_DEMO_DATA_DIR builds the three file sources (no live connector),
// the files load through them, and posture / app risk come out non-empty
// and sensible.
func TestDemoDataEndToEnd(t *testing.T) {
	dir := writeDemoData(t, 30)
	logs := &syncBuffer{}
	cfg := testConfig(t, map[string]string{
		"MDM_DEMO_DATA_DIR": dir, "MDM_APP_PATCHING": "true", "MDM_POSTURE_STALE_DAYS": "14",
	})
	srv, err := New(context.Background(), cfg, Options{Log: slog.New(slog.NewTextHandler(logs, nil)), SweepInterval: -1, NoBackground: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if !strings.Contains(logs.String(), "live Jamf, Intune and CrowdStrike connectors are off") {
		t.Fatalf("file mode not logged: %s", logs.String())
	}

	// Only file connectors, one per source.
	kinds := map[core.SourceKind]bool{}
	for _, c := range srv.fleet.connectors {
		switch c.(type) {
		case *jamf.FileConnector, *intune.FileConnector, *crowdstrike.FileConnector:
		default:
			t.Fatalf("unexpected connector %T in file mode", c)
		}
		kinds[c.Kind()] = true
		if !strings.HasSuffix(c.Label(), "(file)") {
			t.Errorf("label %q does not say it is a file", c.Label())
		}
	}
	if len(kinds) != 3 {
		t.Fatalf("kinds = %v", kinds)
	}
	// No write path is wired.
	if srv.fleet.planDeploy != nil {
		t.Fatal("update plan deployments wired in file mode")
	}
	if srv.fleet.appPatch == nil {
		t.Log("app patching off (agent API or store unavailable)")
	}

	ctx := context.Background()
	if err := srv.Services.Sources.Sync(ctx, core.SyncRequest{Wait: true}); err != nil {
		t.Fatal(err)
	}
	sts, err := srv.Services.Sources.Statuses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range sts {
		if st.State != core.SourceStateOK || st.DeviceCount == 0 {
			t.Fatalf("%s: state %s, %d devices, error %q", st.Source, st.State, st.DeviceCount, st.Error)
		}
		t.Logf("%s: %d records", st.Label, st.DeviceCount)
	}

	snap, err := srv.fleet.posture.Snapshot(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	sum := snap.Summary
	if sum.Devices < 250 || sum.MacOS < 80 || sum.Windows < 120 || sum.Score == nil {
		t.Fatalf("summary = %+v", sum)
	}
	cov := snap.Coverage
	if cov.InJamf == 0 || cov.InIntune == 0 || cov.InCrowdStrike == 0 || cov.MacsMissingJamf == 0 || cov.PCsMissingIntune == 0 {
		t.Fatalf("coverage = %+v", cov)
	}
	// Records match across sources by serial: far fewer fleet devices
	// than source records.
	records := 0
	for _, st := range sts {
		records += st.DeviceCount
	}
	if sum.Devices >= records*3/4 {
		t.Fatalf("%d devices from %d records: serial matching did not merge sources", sum.Devices, records)
	}
	t.Logf("posture: %d devices (%d Macs, %d PCs), score %d, coverage %+v", sum.Devices, sum.MacOS, sum.Windows, *sum.Score, cov)

	risk, err := posture.AppRisk(snap, posture.AppRiskQuery{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	s := risk.Summary
	if risk.Total < 15 || s.Vulnerable < 5 || s.Outdated == 0 || s.KEVApps == 0 || s.DevicesAffected == 0 {
		t.Fatalf("app risk summary = %+v (total %d)", s, risk.Total)
	}
	byName := map[string]posture.AppRiskItem{}
	for _, it := range risk.Items {
		byName[it.Platform+"/"+it.Name] = it
	}
	chrome, ok := byName["windows/Google Chrome"]
	if !ok || chrome.Status != posture.AppStatusVulnerable || chrome.CVEs == 0 || !chrome.KEV {
		t.Fatalf("Chrome on Windows = %+v", chrome)
	}
	edge := byName["windows/Microsoft Edge"]
	if edge.Status == posture.AppStatusVulnerable {
		t.Fatalf("Edge has no CVEs in the demo data: %+v", edge)
	}
	t.Logf("app risk: %d apps, %d vulnerable, %d outdated, %d KEV apps, %d devices affected", risk.Total, s.Vulnerable, s.Outdated, s.KEVApps, s.DevicesAffected)

	// The files are re-read on each sync: a later day changes the records.
	before := sum.Devices
	next, err := demodata.Generate(demodata.Options{Seed: 7, Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Day: 60})
	if err != nil {
		t.Fatal(err)
	}
	if err := demodata.WriteDir(dir, next); err != nil {
		t.Fatal(err)
	}
	if err := srv.Services.Sources.Sync(ctx, core.SyncRequest{Wait: true}); err != nil {
		t.Fatal(err)
	}
	snap2, err := srv.fleet.posture.Snapshot(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if snap2.Summary.Devices == before && snap2.GeneratedAt.Equal(snap.GeneratedAt) {
		t.Fatal("posture did not change after the files changed")
	}
}

// A missing file is a sync error for that source, not a start failure.
func TestDemoDataMissingFile(t *testing.T) {
	dir := writeDemoData(t, 0)
	if err := os.Remove(filepath.Join(dir, demodata.IntuneFile)); err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, map[string]string{"MDM_DEMO_DATA_DIR": dir}, Options{NoBackground: true})
	ctx := context.Background()
	_ = srv.Services.Sources.Sync(ctx, core.SyncRequest{Wait: true})
	st, err := srv.Services.Sources.Status(ctx, core.SourceIntune)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != core.SourceStateError || !strings.Contains(st.Error, "does not exist") {
		t.Fatalf("intune = %+v", st)
	}
	if st, _ := srv.Services.Sources.Status(ctx, core.SourceJamf); st.State != core.SourceStateOK {
		t.Fatalf("jamf = %+v", st)
	}
}

// File mode refuses every live connector setting and the write flags, so
// a demo server can never reach a real tenant.
func TestDemoDataExcludesLiveConnectors(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s3cret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]map[string]string{
		"jamf url":             {"MDM_JAMF_URL": "https://example.jamfcloud.com", "MDM_JAMF_CLIENT_ID": "id", "MDM_JAMF_CLIENT_SECRET": "secret"},
		"intune":               {"MDM_INTUNE_TENANT_ID": "t", "MDM_INTUNE_CLIENT_ID": "c", "MDM_INTUNE_CLIENT_SECRET": "s"},
		"crowdstrike secret":   {"MDM_CROWDSTRIKE_CLIENT_ID": "c", "MDM_CROWDSTRIKE_CLIENT_SECRET_FILE": secret},
		"crowdstrike cloud":    {"MDM_CROWDSTRIKE_CLOUD": "eu-1"},
		"jamf deploy":          {"MDM_JAMF_DEPLOY": "true"},
		"intune write":         {"MDM_INTUNE_WRITE": "true"},
		"jamf file and intune": {"MDM_DEMO_DATA_DIR": "", "MDM_JAMF_FILE": filepath.Join(dir, "jamf.json"), "MDM_INTUNE_TENANT_ID": "t", "MDM_INTUNE_CLIENT_ID": "c", "MDM_INTUNE_CLIENT_SECRET": "s"},
	} {
		env := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com", "MDM_DATA_DIR": t.TempDir(), "MDM_DEMO_DATA_DIR": dir}
		for k, v := range extra {
			env[k] = v
		}
		_, err := config.Load(func(k string) string { return env[k] })
		if err == nil || !strings.Contains(err.Error(), "cannot be combined with live connector settings") {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: secret in error: %v", name, err)
		}
	}
	// Relative or missing directories are refused.
	for _, d := range []string{"relative/dir", filepath.Join(dir, "missing")} {
		env := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com", "MDM_DATA_DIR": t.TempDir(), "MDM_DEMO_DATA_DIR": d}
		if _, err := config.Load(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "demo_data_dir") {
			t.Errorf("%s: err = %v", d, err)
		}
	}
}

// One file source alone (MDM_JAMF_FILE) builds only that source.
func TestSingleFileSource(t *testing.T) {
	dir := writeDemoData(t, 0)
	cfg := testConfig(t, map[string]string{"MDM_JAMF_FILE": filepath.Join(dir, demodata.JamfFile)})
	conns, err := buildConnectors(cfg, Options{}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 1 {
		t.Fatalf("connectors = %v", conns)
	}
	if _, ok := conns[0].(*jamf.FileConnector); !ok {
		t.Fatalf("connector = %T", conns[0])
	}
}

// The file connectors implement none of the write interfaces, so no
// Jamf deploy or Intune write can be wired to them, whatever the flags.
func TestFileConnectorsCannotWrite(t *testing.T) {
	dir := t.TempDir()
	j, err := jamf.NewFile(filepath.Join(dir, "jamf.json"))
	if err != nil {
		t.Fatal(err)
	}
	i, err := intune.NewFile(filepath.Join(dir, "intune.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := crowdstrike.NewFile(crowdstrike.FileConfig{Path: filepath.Join(dir, "crowdstrike.json")})
	if err != nil {
		t.Fatal(err)
	}
	for _, conn := range []any{j, i, c} {
		for name, ok := range map[string]bool{
			"core.AppDeployer":        implements[core.AppDeployer](conn),
			"core.WindowsAppDeployer": implements[core.WindowsAppDeployer](conn),
			"core.ComplianceDeployer": implements[core.ComplianceDeployer](conn),
			"core.IntuneBaselines":    implements[core.IntuneBaselines](conn),
			"apppatch.JamfDeployer":   implements[apppatch.JamfDeployer](conn),
			"apppatch.IntuneDeployer": implements[apppatch.IntuneDeployer](conn),
		} {
			if ok {
				t.Errorf("%T implements %s", conn, name)
			}
		}
	}
	// The live connectors do (so the check above is meaningful).
	if !implements[core.AppDeployer](&jamf.Connector{}) || !implements[core.WindowsAppDeployer](&intune.Connector{}) {
		t.Fatal("live connectors no longer implement the write interfaces; update this test")
	}
}

func implements[T any](v any) bool {
	_, ok := v.(T)
	return ok
}
