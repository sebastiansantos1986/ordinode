package apppatch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/appcatalog"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
)

type clock struct{ t time.Time }

func (c *clock) Now() time.Time { return c.t }

type posture struct{ snap core.PostureSnapshot }

func (p *posture) Snapshot(context.Context, bool) (*core.PostureSnapshot, error) {
	cp := p.snap
	return &cp, nil
}

type discover struct {
	latest map[string]string
	fail   map[string]bool
	calls  int
}

func (d *discover) LatestVersion(_ context.Context, id string) (*appcatalog.Latest, error) {
	d.calls++
	if d.fail[id] {
		return nil, fmt.Errorf("%w: %s: vendor down", appcatalog.ErrDiscovery, id)
	}
	v := d.latest[id]
	return &appcatalog.Latest{EntryID: id, Version: v, DownloadURL: "https://dl.google.com/" + id + "-" + v, SHA256: ""}, nil
}

type audit struct {
	mu     sync.Mutex
	events []core.AuditEvent
}

func (a *audit) Record(_ context.Context, e core.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}
func (a *audit) List(context.Context, core.AuditFilter) ([]core.AuditEvent, error) { return nil, nil }
func (a *audit) actions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, e := range a.events {
		out = append(out, e.Action)
	}
	return out
}

type jamfFake struct {
	calls [][]string
	err   error
}

func (j *jamfFake) TriggerPatchPolicy(_ context.Context, policy, group int, ids []string) (string, error) {
	j.calls = append(j.calls, append([]string{fmt.Sprint(policy), fmt.Sprint(group)}, ids...))
	return fmt.Sprintf("policy %d via group %d", policy, group), j.err
}

type intuneFake struct{ calls [][]string }

func (i *intuneFake) AddPCsToPatchGroup(_ context.Context, group string, ids []string) (string, []string, error) {
	i.calls = append(i.calls, append([]string{group}, ids...))
	return "Entra group " + group, nil, nil
}

type env struct {
	t     *testing.T
	ctx   context.Context
	store *memory.Store
	clock *clock
	post  *posture
	disc  *discover
	audit *audit
	svc   *Service
	cat   *appcatalog.Catalog
}

var t0 = time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)

func chrome(v string) core.SourceApp {
	return core.SourceApp{Name: "Google Chrome", Version: v, Publisher: "Google LLC", BundleID: "Google Chrome"}
}

func macChrome(v string) core.SourceApp {
	return core.SourceApp{Name: "Google Chrome", Version: v, BundleID: "com.google.Chrome"}
}

func newEnv(t *testing.T, mut func(c *Config)) *env {
	t.Helper()
	cat, err := appcatalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: core.WithActor(context.Background(), "user:admin"), store: memory.New(), clock: &clock{t0},
		disc:  &discover{latest: map[string]string{"google-chrome-win": "131.0.6778.140", "google-chrome-mac": "131.0.6778.140", "zoom-win": "6.3.1"}, fail: map[string]bool{}},
		audit: &audit{}, cat: cat}
	// Ordinode devices and agents.
	for _, d := range []struct{ id, plat string }{{"d-win", "windows"}, {"d-mac", "macos"}, {"d-claim", "windows"}, {"d-pend", "windows"}, {"d-new", "windows"}, {"d-off", "windows"}} {
		if err := e.store.CreateDevice(e.ctx, &core.Device{ID: d.id, Platform: core.Platform(d.plat), Status: core.DeviceStatusEnrolled, Identifier: "agent:" + d.id, CreatedAt: t0, UpdatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []core.Agent{
		{ID: "a-win", DeviceID: "d-win", Platform: core.PlatformWindows, Status: core.AgentStatusActive},
		{ID: "a-mac", DeviceID: "d-mac", Platform: core.PlatformMacOS, Status: core.AgentStatusActive},
		{ID: "a-claim", DeviceID: "d-claim", Platform: core.PlatformWindows, Status: core.AgentStatusActive},
		{ID: "a-pend", DeviceID: "d-pend", Platform: core.PlatformWindows, Status: core.AgentStatusActive, PendingLink: &core.AgentPendingLink{CandidateDeviceID: "d-win", ClaimedSerial: "S1"}},
		{ID: "a-new", DeviceID: "d-new", Platform: core.PlatformWindows, Status: core.AgentStatusActive},
		{ID: "a-off", DeviceID: "d-off", Platform: core.PlatformWindows, Status: core.AgentStatusRevoked},
	} {
		a := a
		a.EnrolledAt, a.CreatedAt, a.UpdatedAt = t0, t0, t0
		if err := e.store.CreateAgent(e.ctx, &a); err != nil {
			t.Fatal(err)
		}
	}
	agent := func(id string) map[core.SourceKind]core.SourcePresence {
		return map[core.SourceKind]core.SourcePresence{core.SourceAgent: {ID: id}}
	}
	e.post = &posture{snap: core.PostureSnapshot{Devices: []core.FleetDevice{
		{ID: "d-win", DeviceID: "d-win", Hostname: "PC-1", Platform: "windows", Sources: agent("a-win"), Apps: []core.SourceApp{chrome("130.0.6723.117"), chrome("129.0.1")}, AppsSource: core.SourceAgent},
		{ID: "d-mac", DeviceID: "d-mac", Hostname: "MAC-1", Platform: "macos", Sources: agent("a-mac"), Apps: []core.SourceApp{macChrome("130.0.6723.117")}, AppsSource: core.SourceAgent},
		// An unconfirmed serial claim joined to an Intune record: never a target.
		{ID: "ext:sn:CLAIM", Hostname: "PC-CLAIM", Platform: "windows", AgentJoin: core.AgentJoinClaim,
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceAgent: {ID: "a-claim", Unconfirmed: true}, core.SourceIntune: {ID: "aaaaaaaa-0000-0000-0000-000000000009"}},
			Apps:    []core.SourceApp{chrome("120.0")}, AppsSource: core.SourceIntune},
		{ID: "d-pend", DeviceID: "d-pend", Hostname: "PC-PEND", Platform: "windows", Sources: agent("a-pend"), Apps: []core.SourceApp{chrome("120.0")}, AppsSource: core.SourceAgent},
		{ID: "d-new", DeviceID: "d-new", Hostname: "PC-NEW", Platform: "windows", Sources: agent("a-new"), Apps: []core.SourceApp{chrome("131.0.6778.140")}, AppsSource: core.SourceAgent},
		{ID: "d-off", DeviceID: "d-off", Hostname: "PC-OFF", Platform: "windows", Sources: agent("a-off"), Apps: []core.SourceApp{chrome("120.0")}, AppsSource: core.SourceAgent},
		{ID: "ext:sn:JAMF1", Hostname: "MAC-JAMF", Platform: "macos", Sources: map[core.SourceKind]core.SourcePresence{core.SourceJamf: {ID: "77"}}, Apps: []core.SourceApp{macChrome("125.0")}, AppsSource: core.SourceJamf},
		{ID: "ext:sn:NOAPPS", Hostname: "PC-NOAPPS", Platform: "windows", Sources: map[core.SourceKind]core.SourcePresence{core.SourceIntune: {ID: "x"}}},
	}}}
	cfg := Config{Store: e.store, Posture: e.post, Catalog: cat, Discover: e.disc, Audit: e.audit, Clock: e.clock}
	if mut != nil {
		mut(&cfg)
	}
	if e.svc, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	// Opt-in defaults to none; most tests work on every device. The opt-in
	// tests (TestOptIn*) clear this.
	if err := e.store.PutSetting(e.ctx, SettingKey, []byte(`{"opt_in_all":true}`), t0); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) agent(id string) *core.Agent {
	a, err := e.store.GetAgent(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func ids(js []core.PatchJob) []string {
	var out []string
	for _, j := range js {
		out = append(out, j.FleetDeviceID)
	}
	sort.Strings(out)
	return out
}

func skips(r *core.PatchJobsResult) string {
	var out []string
	for _, s := range r.Skipped {
		out = append(out, s.DeviceID+"="+s.Reason)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestCreateAllVulnerableOnlyActionableAgents(t *testing.T) {
	e := newEnv(t, nil)
	res, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", AllVulnerable: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res.Created); fmt.Sprint(got) != "[d-mac d-win]" {
		t.Fatalf("created %v; skipped %s", got, skips(res))
	}
	if s := skips(res); s != "d-off=agent_inactive d-pend=agent_pending_link ext:sn:CLAIM=agent_unconfirmed ext:sn:JAMF1=no_agent" {
		t.Fatalf("skipped %s", s)
	}
	if res.TargetVersion["windows"] != "131.0.6778.140" || res.TargetVersion["macos"] != "131.0.6778.140" {
		t.Fatalf("target %v", res.TargetVersion)
	}
	var win core.PatchJob
	for _, j := range res.Created {
		if j.FleetDeviceID == "d-win" {
			win = j
		}
	}
	if win.AgentID != "a-win" || win.DeviceID != "d-win" || win.AppID != "google-chrome-win" || win.FromVersion != "130.0.6723.117" ||
		win.Status != core.PatchQueued || win.Mode != core.PatchModeNow || win.MaxDeferrals != 0 || win.Deadline != nil ||
		win.CreatedBy != "user:admin" || !win.ExpiresAt.Equal(t0.Add(14*24*time.Hour)) || win.DownloadURL == "" {
		t.Fatalf("job %+v", win)
	}
	if a := e.audit.actions(); fmt.Sprint(a) != "[patch_job.created]" {
		t.Fatalf("audit %v", a)
	}
	// Again: everything is already queued.
	res, err = e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", AllVulnerable: true})
	if err != nil || len(res.Created) != 0 || res.SkippedCounts["already_queued"] != 2 {
		t.Fatalf("second run: %+v %v", res, err)
	}
	if e.disc.calls != 4 { // once per platform entry per request (the real Discoverer caches)
		t.Fatalf("discovery called %d times", e.disc.calls)
	}
}

func TestCreateExplicitDevicesExplainsSkips(t *testing.T) {
	e := newEnv(t, nil)
	res, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome-win",
		DeviceIDs: []string{"d-win", "d-new", "nope", "ext:sn:NOAPPS", "ext:sn:CLAIM", "d-win", " "}})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(ids(res.Created)) != "[d-win]" {
		t.Fatalf("created %v", ids(res.Created))
	}
	if s := skips(res); s != "d-new=up_to_date ext:sn:CLAIM=agent_unconfirmed ext:sn:NOAPPS=no_version_data nope=not_found" {
		t.Fatalf("skipped %s", s)
	}
	// Zoom is not on d-win: not_installed; a Mac is "platform" for a Windows-only app.
	res, err = e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "zoom-win", DeviceIDs: []string{"d-win"}})
	if err != nil || skips(res) != "d-win=not_installed" {
		t.Fatalf("%s %v", skips(res), err)
	}
	res, err = e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "git", DeviceIDs: []string{"d-mac"}})
	if err != nil || skips(res) != "d-mac=platform" {
		t.Fatalf("%s %v", skips(res), err)
	}
}

func TestCreateValidation(t *testing.T) {
	e := newEnv(t, nil)
	bad := []core.CreatePatchJobsRequest{
		{AppID: "", AllVulnerable: true},
		{AppID: "google-chrome", AllVulnerable: true, Mode: "later"},
		{AppID: "google-chrome", AllVulnerable: true, Via: "ssh"},
		{AppID: "google-chrome"},
		{AppID: "google-chrome", AllVulnerable: true, DeviceIDs: []string{"d-win"}},
	}
	for _, r := range bad {
		if _, err := e.svc.CreateJobs(e.ctx, r); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if _, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "notepad-evil", AllVulnerable: true}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("unknown app: %v", err)
	}
	two := 2
	if _, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", AllVulnerable: true, Confirm: &two}); err != nil {
		t.Fatalf("confirm 2: %v", err)
	}
	e2 := newEnv(t, nil)
	one := 1
	if _, err := e2.svc.CreateJobs(e2.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", AllVulnerable: true, Confirm: &one}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("confirm mismatch: %v", err)
	}
	e2.disc.fail["google-chrome-win"] = true
	e2.disc.latest = map[string]string{}
	e3 := newEnv(t, nil)
	e3.disc.fail["google-chrome-win"] = true
	if _, err := e3.svc.CreateJobs(e3.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome-win", DeviceIDs: []string{"d-win"}}); !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "vendor down") {
		t.Fatalf("discovery failure: %v", err)
	}
	// Preview creates nothing.
	p, err := e3.svc.PreviewJobs(e3.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome-mac", DeviceIDs: []string{"d-mac"}})
	if err != nil || p.WouldCreate != 1 || len(p.Created) != 0 {
		t.Fatalf("preview %+v %v", p, err)
	}
	if js, _ := e3.svc.ListJobs(e3.ctx, core.PatchJobFilter{}); len(js) != 0 {
		t.Fatal("preview created jobs")
	}
}

func (e *env) create(mode string, dev ...string) core.PatchJob {
	e.t.Helper()
	res, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", DeviceIDs: dev, Mode: mode})
	if err != nil || len(res.Created) != len(dev) {
		e.t.Fatalf("create: %+v %v", res, err)
	}
	return res.Created[0]
}

func TestAgentFlowNow(t *testing.T) {
	e := newEnv(t, nil)
	job := e.create(core.PatchModeNow, "d-win")
	win := e.agent("a-win")

	// Other agents never see or touch it.
	for _, id := range []string{"a-mac", "a-claim", "a-new"} {
		if j, err := e.svc.NextJob(e.ctx, e.agent(id)); err != nil || j != nil {
			t.Fatalf("%s got %+v %v", id, j, err)
		}
		if _, err := e.svc.ReportJob(e.ctx, e.agent(id), job.ID, core.PatchJobReport{Status: "succeeded", InstalledVersion: "999"}); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("%s report: %v", id, err)
		}
	}
	aj, err := e.svc.NextJob(e.ctx, win)
	if err != nil || aj == nil {
		t.Fatalf("next %v %v", aj, err)
	}
	if aj.ID != job.ID || aj.Installer.Type != "msi" || fmt.Sprint(aj.SignerSubjects) != "[Google LLC]" || aj.DisplayName != "^Google Chrome$" ||
		aj.CanDefer || aj.Close != "never" || aj.MaxBytes != 1<<30 || !strings.Contains(aj.PromptBody, "starts in 5 minutes") || aj.TargetVersion != "131.0.6778.140" {
		t.Fatalf("agent job %+v", aj)
	}
	// Deferring a "now" job is refused.
	if _, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "deferred"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("defer now-job: %v", err)
	}
	j, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "running", Phase: "downloading", Progress: 10})
	if err != nil || j.Status != core.PatchRunning || j.Attempts != 1 || j.StartedAt == nil {
		t.Fatalf("running %+v %v", j, err)
	}
	if aj, _ := e.svc.NextJob(e.ctx, win); aj != nil {
		t.Fatal("a running job is not offered twice")
	}
	for _, bad := range []core.PatchJobReport{{Status: "running", Phase: "rm -rf"}, {Status: "running", Progress: 101}, {Status: "failed", ErrorCode: "Bad Code!"},
		{Status: "succeeded"}, {Status: "succeeded", InstalledVersion: "$(calc)"}, {Status: "queued"}} {
		if _, err := e.svc.ReportJob(e.ctx, win, job.ID, bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	e.clock.t = t0.Add(5 * time.Minute)
	j, err = e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "succeeded", InstalledVersion: "131.0.6778.140", RebootRequired: true, Message: "ok\nline2"})
	if err != nil || j.Status != core.PatchSucceeded || j.InstalledVersion != "131.0.6778.140" || !j.RebootRequired || j.FinishedAt == nil || j.Message != "ok line2" {
		t.Fatalf("succeeded %+v %v", j, err)
	}
	if _, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "failed"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("report after finish: %v", err)
	}
	if aj, _ := e.svc.NextJob(e.ctx, win); aj != nil {
		t.Fatal("finished job offered")
	}
	if a := e.audit.actions(); fmt.Sprint(a) != "[patch_job.created patch_job.succeeded]" {
		t.Fatalf("audit %v", a)
	}
}

func TestAgentPendingLinkOrRevokedGetsNothing(t *testing.T) {
	e := newEnv(t, nil)
	job := e.create(core.PatchModeNow, "d-win")
	win := e.agent("a-win")
	// The agent's link becomes pending (re-enrollment claim) or it is revoked.
	pend := *win
	pend.PendingLink = &core.AgentPendingLink{CandidateDeviceID: "x"}
	revoked := *win
	revoked.Status = core.AgentStatusRevoked
	moved := *win
	moved.DeviceID = "d-new" // the agent now reports to another device
	for _, a := range []*core.Agent{&pend, &revoked, &moved} {
		if aj, err := e.svc.NextJob(e.ctx, a); aj != nil || err != nil {
			t.Fatalf("%+v got %+v %v", a, aj, err)
		}
		if _, err := e.svc.ReportJob(e.ctx, a, job.ID, core.PatchJobReport{Status: "running"}); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("report: %v", err)
		}
	}
}

func TestPolicyDeferrals(t *testing.T) {
	e := newEnv(t, nil)
	job := e.create(core.PatchModePolicy, "d-win")
	if job.MaxDeferrals != 3 || job.Deadline == nil || !job.Deadline.Equal(t0.Add(72*time.Hour)) {
		t.Fatalf("policy job %+v", job)
	}
	win := e.agent("a-win")
	for i := 0; i < 3; i++ {
		aj, err := e.svc.NextJob(e.ctx, win)
		if err != nil || aj == nil || !aj.CanDefer || aj.DeferralsLeft != 3-i {
			t.Fatalf("round %d: %+v %v", i, aj, err)
		}
		j, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "deferred"})
		if err != nil || j.Status != core.PatchDeferred || j.Deferrals != i+1 || !j.NotBefore.Equal(e.clock.t.Add(4*time.Hour)) {
			t.Fatalf("defer %d: %+v %v", i, j, err)
		}
		if aj, _ := e.svc.NextJob(e.ctx, win); aj != nil {
			t.Fatal("deferred job offered before not_before")
		}
		e.clock.t = e.clock.t.Add(4 * time.Hour)
	}
	aj, err := e.svc.NextJob(e.ctx, win)
	if err != nil || aj == nil || aj.CanDefer || aj.DeferralsLeft != 0 {
		t.Fatalf("after 3 deferrals: %+v %v", aj, err)
	}
	if _, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "deferred"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("4th deferral: %v", err)
	}
}

func TestDeadlineEndsDeferrals(t *testing.T) {
	e := newEnv(t, nil)
	job := e.create(core.PatchModePolicy, "d-win")
	win := e.agent("a-win")
	e.clock.t = t0.Add(71 * time.Hour)
	j, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "deferred"})
	if err != nil || !j.NotBefore.Equal(*j.Deadline) {
		t.Fatalf("deferral capped at the deadline: %+v %v", j, err)
	}
	e.clock.t = t0.Add(73 * time.Hour)
	aj, _ := e.svc.NextJob(e.ctx, win)
	if aj == nil || aj.CanDefer {
		t.Fatalf("past the deadline: %+v", aj)
	}
}

func TestStaleRunningRetriesThenFails(t *testing.T) {
	e := newEnv(t, nil)
	job := e.create(core.PatchModeNow, "d-win")
	win := e.agent("a-win")
	for i := 1; i <= MaxAttempts; i++ {
		if aj, _ := e.svc.NextJob(e.ctx, win); aj == nil {
			t.Fatalf("attempt %d not offered", i)
		}
		if j, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "running", Phase: "installing"}); err != nil || j.Attempts != i {
			t.Fatalf("attempt %d: %+v %v", i, j, err)
		}
		// Running again without a report for a while (crash): counts again.
		e.clock.t = e.clock.t.Add(StaleRunning + time.Minute)
		j, _ := e.svc.GetJob(e.ctx, job.ID)
		j.Status = core.PatchQueued // the stale job is offered; the agent's next "running" starts a new attempt
		if i < MaxAttempts {
			if err := e.store.UpdatePatchJob(e.ctx, j); err != nil {
				t.Fatal(err)
			}
		}
	}
	if aj, _ := e.svc.NextJob(e.ctx, win); aj != nil {
		t.Fatalf("offered after %d attempts", MaxAttempts)
	}
	j, _ := e.svc.GetJob(e.ctx, job.ID)
	if j.Status != core.PatchFailed || j.ErrorCode != "too_many_attempts" {
		t.Fatalf("%+v", j)
	}
}

func TestStaleRunningIsOfferedAgain(t *testing.T) {
	e := newEnv(t, nil)
	job := e.create(core.PatchModeNow, "d-win")
	win := e.agent("a-win")
	if _, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "running"}); err != nil {
		t.Fatal(err)
	}
	e.clock.t = t0.Add(StaleRunning + time.Minute)
	if aj, _ := e.svc.NextJob(e.ctx, win); aj == nil || aj.ID != job.ID {
		t.Fatal("stale running job not offered again")
	}
}

func TestVersionOutcomes(t *testing.T) {
	e := newEnv(t, nil)
	job := e.create(core.PatchModeNow, "d-win")
	win := e.agent("a-win")
	j, err := e.svc.ReportJob(e.ctx, win, job.ID, core.PatchJobReport{Status: "succeeded", InstalledVersion: "131.0.6778.109"})
	if err != nil || j.Status != core.PatchSucceeded || !strings.Contains(j.Message, "not 131.0.6778.140 yet") {
		t.Fatalf("rollout lag: %+v %v", j, err)
	}
	e2 := newEnv(t, nil)
	job = e2.create(core.PatchModeNow, "d-win")
	j, err = e2.svc.ReportJob(e2.ctx, e2.agent("a-win"), job.ID, core.PatchJobReport{Status: "succeeded", InstalledVersion: "130.0.6723.117"})
	if err != nil || j.Status != core.PatchFailed || j.ErrorCode != "version_unchanged" {
		t.Fatalf("unchanged: %+v %v", j, err)
	}
}

func TestCancelAndExpire(t *testing.T) {
	e := newEnv(t, nil)
	res, _ := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", AllVulnerable: true})
	var winJob, macJob core.PatchJob
	for _, j := range res.Created {
		if j.Platform == "windows" {
			winJob = j
		} else {
			macJob = j
		}
	}
	c, err := e.svc.CancelJob(e.ctx, winJob.ID)
	if err != nil || c.Status != core.PatchCanceled {
		t.Fatalf("cancel %+v %v", c, err)
	}
	if _, err := e.svc.CancelJob(e.ctx, winJob.ID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("cancel twice: %v", err)
	}
	if aj, _ := e.svc.NextJob(e.ctx, e.agent("a-win")); aj != nil {
		t.Fatal("canceled job offered")
	}
	e.clock.t = t0.Add(15 * 24 * time.Hour)
	if err := e.svc.Reconcile(e.ctx); err != nil {
		t.Fatal(err)
	}
	j, _ := e.svc.GetJob(e.ctx, macJob.ID)
	if j.Status != core.PatchExpired {
		t.Fatalf("expire: %+v", j)
	}
	// Family filter lists both platforms.
	js, err := e.svc.ListJobs(e.ctx, core.PatchJobFilter{AppID: "google-chrome"})
	if err != nil || len(js) != 2 {
		t.Fatalf("family list %d %v", len(js), err)
	}
	if js, _ := e.svc.ListJobs(e.ctx, core.PatchJobFilter{AppID: "google-chrome-mac"}); len(js) != 1 {
		t.Fatalf("entry list %d", len(js))
	}
	if js, _ := e.svc.ListJobs(e.ctx, core.PatchJobFilter{AppID: "nope"}); len(js) != 0 {
		t.Fatal("unknown app list")
	}
}

// Jamf / Intune never run unless the server flag (deployer configured) AND
// the admin's per-connector setting AND the app mapping are all present.
func TestToolDeployGates(t *testing.T) {
	jamfReq := core.CreatePatchJobsRequest{AppID: "google-chrome-mac", DeviceIDs: []string{"ext:sn:JAMF1"}, Via: core.PatchViaJamf}

	// 1. Server flag off: no deployer at all.
	e := newEnv(t, nil)
	if _, err := e.svc.CreateJobs(e.ctx, jamfReq); !errors.Is(err, core.ErrNotImplemented) {
		t.Fatalf("flag off: %v", err)
	}
	set, _ := e.svc.Settings(e.ctx)
	if set.AllowJamfDeploy || set.AllowIntuneDeploy || set.JamfAvailable || set.IntuneAvailable {
		t.Fatalf("defaults %+v", set)
	}

	// 2. Deployer configured, admin setting off (the default).
	jf := &jamfFake{}
	in := &intuneFake{}
	e = newEnv(t, func(c *Config) { c.Jamf, c.Intune = jf, in })
	for _, req := range []core.CreatePatchJobsRequest{jamfReq, {AppID: "google-chrome-win", DeviceIDs: []string{"ext:sn:CLAIM"}, Via: core.PatchViaIntune}} {
		if _, err := e.svc.CreateJobs(e.ctx, req); !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "turned off") {
			t.Fatalf("setting off: %v", err)
		}
		if _, err := e.svc.PreviewJobs(e.ctx, req); !errors.Is(err, core.ErrConflict) {
			t.Fatalf("preview with setting off: %v", err)
		}
	}
	if len(jf.calls)+len(in.calls) != 0 {
		t.Fatal("a tool was called while its setting was off")
	}

	// 3. Setting on, no mapping for the app.
	if _, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{AllowJamfDeploy: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateJobs(e.ctx, jamfReq); !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "no Jamf policy") {
		t.Fatalf("no mapping: %v", err)
	}
	if len(jf.calls) != 0 {
		t.Fatal("jamf called without a mapping")
	}

	// 4. Everything set: the Mac is handed to Jamf.
	if _, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{AllowJamfDeploy: true, JamfPolicies: map[string]core.JamfPatchPolicy{"google-chrome-mac": {PolicyID: 12, GroupID: 34}}}); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.CreateJobs(e.ctx, jamfReq)
	if err != nil || len(res.Created) != 1 || res.Created[0].Status != core.PatchSubmitted || res.Created[0].DeviceID != "" || res.Created[0].External != "policy 12 via group 34" {
		t.Fatalf("jamf deploy %+v %v", res, err)
	}
	if fmt.Sprint(jf.calls) != "[[12 34 77]]" {
		t.Fatalf("jamf calls %v", jf.calls)
	}
	// Inventory later shows the new version: Reconcile completes the job.
	e.post.snap.Devices[6].Apps = []core.SourceApp{macChrome("131.0.6778.140")}
	if err := e.svc.Reconcile(e.ctx); err != nil {
		t.Fatal(err)
	}
	if j, _ := e.svc.GetJob(e.ctx, res.Created[0].ID); j.Status != core.PatchSucceeded || j.InstalledVersion != "131.0.6778.140" {
		t.Fatalf("reconciled %+v", j)
	}
	// Turning the setting off again stops it immediately.
	if _, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{}); err != nil {
		t.Fatal(err)
	}
	e.post.snap.Devices[6].Apps = []core.SourceApp{macChrome("125.0")}
	if _, err := e.svc.CreateJobs(e.ctx, jamfReq); !errors.Is(err, core.ErrConflict) || len(jf.calls) != 1 {
		t.Fatalf("after turning off: %v calls=%d", err, len(jf.calls))
	}
	acts := strings.Join(e.audit.actions(), " ")
	for _, want := range []string{"patch_settings.jamf_deploy_on", "patch_job.tool_deployed", "patch_settings.jamf_deploy_off"} {
		if !strings.Contains(acts, want) {
			t.Errorf("audit lacks %s: %s", want, acts)
		}
	}
	// Agents never receive tool jobs.
	if aj, _ := e.svc.NextJob(e.ctx, e.agent("a-mac")); aj != nil {
		t.Fatalf("agent got a tool job %+v", aj)
	}
}

func TestSettingsValidation(t *testing.T) {
	e := newEnv(t, nil)
	for _, s := range []core.PatchSettings{
		{MaxDeferrals: 11}, {DeadlineDays: 31}, {DeferHours: 100}, {ExpireDays: -1},
		{JamfPolicies: map[string]core.JamfPatchPolicy{"google-chrome-win": {PolicyID: 1, GroupID: 2}}},
		{JamfPolicies: map[string]core.JamfPatchPolicy{"google-chrome-mac": {PolicyID: 1}}},
		{IntuneGroups: map[string]core.IntunePatchGroup{"google-chrome-win": {GroupID: "not a guid"}}},
		{IntuneGroups: map[string]core.IntunePatchGroup{"google-chrome-mac": {GroupID: "11111111-2222-3333-4444-555555555555"}}},
	} {
		if _, err := e.svc.SaveSettings(e.ctx, s); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", s, err)
		}
	}
	got, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{MaxDeferrals: 5, JamfAvailable: true})
	if err != nil || got.MaxDeferrals != 5 || got.DeadlineDays != 3 || got.JamfAvailable || got.UpdatedBy != "user:admin" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCatalogListing(t *testing.T) {
	e := newEnv(t, nil)
	e.disc.fail["zoom-mac"] = true
	apps, err := e.svc.Catalog(e.ctx, true)
	if err != nil || len(apps) != len(e.cat.Apps) {
		t.Fatalf("%d %v", len(apps), err)
	}
	for _, a := range apps {
		switch a.ID {
		case "google-chrome-win":
			if a.LatestVersion != "131.0.6778.140" || a.Signer != "Google LLC" {
				t.Errorf("%+v", a)
			}
		case "zoom-mac":
			if a.LatestError == "" || a.Signer != "Team ID BJ4HAAB9B3" {
				t.Errorf("%+v", a)
			}
		}
	}
}

func TestRequestJSON(t *testing.T) {
	var r core.CreatePatchJobsRequest
	if err := r.UnmarshalJSON([]byte(`{"app_id":"zoom","device_ids":"all_vulnerable","mode":"policy"}`)); err != nil || !r.AllVulnerable || r.Mode != "policy" {
		t.Fatalf("%+v %v", r, err)
	}
	r = core.CreatePatchJobsRequest{}
	if err := r.UnmarshalJSON([]byte(`{"app_id":"zoom","device_ids":["a","b"],"confirm":2}`)); err != nil || len(r.DeviceIDs) != 2 || *r.Confirm != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if err := r.UnmarshalJSON([]byte(`{"device_ids":"everything"}`)); err == nil {
		t.Fatal("bad string accepted")
	}
}

// --- opt-in (Shield) ---

type groupsFake map[string]*core.ComputerGroup

func (g groupsFake) GetGroup(_ context.Context, id string) (*core.ComputerGroup, error) {
	if x, ok := g[id]; ok {
		return x, nil
	}
	return nil, core.ErrNotFound
}

func TestOptInDefaultNone(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.store.PutSetting(e.ctx, SettingKey, []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", AllVulnerable: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Created) != 0 || res.SkippedCounts["not_opted_in"] == 0 {
		t.Fatalf("default opt-in must be none: created %v, skipped %s", ids(res.Created), skips(res))
	}
	// Jamf / Intune jobs are not agent installs: opt-in does not apply (they have their own gates).
	set, _ := e.svc.Settings(e.ctx)
	if set.OptInAll || len(set.OptInDevices) != 0 || len(set.OptInGroups) != 0 {
		t.Fatalf("defaults: %+v", set)
	}
}

func TestOptInByDeviceAndStaticGroup(t *testing.T) {
	groups := groupsFake{
		"g-static": {ID: "g-static", Name: "IT", Kind: core.GroupStatic, Members: []string{"sn:MAC1"}},
		"g-smart":  {ID: "g-smart", Name: "Everyone", Kind: core.GroupSmart, Query: "platform:windows"},
	}
	e := newEnv(t, func(c *Config) { c.Groups = groups })
	e.post.snap.Devices[1].Key = "sn:MAC1" // d-mac
	if _, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{OptInGroups: []string{"g-smart"}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("a smart group must be refused (devices report their own inventory): %v", err)
	}
	if _, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{OptInGroups: []string{"nope"}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("unknown group: %v", err)
	}
	if _, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{OptInDevices: []string{" d-win ", "d-win"}, OptInGroups: []string{"g-static"}}); err != nil {
		t.Fatal(err)
	}
	set, _ := e.svc.Settings(e.ctx)
	if strings.Join(set.OptInDevices, ",") != "d-win" {
		t.Fatalf("opt_in_devices cleaned: %v", set.OptInDevices)
	}
	res, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome", AllVulnerable: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(res.Created), ","); got != "d-mac,d-win" {
		t.Fatalf("created %s (skipped %s)", got, skips(res))
	}
	for _, j := range res.Created {
		if j.FleetDeviceID == "d-mac" && j.DeviceKey != "sn:MAC1" {
			t.Fatalf("jobs keep the device key: %q", j.DeviceKey)
		}
	}
	// Taking the Mac out of the group stops its job at delivery time.
	groups["g-static"].Members = nil
	j, err := e.svc.NextJob(e.ctx, e.agent("a-mac"))
	if err != nil || j != nil {
		t.Fatalf("a device taken off the opt-in list gets nothing: %+v %v", j, err)
	}
	js, _ := e.store.ListPatchJobs(e.ctx, core.PatchJobFilter{AgentID: "a-mac"})
	if len(js) != 1 || js[0].Status != core.PatchFailed || js[0].ErrorCode != "not_opted_in" {
		t.Fatalf("its job fails not_opted_in: %+v", js)
	}
	// The Windows PC (listed directly) still gets its job.
	if j, err := e.svc.NextJob(e.ctx, e.agent("a-win")); err != nil || j == nil {
		t.Fatalf("d-win: %+v %v", j, err)
	}
	if acts := strings.Join(e.audit.actions(), " "); !strings.Contains(acts, "patch_settings.saved") {
		t.Fatalf("audit: %s", acts)
	}
}

func TestOptInAllIsAudited(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.store.PutSetting(e.ctx, SettingKey, []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SaveSettings(e.ctx, core.PatchSettings{OptInAll: true}); err != nil {
		t.Fatal(err)
	}
	if acts := strings.Join(e.audit.actions(), " "); !strings.Contains(acts, "patch_settings.opt_in_all_on") {
		t.Fatalf("audit: %s", acts)
	}
}

// A report racing a cancel never brings the job back (both are serialized).
func TestCancelWinsOverConcurrentReports(t *testing.T) {
	e := newEnv(t, nil)
	res, err := e.svc.CreateJobs(e.ctx, core.CreatePatchJobsRequest{AppID: "google-chrome-win", DeviceIDs: []string{"d-win"}})
	if err != nil || len(res.Created) != 1 {
		t.Fatalf("create: %+v %v", res, err)
	}
	id := res.Created[0].ID
	a := e.agent("a-win")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.svc.ReportJob(e.ctx, a, id, core.PatchJobReport{Status: core.PatchRunning, Phase: "downloading", Progress: 10})
		}()
	}
	if _, err := e.svc.CancelJob(e.ctx, id); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	j, _ := e.store.GetPatchJob(e.ctx, id)
	if j.Status != core.PatchCanceled {
		t.Fatalf("status %s after cancel", j.Status)
	}
}
