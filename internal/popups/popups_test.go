package popups

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

type fakeStore struct {
	mu       sync.Mutex
	settings map[string][]byte
	agents   map[string]*core.Agent
}

func (f *fakeStore) GetSetting(_ context.Context, k string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.settings[k]
	if !ok {
		return nil, core.ErrNotFound
	}
	return b, nil
}
func (f *fakeStore) PutSetting(_ context.Context, k string, v []byte, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings[k] = v
	return nil
}
func (f *fakeStore) GetAgent(_ context.Context, id string) (*core.Agent, error) {
	if a, ok := f.agents[id]; ok {
		return a, nil
	}
	return nil, core.ErrNotFound
}

type fakePosture struct{ snap core.PostureSnapshot }

func (f *fakePosture) Snapshot(context.Context, bool) (*core.PostureSnapshot, error) {
	return &f.snap, nil
}

type fakeNotifier struct {
	got []core.CreateNotificationRequest
}

func (f *fakeNotifier) CreateNotification(_ context.Context, r core.CreateNotificationRequest) (*core.AgentNotification, error) {
	f.got = append(f.got, r)
	return &core.AgentNotification{ID: "n"}, nil
}

type clock struct{ t time.Time }

func (c *clock) Now() time.Time { return c.t }

type seqIDs struct{ n int }

func (s *seqIDs) NewID() string { s.n++; return "id" + string(rune('0'+s.n)) }

func tp(t time.Time) *time.Time { return &t }
func bp(b bool) *bool           { return &b }

func setup(t *testing.T) (*Service, *fakeNotifier, *clock) {
	t.Helper()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	agentSrc := map[core.SourceKind]core.SourcePresence{core.SourceAgent: {ID: "ag1"}}
	devs := []core.FleetDevice{
		{Key: "k1", ID: "d1", Hostname: "MBP-OLD", Platform: "macos", User: core.SourceUser{Name: "ana"},
			LastRebootAt: tp(now.Add(-20 * 24 * time.Hour)), Sources: agentSrc, AppsSource: core.SourceAgent,
			Apps: []core.SourceApp{{Name: "Slack"}}, Encrypted: bp(false)},
		{Key: "k2", ID: "d2", Hostname: "MBP-NEW", Platform: "macos",
			LastRebootAt: tp(now.Add(-2 * 24 * time.Hour)), Sources: map[core.SourceKind]core.SourcePresence{core.SourceAgent: {ID: "ag2"}},
			AppsSource: core.SourceAgent, Apps: []core.SourceApp{{Name: "Falcon"}}, Encrypted: bp(true)},
		{Key: "k3", ID: "d3", Hostname: "PC-1", Platform: "windows",
			LastRebootAt: tp(now.Add(-40 * 24 * time.Hour)), Sources: map[core.SourceKind]core.SourcePresence{core.SourceIntune: {ID: "x"}}},
	}
	st := &fakeStore{settings: map[string][]byte{}, agents: map[string]*core.Agent{
		"ag1": {ID: "ag1", DeviceID: "dev-ag1", Status: core.AgentStatusActive},
		"ag2": {ID: "ag2", DeviceID: "dev-ag2", Status: core.AgentStatusActive},
	}}
	n := &fakeNotifier{}
	c := &clock{t: now}
	s, err := New(Config{Store: st, Posture: &fakePosture{snap: core.PostureSnapshot{GeneratedAt: now, Devices: devs}},
		Notifier: n, Clock: c, IDs: &seqIDs{}})
	if err != nil {
		t.Fatal(err)
	}
	return s, n, c
}

func TestRebootRuleRepeatsAndCountsNoAgent(t *testing.T) {
	ctx := context.Background()
	s, n, c := setup(t)
	r, err := s.SaveRule(ctx, core.PopupRule{Enabled: true, Check: core.CheckReboot, Threshold: 14,
		Title: "Please restart", Body: "{computer} has not restarted in {days} days, {user}.", Action: core.PopupActionRestart, RepeatHours: 24})
	if err != nil {
		t.Fatal(err)
	}
	if r.Button != "Restart now" {
		t.Fatalf("button = %q", r.Button)
	}
	p, err := s.Preview(ctx, *r)
	if err != nil {
		t.Fatal(err)
	}
	if p.Failing != 2 || p.WithAgent != 1 || p.NoAgent != 1 || p.Body != "MBP-OLD has not restarted in 20 days, ana." {
		t.Fatalf("preview = %+v", p)
	}
	if err := s.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if len(n.got) != 1 || n.got[0].DeviceID != "dev-ag1" || !n.got[0].Live || n.got[0].Action != core.PopupActionRestart {
		t.Fatalf("sent = %+v", n.got)
	}
	// Within the repeat window: nothing new.
	c.t = c.t.Add(2 * time.Hour)
	_ = s.Evaluate(ctx)
	if len(n.got) != 1 {
		t.Fatalf("repeated too early: %d", len(n.got))
	}
	c.t = c.t.Add(23 * time.Hour)
	_ = s.Evaluate(ctx)
	if len(n.got) != 2 {
		t.Fatalf("not repeated after 25h: %d", len(n.got))
	}
	rs, _ := s.ListRules(ctx)
	if rs[0].Sent != 2 || rs[0].Failing != 2 || rs[0].NoAgent != 1 || rs[0].LastRunAt == nil {
		t.Fatalf("status = %+v", rs[0])
	}
}

func TestChecksAndGroups(t *testing.T) {
	ctx := context.Background()
	s, _, _ := setup(t)
	cases := []struct {
		rule core.PopupRule
		want int
	}{
		{core.PopupRule{Check: core.CheckCrowdStrike}, 1}, // MBP-OLD has no Falcon; PC-1 has no app inventory
		{core.PopupRule{Check: core.CheckAppMissing, App: "slack"}, 1},
		{core.PopupRule{Check: core.CheckEncryption}, 1},
		{core.PopupRule{Check: core.CheckQuery, Query: `e/ Device f/ Platform = windows`}, 1},
		{core.PopupRule{Check: core.CheckNone, Platform: "macos"}, 2},
	}
	for _, c := range cases {
		c.rule.Title, c.rule.Body = "t", "b"
		p, err := s.Preview(ctx, c.rule)
		if err != nil {
			t.Fatalf("%s: %v", c.rule.Check, err)
		}
		if p.Failing != c.want {
			t.Errorf("%s: failing = %d, want %d", c.rule.Check, p.Failing, c.want)
		}
	}
	static, err := s.SaveGroup(ctx, core.ComputerGroup{Name: "Pilot", Kind: core.GroupStatic, Members: []string{"k2", "k2", "gone"}})
	if err != nil {
		t.Fatal(err)
	}
	smart, err := s.SaveGroup(ctx, core.ComputerGroup{Name: "Macs", Kind: core.GroupSmart, Query: `e/ Device f/ Platform = macos`})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveGroup(ctx, core.ComputerGroup{Name: "macs", Kind: core.GroupStatic}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, err := s.SaveGroup(ctx, core.ComputerGroup{Name: "Bad", Kind: core.GroupSmart, Query: "e/ Device f/ Nope = 1"}); err == nil {
		t.Fatal("bad query accepted")
	}
	gs, _ := s.ListGroups(ctx)
	if len(gs) != 2 || *gs[0].Count != 2 || *gs[1].Count != 1 {
		t.Fatalf("groups = %+v", gs)
	}
	ms, _ := s.GroupMembers(ctx, static.ID)
	if len(ms) != 2 || ms[0].Hostname != "MBP-NEW" || !strings.Contains(ms[1].Hostname, "no longer") {
		t.Fatalf("members = %+v", ms)
	}
	p, _ := s.Preview(ctx, core.PopupRule{Check: core.CheckNone, GroupID: static.ID, Title: "t", Body: "b"})
	if p.Failing != 1 {
		t.Fatalf("static scope = %d", p.Failing)
	}
	r, err := s.SaveRule(ctx, core.PopupRule{Check: core.CheckNone, GroupID: smart.ID, Title: "t", Body: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteGroup(ctx, smart.ID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("delete used group: %v", err)
	}
	_ = s.DeleteRule(ctx, r.ID)
	if err := s.DeleteGroup(ctx, smart.ID); err != nil {
		t.Fatal(err)
	}
}

func TestValidation(t *testing.T) {
	ctx := context.Background()
	s, _, _ := setup(t)
	bad := []core.PopupRule{
		{Check: "nope", Title: "t", Body: "b"},
		{Check: core.CheckReboot, Title: "t"},
		{Check: core.CheckReboot, Threshold: 400, Title: "t", Body: "b"},
		{Check: core.CheckAppMissing, Title: "t", Body: "b"},
		{Check: core.CheckNone, Title: "t", Body: "b", Action: core.PopupActionURL, URL: "javascript:alert(1)"},
		{Check: core.CheckNone, Title: "t", Body: "b", GroupID: "missing"},
	}
	for i, r := range bad {
		if _, err := s.SaveRule(ctx, r); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%d: err = %v", i, err)
		}
	}
}

func TestSendNow(t *testing.T) {
	ctx := context.Background()
	s, n, _ := setup(t)
	res, err := s.SendNow(ctx, core.PopupRule{Check: core.CheckNone, Title: "Maintenance tonight", Body: "Save your work, {user}.",
		Action: core.PopupActionURL, URL: "https://status.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Queued != 2 || res.NoAgent != 1 || len(n.got) != 2 || n.got[0].URL != "https://status.example.com" {
		t.Fatalf("res = %+v got = %+v", res, n.got)
	}
}

// An agent that joined the computer's Intune / Jamf / CrowdStrike record by
// an unconfirmed serial claim (posture AgentJoinClaim) may be a spoofer:
// no popup goes to it (with the real computer's {user} / {computer}), it
// counts as "no agent", and the group member shows no agent.
func TestPopupsSkipClaimJoinedAgent(t *testing.T) {
	ctx := context.Background()
	s, n, _ := setup(t)
	fp := s.cfg.Posture.(*fakePosture)
	fp.snap.Devices[1].AgentJoin = core.AgentJoinClaim
	res, err := s.SendNow(ctx, core.PopupRule{Check: core.CheckNone, Title: "Hi {user}", Body: "On {computer}."})
	if err != nil {
		t.Fatal(err)
	}
	if res.Queued != 1 || res.NoAgent != 2 || len(n.got) != 1 || n.got[0].DeviceID != "dev-ag1" {
		t.Fatalf("res = %+v got = %+v", res, n.got)
	}
	p, err := s.Preview(ctx, core.PopupRule{Check: core.CheckNone, Title: "x", Body: "y"})
	if err != nil || p.WithAgent != 1 || p.NoAgent != 2 {
		t.Fatalf("preview = %+v %v", p, err)
	}
	if _, err := s.agentDevice(ctx, &fp.snap.Devices[1]); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("agentDevice of a claim join: %v", err)
	}
	if m := member(&fp.snap.Devices[1]); m.HasAgent {
		t.Fatalf("member = %+v", m)
	}
	// A trusted join (serial-matching token) is reachable.
	fp.snap.Devices[1].AgentJoin = core.AgentJoinTrusted
	if id, err := s.agentDevice(ctx, &fp.snap.Devices[1]); err != nil || id != "dev-ag2" {
		t.Fatalf("trusted join: %q %v", id, err)
	}
}
