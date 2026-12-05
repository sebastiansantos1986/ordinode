package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"
)

// fleetFake adds the FleetStore methods the core services use to fakeStore.
// The embedded (nil) FleetStore makes it satisfy the interface; any other
// method panics, which flags an unexpected dependency.
type fleetFake struct {
	*fakeStore
	FleetStore

	fmu         sync.Mutex
	agents      map[string]*Agent
	agentTokens map[string]*AgentEnrollmentToken
	settings    map[string][]byte
	failUpdate  error // UpdateAgent fails with it when set
	failAfter   int   // with failOnce: the update number (0-based) that fails
	failOnce    bool  // fail only that one update (a transient error)
	updates     int
}

func (f *fleetFake) GetSetting(_ context.Context, key string) ([]byte, error) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	v, ok := f.settings[key]
	if !ok {
		return nil, nf("setting")
	}
	return v, nil
}

func (f *fleetFake) PutSetting(_ context.Context, key string, v []byte, _ time.Time) error {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	if f.settings == nil {
		f.settings = map[string][]byte{}
	}
	f.settings[key] = v
	return nil
}

func newFleetFake() *fleetFake {
	return &fleetFake{fakeStore: newFakeStore(), agents: map[string]*Agent{}, agentTokens: map[string]*AgentEnrollmentToken{}}
}

// Methods present on both embedded types must be disambiguated.
func (f *fleetFake) DeleteDevice(ctx context.Context, id string) error {
	if err := f.fakeStore.DeleteDevice(ctx, id); err != nil {
		return err
	}
	f.fmu.Lock()
	defer f.fmu.Unlock()
	for k, a := range f.agents {
		if a.DeviceID == id {
			delete(f.agents, k)
		}
	}
	return nil
}

func (f *fleetFake) ListDevicesBySerial(ctx context.Context, p Platform, serial string) ([]Device, error) {
	n := NormalizeSerial(serial)
	if n == "" {
		return nil, nil
	}
	all, err := f.fakeStore.ListDevices(ctx, DeviceFilter{Platform: p, Page: Page{Limit: MaxPageLimit}})
	if err != nil {
		return nil, err
	}
	var out []Device
	for _, d := range all {
		if NormalizeSerial(d.SerialNumber) == n {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b Device) int { return b.UpdatedAt.Compare(a.UpdatedAt) })
	return out, nil
}

func (f *fleetFake) ListAgents(_ context.Context, fl AgentFilter) ([]Agent, error) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	var out []Agent
	for _, a := range f.agents {
		if fl.DeviceID == "" || a.DeviceID == fl.DeviceID {
			out = append(out, *a)
		}
	}
	slices.SortFunc(out, func(a, b Agent) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return page(out, fl.Page.Normalize()), nil
}

func (f *fleetFake) GetAgentToken(_ context.Context, id string) (*AgentEnrollmentToken, error) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	t, ok := f.agentTokens[id]
	if !ok {
		return nil, nf("agent token")
	}
	c := *t
	return &c, nil
}

func (f *fleetFake) UpdateAgent(_ context.Context, a *Agent) error {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	n := f.updates
	f.updates++
	if f.failUpdate != nil && (!f.failOnce || n == f.failAfter) {
		return f.failUpdate
	}
	if _, ok := f.agents[a.ID]; !ok {
		return nf("agent")
	}
	c := *a
	f.agents[a.ID] = &c
	return nil
}

// addUnmanaged creates an agent-only device with one agent; bound tells
// whether the agent's token is bound to that device.
func (f *fleetFake) addUnmanaged(t *testing.T, id string, p Platform, serial string, bound bool) {
	t.Helper()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	noErr(t, f.CreateDevice(ctx, &Device{ID: id, Platform: p, Status: DeviceStatusUnmanaged,
		Identifier: AgentDeviceIdentifier(serial, ""), SerialNumber: serial, CreatedAt: now, UpdatedAt: now}))
	tok := &AgentEnrollmentToken{ID: "tok-" + id, ExpiresAt: now.Add(time.Hour)}
	if bound {
		tok.DeviceID = id
	}
	f.fmu.Lock()
	f.agentTokens[tok.ID] = tok
	f.agents["agent-"+id] = &Agent{ID: "agent-" + id, DeviceID: id, Platform: p, SerialNumber: serial,
		Status: AgentStatusActive, EnrollmentTokenID: tok.ID, CreatedAt: now}
	f.fmu.Unlock()
	noErr(t, f.AddInventorySnapshot(ctx, &InventorySnapshot{ID: "snap-" + id, DeviceID: id, Source: InventorySourceAgent,
		SerialNumber: serial, CollectedAt: now}))
}

type recordingHook struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (h *recordingHook) DeviceEnrolled(_ context.Context, d *Device) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, d.ID+":"+string(d.Status))
	return h.err
}

func (h *recordingHook) got() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.calls)
}

func newFleetEnv(t *testing.T, hooks ...EnrollmentHook) (*testEnv, *fleetFake) {
	t.Helper()
	fs := newFleetFake()
	e := &testEnv{
		t: t, store: fs.fakeStore,
		clock: NewFixedClock(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)),
		mac:   newMacPlatform(), win: newWinPlatform(), push: &fakeNotifier{},
	}
	svc, err := NewServices(Deps{
		Store: fs, Clock: e.clock, IDs: &seqIDs{},
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		Platforms:       map[Platform]PlatformCommands{PlatformMacOS: e.mac, PlatformWindows: e.win},
		Notifiers:       map[Platform]Notifier{PlatformMacOS: e.push},
		EnrollmentHooks: hooks,
	})
	noErr(t, err)
	e.svc = svc
	return e, fs
}

func hasAudit(e *testEnv, action, target string) bool {
	for _, a := range e.store.audit {
		if a.Action == action && (target == "" || a.TargetID == target) {
			return true
		}
	}
	return false
}

func TestAppleAuthenticateAdoptsBoundUnmanagedDevice(t *testing.T) {
	e, fs := newFleetEnv(t)
	fs.addUnmanaged(t, "agentdev", PlatformMacOS, "SNUDID-1", true)
	tok, _ := e.token(PlatformMacOS, 0)
	d := e.enrollMac("UDID-1", tok.ID) // serial "SNUDID-1"
	if d.ID != "agentdev" {
		t.Fatalf("device not adopted: got %s", d.ID)
	}
	if d.Status != DeviceStatusEnrolled || d.Identifier != "UDID-1" || d.Apple == nil {
		t.Fatalf("adopted device not enrolled: %+v", d)
	}
	if !hasAudit(e, "device.adopted", "agentdev") {
		t.Fatalf("device.adopted not audited: %v", e.store.auditActions())
	}
	if a, _ := fs.ListAgents(ctx, AgentFilter{DeviceID: "agentdev"}); len(a) != 1 {
		t.Fatalf("agent not kept on the device: %+v", a)
	}
}

func TestAppleAuthenticateRefusesUnboundUnmanagedDevice(t *testing.T) {
	e, fs := newFleetEnv(t)
	fs.addUnmanaged(t, "spoofed", PlatformMacOS, "SNUDID-2", false)
	tok, _ := e.token(PlatformMacOS, 0)
	d := e.enrollMac("UDID-2", tok.ID)
	if d.ID == "spoofed" {
		t.Fatal("unbound agent-only device adopted automatically (serial spoofing)")
	}
	u := must[*Device](t)(e.svc.Devices.Get(ctx, "spoofed"))
	if u.Status != DeviceStatusUnmanaged {
		t.Fatalf("unmanaged device changed: %+v", u)
	}
	if !hasAudit(e, "device.adoption_refused", "spoofed") {
		t.Fatalf("refusal not audited: %v", e.store.auditActions())
	}

	// An admin approval allows the next enrollment to adopt it.
	fs.addUnmanaged(t, "approved", PlatformMacOS, "SNUDID-3", false)
	must[*Device](t)(e.svc.AllowReenroll(ctx, "approved"))
	d = e.enrollMac("UDID-3", tok.ID)
	if d.ID != "approved" || d.ReenrollAllowedUntil != nil {
		t.Fatalf("approved device not adopted (or approval kept): %+v", d)
	}
}

func TestAdoptionOtherPlatformIgnored(t *testing.T) {
	e, fs := newFleetEnv(t)
	fs.addUnmanaged(t, "winagent", PlatformWindows, "SNUDID-4", true)
	tok, _ := e.token(PlatformMacOS, 0)
	if d := e.enrollMac("UDID-4", tok.ID); d.ID == "winagent" {
		t.Fatal("device of another platform adopted")
	}
}

func TestWindowsSerialFromInventoryMergesAgentDevice(t *testing.T) {
	e, fs := newFleetEnv(t)
	_, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("WIN-DEV-1", secret)
	fs.addUnmanaged(t, "winagent", PlatformWindows, "PF-12345", true)
	fs.addUnmanaged(t, "other", PlatformWindows, "PF-99999", false)

	e.win.parse = func(c *Command) (*InventorySnapshot, error) {
		return &InventorySnapshot{SerialNumber: "pf12345"}, nil
	}
	cmds := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, d.ID, 10))
	if len(cmds) == 0 {
		t.Fatal("no initial command")
	}
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: cmds[0].ID, DeviceID: d.ID, Status: CommandAcknowledged}))

	if _, err := e.svc.Devices.Get(ctx, "winagent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("agent-only device not merged: %v", err)
	}
	agents := must[[]Agent](t)(fs.ListAgents(ctx, AgentFilter{DeviceID: d.ID}))
	if len(agents) != 1 || agents[0].ID != "agent-winagent" {
		t.Fatalf("agent not moved: %+v", agents)
	}
	var agentSnaps int
	for _, s := range must[[]InventorySnapshot](t)(e.svc.Devices.Inventory(ctx, d.ID, Page{Limit: 50})) {
		if s.Source == InventorySourceAgent {
			agentSnaps++
		}
	}
	if agentSnaps != 1 {
		t.Fatalf("agent snapshot not copied (%d)", agentSnaps)
	}
	if !hasAudit(e, "device.adopted", d.ID) {
		t.Fatalf("merge not audited: %v", e.store.auditActions())
	}
	if _, err := e.svc.Devices.Get(ctx, "other"); err != nil {
		t.Fatalf("unrelated device touched: %v", err)
	}
}

func TestEnrollmentHooks(t *testing.T) {
	h := &recordingHook{err: errors.New("boom")}
	e, _ := newFleetEnv(t, h)
	tok, _ := e.token(PlatformMacOS, 0)
	d := e.enrollMac("UDID-H", tok.ID)
	// A second TokenUpdate (push token refresh) is not a new enrollment.
	noErr(t, e.svc.Enrollments.AppleTokenUpdate(ctx, d.ID, AppleTokenUpdate{Token: []byte{3}, PushMagic: "m2"}))
	if got := h.got(); len(got) != 1 || got[0] != d.ID+":enrolled" {
		t.Fatalf("mac hook calls = %v", got)
	}
	_, secret := e.token(PlatformWindows, 0)
	w := e.enrollWin("WIN-H", secret) // hook error must not fail the enrollment
	if got := h.got(); len(got) != 2 || got[1] != w.ID+":enrolled" {
		t.Fatalf("windows hook calls = %v", got)
	}
}

// A hook may enqueue commands (agent auto-install): it must run without the
// device lock held.
type enqueueHook struct {
	svc  **Services
	done chan error
}

func (h *enqueueHook) DeviceEnrolled(ctx context.Context, d *Device) error {
	_, err := (*h.svc).Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice})
	h.done <- err
	return err
}

func TestEnrollmentHookCanEnqueue(t *testing.T) {
	var svc *Services
	h := &enqueueHook{svc: &svc, done: make(chan error, 1)}
	e, _ := newFleetEnv(t, h)
	svc = e.svc
	tok, _ := e.token(PlatformMacOS, 0)
	finished := make(chan struct{})
	go func() { e.enrollMac("UDID-Q", tok.ID); close(finished) }()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("enrollment deadlocked in the hook")
	}
	noErr(t, <-h.done)
}

func TestUnmanagedDeviceRefusesMDMActions(t *testing.T) {
	e, fs := newFleetEnv(t)
	fs.addUnmanaged(t, "agentonly", PlatformMacOS, "C02XYZ123", false)
	wantErr(t, e.svc.Devices.Unenroll(ctx, "agentonly", UnenrollReasonAdmin), ErrConflict)
	_, err := e.svc.Commands.Enqueue(ctx, "agentonly", CommandRequest{Type: CommandRestartDevice})
	wantErr(t, err, ErrConflict)
	noErr(t, e.svc.Devices.Delete(ctx, "agentonly"))
}

// Issue #19 (security review H1): a remote-locked device cannot be deleted; once
// unlocked it can, and its lock record (with the unlock code) is cleared.
func TestDeleteRemoteLockedDevice(t *testing.T) {
	e, fs := newFleetEnv(t)
	fs.addUnmanaged(t, "pc", PlatformWindows, "WIN1", false)
	for _, l := range []RemoteLock{
		{ID: "l1", Action: RemoteLockActionLock, Status: RemoteLockSent},
		{ID: "l1", Action: RemoteLockActionLock, Status: RemoteLockLocked},
		{ID: "l1", Action: RemoteLockActionUnlock, Status: RemoteLockSent},
		{ID: "l1", Action: RemoteLockActionUnlock, Status: RemoteLockFailed},
	} {
		raw, _ := json.Marshal(l)
		noErr(t, fs.PutSetting(ctx, RemoteLockSettingPrefix+"pc", raw, time.Now()))
		wantErr(t, e.svc.Devices.Delete(ctx, "pc"), ErrConflict)
	}
	raw, _ := json.Marshal(map[string]any{"id": "l1", "action": "unlock", "status": "unlocked", "code": "SECRET"})
	noErr(t, fs.PutSetting(ctx, RemoteLockSettingPrefix+"pc", raw, time.Now()))
	noErr(t, e.svc.Devices.Delete(ctx, "pc"))
	if v, _ := fs.GetSetting(ctx, RemoteLockSettingPrefix+"pc"); string(v) != "null" {
		t.Fatalf("lock record after delete = %s", v)
	}
}

func (f *fleetFake) GetAgent(_ context.Context, id string) (*Agent, error) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	a, ok := f.agents[id]
	if !ok {
		return nil, nf("agent")
	}
	c := *a
	return &c, nil
}

func TestLinkAgent(t *testing.T) {
	e, fs := newFleetEnv(t)
	tok, _ := e.token(PlatformMacOS, 0)
	mdm := e.enrollMac("UDID-L", tok.ID)
	fs.addUnmanaged(t, "spoofy", PlatformMacOS, "OTHERSERIAL1", false)
	fs.addUnmanaged(t, "winonly", PlatformWindows, "WINSERIAL1", false)
	linker := e.svc.Devices.(AgentLinker)

	_, err := linker.LinkAgent(ctx, "agent-winonly", mdm.ID)
	wantErr(t, err, ErrInvalid)
	_, err = linker.LinkAgent(ctx, "nope", mdm.ID)
	wantErr(t, err, ErrNotFound)
	_, err = linker.LinkAgent(ctx, "agent-spoofy", "nope")
	wantErr(t, err, ErrNotFound)

	a := must[*Agent](t)(linker.LinkAgent(ctx, "agent-spoofy", mdm.ID))
	if a.DeviceID != mdm.ID {
		t.Fatalf("agent not moved: %+v", a)
	}
	if _, err := e.svc.Devices.Get(ctx, "spoofy"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty agent-only device kept: %v", err)
	}
	if !hasAudit(e, "agent.linked", "agent-spoofy") {
		t.Fatalf("not audited: %v", e.store.auditActions())
	}
	var agentSnaps int
	for _, s := range must[[]InventorySnapshot](t)(e.svc.Devices.Inventory(ctx, mdm.ID, Page{Limit: 50})) {
		if s.Source == InventorySourceAgent {
			agentSnaps++
		}
	}
	if agentSnaps != 1 {
		t.Fatalf("agent snapshot not copied (%d)", agentSnaps)
	}
	// A second active agent for the same device is refused.
	fs.addUnmanaged(t, "second", PlatformMacOS, "OTHERSERIAL2", false)
	_, err = linker.LinkAgent(ctx, "agent-second", mdm.ID)
	wantErr(t, err, ErrConflict)
	// Idempotent.
	must[*Agent](t)(linker.LinkAgent(ctx, "agent-spoofy", mdm.ID))
}

func putLock(t *testing.T, fs *fleetFake, deviceID string, l map[string]any) {
	t.Helper()
	l["device_id"] = deviceID
	raw, _ := json.Marshal(l)
	noErr(t, fs.PutSetting(ctx, RemoteLockSettingPrefix+deviceID, raw, time.Now()))
}

func getLock(t *testing.T, fs *fleetFake, deviceID string) map[string]any {
	t.Helper()
	raw, err := fs.GetSetting(ctx, RemoteLockSettingPrefix+deviceID)
	if err != nil {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

// security review H1(b): a lock follows its agent when the agent moves to
// another device record (admin link); a target with its own lock refuses.
func TestLinkAgentMovesRemoteLock(t *testing.T) {
	e, fs := newFleetEnv(t)
	_, secret := e.token(PlatformWindows, 0)
	mdm := e.enrollWin("WIN-LINK", secret)
	fs.addUnmanaged(t, "pc", PlatformWindows, "WINSER1", false)
	putLock(t, fs, "pc", map[string]any{"id": "l1", "action": "lock", "status": "locked", "sealed_code": map[string]any{"key_id": "k1"}})
	linker := e.svc.Devices.(AgentLinker)

	// Target locked on its own: refused, nothing moves.
	putLock(t, fs, mdm.ID, map[string]any{"id": "l0", "action": "lock", "status": "locked"})
	_, err := linker.LinkAgent(ctx, "agent-pc", mdm.ID)
	wantErr(t, err, ErrConflict)
	if a, _ := fs.GetAgent(ctx, "agent-pc"); a.DeviceID != "pc" {
		t.Fatal("agent moved despite the conflict")
	}
	putLock(t, fs, mdm.ID, map[string]any{"id": "l0", "action": "unlock", "status": "unlocked"})

	must[*Agent](t)(linker.LinkAgent(ctx, "agent-pc", mdm.ID))
	got := getLock(t, fs, mdm.ID)
	if got["id"] != "l1" || got["device_id"] != mdm.ID || got["sealed_code"] == nil {
		t.Fatalf("lock on the new record = %v", got)
	}
	if old := getLock(t, fs, "pc"); old != nil {
		t.Fatalf("old record not cleared: %v", old)
	}
	if !hasAudit(e, "remote_lock.moved", mdm.ID) {
		t.Fatalf("move not audited: %v", e.store.auditActions())
	}
	// The emptied agent-only device was deleted (its lock moved away first).
	if _, err := e.svc.Devices.Get(ctx, "pc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("agent-only device kept: %v", err)
	}
	// The new record is now protected like any locked device.
	wantErr(t, e.svc.Devices.Delete(ctx, mdm.ID), ErrConflict)
}

// security review H1(b): the agent-only -> MDM merge (not blocked) takes the lock along.
func TestMergeMovesRemoteLock(t *testing.T) {
	e, fs := newFleetEnv(t)
	_, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("WIN-DEV-M", secret)
	fs.addUnmanaged(t, "winagent", PlatformWindows, "PF-777", true)
	putLock(t, fs, "winagent", map[string]any{"id": "l9", "action": "lock", "status": "locked"})
	e.win.parse = func(c *Command) (*InventorySnapshot, error) { return &InventorySnapshot{SerialNumber: "PF-777"}, nil }
	cmds := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, d.ID, 10))
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: cmds[0].ID, DeviceID: d.ID, Status: CommandAcknowledged}))
	if _, err := e.svc.Devices.Get(ctx, "winagent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("not merged: %v", err)
	}
	if got := getLock(t, fs, d.ID); got["id"] != "l9" || got["device_id"] != d.ID {
		t.Fatalf("lock not moved: %v", got)
	}
	if !hasAudit(e, "remote_lock.moved", d.ID) {
		t.Fatalf("move not audited: %v", e.store.auditActions())
	}
}

// A forgotten lock's tombstone survives the device delete (it keeps the
// sealed code of a PC that may still be locked).
func TestDeleteKeepsForgottenTombstone(t *testing.T) {
	e, fs := newFleetEnv(t)
	fs.addUnmanaged(t, "gone", PlatformWindows, "WIN9", false)
	putLock(t, fs, "gone", map[string]any{"id": "l1", "action": "unlock", "status": "sent", "forgotten": true, "sealed_code": map[string]any{"key_id": "k1"}})
	noErr(t, e.svc.Devices.Delete(ctx, "gone"))
	if got := getLock(t, fs, "gone"); got == nil || got["forgotten"] != true {
		t.Fatalf("tombstone = %v", got)
	}
}

// security review (LOW): a merge that cannot move the agent puts the lock back.
func TestMergeFailureMovesLockBack(t *testing.T) {
	e, fs := newFleetEnv(t)
	_, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("WIN-DEV-F", secret)
	fs.addUnmanaged(t, "winagent", PlatformWindows, "PF-888", true)
	putLock(t, fs, "winagent", map[string]any{"id": "l7", "action": "lock", "status": "locked"})
	fs.failUpdate = errors.New("db down")
	e.win.parse = func(c *Command) (*InventorySnapshot, error) { return &InventorySnapshot{SerialNumber: "PF-888"}, nil }
	cmds := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, d.ID, 10))
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: cmds[0].ID, DeviceID: d.ID, Status: CommandAcknowledged}))
	if got := getLock(t, fs, "winagent"); got["id"] != "l7" {
		t.Fatalf("lock not moved back: %v", got)
	}
	if got := getLock(t, fs, d.ID); got != nil {
		t.Fatalf("lock left on the MDM record: %v", got)
	}
	if _, err := e.svc.Devices.Get(ctx, "winagent"); err != nil {
		t.Fatalf("agent-only device deleted: %v", err)
	}
}

// security review (L2): a merge that fails half-way moves the agents it
// already moved back; the lock stays with them on the agent-only record.
func TestPartialMergeMovesAgentsBack(t *testing.T) {
	e, fs := newFleetEnv(t)
	_, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("WIN-DEV-P", secret)
	fs.addUnmanaged(t, "winagent", PlatformWindows, "PF-999", true)
	fs.fmu.Lock()
	fs.agents["agent-second"] = &Agent{ID: "agent-second", DeviceID: "winagent", Platform: PlatformWindows, Status: AgentStatusRevoked, EnrollmentTokenID: "tok-winagent"}
	fs.failAfter, fs.failOnce, fs.failUpdate = 1, true, errors.New("db down") // the second move fails once
	fs.fmu.Unlock()
	putLock(t, fs, "winagent", map[string]any{"id": "l5", "action": "lock", "status": "locked"})
	e.win.parse = func(c *Command) (*InventorySnapshot, error) { return &InventorySnapshot{SerialNumber: "PF-999"}, nil }
	cmds := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, d.ID, 10))
	fs.fmu.Lock()
	fs.updates = 0
	fs.fmu.Unlock()
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: cmds[0].ID, DeviceID: d.ID, Status: CommandAcknowledged}))
	fs.fmu.Lock()
	fs.failUpdate = nil
	fs.fmu.Unlock()
	for _, id := range []string{"agent-winagent", "agent-second"} {
		if a, _ := fs.GetAgent(ctx, id); a.DeviceID != "winagent" {
			t.Fatalf("%s left on %s", id, a.DeviceID)
		}
	}
	if got := getLock(t, fs, "winagent"); got["id"] != "l5" {
		t.Fatalf("lock = %v", got)
	}
	if got := getLock(t, fs, d.ID); got != nil {
		t.Fatalf("lock on the MDM record: %v", got)
	}
}
