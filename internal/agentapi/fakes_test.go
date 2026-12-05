package agentapi

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/agentinstall"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// fakeStore is an in-test core.FullStore with just the methods the agent
// service and pki.LocalCA use (the embedded nil interface panics for the
// rest). It does not depend on internal/store (M5 is implemented in
// parallel).
type fakeStore struct {
	core.FullStore

	mu        sync.Mutex
	devices   map[string]*core.Device
	certs     map[string]*core.Certificate // by serial
	snaps     []core.InventorySnapshot
	tokens    map[string]*core.AgentEnrollmentToken
	agents    map[string]*core.Agent
	notifs    map[string]*core.AgentNotification
	actions   map[string]*core.NotificationAction
	settings  map[string][]byte
	createSeq int

	// Failure injection for the enroll compensation tests.
	failCreateAgent error
	failGetSetting  map[string]error
	failUpdateAgent error // UpdateAgent fails with it when set
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		devices: map[string]*core.Device{}, certs: map[string]*core.Certificate{},
		tokens: map[string]*core.AgentEnrollmentToken{}, agents: map[string]*core.Agent{},
		notifs: map[string]*core.AgentNotification{}, actions: map[string]*core.NotificationAction{},
		settings: map[string][]byte{},
	}
}

func clone[T any](v *T) *T {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	out := new(T)
	if err := json.Unmarshal(b, out); err != nil {
		panic(err)
	}
	return out
}

// --- devices ---

func (s *fakeStore) CreateDevice(_ context.Context, d *core.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[d.ID]; ok {
		return core.ErrConflict
	}
	for _, o := range s.devices {
		if o.Platform == d.Platform && strings.EqualFold(o.Identifier, d.Identifier) {
			return core.ErrConflict
		}
	}
	s.createSeq++
	if d.UpdatedAt.IsZero() {
		d.UpdatedAt = time.Now().UTC()
	}
	s.devices[d.ID] = clone(d)
	return nil
}

func (s *fakeStore) ListDevices(_ context.Context, f core.DeviceFilter) ([]core.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.devices))
	for id, d := range s.devices {
		if f.Platform == "" || d.Platform == f.Platform {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	var out []core.Device
	for i, id := range ids {
		if i < f.Page.Offset || (f.Page.Limit > 0 && len(out) >= f.Page.Limit) {
			continue
		}
		out = append(out, *clone(s.devices[id]))
	}
	return out, nil
}

func (s *fakeStore) GetDevice(_ context.Context, id string) (*core.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return clone(d), nil
}

func (s *fakeStore) UpdateDevice(_ context.Context, d *core.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[d.ID]; !ok {
		return core.ErrNotFound
	}
	s.devices[d.ID] = clone(d)
	return nil
}

func (s *fakeStore) TouchDevice(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return core.ErrNotFound
	}
	d.LastSeenAt = &at
	return nil
}

func (s *fakeStore) DeleteDevice(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[id]; !ok {
		return core.ErrNotFound
	}
	delete(s.devices, id)
	for k, a := range s.agents {
		if a.DeviceID == id {
			delete(s.agents, k)
		}
	}
	for k, n := range s.notifs {
		if n.DeviceID == id {
			delete(s.notifs, k)
		}
	}
	return nil
}

func (s *fakeStore) ListDevicesBySerial(_ context.Context, p core.Platform, serial string) ([]core.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ns := core.NormalizeSerial(serial)
	var out []core.Device
	if ns == "" {
		return out, nil
	}
	for _, d := range s.devices {
		if d.Platform == p && core.NormalizeSerial(d.SerialNumber) == ns {
			out = append(out, *clone(d))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}

// --- certificates (pki.CertStore + revocation) ---

func (s *fakeStore) CreateCertificate(_ context.Context, c *core.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.certs[c.Serial]; ok {
		return core.ErrConflict
	}
	s.certs[c.Serial] = clone(c)
	return nil
}

func (s *fakeStore) GetCertificateBySerial(_ context.Context, serial string) (*core.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok {
		return nil, core.ErrNotFound
	}
	return clone(c), nil
}

func (s *fakeStore) RevokeCertificate(_ context.Context, serial string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok {
		return core.ErrNotFound
	}
	if c.RevokedAt == nil {
		c.RevokedAt = &at
	}
	return nil
}

// --- inventory ---

func (s *fakeStore) AddInventorySnapshot(_ context.Context, snap *core.InventorySnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[snap.DeviceID]; !ok {
		return core.ErrNotFound
	}
	s.snaps = append(s.snaps, *clone(snap))
	return nil
}

func (s *fakeStore) snapshots(deviceID string) []core.InventorySnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.InventorySnapshot
	for _, sn := range s.snaps {
		if sn.DeviceID == deviceID {
			out = append(out, sn)
		}
	}
	return out
}

// ListInventorySnapshots returns newest first (insertion order reversed).
func (s *fakeStore) ListInventorySnapshots(_ context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.InventorySnapshot
	for i := len(s.snaps) - 1; i >= 0; i-- {
		if s.snaps[i].DeviceID == deviceID {
			out = append(out, s.snaps[i])
		}
	}
	if p.Offset >= len(out) {
		return nil, nil
	}
	out = out[p.Offset:]
	if p.Limit > 0 && len(out) > p.Limit {
		out = out[:p.Limit]
	}
	return out, nil
}

func (s *fakeStore) DeleteInventorySnapshots(_ context.Context, deviceID string, ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.snaps[:0]
	for _, sn := range s.snaps {
		if sn.DeviceID == deviceID && slices.Contains(ids, sn.ID) {
			continue
		}
		keep = append(keep, sn)
	}
	s.snaps = keep
	return nil
}

func (s *fakeStore) PruneInventorySnapshots(_ context.Context, deviceID string, source core.CommandType, keepN int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// s.snaps is in insertion order (= CollectedAt order here): keep the last keepN.
	var idx []int
	for i, sn := range s.snaps {
		if sn.DeviceID == deviceID && sn.Source == source {
			idx = append(idx, i)
		}
	}
	if len(idx) <= keepN {
		return 0, nil
	}
	drop := map[int]bool{}
	for _, i := range idx[:len(idx)-keepN] {
		drop[i] = true
	}
	keep := s.snaps[:0]
	for i, sn := range s.snaps {
		if !drop[i] {
			keep = append(keep, sn)
		}
	}
	s.snaps = keep
	return len(drop), nil
}

// --- agent tokens ---

func (s *fakeStore) CreateAgentToken(_ context.Context, t *core.AgentEnrollmentToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.tokens {
		if o.ID == t.ID || o.SecretHash == t.SecretHash {
			return core.ErrConflict
		}
	}
	c := clone(t)
	c.SecretHash = t.SecretHash // json:"-"
	s.tokens[t.ID] = c
	return nil
}

func (s *fakeStore) tokenCopy(t *core.AgentEnrollmentToken) *core.AgentEnrollmentToken {
	c := clone(t)
	c.SecretHash = t.SecretHash
	return c
}

func (s *fakeStore) GetAgentToken(_ context.Context, id string) (*core.AgentEnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return s.tokenCopy(t), nil
}

func (s *fakeStore) GetAgentTokenBySecretHash(_ context.Context, h string) (*core.AgentEnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.SecretHash == h {
			return s.tokenCopy(t), nil
		}
	}
	return nil, core.ErrNotFound
}

func (s *fakeStore) ListAgentTokens(_ context.Context, _ core.Page) ([]core.AgentEnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.AgentEnrollmentToken
	for _, t := range s.tokens {
		out = append(out, *s.tokenCopy(t))
	}
	return out, nil
}

func (s *fakeStore) RevokeAgentToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return core.ErrNotFound
	}
	if t.RevokedAt == nil {
		t.RevokedAt = &at
	}
	return nil
}

func (s *fakeStore) ConsumeAgentToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return core.ErrNotFound
	}
	if t.RevokedAt != nil || !at.Before(t.ExpiresAt) || (t.MaxUses > 0 && t.Uses >= t.MaxUses) {
		return core.ErrTokenInvalid
	}
	t.Uses++
	t.LastUsedAt = &at
	return nil
}

func (s *fakeStore) ReleaseAgentToken(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return core.ErrNotFound
	}
	if t.Uses > 0 {
		t.Uses--
	}
	return nil
}

// --- agents ---

func (s *fakeStore) checkAgentLocked(a *core.Agent) error {
	if _, ok := s.devices[a.DeviceID]; !ok {
		return core.ErrNotFound
	}
	for _, o := range s.agents {
		if o.ID != a.ID && a.CertFingerprint != "" && o.CertFingerprint == a.CertFingerprint {
			return core.ErrConflict
		}
	}
	return nil
}

func (s *fakeStore) CreateAgent(_ context.Context, a *core.Agent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failCreateAgent != nil {
		return s.failCreateAgent
	}
	if _, ok := s.agents[a.ID]; ok {
		return core.ErrConflict
	}
	if err := s.checkAgentLocked(a); err != nil {
		return err
	}
	s.agents[a.ID] = clone(a)
	return nil
}

func (s *fakeStore) GetAgent(_ context.Context, id string) (*core.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return clone(a), nil
}

func (s *fakeStore) GetAgentByCertFingerprint(_ context.Context, fp string) (*core.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.agents {
		if fp != "" && a.CertFingerprint == fp {
			return clone(a), nil
		}
	}
	return nil, core.ErrNotFound
}

func (s *fakeStore) UpdateAgent(_ context.Context, a *core.Agent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failUpdateAgent != nil {
		return s.failUpdateAgent
	}
	old, ok := s.agents[a.ID]
	if !ok {
		return core.ErrNotFound
	}
	if err := s.checkAgentLocked(a); err != nil {
		return err
	}
	c := clone(a)
	c.CreatedAt = old.CreatedAt
	s.agents[a.ID] = c
	return nil
}

func (s *fakeStore) TouchAgent(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[id]
	if !ok {
		return core.ErrNotFound
	}
	a.LastSeenAt = &at
	return nil
}

func (s *fakeStore) ListAgents(_ context.Context, f core.AgentFilter) ([]core.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []core.Agent{}
	for _, a := range s.agents {
		if (f.DeviceID != "" && a.DeviceID != f.DeviceID) || (f.Status != "" && a.Status != f.Status) ||
			(f.Platform != "" && a.Platform != f.Platform) || (f.PendingLink && a.PendingLink == nil) {
			continue
		}
		out = append(out, *clone(a))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if f.Page.Limit > 0 && len(out) > f.Page.Limit {
		out = out[:f.Page.Limit]
	}
	return out, nil
}

func (s *fakeStore) DeleteAgent(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agents[id]; !ok {
		return core.ErrNotFound
	}
	delete(s.agents, id)
	return nil
}

// --- notifications ---

func (s *fakeStore) CreateNotification(_ context.Context, n *core.AgentNotification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[n.DeviceID]; !ok {
		return core.ErrNotFound
	}
	s.notifs[n.ID] = clone(n)
	return nil
}

func (s *fakeStore) GetNotification(_ context.Context, id string) (*core.AgentNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.notifs[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return clone(n), nil
}

func (s *fakeStore) UpdateNotification(_ context.Context, n *core.AgentNotification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.notifs[n.ID]
	if !ok {
		return core.ErrNotFound
	}
	o.Status, o.Action, o.DeliveredAt, o.AcknowledgedAt = n.Status, n.Action, n.DeliveredAt, n.AcknowledgedAt
	return nil
}

func (s *fakeStore) ListNotifications(_ context.Context, f core.NotificationFilter) ([]core.AgentNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []core.AgentNotification{}
	for _, n := range s.notifs {
		if f.DeviceID != "" && n.DeviceID != f.DeviceID {
			continue
		}
		if len(f.Statuses) > 0 {
			ok := false
			for _, st := range f.Statuses {
				ok = ok || st == n.Status
			}
			if !ok {
				continue
			}
		}
		out = append(out, *clone(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *fakeStore) AddNotificationAction(_ context.Context, a *core.NotificationAction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.actions[a.ActionID]; ok {
		return core.ErrConflict
	}
	s.actions[a.ActionID] = clone(a)
	return nil
}

func (s *fakeStore) GetNotificationAction(_ context.Context, id string) (*core.NotificationAction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.actions[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return clone(a), nil
}

func (s *fakeStore) ListNotificationActions(_ context.Context, f core.NotificationActionFilter) ([]core.NotificationAction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []core.NotificationAction{}
	for _, a := range s.actions {
		if (f.DeviceID != "" && a.DeviceID != f.DeviceID) || (f.NotificationID != "" && a.NotificationID != f.NotificationID) {
			continue
		}
		out = append(out, *clone(a))
	}
	return out, nil
}

// --- settings ---

func (s *fakeStore) GetSetting(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failGetSetting[key]; err != nil {
		return nil, err
	}
	b, ok := s.settings[key]
	if !ok {
		return nil, core.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func (s *fakeStore) PutSetting(_ context.Context, key string, v []byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings[key] = append([]byte(nil), v...)
	return nil
}

// ---------------------------------------------------------------------------

// fakeAudit records events.
type fakeAudit struct {
	mu     sync.Mutex
	events []core.AuditEvent
}

func (a *fakeAudit) Record(ctx context.Context, e core.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e.Actor == "" {
		e.Actor = core.ActorFromContext(ctx)
	}
	a.events = append(a.events, e)
	return nil
}

func (a *fakeAudit) List(context.Context, core.AuditFilter) ([]core.AuditEvent, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]core.AuditEvent(nil), a.events...), nil
}

func (a *fakeAudit) find(action string) []core.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []core.AuditEvent
	for _, e := range a.events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// fakeCommands is a core.CommandService that builds the agent-install
// payloads with internal/agentinstall (as apple/commands and omadm do) and
// keeps the commands in memory.
type fakeCommands struct {
	core.CommandService
	store *fakeStore
	mu    sync.Mutex
	cmds  map[string]*core.Command
	order []string
	seq   int
}

func newFakeCommands(st *fakeStore) *fakeCommands {
	return &fakeCommands{store: st, cmds: map[string]*core.Command{}}
}

func (c *fakeCommands) Enqueue(ctx context.Context, deviceID string, req core.CommandRequest) (*core.Command, error) {
	d, err := c.store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if d.Status != core.DeviceStatusEnrolled {
		return nil, core.ErrConflict
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	cmd := &core.Command{ID: core.NewID(), Seq: int64(c.seq), DeviceID: deviceID, Platform: d.Platform, Type: req.Type, Status: core.CommandQueued}
	if req.AgentInstall == nil {
		return nil, core.ErrInvalid
	}
	switch d.Platform {
	case core.PlatformMacOS:
		cmd.ApplePayload, err = agentinstall.ApplePayload(cmd.ID, req.Type, *req.AgentInstall)
	case core.PlatformWindows:
		if req.Type != core.CommandInstallAgent {
			return nil, core.ErrInvalid
		}
		cmd.WindowsOps, err = agentinstall.WindowsOps(*req.AgentInstall)
	}
	if err != nil {
		return nil, err
	}
	c.cmds[cmd.ID] = cmd
	c.order = append(c.order, cmd.ID)
	cp := *cmd
	return &cp, nil
}

func (c *fakeCommands) Get(_ context.Context, id string) (*core.Command, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cmd, ok := c.cmds[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := *cmd
	return &cp, nil
}

func (c *fakeCommands) Cancel(_ context.Context, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cmd, ok := c.cmds[id]
	if !ok {
		return core.ErrNotFound
	}
	cmd.Status = core.CommandCanceled
	return nil
}

// deliver hands command id to the device as core does: the stored command
// rebuilt with the request the service renders for this delivery.
func (c *fakeCommands) deliver(t *testing.T, svc *Service, id string) core.Command {
	t.Helper()
	stored, err := c.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	req, err := svc.RenderCommandForDelivery(context.Background(), stored)
	if err != nil {
		t.Fatal(err)
	}
	out := *stored
	if req == nil {
		return out
	}
	switch out.Platform {
	case core.PlatformMacOS:
		out.ApplePayload, err = agentinstall.ApplePayload(out.ID, out.Type, *req.AgentInstall)
	case core.PlatformWindows:
		out.WindowsOps, err = agentinstall.WindowsOps(*req.AgentInstall)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (c *fakeCommands) setStatus(t *testing.T, id string, st core.CommandStatus) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	cmd, ok := c.cmds[id]
	if !ok {
		t.Fatalf("no command %s", id)
	}
	cmd.Status = st
}
