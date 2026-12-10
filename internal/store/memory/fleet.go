// core.FleetStore in memory (PatchOps merge, module M5). Same locking,
// deep-copy and ordering rules as the MDM tables; the column CHECK
// constraints of migrations/0004_patchops_merge.sql are mirrored so that
// invalid values fail with core.ErrInvalid in both stores.
package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var _ core.FleetStore = (*Store)(nil)

// maxRawBytes: SourceRecord.Raw larger than this is dropped (contract: "may
// be dropped by the store when larger than 64 KiB"; both stores do it).
const maxRawBytes = 64 << 10

// fleetData holds the FleetStore tables (guarded by Store.mu).
type fleetData struct {
	patchJobs     map[string]*core.PatchJob // core.PatchJobStore (patchjobs.go)
	agentTokens   map[string]*core.AgentEnrollmentToken
	agents        map[string]*core.Agent
	sourceRecords map[core.SourceKind]map[string]*core.SourceRecord
	sourceStates  map[core.SourceKind]*core.SourceState
	feedStates    map[core.FeedKind]*core.FeedState
	catalog       map[string]*core.CatalogEntry
	remediations  map[string]*core.Remediation
	plans         map[string]*core.UpdatePlan
	notifications map[string]*core.AgentNotification
	actions       map[string]*core.NotificationAction
	settings      map[string]setting
	metrics       map[string]map[string]core.MetricPoint // series -> date -> point
}

type setting struct {
	value     []byte
	updatedAt time.Time
}

func newFleetData() fleetData {
	return fleetData{
		patchJobs:     map[string]*core.PatchJob{},
		agentTokens:   map[string]*core.AgentEnrollmentToken{},
		agents:        map[string]*core.Agent{},
		sourceRecords: map[core.SourceKind]map[string]*core.SourceRecord{},
		sourceStates:  map[core.SourceKind]*core.SourceState{},
		feedStates:    map[core.FeedKind]*core.FeedState{},
		catalog:       map[string]*core.CatalogEntry{},
		remediations:  map[string]*core.Remediation{},
		plans:         map[string]*core.UpdatePlan{},
		notifications: map[string]*core.AgentNotification{},
		actions:       map[string]*core.NotificationAction{},
		settings:      map[string]setting{},
		metrics:       map[string]map[string]core.MetricPoint{},
	}
}

// deleteDeviceFleet removes the FleetStore rows that cascade with a Device
// (agents, notifications, notification actions, remediations). Caller holds
// the write lock.
func (s *Store) deleteDeviceFleet(id string) {
	for k, a := range s.fleet.agents {
		if a.DeviceID == id {
			delete(s.fleet.agents, k)
		}
	}
	for k, n := range s.fleet.notifications {
		if n.DeviceID == id {
			delete(s.fleet.notifications, k)
		}
	}
	for k, a := range s.fleet.actions {
		if a.DeviceID == id {
			delete(s.fleet.actions, k)
		}
	}
	for k, r := range s.fleet.remediations {
		if r.DeviceID == id {
			delete(s.fleet.remediations, k)
		}
	}
	for k, j := range s.fleet.patchJobs {
		if j.DeviceID == id {
			delete(s.fleet.patchJobs, k)
		}
	}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("memory: "+format+": %w", append(a, core.ErrInvalid)...)
}

func validPlatform(p core.Platform) bool {
	return p == core.PlatformMacOS || p == core.PlatformWindows
}

// checkJSON fails with ErrInvalid when v cannot be encoded (e.g. an invalid
// json.RawMessage), as the Postgres store does when writing JSONB.
func checkJSON(what string, v any) error {
	if _, err := json.Marshal(v); err != nil {
		return invalid("%s: not encodable as JSON", what)
	}
	return nil
}

func validDate(d string) bool {
	if len(d) != len("2006-01-02") {
		return false
	}
	_, err := time.Parse("2006-01-02", d)
	return err == nil
}

// --- Device correlation ------------------------------------------------------

func (s *Store) ListDevicesBySerial(ctx context.Context, platform core.Platform, serial string) ([]core.Device, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	key := core.NormalizeSerial(serial)
	if key == "" {
		return []core.Device{}, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.Device
	for _, d := range s.devices {
		if d.Platform == platform && core.NormalizeSerial(d.SerialNumber) == key {
			matched = append(matched, d)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.UpdatedAt.Equal(b.UpdatedAt) {
			return a.UpdatedAt.After(b.UpdatedAt)
		}
		return a.ID < b.ID
	})
	out := make([]core.Device, 0, len(matched))
	for _, d := range matched {
		out = append(out, *cloneDevice(d))
	}
	return out, nil
}

// --- Agent enrollment tokens -------------------------------------------------

func (s *Store) CreateAgentToken(ctx context.Context, t *core.AgentEnrollmentToken) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.agentTokens[t.ID]; ok {
		return conflict("agent token id already exists")
	}
	for _, o := range s.fleet.agentTokens {
		if o.SecretHash == t.SecretHash {
			return conflict("agent token secret hash already exists")
		}
	}
	s.fleet.agentTokens[t.ID] = cloneAgentToken(t)
	return nil
}

func (s *Store) GetAgentToken(ctx context.Context, id string) (*core.AgentEnrollmentToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.fleet.agentTokens[id]
	if !ok {
		return nil, notFound("agent token", id)
	}
	return cloneAgentToken(t), nil
}

func (s *Store) GetAgentTokenBySecretHash(ctx context.Context, secretHash string) (*core.AgentEnrollmentToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.fleet.agentTokens {
		if t.SecretHash == secretHash {
			return cloneAgentToken(t), nil
		}
	}
	return nil, notFound("agent token", "by secret hash")
}

func (s *Store) ListAgentTokens(ctx context.Context, p core.Page) ([]core.AgentEnrollmentToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := make([]*core.AgentEnrollmentToken, 0, len(s.fleet.agentTokens))
	for _, t := range s.fleet.agentTokens {
		all = append(all, t)
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.After(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	lo, hi := page(p, len(all))
	out := make([]core.AgentEnrollmentToken, 0, hi-lo)
	for _, t := range all[lo:hi] {
		out = append(out, *cloneAgentToken(t))
	}
	return out, nil
}

func (s *Store) RevokeAgentToken(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.fleet.agentTokens[id]
	if !ok {
		return notFound("agent token", id)
	}
	if t.RevokedAt == nil {
		t.RevokedAt = utcPtr(&at)
	}
	return nil
}

func (s *Store) ConsumeAgentToken(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.fleet.agentTokens[id]
	if !ok {
		return notFound("agent token", id)
	}
	switch {
	case t.RevokedAt != nil:
		return fmt.Errorf("memory: agent token %q revoked: %w", id, core.ErrTokenInvalid)
	case !at.Before(t.ExpiresAt):
		return fmt.Errorf("memory: agent token %q expired: %w", id, core.ErrTokenInvalid)
	case t.MaxUses != 0 && t.Uses >= t.MaxUses:
		return fmt.Errorf("memory: agent token %q exhausted: %w", id, core.ErrTokenInvalid)
	}
	t.Uses++
	t.LastUsedAt = utcPtr(&at)
	return nil
}

func (s *Store) ReleaseAgentToken(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.fleet.agentTokens[id]
	if !ok {
		return notFound("agent token", id)
	}
	if t.Uses > 0 {
		t.Uses--
	}
	return nil
}

// --- Agents --------------------------------------------------------------------

func validateAgent(a *core.Agent) error {
	if !validPlatform(a.Platform) {
		return invalid("agent platform %q", a.Platform)
	}
	if a.Status != core.AgentStatusActive && a.Status != core.AgentStatusRevoked {
		return invalid("agent status %q", a.Status)
	}
	return nil
}

// checkAgent applies the CreateAgent/UpdateAgent rules (caller holds the
// write lock): unique non-empty fingerprint, existing device.
func (s *Store) checkAgent(a *core.Agent) error {
	if err := validateAgent(a); err != nil {
		return err
	}
	if a.CertFingerprint != "" {
		for _, o := range s.fleet.agents {
			if o.ID != a.ID && o.CertFingerprint == a.CertFingerprint {
				return conflict("agent cert fingerprint already in use")
			}
		}
	}
	if _, ok := s.devices[a.DeviceID]; !ok {
		return notFound("device", a.DeviceID)
	}
	return nil
}

func (s *Store) CreateAgent(ctx context.Context, a *core.Agent) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if err := validateAgent(a); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.agents[a.ID]; ok {
		return conflict("agent id already exists")
	}
	if err := s.checkAgent(a); err != nil {
		return err
	}
	s.fleet.agents[a.ID] = cloneAgent(a)
	return nil
}

func (s *Store) GetAgent(ctx context.Context, id string) (*core.Agent, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.fleet.agents[id]
	if !ok {
		return nil, notFound("agent", id)
	}
	return cloneAgent(a), nil
}

func (s *Store) GetAgentByCertFingerprint(ctx context.Context, fingerprint string) (*core.Agent, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if fingerprint != "" {
		for _, a := range s.fleet.agents {
			if a.CertFingerprint == fingerprint {
				return cloneAgent(a), nil
			}
		}
	}
	return nil, notFound("agent fingerprint", fingerprint)
}

func (s *Store) UpdateAgent(ctx context.Context, a *core.Agent) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.fleet.agents[a.ID]
	if !ok {
		return notFound("agent", a.ID)
	}
	if err := s.checkAgent(a); err != nil {
		return err
	}
	n := cloneAgent(a)
	n.CreatedAt = old.CreatedAt
	s.fleet.agents[a.ID] = n
	return nil
}

func (s *Store) TouchAgent(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.fleet.agents[id]
	if !ok {
		return notFound("agent", id)
	}
	a.LastSeenAt = utcPtr(&at)
	return nil
}

func (s *Store) ListAgents(ctx context.Context, f core.AgentFilter) ([]core.Agent, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	search := strings.ToLower(f.Search)
	var matched []*core.Agent
	for _, a := range s.fleet.agents {
		if f.Platform != "" && a.Platform != f.Platform {
			continue
		}
		if f.Status != "" && a.Status != f.Status {
			continue
		}
		if f.DeviceID != "" && a.DeviceID != f.DeviceID {
			continue
		}
		if f.PendingLink && a.PendingLink == nil {
			continue
		}
		if search != "" &&
			!strings.Contains(strings.ToLower(a.Hostname), search) &&
			!strings.Contains(strings.ToLower(a.SerialNumber), search) &&
			!strings.Contains(strings.ToLower(a.ID), search) {
			continue
		}
		matched = append(matched, a)
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		return a.ID < b.ID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.Agent, 0, hi-lo)
	for _, a := range matched[lo:hi] {
		out = append(out, *cloneAgent(a))
	}
	return out, nil
}

func (s *Store) DeleteAgent(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.agents[id]; !ok {
		return notFound("agent", id)
	}
	delete(s.fleet.agents, id)
	return nil
}

// --- External source records and sync state -------------------------------------

func (s *Store) ReplaceSourceRecords(ctx context.Context, source core.SourceKind, records []core.SourceRecord) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if !source.External() {
		return invalid("source %q is not an external source", source)
	}
	next := make(map[string]*core.SourceRecord, len(records))
	for i := range records {
		r := &records[i]
		if r.Source != source {
			return invalid("record %q has source %q, want %q", r.SourceID, r.Source, source)
		}
		if _, dup := next[r.SourceID]; dup {
			return invalid("duplicate source id %q", r.SourceID)
		}
		n := cloneSourceRecord(r)
		if len(n.Raw) > maxRawBytes {
			n.Raw = nil
		}
		if err := checkJSON("source record", n); err != nil {
			return err
		}
		next[r.SourceID] = n
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fleet.sourceRecords[source] = next
	return nil
}

// CountSourceRecords implements core.SourceRecordCounter.
func (s *Store) CountSourceRecords(ctx context.Context, source core.SourceKind) (int, error) {
	if err := ctxErr(ctx); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.fleet.sourceRecords[source]), nil
}

func (s *Store) ListSourceRecords(ctx context.Context, source core.SourceKind) ([]core.SourceRecord, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var all []*core.SourceRecord
	for k, m := range s.fleet.sourceRecords {
		if source != "" && k != source {
			continue
		}
		for _, r := range m {
			all = append(all, r)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Source != all[j].Source {
			return all[i].Source < all[j].Source
		}
		return all[i].SourceID < all[j].SourceID
	})
	out := make([]core.SourceRecord, 0, len(all))
	for _, r := range all {
		out = append(out, *cloneSourceRecord(r))
	}
	return out, nil
}

func (s *Store) GetSourceState(ctx context.Context, source core.SourceKind) (*core.SourceState, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.fleet.sourceStates[source]
	if !ok {
		return nil, notFound("source state", string(source))
	}
	return cloneSourceState(st), nil
}

func (s *Store) PutSourceState(ctx context.Context, st *core.SourceState) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if !st.Source.Valid() {
		return invalid("source %q", st.Source)
	}
	n := cloneSourceState(st)
	if err := checkJSON("source status", n.Status); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fleet.sourceStates[st.Source] = n
	return nil
}

// --- Public feeds ------------------------------------------------------------------

func validFeedKind(k core.FeedKind) bool {
	for _, f := range append(append([]core.FeedKind{}, core.FeedKinds...), core.IntelFeedKinds...) {
		if f == k {
			return true
		}
	}
	return false
}

func (s *Store) GetFeedState(ctx context.Context, kind core.FeedKind) (*core.FeedState, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.fleet.feedStates[kind]
	if !ok {
		return nil, notFound("feed state", string(kind))
	}
	return cloneFeedState(st), nil
}

func (s *Store) PutFeedState(ctx context.Context, st *core.FeedState) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if !validFeedKind(st.Kind) {
		return invalid("feed kind %q", st.Kind)
	}
	n := cloneFeedState(st)
	if err := checkJSON("feed capability", n.Capability); err != nil {
		return err
	}
	if len(n.Data) > 0 && !json.Valid(n.Data) {
		return invalid("feed data is not valid JSON")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fleet.feedStates[st.Kind] = n
	return nil
}

// --- Patch catalog -------------------------------------------------------------------

func validateCatalogEntry(e *core.CatalogEntry) error {
	if !validPlatform(e.Platform) {
		return invalid("catalog platform %q", e.Platform)
	}
	if !core.ValidSeverity(e.Severity) {
		return invalid("catalog severity %q", e.Severity)
	}
	return nil
}

func (s *Store) CreateCatalogEntry(ctx context.Context, e *core.CatalogEntry) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if err := validateCatalogEntry(e); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.catalog[e.ID]; ok {
		return conflict("catalog entry id already exists")
	}
	for _, o := range s.fleet.catalog {
		if o.Identity == e.Identity {
			return conflict("catalog identity already exists")
		}
	}
	s.fleet.catalog[e.ID] = cloneCatalogEntry(e)
	return nil
}

func (s *Store) GetCatalogEntry(ctx context.Context, id string) (*core.CatalogEntry, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.fleet.catalog[id]
	if !ok {
		return nil, notFound("catalog entry", id)
	}
	return cloneCatalogEntry(e), nil
}

func (s *Store) GetCatalogEntryByIdentity(ctx context.Context, identity string) (*core.CatalogEntry, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.fleet.catalog {
		if e.Identity == identity {
			return cloneCatalogEntry(e), nil
		}
	}
	return nil, notFound("catalog entry identity", identity)
}

func (s *Store) UpdateCatalogEntry(ctx context.Context, e *core.CatalogEntry) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.fleet.catalog[e.ID]
	if !ok {
		return notFound("catalog entry", e.ID)
	}
	if err := validateCatalogEntry(e); err != nil {
		return err
	}
	for _, o := range s.fleet.catalog {
		if o.ID != e.ID && o.Identity == e.Identity {
			return conflict("catalog identity already exists")
		}
	}
	n := cloneCatalogEntry(e)
	n.CreatedAt = old.CreatedAt
	s.fleet.catalog[e.ID] = n
	return nil
}

func (s *Store) DeleteCatalogEntry(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.catalog[id]; !ok {
		return notFound("catalog entry", id)
	}
	delete(s.fleet.catalog, id)
	return nil
}

func (s *Store) ListCatalogEntries(ctx context.Context) ([]core.CatalogEntry, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	out := make([]core.CatalogEntry, 0, len(s.fleet.catalog))
	for _, e := range s.fleet.catalog {
		out = append(out, *cloneCatalogEntry(e))
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// --- Remediation drafts ------------------------------------------------------------

func (s *Store) CreateRemediation(ctx context.Context, r *core.Remediation) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if r.ExecutionMode != core.RemediationModeSimulation {
		return invalid("remediation execution mode %q", r.ExecutionMode)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.remediations[r.ID]; ok {
		return conflict("remediation id already exists")
	}
	s.fleet.remediations[r.ID] = cloneRemediation(r)
	return nil
}

func (s *Store) ListRemediations(ctx context.Context, f core.RemediationFilter) ([]core.Remediation, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.Remediation
	for _, r := range s.fleet.remediations {
		if f.DeviceID != "" && r.DeviceID != f.DeviceID {
			continue
		}
		matched = append(matched, r)
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		return a.ID < b.ID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.Remediation, 0, hi-lo)
	for _, r := range matched[lo:hi] {
		out = append(out, *cloneRemediation(r))
	}
	return out, nil
}

// --- Update plans --------------------------------------------------------------------

func validatePlan(p *core.UpdatePlan) error {
	switch p.Status {
	case core.PlanStatusDraft, core.PlanStatusActive, core.PlanStatusPaused, core.PlanStatusDone:
		return nil
	}
	return invalid("update plan status %q", p.Status)
}

func (s *Store) planNameTaken(p *core.UpdatePlan) bool {
	for _, o := range s.fleet.plans {
		if o.ID != p.ID && strings.EqualFold(o.Name, p.Name) {
			return true
		}
	}
	return false
}

func (s *Store) CreateUpdatePlan(ctx context.Context, p *core.UpdatePlan) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if err := validatePlan(p); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.plans[p.ID]; ok {
		return conflict("update plan id already exists")
	}
	if s.planNameTaken(p) {
		return conflict("update plan name already exists")
	}
	s.fleet.plans[p.ID] = cloneUpdatePlan(p)
	return nil
}

func (s *Store) GetUpdatePlan(ctx context.Context, id string) (*core.UpdatePlan, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.fleet.plans[id]
	if !ok {
		return nil, notFound("update plan", id)
	}
	return cloneUpdatePlan(p), nil
}

func (s *Store) UpdateUpdatePlan(ctx context.Context, p *core.UpdatePlan) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.fleet.plans[p.ID]
	if !ok {
		return notFound("update plan", p.ID)
	}
	if err := validatePlan(p); err != nil {
		return err
	}
	if s.planNameTaken(p) {
		return conflict("update plan name already exists")
	}
	n := cloneUpdatePlan(p)
	n.CreatedAt = old.CreatedAt
	s.fleet.plans[p.ID] = n
	return nil
}

func (s *Store) DeleteUpdatePlan(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.plans[id]; !ok {
		return notFound("update plan", id)
	}
	delete(s.fleet.plans, id)
	return nil
}

func (s *Store) ListUpdatePlans(ctx context.Context) ([]core.UpdatePlan, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := make([]*core.UpdatePlan, 0, len(s.fleet.plans))
	for _, p := range s.fleet.plans {
		all = append(all, p)
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	out := make([]core.UpdatePlan, 0, len(all))
	for _, p := range all {
		out = append(out, *cloneUpdatePlan(p))
	}
	return out, nil
}

// --- Agent notifications ---------------------------------------------------------------

func validNotificationStatus(st string) bool {
	return st == core.NotificationQueued || st == core.NotificationDelivered || st == core.NotificationAcknowledged
}

func (s *Store) CreateNotification(ctx context.Context, n *core.AgentNotification) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if !validNotificationStatus(n.Status) {
		return invalid("notification status %q", n.Status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.notifications[n.ID]; ok {
		return conflict("notification id already exists")
	}
	if _, ok := s.devices[n.DeviceID]; !ok {
		return notFound("device", n.DeviceID)
	}
	s.fleet.notifications[n.ID] = cloneNotification(n)
	return nil
}

func (s *Store) GetNotification(ctx context.Context, id string) (*core.AgentNotification, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.fleet.notifications[id]
	if !ok {
		return nil, notFound("notification", id)
	}
	return cloneNotification(n), nil
}

func (s *Store) UpdateNotification(ctx context.Context, n *core.AgentNotification) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.fleet.notifications[n.ID]
	if !ok {
		return notFound("notification", n.ID)
	}
	if !validNotificationStatus(n.Status) {
		return invalid("notification status %q", n.Status)
	}
	old.Status = n.Status
	old.Action = n.Action
	old.DeliveredAt = utcPtr(n.DeliveredAt)
	old.AcknowledgedAt = utcPtr(n.AcknowledgedAt)
	return nil
}

func (s *Store) ListNotifications(ctx context.Context, f core.NotificationFilter) ([]core.AgentNotification, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.AgentNotification
	for _, n := range s.fleet.notifications {
		if f.DeviceID != "" && n.DeviceID != f.DeviceID {
			continue
		}
		if len(f.Statuses) > 0 && !containsString(f.Statuses, n.Status) {
			continue
		}
		matched = append(matched, n)
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		return a.ID < b.ID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.AgentNotification, 0, hi-lo)
	for _, n := range matched[lo:hi] {
		out = append(out, *cloneNotification(n))
	}
	return out, nil
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func (s *Store) AddNotificationAction(ctx context.Context, a *core.NotificationAction) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if a.Mode != core.NotificationModeSimulation && a.Mode != core.NotificationModeLive {
		return invalid("notification action mode %q", a.Mode)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.actions[a.ActionID]; ok {
		return conflict("notification action id already exists")
	}
	if _, ok := s.devices[a.DeviceID]; !ok {
		return notFound("device", a.DeviceID)
	}
	s.fleet.actions[a.ActionID] = cloneNotificationAction(a)
	return nil
}

func (s *Store) GetNotificationAction(ctx context.Context, actionID string) (*core.NotificationAction, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.fleet.actions[actionID]
	if !ok {
		return nil, notFound("notification action", actionID)
	}
	return cloneNotificationAction(a), nil
}

func (s *Store) ListNotificationActions(ctx context.Context, f core.NotificationActionFilter) ([]core.NotificationAction, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.NotificationAction
	for _, a := range s.fleet.actions {
		if f.DeviceID != "" && a.DeviceID != f.DeviceID {
			continue
		}
		if f.NotificationID != "" && a.NotificationID != f.NotificationID {
			continue
		}
		matched = append(matched, a)
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.ReceivedAt.Equal(b.ReceivedAt) {
			return a.ReceivedAt.After(b.ReceivedAt)
		}
		return a.ActionID < b.ActionID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.NotificationAction, 0, hi-lo)
	for _, a := range matched[lo:hi] {
		out = append(out, *cloneNotificationAction(a))
	}
	return out, nil
}

// --- Settings ------------------------------------------------------------------------

func (s *Store) GetSetting(ctx context.Context, key string) ([]byte, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.fleet.settings[key]
	if !ok {
		return nil, notFound("setting", key)
	}
	return cloneBytes(v.value), nil
}

func (s *Store) PutSetting(ctx context.Context, key string, value []byte, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if key == "" {
		return invalid("empty setting key")
	}
	if !json.Valid(value) {
		return invalid("setting %q: value is not valid JSON", key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fleet.settings[key] = setting{value: cloneBytes(value), updatedAt: utc(at)}
	return nil
}

// --- Daily metric series -----------------------------------------------------------------

func (s *Store) PutMetricPoint(ctx context.Context, p core.MetricPoint) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if p.Series == "" {
		return invalid("empty metric series")
	}
	if !validDate(p.Date) {
		return invalid("metric date %q is not YYYY-MM-DD", p.Date)
	}
	if !json.Valid(p.Value) {
		return invalid("metric value is not valid JSON")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.fleet.metrics[p.Series]
	if m == nil {
		m = map[string]core.MetricPoint{}
		s.fleet.metrics[p.Series] = m
	}
	m[p.Date] = cloneMetricPoint(p)
	return nil
}

// sortedPoints returns the points of series in Date order (caller holds a lock).
func (s *Store) sortedPoints(series string) []core.MetricPoint {
	m := s.fleet.metrics[series]
	out := make([]core.MetricPoint, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out
}

func (s *Store) ListMetricPoints(ctx context.Context, series, since string) ([]core.MetricPoint, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []core.MetricPoint{}
	for _, p := range s.sortedPoints(series) {
		if since != "" && p.Date < since {
			continue
		}
		out = append(out, cloneMetricPoint(p))
	}
	return out, nil
}

func (s *Store) PruneMetricPoints(ctx context.Context, series string, keep int) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if keep < 0 {
		return invalid("prune metric points: keep %d < 0", keep)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pts := s.sortedPoints(series)
	if len(pts) <= keep {
		return nil
	}
	m := s.fleet.metrics[series]
	for _, p := range pts[:len(pts)-keep] {
		delete(m, p.Date)
	}
	if len(m) == 0 {
		delete(s.fleet.metrics, series)
	}
	return nil
}

func (s *Store) DeleteMetricSeries(ctx context.Context, series string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.fleet.metrics, series)
	return nil
}
