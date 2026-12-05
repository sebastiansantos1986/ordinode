// Package memory is an in-process core.Store for development and tests.
// Data is lost on restart.
//
// OWNER: implementer #9 (also owns internal/store/postgres, migrations/,
// and may create internal/store/storetest for a shared conformance suite).
// Imports allowed: standard library, mdm/internal/core.
//
// Safe for concurrent use (a single sync.RWMutex guards all data). Every
// value is deep-copied on the way in and on the way out, and Command.Seq is
// assigned from a monotonically increasing counter. Behaviour matches the
// Postgres store; both are verified by internal/store/storetest.
package memory

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Store implements core.Store in memory.
type Store struct {
	mu sync.RWMutex

	devices     map[string]*core.Device
	tokens      map[string]*core.EnrollmentToken
	enrollments map[string]*core.Enrollment
	certs       map[string]*core.Certificate // by serial
	commands    map[string]*core.Command
	profiles    map[string]*core.Profile
	assignments map[assignmentKey]*core.Assignment
	snapshots   map[string]*core.InventorySnapshot
	audit       map[string]*core.AuditEvent
	apiTokens   map[string]*core.APIToken
	users       map[string]*core.User
	sessions    map[string]*core.Session

	fleet fleetData // core.FleetStore tables (fleet.go)

	seq int64
}

type assignmentKey struct{ profileID, deviceID string }

var _ core.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{
		devices:     map[string]*core.Device{},
		tokens:      map[string]*core.EnrollmentToken{},
		enrollments: map[string]*core.Enrollment{},
		certs:       map[string]*core.Certificate{},
		commands:    map[string]*core.Command{},
		profiles:    map[string]*core.Profile{},
		assignments: map[assignmentKey]*core.Assignment{},
		snapshots:   map[string]*core.InventorySnapshot{},
		audit:       map[string]*core.AuditEvent{},
		apiTokens:   map[string]*core.APIToken{},
		users:       map[string]*core.User{},
		sessions:    map[string]*core.Session{},
		fleet:       newFleetData(),
	}
}

func notFound(what, key string) error {
	return fmt.Errorf("memory: %s %q: %w", what, key, core.ErrNotFound)
}
func conflict(what string) error { return fmt.Errorf("memory: %s: %w", what, core.ErrConflict) }

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// page applies p (normalized) to n items and returns the [lo, hi) bounds.
func page(p core.Page, n int) (int, int) {
	p = p.Normalize()
	lo := p.Offset
	if lo > n {
		lo = n
	}
	hi := lo + p.Limit
	if hi > n {
		hi = n
	}
	return lo, hi
}

// --- Devices ---------------------------------------------------------------

func (s *Store) checkDeviceUnique(d *core.Device) error {
	for _, o := range s.devices {
		if o.ID == d.ID {
			continue
		}
		if o.Platform == d.Platform && sameIdentifier(d.Platform, o.Identifier, d.Identifier) {
			return conflict("device (platform, identifier) already exists")
		}
		if d.CertFingerprint != "" && o.CertFingerprint == d.CertFingerprint {
			return conflict("device cert fingerprint already in use")
		}
	}
	return nil
}

// sameIdentifier compares device identifiers: case-insensitively on
// Windows, exactly elsewhere (matches the Postgres unique indexes).
func sameIdentifier(p core.Platform, a, b string) bool {
	if p == core.PlatformWindows {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (s *Store) CreateDevice(ctx context.Context, d *core.Device) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[d.ID]; ok {
		return conflict("device id already exists")
	}
	if err := s.checkDeviceUnique(d); err != nil {
		return err
	}
	s.devices[d.ID] = cloneDevice(d)
	return nil
}

func (s *Store) GetDevice(ctx context.Context, id string) (*core.Device, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[id]
	if !ok {
		return nil, notFound("device", id)
	}
	return cloneDevice(d), nil
}

func (s *Store) GetDeviceByIdentifier(ctx context.Context, platform core.Platform, identifier string) (*core.Device, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.devices {
		if d.Platform != platform {
			continue
		}
		if sameIdentifier(platform, d.Identifier, identifier) {
			return cloneDevice(d), nil
		}
	}
	return nil, notFound("device identifier", identifier)
}

func (s *Store) GetDeviceByCertFingerprint(ctx context.Context, fingerprint string) (*core.Device, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if fingerprint != "" {
		for _, d := range s.devices {
			if d.CertFingerprint == fingerprint {
				return cloneDevice(d), nil
			}
		}
	}
	return nil, notFound("device fingerprint", fingerprint)
}

func (s *Store) UpdateDevice(ctx context.Context, d *core.Device) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.devices[d.ID]
	if !ok {
		return notFound("device", d.ID)
	}
	n := cloneDevice(d)
	// Platform and CreatedAt are immutable.
	n.Platform = old.Platform
	n.CreatedAt = old.CreatedAt
	normalizeDevice(n)
	if err := s.checkDeviceUnique(n); err != nil {
		return err
	}
	s.devices[d.ID] = n
	return nil
}

func (s *Store) TouchDevice(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return notFound("device", id)
	}
	d.LastSeenAt = utcPtr(&at)
	return nil
}

func (s *Store) ListDevices(ctx context.Context, f core.DeviceFilter) ([]core.Device, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	search := strings.ToLower(f.Search)
	var matched []*core.Device
	for _, d := range s.devices {
		if f.Platform != "" && d.Platform != f.Platform {
			continue
		}
		if f.Status != "" && d.Status != f.Status {
			continue
		}
		if search != "" &&
			!strings.Contains(strings.ToLower(d.DeviceName), search) &&
			!strings.Contains(strings.ToLower(d.SerialNumber), search) &&
			!strings.Contains(strings.ToLower(d.Identifier), search) {
			continue
		}
		matched = append(matched, d)
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		return a.ID < b.ID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.Device, 0, hi-lo)
	for _, d := range matched[lo:hi] {
		out = append(out, *cloneDevice(d))
	}
	return out, nil
}

func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[id]; !ok {
		return notFound("device", id)
	}
	delete(s.devices, id)
	for k, c := range s.commands {
		if c.DeviceID == id {
			delete(s.commands, k)
		}
	}
	for k := range s.assignments {
		if k.deviceID == id {
			delete(s.assignments, k)
		}
	}
	for k, e := range s.enrollments {
		if e.DeviceID == id {
			delete(s.enrollments, k)
		}
	}
	for k, sn := range s.snapshots {
		if sn.DeviceID == id {
			delete(s.snapshots, k)
		}
	}
	s.deleteDeviceFleet(id)
	return nil
}

// --- Enrollment tokens -----------------------------------------------------

func (s *Store) CreateEnrollmentToken(ctx context.Context, t *core.EnrollmentToken) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tokens[t.ID]; ok {
		return conflict("enrollment token id already exists")
	}
	for _, o := range s.tokens {
		if o.SecretHash == t.SecretHash {
			return conflict("enrollment token secret hash already exists")
		}
	}
	s.tokens[t.ID] = cloneToken(t)
	return nil
}

func (s *Store) GetEnrollmentToken(ctx context.Context, id string) (*core.EnrollmentToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tokens[id]
	if !ok {
		return nil, notFound("enrollment token", id)
	}
	return cloneToken(t), nil
}

func (s *Store) GetEnrollmentTokenBySecretHash(ctx context.Context, secretHash string) (*core.EnrollmentToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.tokens {
		if t.SecretHash == secretHash {
			return cloneToken(t), nil
		}
	}
	return nil, notFound("enrollment token", "by secret hash")
}

func (s *Store) ListEnrollmentTokens(ctx context.Context, p core.Page) ([]core.EnrollmentToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := make([]*core.EnrollmentToken, 0, len(s.tokens))
	for _, t := range s.tokens {
		all = append(all, t)
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.After(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	lo, hi := page(p, len(all))
	out := make([]core.EnrollmentToken, 0, hi-lo)
	for _, t := range all[lo:hi] {
		out = append(out, *cloneToken(t))
	}
	return out, nil
}

func (s *Store) RevokeEnrollmentToken(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return notFound("enrollment token", id)
	}
	if t.RevokedAt == nil {
		t.RevokedAt = utcPtr(&at)
	}
	return nil
}

func (s *Store) ConsumeEnrollmentToken(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return notFound("enrollment token", id)
	}
	switch {
	case t.RevokedAt != nil:
		return fmt.Errorf("memory: enrollment token %q revoked: %w", id, core.ErrTokenInvalid)
	case t.ExpiresAt != nil && !t.ExpiresAt.After(at):
		return fmt.Errorf("memory: enrollment token %q expired: %w", id, core.ErrTokenInvalid)
	case t.MaxUses != 0 && t.Uses >= t.MaxUses:
		return fmt.Errorf("memory: enrollment token %q exhausted: %w", id, core.ErrTokenInvalid)
	}
	t.Uses++
	t.LastUsedAt = utcPtr(&at)
	return nil
}

func (s *Store) ReleaseEnrollmentToken(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return notFound("enrollment token", id)
	}
	if t.Uses > 0 {
		t.Uses--
	}
	return nil
}

// --- Enrollments -----------------------------------------------------------

func (s *Store) CreateEnrollment(ctx context.Context, e *core.Enrollment) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.enrollments[e.ID]; ok {
		return conflict("enrollment id already exists")
	}
	if _, ok := s.devices[e.DeviceID]; !ok {
		return notFound("device", e.DeviceID)
	}
	s.enrollments[e.ID] = cloneEnrollment(e)
	return nil
}

func (s *Store) ListEnrollments(ctx context.Context, deviceID string) ([]core.Enrollment, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []core.Enrollment
	for _, e := range s.enrollments {
		if e.DeviceID == deviceID {
			out = append(out, *cloneEnrollment(e))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Store) EndActiveEnrollments(ctx context.Context, deviceID string, at time.Time, reason string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.enrollments {
		if e.DeviceID == deviceID && e.EndedAt == nil {
			e.EndedAt = utcPtr(&at)
			e.EndReason = reason
		}
	}
	return nil
}

// --- Certificates ----------------------------------------------------------

func (s *Store) CreateCertificate(ctx context.Context, c *core.Certificate) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.certs[c.Serial]; ok {
		return conflict("certificate serial already exists")
	}
	for _, o := range s.certs {
		if o.Fingerprint == c.Fingerprint {
			return conflict("certificate fingerprint already exists")
		}
	}
	s.certs[c.Serial] = cloneCert(c)
	return nil
}

func (s *Store) GetCertificateBySerial(ctx context.Context, serial string) (*core.Certificate, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.certs[serial]
	if !ok {
		return nil, notFound("certificate serial", serial)
	}
	return cloneCert(c), nil
}

func (s *Store) certByFingerprint(fp string) *core.Certificate {
	for _, c := range s.certs {
		if c.Fingerprint == fp {
			return c
		}
	}
	return nil
}

func (s *Store) GetCertificateByFingerprint(ctx context.Context, fingerprint string) (*core.Certificate, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.certByFingerprint(fingerprint)
	if c == nil {
		return nil, notFound("certificate fingerprint", fingerprint)
	}
	return cloneCert(c), nil
}

func (s *Store) BindCertificate(ctx context.Context, fingerprint, deviceID string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.certByFingerprint(fingerprint)
	if c == nil {
		return notFound("certificate fingerprint", fingerprint)
	}
	c.DeviceID = deviceID
	return nil
}

func (s *Store) RevokeCertificate(ctx context.Context, serial string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok {
		return notFound("certificate serial", serial)
	}
	if c.RevokedAt == nil {
		c.RevokedAt = utcPtr(&at)
	}
	return nil
}

func (s *Store) ListCertificates(ctx context.Context, deviceID string) ([]core.Certificate, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []core.Certificate
	for _, c := range s.certs {
		if c.DeviceID == deviceID {
			out = append(out, *cloneCert(c))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].Serial < out[j].Serial
	})
	return out, nil
}

// --- Commands --------------------------------------------------------------

func (s *Store) CreateCommand(ctx context.Context, c *core.Command) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.commands[c.ID]; ok {
		return conflict("command id already exists")
	}
	if _, ok := s.devices[c.DeviceID]; !ok {
		return notFound("device", c.DeviceID)
	}
	s.seq++
	c.Seq = s.seq
	s.commands[c.ID] = cloneCommand(c)
	return nil
}

func (s *Store) GetCommand(ctx context.Context, id string) (*core.Command, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.commands[id]
	if !ok {
		return nil, notFound("command", id)
	}
	return cloneCommand(c), nil
}

func (s *Store) UpdateCommand(ctx context.Context, c *core.Command) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.commands[c.ID]
	if !ok {
		return notFound("command", c.ID)
	}
	s.replaceCommand(old, c)
	return nil
}

func (s *Store) UpdateCommandIfStatus(ctx context.Context, c *core.Command, from core.CommandStatus) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.commands[c.ID]
	if !ok {
		return notFound("command", c.ID)
	}
	if old.Status != from {
		return fmt.Errorf("memory: command %q is %s, not %s: %w", c.ID, old.Status, from, core.ErrConflict)
	}
	s.replaceCommand(old, c)
	return nil
}

// replaceCommand stores the mutable fields of c over old. Caller holds mu.
func (s *Store) replaceCommand(old, c *core.Command) {
	n := cloneCommand(c)
	n.Seq = old.Seq
	n.DeviceID = old.DeviceID
	n.Platform = old.Platform
	n.Type = old.Type
	n.ProfileID = old.ProfileID
	n.CreatedAt = old.CreatedAt
	s.commands[c.ID] = n
}

func statusIn(st core.CommandStatus, list []core.CommandStatus) bool {
	if len(list) == 0 {
		return true
	}
	for _, x := range list {
		if x == st {
			return true
		}
	}
	return false
}

func (s *Store) ListCommands(ctx context.Context, f core.CommandFilter) ([]core.Command, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.Command
	for _, c := range s.commands {
		if f.DeviceID != "" && c.DeviceID != f.DeviceID {
			continue
		}
		if f.Type != "" && c.Type != f.Type {
			continue
		}
		if f.ProfileID != "" && c.ProfileID != f.ProfileID {
			continue
		}
		if !statusIn(c.Status, f.Statuses) {
			continue
		}
		matched = append(matched, c)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Seq > matched[j].Seq })
	lo, hi := page(f.Page, len(matched))
	out := make([]core.Command, 0, hi-lo)
	for _, c := range matched[lo:hi] {
		out = append(out, *cloneCommand(c))
	}
	return out, nil
}

func (s *Store) NextCommands(ctx context.Context, deviceID string, statuses []core.CommandStatus, limit int) ([]core.Command, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 1
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.Command
	for _, c := range s.commands {
		if c.DeviceID == deviceID && statusIn(c.Status, statuses) {
			matched = append(matched, c)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Seq < matched[j].Seq })
	if len(matched) > limit {
		matched = matched[:limit]
	}
	out := make([]core.Command, 0, len(matched))
	for _, c := range matched {
		out = append(out, *cloneCommand(c))
	}
	return out, nil
}

// --- Profiles --------------------------------------------------------------

func (s *Store) checkProfileName(p *core.Profile) error {
	for _, o := range s.profiles {
		if o.ID != p.ID && o.Platform == p.Platform && o.Name == p.Name {
			return conflict("profile (platform, name) already exists")
		}
	}
	return nil
}

func (s *Store) CreateProfile(ctx context.Context, p *core.Profile) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[p.ID]; ok {
		return conflict("profile id already exists")
	}
	if err := s.checkProfileName(p); err != nil {
		return err
	}
	s.profiles[p.ID] = cloneProfile(p)
	return nil
}

func (s *Store) GetProfile(ctx context.Context, id string) (*core.Profile, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[id]
	if !ok {
		return nil, notFound("profile", id)
	}
	return cloneProfile(p), nil
}

func (s *Store) UpdateProfile(ctx context.Context, p *core.Profile) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.profiles[p.ID]
	if !ok {
		return notFound("profile", p.ID)
	}
	n := cloneProfile(p)
	n.Platform = old.Platform
	n.CreatedAt = old.CreatedAt
	if err := s.checkProfileName(n); err != nil {
		return err
	}
	s.profiles[p.ID] = n
	return nil
}

func (s *Store) DeleteProfile(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[id]; !ok {
		return notFound("profile", id)
	}
	delete(s.profiles, id)
	for k := range s.assignments {
		if k.profileID == id {
			delete(s.assignments, k)
		}
	}
	return nil
}

func (s *Store) ListProfiles(ctx context.Context, f core.ProfileFilter) ([]core.Profile, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.Profile
	for _, p := range s.profiles {
		if f.Platform == "" || p.Platform == f.Platform {
			matched = append(matched, p)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Platform != b.Platform {
			return a.Platform < b.Platform
		}
		return a.ID < b.ID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.Profile, 0, hi-lo)
	for _, p := range matched[lo:hi] {
		out = append(out, *cloneProfile(p))
	}
	return out, nil
}

// --- Assignments -----------------------------------------------------------

func (s *Store) CreateAssignment(ctx context.Context, a *core.Assignment) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := assignmentKey{a.ProfileID, a.DeviceID}
	if _, ok := s.assignments[k]; ok {
		return conflict("assignment already exists")
	}
	if _, ok := s.profiles[a.ProfileID]; !ok {
		return notFound("profile", a.ProfileID)
	}
	if _, ok := s.devices[a.DeviceID]; !ok {
		return notFound("device", a.DeviceID)
	}
	s.assignments[k] = cloneAssignment(a)
	return nil
}

func (s *Store) GetAssignment(ctx context.Context, profileID, deviceID string) (*core.Assignment, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.assignments[assignmentKey{profileID, deviceID}]
	if !ok {
		return nil, notFound("assignment", profileID+"/"+deviceID)
	}
	return cloneAssignment(a), nil
}

func (s *Store) UpdateAssignment(ctx context.Context, a *core.Assignment) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := assignmentKey{a.ProfileID, a.DeviceID}
	old, ok := s.assignments[k]
	if !ok {
		return notFound("assignment", a.ProfileID+"/"+a.DeviceID)
	}
	n := cloneAssignment(a)
	n.CreatedAt = old.CreatedAt
	s.assignments[k] = n
	return nil
}

func (s *Store) DeleteAssignment(ctx context.Context, profileID, deviceID string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := assignmentKey{profileID, deviceID}
	if _, ok := s.assignments[k]; !ok {
		return notFound("assignment", profileID+"/"+deviceID)
	}
	delete(s.assignments, k)
	return nil
}

func (s *Store) ListAssignments(ctx context.Context, f core.AssignmentFilter) ([]core.Assignment, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []core.Assignment
	for k, a := range s.assignments {
		if f.ProfileID != "" && k.profileID != f.ProfileID {
			continue
		}
		if f.DeviceID != "" && k.deviceID != f.DeviceID {
			continue
		}
		out = append(out, *cloneAssignment(a))
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		if a.ProfileID != b.ProfileID {
			return a.ProfileID < b.ProfileID
		}
		return a.DeviceID < b.DeviceID
	})
	return out, nil
}

// --- Inventory -------------------------------------------------------------

func (s *Store) AddInventorySnapshot(ctx context.Context, snap *core.InventorySnapshot) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.snapshots[snap.ID]; ok {
		return conflict("inventory snapshot id already exists")
	}
	if _, ok := s.devices[snap.DeviceID]; !ok {
		return notFound("device", snap.DeviceID)
	}
	s.snapshots[snap.ID] = cloneSnapshot(snap)
	return nil
}

func (s *Store) ListInventorySnapshots(ctx context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.InventorySnapshot
	for _, sn := range s.snapshots {
		if sn.DeviceID == deviceID {
			matched = append(matched, sn)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.CollectedAt.Equal(b.CollectedAt) {
			return a.CollectedAt.After(b.CollectedAt)
		}
		return a.ID < b.ID
	})
	lo, hi := page(p, len(matched))
	out := make([]core.InventorySnapshot, 0, hi-lo)
	for _, sn := range matched[lo:hi] {
		out = append(out, *cloneSnapshot(sn))
	}
	return out, nil
}

var _ core.PostureInventoryLister = (*Store)(nil)

// PostureInventory implements core.PostureInventoryLister in one pass
// over the snapshots.
func (s *Store) PostureInventory(ctx context.Context, window int) (map[string][]core.InventorySnapshot, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	skip := map[string]bool{}
	for id, d := range s.devices {
		if d.Status == core.DeviceStatusUnenrolled {
			skip[id] = true
		}
	}
	for _, a := range s.fleet.agents {
		if a.Status == core.AgentStatusActive {
			delete(skip, a.DeviceID)
		}
	}
	byDevice := map[string][]core.InventorySnapshot{}
	for _, sn := range s.snapshots {
		if !skip[sn.DeviceID] {
			byDevice[sn.DeviceID] = append(byDevice[sn.DeviceID], *sn) // shallow: cloned below
		}
	}
	out := make(map[string][]core.InventorySnapshot, len(byDevice))
	for id, list := range byDevice {
		core.SortInventorySnapshots(list)
		lo, hi := page(core.Page{Limit: window}, len(list))
		list = list[lo:hi]
		keep := core.PostureAppsKept(list)
		res := make([]core.InventorySnapshot, len(list))
		for i := range list {
			sn := list[i]
			if !keep[i] {
				sn.InstalledApps = nil // not cloned: posture does not read it
			}
			res[i] = *cloneSnapshot(&sn)
		}
		out[id] = res
	}
	return out, nil
}

var _ core.InventorySnapshotPruner = (*Store)(nil)

// DeleteInventorySnapshots implements core.InventorySnapshotPruner.
func (s *Store) DeleteInventorySnapshots(ctx context.Context, deviceID string, ids []string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		if sn, ok := s.snapshots[id]; ok && sn.DeviceID == deviceID {
			delete(s.snapshots, id)
		}
	}
	return nil
}

// PruneInventorySnapshots implements core.InventorySnapshotPruner.
func (s *Store) PruneInventorySnapshots(ctx context.Context, deviceID string, source core.CommandType, keep int) (int, error) {
	if err := ctxErr(ctx); err != nil {
		return 0, err
	}
	if keep < 0 {
		keep = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var matched []*core.InventorySnapshot
	for _, sn := range s.snapshots {
		if sn.DeviceID == deviceID && sn.Source == source {
			matched = append(matched, sn)
		}
	}
	if len(matched) <= keep {
		return 0, nil
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.CollectedAt.Equal(b.CollectedAt) {
			return a.CollectedAt.After(b.CollectedAt)
		}
		return a.ID < b.ID
	})
	for _, sn := range matched[keep:] {
		delete(s.snapshots, sn.ID)
	}
	return len(matched) - keep, nil
}

// --- Audit -----------------------------------------------------------------

func (s *Store) AddAuditEvent(ctx context.Context, e *core.AuditEvent) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.audit[e.ID]; ok {
		return conflict("audit event id already exists")
	}
	s.audit[e.ID] = cloneAudit(e)
	return nil
}

func (s *Store) ListAuditEvents(ctx context.Context, f core.AuditFilter) ([]core.AuditEvent, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.AuditEvent
	for _, e := range s.audit {
		if f.TargetType != "" && e.TargetType != f.TargetType {
			continue
		}
		if f.TargetID != "" && e.TargetID != f.TargetID {
			continue
		}
		if f.Actor != "" && e.Actor != f.Actor {
			continue
		}
		if f.Action != "" && e.Action != f.Action {
			continue
		}
		if f.Since != nil && e.Time.Before(*f.Since) {
			continue
		}
		matched = append(matched, e)
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.Time.Equal(b.Time) {
			return a.Time.After(b.Time)
		}
		return a.ID < b.ID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.AuditEvent, 0, hi-lo)
	for _, e := range matched[lo:hi] {
		out = append(out, *cloneAudit(e))
	}
	return out, nil
}

// --- API tokens ------------------------------------------------------------

func (s *Store) CreateAPIToken(ctx context.Context, t *core.APIToken) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.apiTokens[t.ID]; ok {
		return conflict("api token id already exists")
	}
	for _, o := range s.apiTokens {
		if o.Name == t.Name {
			return conflict("api token name already exists")
		}
		if o.TokenHash == t.TokenHash {
			return conflict("api token hash already exists")
		}
	}
	s.apiTokens[t.ID] = cloneAPIToken(t)
	return nil
}

func (s *Store) GetAPITokenByHash(ctx context.Context, tokenHash string) (*core.APIToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.apiTokens {
		if t.TokenHash == tokenHash {
			return cloneAPIToken(t), nil
		}
	}
	return nil, notFound("api token", "by hash")
}

func (s *Store) ListAPITokens(ctx context.Context, p core.Page) ([]core.APIToken, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := make([]*core.APIToken, 0, len(s.apiTokens))
	for _, t := range s.apiTokens {
		all = append(all, t)
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.After(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	lo, hi := page(p, len(all))
	out := make([]core.APIToken, 0, hi-lo)
	for _, t := range all[lo:hi] {
		out = append(out, *cloneAPIToken(t))
	}
	return out, nil
}

func (s *Store) RevokeAPIToken(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.apiTokens[id]
	if !ok {
		return notFound("api token", id)
	}
	if t.RevokedAt == nil {
		t.RevokedAt = utcPtr(&at)
	}
	return nil
}

func (s *Store) TouchAPIToken(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.apiTokens[id]
	if !ok {
		return notFound("api token", id)
	}
	t.LastUsedAt = utcPtr(&at)
	return nil
}

// --- Lifecycle -------------------------------------------------------------

// Ping always succeeds.
func (s *Store) Ping(ctx context.Context) error { return ctxErr(ctx) }

// Close is a no-op; the store stays usable.
func (s *Store) Close() error { return nil }
