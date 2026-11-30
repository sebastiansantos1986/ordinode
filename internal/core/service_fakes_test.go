package core

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// clone deep-copies v (gob ignores json tags, so secret fields survive).
func clone[T any](v T) T {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&v); err != nil {
		panic(err)
	}
	var out T
	if err := gob.NewDecoder(&buf).Decode(&out); err != nil {
		panic(err)
	}
	return out
}

func page[T any](items []T, p Page) []T {
	p = p.Normalize()
	if p.Offset >= len(items) {
		return nil
	}
	items = items[p.Offset:]
	if len(items) > p.Limit {
		items = items[:p.Limit]
	}
	return items
}

// fakeStore is a minimal map-based Store for service tests.
type fakeStore struct {
	mu           sync.Mutex
	devices      map[string]*Device
	tokens       map[string]*EnrollmentToken
	enrollments  []*Enrollment
	certs        map[string]*Certificate // by serial
	commands     map[string]*Command
	seq          int64
	profiles     map[string]*Profile
	assignments  map[string]*Assignment // profileID|deviceID
	snapshots    []*InventorySnapshot
	audit        []*AuditEvent
	apiTokens    map[string]*APIToken
	users        map[string]*User
	sessions     map[string]*Session
	failCreateCm bool
	failEnroll   bool // CreateEnrollment fails
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		devices:     map[string]*Device{},
		tokens:      map[string]*EnrollmentToken{},
		certs:       map[string]*Certificate{},
		commands:    map[string]*Command{},
		profiles:    map[string]*Profile{},
		assignments: map[string]*Assignment{},
		apiTokens:   map[string]*APIToken{},
		users:       map[string]*User{},
		sessions:    map[string]*Session{},
	}
}

func nf(what string) error { return fmt.Errorf("%s: %w", what, ErrNotFound) }

func sameIdent(p Platform, a, b string) bool {
	if p == PlatformWindows {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (s *fakeStore) checkDeviceUnique(d *Device) error {
	for _, o := range s.devices {
		if o.ID == d.ID {
			continue
		}
		if o.Platform == d.Platform && sameIdent(d.Platform, o.Identifier, d.Identifier) {
			return fmt.Errorf("identifier: %w", ErrConflict)
		}
		if d.CertFingerprint != "" && o.CertFingerprint == d.CertFingerprint {
			return fmt.Errorf("fingerprint: %w", ErrConflict)
		}
	}
	return nil
}

func (s *fakeStore) CreateDevice(_ context.Context, d *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[d.ID]; ok {
		return ErrConflict
	}
	if err := s.checkDeviceUnique(d); err != nil {
		return err
	}
	c := clone(*d)
	s.devices[d.ID] = &c
	return nil
}

func (s *fakeStore) GetDevice(_ context.Context, id string) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return nil, nf("device")
	}
	c := clone(*d)
	return &c, nil
}

func (s *fakeStore) GetDeviceByIdentifier(_ context.Context, p Platform, ident string) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.Platform == p && sameIdent(p, d.Identifier, ident) {
			c := clone(*d)
			return &c, nil
		}
	}
	return nil, nf("device")
}

func (s *fakeStore) GetDeviceByCertFingerprint(_ context.Context, fp string) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.CertFingerprint == fp {
			c := clone(*d)
			return &c, nil
		}
	}
	return nil, nf("device")
}

func (s *fakeStore) UpdateDevice(_ context.Context, d *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[d.ID]; !ok {
		return nf("device")
	}
	if err := s.checkDeviceUnique(d); err != nil {
		return err
	}
	c := clone(*d)
	s.devices[d.ID] = &c
	return nil
}

func (s *fakeStore) TouchDevice(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return nf("device")
	}
	d.LastSeenAt = &at
	return nil
}

func (s *fakeStore) ListDevices(_ context.Context, f DeviceFilter) ([]Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Device
	for _, d := range s.devices {
		if f.Platform != "" && d.Platform != f.Platform || f.Status != "" && d.Status != f.Status {
			continue
		}
		if q := strings.ToLower(f.Search); q != "" &&
			!strings.Contains(strings.ToLower(d.DeviceName+"\x00"+d.SerialNumber+"\x00"+d.Identifier), q) {
			continue
		}
		out = append(out, clone(*d))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return page(out, f.Page), nil
}

func (s *fakeStore) DeleteDevice(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[id]; !ok {
		return nf("device")
	}
	delete(s.devices, id)
	for k, c := range s.commands {
		if c.DeviceID == id {
			delete(s.commands, k)
		}
	}
	for k, a := range s.assignments {
		if a.DeviceID == id {
			delete(s.assignments, k)
		}
	}
	s.enrollments = slices.DeleteFunc(s.enrollments, func(e *Enrollment) bool { return e.DeviceID == id })
	s.snapshots = slices.DeleteFunc(s.snapshots, func(e *InventorySnapshot) bool { return e.DeviceID == id })
	return nil
}

func (s *fakeStore) CreateEnrollmentToken(_ context.Context, t *EnrollmentToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := clone(*t)
	s.tokens[t.ID] = &c
	return nil
}

func (s *fakeStore) GetEnrollmentToken(_ context.Context, id string) (*EnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return nil, nf("token")
	}
	c := clone(*t)
	return &c, nil
}

func (s *fakeStore) GetEnrollmentTokenBySecretHash(_ context.Context, h string) (*EnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.SecretHash == h {
			c := clone(*t)
			return &c, nil
		}
	}
	return nil, nf("token")
}

func (s *fakeStore) ListEnrollmentTokens(_ context.Context, p Page) ([]EnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []EnrollmentToken
	for _, t := range s.tokens {
		out = append(out, clone(*t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return page(out, p), nil
}

func (s *fakeStore) RevokeEnrollmentToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return nf("token")
	}
	if t.RevokedAt == nil {
		t.RevokedAt = &at
	}
	return nil
}

func (s *fakeStore) ConsumeEnrollmentToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return nf("token")
	}
	if t.RevokedAt != nil || (t.ExpiresAt != nil && !at.Before(*t.ExpiresAt)) || (t.MaxUses > 0 && t.Uses >= t.MaxUses) {
		return ErrTokenInvalid
	}
	t.Uses++
	t.LastUsedAt = &at
	return nil
}

func (s *fakeStore) ReleaseEnrollmentToken(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok {
		return nf("token")
	}
	if t.Uses > 0 {
		t.Uses--
	}
	return nil
}

func (s *fakeStore) CreateEnrollment(_ context.Context, e *Enrollment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failEnroll {
		return errors.New("enrollment insert failed")
	}
	c := clone(*e)
	s.enrollments = append(s.enrollments, &c)
	return nil
}

func (s *fakeStore) ListEnrollments(_ context.Context, deviceID string) ([]Enrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Enrollment
	for i := len(s.enrollments) - 1; i >= 0; i-- {
		if s.enrollments[i].DeviceID == deviceID {
			out = append(out, clone(*s.enrollments[i]))
		}
	}
	return out, nil
}

func (s *fakeStore) EndActiveEnrollments(_ context.Context, deviceID string, at time.Time, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.enrollments {
		if e.DeviceID == deviceID && e.EndedAt == nil {
			e.EndedAt = &at
			e.EndReason = reason
		}
	}
	return nil
}

func (s *fakeStore) CreateCertificate(_ context.Context, c *Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.certs {
		if o.Serial == c.Serial || o.Fingerprint == c.Fingerprint {
			return ErrConflict
		}
	}
	cc := clone(*c)
	s.certs[c.Serial] = &cc
	return nil
}

func (s *fakeStore) GetCertificateBySerial(_ context.Context, serial string) (*Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok {
		return nil, nf("cert")
	}
	cc := clone(*c)
	return &cc, nil
}

func (s *fakeStore) GetCertificateByFingerprint(_ context.Context, fp string) (*Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.certs {
		if c.Fingerprint == fp {
			cc := clone(*c)
			return &cc, nil
		}
	}
	return nil, nf("cert")
}

func (s *fakeStore) BindCertificate(_ context.Context, fp, deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.certs {
		if c.Fingerprint == fp {
			c.DeviceID = deviceID
			return nil
		}
	}
	return nf("cert")
}

func (s *fakeStore) RevokeCertificate(_ context.Context, serial string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok {
		return nf("cert")
	}
	if c.RevokedAt == nil {
		c.RevokedAt = &at
	}
	return nil
}

func (s *fakeStore) ListCertificates(_ context.Context, deviceID string) ([]Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Certificate
	for _, c := range s.certs {
		if c.DeviceID == deviceID {
			out = append(out, clone(*c))
		}
	}
	return out, nil
}

func (s *fakeStore) CreateCommand(_ context.Context, c *Command) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failCreateCm {
		return errors.New("boom")
	}
	if _, ok := s.devices[c.DeviceID]; !ok {
		return nf("device")
	}
	s.seq++
	c.Seq = s.seq
	cc := clone(*c)
	s.commands[c.ID] = &cc
	return nil
}

func (s *fakeStore) GetCommand(_ context.Context, id string) (*Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.commands[id]
	if !ok {
		return nil, nf("command")
	}
	cc := clone(*c)
	return &cc, nil
}

func (s *fakeStore) UpdateCommand(_ context.Context, c *Command) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.commands[c.ID]
	if !ok {
		return nf("command")
	}
	cc := clone(*c)
	cc.Seq, cc.DeviceID, cc.CreatedAt = o.Seq, o.DeviceID, o.CreatedAt
	s.commands[c.ID] = &cc
	return nil
}

func (s *fakeStore) UpdateCommandIfStatus(_ context.Context, c *Command, from CommandStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.commands[c.ID]
	if !ok {
		return nf("command")
	}
	if o.Status != from {
		return fmt.Errorf("command is %s: %w", o.Status, ErrConflict)
	}
	cc := clone(*c)
	cc.Seq, cc.DeviceID, cc.CreatedAt = o.Seq, o.DeviceID, o.CreatedAt
	s.commands[c.ID] = &cc
	return nil
}

func (s *fakeStore) sortedCommands(deviceID string, statuses []CommandStatus) []Command {
	var out []Command
	for _, c := range s.commands {
		if deviceID != "" && c.DeviceID != deviceID {
			continue
		}
		if len(statuses) > 0 && !slices.Contains(statuses, c.Status) {
			continue
		}
		out = append(out, clone(*c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

func (s *fakeStore) ListCommands(_ context.Context, f CommandFilter) ([]Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := s.sortedCommands(f.DeviceID, f.Statuses)
	slices.Reverse(all)
	var out []Command
	for _, c := range all {
		if (f.Type == "" || c.Type == f.Type) && (f.ProfileID == "" || c.ProfileID == f.ProfileID) {
			out = append(out, c)
		}
	}
	return page(out, f.Page), nil
}

func (s *fakeStore) NextCommands(_ context.Context, deviceID string, statuses []CommandStatus, limit int) ([]Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 1
	}
	out := s.sortedCommands(deviceID, statuses)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *fakeStore) CreateProfile(_ context.Context, p *Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.profiles {
		if o.Platform == p.Platform && o.Name == p.Name {
			return ErrConflict
		}
	}
	c := clone(*p)
	s.profiles[p.ID] = &c
	return nil
}

func (s *fakeStore) GetProfile(_ context.Context, id string) (*Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.profiles[id]
	if !ok {
		return nil, nf("profile")
	}
	c := clone(*p)
	return &c, nil
}

func (s *fakeStore) UpdateProfile(_ context.Context, p *Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[p.ID]; !ok {
		return nf("profile")
	}
	c := clone(*p)
	s.profiles[p.ID] = &c
	return nil
}

func (s *fakeStore) DeleteProfile(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[id]; !ok {
		return nf("profile")
	}
	delete(s.profiles, id)
	for k, a := range s.assignments {
		if a.ProfileID == id {
			delete(s.assignments, k)
		}
	}
	return nil
}

func (s *fakeStore) ListProfiles(_ context.Context, f ProfileFilter) ([]Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Profile
	for _, p := range s.profiles {
		if f.Platform == "" || p.Platform == f.Platform {
			out = append(out, clone(*p))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return page(out, f.Page), nil
}

func akey(p, d string) string { return p + "|" + d }

func (s *fakeStore) CreateAssignment(_ context.Context, a *Assignment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.assignments[akey(a.ProfileID, a.DeviceID)]; ok {
		return ErrConflict
	}
	if _, ok := s.profiles[a.ProfileID]; !ok {
		return nf("profile")
	}
	if _, ok := s.devices[a.DeviceID]; !ok {
		return nf("device")
	}
	c := clone(*a)
	s.assignments[akey(a.ProfileID, a.DeviceID)] = &c
	return nil
}

func (s *fakeStore) GetAssignment(_ context.Context, p, d string) (*Assignment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.assignments[akey(p, d)]
	if !ok {
		return nil, nf("assignment")
	}
	c := clone(*a)
	return &c, nil
}

func (s *fakeStore) UpdateAssignment(_ context.Context, a *Assignment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.assignments[akey(a.ProfileID, a.DeviceID)]; !ok {
		return nf("assignment")
	}
	c := clone(*a)
	s.assignments[akey(a.ProfileID, a.DeviceID)] = &c
	return nil
}

func (s *fakeStore) DeleteAssignment(_ context.Context, p, d string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.assignments[akey(p, d)]; !ok {
		return nf("assignment")
	}
	delete(s.assignments, akey(p, d))
	return nil
}

func (s *fakeStore) ListAssignments(_ context.Context, f AssignmentFilter) ([]Assignment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Assignment
	for _, a := range s.assignments {
		if (f.ProfileID == "" || a.ProfileID == f.ProfileID) && (f.DeviceID == "" || a.DeviceID == f.DeviceID) {
			out = append(out, clone(*a))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *fakeStore) AddInventorySnapshot(_ context.Context, sn *InventorySnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := clone(*sn)
	s.snapshots = append(s.snapshots, &c)
	return nil
}

func (s *fakeStore) ListInventorySnapshots(_ context.Context, deviceID string, p Page) ([]InventorySnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []InventorySnapshot
	for i := len(s.snapshots) - 1; i >= 0; i-- {
		if s.snapshots[i].DeviceID == deviceID {
			out = append(out, clone(*s.snapshots[i]))
		}
	}
	return page(out, p), nil
}

func (s *fakeStore) AddAuditEvent(_ context.Context, e *AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := clone(*e)
	s.audit = append(s.audit, &c)
	return nil
}

func (s *fakeStore) ListAuditEvents(_ context.Context, f AuditFilter) ([]AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []AuditEvent
	for i := len(s.audit) - 1; i >= 0; i-- {
		e := s.audit[i]
		if (f.Action == "" || e.Action == f.Action) && (f.TargetID == "" || e.TargetID == f.TargetID) &&
			(f.TargetType == "" || e.TargetType == f.TargetType) && (f.Actor == "" || e.Actor == f.Actor) {
			out = append(out, clone(*e))
		}
	}
	return page(out, f.Page), nil
}

func (s *fakeStore) CreateAPIToken(_ context.Context, t *APIToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.apiTokens {
		if o.Name == t.Name || o.TokenHash == t.TokenHash {
			return ErrConflict
		}
	}
	c := clone(*t)
	s.apiTokens[t.ID] = &c
	return nil
}

func (s *fakeStore) GetAPITokenByHash(_ context.Context, h string) (*APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.apiTokens {
		if t.TokenHash == h {
			c := clone(*t)
			return &c, nil
		}
	}
	return nil, nf("api token")
}

func (s *fakeStore) ListAPITokens(_ context.Context, p Page) ([]APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []APIToken
	for _, t := range s.apiTokens {
		out = append(out, clone(*t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return page(out, p), nil
}

func (s *fakeStore) RevokeAPIToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.apiTokens[id]
	if !ok {
		return nf("api token")
	}
	if t.RevokedAt == nil {
		t.RevokedAt = &at
	}
	return nil
}

func (s *fakeStore) TouchAPIToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.apiTokens[id]
	if !ok {
		return nf("api token")
	}
	t.LastUsedAt = &at
	return nil
}

func (s *fakeStore) Ping(context.Context) error { return nil }
func (s *fakeStore) Close() error               { return nil }

// auditActions returns all recorded actions in order.
func (s *fakeStore) auditActions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.audit {
		out = append(out, e.Action)
	}
	return out
}

// ---------------------------------------------------------------------------
// fakePlatform: deterministic PlatformCommands.

type fakePlatform struct {
	platform  Platform
	supported []CommandType
	// parse returns the snapshot for an acknowledged command.
	parse func(c *Command) (*InventorySnapshot, error)
}

func (f *fakePlatform) Platform() Platform               { return f.platform }
func (f *fakePlatform) SupportedCommands() []CommandType { return f.supported }

func (f *fakePlatform) BuildCommand(cmd *Command, req CommandRequest, profile *Profile) error {
	if (req.ProfileID != "") != (profile != nil) {
		return fmt.Errorf("profile/profile id mismatch: %w", ErrInvalid)
	}
	if req.Type == CommandInstallProfile && profile == nil {
		return fmt.Errorf("missing profile: %w", ErrInvalid)
	}
	if f.platform == PlatformMacOS {
		ident := ""
		if profile != nil {
			ident = profile.Identifier
		}
		if (req.Type == CommandRemoveProfile || req.Type == CommandUnenroll) && ident == "" {
			ident = req.ProfileIdentifier
		}
		cmd.ApplePayload = []byte(fmt.Sprintf("uuid=%s type=%s pin=%s ident=%s", cmd.ID, req.Type, req.PIN, ident))
		return nil
	}
	switch req.Type {
	case CommandInstallProfile:
		for _, it := range profile.WindowsItems {
			cmd.WindowsOps = append(cmd.WindowsOps, WindowsOp{Verb: it.Verb, LocURI: it.LocURI, Format: it.Format, Data: it.Data})
		}
	case CommandRemoveProfile:
		for i := len(profile.WindowsItems) - 1; i >= 0; i-- {
			cmd.WindowsOps = append(cmd.WindowsOps, WindowsOp{Verb: VerbDelete, LocURI: profile.WindowsItems[i].LocURI})
		}
	case CommandWindowsRaw:
		cmd.WindowsOps = append(cmd.WindowsOps, req.WindowsOps...)
	default:
		cmd.WindowsOps = []WindowsOp{{Verb: VerbGet, LocURI: "./DevInfo/Man"}}
	}
	return nil
}

func (f *fakePlatform) ParseResult(c *Command) (*InventorySnapshot, error) {
	if f.parse != nil {
		return f.parse(c)
	}
	return nil, nil
}

func (f *fakePlatform) ValidateProfile(p *Profile) error {
	if f.platform == PlatformMacOS {
		s := string(p.MobileConfig)
		const k = "id="
		i := strings.Index(s, k)
		if i < 0 {
			return fmt.Errorf("no PayloadIdentifier: %w", ErrInvalid)
		}
		p.Identifier = s[i+len(k):]
	}
	return nil
}

func newMacPlatform() *fakePlatform {
	return &fakePlatform{platform: PlatformMacOS, supported: []CommandType{
		CommandDeviceInformation, CommandSecurityInfo, CommandInstalledApplicationList, CommandProfileList,
		CommandInstallProfile, CommandRemoveProfile, CommandDeviceLock, CommandEraseDevice, CommandRestartDevice,
	}}
}

func newWinPlatform() *fakePlatform {
	return &fakePlatform{platform: PlatformWindows, supported: []CommandType{
		CommandDeviceInformation, CommandInstallProfile, CommandRemoveProfile, CommandDeviceLock,
		CommandEraseDevice, CommandRestartDevice, CommandWindowsRaw,
	}}
}

// fakeNotifier records notified device IDs and optionally fails.
type fakeNotifier struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (n *fakeNotifier) Notify(ctx context.Context, d *Device) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("notify without deadline")
	}
	n.calls = append(n.calls, d.ID)
	return n.err
}

func (n *fakeNotifier) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.calls)
}

// seqIDs is a deterministic IDGenerator.
type seqIDs struct {
	mu sync.Mutex
	n  int
}

func (g *seqIDs) NewID() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return fmt.Sprintf("id-%04d", g.n)
}
