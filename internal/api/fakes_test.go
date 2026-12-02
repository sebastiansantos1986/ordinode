package api

import (
	"context"
	"crypto/x509"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Hand-written fakes: every method delegates to an optional func field and
// returns core.ErrNotImplemented when it is nil.

type fakeDevices struct {
	link          func(ctx context.Context, agentID, deviceID string) (*core.Agent, error)
	get           func(ctx context.Context, id string) (*core.Device, error)
	list          func(ctx context.Context, f core.DeviceFilter) ([]core.Device, error)
	del           func(ctx context.Context, id string) error
	unenroll      func(ctx context.Context, id, reason string) error
	inventory     func(ctx context.Context, id string, p core.Page) ([]core.InventorySnapshot, error)
	enrollments   func(ctx context.Context, id string) ([]core.Enrollment, error)
	allowReenroll func(ctx context.Context, id string) (*core.Device, error)
}

var _ core.ReenrollApprover = (*fakeDevices)(nil)

func (f *fakeDevices) AllowReenroll(ctx context.Context, id string) (*core.Device, error) {
	if f.allowReenroll == nil {
		return nil, core.ErrNotImplemented
	}
	return f.allowReenroll(ctx, id)
}

func (f *fakeDevices) LinkAgent(ctx context.Context, agentID, deviceID string) (*core.Agent, error) {
	if f.link == nil {
		return nil, core.ErrNotImplemented
	}
	return f.link(ctx, agentID, deviceID)
}

func (f *fakeDevices) Get(ctx context.Context, id string) (*core.Device, error) {
	if f.get == nil {
		return nil, core.ErrNotImplemented
	}
	return f.get(ctx, id)
}

func (f *fakeDevices) List(ctx context.Context, fl core.DeviceFilter) ([]core.Device, error) {
	if f.list == nil {
		return nil, core.ErrNotImplemented
	}
	return f.list(ctx, fl)
}

func (f *fakeDevices) Delete(ctx context.Context, id string) error {
	if f.del == nil {
		return core.ErrNotImplemented
	}
	return f.del(ctx, id)
}

func (f *fakeDevices) Identify(context.Context, core.Platform, string, string) (*core.Device, error) {
	return nil, core.ErrNotImplemented
}

func (f *fakeDevices) Unenroll(ctx context.Context, id, reason string) error {
	if f.unenroll == nil {
		return core.ErrNotImplemented
	}
	return f.unenroll(ctx, id, reason)
}

func (f *fakeDevices) Inventory(ctx context.Context, id string, p core.Page) ([]core.InventorySnapshot, error) {
	if f.inventory == nil {
		return nil, core.ErrNotImplemented
	}
	return f.inventory(ctx, id, p)
}

func (f *fakeDevices) Enrollments(ctx context.Context, id string) ([]core.Enrollment, error) {
	if f.enrollments == nil {
		return nil, core.ErrNotImplemented
	}
	return f.enrollments(ctx, id)
}

type fakeEnrollments struct {
	create func(ctx context.Context, req core.CreateEnrollmentTokenRequest) (*core.EnrollmentToken, string, error)
	get    func(ctx context.Context, id string) (*core.EnrollmentToken, error)
	list   func(ctx context.Context, p core.Page) ([]core.EnrollmentToken, error)
	revoke func(ctx context.Context, id string) error
}

func (f *fakeEnrollments) CreateToken(ctx context.Context, req core.CreateEnrollmentTokenRequest) (*core.EnrollmentToken, string, error) {
	if f.create == nil {
		return nil, "", core.ErrNotImplemented
	}
	return f.create(ctx, req)
}

func (f *fakeEnrollments) GetToken(ctx context.Context, id string) (*core.EnrollmentToken, error) {
	if f.get == nil {
		return nil, core.ErrNotImplemented
	}
	return f.get(ctx, id)
}

func (f *fakeEnrollments) ListTokens(ctx context.Context, p core.Page) ([]core.EnrollmentToken, error) {
	if f.list == nil {
		return nil, core.ErrNotImplemented
	}
	return f.list(ctx, p)
}

func (f *fakeEnrollments) RevokeToken(ctx context.Context, id string) error {
	if f.revoke == nil {
		return core.ErrNotImplemented
	}
	return f.revoke(ctx, id)
}

func (f *fakeEnrollments) CheckToken(context.Context, string, core.Platform) (*core.EnrollmentToken, error) {
	return nil, core.ErrNotImplemented
}

func (f *fakeEnrollments) AppleAuthenticate(context.Context, core.AppleAuthenticate, *x509.Certificate) (*core.Device, error) {
	return nil, core.ErrNotImplemented
}

func (f *fakeEnrollments) AppleTokenUpdate(context.Context, string, core.AppleTokenUpdate) error {
	return core.ErrNotImplemented
}

func (f *fakeEnrollments) AppleCheckOut(context.Context, string) error {
	return core.ErrNotImplemented
}

func (f *fakeEnrollments) WindowsEnroll(context.Context, core.WindowsEnrollment) (*core.Device, error) {
	return nil, core.ErrNotImplemented
}

type fakeCommands struct {
	enqueue func(ctx context.Context, deviceID string, req core.CommandRequest) (*core.Command, error)
	get     func(ctx context.Context, id string) (*core.Command, error)
	list    func(ctx context.Context, f core.CommandFilter) ([]core.Command, error)
	cancel  func(ctx context.Context, id string) error
}

func (f *fakeCommands) Enqueue(ctx context.Context, deviceID string, req core.CommandRequest) (*core.Command, error) {
	if f.enqueue == nil {
		return nil, core.ErrNotImplemented
	}
	return f.enqueue(ctx, deviceID, req)
}

func (f *fakeCommands) Get(ctx context.Context, id string) (*core.Command, error) {
	if f.get == nil {
		return nil, core.ErrNotImplemented
	}
	return f.get(ctx, id)
}

func (f *fakeCommands) List(ctx context.Context, fl core.CommandFilter) ([]core.Command, error) {
	if f.list == nil {
		return nil, core.ErrNotImplemented
	}
	return f.list(ctx, fl)
}

func (f *fakeCommands) Cancel(ctx context.Context, id string) error {
	if f.cancel == nil {
		return core.ErrNotImplemented
	}
	return f.cancel(ctx, id)
}

func (f *fakeCommands) NextForDevice(context.Context, string, bool) (*core.Command, error) {
	return nil, core.ErrNotImplemented
}

func (f *fakeCommands) PendingForDevice(context.Context, string, int) ([]core.Command, error) {
	return nil, core.ErrNotImplemented
}

func (f *fakeCommands) ReportResult(context.Context, core.CommandResult) error {
	return core.ErrNotImplemented
}

type fakeProfiles struct {
	create          func(ctx context.Context, in core.ProfileInput) (*core.Profile, error)
	get             func(ctx context.Context, id string) (*core.Profile, error)
	list            func(ctx context.Context, f core.ProfileFilter) ([]core.Profile, error)
	update          func(ctx context.Context, id string, in core.ProfileInput) (*core.Profile, error)
	del             func(ctx context.Context, id string) error
	assign          func(ctx context.Context, profileID, deviceID string) (*core.Assignment, error)
	unassign        func(ctx context.Context, profileID, deviceID string) error
	listAssignments func(ctx context.Context, f core.AssignmentFilter) ([]core.Assignment, error)
}

func (f *fakeProfiles) Create(ctx context.Context, in core.ProfileInput) (*core.Profile, error) {
	if f.create == nil {
		return nil, core.ErrNotImplemented
	}
	return f.create(ctx, in)
}

func (f *fakeProfiles) Get(ctx context.Context, id string) (*core.Profile, error) {
	if f.get == nil {
		return nil, core.ErrNotImplemented
	}
	return f.get(ctx, id)
}

func (f *fakeProfiles) List(ctx context.Context, fl core.ProfileFilter) ([]core.Profile, error) {
	if f.list == nil {
		return nil, core.ErrNotImplemented
	}
	return f.list(ctx, fl)
}

func (f *fakeProfiles) Update(ctx context.Context, id string, in core.ProfileInput) (*core.Profile, error) {
	if f.update == nil {
		return nil, core.ErrNotImplemented
	}
	return f.update(ctx, id, in)
}

func (f *fakeProfiles) Delete(ctx context.Context, id string) error {
	if f.del == nil {
		return core.ErrNotImplemented
	}
	return f.del(ctx, id)
}

func (f *fakeProfiles) Assign(ctx context.Context, profileID, deviceID string) (*core.Assignment, error) {
	if f.assign == nil {
		return nil, core.ErrNotImplemented
	}
	return f.assign(ctx, profileID, deviceID)
}

func (f *fakeProfiles) Unassign(ctx context.Context, profileID, deviceID string) error {
	if f.unassign == nil {
		return core.ErrNotImplemented
	}
	return f.unassign(ctx, profileID, deviceID)
}

func (f *fakeProfiles) ListAssignments(ctx context.Context, fl core.AssignmentFilter) ([]core.Assignment, error) {
	if f.listAssignments == nil {
		return nil, core.ErrNotImplemented
	}
	return f.listAssignments(ctx, fl)
}

type fakeAudit struct {
	list func(ctx context.Context, f core.AuditFilter) ([]core.AuditEvent, error)

	mu       sync.Mutex
	recorded []core.AuditEvent
}

func (f *fakeAudit) Record(ctx context.Context, e core.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e.Actor == "" {
		e.Actor = core.ActorFromContext(ctx)
	}
	f.recorded = append(f.recorded, e)
	return nil
}

func (f *fakeAudit) actions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.recorded))
	for _, e := range f.recorded {
		out = append(out, e.Action)
	}
	return out
}

func (f *fakeAudit) List(ctx context.Context, fl core.AuditFilter) ([]core.AuditEvent, error) {
	if f.list == nil {
		return nil, core.ErrNotImplemented
	}
	return f.list(ctx, fl)
}

// fakeAPITokens knows a fixed set of secrets.
type fakeAPITokens struct {
	mu      sync.Mutex
	secrets map[string]*core.APIToken
	authErr error // returned by Authenticate for unknown secrets when set

	create func(ctx context.Context, name string, exp *time.Time) (*core.APIToken, string, error)
	list   func(ctx context.Context, p core.Page) ([]core.APIToken, error)
	revoke func(ctx context.Context, id string) error
}

func (f *fakeAPITokens) Create(ctx context.Context, name string, exp *time.Time) (*core.APIToken, string, error) {
	if f.create == nil {
		return nil, "", core.ErrNotImplemented
	}
	return f.create(ctx, name, exp)
}

func (f *fakeAPITokens) CreateReadOnly(ctx context.Context, name string, exp *time.Time) (*core.APIToken, string, error) {
	t, secret, err := f.Create(ctx, name, exp)
	if t != nil {
		t.ReadOnly = true
	}
	return t, secret, err
}

func (f *fakeAPITokens) List(ctx context.Context, p core.Page) ([]core.APIToken, error) {
	if f.list == nil {
		return nil, core.ErrNotImplemented
	}
	return f.list(ctx, p)
}

func (f *fakeAPITokens) Revoke(ctx context.Context, id string) error {
	if f.revoke == nil {
		return core.ErrNotImplemented
	}
	return f.revoke(ctx, id)
}

func (f *fakeAPITokens) Authenticate(_ context.Context, secret string) (*core.APIToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t, ok := f.secrets[secret]; ok {
		return t, nil
	}
	if f.authErr != nil {
		return nil, f.authErr
	}
	return nil, core.ErrUnauthorized
}

func (f *fakeEnrollments) RenewCertificate(ctx context.Context, platform core.Platform, oldFingerprint string, newCert *x509.Certificate) (*core.Device, error) {
	return nil, core.ErrNotImplemented
}
