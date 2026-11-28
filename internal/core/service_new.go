package core

// OWNER: implementer #10. This file contains architect STUBS so the tree
// compiles. Replace the stub types with real implementations (split into
// service_device.go, service_enrollment.go, service_command.go,
// service_profile.go, service_audit.go, service_apitoken.go as you like).
// The NewServices signature is a contract and must not change.

import (
	"context"
	"crypto/x509"
	"errors"
	"time"
)

// NewServices constructs the service layer. Returns an error wrapping
// ErrInvalid if deps.Store is nil.
func NewServices(deps Deps) (*Services, error) {
	if deps.Store == nil {
		return nil, errors.Join(ErrInvalid, errors.New("core.NewServices: Store is required"))
	}
	return &Services{
		Devices:     stubDevices{},
		Enrollments: stubEnrollments{},
		Commands:    stubCommands{},
		Profiles:    stubProfiles{},
		Audit:       stubAudit{},
		APITokens:   stubAPITokens{},
	}, nil
}

type stubDevices struct{}

func (stubDevices) Get(context.Context, string) (*Device, error) { return nil, ErrNotImplemented }
func (stubDevices) List(context.Context, DeviceFilter) ([]Device, error) {
	return nil, ErrNotImplemented
}
func (stubDevices) Delete(context.Context, string) error           { return ErrNotImplemented }
func (stubDevices) Unenroll(context.Context, string, string) error { return ErrNotImplemented }
func (stubDevices) Enrollments(context.Context, string) ([]Enrollment, error) {
	return nil, ErrNotImplemented
}
func (stubDevices) Identify(context.Context, Platform, string, string) (*Device, error) {
	return nil, ErrNotImplemented
}
func (stubDevices) Inventory(context.Context, string, Page) ([]InventorySnapshot, error) {
	return nil, ErrNotImplemented
}

type stubEnrollments struct{}

func (stubEnrollments) CreateToken(context.Context, CreateEnrollmentTokenRequest) (*EnrollmentToken, string, error) {
	return nil, "", ErrNotImplemented
}
func (stubEnrollments) GetToken(context.Context, string) (*EnrollmentToken, error) {
	return nil, ErrNotImplemented
}
func (stubEnrollments) ListTokens(context.Context, Page) ([]EnrollmentToken, error) {
	return nil, ErrNotImplemented
}
func (stubEnrollments) RevokeToken(context.Context, string) error { return ErrNotImplemented }
func (stubEnrollments) CheckToken(context.Context, string, Platform) (*EnrollmentToken, error) {
	return nil, ErrNotImplemented
}
func (stubEnrollments) AppleAuthenticate(context.Context, AppleAuthenticate, *x509.Certificate) (*Device, error) {
	return nil, ErrNotImplemented
}
func (stubEnrollments) AppleTokenUpdate(context.Context, string, AppleTokenUpdate) error {
	return ErrNotImplemented
}
func (stubEnrollments) AppleCheckOut(context.Context, string) error { return ErrNotImplemented }
func (stubEnrollments) WindowsEnroll(context.Context, WindowsEnrollment) (*Device, error) {
	return nil, ErrNotImplemented
}

type stubCommands struct{}

func (stubCommands) Enqueue(context.Context, string, CommandRequest) (*Command, error) {
	return nil, ErrNotImplemented
}
func (stubCommands) Get(context.Context, string) (*Command, error) { return nil, ErrNotImplemented }
func (stubCommands) List(context.Context, CommandFilter) ([]Command, error) {
	return nil, ErrNotImplemented
}
func (stubCommands) Cancel(context.Context, string) error              { return ErrNotImplemented }
func (stubCommands) ReportResult(context.Context, CommandResult) error { return ErrNotImplemented }
func (stubCommands) NextForDevice(context.Context, string, bool) (*Command, error) {
	return nil, ErrNotImplemented
}
func (stubCommands) PendingForDevice(context.Context, string, int) ([]Command, error) {
	return nil, ErrNotImplemented
}

type stubProfiles struct{}

func (stubProfiles) Create(context.Context, ProfileInput) (*Profile, error) {
	return nil, ErrNotImplemented
}
func (stubProfiles) Get(context.Context, string) (*Profile, error) { return nil, ErrNotImplemented }
func (stubProfiles) List(context.Context, ProfileFilter) ([]Profile, error) {
	return nil, ErrNotImplemented
}
func (stubProfiles) Delete(context.Context, string) error           { return ErrNotImplemented }
func (stubProfiles) Unassign(context.Context, string, string) error { return ErrNotImplemented }
func (stubProfiles) Update(context.Context, string, ProfileInput) (*Profile, error) {
	return nil, ErrNotImplemented
}
func (stubProfiles) Assign(context.Context, string, string) (*Assignment, error) {
	return nil, ErrNotImplemented
}
func (stubProfiles) ListAssignments(context.Context, AssignmentFilter) ([]Assignment, error) {
	return nil, ErrNotImplemented
}

type stubAudit struct{}

func (stubAudit) Record(context.Context, AuditEvent) error { return ErrNotImplemented }
func (stubAudit) List(context.Context, AuditFilter) ([]AuditEvent, error) {
	return nil, ErrNotImplemented
}

type stubAPITokens struct{}

func (stubAPITokens) Create(context.Context, string, *time.Time) (*APIToken, string, error) {
	return nil, "", ErrNotImplemented
}
func (stubAPITokens) List(context.Context, Page) ([]APIToken, error) { return nil, ErrNotImplemented }
func (stubAPITokens) Revoke(context.Context, string) error           { return ErrNotImplemented }
func (stubAPITokens) Authenticate(context.Context, string) (*APIToken, error) {
	return nil, ErrNotImplemented
}
