package agentapi

import (
	"context"
	"log/slog"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// ServiceConfig configures NewService.
type ServiceConfig struct {
	Store    core.FullStore      // required
	CA       pki.CA              // required (issues agent certificates)
	Commands core.CommandService // required for AgentDeployer
	Audit    core.AuditService   // required
	// ServerURL is the external base URL (MSI command line / agent config
	// profile; agents append core.PathAgentPrefix).
	ServerURL    string
	Organization string // agent config profile PayloadOrganization
	Clock        core.Clock
	IDs          core.IDGenerator
	Log          *slog.Logger
}

// Service implements the agent-side services.
type Service struct {
	cfg ServiceConfig
}

var (
	_ core.AgentService        = (*Service)(nil)
	_ core.NotificationService = (*Service)(nil)
	_ core.AgentDeployer       = (*Service)(nil)
	_ core.EnrollmentHook      = (*Service)(nil)
)

// NewService validates cfg (ErrInvalid when a required field is missing).
func NewService(cfg ServiceConfig) (*Service, error) { return nil, core.ErrNotImplemented }

// --- core.AgentService ---

// CreateToken implements core.AgentService.
func (s *Service) CreateToken(ctx context.Context, req core.CreateAgentTokenRequest) (*core.AgentEnrollmentToken, string, error) {
	return nil, "", core.ErrNotImplemented
}

// ListTokens implements core.AgentService.
func (s *Service) ListTokens(ctx context.Context, p core.Page) ([]core.AgentEnrollmentToken, error) {
	return nil, core.ErrNotImplemented
}

// RevokeToken implements core.AgentService.
func (s *Service) RevokeToken(ctx context.Context, id string) error { return core.ErrNotImplemented }

// Enroll implements core.AgentService.
func (s *Service) Enroll(ctx context.Context, req core.AgentEnrollRequest) (*core.AgentEnrollResult, error) {
	return nil, core.ErrNotImplemented
}

// Renew implements core.AgentService.
func (s *Service) Renew(ctx context.Context, agentID string, req core.AgentRenewRequest) (*core.AgentEnrollResult, error) {
	return nil, core.ErrNotImplemented
}

// Identify implements core.AgentService.
func (s *Service) Identify(ctx context.Context, fingerprint string) (*core.Agent, error) {
	return nil, core.ErrNotImplemented
}

// Heartbeat implements core.AgentService.
func (s *Service) Heartbeat(ctx context.Context, agentID string, hb core.AgentHeartbeat) (*core.AgentHeartbeatResult, error) {
	return nil, core.ErrNotImplemented
}

// Inventory implements core.AgentService.
func (s *Service) Inventory(ctx context.Context, agentID string, inv core.AgentInventory) (*core.AgentInventoryResult, error) {
	return nil, core.ErrNotImplemented
}

// Get implements core.AgentService.
func (s *Service) Get(ctx context.Context, id string) (*core.Agent, error) {
	return nil, core.ErrNotImplemented
}

// List implements core.AgentService.
func (s *Service) List(ctx context.Context, f core.AgentFilter) ([]core.Agent, error) {
	return nil, core.ErrNotImplemented
}

// Revoke implements core.AgentService.
func (s *Service) Revoke(ctx context.Context, id string) error { return core.ErrNotImplemented }

// Delete implements core.AgentService.
func (s *Service) Delete(ctx context.Context, id string) error { return core.ErrNotImplemented }

// Policy implements core.AgentService.
func (s *Service) Policy(ctx context.Context) (*core.AgentPolicy, error) {
	return nil, core.ErrNotImplemented
}

// SetPolicy implements core.AgentService.
func (s *Service) SetPolicy(ctx context.Context, p core.AgentPolicy) (*core.AgentPolicy, error) {
	return nil, core.ErrNotImplemented
}

// --- core.NotificationService ---

// Settings implements core.NotificationService.
func (s *Service) Settings(ctx context.Context) (*core.NotificationSettings, error) {
	return nil, core.ErrNotImplemented
}

// SetSettings implements core.NotificationService.
func (s *Service) SetSettings(ctx context.Context, in core.NotificationSettings) (*core.NotificationSettings, error) {
	return nil, core.ErrNotImplemented
}

// CreateNotification implements core.NotificationService.
func (s *Service) CreateNotification(ctx context.Context, req core.CreateNotificationRequest) (*core.AgentNotification, error) {
	return nil, core.ErrNotImplemented
}

// ListNotifications implements core.NotificationService.
func (s *Service) ListNotifications(ctx context.Context, f core.NotificationFilter) ([]core.AgentNotification, error) {
	return nil, core.ErrNotImplemented
}

// Pending implements core.NotificationService.
func (s *Service) Pending(ctx context.Context, agentID string) ([]core.AgentNotification, error) {
	return nil, core.ErrNotImplemented
}

// Ack implements core.NotificationService.
func (s *Service) Ack(ctx context.Context, agentID, notificationID string) error {
	return core.ErrNotImplemented
}

// RecordAction implements core.NotificationService.
func (s *Service) RecordAction(ctx context.Context, agentID, notificationID string, in core.NotificationActionInput) (*core.NotificationAction, bool, error) {
	return nil, false, core.ErrNotImplemented
}

// ListActions implements core.NotificationService.
func (s *Service) ListActions(ctx context.Context, f core.NotificationActionFilter) ([]core.NotificationAction, error) {
	return nil, core.ErrNotImplemented
}

// --- core.AgentDeployer / core.EnrollmentHook ---

// DeploymentSettings implements core.AgentDeployer.
func (s *Service) DeploymentSettings(ctx context.Context) (*core.AgentDeploymentSettings, error) {
	return nil, core.ErrNotImplemented
}

// SetDeploymentSettings implements core.AgentDeployer.
func (s *Service) SetDeploymentSettings(ctx context.Context, in core.AgentDeploymentSettings) (*core.AgentDeploymentSettings, error) {
	return nil, core.ErrNotImplemented
}

// Deploy implements core.AgentDeployer.
func (s *Service) Deploy(ctx context.Context, deviceID string) ([]core.Command, error) {
	return nil, core.ErrNotImplemented
}

// DeviceEnrolled implements core.EnrollmentHook: Deploy when
// AgentDeploymentSettings.AutoInstall and a package for the platform exist.
func (s *Service) DeviceEnrolled(ctx context.Context, d *core.Device) error {
	return core.ErrNotImplemented
}
