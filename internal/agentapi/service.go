package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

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
	// Secrets seals remote lock unlock codes in the database (nil: stored
	// in clear text; the console says so). RequireSealedCodes refuses new
	// locks without Secrets (MDM_SECRETS_REQUIRED).
	Secrets            *core.SecretSealer
	RequireSealedCodes bool
	// TombstoneRetention: how long the code of a forgotten lock is kept
	// (0 -> DefaultTombstoneRetention). MDM_REMOTE_LOCK_KEEP_CODE_DAYS.
	TombstoneRetention time.Duration
	Clock              core.Clock
	IDs                core.IDGenerator
	Log                *slog.Logger
}

// Service implements the agent-side services.
//
// All read-modify-write sequences that span several store calls (enroll
// linking, settings documents, install tickets, pending links) run under
// mu. Ordinode runs a single replica (docs/merge-patchops.md, risk 6).
type Service struct {
	cfg ServiceConfig
	mu  sync.Mutex
	// certUsed caches agent ID -> certificate fingerprint already marked
	// used (renewal.go).
	usedMu   sync.Mutex
	certUsed map[string]string
}

var (
	_ core.AgentService        = (*Service)(nil)
	_ core.NotificationService = (*Service)(nil)
	_ core.AgentDeployer       = (*Service)(nil)
	_ core.EnrollmentHook      = (*Service)(nil)
	_ LinkApprover             = (*Service)(nil)
)

// NewService validates cfg (ErrInvalid when a required field is missing).
func NewService(cfg ServiceConfig) (*Service, error) {
	switch {
	case cfg.Store == nil:
		return nil, fmt.Errorf("agentapi: Store is required: %w", core.ErrInvalid)
	case cfg.CA == nil:
		return nil, fmt.Errorf("agentapi: CA is required: %w", core.ErrInvalid)
	case cfg.Commands == nil:
		return nil, fmt.Errorf("agentapi: Commands is required: %w", core.ErrInvalid)
	case cfg.Audit == nil:
		return nil, fmt.Errorf("agentapi: Audit is required: %w", core.ErrInvalid)
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.IDs == nil {
		cfg.IDs = core.RandomIDs{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

func invalidf(format string, a ...any) error {
	return fmt.Errorf("agentapi: "+format+": %w", append(a, core.ErrInvalid)...)
}

// audit records an event; failures are logged, never returned (the state
// change already happened). Details never contain secrets.
func (s *Service) audit(ctx context.Context, action, targetType, targetID string, details map[string]string) {
	if err := s.cfg.Audit.Record(ctx, core.AuditEvent{Action: action, TargetType: targetType, TargetID: targetID, Details: details}); err != nil {
		s.cfg.Log.Warn("agentapi: audit failed", "action", action, "err", err)
	}
}

// getSetting decodes a JSON setting into v; found=false when unset.
func (s *Service) getSetting(ctx context.Context, key string, v any) (bool, error) {
	b, err := s.cfg.Store.GetSetting(ctx, key)
	if errors.Is(err, core.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("agentapi: setting %s: %v", key, err)
	}
	return true, nil
}

func (s *Service) putSetting(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.cfg.Store.PutSetting(ctx, key, b, s.now())
}

// activeAgents returns the active agents of a device.
func (s *Service) activeAgents(ctx context.Context, deviceID string) ([]core.Agent, error) {
	return s.cfg.Store.ListAgents(ctx, core.AgentFilter{DeviceID: deviceID, Status: core.AgentStatusActive,
		Page: core.Page{Limit: core.MaxPageLimit}})
}

// revokeAgentLocked marks a an agent revoked and revokes its certificate.
func (s *Service) revokeAgent(ctx context.Context, a *core.Agent) error {
	if a.Status == core.AgentStatusRevoked {
		return nil
	}
	now := s.now()
	a.Status = core.AgentStatusRevoked
	a.RevokedAt = &now
	a.UpdatedAt = now
	if err := s.cfg.Store.UpdateAgent(ctx, a); err != nil {
		return err
	}
	if a.CertSerial != "" {
		if err := s.cfg.Store.RevokeCertificate(ctx, a.CertSerial, now); err != nil && !errors.Is(err, core.ErrNotFound) {
			s.cfg.Log.Warn("agentapi: revoke agent certificate", "agent", a.ID, "err", err)
		}
	}
	return nil
}

func errConflict(format string, a ...any) error {
	return fmt.Errorf("agentapi: "+format+": %w", append(a, core.ErrConflict)...)
}
