package agentapi

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// MaxAgentTokenDescription bounds AgentEnrollmentToken.Description.
const MaxAgentTokenDescription = 200

// CreateToken implements core.AgentService.
//
// A token bound to a device (DeviceID) is always single-use, inherits the
// device's platform and is the only kind of token that links an agent to an
// existing MDM device without admin approval (see links.go).
func (s *Service) CreateToken(ctx context.Context, req core.CreateAgentTokenRequest) (*core.AgentEnrollmentToken, string, error) {
	now := s.now()
	desc := cleanString(req.Description, MaxAgentTokenDescription)
	if req.Platform != "" && !req.Platform.Valid() {
		return nil, "", invalidf("unknown platform %q", req.Platform)
	}
	if req.MaxUses < 0 {
		return nil, "", invalidf("max_uses must be >= 0")
	}
	exp := now.Add(core.DefaultAgentTokenTTL)
	if req.ExpiresAt != nil {
		exp = req.ExpiresAt.UTC()
		if !exp.After(now) {
			return nil, "", invalidf("expires_at must be in the future")
		}
		if exp.After(now.Add(core.MaxAgentTokenTTL)) {
			return nil, "", invalidf("expires_at is more than %d days away", int(core.MaxAgentTokenTTL.Hours()/24))
		}
	}
	tok := &core.AgentEnrollmentToken{
		ID:          s.cfg.IDs.NewID(),
		Description: desc,
		Platform:    req.Platform,
		MaxUses:     req.MaxUses,
		TrustSerial: req.TrustSerial && req.DeviceID == "",
		ExpiresAt:   exp,
		CreatedAt:   now,
	}
	if req.DeviceID != "" {
		d, err := s.cfg.Store.GetDevice(ctx, req.DeviceID)
		if err != nil {
			return nil, "", err
		}
		if tok.Platform != "" && tok.Platform != d.Platform {
			return nil, "", invalidf("device %s is %s, token platform is %s", d.ID, d.Platform, tok.Platform)
		}
		tok.DeviceID = d.ID
		tok.Platform = d.Platform
		tok.MaxUses = 1
	}
	secret := core.RandomSecret()
	tok.SecretHash = core.HashSecret(secret)
	if err := s.cfg.Store.CreateAgentToken(ctx, tok); err != nil {
		return nil, "", err
	}
	details := map[string]string{"expires_at": exp.Format("2006-01-02T15:04:05Z"), "max_uses": strconv.Itoa(tok.MaxUses)}
	if tok.Platform != "" {
		details["platform"] = string(tok.Platform)
	}
	if tok.DeviceID != "" {
		details["device_id"] = tok.DeviceID
	}
	s.audit(ctx, "agent_token.created", "agent_token", tok.ID, details)
	return tok, secret, nil
}

// ListTokens implements core.AgentService.
func (s *Service) ListTokens(ctx context.Context, p core.Page) ([]core.AgentEnrollmentToken, error) {
	return s.cfg.Store.ListAgentTokens(ctx, p.Normalize())
}

// RevokeToken implements core.AgentService.
func (s *Service) RevokeToken(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return invalidf("token id is required")
	}
	if _, err := s.cfg.Store.GetAgentToken(ctx, id); err != nil {
		return err
	}
	if err := s.cfg.Store.RevokeAgentToken(ctx, id, s.now()); err != nil {
		return err
	}
	s.audit(ctx, "agent_token.revoked", "agent_token", id, nil)
	return nil
}

// lookupToken resolves an enrollment secret to its token (ErrTokenInvalid
// when unknown).
func (s *Service) lookupToken(ctx context.Context, secret string) (*core.AgentEnrollmentToken, error) {
	tok, err := s.cfg.Store.GetAgentTokenBySecretHash(ctx, core.HashSecret(secret))
	if errors.Is(err, core.ErrNotFound) {
		return nil, core.ErrTokenInvalid
	}
	return tok, err
}
