package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

type apiTokenService struct{ *base }

// Create implements APITokenService.
func (s *apiTokenService) Create(ctx context.Context, name string, expiresAt *time.Time) (*APIToken, string, error) {
	return s.create(ctx, name, expiresAt, false)
}

// CreateReadOnly implements APITokenService.
func (s *apiTokenService) CreateReadOnly(ctx context.Context, name string, expiresAt *time.Time) (*APIToken, string, error) {
	return s.create(ctx, name, expiresAt, true)
}

func (s *apiTokenService) create(ctx context.Context, name string, expiresAt *time.Time, readOnly bool) (*APIToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", fmt.Errorf("api token: name required: %w", ErrInvalid)
	}
	now := s.now()
	var exp *time.Time
	if expiresAt != nil {
		e := expiresAt.UTC().Truncate(time.Microsecond)
		if !e.After(now) {
			return nil, "", fmt.Errorf("api token: expires_at must be in the future: %w", ErrInvalid)
		}
		exp = &e
	}
	secret := RandomSecret()
	t := &APIToken{
		ID:        s.newID(),
		Name:      name,
		TokenHash: HashSecret(secret),
		Prefix:    secret[:6],
		ExpiresAt: exp,
		ReadOnly:  readOnly,
		CreatedAt: now,
	}
	if err := s.store.CreateAPIToken(ctx, t); err != nil {
		return nil, "", fmt.Errorf("api token: create: %w", err)
	}
	s.audit(ctx, "api_token.created", "api_token", t.ID, map[string]string{"name": t.Name, "read_only": fmt.Sprint(readOnly)})
	return t, secret, nil
}

// List implements APITokenService.
func (s *apiTokenService) List(ctx context.Context, p Page) ([]APIToken, error) {
	return s.store.ListAPITokens(ctx, p.Normalize())
}

// Revoke implements APITokenService.
func (s *apiTokenService) Revoke(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("api token: id required: %w", ErrInvalid)
	}
	if err := s.store.RevokeAPIToken(ctx, id, s.now()); err != nil {
		return fmt.Errorf("api token: revoke: %w", err)
	}
	s.audit(ctx, "api_token.revoked", "api_token", id, nil)
	return nil
}

// Authenticate implements APITokenService.
func (s *apiTokenService) Authenticate(ctx context.Context, secret string) (*APIToken, error) {
	if secret == "" {
		return nil, fmt.Errorf("api token: empty: %w", ErrUnauthorized)
	}
	t, err := s.store.GetAPITokenByHash(ctx, HashSecret(secret))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("api token: unknown: %w", ErrUnauthorized)
		}
		return nil, fmt.Errorf("api token: lookup: %w", err)
	}
	now := s.now()
	if t.RevokedAt != nil {
		return nil, fmt.Errorf("api token: revoked: %w", ErrUnauthorized)
	}
	if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
		return nil, fmt.Errorf("api token: expired: %w", ErrUnauthorized)
	}
	if err := s.store.TouchAPIToken(ctx, t.ID, now); err != nil {
		s.log.Warn("api token: touch failed", "token_id", t.ID, "err", err)
	} else {
		t.LastUsedAt = timePtr(now)
	}
	return t, nil
}
