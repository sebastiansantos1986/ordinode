package agentapi

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Recovery from a lost renewal response (Shield, fourth pass). Renew
// replaces the agent's certificate and revokes the old one; if the agent
// never receives the response it is left with a revoked certificate and
// would have to be re-enrolled with a token. So the previous certificate
// may renew again as long as the certificate that replaced it was never
// used (MaxPreviousCertRenewals times at most). State per agent in the
// settings document agentRenewalPrefix + agent ID.

const (
	agentRenewalPrefix = "agent.renewal."
	// MaxPreviousCertRenewals bounds renewals with the previous certificate
	// (each one means another lost response).
	MaxPreviousCertRenewals = 3
	// PreviousCertRenewWindow: the previous certificate may renew only this
	// long after the newest certificate was issued.
	PreviousCertRenewWindow = 7 * 24 * time.Hour
)

type renewalState struct {
	PreviousFingerprint string    `json:"previous_fingerprint"`
	CurrentFingerprint  string    `json:"current_fingerprint"`
	CurrentUsed         bool      `json:"current_used"`
	PreviousRenewals    int       `json:"previous_renewals"`
	RenewedAt           time.Time `json:"renewed_at"`
}

func (s *Service) loadRenewal(ctx context.Context, agentID string) (*renewalState, error) {
	var st renewalState
	found, err := s.getSetting(ctx, agentRenewalPrefix+agentID, &st)
	if err != nil || !found || st.CurrentFingerprint == "" {
		return nil, err
	}
	return &st, nil
}

// recordRenewal is called by Renew (s.mu held) after the agent row points at
// the new certificate. viaPrevious: the request used the previous certificate.
func (s *Service) recordRenewal(ctx context.Context, agentID, oldFingerprint, newFingerprint string, viaPrevious bool) {
	st := renewalState{PreviousFingerprint: oldFingerprint, CurrentFingerprint: newFingerprint, RenewedAt: s.now()}
	if viaPrevious {
		if prev, err := s.loadRenewal(ctx, agentID); err == nil && prev != nil {
			// The agent still holds the same previous certificate.
			st.PreviousFingerprint = prev.PreviousFingerprint
			st.PreviousRenewals = prev.PreviousRenewals + 1
		}
	}
	if err := s.putSetting(ctx, agentRenewalPrefix+agentID, st); err != nil {
		s.cfg.Log.Warn("agentapi: renewal state", "agent", agentID, "err", err)
	}
	s.usedMu.Lock()
	delete(s.certUsed, agentID)
	s.usedMu.Unlock()
}

// noteCertUsed marks the agent's current certificate as used (it
// authenticated a request), which ends the previous certificate's grace.
// Compare-and-set under s.mu: only when the renewal state still names this
// certificate as current (a renewal in between leaves it alone). Cached per
// agent so that it costs one settings read per agent and certificate.
func (s *Service) noteCertUsed(ctx context.Context, a *core.Agent) {
	s.usedMu.Lock()
	done := s.certUsed[a.ID] == a.CertFingerprint
	s.usedMu.Unlock()
	if done {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.cfg.Store.GetAgent(ctx, a.ID)
	if err != nil || cur.CertFingerprint != a.CertFingerprint {
		return // renewed meanwhile: this certificate is no longer current
	}
	st, err := s.loadRenewal(ctx, a.ID)
	if err != nil {
		return
	}
	if st != nil && st.CurrentFingerprint == a.CertFingerprint && !st.CurrentUsed {
		st.CurrentUsed = true
		if err := s.putSetting(ctx, agentRenewalPrefix+a.ID, st); err != nil {
			return // retried at the next request
		}
	}
	s.usedMu.Lock()
	if s.certUsed == nil {
		s.certUsed = map[string]string{}
	}
	s.certUsed[a.ID] = a.CertFingerprint
	s.usedMu.Unlock()
}

// AgentByCommonName returns the active agent an agent certificate CN names.
func (s *Service) AgentByCommonName(ctx context.Context, cn string) (*core.Agent, error) {
	id, ok := strings.CutPrefix(cn, core.AgentCertCommonName(""))
	if !ok || id == "" {
		return nil, nil
	}
	a, err := s.cfg.Store.GetAgent(ctx, id)
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil
	}
	if err != nil || a.Status != core.AgentStatusActive {
		return nil, err
	}
	return a, nil
}

// PreviousCertAgent implements the lost-renewal recovery (see above). Renew
// checks the same conditions again under s.mu (previousMayRenew).
func (s *Service) PreviousCertAgent(ctx context.Context, fingerprint, cn string) (*core.Agent, error) {
	a, err := s.AgentByCommonName(ctx, cn)
	if err != nil || a == nil || fingerprint == "" {
		return nil, err
	}
	if ok, err := s.previousMayRenew(ctx, a, fingerprint); err != nil || !ok {
		return nil, err
	}
	return a, nil
}

// previousMayRenew: fingerprint is a's previous certificate, its successor
// is a's current certificate and was never used, fewer than
// MaxPreviousCertRenewals renewals with it, and the successor was issued
// less than PreviousCertRenewWindow ago.
func (s *Service) previousMayRenew(ctx context.Context, a *core.Agent, fingerprint string) (bool, error) {
	st, err := s.loadRenewal(ctx, a.ID)
	if err != nil || st == nil {
		return false, err
	}
	return st.PreviousFingerprint == fingerprint && st.CurrentFingerprint == a.CertFingerprint && !st.CurrentUsed &&
		st.PreviousRenewals < MaxPreviousCertRenewals && s.now().Sub(st.RenewedAt) <= PreviousCertRenewWindow, nil
}

// forgetRenewal drops an agent's renewal state (agent deleted).
func (s *Service) forgetRenewal(ctx context.Context, agentID string) {
	if _, err := s.cfg.Store.GetSetting(ctx, agentRenewalPrefix+agentID); err == nil {
		_ = s.cfg.Store.PutSetting(ctx, agentRenewalPrefix+agentID, []byte("null"), s.now())
	}
	s.usedMu.Lock()
	delete(s.certUsed, agentID)
	s.usedMu.Unlock()
}

// RemoteLockEngagedOn reports whether deviceID's remote lock is engaged.
func (s *Service) RemoteLockEngagedOn(ctx context.Context, deviceID string) (bool, error) {
	l, err := s.loadLock(ctx, deviceID)
	if err != nil {
		return false, err
	}
	return l != nil && l.Engaged(), nil
}
