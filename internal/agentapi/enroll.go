package agentapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// MinRSAKeyBits is the smallest RSA key accepted in an agent CSR.
const MinRSAKeyBits = 2048

// MaxCSRBytes bounds the DER CSR.
const MaxCSRBytes = 16 << 10

// ParseCSR parses and checks a DER PKCS#10 request: signature valid, key
// ECDSA P-256/P-384 or RSA >= 2048. Errors wrap core.ErrInvalid.
func ParseCSR(der []byte) (*x509.CertificateRequest, error) {
	if len(der) == 0 {
		return nil, invalidf("csr is required")
	}
	if len(der) > MaxCSRBytes {
		return nil, invalidf("csr is too large")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, invalidf("csr is not a DER PKCS#10 request")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, invalidf("csr signature is invalid")
	}
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < MinRSAKeyBits {
			return nil, invalidf("csr RSA key has %d bits, minimum %d", k.N.BitLen(), MinRSAKeyBits)
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, invalidf("csr ECDSA curve must be P-256 or P-384")
		}
	default:
		return nil, invalidf("csr key type %T is not supported", csr.PublicKey)
	}
	return csr, nil
}

// Link modes recorded in the "agent.enrolled" audit event.
const (
	linkToken   = "token"   // the token was bound to the device (MDM-driven install / admin choice)
	linkSerial  = "serial"  // an agent-only device with this serial and no active agent
	linkNew     = "new"     // a new agent-only device
	linkPending = "pending" // serial claimed by a managed device: separate device until an admin approves
)

type resolved struct {
	device  *core.Device
	created bool
	mode    string
	pending *core.AgentPendingLink
}

// Enroll implements core.AgentService. See links.go for the serial-spoofing
// rule and deploy.go for install tickets ("ticket:" secrets).
func (s *Service) Enroll(ctx context.Context, req core.AgentEnrollRequest) (*core.AgentEnrollResult, error) {
	tokenID := ""
	fail := func(reason string, err error) (*core.AgentEnrollResult, error) {
		d := map[string]string{"reason": reason, "platform": cleanString(string(req.Platform), 20)}
		if tokenID != "" {
			d["token_id"] = tokenID
		}
		if sn := cleanString(req.SerialNumber, core.MaxAgentStringLen); sn != "" {
			d["serial_number"] = sn
		}
		s.audit(ctx, "agent.enroll_failed", "agent_token", tokenID, d)
		return nil, err
	}
	if req.Platform != core.PlatformMacOS && req.Platform != core.PlatformWindows {
		return fail("platform", invalidf("platform must be macos or windows"))
	}
	csr, err := ParseCSR(req.CSR)
	if err != nil {
		return fail("csr", err)
	}
	secret := strings.TrimSpace(req.Token)
	if secret == "" || len(secret) > 512 {
		return fail("token", core.ErrTokenInvalid)
	}
	in := enrollInput{
		platform:     req.Platform,
		serial:       cleanString(req.SerialNumber, core.MaxAgentStringLen),
		hostname:     cleanString(req.Hostname, core.MaxAgentStringLen),
		model:        cleanString(req.Model, core.MaxAgentStringLen),
		architecture: cleanString(req.Architecture, maxArchitectureLen),
		assignedUser: cleanString(req.AssignedUser, core.MaxAgentStringLen),
		version:      cleanString(req.AgentVersion, core.MaxAgentShortLen),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		tok    *core.AgentEnrollmentToken
		ticket *installTicket
	)
	if IsInstallTicket(secret) {
		ticket, tok, err = s.ticketTokenLocked(ctx, secret, req.Platform)
	} else {
		tok, err = s.lookupToken(ctx, secret)
	}
	if err != nil {
		if errors.Is(err, core.ErrConflict) {
			return nil, err // ticket not yet usable: retry later (not a failure)
		}
		return fail("token", err)
	}
	tokenID = tok.ID
	if tok.Platform != "" && tok.Platform != req.Platform {
		return fail("platform_mismatch", core.ErrTokenInvalid)
	}
	now := s.now()
	if err := s.cfg.Store.ConsumeAgentToken(ctx, tok.ID, now); err != nil {
		if errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrTokenInvalid) {
			return fail("token", core.ErrTokenInvalid)
		}
		return nil, err
	}
	// Compensation (the store has no multi-call transaction, as in core's
	// WindowsEnroll): until ok is set, every failure below undoes what this
	// enrollment did, in reverse order: delete the agent and a device
	// created for it, revoke the issued certificate and give the token use
	// back.
	ok := false
	var (
		res          resolved
		cert         *x509.Certificate
		agentCreated bool
		agentID      = s.cfg.IDs.NewID()
	)
	defer func() {
		if ok {
			return
		}
		s.rollbackEnroll(context.WithoutCancel(ctx), tok.ID, agentID, agentCreated, res, cert)
	}()

	res, err = s.resolveDeviceLocked(ctx, tok, in, agentID)
	if err != nil {
		if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrInvalid) {
			return fail("device", err)
		}
		return nil, err
	}
	cert, err = s.cfg.CA.IssueFromCSR(ctx, csr, pki.IssueOptions{
		Template:          core.CertTemplateAgentIdentity,
		CommonName:        core.AgentCertCommonName(agentID),
		EnrollmentTokenID: tok.ID,
	})
	if err != nil {
		return fail("issue", err)
	}
	notAfter := cert.NotAfter.UTC()
	agent := &core.Agent{
		ID:                agentID,
		DeviceID:          res.device.ID,
		Platform:          req.Platform,
		SerialNumber:      in.serial,
		Hostname:          in.hostname,
		AgentVersion:      in.version,
		Status:            core.AgentStatusActive,
		CertFingerprint:   core.CertFingerprint(cert.Raw),
		CertSerial:        core.SerialString(cert.SerialNumber),
		CertNotAfter:      &notAfter,
		EnrollmentTokenID: tok.ID,
		TrustSerial:       tok.TrustSerial && tok.DeviceID == "",
		Health:            core.AgentHealth{AssignedUser: in.assignedUser, Model: in.model, Architecture: in.architecture},
		PendingLink:       res.pending,
		EnrolledAt:        now,
		LastSeenAt:        &now,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := s.cfg.Store.CreateAgent(ctx, agent); err != nil {
		return nil, err
	}
	agentCreated = true
	// Everything that can still fail runs before the commit point, so a
	// client never gets an error for an enrollment that took effect.
	pol, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	if ticket != nil {
		// A ticket that cannot be marked redeemed could be redeemed again
		// (no replay detection): fail and let the agent retry.
		if err := s.markTicketRedeemedLocked(ctx, ticket.ID, agentID); err != nil {
			return nil, err
		}
	}
	ok = true

	// At most one active agent per device: replace older ones.
	if res.mode != linkPending {
		s.replaceOthers(ctx, res.device.ID, agentID)
	}
	details := map[string]string{"device_id": res.device.ID, "platform": string(req.Platform), "token_id": tok.ID, "link": res.mode}
	if res.pending != nil {
		details["candidate_device_id"] = res.pending.CandidateDeviceID
	}
	if ticket != nil {
		details["install_ticket_id"] = ticket.ID
		s.scrubConfigProfile(ctx, ticket, res.device.ID)
	}
	actx := core.WithActor(ctx, agentActor(agentID))
	s.audit(actx, "agent.enrolled", "agent", agentID, details)
	if res.pending != nil {
		s.audit(actx, "agent.link_pending", "agent", agentID, map[string]string{
			"device_id": res.device.ID, "candidate_device_id": res.pending.CandidateDeviceID, "serial_number": in.serial})
	}
	return &core.AgentEnrollResult{
		Agent:          *agent,
		DeviceID:       res.device.ID,
		Certificate:    cert.Raw,
		CACertificates: [][]byte{s.cfg.CA.Certificate().Raw},
		Policy:         *pol,
	}, nil
}

// rollbackEnroll undoes a failed enrollment (see Enroll). Each step is
// best effort and logged; a failure of one step does not stop the others.
func (s *Service) rollbackEnroll(ctx context.Context, tokenID, agentID string, agentCreated bool, res resolved, cert *x509.Certificate) {
	if agentCreated {
		if err := s.cfg.Store.DeleteAgent(ctx, agentID); err != nil && !errors.Is(err, core.ErrNotFound) {
			s.cfg.Log.Warn("agentapi: enroll rollback: delete agent", "agent", agentID, "err", err)
		}
	}
	if res.created && res.device != nil {
		if err := s.cfg.Store.DeleteDevice(ctx, res.device.ID); err != nil && !errors.Is(err, core.ErrNotFound) {
			s.cfg.Log.Warn("agentapi: enroll rollback: delete device", "device", res.device.ID, "err", err)
		}
	}
	if cert != nil {
		serial := core.SerialString(cert.SerialNumber)
		if err := s.cfg.Store.RevokeCertificate(ctx, serial, s.now()); err != nil && !errors.Is(err, core.ErrNotFound) {
			s.cfg.Log.Warn("agentapi: enroll rollback: revoke certificate", "serial", serial, "err", err)
		}
	}
	if err := s.cfg.Store.ReleaseAgentToken(ctx, tokenID); err != nil {
		s.cfg.Log.Warn("agentapi: enroll rollback: release agent token", "token", tokenID, "err", err)
	}
}

type enrollInput struct {
	platform                                                     core.Platform
	serial, hostname, model, architecture, assignedUser, version string
}

func agentActor(id string) string { return "agent:" + id }

// replaceOthers revokes every other active agent of deviceID ("agent.replaced").
func (s *Service) replaceOthers(ctx context.Context, deviceID, keepID string) {
	others, err := s.activeAgents(ctx, deviceID)
	if err != nil {
		s.cfg.Log.Warn("agentapi: list agents for replacement", "device", deviceID, "err", err)
		return
	}
	for i := range others {
		a := others[i]
		if a.ID == keepID {
			continue
		}
		if err := s.revokeAgent(ctx, &a); err != nil {
			s.cfg.Log.Warn("agentapi: revoke replaced agent", "agent", a.ID, "err", err)
			continue
		}
		s.audit(ctx, "agent.replaced", "agent", a.ID, map[string]string{"device_id": deviceID, "replaced_by": keepID})
	}
}

// resolveDeviceLocked implements the device-linking rule (see links.go).
func (s *Service) resolveDeviceLocked(ctx context.Context, tok *core.AgentEnrollmentToken, in enrollInput, agentID string) (resolved, error) {
	ns := core.NormalizeSerial(in.serial)
	if tok.DeviceID != "" {
		d, err := s.cfg.Store.GetDevice(ctx, tok.DeviceID)
		if errors.Is(err, core.ErrNotFound) {
			return resolved{}, fmt.Errorf("agentapi: the device of this token no longer exists: %w", core.ErrTokenInvalid)
		}
		if err != nil {
			return resolved{}, err
		}
		if d.Platform != in.platform {
			return resolved{}, fmt.Errorf("agentapi: token device platform mismatch: %w", core.ErrTokenInvalid)
		}
		if ds := core.NormalizeSerial(d.SerialNumber); ds != "" && ns != "" && ds != ns {
			return resolved{}, fmt.Errorf("agentapi: serial number does not match the device this token is bound to: %w", core.ErrTokenInvalid)
		}
		return resolved{device: d, mode: linkToken}, nil
	}
	var cands []core.Device
	if ns != "" {
		var err error
		if cands, err = s.cfg.Store.ListDevicesBySerial(ctx, in.platform, in.serial); err != nil {
			return resolved{}, err
		}
	}
	if len(cands) == 0 {
		d, err := s.createAgentDevice(ctx, in, agentID, true)
		if err != nil {
			return resolved{}, err
		}
		return resolved{device: d, created: true, mode: linkNew}, nil
	}
	// A managed (MDM) device claims this serial: never merge automatically.
	var target *core.Device
	for i := range cands {
		if cands[i].Status != core.DeviceStatusUnmanaged {
			target = &cands[i]
			break
		}
	}
	if target == nil {
		// Only agent-only devices: reuse the newest one that has no active
		// agent (reinstall after revoke/uninstall). One that still has an
		// active agent would be taken over (its agent replaced), so that
		// needs an admin too.
		for i := range cands {
			act, err := s.activeAgents(ctx, cands[i].ID)
			if err != nil {
				return resolved{}, err
			}
			if len(act) == 0 {
				d := cands[i]
				return resolved{device: &d, mode: linkSerial}, nil
			}
		}
		target = &cands[0]
	}
	d, err := s.createAgentDevice(ctx, in, agentID, false)
	if err != nil {
		return resolved{}, err
	}
	return resolved{device: d, created: true, mode: linkPending, pending: &core.AgentPendingLink{
		CandidateDeviceID: target.ID,
		ClaimedSerial:     in.serial,
		RequestedAt:       s.now(),
	}}, nil
}

// createAgentDevice creates an agent-only (unmanaged) device. withSerial
// false is the pending-link placeholder: no SerialNumber (so neither the
// posture merge nor MDM adoption correlates it with the claimed serial)
// and Identifier "agent:<agent ID>".
func (s *Service) createAgentDevice(ctx context.Context, in enrollInput, agentID string, withSerial bool) (*core.Device, error) {
	now := s.now()
	d := &core.Device{
		ID:         s.cfg.IDs.NewID(),
		Platform:   in.platform,
		Status:     core.DeviceStatusUnmanaged,
		Identifier: core.AgentDeviceIdentifierPrefix + agentID,
		DeviceName: in.hostname,
		Model:      in.model,
		LastSeenAt: &now,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if withSerial {
		d.SerialNumber = in.serial
		d.Identifier = core.AgentDeviceIdentifier(in.serial, agentID)
	}
	err := s.cfg.Store.CreateDevice(ctx, d)
	if errors.Is(err, core.ErrConflict) && withSerial {
		// agent:<SERIAL> is taken by a device whose serial no longer
		// matches: fall back to the agent ID.
		d.Identifier = core.AgentDeviceIdentifierPrefix + agentID
		err = s.cfg.Store.CreateDevice(ctx, d)
	}
	if err != nil {
		return nil, err
	}
	return d, nil
}

// Renew implements core.AgentService.
func (s *Service) Renew(ctx context.Context, agentID string, req core.AgentRenewRequest) (*core.AgentEnrollResult, error) {
	csr, err := ParseCSR(req.CSR)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.cfg.Store.GetAgent(ctx, agentID)
	if errors.Is(err, core.ErrNotFound) {
		return nil, core.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if a.Status != core.AgentStatusActive {
		return nil, core.ErrUnauthorized
	}
	// Re-check, under s.mu, that the certificate the request authenticated
	// with is still the one that may renew: a concurrent renewal may have
	// replaced it meanwhile (only one of two racing renewals wins).
	rc, hasRC := renewCertOf(ctx)
	if hasRC {
		if rc.previous {
			if ok, err := s.previousMayRenew(ctx, a, rc.fingerprint); err != nil || !ok {
				if err != nil {
					return nil, err
				}
				return nil, core.ErrUnauthorized
			}
		} else if rc.fingerprint != a.CertFingerprint {
			return nil, core.ErrUnauthorized
		}
	}
	cert, err := s.cfg.CA.IssueFromCSR(ctx, csr, pki.IssueOptions{
		Template:          core.CertTemplateAgentIdentity,
		CommonName:        core.AgentCertCommonName(a.ID),
		EnrollmentTokenID: a.EnrollmentTokenID,
	})
	if err != nil {
		return nil, err
	}
	now := s.now()
	oldSerial := a.CertSerial
	oldFingerprint := a.CertFingerprint
	notAfter := cert.NotAfter.UTC()
	a.CertFingerprint = core.CertFingerprint(cert.Raw)
	a.CertSerial = core.SerialString(cert.SerialNumber)
	a.CertNotAfter = &notAfter
	a.UpdatedAt = now
	if err := s.cfg.Store.UpdateAgent(ctx, a); err != nil {
		_ = s.cfg.Store.RevokeCertificate(context.WithoutCancel(ctx), a.CertSerial, now)
		return nil, err
	}
	if oldSerial != "" {
		if err := s.cfg.Store.RevokeCertificate(ctx, oldSerial, now); err != nil && !errors.Is(err, core.ErrNotFound) {
			s.cfg.Log.Warn("agentapi: revoke previous agent certificate", "agent", a.ID, "err", err)
		}
	}
	viaPrevious := hasRC && rc.previous
	s.recordRenewal(ctx, a.ID, oldFingerprint, a.CertFingerprint, viaPrevious)
	details := map[string]string{"cert_serial": a.CertSerial}
	if viaPrevious {
		details["via_previous_certificate"] = "true"
	}
	s.audit(core.WithActor(ctx, agentActor(a.ID)), "agent.renewed", "agent", a.ID, details)
	pol, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	return &core.AgentEnrollResult{Agent: *a, DeviceID: a.DeviceID, Certificate: cert.Raw,
		CACertificates: [][]byte{s.cfg.CA.Certificate().Raw}, Policy: *pol}, nil
}

// Identify implements core.AgentService.
func (s *Service) Identify(ctx context.Context, fingerprint string) (*core.Agent, error) {
	if fingerprint == "" {
		return nil, core.ErrUnauthorized
	}
	a, err := s.cfg.Store.GetAgentByCertFingerprint(ctx, fingerprint)
	if errors.Is(err, core.ErrNotFound) {
		return nil, core.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if a.Status != core.AgentStatusActive {
		return nil, core.ErrUnauthorized
	}
	now := s.now()
	if err := s.cfg.Store.TouchAgent(ctx, a.ID, now); err == nil {
		a.LastSeenAt = &now
	}
	s.noteCertUsed(ctx, a)
	return a, nil
}

// AgentStatusByCertFingerprint reports the status of the agent bound to a
// certificate fingerprint (found=false when no agent has it). Used only to
// explain a 401 to the holder of that certificate.
func (s *Service) AgentStatusByCertFingerprint(ctx context.Context, fingerprint string) (core.AgentStatus, bool, error) {
	if fingerprint == "" {
		return "", false, nil
	}
	a, err := s.cfg.Store.GetAgentByCertFingerprint(ctx, fingerprint)
	if errors.Is(err, core.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return a.Status, true, nil
}

// needsRenewal reports whether less than a third of the certificate
// lifetime remains.
func needsRenewal(a *core.Agent, now time.Time) bool {
	if a.CertNotAfter == nil {
		return false
	}
	return a.CertNotAfter.Sub(now) < core.AgentCertValidity/3
}
