package agentapi

import (
	"context"
	"crypto/rand"
	"math/big"
	"regexp"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Remote lock through the Ordinode Agent (GitHub issue #19,
// docs/remote-lock-windows.md). *Service implements core.RemoteLockService.
//
// State: one settings document per device (remoteLockSettingPrefix +
// device ID) holding the current lock, its history and the break-glass
// unlock code. The code is generated here (crypto/rand), shown to admins
// only through RevealUnlockCode (audited), sent to the agent only while it
// has not applied the lock yet, and on the computer it only exists as the
// password hash of the one-time local account core.RemoteLockAccount.
//
// The agent polls Instruction (desired state) and reports with Report;
// both are idempotent so an agent that lost a response, was reinstalled or
// was offline converges.

var _ core.RemoteLockService = (*Service)(nil)

const remoteLockSettingPrefix = "agent.remote_lock."

// storedLock is the persisted form (the code never leaves through
// core.RemoteLock).
type storedLock struct {
	core.RemoteLock
	Code     string `json:"code,omitempty"`
	CodeUsed bool   `json:"code_used,omitempty"`
}

// Unlock code: 16 characters in 4 groups (XXXX-XXXX-XXXX-XXXX) from an
// alphabet without look-alikes (no 0/O, 1/I/L), about 79 bits. It contains
// at least one letter and one digit so that, with the dashes, it meets the
// Windows password complexity rule (3 of 4 character classes) and common
// minimum lengths (19 characters).
const unlockCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

var unlockCodeRe = regexp.MustCompile(`^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$`)

func newUnlockCode() (string, error) {
	n := big.NewInt(int64(len(unlockCodeAlphabet)))
	for {
		var b strings.Builder
		letter, digit := false, false
		for i := 0; i < 16; i++ {
			if i > 0 && i%4 == 0 {
				b.WriteByte('-')
			}
			v, err := rand.Int(rand.Reader, n)
			if err != nil {
				return "", err
			}
			c := unlockCodeAlphabet[v.Int64()]
			if c >= '2' && c <= '9' {
				digit = true
			} else {
				letter = true
			}
			b.WriteByte(c)
		}
		if letter && digit {
			return b.String(), nil
		}
	}
}

func (s *Service) loadLock(ctx context.Context, deviceID string) (*storedLock, error) {
	var l storedLock
	found, err := s.getSetting(ctx, remoteLockSettingPrefix+deviceID, &l)
	if err != nil || !found {
		return nil, err
	}
	return &l, nil
}

func (s *Service) saveLock(ctx context.Context, l *storedLock) error {
	l.UpdatedAt = s.now()
	if n := len(l.History); n > core.MaxRemoteLockHistory {
		l.History = append([]core.RemoteLockEvent(nil), l.History[n-core.MaxRemoteLockHistory:]...)
	}
	return s.putSetting(ctx, remoteLockSettingPrefix+l.DeviceID, l)
}

func (l *storedLock) event(at time.Time, event, actor, detail string) {
	l.History = append(l.History, core.RemoteLockEvent{At: at, Event: event, Actor: actor, Detail: detail})
}

// view returns the public form.
func (l *storedLock) view() *core.RemoteLock {
	v := l.RemoteLock
	v.CodeAvailable = l.codeUsable()
	v.History = append([]core.RemoteLockEvent(nil), l.History...)
	return &v
}

func (l *storedLock) codeUsable() bool {
	return l.Code != "" && !l.CodeUsed && l.Action == core.RemoteLockActionLock &&
		(l.Status == core.RemoteLockSent || l.Status == core.RemoteLockLocked)
}

// lockConfirmName is the name the console shows for a device (app.js
// deviceName): the admin types it to confirm a lock.
func lockConfirmName(d *core.Device) string {
	for _, v := range []string{d.DeviceName, d.SerialNumber, d.Identifier, d.ID} {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// lockableDevice checks the device and returns its active agent.
func (s *Service) lockableDevice(ctx context.Context, deviceID string) (*core.Device, *core.Agent, error) {
	if strings.TrimSpace(deviceID) == "" {
		return nil, nil, core.ErrNotFound
	}
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, nil, err
	}
	if d.Platform != core.PlatformWindows {
		return nil, nil, invalidf("remote lock through the Ordinode Agent is available for Windows computers only (lock Macs with the MDM lock command)")
	}
	act, err := s.activeAgents(ctx, d.ID)
	if err != nil {
		return nil, nil, err
	}
	for i := range act {
		if act[i].Platform == core.PlatformWindows {
			return d, &act[i], nil
		}
	}
	return nil, nil, errConflict("%s has no active Ordinode Agent", lockConfirmName(d))
}

// RemoteLock implements core.RemoteLockService.
func (s *Service) RemoteLock(ctx context.Context, deviceID string) (*core.RemoteLock, error) {
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	l, err := s.loadLock(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return &core.RemoteLock{DeviceID: d.ID, Platform: d.Platform, Status: core.RemoteLockNone}, nil
	}
	return l.view(), nil
}

// Lock implements core.RemoteLockService.
func (s *Service) Lock(ctx context.Context, deviceID string, req core.RemoteLockRequest) (*core.RemoteLock, bool, error) {
	reason := cleanString(req.Reason, core.MaxRemoteLockReason)
	if reason == "" {
		return nil, false, invalidf("a reason is required")
	}
	message := cleanBody(req.Message, core.MaxRemoteLockMessage)
	if message == "" {
		message = core.DefaultRemoteLockMessage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, a, err := s.lockableDevice(ctx, deviceID)
	if err != nil {
		return nil, false, err
	}
	if want := lockConfirmName(d); !strings.EqualFold(strings.TrimSpace(req.ConfirmName), want) {
		return nil, false, invalidf("type the computer name (%s) to confirm", want)
	}
	prev, err := s.loadLock(ctx, d.ID)
	if err != nil {
		return nil, false, err
	}
	actor := core.ActorFromContext(ctx)
	now := s.now()
	if prev != nil && prev.Action == core.RemoteLockActionLock &&
		(prev.Status == core.RemoteLockSent || prev.Status == core.RemoteLockLocked) {
		// Idempotent: already locked or being locked. The message of the
		// existing lock is kept (unlock and lock again to change it).
		prev.event(now, "lock_repeated", actor, reason)
		if err := s.saveLock(ctx, prev); err != nil {
			return nil, false, err
		}
		s.audit(ctx, "remote_lock.lock", "device", d.ID, map[string]string{"lock_id": prev.ID, "reason": reason, "repeated": "true"})
		return prev.view(), false, nil
	}
	code, err := newUnlockCode()
	if err != nil {
		return nil, false, err
	}
	l := &storedLock{RemoteLock: core.RemoteLock{
		ID: s.cfg.IDs.NewID(), DeviceID: d.ID, Platform: d.Platform,
		Action: core.RemoteLockActionLock, Status: core.RemoteLockSent,
		Message: message, LockedBy: actor, LockReason: reason, RequestedAt: now,
	}, Code: code}
	l.event(now, "lock_requested", actor, reason)
	if err := s.saveLock(ctx, l); err != nil {
		return nil, false, err
	}
	s.audit(ctx, "remote_lock.lock", "device", d.ID, map[string]string{"lock_id": l.ID, "reason": reason,
		"agent_id": a.ID, "message": message})
	return l.view(), true, nil
}

// Unlock implements core.RemoteLockService.
func (s *Service) Unlock(ctx context.Context, deviceID string, req core.RemoteUnlockRequest) (*core.RemoteLock, error) {
	reason := cleanString(req.Reason, core.MaxRemoteLockReason)
	if reason == "" {
		return nil, invalidf("a reason is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	l, err := s.loadLock(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, errConflict("%s is not locked", lockConfirmName(d))
	}
	actor := core.ActorFromContext(ctx)
	now := s.now()
	repeated := l.Action == core.RemoteLockActionUnlock
	if repeated {
		// Idempotent: already unlocked or being unlocked.
		l.event(now, "unlock_repeated", actor, reason)
	} else {
		l.Action, l.Status, l.Error = core.RemoteLockActionUnlock, core.RemoteLockSent, ""
		l.UnlockRequestedBy, l.UnlockReason, l.UnlockRequestedAt = actor, reason, &now
		l.DeliveredAt = nil
		l.event(now, "unlock_requested", actor, reason)
	}
	if err := s.saveLock(ctx, l); err != nil {
		return nil, err
	}
	details := map[string]string{"lock_id": l.ID, "reason": reason}
	if repeated {
		details["repeated"] = "true"
	}
	s.audit(ctx, "remote_lock.unlock", "device", d.ID, details)
	return l.view(), nil
}

// RevealUnlockCode implements core.RemoteLockService.
func (s *Service) RevealUnlockCode(ctx context.Context, deviceID string) (*core.RemoteLockCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	l, err := s.loadLock(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	if l == nil || !l.codeUsable() {
		return nil, errConflict("there is no usable unlock code for %s", lockConfirmName(d))
	}
	now := s.now()
	actor := core.ActorFromContext(ctx)
	l.event(now, "code_revealed", actor, "")
	if err := s.saveLock(ctx, l); err != nil {
		return nil, err
	}
	s.audit(ctx, "remote_lock.code_revealed", "device", d.ID, map[string]string{"lock_id": l.ID})
	return &core.RemoteLockCode{LockID: l.ID, Code: l.Code, Account: core.RemoteLockAccount}, nil
}

// lockIDRe bounds IDs coming from agents.
var lockIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

// Instruction implements core.RemoteLockService.
func (s *Service) Instruction(ctx context.Context, agentID, applied string) (*core.AgentLockInstruction, error) {
	a, err := s.activeAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if applied != "" && !lockIDRe.MatchString(applied) {
		return nil, invalidf("bad applied lock id")
	}
	none := &core.AgentLockInstruction{Action: "none"}
	if a.Platform != core.PlatformWindows {
		return none, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.loadLock(ctx, a.DeviceID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		if applied != "" {
			// The computer applied a lock this server does not track (the
			// device record was deleted and re-created, or the lock was
			// replaced): release it rather than lock it forever.
			return &core.AgentLockInstruction{Action: "unlock", ID: applied}, nil
		}
		return none, nil
	}
	var out *core.AgentLockInstruction
	switch {
	case l.Action == core.RemoteLockActionLock && (l.Status == core.RemoteLockSent || l.Status == core.RemoteLockLocked) && !l.CodeUsed:
		out = &core.AgentLockInstruction{Action: "lock", ID: l.ID, Message: l.Message}
		if applied != l.ID {
			out.UnlockCode = l.Code
		}
	case applied != "" && applied != l.ID:
		// The computer still applies an older lock: release that one first.
		out = &core.AgentLockInstruction{Action: "unlock", ID: applied}
	case l.Action == core.RemoteLockActionUnlock && (l.Status == core.RemoteLockSent || applied == l.ID):
		out = &core.AgentLockInstruction{Action: "unlock", ID: l.ID}
	default:
		return none, nil
	}
	if l.Status == core.RemoteLockSent && l.DeliveredAt == nil && out.ID == l.ID {
		now := s.now()
		l.DeliveredAt = &now
		l.event(now, "delivered", agentActor(a.ID), out.Action)
		if err := s.saveLock(ctx, l); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Report implements core.RemoteLockService.
func (s *Service) Report(ctx context.Context, agentID, lockID string, r core.AgentLockReport) (*core.RemoteLock, error) {
	a, err := s.activeAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if !lockIDRe.MatchString(lockID) {
		return nil, core.ErrNotFound
	}
	switch r.Status {
	case core.RemoteLockLocked, core.RemoteLockUnlocked, core.RemoteLockFailed:
	default:
		return nil, invalidf("status must be locked, unlocked or failed")
	}
	errText := cleanString(r.Error, 500)
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.loadLock(ctx, a.DeviceID)
	if err != nil {
		return nil, err
	}
	if l == nil || l.ID != lockID {
		// A report about a lock the server no longer tracks (stale unlock).
		s.cfg.Log.Info("agentapi: remote lock report for an untracked lock", "agent", a.ID, "lock", lockID, "status", r.Status)
		return nil, nil
	}
	now := s.now()
	at := now
	if r.At != nil && !r.At.Before(l.RequestedAt) && !r.At.After(now) {
		at = r.At.UTC()
	}
	actor := agentActor(a.ID)
	details := map[string]string{"lock_id": l.ID, "status": string(r.Status)}
	switch r.Status {
	case core.RemoteLockLocked:
		if r.BreakGlass == core.BreakGlassReady || r.BreakGlass == core.BreakGlassUnavailable {
			l.BreakGlass = r.BreakGlass
		}
		l.event(at, "locked", actor, errText)
		if l.Action == core.RemoteLockActionLock {
			l.Status, l.LockedAt, l.Error = core.RemoteLockLocked, &at, errText
		}
		// An unlock requested meanwhile stays "sent": the agent unlocks next.
	case core.RemoteLockUnlocked:
		if l.Status == core.RemoteLockUnlocked {
			return l.view(), nil // already recorded (a repeated report)
		}
		via := r.UnlockedVia
		switch {
		case via == core.RemoteUnlockViaBreakGlass:
			l.CodeUsed, l.BreakGlass = true, core.BreakGlassUsed
			details["unlocked_via"] = via
			s.audit(ctx, "remote_lock.break_glass_used", "device", l.DeviceID, map[string]string{"lock_id": l.ID})
		case l.Action == core.RemoteLockActionLock:
			via = core.RemoteUnlockViaLocal
		default:
			via = core.RemoteUnlockViaConsole
		}
		l.event(at, "unlocked", actor, via)
		l.Action, l.Status, l.UnlockedAt, l.UnlockedVia, l.Error = core.RemoteLockActionUnlock, core.RemoteLockUnlocked, &at, via, errText
		l.CodeUsed = true // a code never outlives its lock
	case core.RemoteLockFailed:
		if errText == "" {
			errText = "the agent reported a failure"
		}
		l.event(at, "failed", actor, errText)
		l.Status, l.Error = core.RemoteLockFailed, errText
		details["error"] = errText
	}
	if err := s.saveLock(ctx, l); err != nil {
		return nil, err
	}
	s.audit(ctx, "remote_lock.reported", "device", l.DeviceID, details)
	return l.view(), nil
}
