package agentapi

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Remote lock through the Ordinode Agent (GitHub issue #19,
// docs/remote-lock-windows.md). *Service implements core.RemoteLockService.
//
// State: one settings document per device (core.RemoteLockSettingPrefix +
// device ID) holding the current lock, its history and the break-glass
// unlock code. The code is generated here (crypto/rand) and stored sealed
// with AES-256-GCM (ServiceConfig.Secrets, AAD = device ID + lock ID) or, when
// no key is configured, in clear text (the console says so). It is shown to
// admins only through RevealUnlockCode (audited), sent to one agent only
// while that agent has not applied the lock yet (another agent asking gets a
// new code: remote_lock.code_rotated), and cleared once the lock ends. On the
// computer it only exists as the password hash of the one-time local account
// core.RemoteLockAccount.
//
// The agent polls Instruction (desired state) and reports with Report;
// both are idempotent so an agent that lost a response, was reinstalled or
// was offline converges.
//
// While a lock is engaged (core.RemoteLock.Engaged) the device (core) and
// its active agent (Revoke, Delete, RejectLink) cannot be removed: the PC
// would never get its unlock. Forget is the way out for a PC that
// will never come back.

var _ core.RemoteLockService = (*Service)(nil)

const remoteLockSettingPrefix = core.RemoteLockSettingPrefix

// storedLock is the persisted form (the code never leaves through
// core.RemoteLock).
type storedLock struct {
	core.RemoteLock
	// Code is the unlock code in clear text, only when no secrets key is
	// configured; SealedCode otherwise.
	Code       string             `json:"code,omitempty"`
	SealedCode *core.SealedSecret `json:"sealed_code,omitempty"`
	CodeUsed   bool               `json:"code_used,omitempty"`
	// CodeAgentID is the agent the code was delivered to.
	CodeAgentID string `json:"code_agent_id,omitempty"`
}

func (l *storedLock) hasCode() bool { return l.Code != "" || l.SealedCode != nil }

func (l *storedLock) clearCode() { l.Code, l.SealedCode = "", nil }

func (l *storedLock) codeAAD() []byte {
	return []byte("remote-lock-code\x00" + l.DeviceID + "\x00" + l.ID)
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

// setNewCode generates a code for l and stores it (sealed when possible).
func (s *Service) setNewCode(l *storedLock) error {
	code, err := newUnlockCode()
	if err != nil {
		return err
	}
	l.clearCode()
	l.CodeUsed = false
	if s.cfg.Secrets == nil {
		l.Code = code
		return nil
	}
	sealed, err := s.cfg.Secrets.Seal([]byte(code), l.codeAAD())
	if err != nil {
		return err
	}
	l.SealedCode = sealed
	return nil
}

// code returns l's code in clear text. changed=true when l was re-sealed
// (older key, or a clear-text code now that a key is configured): save it.
func (s *Service) code(l *storedLock) (code string, changed bool, err error) {
	switch {
	case l.SealedCode != nil:
		if s.cfg.Secrets == nil {
			return "", false, errConflict("the unlock code is encrypted but no secrets key is configured (MDM_SECRETS_KEYS)")
		}
		p, reseal, err := s.cfg.Secrets.Open(l.SealedCode, l.codeAAD())
		if err != nil {
			if errors.Is(err, core.ErrSecretKeyUnknown) {
				return "", false, errConflict("the unlock code is encrypted with a key that is no longer configured (MDM_SECRETS_KEYS)")
			}
			return "", false, err
		}
		code = string(p)
		if reseal {
			if l.SealedCode, err = s.cfg.Secrets.Seal(p, l.codeAAD()); err != nil {
				return "", false, err
			}
			changed = true
		}
		return code, changed, nil
	case l.Code != "":
		code = l.Code
		if s.cfg.Secrets != nil {
			sealed, err := s.cfg.Secrets.Seal([]byte(code), l.codeAAD())
			if err != nil {
				return "", false, err
			}
			l.Code, l.SealedCode, changed = "", sealed, true
		}
		return code, changed, nil
	}
	return "", false, errConflict("there is no unlock code")
}

func (s *Service) loadLock(ctx context.Context, deviceID string) (*storedLock, error) {
	var l storedLock
	found, err := s.getSetting(ctx, remoteLockSettingPrefix+deviceID, &l)
	if err != nil || !found || l.ID == "" { // "null": cleared by a device delete or Forget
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
func (s *Service) view(l *storedLock) *core.RemoteLock {
	v := l.RemoteLock
	v.CodeAvailable = l.codeUsable()
	v.CodesEncrypted = s.cfg.Secrets != nil
	v.History = append([]core.RemoteLockEvent(nil), l.History...)
	return &v
}

// codeUsable: the code can still unlock the computer — the lock is queued
// or applied, or an unlock is not confirmed yet (an offline PC never gets
// the console unlock: the code is then the user's way out).
func (l *storedLock) codeUsable() bool {
	if !l.hasCode() || l.CodeUsed {
		return false
	}
	switch l.Action {
	case core.RemoteLockActionLock:
		return l.Status == core.RemoteLockSent || l.Status == core.RemoteLockLocked
	case core.RemoteLockActionUnlock:
		return l.Status == core.RemoteLockSent || l.Status == core.RemoteLockFailed
	}
	return false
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

// versionAtLeast compares dotted numeric versions ("2.3.0" >= "2.3").
// Anything unparsable is "too old".
func versionAtLeast(v, min string) bool {
	parse := func(s string) ([]int, bool) {
		parts := strings.Split(strings.TrimSpace(s), ".")
		out := make([]int, 0, len(parts))
		for _, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 {
				return nil, false
			}
			out = append(out, n)
		}
		return out, len(out) > 0
	}
	a, ok := parse(v)
	b, _ := parse(min)
	if !ok {
		return false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return true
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
		if act[i].Platform != core.PlatformWindows {
			continue
		}
		if !versionAtLeast(act[i].AgentVersion, core.MinRemoteLockAgentVersion) {
			return nil, nil, errConflict("the Ordinode Agent on %s is version %q; remote lock needs %s or later (reinstall the agent)",
				lockConfirmName(d), act[i].AgentVersion, core.MinRemoteLockAgentVersion)
		}
		return d, &act[i], nil
	}
	return nil, nil, errConflict("%s has no active Ordinode Agent", lockConfirmName(d))
}

// bidiControls are stripped from text shown on the sign-in screen (they
// could make the message read differently from what was audited).
var bidiControls = strings.NewReplacer(
	"‪", "", "‫", "", "‬", "", "‭", "", "‮", "",
	"⁦", "", "⁧", "", "⁨", "", "⁩", "")

// lockText validates a request text: at most max characters (not bytes,
// like the console and OpenAPI), control and bidi override characters
// removed. multiline keeps line breaks.
func lockText(field, in string, max int, multiline bool) (string, error) {
	if !utf8.ValidString(in) {
		return "", invalidf("%s is not valid UTF-8", field)
	}
	in = bidiControls.Replace(in)
	var out string
	if multiline {
		out = cleanBody(in, len(in)+1)
	} else {
		out = cleanString(in, len(in)+1)
	}
	if n := utf8.RuneCountInString(out); n > max {
		return "", invalidf("%s is too long (%d characters, at most %d)", field, n, max)
	}
	return out, nil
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
		return &core.RemoteLock{DeviceID: d.ID, Platform: d.Platform, Status: core.RemoteLockNone, CodesEncrypted: s.cfg.Secrets != nil}, nil
	}
	return s.view(l), nil
}

// Lock implements core.RemoteLockService.
func (s *Service) Lock(ctx context.Context, deviceID string, req core.RemoteLockRequest) (*core.RemoteLock, bool, error) {
	reason, err := lockText("reason", req.Reason, core.MaxRemoteLockReason, false)
	if err != nil {
		return nil, false, err
	}
	if reason == "" {
		return nil, false, invalidf("a reason is required")
	}
	message, err := lockText("message", req.Message, core.MaxRemoteLockMessage, true)
	if err != nil {
		return nil, false, err
	}
	if message == "" {
		message = core.DefaultRemoteLockMessage
	}
	if s.cfg.Secrets == nil && s.cfg.RequireSealedCodes {
		return nil, false, errConflict("remote lock is disabled until a secrets key is configured (MDM_SECRETS_KEYS; MDM_SECRETS_REQUIRED is on)")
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
		return s.view(prev), false, nil
	}
	l := &storedLock{RemoteLock: core.RemoteLock{
		ID: s.cfg.IDs.NewID(), DeviceID: d.ID, Platform: d.Platform,
		Action: core.RemoteLockActionLock, Status: core.RemoteLockSent,
		Message: message, LockedBy: actor, LockReason: reason, RequestedAt: now,
	}}
	if err := s.setNewCode(l); err != nil {
		return nil, false, err
	}
	l.event(now, "lock_requested", actor, reason)
	if err := s.saveLock(ctx, l); err != nil {
		return nil, false, err
	}
	s.audit(ctx, "remote_lock.lock", "device", d.ID, map[string]string{"lock_id": l.ID, "reason": reason,
		"agent_id": a.ID, "message": message})
	return s.view(l), true, nil
}

// Unlock implements core.RemoteLockService.
func (s *Service) Unlock(ctx context.Context, deviceID string, req core.RemoteUnlockRequest) (*core.RemoteLock, error) {
	reason, err := lockText("reason", req.Reason, core.MaxRemoteLockReason, false)
	if err != nil {
		return nil, err
	}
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
	details := map[string]string{"lock_id": l.ID, "reason": reason}
	switch {
	case l.Action == core.RemoteLockActionUnlock:
		// Idempotent: already unlocked or being unlocked.
		l.event(now, "unlock_repeated", actor, reason)
		details["repeated"] = "true"
	case l.Status == core.RemoteLockSent && l.DeliveredAt == nil:
		// The agent never fetched the lock (Instruction marks delivery
		// under the same mutex): nothing to undo on the computer.
		l.Action, l.Status, l.Error = core.RemoteLockActionUnlock, core.RemoteLockUnlocked, ""
		l.UnlockRequestedBy, l.UnlockReason, l.UnlockRequestedAt = actor, reason, &now
		l.UnlockedAt, l.UnlockedVia = &now, core.RemoteUnlockViaConsole
		l.CodeUsed = true
		l.clearCode()
		l.event(now, "unlocked", actor, "never delivered")
		details["never_delivered"] = "true"
	default:
		l.Action, l.Status, l.Error = core.RemoteLockActionUnlock, core.RemoteLockSent, ""
		l.UnlockRequestedBy, l.UnlockReason, l.UnlockRequestedAt = actor, reason, &now
		l.DeliveredAt = nil
		l.event(now, "unlock_requested", actor, reason)
	}
	if err := s.saveLock(ctx, l); err != nil {
		return nil, err
	}
	s.audit(ctx, "remote_lock.unlock", "device", d.ID, details)
	return s.view(l), nil
}

// Forget implements core.RemoteLockService: it drops the lock
// record of a computer that will not come back (lost for good), so that its
// device record and agent can be deleted. Allowed only after an unlock was
// requested (or a failed lock). If the computer ever checks in again it is
// told to unlock (Instruction: untracked lock). Audited remote_lock.forgotten.
func (s *Service) Forget(ctx context.Context, deviceID string, req core.RemoteUnlockRequest) error {
	reason, err := lockText("reason", req.Reason, core.MaxRemoteLockReason, false)
	if err != nil {
		return err
	}
	if reason == "" {
		return invalidf("a reason is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	l, err := s.loadLock(ctx, d.ID)
	if err != nil {
		return err
	}
	if l == nil {
		return nil
	}
	if l.Action != core.RemoteLockActionUnlock && l.Status != core.RemoteLockFailed {
		return errConflict("request an unlock of %s first", lockConfirmName(d))
	}
	if err := s.cfg.Store.PutSetting(ctx, remoteLockSettingPrefix+d.ID, []byte("null"), s.now()); err != nil {
		return err
	}
	s.audit(ctx, "remote_lock.forgotten", "device", d.ID, map[string]string{"lock_id": l.ID, "reason": reason, "status": string(l.Status)})
	return nil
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
	code, _, err := s.code(l)
	if err != nil {
		return nil, err
	}
	now := s.now()
	actor := core.ActorFromContext(ctx)
	l.event(now, "code_revealed", actor, "")
	if err := s.saveLock(ctx, l); err != nil { // also stores a re-sealed code
		return nil, err
	}
	s.audit(ctx, "remote_lock.code_revealed", "device", d.ID, map[string]string{"lock_id": l.ID})
	return &core.RemoteLockCode{LockID: l.ID, Code: code, Account: core.RemoteLockAccount}, nil
}

// lockEngagedFor returns core.ErrRemoteLockEngaged when deviceID's lock is
// engaged. Caller holds s.mu.
func (s *Service) lockEngagedFor(ctx context.Context, deviceID string) error {
	l, err := s.loadLock(ctx, deviceID)
	if err != nil {
		return err
	}
	if l == nil || !l.Engaged() {
		return nil
	}
	name := deviceID
	if d, err := s.cfg.Store.GetDevice(ctx, deviceID); err == nil {
		name = lockConfirmName(d)
	}
	return core.ErrRemoteLockEngaged(name)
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
			// device record was deleted and re-created, the lock was
			// forgotten or replaced): release it rather than lock it forever.
			return &core.AgentLockInstruction{Action: "unlock", ID: applied}, nil
		}
		return none, nil
	}
	now := s.now()
	dirty := false
	var out *core.AgentLockInstruction
	switch {
	case l.Action == core.RemoteLockActionLock && (l.Status == core.RemoteLockSent || l.Status == core.RemoteLockLocked) && !l.CodeUsed:
		out = &core.AgentLockInstruction{Action: "lock", ID: l.ID, Message: l.Message}
		if applied != l.ID && l.hasCode() {
			if l.CodeAgentID != "" && l.CodeAgentID != a.ID {
				// Another agent (reinstall, a new enrollment linked to this
				// device) asks for the code: it gets a new one, so a code is
				// only ever known to one agent.
				prevAgent := l.CodeAgentID
				if err := s.setNewCode(l); err != nil {
					return nil, err
				}
				l.BreakGlass = ""
				l.event(now, "code_rotated", agentActor(a.ID), "previous agent "+prevAgent)
				s.audit(ctx, "remote_lock.code_rotated", "device", l.DeviceID, map[string]string{"lock_id": l.ID,
					"agent_id": a.ID, "previous_agent_id": prevAgent})
				dirty = true
			}
			code, changed, err := s.code(l)
			if err != nil {
				return nil, err
			}
			out.UnlockCode = code
			if l.CodeAgentID != a.ID {
				l.CodeAgentID = a.ID
				dirty = true
			}
			dirty = dirty || changed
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
		l.DeliveredAt = &now
		l.event(now, "delivered", agentActor(a.ID), out.Action)
		dirty = true
	}
	if dirty {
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
			return s.view(l), nil // already recorded (a repeated report)
		}
		via := r.UnlockedVia
		switch {
		case via == core.RemoteUnlockViaBreakGlass:
			l.BreakGlass = core.BreakGlassUsed
			details["unlocked_via"] = via
			s.audit(ctx, "remote_lock.break_glass_used", "device", l.DeviceID, map[string]string{"lock_id": l.ID})
		case l.Action == core.RemoteLockActionLock:
			via = core.RemoteUnlockViaLocal
		default:
			via = core.RemoteUnlockViaConsole
		}
		l.event(at, "unlocked", actor, via)
		l.Action, l.Status, l.UnlockedAt, l.UnlockedVia, l.Error = core.RemoteLockActionUnlock, core.RemoteLockUnlocked, &at, via, errText
		// The lock is over: the code is used up and forgotten.
		l.CodeUsed = true
		l.clearCode()
	case core.RemoteLockFailed:
		if errText == "" {
			errText = "the agent reported a failure"
		}
		l.event(at, "failed", actor, errText)
		l.Status, l.Error = core.RemoteLockFailed, errText
		if l.Action == core.RemoteLockActionLock {
			// The agent rolled the lock back: the code is useless. (A failed
			// UNLOCK keeps it: the PC is still locked and the code is the
			// user's way out.)
			l.CodeUsed = true
			l.clearCode()
		}
		details["error"] = errText
	}
	if err := s.saveLock(ctx, l); err != nil {
		return nil, err
	}
	s.audit(ctx, "remote_lock.reported", "device", l.DeviceID, details)
	return s.view(l), nil
}
