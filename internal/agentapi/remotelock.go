package agentapi

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"regexp"
	"sort"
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

// Remote lock errors are shown to admins as they are (core.PublicError).
func lockConflict(format string, a ...any) error { return core.Publicf(core.ErrConflict, format, a...) }
func lockInvalid(format string, a ...any) error  { return core.Publicf(core.ErrInvalid, format, a...) }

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
	// PreviousCodes: codes of agents replaced while the lock was active
	// (newest first, at most maxPreviousCodes); revealed with the current one.
	PreviousCodes []previousCode `json:"previous_codes,omitempty"`
	// CodeUnreadable: the code could not be decrypted (key removed); the
	// lock is delivered without it. Audited once.
	CodeUnreadable bool `json:"code_unreadable,omitempty"`
	// Forgotten marks a tombstone (Forget): no lock for every purpose but
	// RevealUnlockCode, which still returns the kept code.
	Forgotten   bool       `json:"forgotten,omitempty"`
	ForgottenAt *time.Time `json:"forgotten_at,omitempty"`
}

// previousCode is a code delivered to an agent that was replaced.
type previousCode struct {
	Code       string             `json:"code,omitempty"`
	SealedCode *core.SealedSecret `json:"sealed_code,omitempty"`
	AgentID    string             `json:"agent_id"`
	RotatedAt  time.Time          `json:"rotated_at"`
}

const maxPreviousCodes = 3

func (l *storedLock) hasCode() bool { return l.Code != "" || l.SealedCode != nil }

func (l *storedLock) clearCode() { l.Code, l.SealedCode, l.PreviousCodes = "", nil, nil }

// codeAAD binds a sealed code to its lock (lock IDs are unique; the device
// ID is not part of it because a lock moves with its agent between device
// records, core.MoveRemoteLock).
func (l *storedLock) codeAAD() []byte { return []byte("remote-lock-code\x00" + l.ID) }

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
// A code already delivered to an agent is kept in PreviousCodes: that agent's
// computer may still need it.
func (s *Service) setNewCode(l *storedLock, now time.Time) error {
	code, err := newUnlockCode()
	if err != nil {
		return err
	}
	if l.hasCode() && l.CodeAgentID != "" {
		prev := append([]previousCode{{Code: l.Code, SealedCode: l.SealedCode, AgentID: l.CodeAgentID, RotatedAt: now}}, l.PreviousCodes...)
		if len(prev) > maxPreviousCodes {
			prev = prev[:maxPreviousCodes]
		}
		l.PreviousCodes = prev
	}
	l.Code, l.SealedCode = "", nil
	l.CodeAgentID = ""
	l.CodeUnreadable = false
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
func (s *Service) code(l *storedLock) (string, bool, error) {
	return s.openCode(&l.Code, &l.SealedCode, l.codeAAD())
}

// previous returns the previous codes in clear text (unreadable ones skipped).
func (s *Service) previous(l *storedLock) ([]core.RemoteLockPreviousCode, bool) {
	var out []core.RemoteLockPreviousCode
	changed := false
	for i := range l.PreviousCodes {
		p := &l.PreviousCodes[i]
		c, ch, err := s.openCode(&p.Code, &p.SealedCode, l.codeAAD())
		if err != nil {
			continue
		}
		changed = changed || ch
		out = append(out, core.RemoteLockPreviousCode{Code: c, AgentID: p.AgentID, RotatedAt: p.RotatedAt})
	}
	return out, changed
}

// openCode opens one stored code (clear text or sealed), re-sealing it with
// the current key when needed (changed=true).
func (s *Service) openCode(plain *string, sealedP **core.SealedSecret, aad []byte) (code string, changed bool, err error) {
	sealed := *sealedP
	switch {
	case sealed != nil:
		if s.cfg.Secrets == nil {
			return "", false, lockConflict("the unlock code is encrypted but no secrets key is configured (MDM_SECRETS_KEYS)")
		}
		p, reseal, err := s.cfg.Secrets.Open(sealed, aad)
		if err != nil {
			if errors.Is(err, core.ErrSecretKeyUnknown) {
				return "", false, lockConflict("the unlock code is encrypted with a key that is no longer configured (MDM_SECRETS_KEYS)")
			}
			return "", false, err
		}
		code = string(p)
		if reseal {
			if *sealedP, err = s.cfg.Secrets.Seal(p, aad); err != nil {
				return "", false, err
			}
			changed = true
		}
		return code, changed, nil
	case *plain != "":
		code = *plain
		if s.cfg.Secrets != nil {
			ns, err := s.cfg.Secrets.Seal([]byte(code), aad)
			if err != nil {
				return "", false, err
			}
			*plain, *sealedP, changed = "", ns, true
		}
		return code, changed, nil
	}
	return "", false, lockConflict("there is no unlock code")
}

// loadLock returns deviceID's lock, nil when none ("null" after a device
// delete) or forgotten (tombstone, see loadRecord).
func (s *Service) loadLock(ctx context.Context, deviceID string) (*storedLock, error) {
	l, err := s.loadRecord(ctx, deviceID)
	if err != nil || l == nil || l.Forgotten {
		return nil, err
	}
	return l, nil
}

// loadRecord returns the record including a Forget tombstone.
func (s *Service) loadRecord(ctx context.Context, deviceID string) (*storedLock, error) {
	var l storedLock
	found, err := s.getSetting(ctx, remoteLockSettingPrefix+deviceID, &l)
	if err != nil || !found || l.ID == "" {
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
		return nil, nil, lockInvalid("remote lock through the Ordinode Agent is available for Windows computers only (lock Macs with the MDM lock command)")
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
			return nil, nil, lockConflict("the Ordinode Agent on %s is version %q; remote lock needs %s or later (reinstall the agent)",
				lockConfirmName(d), act[i].AgentVersion, core.MinRemoteLockAgentVersion)
		}
		return d, &act[i], nil
	}
	return nil, nil, lockConflict("%s has no active Ordinode Agent", lockConfirmName(d))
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
		return "", lockInvalid("%s is not valid UTF-8", field)
	}
	in = bidiControls.Replace(in)
	var out string
	if multiline {
		out = cleanBody(in, len(in)+1)
	} else {
		out = cleanString(in, len(in)+1)
	}
	if n := utf8.RuneCountInString(out); n > max {
		return "", lockInvalid("%s is too long (%d characters, at most %d)", field, n, max)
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
		out := &core.RemoteLock{DeviceID: d.ID, Platform: d.Platform, Status: core.RemoteLockNone, CodesEncrypted: s.cfg.Secrets != nil}
		if t, err := s.loadRecord(ctx, d.ID); err == nil && t != nil && t.Forgotten {
			out.KeptCode = true
			if t.ForgottenAt != nil {
				until := t.ForgottenAt.Add(s.tombstoneRetention())
				out.KeptUntil = &until
			}
		}
		return out, nil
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
		return nil, false, lockInvalid("a reason is required")
	}
	message, err := lockText("message", req.Message, core.MaxRemoteLockMessage, true)
	if err != nil {
		return nil, false, err
	}
	if message == "" {
		message = core.DefaultRemoteLockMessage
	}
	if s.cfg.Secrets == nil && s.cfg.RequireSealedCodes {
		return nil, false, lockConflict("remote lock is disabled until a secrets key is configured (MDM_SECRETS_KEYS; MDM_SECRETS_REQUIRED is on)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	d, a, err := s.lockableDevice(ctx, deviceID)
	if err != nil {
		return nil, false, err
	}
	if want := lockConfirmName(d); !strings.EqualFold(strings.TrimSpace(req.ConfirmName), want) {
		return nil, false, lockInvalid("type the computer name (%s) to confirm", want)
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
	if err := s.setNewCode(l, now); err != nil {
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
		return nil, lockInvalid("a reason is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	l, err := s.loadLock(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, lockConflict("%s is not locked", lockConfirmName(d))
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

// Forget implements core.RemoteLockService: for a computer that will not
// come back (lost for good) it stops waiting for the unlock so that the
// device record and agent can be deleted. Allowed only after an unlock was
// requested (or a failed lock) and with the computer name typed. The record
// becomes a tombstone that keeps the (sealed) codes: they are returned now
// (audited as revealed) and stay revealable through RevealUnlockCode, even
// after the device record is deleted. If the PC checks in again while its
// agent is still accepted it is told to unlock; after a device delete its
// agent is refused (401) and the PC releases the lock itself after 30 days
// of continuous 401 (docs/remote-lock-windows.md). Audited
// remote_lock.forgotten.
func (s *Service) Forget(ctx context.Context, deviceID string, req core.RemoteLockForgetRequest) (*core.RemoteLockCode, error) {
	reason, err := lockText("reason", req.Reason, core.MaxRemoteLockReason, false)
	if err != nil {
		return nil, err
	}
	if reason == "" {
		return nil, lockInvalid("a reason is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if want := lockConfirmName(d); !strings.EqualFold(strings.TrimSpace(req.ConfirmName), want) {
		return nil, lockInvalid("type the computer name (%s) to confirm", want)
	}
	l, err := s.loadLock(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, lockConflict("%s has no lock to forget", lockConfirmName(d))
	}
	if l.Action != core.RemoteLockActionUnlock && l.Status != core.RemoteLockFailed {
		return nil, lockConflict("request an unlock of %s first", lockConfirmName(d))
	}
	now := s.now()
	// Index first: a tombstone that the purge cannot find would keep its
	// code forever. If this fails, nothing changed and Forget can be retried.
	if err := s.indexTombstone(ctx, d.ID, now); err != nil {
		return nil, err
	}
	l.Forgotten, l.ForgottenAt = true, &now
	codes := s.codesOf(l)
	l.event(now, "forgotten", core.ActorFromContext(ctx), reason)
	if err := s.saveLock(ctx, l); err != nil {
		return nil, err
	}
	s.audit(ctx, "remote_lock.forgotten", "device", d.ID, map[string]string{"lock_id": l.ID, "reason": reason, "status": string(l.Status)})
	if codes != nil {
		s.audit(ctx, "remote_lock.code_revealed", "device", d.ID, map[string]string{"lock_id": l.ID, "when": "forget"})
	}
	return codes, nil
}

// codesOf returns l's current and previous codes (nil when there is none
// or none can be read). Saving l afterwards stores re-sealed values.
func (s *Service) codesOf(l *storedLock) *core.RemoteLockCode {
	out := &core.RemoteLockCode{LockID: l.ID, Account: core.RemoteLockAccount, CodeAgentID: l.CodeAgentID, Forgotten: l.Forgotten}
	if l.hasCode() && !l.CodeUsed {
		if c, _, err := s.code(l); err == nil {
			out.Code = c
		}
	}
	out.Previous, _ = s.previous(l)
	if out.Code == "" && len(out.Previous) == 0 {
		return nil
	}
	return out
}

// RevealUnlockCode implements core.RemoteLockService. It also answers for
// a forgotten lock, even when the device record was deleted meanwhile.
func (s *Service) RevealUnlockCode(ctx context.Context, deviceID string) (*core.RemoteLockCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	d, derr := s.cfg.Store.GetDevice(ctx, deviceID)
	if derr != nil && !errors.Is(derr, core.ErrNotFound) {
		return nil, derr
	}
	l, err := s.loadRecord(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if derr != nil && (l == nil || !l.Forgotten) {
		return nil, derr // unknown device and no tombstone
	}
	name := deviceID
	if d != nil {
		name = lockConfirmName(d)
	}
	if l == nil || (!l.Forgotten && !l.codeUsable()) {
		return nil, lockConflict("there is no usable unlock code for %s", name)
	}
	if !l.Forgotten && l.hasCode() {
		if _, _, err := s.code(l); err != nil {
			return nil, err // unreadable (key removed): say why
		}
	}
	out := s.codesOf(l)
	if out == nil {
		return nil, lockConflict("there is no usable unlock code for %s", name)
	}
	now := s.now()
	l.event(now, "code_revealed", core.ActorFromContext(ctx), "")
	if err := s.saveLock(ctx, l); err != nil { // also stores re-sealed codes
		return nil, err
	}
	s.audit(ctx, "remote_lock.code_revealed", "device", deviceID, map[string]string{"lock_id": l.ID})
	return out, nil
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
		return nil, lockInvalid("bad applied lock id")
	}
	none := &core.AgentLockInstruction{Action: "none"}
	if a.Platform != core.PlatformWindows {
		return none, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	l, err := s.loadLock(ctx, a.DeviceID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		if applied != "" {
			s.cfg.Log.Warn("agentapi: agent applies a lock this server does not track: telling it to unlock",
				"agent", a.ID, "device", a.DeviceID, "lock", applied)
			s.audit(ctx, "remote_lock.untracked_unlock", "device", a.DeviceID, map[string]string{"lock_id": applied, "agent_id": a.ID})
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
				// Another agent (reinstall, a device-bound enrollment) asks
				// for the code: it gets a new one, so a code is only ever
				// known to one agent. The old code stays revealable (labelled
				// "previous"): the replaced agent's computer may still be
				// locked with it.
				prevAgent := l.CodeAgentID
				if err := s.setNewCode(l, now); err != nil {
					return nil, err
				}
				l.BreakGlass = ""
				l.event(now, "code_rotated", agentActor(a.ID), "previous agent "+prevAgent)
				s.audit(ctx, "remote_lock.code_rotated", "device", l.DeviceID, map[string]string{"lock_id": l.ID,
					"agent_id": a.ID, "previous_agent_id": prevAgent})
				dirty = true
			}
			code, changed, err := s.code(l)
			switch {
			case err != nil:
				// Unreadable (key removed or wrong): deliver the lock without
				// break-glass rather than not at all.
				if !l.CodeUnreadable {
					l.CodeUnreadable = true
					l.event(now, "code_unreadable", agentActor(a.ID), err.Error())
					s.audit(ctx, "remote_lock.code_unreadable", "device", l.DeviceID, map[string]string{"lock_id": l.ID, "error": err.Error()})
					dirty = true
				}
				s.cfg.Log.Warn("agentapi: remote lock delivered without its unlock code", "lock", l.ID, "err", err)
			default:
				out.UnlockCode = code
				if l.CodeAgentID != a.ID {
					l.CodeAgentID = a.ID
					dirty = true
				}
				dirty = dirty || changed
			}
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
		return nil, lockInvalid("status must be locked, unlocked or failed")
	}
	errText := cleanString(r.Error, 500)
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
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

// SealStoredCodes is a one-time pass at server start: with a secrets key
// configured, it seals unlock codes still stored in clear text (locks
// created before the key existed) and re-seals codes of older keys with the
// current one, including tombstones of forgotten locks. Returns how many
// records it rewrote. Keep an old key in MDM_SECRETS_KEYS until this pass
// has run once with the new key first (and no "unknown key" warning is
// logged): codes sealed with a removed key cannot be read any more.
func (s *Service) SealStoredCodes(ctx context.Context) (int, error) {
	if s.cfg.Secrets == nil {
		return 0, nil
	}
	rewritten := 0
	for off := 0; ; off += core.MaxPageLimit {
		devs, err := s.cfg.Store.ListDevices(ctx, core.DeviceFilter{Platform: core.PlatformWindows, Page: core.Page{Limit: core.MaxPageLimit, Offset: off}})
		if err != nil {
			return rewritten, err
		}
		for i := range devs {
			changed, err := s.sealRecord(ctx, devs[i].ID)
			if err != nil {
				s.cfg.Log.Warn("agentapi: sealing the unlock codes of a lock failed", "device", devs[i].ID, "err", err)
				continue
			}
			if changed {
				rewritten++
			}
		}
		if len(devs) < core.MaxPageLimit {
			return rewritten, nil
		}
	}
}

func (s *Service) sealRecord(ctx context.Context, deviceID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	l, err := s.loadRecord(ctx, deviceID)
	if err != nil || l == nil {
		return false, err
	}
	changed := false
	if l.hasCode() {
		_, ch, err := s.code(l)
		if err != nil {
			return false, err
		}
		changed = ch
	}
	if _, ch := s.previous(l); ch {
		changed = true
	}
	if !changed {
		return false, nil
	}
	return true, s.saveLock(ctx, l)
}

// Tombstones of forgotten locks keep the unlock code for a PC that may come
// back still locked (a locked PC never unlocks itself). They are kept until
// an admin deletes them (DeleteKeptCode) or for TombstoneRetention (default
// one year), then purged (audited). The store cannot list settings, so the
// tombstones are indexed in settingRemoteLockTombstones (device ID ->
// forgotten at); the index is written before the tombstone, and repaired at
// start from the existing devices (RepairTombstoneIndex).
const (
	DefaultTombstoneRetention   = 365 * 24 * time.Hour
	settingRemoteLockTombstones = "agent.remote_lock_tombstones"
)

func (s *Service) tombstoneRetention() time.Duration {
	if s.cfg.TombstoneRetention > 0 {
		return s.cfg.TombstoneRetention
	}
	return DefaultTombstoneRetention
}

// DeleteKeptCode implements core.RemoteLockService.
func (s *Service) DeleteKeptCode(ctx context.Context, deviceID string, req core.RemoteUnlockRequest) error {
	reason, err := lockText("reason", req.Reason, core.MaxRemoteLockReason, false)
	if err != nil {
		return err
	}
	if reason == "" {
		return lockInvalid("a reason is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	l, err := s.loadRecord(ctx, deviceID)
	if err != nil {
		return err
	}
	if l == nil || !l.Forgotten {
		return core.ErrNotFound
	}
	if err := s.cfg.Store.PutSetting(ctx, remoteLockSettingPrefix+deviceID, []byte("null"), s.now()); err != nil {
		return err
	}
	s.unindexTombstone(ctx, deviceID)
	s.audit(ctx, "remote_lock.tombstone_deleted", "device", deviceID, map[string]string{"lock_id": l.ID, "reason": reason})
	return nil
}

// KeptCodes implements core.RemoteLockService (from the tombstone index).
func (s *Service) KeptCodes(ctx context.Context) ([]core.RemoteLockKept, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	idx := map[string]time.Time{}
	if _, err := s.getSetting(ctx, settingRemoteLockTombstones, &idx); err != nil {
		return nil, err
	}
	out := []core.RemoteLockKept{}
	for deviceID := range idx {
		l, err := s.loadRecord(ctx, deviceID)
		if err != nil {
			return nil, err
		}
		if l == nil || !l.Forgotten {
			continue
		}
		k := core.RemoteLockKept{DeviceID: deviceID, LockID: l.ID, ForgottenAt: l.ForgottenAt}
		if l.ForgottenAt != nil {
			until := l.ForgottenAt.Add(s.tombstoneRetention())
			k.KeptUntil = &until
		}
		if d, err := s.cfg.Store.GetDevice(ctx, deviceID); err == nil {
			k.DeviceName = lockConfirmName(d)
		} else if errors.Is(err, core.ErrNotFound) {
			k.DeviceDeleted = true
		} else {
			return nil, err
		}
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, nil
}

// unindexTombstone drops deviceID from the index (best effort: a stale
// entry is dropped by the next purge). Caller holds both mutexes.
func (s *Service) unindexTombstone(ctx context.Context, deviceID string) {
	idx := map[string]time.Time{}
	if _, err := s.getSetting(ctx, settingRemoteLockTombstones, &idx); err != nil {
		return
	}
	if _, ok := idx[deviceID]; ok {
		delete(idx, deviceID)
		_ = s.putSetting(ctx, settingRemoteLockTombstones, idx)
	}
}

// RepairTombstoneIndex (run at start, before the purge) drops index entries
// that no longer point at a tombstone (whether or not the device still
// exists; entries of deleted devices that do are purged by retention) and
// adds tombstones of existing devices missing from the index. Returns how
// many it added.
func (s *Service) RepairTombstoneIndex(ctx context.Context) (int, error) {
	if err := s.pruneTombstoneIndex(ctx); err != nil {
		return 0, err
	}
	added := 0
	for off := 0; ; off += core.MaxPageLimit {
		devs, err := s.cfg.Store.ListDevices(ctx, core.DeviceFilter{Platform: core.PlatformWindows, Page: core.Page{Limit: core.MaxPageLimit, Offset: off}})
		if err != nil {
			return added, err
		}
		for i := range devs {
			ok, err := s.repairTombstone(ctx, devs[i].ID)
			if err != nil {
				return added, err
			}
			if ok {
				added++
			}
		}
		if len(devs) < core.MaxPageLimit {
			return added, nil
		}
	}
}

func (s *Service) pruneTombstoneIndex(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	idx := map[string]time.Time{}
	if _, err := s.getSetting(ctx, settingRemoteLockTombstones, &idx); err != nil {
		return err
	}
	changed := false
	for deviceID := range idx {
		l, err := s.loadRecord(ctx, deviceID)
		if err != nil {
			return err
		}
		if l == nil || !l.Forgotten {
			delete(idx, deviceID)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.putSetting(ctx, settingRemoteLockTombstones, idx)
}

func (s *Service) repairTombstone(ctx context.Context, deviceID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	l, err := s.loadRecord(ctx, deviceID)
	if err != nil || l == nil || !l.Forgotten {
		return false, err
	}
	idx := map[string]time.Time{}
	if _, err := s.getSetting(ctx, settingRemoteLockTombstones, &idx); err != nil {
		return false, err
	}
	if _, ok := idx[deviceID]; ok {
		return false, nil
	}
	at := s.now()
	if l.ForgottenAt != nil {
		at = *l.ForgottenAt
	}
	return true, s.indexTombstone(ctx, deviceID, at)
}

// indexTombstone records a tombstone. Caller holds s.mu and LockRemoteLocks.
func (s *Service) indexTombstone(ctx context.Context, deviceID string, at time.Time) error {
	idx := map[string]time.Time{}
	if _, err := s.getSetting(ctx, settingRemoteLockTombstones, &idx); err != nil {
		return err
	}
	idx[deviceID] = at
	return s.putSetting(ctx, settingRemoteLockTombstones, idx)
}

// PurgeForgottenLocks deletes tombstones older than the retention
// (audited remote_lock.tombstone_purged). The server runs it at start and
// daily. Returns how many it purged.
func (s *Service) PurgeForgottenLocks(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	idx := map[string]time.Time{}
	if _, err := s.getSetting(ctx, settingRemoteLockTombstones, &idx); err != nil {
		return 0, err
	}
	now := s.now()
	purged, changed := 0, false
	for deviceID, at := range idx {
		if now.Sub(at) < s.tombstoneRetention() {
			continue
		}
		l, err := s.loadRecord(ctx, deviceID)
		if err != nil {
			return purged, err
		}
		if l != nil && l.Forgotten {
			if err := s.cfg.Store.PutSetting(ctx, remoteLockSettingPrefix+deviceID, []byte("null"), now); err != nil {
				return purged, err
			}
			purged++
			s.audit(ctx, "remote_lock.tombstone_purged", "device", deviceID, map[string]string{"lock_id": l.ID,
				"forgotten_at": at.UTC().Format(time.RFC3339)})
		}
		delete(idx, deviceID) // purged, or no longer a tombstone (a new lock)
		changed = true
	}
	if changed {
		if err := s.putSetting(ctx, settingRemoteLockTombstones, idx); err != nil {
			return purged, err
		}
	}
	return purged, nil
}
