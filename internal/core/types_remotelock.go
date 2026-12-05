package core

import (
	"context"
	"time"
)

// Remote lock of agent-managed computers (GitHub issue #19).
//
// Windows MDM has no supported remote lock (Intune's is preview-only and
// the OMA-DM path answers 400 by design, see internal/windows/omadm/NOTES.md),
// so Ordinode locks Windows PCs through the Ordinode Agent: the agent signs
// every interactive session out, blocks interactive sign-in while locked and
// shows the admin's message on the sign-in screen. The model is
// platform-aware; only PlatformWindows is implemented (macOS uses the MDM
// DeviceLock command). See docs/remote-lock-windows.md.
//
// There is one lock record per device. A new lock request (after an unlock
// or a failure) replaces it with a new ID; the record keeps the history of
// the current lock. Every request and every agent report is audited.

// RemoteLockAction is what the console last asked for.
type RemoteLockAction string

const (
	RemoteLockActionLock   RemoteLockAction = "lock"
	RemoteLockActionUnlock RemoteLockAction = "unlock"
)

// RemoteLockStatus is where the last request stands.
type RemoteLockStatus string

const (
	// RemoteLockNone: the device was never locked (GET only).
	RemoteLockNone RemoteLockStatus = "none"
	// RemoteLockSent: the request waits for the agent (its next check,
	// about every 2 minutes; DeliveredAt is set once the agent fetched it).
	RemoteLockSent     RemoteLockStatus = "sent"
	RemoteLockLocked   RemoteLockStatus = "locked"
	RemoteLockUnlocked RemoteLockStatus = "unlocked"
	// RemoteLockFailed: the agent could not apply the request (Error).
	// A failed lock was rolled back by the agent; lock again to retry.
	RemoteLockFailed RemoteLockStatus = "failed"
)

// How a computer was unlocked (RemoteLock.UnlockedVia).
const (
	RemoteUnlockViaConsole    = "console"     // Unlock from the console
	RemoteUnlockViaBreakGlass = "break_glass" // one-time unlock code at the sign-in screen
	RemoteUnlockViaLocal      = "local"       // on the computer (agent reinstall or uninstall)
)

// Break-glass state reported by the agent (RemoteLock.BreakGlass).
const (
	BreakGlassReady       = "ready"       // the unlock code works at the sign-in screen
	BreakGlassUnavailable = "unavailable" // the agent could not set it up (see Error)
	BreakGlassUsed        = "used"
)

// RemoteLockAccount is the local account whose password is the one-time
// unlock code (break-glass, see docs/remote-lock-windows.md). Signing in as
// .\OrdinodeUnlock with the code unlocks the computer offline.
const RemoteLockAccount = "OrdinodeUnlock"

// RemoteLockSettingPrefix + device ID is the settings document holding a
// device's lock (internal/agentapi). Core reads it to refuse deleting a
// locked device and clears it when the device is deleted.
const RemoteLockSettingPrefix = "agent.remote_lock."

// MinRemoteLockAgentVersion is the first Windows agent that can lock.
const MinRemoteLockAgentVersion = "2.3.0"

// Limits of a lock request.
const (
	MaxRemoteLockMessage = 500
	MaxRemoteLockReason  = 500
	MaxRemoteLockHistory = 50
)

// DefaultRemoteLockMessage is shown on the sign-in screen when the admin
// leaves the message empty.
const DefaultRemoteLockMessage = "This computer has been locked by your IT department. Please contact IT support."

// RemoteLock is the lock state of one device. The unlock code is never part
// of it (RemoteLockService.RevealUnlockCode).
type RemoteLock struct {
	ID       string           `json:"id"`
	DeviceID string           `json:"device_id"`
	Platform Platform         `json:"platform"`
	Action   RemoteLockAction `json:"action"`
	Status   RemoteLockStatus `json:"status"`
	// Message is shown on the sign-in screen while locked.
	Message     string     `json:"message"`
	LockedBy    string     `json:"locked_by"` // actor of the lock request
	LockReason  string     `json:"lock_reason"`
	RequestedAt time.Time  `json:"requested_at"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"` // the agent fetched the current request
	LockedAt    *time.Time `json:"locked_at,omitempty"`    // the agent reported "locked"

	UnlockRequestedBy string     `json:"unlock_requested_by,omitempty"`
	UnlockReason      string     `json:"unlock_reason,omitempty"`
	UnlockRequestedAt *time.Time `json:"unlock_requested_at,omitempty"`
	UnlockedAt        *time.Time `json:"unlocked_at,omitempty"`
	UnlockedVia       string     `json:"unlocked_via,omitempty"`

	// BreakGlass: "" until the agent reports, then ready / unavailable / used.
	BreakGlass string `json:"break_glass,omitempty"`
	// CodeAvailable: an unlock code exists for this lock and was not used.
	CodeAvailable bool `json:"code_available"`
	// CodesEncrypted: unlock codes are stored encrypted on the server
	// (MDM_SECRETS_KEYS). Set on every response, never stored.
	CodesEncrypted bool `json:"codes_encrypted"`
	// KeptCode: the lock was forgotten and its unlock code is kept (until
	// KeptUntil, or until an admin deletes it) for a PC that may come back
	// still locked. Status is "none" then.
	KeptCode  bool       `json:"kept_code,omitempty"`
	KeptUntil *time.Time `json:"kept_until,omitempty"`
	Error     string     `json:"error,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
	// History of this lock, oldest first (at most MaxRemoteLockHistory).
	History []RemoteLockEvent `json:"history,omitempty"`
}

// Engaged reports whether the computer is (or may be) locked or about to
// be: a lock that is queued or applied, or an unlock that the computer has
// not confirmed. While engaged, the device and its agent must not be deleted
// or revoked: the agent could no longer receive the unlock and the PC would
// stay locked (only break-glass or a reinstall would free it).
func (l *RemoteLock) Engaged() bool {
	if l == nil || l.ID == "" {
		return false
	}
	switch l.Action {
	case RemoteLockActionLock:
		return l.Status == RemoteLockSent || l.Status == RemoteLockLocked
	case RemoteLockActionUnlock:
		return l.Status == RemoteLockSent || l.Status == RemoteLockFailed
	}
	return false
}

// ErrRemoteLockEngaged explains why a device or agent cannot be removed.
func ErrRemoteLockEngaged(name string) error {
	return Publicf(ErrConflict, "%s is remote-locked (or an unlock is not confirmed yet): unlock it in the console and wait until it reports unlocked, then try again", name)
}

// RemoteLockEvent is one step of a lock's history.
type RemoteLockEvent struct {
	At     time.Time `json:"at"`
	Event  string    `json:"event"` // lock_requested, unlock_requested, delivered, locked, unlocked, failed, code_revealed, ...
	Actor  string    `json:"actor,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// RemoteLockRequest is the body of POST /devices/{id}/remote-lock.
type RemoteLockRequest struct {
	// Message is shown on the sign-in screen ("" -> DefaultRemoteLockMessage).
	Message string `json:"message"`
	// Reason is required and goes to the audit log.
	Reason string `json:"reason"`
	// ConfirmName must equal the computer's name (case-insensitive): the
	// console makes the admin type it.
	ConfirmName string `json:"confirm_name"`
}

// RemoteUnlockRequest is the body of POST /devices/{id}/remote-lock/unlock.
type RemoteUnlockRequest struct {
	Reason string `json:"reason"` // required
}

// RemoteLockCode is the break-glass unlock code of the current lock.
type RemoteLockCode struct {
	LockID  string `json:"lock_id"`
	Code    string `json:"code"`
	Account string `json:"account"` // sign in as .\<Account> with Code as the password
	// CodeAgentID is the agent the current code was delivered to ("" not yet).
	CodeAgentID string `json:"code_agent_id,omitempty"`
	// Previous are the codes of agents this lock was delivered to before
	// (another agent of the device asked: reinstall, device-bound enrollment).
	// The computer may still have one of them: the replaced agent keeps
	// enforcing until it is unlocked, so try these too. Newest first.
	Previous []RemoteLockPreviousCode `json:"previous,omitempty"`
	// Forgotten: the lock was forgotten (Forget); the code is kept for a PC
	// that may still be locked.
	Forgotten bool `json:"forgotten,omitempty"`
}

// RemoteLockPreviousCode is a code delivered to an agent that was replaced.
type RemoteLockPreviousCode struct {
	Code      string    `json:"code"`
	AgentID   string    `json:"agent_id"`
	RotatedAt time.Time `json:"rotated_at"`
}

// RemoteLockKept is a forgotten lock whose unlock code is kept (GET
// agents/kept-unlock-codes). The device may have been deleted.
type RemoteLockKept struct {
	DeviceID      string     `json:"device_id"`
	DeviceName    string     `json:"device_name,omitempty"` // "" when the device record is gone
	DeviceDeleted bool       `json:"device_deleted"`
	LockID        string     `json:"lock_id"`
	ForgottenAt   *time.Time `json:"forgotten_at,omitempty"`
	KeptUntil     *time.Time `json:"kept_until,omitempty"`
}

// RemoteLockForgetRequest is the body of POST .../remote-lock/forget.
type RemoteLockForgetRequest struct {
	Reason      string `json:"reason"`       // required
	ConfirmName string `json:"confirm_name"` // the computer name, typed by the admin
}

// AgentLockInstruction is GET PathAgentLock: what the agent must do.
type AgentLockInstruction struct {
	Action  string `json:"action"` // "lock", "unlock" or "none"
	ID      string `json:"id,omitempty"`
	Message string `json:"message,omitempty"`
	// UnlockCode is sent only with "lock" when the agent has not applied
	// this lock yet (?applied= differs): it becomes the password of the
	// one-time RemoteLockAccount. Never logged.
	UnlockCode string `json:"unlock_code,omitempty"`
}

// AgentLockReport is POST PathAgentLock/{id}/result.
type AgentLockReport struct {
	Status      RemoteLockStatus `json:"status"`                 // locked, unlocked or failed
	UnlockedVia string           `json:"unlocked_via,omitempty"` // with unlocked
	BreakGlass  string           `json:"break_glass,omitempty"`  // with locked: ready or unavailable
	Error       string           `json:"error,omitempty"`
	// At is when it happened on the computer (a break-glass unlock may be
	// reported long after it happened offline). Clamped by the server.
	At *time.Time `json:"at,omitempty"`
}

// RemoteLockService locks agent-managed computers. Admin side: RemoteLock,
// Lock, Unlock, RevealUnlockCode. Agent side: Instruction, Report.
type RemoteLockService interface {
	// RemoteLock returns the device's lock (Status RemoteLockNone when it
	// was never locked). ErrNotFound for an unknown device.
	RemoteLock(ctx context.Context, deviceID string) (*RemoteLock, error)
	// Lock requests a lock. created=false when the device is already
	// locked or being locked (idempotent: the existing lock is returned).
	// ErrInvalid: not a Windows computer, missing reason, wrong
	// confirmation name. ErrConflict: no active agent.
	Lock(ctx context.Context, deviceID string, req RemoteLockRequest) (lock *RemoteLock, created bool, err error)
	// Unlock requests an unlock (idempotent). ErrConflict when the device
	// is not locked.
	Unlock(ctx context.Context, deviceID string, req RemoteUnlockRequest) (*RemoteLock, error)
	// Forget drops the lock record of a computer that will not come back,
	// after an unlock was requested (ErrConflict otherwise), so that the
	// device and its agent can be deleted. Audited.
	// The response carries the unlock code(s) (audited as revealed): the
	// admin keeps them for a PC that comes back still locked.
	Forget(ctx context.Context, deviceID string, req RemoteLockForgetRequest) (*RemoteLockCode, error)
	// DeleteKeptCode deletes the kept code of a forgotten lock (tombstone)
	// before its retention ends. Audited remote_lock.tombstone_deleted;
	// ErrNotFound when there is none. Works for a deleted device too.
	DeleteKeptCode(ctx context.Context, deviceID string, req RemoteUnlockRequest) error
	// KeptCodes lists the forgotten locks whose code is kept (never the codes).
	KeptCodes(ctx context.Context) ([]RemoteLockKept, error)
	// RevealUnlockCode returns the break-glass code (audited).
	// ErrConflict when there is no usable code.
	RevealUnlockCode(ctx context.Context, deviceID string) (*RemoteLockCode, error)

	// Instruction tells an agent what to do; applied is the lock ID the
	// agent has applied ("" for none).
	Instruction(ctx context.Context, agentID, applied string) (*AgentLockInstruction, error)
	// Report records the agent's result for lockID. Returns nil (no error)
	// for a report about a lock the server no longer tracks.
	Report(ctx context.Context, agentID, lockID string, r AgentLockReport) (*RemoteLock, error)
}
