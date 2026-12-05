package agentapi

// Security review (security review, sprint 2) of the remote lock: the scenarios of
// shield_lock_test.go turned into assertions, plus the fixes M3, M4 and the
// LOW items.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// lockedEnv returns an env whose PC applied a lock and reported it.
func lockedEnv(t *testing.T) (*lockEnv, string, string) {
	t.Helper()
	l := newLockEnv(t, core.PlatformWindows)
	lock, _, err := l.svc.Lock(adminCtx(), l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host})
	if err != nil {
		t.Fatal(err)
	}
	in := l.instruction("")
	if in.UnlockCode == "" {
		t.Fatal("no code delivered")
	}
	l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockLocked, BreakGlass: core.BreakGlassReady})
	return l, lock.ID, in.UnlockCode
}

// H1: the agent of a locked PC can be neither revoked nor deleted (it would
// never get the unlock); after the unlock is confirmed it can.
func TestReviewRevokeOrDeleteAgentWhileLocked(t *testing.T) {
	l, id, _ := lockedEnv(t)
	ctx := adminCtx()
	if err := l.svc.Revoke(ctx, l.agentID); !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "unlock it") {
		t.Fatalf("revoke while locked: %v", err)
	}
	if err := l.svc.Delete(ctx, l.agentID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("delete while locked: %v", err)
	}
	// The agent still works and gets the unlock.
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "found"}); err != nil {
		t.Fatal(err)
	}
	// Unlock requested but not confirmed: still blocked.
	if err := l.svc.Revoke(ctx, l.agentID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("revoke with the unlock pending: %v", err)
	}
	if in := l.instruction(id); in.Action != "unlock" {
		t.Fatalf("instruction = %+v", in)
	}
	l.report(id, core.AgentLockReport{Status: core.RemoteLockUnlocked})
	if err := l.svc.Revoke(ctx, l.agentID); err != nil {
		t.Fatalf("revoke after unlock: %v", err)
	}
	if err := l.svc.Delete(ctx, l.agentID); err != nil {
		t.Fatalf("delete after unlock: %v", err)
	}
}

// H1 / re-review M-a: a PC that will never come back: unlock, then forget
// (computer name typed). The codes are returned and kept in a tombstone that
// stays revealable even after the device record is deleted.
func TestReviewForgetLostComputer(t *testing.T) {
	l, id, code := lockedEnv(t)
	ctx := adminCtx()
	fr := func(reason, name string) (*core.RemoteLockCode, error) {
		return l.svc.Forget(ctx, l.deviceID, core.RemoteLockForgetRequest{Reason: reason, ConfirmName: name})
	}
	if _, err := fr("gone", l.host); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("forget while locked: %v", err)
	}
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "stolen, never back"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fr("", l.host); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("forget without reason: %v", err)
	}
	if _, err := fr("gone", "PC-Other"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("forget with the wrong name: %v", err)
	}
	got, err := fr("gone", strings.ToLower(l.host))
	if err != nil || got == nil || got.Code != code || !got.Forgotten {
		t.Fatalf("forget = %+v %v", got, err)
	}
	if st := l.state(); st.Status != core.RemoteLockNone {
		t.Fatalf("state after forget = %+v", st)
	}
	if len(l.audit.find("remote_lock.forgotten")) != 1 {
		t.Fatal("forget not audited")
	}
	// Still accepted agent: told to unlock (audited).
	if in := l.instruction(id); in.Action != "unlock" || in.ID != id {
		t.Fatalf("returning PC = %+v", in)
	}
	if len(l.audit.find("remote_lock.untracked_unlock")) == 0 {
		t.Fatal("untracked unlock not audited")
	}
	if err := l.svc.Revoke(ctx, l.agentID); err != nil {
		t.Fatalf("revoke after forget: %v", err)
	}
	// The device record goes away; the tombstone (and the code) stays.
	if err := l.store.DeleteDevice(context.Background(), l.deviceID); err != nil {
		t.Fatal(err)
	}
	again, err := l.svc.RevealUnlockCode(ctx, l.deviceID)
	if err != nil || again.Code != code || !again.Forgotten {
		t.Fatalf("reveal after delete = %+v %v", again, err)
	}
	if _, err := l.svc.RevealUnlockCode(ctx, "never-existed"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
}

// H1 (security review Testsecurity reviewDeleteDeviceWhileLocked): the device delete itself is
// refused in core (core.TestDeleteRemoteLockedDevice); a cleared record
// ("null") reads as "no lock" and a PC still applying it is released.
func TestReviewClearedRecord(t *testing.T) {
	l, id, _ := lockedEnv(t)
	l.store.settings[remoteLockSettingPrefix+l.deviceID] = []byte("null")
	if st := l.state(); st.Status != core.RemoteLockNone {
		t.Fatalf("state = %+v", st)
	}
	if _, err := l.svc.RevealUnlockCode(adminCtx(), l.deviceID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("reveal: %v", err)
	}
	if in := l.instruction(id); in.Action != "unlock" {
		t.Fatalf("instruction = %+v", in)
	}
}

// M3 (security review Testsecurity reviewRevokeThenNewAgentGetsCode): another agent linked to
// the device (reinstall with a device-bound token) gets a NEW code; the old
// one is never sent again.
func TestReviewCodeRotatesForAnotherAgent(t *testing.T) {
	l, id, first := lockedEnv(t)
	tok := l.token(core.CreateAgentTokenRequest{Description: "reinstall", DeviceID: l.deviceID})
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	req := enrollReq(tok, k, core.PlatformWindows, "WIN-SERIAL-1")
	req.AgentVersion = core.MinRemoteLockAgentVersion
	if c := do(t, l.client(nil), http.MethodPost, l.server.URL+core.PathAgentEnroll, req, &res); c != http.StatusCreated {
		t.Fatalf("enroll = %d", c)
	}
	if res.DeviceID != l.deviceID {
		t.Fatalf("new agent on %s, want %s", res.DeviceID, l.deviceID)
	}
	l2 := *l
	l2.agent = l.client(k.tlsCert(res.Certificate))
	in := l2.instruction("")
	if in.Action != "lock" || in.ID != id || in.UnlockCode == "" || in.UnlockCode == first {
		t.Fatalf("new agent got %+v (first code %s)", in, first)
	}
	if ev := l.audit.find("remote_lock.code_rotated"); len(ev) != 1 || ev[0].Details["agent_id"] != res.Agent.ID {
		t.Fatalf("rotation audit = %+v", ev)
	}
	c, err := l.svc.RevealUnlockCode(adminCtx(), l.deviceID)
	if err != nil || c.Code != in.UnlockCode || c.CodeAgentID != res.Agent.ID {
		t.Fatalf("revealed %v %v, want the new code", c, err)
	}
	// Re-review H1(a): the replaced agent's computer may still be locked with
	// the first code: it stays revealable, labelled with that agent.
	if len(c.Previous) != 1 || c.Previous[0].Code != first || c.Previous[0].AgentID != l.agentID {
		t.Fatalf("previous codes = %+v", c.Previous)
	}
	// The same (new) agent asking again gets the same code: no rotation.
	if again := l2.instruction(""); again.UnlockCode != in.UnlockCode {
		t.Fatal("code rotated for the same agent")
	}
	if n := len(l.audit.find("remote_lock.code_rotated")); n != 1 {
		t.Fatalf("rotations = %d", n)
	}
}

// M4: codes are cleared once a lock ends: unlocked, failed lock, never delivered.
func TestReviewCodeCleared(t *testing.T) {
	ctx := adminCtx()
	l := newLockEnv(t, core.PlatformWindows)
	lock, _, _ := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host})
	l.instruction("")
	l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockFailed, Error: "x"})
	if st, _ := l.svc.loadLock(ctx, l.deviceID); st.hasCode() {
		t.Fatal("code kept after a failed lock")
	}
	// Unlock before the agent ever fetched the lock: unlocked at once.
	lock2, _, _ := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r2", ConfirmName: l.host})
	un, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "mistake"})
	if err != nil || un.Status != core.RemoteLockUnlocked || un.ID != lock2.ID || un.CodeAvailable {
		t.Fatalf("undelivered unlock = %+v %v", un, err)
	}
	if st, _ := l.svc.loadLock(ctx, l.deviceID); st.hasCode() {
		t.Fatal("code kept after an undelivered lock was cancelled")
	}
	if in := l.instruction(""); in.Action != "none" {
		t.Fatalf("instruction = %+v", in)
	}
}

func sealerFor(t *testing.T, spec string) *core.SecretSealer {
	t.Helper()
	s, err := core.ParseSecretKeys(spec)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// Decision: unlock codes are sealed with AES-256-GCM when MDM_SECRETS_KEYS
// is set; key rotation re-seals; without a key they are stored in clear text
// and the API says so; MDM_SECRETS_REQUIRED refuses locks without a key.
func TestReviewSealedCodes(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
	l.svc.cfg.Secrets = sealerFor(t, "k1:"+key(1))
	lock, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host})
	if err != nil || !lock.CodesEncrypted {
		t.Fatalf("lock: %+v %v", lock, err)
	}
	c, err := l.svc.RevealUnlockCode(ctx, l.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	raw := l.store.settings[remoteLockSettingPrefix+l.deviceID]
	if bytes.Contains(raw, []byte(c.Code)) || !bytes.Contains(raw, []byte(`"key_id":"k1"`)) {
		t.Fatalf("stored record: %s", raw)
	}
	// A sealed code copied to another lock id does not open (AAD).
	st, _ := l.svc.loadLock(ctx, l.deviceID)
	moved := *st
	moved.ID = "other"
	if _, _, err := l.svc.code(&moved); err == nil {
		t.Fatal("sealed code opened under another lock id")
	}
	// Rotation: new key first; the next read re-seals with it.
	l.svc.cfg.Secrets = sealerFor(t, "k2:"+key(2)+",k1:"+key(1))
	if c2, err := l.svc.RevealUnlockCode(ctx, l.deviceID); err != nil || c2.Code != c.Code {
		t.Fatalf("after rotation: %v %v", c2, err)
	}
	if raw := l.store.settings[remoteLockSettingPrefix+l.deviceID]; !bytes.Contains(raw, []byte(`"key_id":"k2"`)) {
		t.Fatalf("not re-sealed: %s", raw)
	}
	if in := l.instruction(""); in.UnlockCode != c.Code {
		t.Fatalf("agent got %q", in.UnlockCode)
	}
	// Key removed from the configuration: the code cannot be read (409), no crash.
	l.svc.cfg.Secrets = sealerFor(t, "k3:"+key(3))
	if _, err := l.svc.RevealUnlockCode(ctx, l.deviceID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("unknown key: %v", err)
	}

	// No key: clear text, flagged; a clear-text code is sealed once a key appears.
	p := newLockEnv(t, core.PlatformWindows)
	plock, _, _ := p.svc.Lock(ctx, p.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: p.host})
	if plock.CodesEncrypted {
		t.Fatal("codes_encrypted without a key")
	}
	pc, _ := p.svc.RevealUnlockCode(ctx, p.deviceID)
	p.svc.cfg.Secrets = sealerFor(t, "k1:"+key(1))
	if again, _ := p.svc.RevealUnlockCode(ctx, p.deviceID); again.Code != pc.Code {
		t.Fatal("migrated code differs")
	}
	if raw := p.store.settings[remoteLockSettingPrefix+p.deviceID]; bytes.Contains(raw, []byte(pc.Code)) {
		t.Fatal("clear-text code not sealed after a key was configured")
	}

	// Required but missing: locks are refused.
	r := newLockEnv(t, core.PlatformWindows)
	r.svc.cfg.RequireSealedCodes = true
	if _, _, err := r.svc.Lock(ctx, r.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: r.host}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("required key missing: %v", err)
	}
}

// LOW: limits in characters (not bytes), bidi overrides stripped, old agents refused.
func TestReviewInputLimitsAndVersion(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
	long := strings.Repeat("é", 501)
	if _, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: long, ConfirmName: l.host}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("501-char reason: %v", err)
	}
	if _, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r", Message: long, ConfirmName: l.host}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("501-char message: %v", err)
	}
	ok500 := strings.Repeat("é", 500) // 1000 bytes, 500 characters: allowed
	lock, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: ok500, Message: "Call ‮TI‬ now⁦x⁩", ConfirmName: l.host})
	if err != nil {
		t.Fatalf("500 characters: %v", err)
	}
	if lock.Message != "Call TI nowx" || lock.LockReason != ok500 {
		t.Fatalf("message = %q", lock.Message)
	}

	for _, tc := range []struct {
		v  string
		ok bool
	}{{"2.3.0", true}, {"2.3", true}, {"2.10.0", true}, {"3.0.0", true}, {"2.2.9", false}, {"2.2.0", false}, {"", false}, {"2.3.0-beta", false}} {
		if got := versionAtLeast(tc.v, core.MinRemoteLockAgentVersion); got != tc.ok {
			t.Errorf("versionAtLeast(%q) = %v", tc.v, got)
		}
	}
	old := newLockEnv(t, core.PlatformWindows)
	a, _ := old.store.GetAgent(context.Background(), old.agentID)
	a.AgentVersion = "2.2.0"
	_ = old.store.UpdateAgent(context.Background(), a)
	_, _, err = old.svc.Lock(ctx, old.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: old.host})
	if !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "2.3.0") {
		t.Fatalf("old agent: %v", err)
	}
}

// Re-review H1(a) (security review2 Testsecurity review2ApproveLinkWhileLocked): approving a
// pending link onto a locked computer would revoke its agent: refused.
func TestReviewApproveLinkWhileLocked(t *testing.T) {
	l, id, _ := lockedEnv(t)
	tok := l.token(core.CreateAgentTokenRequest{Description: "unbound"})
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	req := enrollReq(tok, k, core.PlatformWindows, "WIN-SERIAL-1")
	req.AgentVersion = core.MinRemoteLockAgentVersion
	if c := do(t, l.client(nil), http.MethodPost, l.server.URL+core.PathAgentEnroll, req, &res); c != http.StatusCreated {
		t.Fatalf("enroll %d", c)
	}
	if res.DeviceID == l.deviceID {
		t.Fatal("expected a pending link on a placeholder")
	}
	if _, err := l.svc.ApproveLink(adminCtx(), res.Agent.ID, l.deviceID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("approve while locked: %v", err)
	}
	if in := l.instruction(id); in.Action != "lock" {
		t.Fatalf("the locked PC's agent lost the lock: %+v", in)
	}
	// After the unlock is confirmed, approval works.
	if _, err := l.svc.Unlock(adminCtx(), l.deviceID, core.RemoteUnlockRequest{Reason: "ok"}); err != nil {
		t.Fatal(err)
	}
	l.instruction(id)
	l.report(id, core.AgentLockReport{Status: core.RemoteLockUnlocked})
	if _, err := l.svc.ApproveLink(adminCtx(), res.Agent.ID, l.deviceID); err != nil {
		t.Fatalf("approve after unlock: %v", err)
	}
}

// Re-review H1(b): a lock applied through a placeholder device follows the
// agent when its link is approved (audited), instead of being dropped.
func TestReviewApproveLinkMovesLock(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
	// A second agent claims the serial: it reports to a placeholder.
	tok := l.token(core.CreateAgentTokenRequest{Description: "unbound"})
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	req := enrollReq(tok, k, core.PlatformWindows, "WIN-SERIAL-1")
	req.Hostname = "PC-Lab-2"
	req.AgentVersion = core.MinRemoteLockAgentVersion
	if c := do(t, l.client(nil), http.MethodPost, l.server.URL+core.PathAgentEnroll, req, &res); c != http.StatusCreated {
		t.Fatalf("enroll %d", c)
	}
	ph := &lockEnv{env: l.env, agent: l.client(k.tlsCert(res.Certificate)), deviceID: res.DeviceID, agentID: res.Agent.ID, host: "PC-Lab-2"}
	lock, _, err := ph.svc.Lock(ctx, ph.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: ph.host})
	if err != nil {
		t.Fatal(err)
	}
	code := ph.instruction("").UnlockCode
	ph.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockLocked})
	// The real device's own agent is unlocked: approve the placeholder agent onto it.
	if _, err := l.svc.ApproveLink(ctx, res.Agent.ID, l.deviceID); err != nil {
		t.Fatalf("approve: %v", err)
	}
	moved := l.state()
	if moved.ID != lock.ID || moved.Status != core.RemoteLockLocked {
		t.Fatalf("lock on the target = %+v", moved)
	}
	if len(l.audit.find("remote_lock.moved")) != 1 {
		t.Fatal("move not audited")
	}
	// The agent keeps its lock (no unlock), the code still opens (AAD = lock ID).
	if in := ph.instruction(lock.ID); in.Action != "lock" || in.ID != lock.ID {
		t.Fatalf("instruction after the move = %+v", in)
	}
	if c, err := l.svc.RevealUnlockCode(ctx, l.deviceID); err != nil || c.Code != code {
		t.Fatalf("code after the move: %+v %v", c, err)
	}
	if n := len(l.audit.find("remote_lock.untracked_unlock")); n != 0 {
		t.Fatalf("untracked unlocks = %d", n)
	}
}

// Re-review M-b: a code that cannot be decrypted no longer blocks the lock:
// it is delivered without the code (break-glass unavailable), audited once.
func TestReviewUnreadableCodeStillLocks(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
	l.svc.cfg.Secrets = sealerFor(t, "k1:"+key(1))
	lock, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host})
	if err != nil {
		t.Fatal(err)
	}
	l.svc.cfg.Secrets = sealerFor(t, "k2:"+key(2)) // k1 removed
	for i := 0; i < 2; i++ {
		in := l.instruction("")
		if in.Action != "lock" || in.ID != lock.ID || in.UnlockCode != "" {
			t.Fatalf("instruction = %+v", in)
		}
	}
	if n := len(l.audit.find("remote_lock.code_unreadable")); n != 1 {
		t.Fatalf("code_unreadable audits = %d", n)
	}
}

// LOW: the startup pass seals clear-text codes and re-seals old-key codes.
func TestReviewSealStoredCodes(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
	if _, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host}); err != nil {
		t.Fatal(err)
	}
	c, _ := l.svc.RevealUnlockCode(ctx, l.deviceID)
	if n, err := l.svc.SealStoredCodes(context.Background()); n != 0 || err != nil {
		t.Fatalf("without a key: %d %v", n, err)
	}
	l.svc.cfg.Secrets = sealerFor(t, "k1:"+key(1))
	if n, err := l.svc.SealStoredCodes(context.Background()); n != 1 || err != nil {
		t.Fatalf("seal pass: %d %v", n, err)
	}
	if raw := l.store.settings[remoteLockSettingPrefix+l.deviceID]; bytes.Contains(raw, []byte(c.Code)) {
		t.Fatal("clear-text code left")
	}
	if n, _ := l.svc.SealStoredCodes(context.Background()); n != 0 {
		t.Fatalf("second pass rewrote %d", n)
	}
	l.svc.cfg.Secrets = sealerFor(t, "k2:"+key(2)+",k1:"+key(1))
	if n, _ := l.svc.SealStoredCodes(context.Background()); n != 1 {
		t.Fatalf("re-seal pass: %d", n)
	}
	if raw := l.store.settings[remoteLockSettingPrefix+l.deviceID]; !bytes.Contains(raw, []byte(`"key_id":"k2"`)) {
		t.Fatalf("not re-sealed: %s", raw)
	}
}
