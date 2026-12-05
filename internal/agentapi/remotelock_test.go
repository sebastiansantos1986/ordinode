package agentapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
)

func adminCtx() context.Context { return core.WithActor(context.Background(), "user:admin1") }

// lockEnv enrolls a Windows agent over mTLS and serves the lock paths.
type lockEnv struct {
	*env
	agent    *http.Client
	deviceID string
	agentID  string
	host     string
}

func newLockEnv(t *testing.T, platform core.Platform) *lockEnv {
	t.Helper()
	e := newEnv(t)
	h, err := NewHandler(HandlerConfig{Agents: e.svc, Notifications: e.svc, Locks: e.svc, CA: e.ca, ClientCerts: identity.Extractor{}, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	startServer(e)
	tok := e.token(core.CreateAgentTokenRequest{Description: "lab"})
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	req := enrollReq(tok, k, platform, "WIN-SERIAL-1")
	req.Hostname = "PC-Lab-1"
	req.AgentVersion = core.MinRemoteLockAgentVersion
	if code := do(t, e.client(nil), http.MethodPost, e.server.URL+core.PathAgentEnroll, req, &res); code != http.StatusCreated {
		t.Fatalf("enroll = %d", code)
	}
	return &lockEnv{env: e, agent: e.client(k.tlsCert(res.Certificate)), deviceID: res.DeviceID, agentID: res.Agent.ID, host: "PC-Lab-1"}
}

// startServer serves e.h over TLS like startTLS.
func startServer(e *env) {
	mux := http.NewServeMux()
	e.h.Register(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	e.t.Cleanup(srv.Close)
	e.server = srv
}

func (l *lockEnv) instruction(applied string) core.AgentLockInstruction {
	l.t.Helper()
	var in core.AgentLockInstruction
	if code := do(l.t, l.agent, http.MethodGet, l.server.URL+core.PathAgentLock+"?applied="+url.QueryEscape(applied), nil, &in); code != http.StatusOK {
		l.t.Fatalf("instruction = %d", code)
	}
	return in
}

func (l *lockEnv) report(id string, r core.AgentLockReport) int {
	l.t.Helper()
	return do(l.t, l.agent, http.MethodPost, l.server.URL+"/agent/v1/lock/"+id+"/result", r, nil)
}

func (l *lockEnv) state() *core.RemoteLock {
	l.t.Helper()
	got, err := l.svc.RemoteLock(context.Background(), l.deviceID)
	if err != nil {
		l.t.Fatal(err)
	}
	return got
}

func TestRemoteLockLifecycle(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()

	if st := l.state(); st.Status != core.RemoteLockNone {
		t.Fatalf("initial = %+v", st)
	}
	if in := l.instruction(""); in.Action != "none" {
		t.Fatalf("instruction before lock = %+v", in)
	}

	// Validation: reason, confirmation name.
	if _, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{ConfirmName: l.host}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("no reason: %v", err)
	}
	if _, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "stolen", ConfirmName: "PC-Other"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("wrong name: %v", err)
	}

	lock, created, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "stolen laptop", ConfirmName: "pc-lab-1", Message: "Call IT\r\nat 555"})
	if err != nil || !created {
		t.Fatalf("lock: %v %v", created, err)
	}
	if lock.Status != core.RemoteLockSent || lock.Action != core.RemoteLockActionLock || lock.LockedBy != "user:admin1" ||
		lock.Message != "Call IT\nat 555" || !lock.CodeAvailable {
		t.Fatalf("lock = %+v", lock)
	}
	raw, _ := json.Marshal(lock)
	if strings.Contains(string(raw), `"code"`) {
		t.Fatalf("the public lock contains the code: %s", raw)
	}
	ev := l.audit.find("remote_lock.lock")
	if len(ev) != 1 || ev[0].Details["reason"] != "stolen laptop" || ev[0].Actor != "user:admin1" || ev[0].TargetID != l.deviceID {
		t.Fatalf("audit = %+v", ev)
	}

	// Repeated lock: idempotent, same lock, no new code.
	again, created, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "again", ConfirmName: l.host, Message: "other"})
	if err != nil || created || again.ID != lock.ID || again.Message != lock.Message {
		t.Fatalf("repeated lock: %+v %v %v", again, created, err)
	}

	code, err := l.svc.RevealUnlockCode(ctx, l.deviceID)
	if err != nil || !unlockCodeRe.MatchString(code.Code) || code.Account != core.RemoteLockAccount || code.LockID != lock.ID {
		t.Fatalf("code: %+v %v", code, err)
	}
	if ev := l.audit.find("remote_lock.code_revealed"); len(ev) != 1 || strings.Contains(ev[0].Details["lock_id"]+ev[0].TargetID, code.Code) {
		t.Fatalf("code audit = %+v", ev)
	}

	// The agent fetches the lock: with the code while not applied yet.
	in := l.instruction("")
	if in.Action != "lock" || in.ID != lock.ID || in.UnlockCode != code.Code || in.Message != lock.Message {
		t.Fatalf("instruction = %+v", in)
	}
	if st := l.state(); st.DeliveredAt == nil {
		t.Fatal("delivered_at not set")
	}
	if in := l.instruction(lock.ID); in.Action != "lock" || in.UnlockCode != "" {
		t.Fatalf("applied instruction = %+v (code must not be resent)", in)
	}

	// Report locked.
	if code := l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockLocked, BreakGlass: core.BreakGlassReady}); code != http.StatusNoContent {
		t.Fatalf("report = %d", code)
	}
	st := l.state()
	if st.Status != core.RemoteLockLocked || st.LockedAt == nil || st.BreakGlass != core.BreakGlassReady {
		t.Fatalf("after locked = %+v", st)
	}
	// Bad reports.
	if code := l.report(lock.ID, core.AgentLockReport{Status: "weird"}); code != http.StatusBadRequest {
		t.Fatalf("bad status = %d", code)
	}
	if code := l.report("other-lock", core.AgentLockReport{Status: core.RemoteLockUnlocked}); code != http.StatusNoContent {
		t.Fatalf("stale report = %d", code)
	}

	// Unlock.
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("unlock without reason: %v", err)
	}
	un, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "found it"})
	if err != nil || un.Action != core.RemoteLockActionUnlock || un.Status != core.RemoteLockSent || un.UnlockRequestedBy != "user:admin1" || !un.CodeAvailable {
		t.Fatalf("unlock = %+v %v", un, err)
	}
	// An offline PC never gets the console unlock: the code stays available
	// until the unlock is confirmed.
	if c, err := l.svc.RevealUnlockCode(ctx, l.deviceID); err != nil || c.Code != code.Code {
		t.Fatalf("code while the unlock is pending: %v", err)
	}
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "twice"}); err != nil {
		t.Fatalf("repeated unlock: %v", err)
	}
	if in := l.instruction(lock.ID); in.Action != "unlock" || in.ID != lock.ID || in.UnlockCode != "" {
		t.Fatalf("unlock instruction = %+v", in)
	}
	if code := l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockUnlocked, UnlockedVia: core.RemoteUnlockViaConsole}); code != http.StatusNoContent {
		t.Fatalf("report unlocked = %d", code)
	}
	st = l.state()
	if st.Status != core.RemoteLockUnlocked || st.UnlockedVia != core.RemoteUnlockViaConsole || st.UnlockedAt == nil || st.CodeAvailable {
		t.Fatalf("after unlock = %+v", st)
	}
	if stored, _ := l.svc.loadLock(ctx, l.deviceID); stored.hasCode() {
		t.Fatal("the code is still stored after the unlock")
	}
	if _, err := l.svc.RevealUnlockCode(ctx, l.deviceID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("code after unlock: %v", err)
	}
	// Repeated report: no change. Applied-but-unlocked agent is told to unlock again.
	if code := l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockUnlocked}); code != http.StatusNoContent {
		t.Fatalf("repeated report = %d", code)
	}
	if in := l.instruction(lock.ID); in.Action != "unlock" {
		t.Fatalf("self-heal = %+v", in)
	}
	if in := l.instruction(""); in.Action != "none" {
		t.Fatalf("after unlock = %+v", in)
	}
	if n := len(l.audit.find("remote_lock.unlock")); n != 2 {
		t.Fatalf("unlock audit events = %d", n)
	}
	if n := len(l.audit.find("remote_lock.reported")); n < 2 {
		t.Fatalf("reported audit events = %d", n)
	}
	if _, err := l.svc.Unlock(ctx, "missing-device", core.RemoteUnlockRequest{Reason: "x"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
}

func TestRemoteLockBreakGlass(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
	lock, _, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host})
	if err != nil {
		t.Fatal(err)
	}
	code1 := l.instruction("").UnlockCode
	l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockLocked, BreakGlass: core.BreakGlassReady})
	// Offline break-glass, reported later with the computer's time.
	l.clock.Advance(10 * time.Minute)
	when := l.clock.Now().Add(-time.Minute)
	if code := l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockUnlocked, UnlockedVia: core.RemoteUnlockViaBreakGlass, At: &when}); code != http.StatusNoContent {
		t.Fatalf("report = %d", code)
	}
	st := l.state()
	if st.Status != core.RemoteLockUnlocked || st.UnlockedVia != core.RemoteUnlockViaBreakGlass || st.BreakGlass != core.BreakGlassUsed ||
		st.CodeAvailable || st.UnlockedAt == nil || !st.UnlockedAt.Equal(when.UTC()) {
		t.Fatalf("after break-glass = %+v", st)
	}
	if len(l.audit.find("remote_lock.break_glass_used")) != 1 {
		t.Fatal("break-glass not audited")
	}
	// Single use: the lock is never re-applied with the same code.
	if in := l.instruction(""); in.Action != "none" || in.UnlockCode != "" {
		t.Fatalf("after break-glass = %+v", in)
	}
	if _, err := l.svc.RevealUnlockCode(ctx, l.deviceID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("code after use: %v", err)
	}
	// The used code is forgotten on the server; a new lock has a new code.
	old, _ := l.svc.loadLock(ctx, l.deviceID)
	if old.hasCode() {
		t.Fatal("the used code is still stored")
	}
	lock2, created, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "again", ConfirmName: l.host})
	if err != nil || !created || lock2.ID == lock.ID {
		t.Fatalf("relock: %+v %v %v", lock2, created, err)
	}
	c2, _ := l.svc.RevealUnlockCode(ctx, l.deviceID)
	if c2 == nil || c2.Code == code1 {
		t.Fatal("the new lock reuses the old code")
	}
	// A report time in the future is clamped to the server time.
	future := l.clock.Now().Add(time.Hour)
	l.report(lock2.ID, core.AgentLockReport{Status: core.RemoteLockLocked, At: &future})
	if st := l.state(); st.LockedAt == nil || st.LockedAt.After(l.clock.Now()) {
		t.Fatalf("future time not clamped: %+v", st.LockedAt)
	}
}

func TestRemoteLockFailureAndStale(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
	lock, _, _ := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host})
	l.instruction("")
	if code := l.report(lock.ID, core.AgentLockReport{Status: core.RemoteLockFailed, Error: "Register-ScheduledTask: access denied\x00"}); code != http.StatusNoContent {
		t.Fatalf("report = %d", code)
	}
	st := l.state()
	if st.Status != core.RemoteLockFailed || st.Error != "Register-ScheduledTask: access denied" {
		t.Fatalf("failed = %+v", st)
	}
	// A failed lock is not retried by the agent (it rolled back); a new
	// lock request creates a new lock.
	if in := l.instruction(""); in.Action != "none" {
		t.Fatalf("after failure = %+v", in)
	}
	lock2, created, err := l.svc.Lock(ctx, l.deviceID, core.RemoteLockRequest{Reason: "retry", ConfirmName: l.host})
	if err != nil || !created || lock2.ID == lock.ID {
		t.Fatalf("retry lock: %v %v", created, err)
	}
	// An agent that still applies the old lock is told to replace it.
	if in := l.instruction(lock.ID); in.Action != "lock" || in.ID != lock2.ID || in.UnlockCode == "" {
		t.Fatalf("replace = %+v", in)
	}
	// Unlock while the lock is still pending, then lock again while the
	// unlock is pending: a new lock again.
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "oops"}); err != nil {
		t.Fatal(err)
	}
	if in := l.instruction(lock.ID); in.Action != "unlock" || in.ID != lock.ID {
		t.Fatalf("stale applied lock = %+v", in)
	}
	if in := l.instruction(""); in.Action != "unlock" || in.ID != lock2.ID {
		t.Fatalf("pending unlock = %+v", in)
	}
	// A device whose lock record is gone: an applied lock is released.
	delete(l.store.settings, remoteLockSettingPrefix+l.deviceID)
	if in := l.instruction("ghost-lock"); in.Action != "unlock" || in.ID != "ghost-lock" {
		t.Fatalf("untracked = %+v", in)
	}
	if code := do(t, l.agent, http.MethodGet, l.server.URL+core.PathAgentLock+"?applied=bad%20id", nil, nil); code != http.StatusBadRequest {
		t.Fatalf("bad applied = %d", code)
	}
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "x"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("unlock when not locked: %v", err)
	}
}

func TestRemoteLockPlatformAndAgent(t *testing.T) {
	// macOS: the model is platform-aware; agent lock is Windows only.
	l := newLockEnv(t, core.PlatformMacOS)
	if _, _, err := l.svc.Lock(adminCtx(), l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("mac lock: %v", err)
	}
	if in := l.instruction(""); in.Action != "none" {
		t.Fatalf("mac instruction = %+v", in)
	}

	// Windows device without an active agent: conflict.
	w := newLockEnv(t, core.PlatformWindows)
	a, _ := w.store.GetAgent(context.Background(), w.agentID)
	if err := w.svc.revokeAgent(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.svc.Lock(adminCtx(), w.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: w.host}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("no agent: %v", err)
	}
	// The revoked agent can no longer ask.
	if code := do(t, w.agent, http.MethodGet, w.server.URL+core.PathAgentLock, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("revoked agent = %d", code)
	}
}

// Another device's agent never sees or reports this device's lock.
func TestRemoteLockOtherAgent(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	lock, _, _ := l.svc.Lock(adminCtx(), l.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: l.host})
	tok := l.token(core.CreateAgentTokenRequest{Description: "other"})
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	req := enrollReq(tok, k, core.PlatformWindows, "WIN-SERIAL-2")
	if code := do(t, l.client(nil), http.MethodPost, l.server.URL+core.PathAgentEnroll, req, &res); code != http.StatusCreated {
		t.Fatalf("enroll = %d", code)
	}
	other := l.client(k.tlsCert(res.Certificate))
	var in core.AgentLockInstruction
	do(t, other, http.MethodGet, l.server.URL+core.PathAgentLock, nil, &in)
	if in.Action != "none" {
		t.Fatalf("other agent sees %+v", in)
	}
	do(t, other, http.MethodPost, l.server.URL+"/agent/v1/lock/"+lock.ID+"/result", core.AgentLockReport{Status: core.RemoteLockUnlocked, UnlockedVia: core.RemoteUnlockViaBreakGlass}, nil)
	if st := l.state(); st.Status != core.RemoteLockSent || !st.CodeAvailable {
		t.Fatalf("other agent changed the lock: %+v", st)
	}
	// Unknown lock sub-paths.
	if code := do(t, l.agent, http.MethodPost, l.server.URL+"/agent/v1/lock/"+lock.ID+"/other", core.AgentLockReport{}, nil); code != http.StatusNotFound {
		t.Fatalf("bad verb = %d", code)
	}
	if code := do(t, l.agent, http.MethodPost, l.server.URL+core.PathAgentLock, core.AgentLockReport{}, nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST lock = %d", code)
	}
}

func TestUnlockCodeShape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c, err := newUnlockCode()
		if err != nil {
			t.Fatal(err)
		}
		if !unlockCodeRe.MatchString(c) || strings.ContainsAny(c, "01OIL") || seen[c] {
			t.Fatalf("code %q", c)
		}
		if !strings.ContainsAny(c, "23456789") || !strings.ContainsAny(c, unlockCodeAlphabet[:23]) {
			t.Fatalf("code %q lacks a letter or a digit", c)
		}
		seen[c] = true
	}
}
