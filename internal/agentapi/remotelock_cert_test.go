package agentapi

// security review: a locked PC that was offline longer than its agent
// certificate (90 days) must still get its lock and renew; a 401 on the
// lock routes says why for genuine agent certificates.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// status401 returns the status and error code of a request.
func status401(t *testing.T, c *http.Client, method, u string, body any) (int, string) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, u, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var eb ErrorBody
	_ = json.NewDecoder(resp.Body).Decode(&eb)
	return resp.StatusCode, eb.Error.Code
}

func TestReviewExpiredCertStillGetsLockAndRenews(t *testing.T) {
	l, id, _ := lockedEnv(t)
	l.clock.Advance(core.AgentCertValidity + 24*time.Hour) // offline longer than the certificate
	lockURL := l.server.URL + core.PathAgentLock + "?applied=" + url.QueryEscape(id)

	// Strict routes refuse the expired certificate, without a reason.
	if code, reason := status401(t, l.agent, http.MethodPost, l.server.URL+core.PathAgentHeartbeat, core.AgentHeartbeat{Hostname: "x"}); code != 401 || reason != "unauthorized" {
		t.Fatalf("heartbeat with an expired cert = %d %s", code, reason)
	}
	// The lock check still works: the PC keeps its lock.
	if in := l.instruction(id); in.Action != "lock" || in.ID != id {
		t.Fatalf("instruction with an expired cert = %+v", in)
	}
	if code := l.report(id, core.AgentLockReport{Status: core.RemoteLockLocked}); code != http.StatusNoContent {
		t.Fatalf("report with an expired cert = %d", code)
	}
	// And it can renew.
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	if code := do(t, l.agent, http.MethodPost, l.server.URL+core.PathAgentRenew, core.AgentRenewRequest{CSR: k.csr}, &res); code != http.StatusOK {
		t.Fatalf("renew with an expired cert = %d", code)
	}
	renewed := l.client(k.tlsCert(res.Certificate))
	if code := do(t, renewed, http.MethodPost, l.server.URL+core.PathAgentHeartbeat, core.AgentHeartbeat{Hostname: "x"}, nil); code != http.StatusOK {
		t.Fatalf("heartbeat after renew = %d", code)
	}
	// The old (expired, replaced) certificate no longer passes anywhere.
	if code, _ := status401(t, l.agent, http.MethodGet, lockURL, nil); code != 401 {
		t.Fatalf("old cert after renew = %d", code)
	}
}

func TestReviewLock401Reasons(t *testing.T) {
	l, id, _ := lockedEnv(t)
	lockURL := l.server.URL + core.PathAgentLock + "?applied=" + url.QueryEscape(id)
	// A certificate from another CA: plain "unauthorized".
	k := newAgentKey(t)
	forged := testutil.NewCA(t).IssueClient(t, core.AgentCertCommonName(l.agentID), k.key.Public())
	if code, reason := status401(t, l.client(k.tlsCert(forged.Raw)), http.MethodGet, lockURL, nil); code != 401 || reason != "unauthorized" {
		t.Fatalf("foreign cert = %d %s", code, reason)
	}
	// Revoked agent (after its unlock, so the revoke is allowed): agent_revoked.
	if _, err := l.svc.Unlock(adminCtx(), l.deviceID, core.RemoteUnlockRequest{Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	l.instruction(id)
	l.report(id, core.AgentLockReport{Status: core.RemoteLockUnlocked})
	if err := l.svc.Revoke(adminCtx(), l.agentID); err != nil {
		t.Fatal(err)
	}
	if code, reason := status401(t, l.agent, http.MethodGet, lockURL, nil); code != 401 || reason != ReasonAgentRevoked {
		t.Fatalf("revoked = %d %s", code, reason)
	}
	// Strict routes never say why.
	if code, reason := status401(t, l.agent, http.MethodGet, l.server.URL+core.PathAgentPolicy, nil); code != 401 || reason != "unauthorized" {
		t.Fatalf("policy = %d %s", code, reason)
	}
	// Deleted agent (e.g. its device record deleted): agent_unknown.
	if err := l.store.DeleteAgent(context.Background(), l.agentID); err != nil {
		t.Fatal(err)
	}
	if code, reason := status401(t, l.agent, http.MethodGet, lockURL, nil); code != 401 || reason != ReasonAgentUnknown {
		t.Fatalf("unknown = %d %s", code, reason)
	}
}

// Tombstones are kept for the retention (default one year; a locked PC never
// unlocks itself), purged after it (audited), or deleted earlier by an admin.
func TestReviewPurgeForgottenLocks(t *testing.T) {
	l, _, code := lockedEnv(t)
	ctx := adminCtx()
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "lost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.svc.Forget(ctx, l.deviceID, core.RemoteLockForgetRequest{Reason: "lost", ConfirmName: l.host}); err != nil {
		t.Fatal(err)
	}
	if st, _ := l.svc.RemoteLock(ctx, l.deviceID); !st.KeptCode || st.KeptUntil == nil {
		t.Fatalf("kept code not shown: %+v", st)
	}
	l.clock.Advance(DefaultTombstoneRetention - time.Hour)
	if n, err := l.svc.PurgeForgottenLocks(ctx); n != 0 || err != nil {
		t.Fatalf("early purge: %d %v", n, err)
	}
	if c, err := l.svc.RevealUnlockCode(ctx, l.deviceID); err != nil || c.Code != code {
		t.Fatalf("tombstone before retention: %v %v", c, err)
	}
	l.clock.Advance(2 * time.Hour)
	if n, err := l.svc.PurgeForgottenLocks(ctx); n != 1 || err != nil {
		t.Fatalf("purge: %d %v", n, err)
	}
	if raw := l.store.settings[remoteLockSettingPrefix+l.deviceID]; string(raw) != "null" {
		t.Fatalf("record after purge = %s", raw)
	}
	if len(l.audit.find("remote_lock.tombstone_purged")) != 1 {
		t.Fatal("purge not audited")
	}
	if _, err := l.svc.RevealUnlockCode(ctx, l.deviceID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("reveal after purge: %v", err)
	}
	if n, _ := l.svc.PurgeForgottenLocks(ctx); n != 0 {
		t.Fatalf("second purge = %d", n)
	}
}

// security review: a lost renewal response leaves the agent with its
// superseded certificate. It is reported as superseded (not final) and may
// renew again while the new certificate was never used.
func TestReviewLostRenewalResponse(t *testing.T) {
	l, id, _ := lockedEnv(t)
	lockURL := l.server.URL + core.PathAgentLock + "?applied=" + url.QueryEscape(id)
	renew := func(c *http.Client) (int, *core.AgentEnrollResult, agentKey) {
		k := newAgentKey(t)
		var res core.AgentEnrollResult
		code := do(t, c, http.MethodPost, l.server.URL+core.PathAgentRenew, core.AgentRenewRequest{CSR: k.csr}, &res)
		return code, &res, k
	}
	// Renew; the response is "lost": the agent keeps l.agent (old cert).
	if code, _, _ := renew(l.agent); code != http.StatusOK {
		t.Fatalf("renew = %d", code)
	}
	if code, reason := status401(t, l.agent, http.MethodGet, lockURL, nil); code != 401 || reason != ReasonCertSuperseded {
		t.Fatalf("old cert on the lock route = %d %s", code, reason)
	}
	// The old certificate renews again (up to MaxPreviousCertRenewals times).
	var last *core.AgentEnrollResult
	var lastKey agentKey
	for i := 0; i < MaxPreviousCertRenewals; i++ {
		code, res, k := renew(l.agent)
		if code != http.StatusOK {
			t.Fatalf("renewal %d with the previous cert = %d", i+1, code)
		}
		last, lastKey = res, k
	}
	if code, _, _ := renew(l.agent); code != 401 {
		t.Fatalf("renewal beyond the limit = %d", code)
	}
	if n := len(l.audit.find("agent.renewed")); n != 1+MaxPreviousCertRenewals {
		t.Fatalf("renewals audited = %d", n)
	}
	// The newest certificate works; once used, the previous one is done.
	current := l.client(lastKey.tlsCert(last.Certificate))
	if in := (&lockEnv{env: l.env, agent: current}).instruction(id); in.Action != "lock" {
		t.Fatalf("new cert = %+v", in)
	}
	// Now that the newest certificate was used, the old one is done.
	if code, reason := status401(t, l.agent, http.MethodGet, lockURL, nil); code != 401 || reason != ReasonCertSuperseded {
		t.Fatalf("old cert = %d %s", code, reason)
	}
	if code, _, _ := renew(l.agent); code != 401 {
		t.Fatalf("old cert renew after the new one was used = %d", code)
	}
}

func TestReviewUsedSuccessorEndsPreviousGrace(t *testing.T) {
	l, id, _ := lockedEnv(t)
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	if code := do(t, l.agent, http.MethodPost, l.server.URL+core.PathAgentRenew, core.AgentRenewRequest{CSR: k.csr}, &res); code != 200 {
		t.Fatalf("renew = %d", code)
	}
	nc := &lockEnv{env: l.env, agent: l.client(k.tlsCert(res.Certificate))}
	nc.instruction(id) // the new certificate is used
	k2 := newAgentKey(t)
	if code, reason := status401(t, l.agent, http.MethodPost, l.server.URL+core.PathAgentRenew, core.AgentRenewRequest{CSR: k2.csr}); code != 401 || reason != ReasonCertSuperseded {
		t.Fatalf("previous cert after the new one was used = %d %s", code, reason)
	}
}

// security review: renewing with an expired certificate only while the
// device's lock is engaged, and only up to a year after expiry.
func TestReviewExpiredRenewLimits(t *testing.T) {
	renewWith := func(l *lockEnv) (int, string) {
		k := newAgentKey(t)
		return status401(t, l.agent, http.MethodPost, l.server.URL+core.PathAgentRenew, core.AgentRenewRequest{CSR: k.csr})
	}
	// Not locked: an expired certificate cannot renew.
	u := newLockEnv(t, core.PlatformWindows)
	u.clock.Advance(core.AgentCertValidity + time.Hour)
	if code, reason := renewWith(u); code != 401 || reason != "unauthorized" {
		t.Fatalf("expired, not locked = %d %s", code, reason)
	}
	// security review4 RenewAgeLimit: 5 years expired, not locked.
	u.clock.Advance(5 * 365 * 24 * time.Hour)
	if code, _ := renewWith(u); code != 401 {
		t.Fatalf("5 years expired = %d", code)
	}
	// Locked but expired more than a year ago: 401 on renew and on the lock route.
	l, id, _ := lockedEnv(t)
	l.clock.Advance(core.AgentCertValidity + MaxExpiredCertAge + time.Hour)
	if code, _ := renewWith(l); code != 401 {
		t.Fatalf("locked, expired > 1 year = %d", code)
	}
	if code, _ := status401(t, l.agent, http.MethodGet, l.server.URL+core.PathAgentLock+"?applied="+url.QueryEscape(id), nil); code != 401 {
		t.Fatalf("lock route, expired > 1 year = %d", code)
	}
	// security review4 RevokedExpiredRenew: revoked (after its unlock) and expired.
	r, rid, _ := lockedEnv(t)
	if _, err := r.svc.Unlock(adminCtx(), r.deviceID, core.RemoteUnlockRequest{Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	r.instruction(rid)
	r.report(rid, core.AgentLockReport{Status: core.RemoteLockUnlocked})
	if err := r.svc.Revoke(adminCtx(), r.agentID); err != nil {
		t.Fatal(err)
	}
	r.clock.Advance(core.AgentCertValidity + time.Hour)
	if code, _ := renewWith(r); code != 401 {
		t.Fatalf("revoked + expired renew = %d", code)
	}
	if code, reason := status401(t, r.agent, http.MethodGet, r.server.URL+core.PathAgentLock, nil); code != 401 || reason != ReasonAgentRevoked {
		t.Fatalf("revoked + expired lock = %d %s", code, reason)
	}
}

func TestReviewDeleteKeptCodeAndIndex(t *testing.T) {
	l, _, _ := lockedEnv(t)
	ctx := adminCtx()
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "lost"}); err != nil {
		t.Fatal(err)
	}
	// The index is written first: if it cannot be, Forget fails and changes nothing.
	l.store.failGetSetting = map[string]error{settingRemoteLockTombstones: errors.New("db down")}
	if _, err := l.svc.Forget(ctx, l.deviceID, core.RemoteLockForgetRequest{Reason: "lost", ConfirmName: l.host}); err == nil {
		t.Fatal("forget succeeded without its index entry")
	}
	if rec, _ := l.svc.loadRecord(context.Background(), l.deviceID); rec == nil || rec.Forgotten {
		t.Fatalf("record changed by a failed forget: %+v", rec)
	}
	l.store.failGetSetting = nil
	if _, err := l.svc.Forget(ctx, l.deviceID, core.RemoteLockForgetRequest{Reason: "lost", ConfirmName: l.host}); err != nil {
		t.Fatal(err)
	}
	// A tombstone missing from the index (older build, lost write) is re-indexed at start.
	delete(l.store.settings, settingRemoteLockTombstones)
	if n, err := l.svc.RepairTombstoneIndex(context.Background()); n != 1 || err != nil {
		t.Fatalf("repair: %d %v", n, err)
	}
	if n, _ := l.svc.RepairTombstoneIndex(context.Background()); n != 0 {
		t.Fatalf("second repair = %d", n)
	}
	// Admin deletes the kept code (also after the device record is gone).
	if err := l.store.DeleteDevice(context.Background(), l.deviceID); err != nil {
		t.Fatal(err)
	}
	if err := l.svc.DeleteKeptCode(ctx, l.deviceID, core.RemoteUnlockRequest{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("no reason: %v", err)
	}
	if err := l.svc.DeleteKeptCode(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "PC returned and was reset"}); err != nil {
		t.Fatal(err)
	}
	if len(l.audit.find("remote_lock.tombstone_deleted")) != 1 {
		t.Fatal("not audited")
	}
	if _, err := l.svc.RevealUnlockCode(ctx, l.deviceID); err == nil {
		t.Fatal("code still revealable")
	}
	if err := l.svc.DeleteKeptCode(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "again"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	// Retention is configurable.
	l.svc.cfg.TombstoneRetention = 10 * 24 * time.Hour
	if l.svc.tombstoneRetention() != 10*24*time.Hour {
		t.Fatal("retention not configurable")
	}
}

// QA: the kept-code list (also for deleted devices) and clean 409/400
// messages (no package prefix, no ": conflict" suffix).
func TestReviewKeptListAndCleanMessages(t *testing.T) {
	l, _, _ := lockedEnv(t)
	ctx := adminCtx()
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "lost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.svc.Forget(ctx, l.deviceID, core.RemoteLockForgetRequest{Reason: "lost", ConfirmName: l.host}); err != nil {
		t.Fatal(err)
	}
	list, err := l.svc.KeptCodes(ctx)
	if err != nil || len(list) != 1 || list[0].DeviceName != l.host || list[0].DeviceDeleted || list[0].KeptUntil == nil {
		t.Fatalf("kept = %+v %v", list, err)
	}
	if err := l.store.DeleteDevice(context.Background(), l.deviceID); err != nil {
		t.Fatal(err)
	}
	if list, _ = l.svc.KeptCodes(ctx); len(list) != 1 || !list[0].DeviceDeleted || list[0].DeviceName != "" {
		t.Fatalf("kept after delete = %+v", list)
	}

	clean := func(err error, kind error) {
		t.Helper()
		if !errors.Is(err, kind) || strings.Contains(err.Error(), "agentapi") || strings.Contains(err.Error(), ": conflict") ||
			strings.Contains(err.Error(), ": invalid") {
			t.Fatalf("message %q (%v)", err, err)
		}
	}
	old := newLockEnv(t, core.PlatformWindows)
	a, _ := old.store.GetAgent(context.Background(), old.agentID)
	a.AgentVersion = "2.2.0"
	_ = old.store.UpdateAgent(context.Background(), a)
	_, _, err = old.svc.Lock(ctx, old.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: old.host})
	clean(err, core.ErrConflict)
	req := newLockEnv(t, core.PlatformWindows)
	req.svc.cfg.RequireSealedCodes = true
	_, _, err = req.svc.Lock(ctx, req.deviceID, core.RemoteLockRequest{Reason: "r", ConfirmName: req.host})
	clean(err, core.ErrConflict)
	_, _, err = req.svc.Lock(ctx, req.deviceID, core.RemoteLockRequest{ConfirmName: req.host})
	clean(err, core.ErrInvalid)
	locked, _, _ := lockedEnv(t)
	clean(locked.svc.Revoke(ctx, locked.agentID), core.ErrConflict)
}
