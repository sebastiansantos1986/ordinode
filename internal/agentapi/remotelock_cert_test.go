package agentapi

// Shield, third pass: a locked PC that was offline longer than its agent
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

// Shield third pass (LOW): tombstones are purged after the retention, audited.
func TestReviewPurgeForgottenLocks(t *testing.T) {
	l, _, code := lockedEnv(t)
	ctx := adminCtx()
	if _, err := l.svc.Unlock(ctx, l.deviceID, core.RemoteUnlockRequest{Reason: "lost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.svc.Forget(ctx, l.deviceID, core.RemoteLockForgetRequest{Reason: "lost", ConfirmName: l.host}); err != nil {
		t.Fatal(err)
	}
	l.clock.Advance(ForgottenLockRetention - time.Hour)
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
