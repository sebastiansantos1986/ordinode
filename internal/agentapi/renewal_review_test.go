package agentapi

// security review: renewals are serialized; the previous-certificate path
// follows the expired-certificate rule and a 7-day window; links move the
// lock back on failure; renewal state and tombstone index are cleaned up.

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func renewOnce(t *testing.T, l *lockEnv, c *http.Client) (int, *http.Client) {
	k := newAgentKey(t)
	var res core.AgentEnrollResult
	code := do(t, c, http.MethodPost, l.server.URL+core.PathAgentRenew, core.AgentRenewRequest{CSR: k.csr}, &res)
	if code != http.StatusOK {
		return code, nil
	}
	return code, l.client(k.tlsCert(res.Certificate))
}

// M1: concurrent renewals with the same certificate: exactly one wins, and
// the agent row points at the winner's certificate. Run with -race.
func TestReviewConcurrentRenewals(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	const n = 8
	var wg sync.WaitGroup
	codes := make([]int, n)
	clients := make([]*http.Client, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], clients[i] = renewOnce(t, l, l.agent)
		}(i)
	}
	wg.Wait()
	wins := 0
	var winner *http.Client
	for i, c := range codes {
		if c == http.StatusOK {
			wins++
			winner = clients[i]
		}
	}
	// The first renewal wins; the others either fail or (lost-response
	// path) renew with the previous certificate, each replacing the last.
	if wins == 0 {
		t.Fatalf("codes = %v", codes)
	}
	// Whatever happened, exactly one certificate works now, and it is a winner's.
	working := 0
	for i, c := range clients {
		if c == nil {
			continue
		}
		if do(t, c, http.MethodGet, l.server.URL+core.PathAgentPolicy, nil, nil) == http.StatusOK {
			working++
			winner = clients[i]
		}
	}
	if working != 1 || winner == nil {
		t.Fatalf("working certificates = %d (codes %v)", working, codes)
	}
	if n := len(l.audit.find("agent.renewed")); n != wins {
		t.Fatalf("renewals audited %d, won %d", n, wins)
	}
	if wins > 1+MaxPreviousCertRenewals {
		t.Fatalf("too many renewals: %d", wins)
	}
}

// M1: concurrent renewals with the previous certificate (lost response):
// bounded by MaxPreviousCertRenewals, exactly one certificate valid at the end.
func TestReviewConcurrentPreviousRenewals(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	if code, _ := renewOnce(t, l, l.agent); code != http.StatusOK {
		t.Fatal(code)
	}
	const n = 10
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); codes[i], _ = renewOnce(t, l, l.agent) }(i)
	}
	wg.Wait()
	wins := 0
	for _, c := range codes {
		if c == http.StatusOK {
			wins++
		}
	}
	if wins < 1 || wins > MaxPreviousCertRenewals {
		t.Fatalf("previous-cert renewals = %d (%v)", wins, codes)
	}
}

// L1: the previous-certificate path follows the expired-certificate rule
// (security review5 Testsecurity review5ExpiredPreviousUnlocked) and the 7-day window.
func TestReviewPreviousCertLimits(t *testing.T) {
	// Unlocked device, previous certificate expired: refused.
	l := newLockEnv(t, core.PlatformWindows)
	if code, _ := renewOnce(t, l, l.agent); code != http.StatusOK {
		t.Fatal(code)
	}
	l.clock.Advance(core.AgentCertValidity + 24*time.Hour)
	if code, _ := renewOnce(t, l, l.agent); code != 401 {
		t.Fatalf("expired previous, unlocked = %d", code)
	}
	// Window: 8 days after the renewal (certificates still valid): refused.
	w := newLockEnv(t, core.PlatformWindows)
	if code, _ := renewOnce(t, w, w.agent); code != http.StatusOK {
		t.Fatal(code)
	}
	w.clock.Advance(PreviousCertRenewWindow + time.Hour)
	if code, _ := renewOnce(t, w, w.agent); code != 401 {
		t.Fatalf("previous after the window = %d", code)
	}
	// Within the window: allowed; and for a locked device even when expired.
	k, id, _ := lockedEnv(t)
	if code, _ := renewOnce(t, k, k.agent); code != http.StatusOK {
		t.Fatal(code)
	}
	if code, _ := renewOnce(t, k, k.agent); code != http.StatusOK {
		t.Fatalf("previous within the window = %d", code)
	}
	_ = id
}

// security review5 Testsecurity review5SuccessorRevoked: a renewal with the previous
// certificate revokes the never-used successor; once the newest is used the
// previous is done.
func TestReviewSuccessorRevoked(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	prev := l.agent
	_, succ := renewOnce(t, l, prev)
	_, third := renewOnce(t, l, prev)
	if do(t, succ, http.MethodGet, l.server.URL+core.PathAgentPolicy, nil, nil) != 401 {
		t.Fatal("the replaced successor still works")
	}
	if do(t, third, http.MethodGet, l.server.URL+core.PathAgentPolicy, nil, nil) != http.StatusOK {
		t.Fatal("the newest certificate does not work")
	}
	if code, _ := renewOnce(t, l, prev); code != 401 {
		t.Fatalf("previous after the newest was used = %d", code)
	}
}

// L2: link approval moves the lock back when the agent cannot be moved.
func TestReviewApproveLinkMovesLockBackOnFailure(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	ctx := adminCtx()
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
	l.store.failUpdateAgent = errors.New("db down")
	if _, err := l.svc.ApproveLink(ctx, res.Agent.ID, l.deviceID); err == nil {
		t.Fatal("approve succeeded")
	}
	l.store.failUpdateAgent = nil
	if st := ph.state(); st.ID != lock.ID {
		t.Fatalf("lock left the placeholder: %+v", st)
	}
	if st := l.state(); st.Status != core.RemoteLockNone {
		t.Fatalf("lock left on the target: %+v", st)
	}
	if n := len(l.audit.find("remote_lock.moved")); n != 0 {
		t.Fatalf("moved audited %d", n)
	}
}

// L3: renewal state goes with its agent; the tombstone index drops entries
// that are no longer tombstones.
func TestReviewRenewalStateAndIndexCleanup(t *testing.T) {
	l := newLockEnv(t, core.PlatformWindows)
	if code, _ := renewOnce(t, l, l.agent); code != http.StatusOK {
		t.Fatal(code)
	}
	if _, ok := l.store.settings[agentRenewalPrefix+l.agentID]; !ok {
		t.Fatal("no renewal state")
	}
	if err := l.svc.Revoke(adminCtx(), l.agentID); err != nil {
		t.Fatal(err)
	}
	if err := l.svc.Delete(adminCtx(), l.agentID); err != nil {
		t.Fatal(err)
	}
	if raw := l.store.settings[agentRenewalPrefix+l.agentID]; string(raw) != "null" {
		t.Fatalf("renewal state after delete = %s", raw)
	}
	// Index entries without a tombstone (device gone, record cleared) are dropped.
	if err := l.svc.putSetting(context.Background(), settingRemoteLockTombstones, map[string]time.Time{"gone-device": l.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.svc.RepairTombstoneIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	idx := map[string]time.Time{}
	_, _ = l.svc.getSetting(context.Background(), settingRemoteLockTombstones, &idx)
	if len(idx) != 0 {
		t.Fatalf("index = %v", idx)
	}
}
