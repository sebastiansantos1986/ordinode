package agentapi

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Security review R1 (ticket race): a console viewer copies the install
// ticket from the command shown by GET /commands and races the genuine
// agent after the device acknowledged the install. With delivery-time
// tickets the stored command holds only a placeholder, so the copied value
// never enrolls; the existing agent and the MDM device stay untouched.
func TestViewerCopiedTicketCannotEnroll(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.SetDeploymentSettings(bg, core.AgentDeploymentSettings{MacOS: macPackage(), Windows: winPackage()}); err != nil {
		t.Fatal(err)
	}
	win := e.mdmDevice(core.PlatformWindows, "") // Windows MDM: serial unknown until MDM inventory
	legit, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{DeviceID: win.ID}), newAgentKey(t), core.PlatformWindows, ""))
	if err != nil || legit.DeviceID != win.ID {
		t.Fatalf("legit: %v", err)
	}
	cmds, err := e.svc.Deploy(bg, win.ID)
	if err != nil {
		t.Fatal(err)
	}
	viewerCopy := msiTicket(t, cmds[0]) // what GET /api/v1/commands/{id} shows a viewer
	stored, _ := e.cmds.Get(bg, cmds[0].ID)
	if msiTicket(t, *stored) != viewerCopy {
		t.Fatal("stored and returned command differ")
	}
	e.cmds.setStatus(t, cmds[0].ID, core.CommandAcknowledged)

	// The attack of the review: enroll with the copied value after the ack.
	if _, err := e.svc.Enroll(bg, enrollReq(viewerCopy, newAgentKey(t), core.PlatformWindows, "VICTIMSER123")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("viewer-copied ticket: %v, want ErrTokenInvalid", err)
	}
	if a, _ := e.store.GetAgent(bg, legit.Agent.ID); a.Status != core.AgentStatusActive {
		t.Fatal("existing agent replaced by the attacker")
	}
	if d, _ := e.store.GetDevice(bg, win.ID); d.SerialNumber != "" {
		t.Fatalf("device serial changed to %q", d.SerialNumber)
	}

	// The genuine agent gets its ticket only through the MDM delivery.
	delivered := msiTicket(t, e.cmds.deliver(t, e.svc, cmds[0].ID))
	real, err := e.svc.Enroll(bg, enrollReq(delivered, newAgentKey(t), core.PlatformWindows, "REALSERIAL1"))
	if err != nil || real.DeviceID != win.ID {
		t.Fatalf("genuine enroll: %v", err)
	}
	if a, _ := e.store.GetAgent(bg, legit.Agent.ID); a.Status != core.AgentStatusRevoked {
		t.Fatal("genuine agent did not replace the previous one")
	}
	// Agents never set MDM device fields (serial, hostname, OS).
	if _, err := e.svc.Inventory(bg, real.Agent.ID, core.AgentInventory{OS: &core.AgentOS{Version: "10.0.26100.9999"}}); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.store.GetDevice(bg, win.ID); d.SerialNumber != "" || d.DeviceName != win.DeviceName || d.OSVersion != win.OSVersion {
		t.Fatalf("agent changed MDM device fields: %+v", d)
	}
	for _, ev := range e.audit.events {
		for _, v := range ev.Details {
			if strings.Contains(v, strings.TrimPrefix(delivered, TicketPrefix)) {
				t.Fatalf("ticket in audit event %s", ev.Action)
			}
		}
	}
}

// If a delivered ticket leaks anyway and the copy wins, the genuine agent's
// later redemption burns the ticket and purges everything the first agent
// wrote: its row, its certificate and its inventory snapshots.
func TestReplayedTicketPurgesAgentData(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.SetDeploymentSettings(bg, core.AgentDeploymentSettings{Windows: winPackage()}); err != nil {
		t.Fatal(err)
	}
	win := e.mdmDevice(core.PlatformWindows, "")
	cmds, err := e.svc.Deploy(bg, win.ID)
	if err != nil {
		t.Fatal(err)
	}
	ticket := msiTicket(t, e.cmds.deliver(t, e.svc, cmds[0].ID))
	e.cmds.setStatus(t, cmds[0].ID, core.CommandAcknowledged)
	first, err := e.svc.Enroll(bg, enrollReq(ticket, newAgentKey(t), core.PlatformWindows, "VICTIMSER123"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Inventory(bg, first.Agent.ID, core.AgentInventory{OS: &core.AgentOS{Version: "10.0.26100.9999"},
		Software: []core.AgentSoftware{{Name: "Fake", Version: "999"}}}); err != nil {
		t.Fatal(err)
	}
	if len(e.store.snapshots(win.ID)) != 1 {
		t.Fatal("no snapshot")
	}
	if _, err := e.svc.Enroll(bg, enrollReq(ticket, newAgentKey(t), core.PlatformWindows, "REALSERIAL1")); !errors.Is(err, core.ErrTokenInvalid) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := e.store.GetAgent(bg, first.Agent.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatal("replayed agent row kept")
	}
	if n := len(e.store.snapshots(win.ID)); n != 0 {
		t.Fatalf("%d snapshots of the replayed agent kept", n)
	}
	if c, _ := e.store.GetCertificateBySerial(bg, first.Agent.CertSerial); c == nil || c.RevokedAt == nil {
		t.Fatal("certificate of the replayed agent not revoked")
	}
	if d, _ := e.store.GetDevice(bg, win.ID); d.SerialNumber != "" {
		t.Fatalf("device serial = %q", d.SerialNumber)
	}
	if act, _ := e.svc.activeAgents(bg, win.ID); len(act) != 0 {
		t.Fatalf("active agents = %d", len(act))
	}
}

// Security review R2: notification actions are limited to one per
// notification and agent; repeats are idempotent.
func TestNotificationActionOncePerAgent(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "C02SPAM0001"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := e.svc.CreateNotification(core.WithActor(bg, "user:admin"), core.CreateNotificationRequest{DeviceID: res.DeviceID, Title: "x", Body: "y"})
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		fresh int
	)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			act, dup, err := e.svc.RecordAction(bg, res.Agent.ID, n.ID, core.NotificationActionInput{ActionID: core.NewID(),
				Action: core.NotificationActions[i%len(core.NotificationActions)]})
			if err != nil || act == nil {
				t.Errorf("action %d: %v", i, err)
				return
			}
			if !dup {
				mu.Lock()
				fresh++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	acts, _ := e.store.ListNotificationActions(bg, core.NotificationActionFilter{})
	if len(acts) != 1 || fresh != 1 {
		t.Fatalf("stored actions = %d, accepted as new = %d", len(acts), fresh)
	}
	act, dup, err := e.svc.RecordAction(bg, res.Agent.ID, n.ID, core.NotificationActionInput{ActionID: "again", Action: core.NotificationActions[0]})
	if err != nil || !dup || act.ActionID != acts[0].ActionID {
		t.Fatalf("repeat = %+v %v %v", act, dup, err)
	}
}

// Security review R3: an 8 MiB body of empty objects decoded to millions of
// elements (1.29 GB allocated). It is now refused before decoding, with
// bounded allocation.
func TestInventoryDecodeAmplificationBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString(`{"software":[`)
	for b.Len() < core.MaxAgentRequestBytes-10 {
		b.WriteString(`{},`)
	}
	b.Truncate(b.Len() - 1)
	b.WriteString(`]}`)
	body := b.Bytes()
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	r := httptest.NewRequest(http.MethodPost, core.PathAgentInventory, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	var inv core.AgentInventory
	err := readJSON(httptest.NewRecorder(), r, &inv)
	runtime.ReadMemStats(&m1)
	if !errors.Is(err, errTooLarge) {
		t.Fatalf("err = %v, want errTooLarge", err)
	}
	if delta := m1.TotalAlloc - m0.TotalAlloc; delta > 64<<20 {
		t.Fatalf("decode allocated %d MB", delta>>20)
	}

	// The bounds: MaxAgentSoftwareItems elements pass, one more does not;
	// overlong strings are refused.
	build := func(n int) []byte {
		var b bytes.Buffer
		b.WriteString(`{"software":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"name":"a"}`)
		}
		b.WriteString(`]}`)
		return b.Bytes()
	}
	if err := checkJSONBounds(build(core.MaxAgentSoftwareItems), core.MaxAgentRequestArrayItems, core.MaxAgentJSONStringBytes); err != nil {
		t.Fatal(err)
	}
	if err := checkJSONBounds(build(core.MaxAgentSoftwareItems+1), core.MaxAgentRequestArrayItems, core.MaxAgentJSONStringBytes); !errors.Is(err, errTooLarge) {
		t.Fatal(err)
	}
	long := []byte(`{"software":[{"name":"` + strings.Repeat("x", core.MaxAgentJSONStringBytes+1) + `"}]}`)
	if err := checkJSONBounds(long, core.MaxAgentRequestArrayItems, core.MaxAgentJSONStringBytes); !errors.Is(err, errTooLarge) {
		t.Fatal(err)
	}
	// Escaped quotes and brackets inside strings do not confuse the scan.
	tricky := []byte(`{"a":"x\"],[,,,\\","b":[1,[2,3],{"c":"]"}]}`)
	if err := checkJSONBounds(tricky, 3, 100); err != nil {
		t.Fatal(err)
	}
	if err := checkJSONBounds(tricky, 2, 100); !errors.Is(err, errTooLarge) {
		t.Fatal(err)
	}
	deep := []byte(strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1))
	if err := checkJSONBounds(deep, 10, 10); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

// Agent snapshot retention and per-agent rate limits.
func TestInventoryRetentionAndRateLimit(t *testing.T) {
	e := newEnv(t)
	k := newAgentKey(t)
	res, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), k, core.PlatformMacOS, "C02RATE0001"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < core.AgentSnapshotsRetained+5; i++ {
		if _, err := e.svc.Inventory(bg, res.Agent.ID, core.AgentInventory{}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(e.store.snapshots(res.DeviceID)); n != core.AgentSnapshotsRetained {
		t.Fatalf("snapshots kept = %d", n)
	}

	e.startTLS()
	now := time.Now()
	e.h.now = func() time.Time { return now }
	c := e.client(k.tlsCert(res.Certificate))
	url := e.server.URL + core.PathAgentInventory
	for i := 0; i < InventoryBurst; i++ {
		if code := do(t, c, http.MethodPost, url, core.AgentInventory{}, nil); code != http.StatusOK {
			t.Fatalf("inventory %d of the burst: %d", i, code)
		}
	}
	if code := do(t, c, http.MethodPost, url, core.AgentInventory{}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("inventory over the burst: %d", code)
	}
	now = now.Add(time.Minute)
	if code := do(t, c, http.MethodPost, url, core.AgentInventory{}, nil); code != http.StatusOK {
		t.Fatalf("inventory a minute later: %d", code)
	}
	if code := do(t, c, http.MethodPost, url, core.AgentInventory{}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("second inventory in that minute: %d", code)
	}
	now = now.Add(time.Minute)
	calls := 0
	for ; calls < AgentCallsPerMinute; calls++ {
		if code := do(t, c, http.MethodGet, e.server.URL+core.PathAgentPolicy, nil, nil); code != http.StatusOK {
			t.Fatalf("call %d: %d", calls, code)
		}
	}
	if code := do(t, c, http.MethodGet, e.server.URL+core.PathAgentPolicy, nil, nil); code != http.StatusTooManyRequests {
		t.Fatalf("call over the per-agent limit: %d", code)
	}
}

// Security review R5: RejectLink and ApproveLink racing on one pending
// agent: exactly one wins, and the result is consistent.
func TestRejectLinkApproveLinkRace(t *testing.T) {
	for round := 0; round < 20; round++ {
		e := newEnv(t)
		mdm := e.mdmDevice(core.PlatformMacOS, "C02RACE0001")
		res, err := e.svc.Enroll(bg, enrollReq(e.token(core.CreateAgentTokenRequest{}), newAgentKey(t), core.PlatformMacOS, "C02RACE0001"))
		if err != nil || res.Agent.PendingLink == nil {
			t.Fatalf("pending enroll: %v", err)
		}
		var (
			wg         sync.WaitGroup
			aerr, rerr error
			start      = make(chan struct{})
		)
		wg.Add(2)
		go func() { defer wg.Done(); <-start; _, aerr = e.svc.ApproveLink(bg, res.Agent.ID, "") }()
		go func() { defer wg.Done(); <-start; rerr = e.svc.RejectLink(bg, res.Agent.ID) }()
		close(start)
		wg.Wait()
		if (aerr == nil) == (rerr == nil) {
			t.Fatalf("round %d: approve=%v reject=%v (exactly one must succeed)", round, aerr, rerr)
		}
		a, gerr := e.store.GetAgent(bg, res.Agent.ID)
		if aerr == nil {
			if !errors.Is(rerr, core.ErrNotFound) || gerr != nil || a.DeviceID != mdm.ID || a.Status != core.AgentStatusActive {
				t.Fatalf("round %d: approved, then %v / %+v %v", round, rerr, a, gerr)
			}
		} else if !errors.Is(gerr, core.ErrNotFound) {
			t.Fatalf("round %d: rejected but agent kept: %+v", round, a)
		}
	}
}
