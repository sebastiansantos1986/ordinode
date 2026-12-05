package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// fakeRemoteLocks records calls; the real logic is tested in agentapi.
type fakeRemoteLocks struct {
	mu      sync.Mutex
	calls   []string
	created bool
	err     error
}

func (f *fakeRemoteLocks) rec(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeRemoteLocks) RemoteLock(_ context.Context, id string) (*core.RemoteLock, error) {
	f.rec("get " + id)
	return &core.RemoteLock{DeviceID: id, Status: core.RemoteLockNone}, f.err
}

func (f *fakeRemoteLocks) Lock(ctx context.Context, id string, req core.RemoteLockRequest) (*core.RemoteLock, bool, error) {
	f.rec(fmt.Sprintf("lock %s %s|%s|%s|%s", id, req.Reason, req.ConfirmName, req.Message, core.ActorFromContext(ctx)))
	if f.err != nil {
		return nil, false, f.err
	}
	return &core.RemoteLock{ID: "l1", DeviceID: id, Action: core.RemoteLockActionLock, Status: core.RemoteLockSent}, f.created, nil
}

func (f *fakeRemoteLocks) Unlock(_ context.Context, id string, req core.RemoteUnlockRequest) (*core.RemoteLock, error) {
	f.rec("unlock " + id + " " + req.Reason)
	if f.err != nil {
		return nil, f.err
	}
	return &core.RemoteLock{ID: "l1", DeviceID: id, Action: core.RemoteLockActionUnlock, Status: core.RemoteLockSent}, nil
}

func (f *fakeRemoteLocks) Forget(_ context.Context, id string, req core.RemoteLockForgetRequest) (*core.RemoteLockCode, error) {
	f.rec("forget " + id + " " + req.Reason + "|" + req.ConfirmName)
	if f.err != nil {
		return nil, f.err
	}
	if req.ConfirmName == "with-code" {
		return &core.RemoteLockCode{LockID: "l1", Code: "ABCD-EFGH-JK23-4567", Forgotten: true}, nil
	}
	return nil, nil
}

func (f *fakeRemoteLocks) DeleteKeptCode(_ context.Context, id string, req core.RemoteUnlockRequest) error {
	f.rec("delete-kept " + id + " " + req.Reason)
	return f.err
}

func (f *fakeRemoteLocks) KeptCodes(context.Context) ([]core.RemoteLockKept, error) {
	f.rec("kept")
	return []core.RemoteLockKept{{DeviceID: "gone", DeviceDeleted: true, LockID: "l1"}}, f.err
}

func (f *fakeRemoteLocks) RevealUnlockCode(_ context.Context, id string) (*core.RemoteLockCode, error) {
	f.rec("code " + id)
	if f.err != nil {
		return nil, f.err
	}
	return &core.RemoteLockCode{LockID: "l1", Code: "ABCD-EFGH-JK23-4567", Account: core.RemoteLockAccount}, nil
}

func (f *fakeRemoteLocks) Instruction(context.Context, string, string) (*core.AgentLockInstruction, error) {
	return nil, core.ErrNotImplemented
}

func (f *fakeRemoteLocks) Report(context.Context, string, string, core.AgentLockReport) (*core.RemoteLock, error) {
	return nil, core.ErrNotImplemented
}

func TestRemoteLockRoutes(t *testing.T) {
	h := newHarness(t)
	wantError(t, h.do("GET", "/api/v1/devices/d1/remote-lock", nil), 501, "not_implemented")
	f := &fakeRemoteLocks{created: true}
	h.api.cfg.Services.RemoteLocks = f

	if got := decode[core.RemoteLock](t, h.do("GET", "/api/v1/devices/d1/remote-lock", nil)); got.Status != core.RemoteLockNone {
		t.Fatalf("get = %+v", got)
	}
	w := h.do("POST", "/api/v1/devices/d1/remote-lock", `{"message":"Call IT","reason":"stolen","confirm_name":"PC-1"}`)
	wantStatus(t, w, http.StatusCreated)
	if last := f.calls[len(f.calls)-1]; last != "lock d1 stolen|PC-1|Call IT|api:bootstrap" {
		t.Fatalf("lock call = %q", last)
	}
	f.created = false
	wantStatus(t, h.do("POST", "/api/v1/devices/d1/remote-lock", `{"reason":"again","confirm_name":"PC-1"}`), http.StatusOK)
	wantStatus(t, h.do("POST", "/api/v1/devices/d1/remote-lock/unlock", `{"reason":"found"}`), http.StatusOK)
	wantStatus(t, h.do("POST", "/api/v1/devices/d1/remote-lock/forget", `{"reason":"lost for good","confirm_name":"PC-1"}`), http.StatusNoContent)
	wantStatus(t, h.do("POST", "/api/v1/devices/d1/remote-lock/delete-kept-code", `{"reason":"returned"}`), http.StatusNoContent)
	if w := h.do("POST", "/api/v1/devices/d1/remote-lock/forget", `{"reason":"lost","confirm_name":"with-code"}`); w.Code != 200 ||
		!strings.Contains(w.Body.String(), "ABCD-EFGH") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("forget with code: %d %s", w.Code, w.Body.String())
	}
	w = h.do("POST", "/api/v1/devices/d1/remote-lock/unlock-code", nil)
	wantStatus(t, w, http.StatusOK)
	if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), "ABCD-EFGH-JK23-4567") {
		t.Fatalf("code response: %v %s", w.Header(), w.Body.String())
	}
	// Bodies are required for lock and unlock (reason).
	wantError(t, h.do("POST", "/api/v1/devices/d1/remote-lock", nil), 400, "bad_request")
	// Service errors map as usual.
	f.err = fmt.Errorf("x: %w", core.ErrConflict)
	wantError(t, h.do("POST", "/api/v1/devices/d1/remote-lock/unlock-code", nil), 409, "conflict")
	f.err = fmt.Errorf("x: %w", core.ErrInvalid)
	wantError(t, h.do("POST", "/api/v1/devices/d1/remote-lock", `{"reason":"r","confirm_name":"x"}`), 400, "bad_request")
}

// Viewers may read the state only; API tokens (even read-write) may not
// lock, unlock or read the code.
func TestRemoteLockRoles(t *testing.T) {
	h := newHarness(t)
	f := &fakeRemoteLocks{created: true}
	h.api.cfg.Services.RemoteLocks = f
	h.mkUser("admin1", core.RoleAdmin)
	h.mkUser("viewer1", core.RoleViewer)
	vt := h.login("viewer1", userPassword)
	at := h.login("admin1", userPassword)
	lockBody := `{"reason":"r","confirm_name":"PC-1"}`
	writes := [][2]string{{"/api/v1/devices/d1/remote-lock", lockBody}, {"/api/v1/devices/d1/remote-lock/unlock", `{"reason":"r"}`},
		{"/api/v1/devices/d1/remote-lock/unlock-code", "{}"}, {"/api/v1/devices/d1/remote-lock/forget", `{"reason":"r"}`},
		{"/api/v1/devices/d1/remote-lock/delete-kept-code", `{"reason":"r"}`}}

	wantStatus(t, h.do("GET", "/api/v1/devices/d1/remote-lock", nil, noAuth(), browser(vt)), 200)
	// The kept-code list is admin-only, even for reading.
	wantError(t, h.do("GET", "/api/v1/agents/kept-unlock-codes", nil, noAuth(), browser(vt)), 403, "forbidden")
	wantError(t, h.do("GET", "/api/v1/agents/kept-unlock-codes", nil, withAuth("Bearer "+apiSecret)), 403, "forbidden")
	if w := h.do("GET", "/api/v1/agents/kept-unlock-codes", nil, noAuth(), browser(at)); w.Code != 200 || !strings.Contains(w.Body.String(), `"device_deleted":true`) {
		t.Fatalf("admin kept list = %d %s", w.Code, w.Body.String())
	}
	for _, wr := range writes {
		wantError(t, h.do("POST", wr[0], wr[1], noAuth(), browser(vt)), 403, "forbidden")
		wantError(t, h.do("POST", wr[0], wr[1], withAuth("Bearer "+apiSecret)), 403, "forbidden")
		if w := h.do("POST", wr[0], wr[1], noAuth(), browser(at)); w.Code/100 != 2 {
			t.Errorf("admin %s: %d %s", wr[0], w.Code, w.Body.String())
		}
		wantStatus(t, h.do("POST", wr[0], wr[1], noAuth()), 401)
	}
	// Only the viewer's GET, the admin's list and the admin's five POSTs reached the service.
	if len(f.calls) != 7 {
		t.Fatalf("service calls = %q", f.calls)
	}
}
