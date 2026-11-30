package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const (
	bootstrapSecret = "boot-secret-0123456789"
	apiSecret       = "api-secret-abcdef"
	serverURL       = "https://mdm.example.com"
)

type harness struct {
	t       *testing.T
	api     *API
	mux     *http.ServeMux
	dev     *fakeDevices
	enr     *fakeEnrollments
	cmd     *fakeCommands
	prof    *fakeProfiles
	audit   *fakeAudit
	tokens  *fakeAPITokens
	ustore  *userStore
	users   core.UserService
	clock   *core.FixedClock
	mu      sync.Mutex
	actors  []string
	logBuf  *bytes.Buffer
	authHdr string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		t:     t,
		dev:   &fakeDevices{},
		enr:   &fakeEnrollments{},
		cmd:   &fakeCommands{},
		prof:  &fakeProfiles{},
		audit: &fakeAudit{},
		tokens: &fakeAPITokens{secrets: map[string]*core.APIToken{
			apiSecret: {ID: "tok-1", Name: "ci"},
		}},
		authHdr: "Bearer " + bootstrapSecret,
		ustore:  newUserStore(),
		clock:   core.NewFixedClock(time.Now()),
	}
	// The real core UserService over a minimal store (cheap PBKDF2).
	usvc, err := core.NewServices(core.Deps{Store: h.ustore, Clock: h.clock, Log: discardLogger(), PasswordIterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	h.users = usvc.Users
	a, err := New(Config{
		Services: &core.Services{
			Devices: h.dev, Enrollments: h.enr, Commands: h.cmd,
			Profiles: h.prof, Audit: h.audit, APITokens: h.tokens, Users: h.users,
		},
		BootstrapToken: bootstrapSecret,
		ServerURL:      serverURL,
		Info:           Info{Version: "1.2.3", PushConfigured: true, APNsTopic: "com.apple.mgmt.X", Platforms: []core.Platform{core.PlatformMacOS, core.PlatformWindows}},
		Log:            discardLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.api = a
	h.mux = http.NewServeMux()
	a.Register(h.mux)
	return h
}

// recordActor stores the audit actor of the request context.
func (h *harness) recordActor(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.actors = append(h.actors, core.ActorFromContext(ctx))
}

func (h *harness) lastActor() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.actors) == 0 {
		return ""
	}
	return h.actors[len(h.actors)-1]
}

type reqOpt func(*http.Request)

func withAuth(v string) reqOpt { return func(r *http.Request) { r.Header.Set("Authorization", v) } }
func noAuth() reqOpt           { return func(r *http.Request) { r.Header.Del("Authorization") } }
func withCT(v string) reqOpt   { return func(r *http.Request) { r.Header.Set("Content-Type", v) } }

func (h *harness) do(method, path string, body any, opts ...reqOpt) *httptest.ResponseRecorder {
	h.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
		ct = "application/json"
	case []byte:
		rd = bytes.NewReader(b)
		ct = "application/json"
	default:
		js, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		rd = bytes.NewReader(js)
		ct = "application/json"
	}
	r := httptest.NewRequest(method, path, rd)
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	r.Header.Set("Authorization", h.authHdr)
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %T: %v; body=%s", v, err, w.Body.String())
	}
	return v
}

func wantError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) ErrorBody {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d; body=%s", w.Code, status, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	e := decode[ErrorBody](t, w)
	if e.Error.Code != code {
		t.Fatalf("error code = %q, want %q (msg %q)", e.Error.Code, code, e.Error.Message)
	}
	if e.Error.Message == "" {
		t.Fatalf("empty error message")
	}
	return e
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d; body=%s", w.Code, status, w.Body.String())
	}
}

// ---------------------------------------------------------------------------

func TestNewValidation(t *testing.T) {
	full := func() *core.Services {
		return &core.Services{Devices: &fakeDevices{}, Enrollments: &fakeEnrollments{}, Commands: &fakeCommands{},
			Profiles: &fakeProfiles{}, Audit: &fakeAudit{}, APITokens: &fakeAPITokens{}}
	}
	tests := []struct {
		name string
		svc  *core.Services
		ok   bool
	}{
		{"nil services", nil, false},
		{"missing devices", func() *core.Services { s := full(); s.Devices = nil; return s }(), false},
		{"missing api tokens", func() *core.Services { s := full(); s.APITokens = nil; return s }(), false},
		{"missing audit", func() *core.Services { s := full(); s.Audit = nil; return s }(), false},
		{"complete", full(), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := New(Config{Services: tc.svc})
			if tc.ok {
				if err != nil || a == nil {
					t.Fatalf("New: %v", err)
				}
				return
			}
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestAuth(t *testing.T) {
	tests := []struct {
		name      string
		opts      []reqOpt
		authErr   error
		status    int
		wantActor string
	}{
		{"missing header", []reqOpt{noAuth()}, nil, 401, ""},
		{"wrong scheme", []reqOpt{withAuth("Basic " + bootstrapSecret)}, nil, 401, ""},
		{"bearer without secret", []reqOpt{withAuth("Bearer ")}, nil, 401, ""},
		{"bearer only", []reqOpt{withAuth("Bearer")}, nil, 401, ""},
		{"invalid secret", []reqOpt{withAuth("Bearer nope")}, nil, 401, ""},
		{"bootstrap prefix only", []reqOpt{withAuth("Bearer " + bootstrapSecret[:5])}, nil, 401, ""},
		{"bootstrap", nil, nil, 200, "api:bootstrap"},
		{"bootstrap lowercase scheme", []reqOpt{withAuth("bearer " + bootstrapSecret)}, nil, 200, "api:bootstrap"},
		{"api token is audited by ID, not name", []reqOpt{withAuth("Bearer " + apiSecret)}, nil, 200, "api:token:tok-1"},
		{"service says not found", []reqOpt{withAuth("Bearer other")}, fmt.Errorf("x: %w", core.ErrNotFound), 401, ""},
		{"backend failure", []reqOpt{withAuth("Bearer other")}, errors.New("db down"), 500, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.tokens.authErr = tc.authErr
			h.dev.list = func(ctx context.Context, f core.DeviceFilter) ([]core.Device, error) {
				h.recordActor(ctx)
				return nil, nil
			}
			w := h.do("GET", "/api/v1/devices", nil, tc.opts...)
			switch tc.status {
			case 200:
				wantStatus(t, w, 200)
				if got := h.lastActor(); got != tc.wantActor {
					t.Fatalf("actor = %q, want %q", got, tc.wantActor)
				}
			case 401:
				wantError(t, w, 401, "unauthorized")
				if !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
					t.Fatalf("WWW-Authenticate = %q", w.Header().Get("WWW-Authenticate"))
				}
				if h.lastActor() != "" {
					t.Fatal("handler ran without auth")
				}
			default:
				e := wantError(t, w, tc.status, "internal")
				if strings.Contains(e.Error.Message, "db down") {
					t.Fatal("internal error leaked")
				}
			}
		})
	}
}

func TestAuthNoBootstrapConfigured(t *testing.T) {
	h := newHarness(t)
	a, err := New(Config{Services: h.api.cfg.Services, Log: discardLogger()})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.Register(mux)
	h.dev.list = func(context.Context, core.DeviceFilter) ([]core.Device, error) { return nil, nil }
	for _, hdr := range []string{"Bearer " + bootstrapSecret, "Bearer "} {
		r := httptest.NewRequest("GET", "/api/v1/devices", nil)
		r.Header.Set("Authorization", hdr)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		wantError(t, w, 401, "unauthorized")
	}
	r := httptest.NewRequest("GET", "/api/v1/devices", nil)
	r.Header.Set("Authorization", "Bearer "+apiSecret)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	wantStatus(t, w, 200)
}

func TestUnauthenticatedEndpoints(t *testing.T) {
	h := newHarness(t)
	w := h.do("GET", "/api/v1/health", nil, noAuth())
	wantStatus(t, w, 200)
	if got := decode[map[string]string](t, w)["status"]; got != "ok" {
		t.Fatalf("health = %q", got)
	}
	w = h.do("GET", "/api/v1/openapi.json", nil, noAuth())
	wantStatus(t, w, 200)
	doc := decode[map[string]any](t, w)
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.") {
		t.Fatalf("openapi version = %v", doc["openapi"])
	}
	// Info and unknown paths are protected.
	wantError(t, h.do("GET", "/api/v1/info", nil, noAuth()), 401, "unauthorized")
	wantError(t, h.do("GET", "/api/v1/nope", nil, noAuth()), 401, "unauthorized")
	// Health rejects other methods.
	wantError(t, h.do("POST", "/api/v1/health", nil, noAuth()), 405, "method_not_allowed")
}

func TestInfo(t *testing.T) {
	h := newHarness(t)
	w := h.do("GET", "/api/v1/info", nil)
	wantStatus(t, w, 200)
	info := decode[Info](t, w)
	if info.ServerURL != serverURL || info.Version != "1.2.3" || !info.PushConfigured || len(info.Platforms) != 2 {
		t.Fatalf("info = %+v", info)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing Cache-Control: no-store")
	}
}

func TestErrorMapping(t *testing.T) {
	tests := []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("device x: %w", core.ErrNotFound), 404, "not_found"},
		{fmt.Errorf("dup: %w", core.ErrConflict), 409, "conflict"},
		{fmt.Errorf("bad: %w", core.ErrInvalid), 400, "bad_request"},
		{fmt.Errorf("no: %w", core.ErrUnauthorized), 401, "unauthorized"},
		{core.ErrTokenInvalid, 401, "unauthorized"},
		{fmt.Errorf("stub: %w", core.ErrNotImplemented), 501, "not_implemented"},
		{errors.New("pq: password=hunter2 connection refused"), 500, "internal"},
	}
	for _, tc := range tests {
		t.Run(tc.code, func(t *testing.T) {
			h := newHarness(t)
			h.dev.get = func(context.Context, string) (*core.Device, error) { return nil, tc.err }
			e := wantError(t, h.do("GET", "/api/v1/devices/d1", nil), tc.status, tc.code)
			if tc.status >= 500 && strings.Contains(e.Error.Message, "hunter2") {
				t.Fatalf("internal error leaked: %q", e.Error.Message)
			}
			if tc.status == 404 && !strings.Contains(e.Error.Message, "not found") {
				t.Fatalf("message = %q", e.Error.Message)
			}
		})
	}
}

func TestRoutingErrors(t *testing.T) {
	h := newHarness(t)
	wantError(t, h.do("GET", "/api/v1/nope", nil), 404, "not_found")
	wantError(t, h.do("GET", "/api/v1/devices/d1/actions/explode", nil), 405, "method_not_allowed")
	wantError(t, h.do("POST", "/api/v1/devices/d1/actions/explode", nil), 404, "not_found")
	w := h.do("PATCH", "/api/v1/profiles/p1", nil)
	wantError(t, w, 405, "method_not_allowed")
	if got := w.Header().Get("Allow"); got != "DELETE, GET, PUT" {
		t.Fatalf("Allow = %q", got)
	}
	w = h.do("POST", "/api/v1/devices", nil)
	wantError(t, w, 405, "method_not_allowed")
	if got := w.Header().Get("Allow"); got != "GET" {
		t.Fatalf("Allow = %q", got)
	}
}

func TestPagination(t *testing.T) {
	mk := func(n int) []core.Device {
		out := make([]core.Device, n)
		for i := range out {
			out[i].ID = fmt.Sprintf("d%d", i)
		}
		return out
	}
	tests := []struct {
		name       string
		query      string
		returned   int
		wantPage   core.Page
		wantNext   *int
		wantStatus int
	}{
		{"defaults, short page", "", 3, core.Page{Limit: 50}, nil, 200},
		{"full page", "?limit=2&offset=4", 2, core.Page{Limit: 2, Offset: 4}, ptr(6), 200},
		{"short page with offset", "?limit=5&offset=10", 1, core.Page{Limit: 5, Offset: 10}, nil, 200},
		{"empty", "?limit=5", 0, core.Page{Limit: 5}, nil, 200},
		{"limit zero means default", "?limit=0", 50, core.Page{Limit: 50}, ptr(50), 200},
		{"limit capped", "?limit=100000", 0, core.Page{Limit: core.MaxPageLimit}, nil, 200},
		{"negative limit", "?limit=-1", 0, core.Page{}, nil, 400},
		{"non-numeric offset", "?offset=abc", 0, core.Page{}, nil, 400},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			var got core.DeviceFilter
			h.dev.list = func(_ context.Context, f core.DeviceFilter) ([]core.Device, error) {
				got = f
				return mk(tc.returned), nil
			}
			w := h.do("GET", "/api/v1/devices"+tc.query, nil)
			if tc.wantStatus != 200 {
				wantError(t, w, tc.wantStatus, "bad_request")
				return
			}
			wantStatus(t, w, 200)
			if got.Page != tc.wantPage {
				t.Fatalf("page = %+v, want %+v", got.Page, tc.wantPage)
			}
			raw := decode[map[string]json.RawMessage](t, w)
			if string(raw["items"]) == "null" {
				t.Fatal("items is null")
			}
			if _, ok := raw["next_offset"]; !ok {
				t.Fatal("next_offset missing")
			}
			resp := decode[ListResponse[core.Device]](t, w)
			if len(resp.Items) != tc.returned {
				t.Fatalf("items = %d", len(resp.Items))
			}
			if (resp.NextOffset == nil) != (tc.wantNext == nil) ||
				(resp.NextOffset != nil && *resp.NextOffset != *tc.wantNext) {
				t.Fatalf("next_offset = %v, want %v", deref(resp.NextOffset), deref(tc.wantNext))
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func deref(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestListDevicesFilters(t *testing.T) {
	tests := []struct {
		query  string
		want   core.DeviceFilter
		status int
	}{
		{"?platform=macos&status=enrolled&search=MacBook", core.DeviceFilter{Platform: "macos", Status: "enrolled", Search: "MacBook"}, 200},
		{"?platform=windows&q=desk", core.DeviceFilter{Platform: "windows", Search: "desk"}, 200},
		{"?status=pending", core.DeviceFilter{Status: "pending"}, 200},
		{"?platform=linux", core.DeviceFilter{}, 400},
		{"?status=broken", core.DeviceFilter{}, 400},
	}
	for _, tc := range tests {
		t.Run(tc.query, func(t *testing.T) {
			h := newHarness(t)
			var got core.DeviceFilter
			h.dev.list = func(_ context.Context, f core.DeviceFilter) ([]core.Device, error) {
				got = f
				return []core.Device{{ID: "d1", Platform: core.PlatformMacOS}}, nil
			}
			w := h.do("GET", "/api/v1/devices"+tc.query, nil)
			if tc.status != 200 {
				wantError(t, w, tc.status, "bad_request")
				return
			}
			wantStatus(t, w, 200)
			got.Page = core.Page{}
			if got != tc.want {
				t.Fatalf("filter = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestDeviceEndpoints(t *testing.T) {
	h := newHarness(t)
	dev := &core.Device{ID: "d1", Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled,
		Apple: &core.AppleDeviceState{Topic: "t", PushMagic: "SECRET-MAGIC", Token: []byte("tok")}}
	h.dev.get = func(_ context.Context, id string) (*core.Device, error) {
		if id != "d1" {
			return nil, core.ErrNotFound
		}
		return dev, nil
	}
	var deleted, unenrolled, reason string
	h.dev.del = func(_ context.Context, id string) error { deleted = id; return nil }
	h.dev.unenroll = func(ctx context.Context, id, r string) error {
		h.recordActor(ctx)
		unenrolled, reason = id, r
		return nil
	}
	var invPage core.Page
	h.dev.inventory = func(_ context.Context, id string, p core.Page) ([]core.InventorySnapshot, error) {
		invPage = p
		return []core.InventorySnapshot{{ID: "s1", DeviceID: id, Source: core.CommandDeviceInformation}}, nil
	}
	h.dev.enrollments = func(_ context.Context, id string) ([]core.Enrollment, error) {
		return []core.Enrollment{{ID: "e1", DeviceID: id}}, nil
	}
	h.prof.listAssignments = func(_ context.Context, f core.AssignmentFilter) ([]core.Assignment, error) {
		if f.DeviceID != "d1" || f.ProfileID != "" {
			t.Errorf("assignment filter = %+v", f)
		}
		return nil, nil
	}

	w := h.do("GET", "/api/v1/devices/d1", nil)
	wantStatus(t, w, 200)
	if strings.Contains(w.Body.String(), "SECRET-MAGIC") || strings.Contains(w.Body.String(), base64.StdEncoding.EncodeToString([]byte("tok"))) {
		t.Fatalf("secret leaked: %s", w.Body.String())
	}
	if got := decode[core.Device](t, w); got.ID != "d1" || got.Apple == nil {
		t.Fatalf("device = %+v", got)
	}
	wantError(t, h.do("GET", "/api/v1/devices/zzz", nil), 404, "not_found")

	wantStatus(t, h.do("DELETE", "/api/v1/devices/d1", nil), 204)
	if deleted != "d1" {
		t.Fatalf("deleted = %q", deleted)
	}
	w = h.do("POST", "/api/v1/devices/d1/unenroll", nil)
	wantStatus(t, w, 204)
	if w.Body.Len() != 0 {
		t.Fatalf("204 with body %q", w.Body.String())
	}
	if unenrolled != "d1" || reason != "admin" || h.lastActor() != "api:bootstrap" {
		t.Fatalf("unenroll = %q %q actor %q", unenrolled, reason, h.lastActor())
	}

	w = h.do("GET", "/api/v1/devices/d1/inventory?limit=1", nil)
	wantStatus(t, w, 200)
	inv := decode[ListResponse[core.InventorySnapshot]](t, w)
	if len(inv.Items) != 1 || inv.NextOffset == nil || *inv.NextOffset != 1 || invPage.Limit != 1 {
		t.Fatalf("inventory = %+v page %+v", inv, invPage)
	}

	w = h.do("GET", "/api/v1/devices/d1/enrollments", nil)
	wantStatus(t, w, 200)
	if e := decode[ListResponse[core.Enrollment]](t, w); len(e.Items) != 1 || e.Items[0].ID != "e1" {
		t.Fatalf("enrollments = %+v", e)
	}

	w = h.do("GET", "/api/v1/devices/d1/assignments", nil)
	wantStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("assignments body = %s", w.Body.String())
	}
	wantError(t, h.do("GET", "/api/v1/devices/zzz/assignments", nil), 404, "not_found")
}

func TestDeviceCommandsAndEnqueue(t *testing.T) {
	h := newHarness(t)
	var gotFilter core.CommandFilter
	h.cmd.list = func(_ context.Context, f core.CommandFilter) ([]core.Command, error) {
		gotFilter = f
		return []core.Command{{ID: "c1"}}, nil
	}
	w := h.do("GET", "/api/v1/devices/d1/commands?status=queued&status=sent,notnow&type=DeviceLock&limit=10", nil)
	wantStatus(t, w, 200)
	want := []core.CommandStatus{core.CommandQueued, core.CommandSent, core.CommandNotNow}
	if gotFilter.DeviceID != "d1" || gotFilter.Type != core.CommandDeviceLock || fmt.Sprint(gotFilter.Statuses) != fmt.Sprint(want) || gotFilter.Page.Limit != 10 {
		t.Fatalf("filter = %+v", gotFilter)
	}
	wantError(t, h.do("GET", "/api/v1/devices/d1/commands?status=bogus", nil), 400, "bad_request")

	var gotReq core.CommandRequest
	var gotDev string
	h.cmd.enqueue = func(ctx context.Context, id string, req core.CommandRequest) (*core.Command, error) {
		h.recordActor(ctx)
		gotDev, gotReq = id, req
		if id == "unenrolled" {
			return nil, fmt.Errorf("device not enrolled: %w", core.ErrConflict)
		}
		if req.PIN == "12" {
			return nil, fmt.Errorf("pin must be 6 digits: %w", core.ErrInvalid)
		}
		return &core.Command{ID: "c9", DeviceID: id, Type: req.Type, Status: core.CommandQueued}, nil
	}
	w = h.do("POST", "/api/v1/devices/d1/commands", `{"type":"DeviceLock","pin":"123456","message":"Lost"}`,
		withAuth("Bearer "+apiSecret))
	wantStatus(t, w, 201)
	if c := decode[core.Command](t, w); c.ID != "c9" || c.Status != core.CommandQueued {
		t.Fatalf("command = %+v", c)
	}
	if gotDev != "d1" || gotReq.Type != core.CommandDeviceLock || gotReq.PIN != "123456" || gotReq.Message != "Lost" {
		t.Fatalf("enqueue %q %+v", gotDev, gotReq)
	}
	if h.lastActor() != "api:token:tok-1" {
		t.Fatalf("actor = %q", h.lastActor())
	}

	tests := []struct {
		name   string
		path   string
		body   string
		opts   []reqOpt
		status int
		code   string
	}{
		{"conflict", "/api/v1/devices/unenrolled/commands", `{"type":"RestartDevice"}`, nil, 409, "conflict"},
		{"service validation", "/api/v1/devices/d1/commands", `{"type":"DeviceLock","pin":"12"}`, nil, 400, "bad_request"},
		{"missing type", "/api/v1/devices/d1/commands", `{"pin":"123456"}`, nil, 400, "bad_request"},
		{"unknown field", "/api/v1/devices/d1/commands", `{"type":"DeviceLock","color":"red"}`, nil, 400, "bad_request"},
		{"malformed", "/api/v1/devices/d1/commands", `{"type":`, nil, 400, "bad_request"},
		{"wrong type", "/api/v1/devices/d1/commands", `{"type":5}`, nil, 400, "bad_request"},
		{"trailing data", "/api/v1/devices/d1/commands", `{"type":"DeviceLock"} {}`, nil, 400, "bad_request"},
		{"empty body", "/api/v1/devices/d1/commands", ``, nil, 400, "bad_request"},
		{"text/plain", "/api/v1/devices/d1/commands", `{"type":"DeviceLock"}`, []reqOpt{withCT("text/plain")}, 415, "unsupported_media_type"},
		{"no content type", "/api/v1/devices/d1/commands", `{"type":"DeviceLock"}`, []reqOpt{withCT("")}, 415, "unsupported_media_type"},
		{"bad content type", "/api/v1/devices/d1/commands", `{"type":"DeviceLock"}`, []reqOpt{withCT(";;;")}, 415, "unsupported_media_type"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			if len(opts) == 1 {
				// Allow clearing the content type.
				o := opts[0]
				opts = []reqOpt{func(r *http.Request) {
					o(r)
					if r.Header.Get("Content-Type") == "" {
						r.Header.Del("Content-Type")
					}
				}}
			}
			wantError(t, h.do("POST", tc.path, tc.body, opts...), tc.status, tc.code)
		})
	}

	// JSON with charset parameter is accepted.
	wantStatus(t, h.do("POST", "/api/v1/devices/d1/commands", `{"type":"RestartDevice"}`,
		withCT("application/json; charset=utf-8")), 201)
}

func TestBodyTooLarge(t *testing.T) {
	h := newHarness(t)
	h.cmd.enqueue = func(context.Context, string, core.CommandRequest) (*core.Command, error) {
		t.Error("enqueue called")
		return nil, nil
	}
	big := `{"type":"DeviceLock","message":"` + strings.Repeat("a", maxBodyBytes) + `"}`
	wantError(t, h.do("POST", "/api/v1/devices/d1/commands", big), 413, "request_too_large")
}

func TestDeviceActions(t *testing.T) {
	tests := []struct {
		name     string
		action   string
		body     string
		platform core.Platform
		status   int
		wantReqs []core.CommandRequest
	}{
		{"lock", "lock", `{"pin":"123456","message":"Lost"}`, core.PlatformMacOS, 201,
			[]core.CommandRequest{{Type: core.CommandDeviceLock, PIN: "123456", Message: "Lost"}}},
		{"lock no body", "lock", ``, core.PlatformWindows, 201,
			[]core.CommandRequest{{Type: core.CommandDeviceLock}}},
		{"wipe", "wipe", `{"pin":"654321"}`, core.PlatformMacOS, 201,
			[]core.CommandRequest{{Type: core.CommandEraseDevice, PIN: "654321"}}},
		{"wipe with message rejected", "wipe", `{"pin":"654321","message":"x"}`, core.PlatformMacOS, 400, nil},
		{"lock unknown field", "lock", `{"pin":"1","foo":1}`, core.PlatformMacOS, 400, nil},
		{"restart", "restart", ``, core.PlatformMacOS, 201,
			[]core.CommandRequest{{Type: core.CommandRestartDevice}}},
		{"restart with body field", "restart", `{"pin":"1"}`, core.PlatformMacOS, 400, nil},
		{"refresh macos", "refresh-inventory", ``, core.PlatformMacOS, 201, []core.CommandRequest{
			{Type: core.CommandDeviceInformation}, {Type: core.CommandSecurityInfo},
			{Type: core.CommandInstalledApplicationList}, {Type: core.CommandProfileList}}},
		{"refresh windows", "refresh-inventory", `{}`, core.PlatformWindows, 201,
			[]core.CommandRequest{{Type: core.CommandDeviceInformation}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.dev.get = func(_ context.Context, id string) (*core.Device, error) {
				return &core.Device{ID: id, Platform: tc.platform}, nil
			}
			var reqs []core.CommandRequest
			h.cmd.enqueue = func(_ context.Context, id string, req core.CommandRequest) (*core.Command, error) {
				reqs = append(reqs, req)
				return &core.Command{ID: fmt.Sprintf("c%d", len(reqs)), DeviceID: id, Type: req.Type}, nil
			}
			w := h.do("POST", "/api/v1/devices/d1/actions/"+tc.action, tc.body)
			if tc.status != 201 {
				wantError(t, w, tc.status, "bad_request")
				if len(reqs) != 0 {
					t.Fatal("enqueued on error")
				}
				return
			}
			wantStatus(t, w, 201)
			if fmt.Sprintf("%+v", reqs) != fmt.Sprintf("%+v", tc.wantReqs) {
				t.Fatalf("reqs = %+v, want %+v", reqs, tc.wantReqs)
			}
			if tc.action == "refresh-inventory" {
				if l := decode[ListResponse[core.Command]](t, w); len(l.Items) != len(tc.wantReqs) {
					t.Fatalf("items = %+v", l)
				}
			} else if c := decode[core.Command](t, w); c.ID != "c1" {
				t.Fatalf("command = %+v", c)
			}
		})
	}

	t.Run("refresh unknown device", func(t *testing.T) {
		h := newHarness(t)
		h.dev.get = func(context.Context, string) (*core.Device, error) { return nil, core.ErrNotFound }
		wantError(t, h.do("POST", "/api/v1/devices/x/actions/refresh-inventory", nil), 404, "not_found")
	})
	t.Run("lock not enrolled", func(t *testing.T) {
		h := newHarness(t)
		h.cmd.enqueue = func(context.Context, string, core.CommandRequest) (*core.Command, error) {
			return nil, fmt.Errorf("x: %w", core.ErrConflict)
		}
		wantError(t, h.do("POST", "/api/v1/devices/x/actions/lock", nil), 409, "conflict")
	})
}

func TestCommandEndpoints(t *testing.T) {
	h := newHarness(t)
	var gotFilter core.CommandFilter
	h.cmd.list = func(_ context.Context, f core.CommandFilter) ([]core.Command, error) {
		gotFilter = f
		return nil, nil
	}
	w := h.do("GET", "/api/v1/commands?device_id=d7&status=error&type=EraseDevice&offset=3", nil)
	wantStatus(t, w, 200)
	if gotFilter.DeviceID != "d7" || len(gotFilter.Statuses) != 1 || gotFilter.Statuses[0] != core.CommandError ||
		gotFilter.Type != core.CommandEraseDevice || gotFilter.Page.Offset != 3 {
		t.Fatalf("filter = %+v", gotFilter)
	}
	if !strings.Contains(w.Body.String(), `"items":[]`) || !strings.Contains(w.Body.String(), `"next_offset":null`) {
		t.Fatalf("body = %s", w.Body.String())
	}

	h.cmd.get = func(_ context.Context, id string) (*core.Command, error) {
		if id != "c1" {
			return nil, core.ErrNotFound
		}
		return &core.Command{ID: "c1", ApplePayload: []byte("<plist/>")}, nil
	}
	w = h.do("GET", "/api/v1/commands/c1", nil)
	wantStatus(t, w, 200)
	if c := decode[core.Command](t, w); string(c.ApplePayload) != "<plist/>" {
		t.Fatalf("command = %+v", c)
	}
	wantError(t, h.do("GET", "/api/v1/commands/c2", nil), 404, "not_found")

	h.cmd.cancel = func(_ context.Context, id string) error {
		if id == "done" {
			return fmt.Errorf("terminal: %w", core.ErrConflict)
		}
		return nil
	}
	wantStatus(t, h.do("POST", "/api/v1/commands/c1/cancel", nil), 204)
	wantError(t, h.do("POST", "/api/v1/commands/done/cancel", nil), 409, "conflict")
}

func TestProfiles(t *testing.T) {
	mobileconfig := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string></dict></plist>`)
	h := newHarness(t)
	var created []core.ProfileInput
	h.prof.create = func(_ context.Context, in core.ProfileInput) (*core.Profile, error) {
		if in.Name == "dup" {
			return nil, fmt.Errorf("name taken: %w", core.ErrConflict)
		}
		created = append(created, in)
		return &core.Profile{ID: "p1", Name: in.Name, Platform: in.Platform, MobileConfig: in.MobileConfig,
			WindowsItems: in.WindowsItems, Version: 1}, nil
	}

	// JSON, macOS with base64 payload.
	w := h.do("POST", "/api/v1/profiles", map[string]any{
		"name": "Wi-Fi", "description": "corp", "platform": "macos", "mobileconfig": base64.StdEncoding.EncodeToString(mobileconfig),
	})
	wantStatus(t, w, 201)
	if p := decode[core.Profile](t, w); p.ID != "p1" || !bytes.Equal(p.MobileConfig, mobileconfig) {
		t.Fatalf("profile = %+v", p)
	}
	if !bytes.Equal(created[0].MobileConfig, mobileconfig) || created[0].Description != "corp" {
		t.Fatalf("created = %+v", created[0])
	}

	// Raw upload.
	w = h.do("POST", "/api/v1/profiles?name=Raw&description=up", mobileconfig, withCT("application/x-apple-aspen-config"))
	wantStatus(t, w, 201)
	if in := created[1]; in.Name != "Raw" || in.Description != "up" || in.Platform != core.PlatformMacOS || !bytes.Equal(in.MobileConfig, mobileconfig) {
		t.Fatalf("raw created = %+v", in)
	}

	// Windows items.
	items := []core.ProfileItem{{LocURI: "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength", Format: "int", Data: "8"}}
	w = h.do("POST", "/api/v1/profiles", map[string]any{"name": "Pwd", "platform": "windows", "windows_items": items})
	wantStatus(t, w, 201)
	if in := created[2]; in.Platform != core.PlatformWindows || len(in.WindowsItems) != 1 || in.WindowsItems[0].Data != "8" {
		t.Fatalf("windows created = %+v", in)
	}

	bad := []struct {
		name   string
		body   any
		opts   []reqOpt
		path   string
		status int
		code   string
	}{
		{"missing name", map[string]any{"platform": "windows", "windows_items": items}, nil, "", 400, "bad_request"},
		{"missing platform", map[string]any{"name": "x", "windows_items": items}, nil, "", 400, "bad_request"},
		{"bad platform", map[string]any{"name": "x", "platform": "ios"}, nil, "", 400, "bad_request"},
		{"macos without payload", map[string]any{"name": "x", "platform": "macos"}, nil, "", 400, "bad_request"},
		{"macos with items", map[string]any{"name": "x", "platform": "macos", "mobileconfig": "AAAA", "windows_items": items}, nil, "", 400, "bad_request"},
		{"windows without items", map[string]any{"name": "x", "platform": "windows"}, nil, "", 400, "bad_request"},
		{"windows with payload", map[string]any{"name": "x", "platform": "windows", "windows_items": items, "mobileconfig": "AAAA"}, nil, "", 400, "bad_request"},
		{"bad base64", `{"name":"x","platform":"macos","mobileconfig":"!!!"}`, nil, "", 400, "bad_request"},
		{"unknown field", `{"name":"x","platform":"macos","mobileconfig":"AAAA","extra":1}`, nil, "", 400, "bad_request"},
		{"raw without name", mobileconfig, []reqOpt{withCT("application/x-apple-aspen-config")}, "/api/v1/profiles", 400, "bad_request"},
		{"raw empty", []byte{}, []reqOpt{withCT("application/x-apple-aspen-config")}, "/api/v1/profiles?name=x", 400, "bad_request"},
		{"xml content type", mobileconfig, []reqOpt{withCT("text/xml")}, "/api/v1/profiles?name=x", 415, "unsupported_media_type"},
		{"duplicate", map[string]any{"name": "dup", "platform": "windows", "windows_items": items}, nil, "", 409, "conflict"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				path = "/api/v1/profiles"
			}
			wantError(t, h.do("POST", path, tc.body, tc.opts...), tc.status, tc.code)
		})
	}

	// List / get / update / delete.
	var gotFilter core.ProfileFilter
	h.prof.list = func(_ context.Context, f core.ProfileFilter) ([]core.Profile, error) {
		gotFilter = f
		return []core.Profile{{ID: "p1"}}, nil
	}
	wantStatus(t, h.do("GET", "/api/v1/profiles?platform=windows&limit=1", nil), 200)
	if gotFilter.Platform != core.PlatformWindows || gotFilter.Page.Limit != 1 {
		t.Fatalf("filter = %+v", gotFilter)
	}
	wantError(t, h.do("GET", "/api/v1/profiles?platform=x", nil), 400, "bad_request")

	h.prof.get = func(_ context.Context, id string) (*core.Profile, error) {
		if id != "p1" {
			return nil, core.ErrNotFound
		}
		return &core.Profile{ID: "p1", Name: "Wi-Fi"}, nil
	}
	wantStatus(t, h.do("GET", "/api/v1/profiles/p1", nil), 200)
	wantError(t, h.do("GET", "/api/v1/profiles/p2", nil), 404, "not_found")

	var updID string
	var updIn core.ProfileInput
	h.prof.update = func(_ context.Context, id string, in core.ProfileInput) (*core.Profile, error) {
		if id != "p1" {
			return nil, core.ErrNotFound
		}
		updID, updIn = id, in
		return &core.Profile{ID: id, Name: in.Name, Version: 2}, nil
	}
	w = h.do("PUT", "/api/v1/profiles/p1", map[string]any{"name": "Wi-Fi 2", "windows_items": items})
	wantStatus(t, w, 200)
	if p := decode[core.Profile](t, w); p.Version != 2 || updID != "p1" || updIn.Name != "Wi-Fi 2" {
		t.Fatalf("update = %+v %+v", p, updIn)
	}
	w = h.do("PUT", "/api/v1/profiles/p1?name=Raw2", mobileconfig, withCT("application/x-apple-aspen-config"))
	wantStatus(t, w, 200)
	if updIn.Name != "Raw2" || !bytes.Equal(updIn.MobileConfig, mobileconfig) {
		t.Fatalf("raw update = %+v", updIn)
	}
	wantError(t, h.do("PUT", "/api/v1/profiles/p1", map[string]any{"description": "no name"}), 400, "bad_request")
	wantError(t, h.do("PUT", "/api/v1/profiles/p9", map[string]any{"name": "n"}), 404, "not_found")

	var deleted string
	h.prof.del = func(_ context.Context, id string) error { deleted = id; return nil }
	wantStatus(t, h.do("DELETE", "/api/v1/profiles/p1", nil), 204)
	if deleted != "p1" {
		t.Fatal("not deleted")
	}
}

func TestAssignments(t *testing.T) {
	h := newHarness(t)
	h.prof.get = func(_ context.Context, id string) (*core.Profile, error) {
		if id != "p1" {
			return nil, core.ErrNotFound
		}
		return &core.Profile{ID: id}, nil
	}
	h.prof.listAssignments = func(_ context.Context, f core.AssignmentFilter) ([]core.Assignment, error) {
		if f.ProfileID != "p1" || f.DeviceID != "" {
			t.Errorf("filter = %+v", f)
		}
		return []core.Assignment{{ProfileID: "p1", DeviceID: "d1", Status: core.AssignmentInstalled}}, nil
	}
	w := h.do("GET", "/api/v1/profiles/p1/assignments", nil)
	wantStatus(t, w, 200)
	if l := decode[ListResponse[core.Assignment]](t, w); len(l.Items) != 1 || l.NextOffset != nil {
		t.Fatalf("list = %+v", l)
	}
	wantError(t, h.do("GET", "/api/v1/profiles/p404/assignments", nil), 404, "not_found")

	h.prof.assign = func(_ context.Context, pid, did string) (*core.Assignment, error) {
		switch did {
		case "dup":
			return nil, fmt.Errorf("assigned: %w", core.ErrConflict)
		case "win":
			return nil, fmt.Errorf("platform mismatch: %w", core.ErrInvalid)
		case "missing":
			return nil, fmt.Errorf("device: %w", core.ErrNotFound)
		}
		return &core.Assignment{ProfileID: pid, DeviceID: did, Status: core.AssignmentPending}, nil
	}
	w = h.do("PUT", "/api/v1/profiles/p1/assignments/d1", nil)
	wantStatus(t, w, 201)
	if a := decode[core.Assignment](t, w); a.ProfileID != "p1" || a.DeviceID != "d1" || a.Status != core.AssignmentPending {
		t.Fatalf("assignment = %+v", a)
	}
	wantError(t, h.do("PUT", "/api/v1/profiles/p1/assignments/dup", nil), 409, "conflict")
	wantError(t, h.do("PUT", "/api/v1/profiles/p1/assignments/win", nil), 400, "bad_request")
	wantError(t, h.do("PUT", "/api/v1/profiles/p1/assignments/missing", nil), 404, "not_found")

	var un [2]string
	h.prof.unassign = func(_ context.Context, pid, did string) error {
		un = [2]string{pid, did}
		if did == "none" {
			return core.ErrNotFound
		}
		return nil
	}
	wantStatus(t, h.do("DELETE", "/api/v1/profiles/p1/assignments/d1", nil), 204)
	if un != [2]string{"p1", "d1"} {
		t.Fatalf("unassign = %v", un)
	}
	wantError(t, h.do("DELETE", "/api/v1/profiles/p1/assignments/none", nil), 404, "not_found")
}

func TestEnrollmentTokens(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	tests := []struct {
		name        string
		body        any
		status      int
		wantApple   bool
		wantWindows bool
	}{
		{"macos", map[string]any{"platform": "macos", "max_uses": 1, "description": "lab"}, 201, true, false},
		{"windows", map[string]any{"platform": "windows", "expires_at": future}, 201, false, true},
		{"any platform", map[string]any{"description": "any"}, 201, true, true},
		{"empty body", nil, 201, true, true},
		{"bad platform", map[string]any{"platform": "android"}, 400, false, false},
		{"negative uses", map[string]any{"max_uses": -1}, 400, false, false},
		{"expired", map[string]any{"expires_at": time.Now().Add(-time.Hour)}, 400, false, false},
		{"unknown field", map[string]any{"uses": 3}, 400, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			var got core.CreateEnrollmentTokenRequest
			h.enr.create = func(ctx context.Context, req core.CreateEnrollmentTokenRequest) (*core.EnrollmentToken, string, error) {
				h.recordActor(ctx)
				got = req
				return &core.EnrollmentToken{ID: "t1", Platform: req.Platform, MaxUses: req.MaxUses,
					SecretHash: core.HashSecret("s3cr+t/=")}, "s3cr+t/=", nil
			}
			w := h.do("POST", "/api/v1/enrollment-tokens", tc.body)
			if tc.status != 201 {
				wantError(t, w, tc.status, "bad_request")
				return
			}
			wantStatus(t, w, 201)
			if strings.Contains(w.Body.String(), core.HashSecret("s3cr+t/=")) {
				t.Fatal("secret hash leaked")
			}
			raw := decode[map[string]any](t, w)
			resp := decode[enrollmentTokenCreatedResponse](t, w)
			if resp.Secret != "s3cr+t/=" || resp.Token.ID != "t1" {
				t.Fatalf("resp = %+v", resp)
			}
			if _, ok := raw["token"].(map[string]any); !ok {
				t.Fatalf("token not nested: %v", raw)
			}
			wantAppleURL := ""
			if tc.wantApple {
				wantAppleURL = core.AppleEnrollURL(serverURL, "s3cr+t/=")
			}
			if resp.AppleEnrollURL != wantAppleURL {
				t.Fatalf("apple url = %q, want %q", resp.AppleEnrollURL, wantAppleURL)
			}
			if tc.wantWindows {
				if resp.WindowsEnrollURL != core.WindowsEnrollURL(serverURL) ||
					resp.WindowsDiscoveryURL != serverURL+core.PathWindowsDiscovery ||
					resp.WindowsUsername != "enroll@mdm.example.com" {
					t.Fatalf("windows info = %+v", resp)
				}
			} else if resp.WindowsEnrollURL != "" || resp.WindowsDiscoveryURL != "" {
				t.Fatalf("unexpected windows info: %+v", resp)
			}
			if tc.name == "windows" && (got.ExpiresAt == nil || !got.ExpiresAt.Equal(future)) {
				t.Fatalf("expires = %v", got.ExpiresAt)
			}
			if h.lastActor() != "api:bootstrap" {
				t.Fatalf("actor = %q", h.lastActor())
			}
		})
	}

	h := newHarness(t)
	var page core.Page
	h.enr.list = func(_ context.Context, p core.Page) ([]core.EnrollmentToken, error) {
		page = p
		return []core.EnrollmentToken{{ID: "t1"}, {ID: "t2"}}, nil
	}
	w := h.do("GET", "/api/v1/enrollment-tokens?limit=2", nil)
	wantStatus(t, w, 200)
	if l := decode[ListResponse[core.EnrollmentToken]](t, w); len(l.Items) != 2 || l.NextOffset == nil || *l.NextOffset != 2 || page.Limit != 2 {
		t.Fatalf("list = %+v", l)
	}
	h.enr.get = func(_ context.Context, id string) (*core.EnrollmentToken, error) {
		if id != "t1" {
			return nil, core.ErrNotFound
		}
		return &core.EnrollmentToken{ID: "t1"}, nil
	}
	wantStatus(t, h.do("GET", "/api/v1/enrollment-tokens/t1", nil), 200)
	wantError(t, h.do("GET", "/api/v1/enrollment-tokens/t9", nil), 404, "not_found")
	var revoked string
	h.enr.revoke = func(_ context.Context, id string) error {
		if id == "t9" {
			return core.ErrNotFound
		}
		revoked = id
		return nil
	}
	wantStatus(t, h.do("DELETE", "/api/v1/enrollment-tokens/t1", nil), 204)
	if revoked != "t1" {
		t.Fatal("not revoked")
	}
	wantError(t, h.do("DELETE", "/api/v1/enrollment-tokens/t9", nil), 404, "not_found")
}

func TestAPITokens(t *testing.T) {
	h := newHarness(t)
	var gotName string
	var gotExp *time.Time
	h.tokens.create = func(_ context.Context, name string, exp *time.Time) (*core.APIToken, string, error) {
		if name == "dup" {
			return nil, "", fmt.Errorf("name: %w", core.ErrConflict)
		}
		gotName, gotExp = name, exp
		return &core.APIToken{ID: "a1", Name: name, Prefix: "abcdef", TokenHash: "HASHVALUE"}, "abcdef-secret", nil
	}
	w := h.do("POST", "/api/v1/api-tokens", `{"name":" deploy ","expires_at":null}`)
	wantStatus(t, w, 201)
	resp := decode[APITokenCreated](t, w)
	if resp.Secret != "abcdef-secret" || resp.Token.ID != "a1" || gotName != "deploy" {
		t.Fatalf("resp = %+v name %q", resp, gotName)
	}
	// No expiry given -> default TTL of 90 days.
	if gotExp == nil || gotExp.Sub(time.Now()) < 89*24*time.Hour || gotExp.Sub(time.Now()) > 91*24*time.Hour {
		t.Fatalf("default expiry = %v, want ~90 days", gotExp)
	}
	gotExp = nil
	wantStatus(t, h.do("POST", "/api/v1/api-tokens", `{"name":"noexp"}`), 201)
	if gotExp == nil {
		t.Fatal("missing expires_at: no default expiry")
	}
	in364 := time.Now().Add(364 * 24 * time.Hour).UTC().Truncate(time.Second)
	wantStatus(t, h.do("POST", "/api/v1/api-tokens", map[string]any{"name": "year", "expires_at": in364}), 201)
	if strings.Contains(w.Body.String(), "HASHVALUE") {
		t.Fatal("hash leaked")
	}
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	wantStatus(t, h.do("POST", "/api/v1/api-tokens", map[string]any{"name": "ci2", "expires_at": exp}), 201)
	if gotExp == nil || !gotExp.Equal(exp) {
		t.Fatalf("exp = %v", gotExp)
	}

	for _, tc := range []struct {
		name, body string
		status     int
		code       string
	}{
		{"missing name", `{}`, 400, "bad_request"},
		{"blank name", `{"name":"   "}`, 400, "bad_request"},
		{"long name", `{"name":"` + strings.Repeat("n", 201) + `"}`, 400, "bad_request"},
		{"past expiry", `{"name":"x","expires_at":"2000-01-01T00:00:00Z"}`, 400, "bad_request"},
		{"bad time", `{"name":"x","expires_at":"tomorrow"}`, 400, "bad_request"},
		{"unknown field", `{"name":"x","scope":"all"}`, 400, "bad_request"},
		{"duplicate", `{"name":"dup"}`, 409, "conflict"},
		{"reserved name", `{"name":"bootstrap"}`, 400, "bad_request"},
		{"reserved name any case", `{"name":" BootStrap "}`, 400, "bad_request"},
		{"expiry beyond a year", `{"name":"x","expires_at":"` + time.Now().Add(400*24*time.Hour).UTC().Format(time.RFC3339) + `"}`, 400, "bad_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantError(t, h.do("POST", "/api/v1/api-tokens", tc.body), tc.status, tc.code)
		})
	}

	h.tokens.list = func(_ context.Context, p core.Page) ([]core.APIToken, error) {
		return []core.APIToken{{ID: "a1", TokenHash: "HASHVALUE"}}, nil
	}
	w = h.do("GET", "/api/v1/api-tokens", nil)
	wantStatus(t, w, 200)
	if strings.Contains(w.Body.String(), "HASHVALUE") {
		t.Fatal("hash leaked in list")
	}
	h.tokens.revoke = func(_ context.Context, id string) error {
		if id != "a1" {
			return core.ErrNotFound
		}
		return nil
	}
	wantStatus(t, h.do("DELETE", "/api/v1/api-tokens/a1", nil), 204)
	wantError(t, h.do("DELETE", "/api/v1/api-tokens/a2", nil), 404, "not_found")
	wantError(t, h.do("GET", "/api/v1/api-tokens/a1", nil), 405, "method_not_allowed")
}

// API tokens cannot manage API tokens: only the bootstrap token (and admin
// console users, see TestRoles) can.
func TestAPITokensBootstrapOnly(t *testing.T) {
	h := newHarness(t)
	called := false
	h.tokens.create = func(context.Context, string, *time.Time) (*core.APIToken, string, error) {
		called = true
		return &core.APIToken{ID: "x"}, "s", nil
	}
	h.tokens.list = func(context.Context, core.Page) ([]core.APIToken, error) { called = true; return nil, nil }
	h.tokens.revoke = func(context.Context, string) error { called = true; return nil }
	tok := withAuth("Bearer " + apiSecret)
	wantError(t, h.do("POST", "/api/v1/api-tokens", `{"name":"evil"}`, tok), 403, "forbidden")
	wantError(t, h.do("GET", "/api/v1/api-tokens", nil, tok), 403, "forbidden")
	wantError(t, h.do("DELETE", "/api/v1/api-tokens/tok-1", nil, tok), 403, "forbidden")
	if called {
		t.Fatal("token service called for a non-bootstrap caller")
	}
	// Other endpoints keep working with an API token.
	h.dev.list = func(context.Context, core.DeviceFilter) ([]core.Device, error) { return nil, nil }
	wantStatus(t, h.do("GET", "/api/v1/devices", nil, tok), 200)

	// /info tells the UI what the caller may do.
	info := decode[map[string]any](t, h.do("GET", "/api/v1/info", nil, tok))
	if info["can_manage_api_tokens"] != false || info["actor"] != "api:token:tok-1" {
		t.Fatalf("info for API token = %v", info)
	}
	info = decode[map[string]any](t, h.do("GET", "/api/v1/info", nil))
	if info["can_manage_api_tokens"] != true || info["actor"] != "api:bootstrap" {
		t.Fatalf("info for bootstrap = %v", info)
	}
}

// devicesOnly hides optional methods (AllowReenroll) of the wrapped service.
type devicesOnly struct{ core.DeviceService }

func TestAllowReenroll(t *testing.T) {
	h := newHarness(t)
	var got string
	until := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	h.dev.allowReenroll = func(ctx context.Context, id string) (*core.Device, error) {
		h.recordActor(ctx)
		if id != "d1" {
			return nil, core.ErrNotFound
		}
		got = id
		return &core.Device{ID: id, ReenrollAllowedUntil: &until}, nil
	}
	w := h.do("POST", "/api/v1/devices/d1/allow-reenroll", nil)
	wantStatus(t, w, 200)
	if d := decode[core.Device](t, w); d.ReenrollAllowedUntil == nil || !d.ReenrollAllowedUntil.Equal(until) {
		t.Fatalf("device = %+v", d)
	}
	if got != "d1" || h.lastActor() != "api:bootstrap" {
		t.Fatalf("got %q actor %q", got, h.lastActor())
	}
	wantError(t, h.do("POST", "/api/v1/devices/d2/allow-reenroll", nil), 404, "not_found")
	wantError(t, h.do("POST", "/api/v1/devices/d1/allow-reenroll", `{"x":1}`), 400, "bad_request")
	wantError(t, h.do("GET", "/api/v1/devices/d1/allow-reenroll", nil), 405, "method_not_allowed")

	// A DeviceService without AllowReenroll answers 501.
	svc := *h.api.cfg.Services
	svc.Devices = devicesOnly{h.dev}
	a, err := New(Config{Services: &svc, BootstrapToken: bootstrapSecret, Log: discardLogger()})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/v1/devices/d1/allow-reenroll", nil)
	r.Header.Set("Authorization", "Bearer "+bootstrapSecret)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	wantError(t, w, 501, "not_implemented")
}

func TestProfileSizeLimit(t *testing.T) {
	h := newHarness(t)
	h.prof.create = func(_ context.Context, in core.ProfileInput) (*core.Profile, error) {
		return &core.Profile{ID: "p1", Name: in.Name}, nil
	}
	h.prof.update = func(_ context.Context, id string, in core.ProfileInput) (*core.Profile, error) {
		return &core.Profile{ID: id, Name: in.Name}, nil
	}
	big := bytes.Repeat([]byte("a"), maxProfileBytes+1)
	ok := bytes.Repeat([]byte("a"), maxProfileBytes)
	raw := withCT("application/x-apple-aspen-config")

	wantStatus(t, h.do("POST", "/api/v1/profiles?name=ok", ok, raw), 201)
	e := wantError(t, h.do("POST", "/api/v1/profiles?name=big", big, raw), 413, "request_too_large")
	if !strings.Contains(e.Error.Message, "1 MiB") {
		t.Fatalf("message = %q", e.Error.Message)
	}
	wantError(t, h.do("PUT", "/api/v1/profiles/p1?name=big", big, raw), 413, "request_too_large")
	// JSON: the decoded payload counts, not the base64 text.
	wantStatus(t, h.do("POST", "/api/v1/profiles", map[string]any{"name": "ok", "platform": "macos",
		"mobileconfig": base64.StdEncoding.EncodeToString(ok)}), 201)
	wantError(t, h.do("POST", "/api/v1/profiles", map[string]any{"name": "big", "platform": "macos",
		"mobileconfig": base64.StdEncoding.EncodeToString(big)}), 413, "request_too_large")
	wantError(t, h.do("POST", "/api/v1/profiles", map[string]any{"name": "big", "platform": "windows",
		"windows_items": []core.ProfileItem{{LocURI: "./Device/x", Format: "chr", Data: string(big)}}}), 413, "request_too_large")
	// A huge JSON body is cut off at the profile JSON limit, well below 32 MiB.
	huge := `{"name":"x","platform":"macos","mobileconfig":"` + strings.Repeat("A", maxProfileJSONBytes) + `"}`
	wantError(t, h.do("POST", "/api/v1/profiles", huge), 413, "request_too_large")
}

func TestListDevicesUnenrollingStatus(t *testing.T) {
	h := newHarness(t)
	var got core.DeviceFilter
	h.dev.list = func(_ context.Context, f core.DeviceFilter) ([]core.Device, error) { got = f; return nil, nil }
	wantStatus(t, h.do("GET", "/api/v1/devices?status=unenrolling", nil), 200)
	if got.Status != "unenrolling" {
		t.Fatalf("status filter = %q", got.Status)
	}
}

func TestAudit(t *testing.T) {
	h := newHarness(t)
	var got core.AuditFilter
	h.audit.list = func(_ context.Context, f core.AuditFilter) ([]core.AuditEvent, error) {
		got = f
		return []core.AuditEvent{{ID: "ev1", Action: "device.enrolled"}}, nil
	}
	w := h.do("GET", "/api/v1/audit?target_type=device&target_id=d1&actor=api:ci&action=command.queued&since=2026-01-02T03:04:05%2B02:00&limit=1", nil)
	wantStatus(t, w, 200)
	wantSince := time.Date(2026, 1, 2, 1, 4, 5, 0, time.UTC)
	if got.TargetType != "device" || got.TargetID != "d1" || got.Actor != "api:ci" || got.Action != "command.queued" ||
		got.Since == nil || !got.Since.Equal(wantSince) || got.Since.Location() != time.UTC || got.Page.Limit != 1 {
		t.Fatalf("filter = %+v", got)
	}
	if l := decode[ListResponse[core.AuditEvent]](t, w); l.NextOffset == nil || *l.NextOffset != 1 {
		t.Fatalf("list = %+v", l)
	}
	wantStatus(t, h.do("GET", "/api/v1/audit", nil), 200)
	if got.Since != nil {
		t.Fatal("since set without param")
	}
	wantError(t, h.do("GET", "/api/v1/audit?since=yesterday", nil), 400, "bad_request")
}

func TestNotImplementedService(t *testing.T) {
	h := newHarness(t) // all fakes default to ErrNotImplemented
	e := wantError(t, h.do("GET", "/api/v1/profiles", nil), 501, "not_implemented")
	if e.Error.Message != "not implemented" {
		t.Fatalf("message = %q", e.Error.Message)
	}
}

func TestHeadIsGet(t *testing.T) {
	h := newHarness(t)
	w := h.do("HEAD", "/api/v1/health", nil)
	wantStatus(t, w, 200)
}

func TestConcurrentRequests(t *testing.T) {
	h := newHarness(t)
	h.dev.list = func(ctx context.Context, f core.DeviceFilter) ([]core.Device, error) {
		h.recordActor(ctx)
		return nil, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			secret := bootstrapSecret
			if i%2 == 0 {
				secret = apiSecret
			}
			r := httptest.NewRequest("GET", "/api/v1/devices", nil)
			r.Header.Set("Authorization", "Bearer "+secret)
			w := httptest.NewRecorder()
			h.mux.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Errorf("status %d", w.Code)
			}
		}(i)
	}
	wg.Wait()
	if len(h.actors) != 32 {
		t.Fatalf("actors = %d", len(h.actors))
	}
}
