package omadm

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

const (
	testDeviceID  = "6F2B1A3C9D8E4F7A8B1C2D3E4F5A6B7C"
	testServerURL = "https://mdm.example.com"
)

// ---------------------------------------------------------------------------
// Fakes

type fakeCA struct {
	pool *x509.CertPool
}

func (f *fakeCA) Certificate() *x509.Certificate { return nil }
func (f *fakeCA) PrivateKey() *rsa.PrivateKey    { return nil }
func (f *fakeCA) IssueFromCSR(context.Context, *x509.CertificateRequest, pki.IssueOptions) (*x509.Certificate, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeCA) IssueTLSServer(context.Context, []string) (tls.Certificate, error) {
	return tls.Certificate{}, core.ErrNotImplemented
}
func (f *fakeCA) Verify(_ context.Context, c *x509.Certificate) error {
	if _, err := c.Verify(x509.VerifyOptions{Roots: f.pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("verify: %v: %w", err, core.ErrUnauthorized)
	}
	return nil
}

type fakeDevices struct {
	mu          sync.Mutex
	byFP        map[string]*core.Device
	identifyErr error
	unenrolled  []string
}

func (f *fakeDevices) Get(context.Context, string) (*core.Device, error) {
	return nil, core.ErrNotFound
}
func (f *fakeDevices) List(context.Context, core.DeviceFilter) ([]core.Device, error) {
	return nil, nil
}
func (f *fakeDevices) Delete(context.Context, string) error { return nil }
func (f *fakeDevices) Identify(_ context.Context, p core.Platform, fp, ident string) (*core.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.identifyErr != nil {
		return nil, f.identifyErr
	}
	d, ok := f.byFP[fp]
	if !ok || p != d.Platform || (ident != "" && !strings.EqualFold(ident, d.Identifier)) || d.Status == core.DeviceStatusUnenrolled {
		return nil, fmt.Errorf("identify: %w", core.ErrUnauthorized)
	}
	cp := *d
	return &cp, nil
}
func (f *fakeDevices) Unenroll(_ context.Context, id, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unenrolled = append(f.unenrolled, id+":"+reason)
	for _, d := range f.byFP {
		if d.ID == id {
			d.Status = core.DeviceStatusUnenrolled
		}
	}
	return nil
}
func (f *fakeDevices) Inventory(context.Context, string, core.Page) ([]core.InventorySnapshot, error) {
	return nil, nil
}
func (f *fakeDevices) Enrollments(context.Context, string) ([]core.Enrollment, error) {
	return nil, nil
}

type fakeCommands struct {
	mu           sync.Mutex
	queue        []*core.Command
	reports      []core.CommandResult
	pendingCalls int
	lastLimit    int
}

func (f *fakeCommands) add(t *testing.T, deviceID string, req core.CommandRequest, prof *core.Profile) *core.Command {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &core.Command{ID: fmt.Sprintf("cmd-%d", len(f.queue)+1), Seq: int64(len(f.queue) + 1),
		DeviceID: deviceID, Platform: core.PlatformWindows, Type: req.Type, Status: core.CommandQueued}
	if err := NewPlatform().BuildCommand(c, req, prof); err != nil {
		t.Fatal(err)
	}
	f.queue = append(f.queue, c)
	return c
}

func (f *fakeCommands) Enqueue(context.Context, string, core.CommandRequest) (*core.Command, error) {
	return nil, core.ErrNotImplemented
}
func (f *fakeCommands) Get(_ context.Context, id string) (*core.Command, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.queue {
		if c.ID == id {
			cp := *c
			return &cp, nil
		}
	}
	return nil, core.ErrNotFound
}
func (f *fakeCommands) List(context.Context, core.CommandFilter) ([]core.Command, error) {
	return nil, nil
}
func (f *fakeCommands) Cancel(context.Context, string) error { return nil }
func (f *fakeCommands) NextForDevice(context.Context, string, bool) (*core.Command, error) {
	return nil, core.ErrNotFound
}
func (f *fakeCommands) PendingForDevice(_ context.Context, deviceID string, limit int) ([]core.Command, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pendingCalls++
	f.lastLimit = limit
	var out []core.Command
	for _, c := range f.queue {
		if c.DeviceID != deviceID || c.Status.Terminal() {
			continue
		}
		if len(out) >= limit {
			break
		}
		c.Status = core.CommandSent
		c.Attempts++
		out = append(out, *c)
	}
	return out, nil
}
func (f *fakeCommands) ReportResult(_ context.Context, res core.CommandResult) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.queue {
		if c.ID == res.CommandID && c.DeviceID == res.DeviceID {
			if c.Status.Terminal() {
				return nil
			}
			c.Status = res.Status
			c.WindowsResults = res.WindowsResults
			c.ErrorMessage = res.ErrorMessage
			f.reports = append(f.reports, res)
			return nil
		}
	}
	return core.ErrNotFound
}

func (f *fakeCommands) reportsCopy() []core.CommandResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]core.CommandResult(nil), f.reports...)
}

// ---------------------------------------------------------------------------
// Harness

type harness struct {
	t     *testing.T
	srv   *Server
	devs  *fakeDevices
	cmds  *fakeCommands
	ca    *testutil.CA
	cert  *x509.Certificate
	dev   *core.Device
	clock *core.FixedClock
}

func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	ca := testutil.NewCA(t)
	cert := ca.IssueClient(t, testDeviceID, &testutil.SharedRSAKey(t).PublicKey)
	dev := &core.Device{ID: "dev-1", Platform: core.PlatformWindows, Status: core.DeviceStatusEnrolled,
		Identifier: strings.ToLower(testDeviceID), CertFingerprint: core.CertFingerprint(cert.Raw)}
	h := &harness{
		t: t, ca: ca, cert: cert, dev: dev,
		devs:  &fakeDevices{byFP: map[string]*core.Device{dev.CertFingerprint: dev}},
		cmds:  &fakeCommands{},
		clock: core.NewFixedClock(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
	}
	cfg := Config{Devices: h.devs, Commands: h.cmds, CA: &fakeCA{pool: ca.Pool()}, ServerURL: testServerURL + "/",
		Clock: h.clock, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.srv = srv
	return h
}

func (h *harness) do(cert *x509.Certificate, body []byte) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodPost, core.PathWindowsManagement, bytes.NewReader(body))
	req.Header.Set("Content-Type", ContentType)
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	h.srv.Register(mux)
	mux.ServeHTTP(rec, req)
	return rec
}

func (h *harness) post(body []byte) *SyncML {
	h.t.Helper()
	rec := h.do(h.cert, body)
	if rec.Code != http.StatusOK {
		h.t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != ContentType {
		h.t.Fatalf("content-type %q", ct)
	}
	m, err := ParseSyncML(rec.Body.Bytes())
	if err != nil {
		h.t.Fatalf("response does not parse: %v\n%s", err, rec.Body.String())
	}
	return m
}

// clientMsg builds a client message.
func clientMsg(sessionID, msgID string, final bool, cmds ...Command) []byte {
	m := &SyncML{
		SyncHdr: SyncHdr{VerDTD: VerDTD, VerProto: VerProto, SessionID: sessionID, MsgID: msgID,
			Target: &LocRef{LocURI: testServerURL + core.PathWindowsManagement},
			Source: &LocRef{LocURI: testDeviceID}},
		SyncBody: SyncBody{Commands: cmds, Final: final},
	}
	b, err := m.Marshal()
	if err != nil {
		panic(err)
	}
	return b
}

func alert(id, code string) Command {
	return Command{Name: ElemAlert, CmdID: id, Data: code, HasData: true}
}

// answer builds the device's reply to a server message: a Status for the
// SyncHdr and for every command, and Results for successful Gets.
func answer(sessionID, msgID string, srv *SyncML, code func(uri string) int, data map[string]string) []byte {
	cmds := []Command{{Name: ElemStatus, CmdID: "1", MsgRef: srv.SyncHdr.MsgID, CmdRef: "0", Cmd: "SyncHdr", Data: "200", HasData: true}}
	n := 1
	next := func() string { n++; return strconv.Itoa(n) }
	for _, c := range srv.SyncBody.Commands {
		if c.Name == ElemStatus {
			continue
		}
		uri := c.Items[0].Target.LocURI
		st := code(uri)
		cmds = append(cmds, Command{Name: ElemStatus, CmdID: next(), MsgRef: srv.SyncHdr.MsgID, CmdRef: c.CmdID, Cmd: c.Name,
			Data: strconv.Itoa(st), HasData: true})
		if c.Name == ElemGet && st == 200 {
			cmds = append(cmds, Command{Name: ElemResults, CmdID: next(), MsgRef: srv.SyncHdr.MsgID, CmdRef: c.CmdID,
				Items: []Item{{Source: &LocRef{LocURI: uri}, Meta: &Meta{Format: "chr"}, Data: &Data{Value: data[uri]}}}})
		}
	}
	return clientMsg(sessionID, msgID, true, cmds...)
}

func opsOf(m *SyncML) []Command {
	var out []Command
	for _, c := range m.SyncBody.Commands {
		if c.Name != ElemStatus {
			out = append(out, c)
		}
	}
	return out
}

func statusesOf(m *SyncML) []Command {
	var out []Command
	for _, c := range m.SyncBody.Commands {
		if c.Name == ElemStatus {
			out = append(out, c)
		}
	}
	return out
}

// twoOpRequest is a two-op command (Replace int + Exec null).
func twoOpRequest() core.CommandRequest {
	return core.CommandRequest{Type: core.CommandWindowsRaw, WindowsOps: []core.WindowsOp{
		{Verb: core.VerbReplace, LocURI: LocURIDevicePasswordEnabled, Format: "int", Type: "text/plain", Data: "0"},
		{Verb: core.VerbExec, LocURI: LocURIRebootNow, Format: "null"},
	}}
}

// ---------------------------------------------------------------------------
// Tests

func TestNewValidation(t *testing.T) {
	ok := Config{Devices: &fakeDevices{}, Commands: &fakeCommands{}, CA: &fakeCA{}, ServerURL: testServerURL}
	tests := []struct {
		name string
		mod  func(*Config)
	}{
		{"no devices", func(c *Config) { c.Devices = nil }},
		{"no commands", func(c *Config) { c.Commands = nil }},
		{"no ca", func(c *Config) { c.CA = nil }},
		{"no url", func(c *Config) { c.ServerURL = " " }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ok
			tt.mod(&c)
			if _, err := New(c); !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	s, err := New(ok)
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.MaxCommandsPerMessage != 10 || s.cfg.SessionTTL != 10*time.Minute || s.cfg.Clock == nil || s.cfg.Log == nil {
		t.Errorf("defaults: %+v", s.cfg)
	}
}

func TestFirstSessionFullFlow(t *testing.T) {
	h := newHarness(t, nil)
	info := h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandDeviceInformation}, nil)

	// Message 1: fixture (Alert 1201, Alert 1224, Replace DevInfo, Final).
	resp := h.post(readFixture(t, "first_session.xml"))
	hdr := resp.SyncHdr
	if hdr.VerDTD != "1.2" || hdr.VerProto != "DM/1.2" || hdr.SessionID != "1" || hdr.MsgID != "1" {
		t.Fatalf("hdr = %+v", hdr)
	}
	if hdr.Target.LocURI != testDeviceID || hdr.Source.LocURI != "https://mdm.example.com/ManagementServer/MDM.svc" {
		t.Fatalf("hdr target/source = %+v %+v", hdr.Target, hdr.Source)
	}
	sts := statusesOf(resp)
	wantSt := []struct{ cmdRef, cmd, data string }{{"0", "SyncHdr", "200"}, {"1", "Alert", "200"}, {"2", "Alert", "200"}, {"3", "Replace", "200"}}
	if len(sts) != len(wantSt) {
		t.Fatalf("statuses = %+v", sts)
	}
	for i, w := range wantSt {
		s := sts[i]
		if s.MsgRef != "1" || s.CmdRef != w.cmdRef || s.Cmd != w.cmd || s.Data != w.data || s.CmdID != strconv.Itoa(i+1) {
			t.Errorf("status %d = %+v, want %+v", i, s, w)
		}
	}
	if len(sts[0].SourceRef) != 1 || sts[0].SourceRef[0] != testDeviceID {
		t.Errorf("SyncHdr status SourceRef = %v", sts[0].SourceRef)
	}
	ops := opsOf(resp)
	if len(ops) != len(DeviceInformationLocURIs) {
		t.Fatalf("got %d ops", len(ops))
	}
	seen := map[string]bool{}
	for i, c := range ops {
		if c.Name != ElemGet || c.Items[0].Target.LocURI != DeviceInformationLocURIs[i] {
			t.Errorf("op %d = %+v", i, c)
		}
		if seen[c.CmdID] {
			t.Errorf("duplicate CmdID %s", c.CmdID)
		}
		seen[c.CmdID] = true
	}
	if ops[0].CmdID != "5" {
		t.Errorf("first Get CmdID = %s, want 5", ops[0].CmdID)
	}
	if !resp.SyncBody.Final {
		t.Error("missing Final")
	}
	if h.cmds.lastLimit != 10 {
		t.Errorf("PendingForDevice limit = %d", h.cmds.lastLimit)
	}
	if len(h.cmds.reportsCopy()) != 0 {
		t.Fatal("nothing should be reported yet")
	}

	// Message 2: Status for every Get (some 404) + Results.
	data := map[string]string{"./DevInfo/Man": "Microsoft Corporation", "./DevInfo/Mod": "Surface Laptop 5",
		"./DevDetail/SwV": "10.0.22631.4460", LocURITotalRAM: "16384"}
	code := func(uri string) int {
		if _, ok := data[uri]; ok {
			return 200
		}
		return 404
	}
	resp2 := h.post(answer("1", "2", resp, code, data))
	reps := h.cmds.reportsCopy()
	if len(reps) != 1 {
		t.Fatalf("reports = %+v", reps)
	}
	r := reps[0]
	if r.CommandID != info.ID || r.DeviceID != h.dev.ID || r.Status != core.CommandAcknowledged || r.ErrorMessage != "" {
		t.Fatalf("report = %+v", r)
	}
	if len(r.WindowsResults) != len(DeviceInformationLocURIs) {
		t.Fatalf("results = %d", len(r.WindowsResults))
	}
	for i, res := range r.WindowsResults {
		u := DeviceInformationLocURIs[i]
		if res.LocURI != u || res.Status != code(u) || res.Data != data[u] {
			t.Errorf("result %d = %+v", i, res)
		}
		if res.Status == 200 && res.Format != "chr" {
			t.Errorf("result %d format = %q", i, res.Format)
		}
	}
	// The report parses into inventory.
	cmd, _ := h.cmds.Get(context.Background(), info.ID)
	snap, err := NewPlatform().ParseResult(cmd)
	if err != nil || snap.Manufacturer != "Microsoft Corporation" || snap.OSVersion != "10.0.22631.4460" || snap.MemoryBytes != 16384<<20 {
		t.Errorf("snapshot = %+v err %v", snap, err)
	}

	// Final package: only Status (SyncHdr + one per Results) and Final.
	if resp2.SyncHdr.MsgID != "2" {
		t.Errorf("server MsgID = %s", resp2.SyncHdr.MsgID)
	}
	if len(opsOf(resp2)) != 0 || !resp2.SyncBody.Final {
		t.Fatalf("final package = %+v", resp2.SyncBody)
	}
	sts2 := statusesOf(resp2)
	if len(sts2) != 1+len(data) {
		t.Fatalf("final statuses = %d", len(sts2))
	}
	for _, s := range sts2[1:] {
		if s.Cmd != ElemResults || s.MsgRef != "2" || s.Data != "200" {
			t.Errorf("results status = %+v", s)
		}
	}
}

func TestCommandErrorAndSequentialMessages(t *testing.T) {
	h := newHarness(t, nil)
	lock := h.cmds.add(t, h.dev.ID, twoOpRequest(), nil)
	prof := winProfile(core.ProfileItem{LocURI: PolicyLocURI("DeviceLock", "MinDevicePasswordLength"), Verb: core.VerbReplace, Format: "int", Type: "text/plain", Data: "8"})
	inst := h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandInstallProfile, ProfileID: "p1"}, prof)

	resp := h.post(clientMsg("A", "1", true, alert("1", AlertClientInitiated)))
	ops := opsOf(resp)
	if len(ops) != 3 {
		t.Fatalf("ops = %+v", ops)
	}
	// Two-op command: Replace with Meta int + Data 0, Exec RebootNow; then profile Replace.
	if ops[0].Name != ElemReplace || ops[0].Items[0].Meta.Format != "int" || ops[0].Items[0].Data.Value != "0" ||
		ops[0].Items[0].Target.LocURI != LocURIDevicePasswordEnabled {
		t.Errorf("op0 = %+v", ops[0])
	}
	if ops[1].Name != ElemExec || ops[1].Items[0].Target.LocURI != LocURIRebootNow || ops[1].Items[0].Meta.Format != "null" {
		t.Errorf("op1 = %+v", ops[1])
	}
	if ops[2].Name != ElemReplace || ops[2].Items[0].Data.Value != "8" || ops[2].Items[0].Meta.Type != "text/plain" {
		t.Errorf("op2 = %+v", ops[2])
	}
	code := func(uri string) int {
		if uri == LocURIRebootNow {
			return 500
		}
		return 200
	}
	resp2 := h.post(answer("A", "2", resp, code, nil))
	reps := h.cmds.reportsCopy()
	if len(reps) != 2 {
		t.Fatalf("reports = %+v", reps)
	}
	if reps[0].CommandID != lock.ID || reps[0].Status != core.CommandError ||
		reps[0].ErrorMessage != LocURIRebootNow+": 500" {
		t.Errorf("lock report = %+v", reps[0])
	}
	if reps[1].CommandID != inst.ID || reps[1].Status != core.CommandAcknowledged {
		t.Errorf("install report = %+v", reps[1])
	}
	if len(opsOf(resp2)) != 0 || !resp2.SyncBody.Final {
		t.Error("expected final package")
	}
}

func TestPartialStatusesWaitAndWrongMsgRef(t *testing.T) {
	h := newHarness(t, nil)
	c := h.cmds.add(t, h.dev.ID, twoOpRequest(), nil)
	resp := h.post(clientMsg("B", "1", true, alert("1", AlertClientInitiated)))
	ops := opsOf(resp)
	// Only the first op answered, plus a status with a wrong MsgRef for the second.
	resp2 := h.post(clientMsg("B", "2", true,
		Command{Name: ElemStatus, CmdID: "1", MsgRef: "1", CmdRef: "0", Cmd: "SyncHdr", Data: "200", HasData: true},
		Command{Name: ElemStatus, CmdID: "2", MsgRef: "1", CmdRef: ops[0].CmdID, Cmd: ElemReplace, Data: "200", HasData: true},
		Command{Name: ElemStatus, CmdID: "3", MsgRef: "9", CmdRef: ops[1].CmdID, Cmd: ElemExec, Data: "200", HasData: true},
	))
	if n := len(h.cmds.reportsCopy()); n != 0 {
		t.Fatalf("reported too early: %d", n)
	}
	// Command is in flight: it must not be re-sent; nothing else -> final.
	if len(opsOf(resp2)) != 0 {
		t.Fatalf("in-flight command re-sent: %+v", opsOf(resp2))
	}
	_ = c
}

func TestStatusWithoutMsgRefUsesPreviousMessage(t *testing.T) {
	h := newHarness(t, nil)
	h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	resp := h.post(clientMsg("C", "1", true, alert("1", AlertClientInitiated)))
	op := opsOf(resp)[0]
	h.post(clientMsg("C", "2", true,
		Command{Name: ElemStatus, CmdID: "1", CmdRef: op.CmdID, Cmd: ElemExec, Data: "202", HasData: true}))
	reps := h.cmds.reportsCopy()
	if len(reps) != 1 || reps[0].Status != core.CommandAcknowledged || reps[0].WindowsResults[0].Status != 202 {
		t.Fatalf("reports = %+v", reps)
	}
}

func TestNoPendingCommands(t *testing.T) {
	h := newHarness(t, nil)
	resp := h.post(readFixture(t, "first_session.xml"))
	if len(opsOf(resp)) != 0 || !resp.SyncBody.Final || len(statusesOf(resp)) != 4 {
		t.Fatalf("body = %+v", resp.SyncBody)
	}
}

func TestUnenrollAlert(t *testing.T) {
	h := newHarness(t, nil)
	h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	un := Command{Name: ElemAlert, CmdID: "2", Data: AlertGeneric, HasData: true, Items: []Item{{
		Meta: &Meta{Type: UnenrollAlertType, Format: "int"}, Data: &Data{Value: "1"}}}}
	resp := h.post(clientMsg("D", "1", true, alert("1", AlertClientInitiated), un))
	if len(opsOf(resp)) != 0 || !resp.SyncBody.Final {
		t.Fatalf("no commands expected after unenroll: %+v", resp.SyncBody)
	}
	if got := h.devs.unenrolled; len(got) != 1 || got[0] != "dev-1:unenroll_alert" {
		t.Fatalf("unenrolled = %v", got)
	}
	if h.cmds.pendingCalls != 0 {
		t.Error("PendingForDevice must not be called")
	}
	// Other 1226 alerts are just acknowledged.
	h2 := newHarness(t, nil)
	other := Command{Name: ElemAlert, CmdID: "2", Data: AlertGeneric, HasData: true, Items: []Item{{
		Meta: &Meta{Type: "com.microsoft:mdm.win32csp_install"}, Data: &Data{Value: "x"}}}}
	resp = h2.post(clientMsg("D", "1", true, alert("1", AlertClientInitiated), other))
	if len(h2.devs.unenrolled) != 0 || statusesOf(resp)[2].Data != "200" {
		t.Fatal("generic alert mishandled")
	}
}

func TestNonFinalClientMessage(t *testing.T) {
	h := newHarness(t, nil)
	h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	resp := h.post(clientMsg("E", "1", false, alert("1", AlertClientInitiated)))
	if resp.SyncBody.Final {
		t.Error("no Final expected")
	}
	ops := opsOf(resp)
	if len(ops) != 1 || ops[0].Name != ElemAlert || ops[0].Data != AlertNextMessage {
		t.Fatalf("ops = %+v", ops)
	}
	if h.cmds.pendingCalls != 0 {
		t.Error("no commands while the client package continues")
	}
	resp = h.post(clientMsg("E", "2", true))
	if len(opsOf(resp)) != 1 || opsOf(resp)[0].Name != ElemExec {
		t.Fatalf("expected the command now: %+v", resp.SyncBody)
	}
}

func TestRetransmissionReplaysResponse(t *testing.T) {
	h := newHarness(t, nil)
	h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	msg := clientMsg("F", "1", true, alert("1", AlertClientInitiated))
	a := h.do(h.cert, msg).Body.String()
	b := h.do(h.cert, msg).Body.String()
	if a != b {
		t.Fatalf("responses differ:\n%s\n%s", a, b)
	}
	if h.cmds.pendingCalls != 1 {
		t.Errorf("pendingCalls = %d", h.cmds.pendingCalls)
	}
}

func TestMaxMsgSizeAndMaxCommands(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.MaxCommandsPerMessage = 2 })
	for i := 0; i < 3; i++ {
		h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandDeviceInformation}, nil)
	}
	m := &SyncML{SyncHdr: SyncHdr{VerDTD: VerDTD, VerProto: VerProto, SessionID: "G", MsgID: "1",
		Source: &LocRef{LocURI: testDeviceID}, Meta: &Meta{MaxMsgSize: "5000"}},
		SyncBody: SyncBody{Final: true, Commands: []Command{alert("1", AlertClientInitiated)}}}
	b, _ := m.Marshal()
	resp := h.post(b)
	if h.cmds.lastLimit != 2 {
		t.Errorf("limit = %d", h.cmds.lastLimit)
	}
	// Each DeviceInformation is ~2.5 KB: only one fits in 5000 bytes.
	if n := len(opsOf(resp)); n != len(DeviceInformationLocURIs) {
		t.Fatalf("ops = %d", n)
	}
	raw := h.do(h.cert, b) // retransmission replay; check size of real response
	if raw.Body.Len() > 5000 {
		t.Errorf("response %d bytes exceeds MaxMsgSize", raw.Body.Len())
	}
	// Answer -> next command delivered in the following message.
	all200 := func(string) int { return 200 }
	resp2 := h.post(answer("G", "2", resp, all200, map[string]string{}))
	if n := len(opsOf(resp2)); n != len(DeviceInformationLocURIs) {
		t.Fatalf("second batch ops = %d", n)
	}
	if len(h.cmds.reportsCopy()) != 1 {
		t.Fatal("first command must be reported")
	}
	// CmdIDs restart per message, MsgIDs increase.
	if resp2.SyncHdr.MsgID != "2" || opsOf(resp2)[0].CmdID != strconv.Itoa(len(statusesOf(resp2))+1) {
		t.Errorf("msgid %s first cmdid %s", resp2.SyncHdr.MsgID, opsOf(resp2)[0].CmdID)
	}
}

func TestSessionExpiryAndRestart(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.SessionTTL = time.Minute })
	h.post(clientMsg("H", "1", true, alert("1", AlertClientInitiated)))
	resp := h.post(clientMsg("H", "2", true))
	if resp.SyncHdr.MsgID != "2" {
		t.Fatalf("msgid = %s", resp.SyncHdr.MsgID)
	}
	h.clock.Advance(2 * time.Minute)
	resp = h.post(clientMsg("H", "3", true))
	if resp.SyncHdr.MsgID != "1" {
		t.Errorf("expired session must restart at MsgID 1, got %s", resp.SyncHdr.MsgID)
	}
	resp = h.post(clientMsg("H", "1", true, alert("1", AlertClientInitiated)))
	if resp.SyncHdr.MsgID != "1" {
		t.Errorf("client MsgID 1 restarts session, got %s", resp.SyncHdr.MsgID)
	}
	// Sweeping removes old sessions.
	h.clock.Advance(10 * time.Minute)
	h.post(clientMsg("I", "1", true, alert("1", AlertClientInitiated)))
	if n := h.srv.sessions.len(); n != 1 {
		t.Errorf("sessions = %d", n)
	}
}

func TestClientAtomicAndUnknownCommands(t *testing.T) {
	h := newHarness(t, nil)
	resp := h.post(readFixture(t, "results_message.xml"))
	// Statuses: SyncHdr, 3x Results, Atomic, nested Replace (client Status never acked).
	sts := statusesOf(resp)
	var got []string
	for _, s := range sts {
		got = append(got, s.Cmd+":"+s.CmdRef)
	}
	want := "SyncHdr:0 Results:3 Results:4 Results:5 Atomic:6 Replace:7"
	if strings.Join(got, " ") != want {
		t.Errorf("statuses = %v, want %s", got, want)
	}
	sync := Command{Name: "Sync", CmdID: "2"}
	resp = h.post(clientMsg("J", "1", true, alert("1", AlertClientInitiated), sync))
	if s := statusesOf(resp)[2]; s.Cmd != "Sync" || s.Data != "406" {
		t.Errorf("unknown command status = %+v", s)
	}
}

func TestErrorPaths(t *testing.T) {
	h := newHarness(t, nil)
	good := readFixture(t, "first_session.xml")
	foreignCA := testutil.NewCA(t)
	foreign := foreignCA.IssueClient(t, testDeviceID, &testutil.SharedRSAKey(t).PublicKey)
	otherDev := h.ca.IssueClient(t, "OTHER", &testutil.SharedRSAKey(t).PublicKey) // valid cert, unknown device

	mismatch := bytes.Replace(good, []byte("<LocURI>"+testDeviceID+"</LocURI>"), []byte("<LocURI>DEADBEEF</LocURI>"), 1)
	tests := []struct {
		name string
		cert *x509.Certificate
		body []byte
		want int
	}{
		{"missing cert", nil, good, 401},
		{"foreign CA", foreign, good, 401},
		{"unknown device cert", otherDev, good, 401},
		{"mismatched device id", h.cert, mismatch, 401},
		{"malformed xml", h.cert, []byte("<SyncML><SyncHdr>"), 400},
		{"missing source", h.cert, []byte("<SyncML><SyncHdr><SessionID>1</SessionID><MsgID>1</MsgID></SyncHdr><SyncBody/></SyncML>"), 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := h.do(tt.cert, tt.body)
			if rec.Code != tt.want {
				t.Fatalf("code = %d, want %d (%s)", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want == 401 && rec.Body.Len() != 0 {
				t.Errorf("401 must have no body: %q", rec.Body.String())
			}
		})
	}
	if h.cmds.pendingCalls != 0 {
		t.Error("no commands may be handed out on failed requests")
	}

	t.Run("method", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, core.PathWindowsManagement, nil))
		if rec.Code != 405 || rec.Header().Get("Allow") != "POST" {
			t.Fatalf("code = %d", rec.Code)
		}
	})
	t.Run("wbxml", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, core.PathWindowsManagement, bytes.NewReader(good))
		req.Header.Set("Content-Type", "application/vnd.syncml.dm+wbxml")
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{h.cert}}
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		if rec.Code != 415 {
			t.Fatalf("code = %d", rec.Code)
		}
	})
	t.Run("too large", func(t *testing.T) {
		rec := h.do(h.cert, bytes.Repeat([]byte("a"), maxRequestBytes+10))
		if rec.Code != 413 {
			t.Fatalf("code = %d", rec.Code)
		}
	})
	t.Run("unenrolled device", func(t *testing.T) {
		h2 := newHarness(t, nil)
		h2.dev.Status = core.DeviceStatusUnenrolled
		if rec := h2.do(h2.cert, good); rec.Code != 401 {
			t.Fatalf("code = %d", rec.Code)
		}
	})
	t.Run("identify internal error", func(t *testing.T) {
		h2 := newHarness(t, nil)
		h2.devs.identifyErr = errors.New("db down")
		if rec := h2.do(h2.cert, good); rec.Code != 500 {
			t.Fatalf("code = %d", rec.Code)
		}
	})
}

func TestProxyHeaderCertificate(t *testing.T) {
	const secret = "proxy-secret-0123456789"
	h := newHarness(t, func(c *Config) {
		c.ClientCerts = identity.Extractor{Header: "X-Client-Cert", ProxySecret: secret}
	})
	for _, tc := range []struct {
		secret string
		want   int
	}{{secret, 200}, {"", 401}, {"wrong-secret-0123456789", 401}} {
		req := httptest.NewRequest(http.MethodPost, core.PathWindowsManagement, bytes.NewReader(readFixture(t, "first_session.xml")))
		req.Header.Set("X-Client-Cert", base64.StdEncoding.EncodeToString(h.cert.Raw))
		if tc.secret != "" {
			req.Header.Set(identity.DefaultProxySecretHeader, tc.secret)
		}
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("secret %q: code = %d, want %d", tc.secret, rec.Code, tc.want)
		}
	}
}

func TestParserLimits(t *testing.T) {
	h := newHarness(t, nil)
	wrap := func(body string) []byte {
		return []byte(`<SyncML xmlns="SYNCML:SYNCML1.2"><SyncHdr><VerDTD>1.2</VerDTD><VerProto>DM/1.2</VerProto>` +
			`<SessionID>L</SessionID><MsgID>1</MsgID><Source><LocURI>` + testDeviceID + `</LocURI></Source></SyncHdr><SyncBody>` +
			body + `<Final/></SyncBody></SyncML>`)
	}
	nested := func(n int) string {
		return strings.Repeat("<Atomic><CmdID>1</CmdID>", n) + strings.Repeat("</Atomic>", n)
	}
	// The reviewer's case: 200k nested <Atomic> (about 5 MB is over the body
	// limit, so use the deepest nesting that fits in it as well).
	start := time.Now()
	if rec := h.do(h.cert, wrap(nested(200000))); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("200k nested: code = %d", rec.Code)
	}
	if rec := h.do(h.cert, wrap(nested(maxRequestBytes/40))); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("deep nesting: code = %d %s", rec.Code, rec.Body.String())
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("rejecting deep nesting took %s", d)
	}
	if _, err := ParseSyncML(wrap(nested(MaxNesting))); err != nil {
		t.Errorf("nesting %d must parse: %v", MaxNesting, err)
	}
	if _, err := ParseSyncML(wrap(nested(MaxNesting + 1))); !errors.Is(err, ErrTooComplex) {
		t.Errorf("nesting %d: %v", MaxNesting+1, err)
	}
	many := strings.Repeat(`<Alert><CmdID>1</CmdID><Data>1201</Data></Alert>`, MaxCommands+1)
	if rec := h.do(h.cert, wrap(many)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too many commands: code = %d", rec.Code)
	}
	items := `<Replace><CmdID>1</CmdID>` + strings.Repeat(`<Item><Source><LocURI>./a</LocURI></Source></Item>`, MaxItems+1) + `</Replace>`
	if _, err := ParseSyncML(wrap(items)); !errors.Is(err, ErrTooComplex) {
		t.Errorf("too many items: %v", err)
	}
	if _, err := ParseSyncML(wrap(strings.Repeat(`<Alert><CmdID>1</CmdID><Data>1201</Data></Alert>`, MaxCommands))); err != nil {
		t.Errorf("%d commands must parse: %v", MaxCommands, err)
	}
}

// recordingDevices records the identifiers Identify was called with.
type recordingDevices struct {
	*fakeDevices
	mu     sync.Mutex
	idents []string
}

func (r *recordingDevices) Identify(ctx context.Context, p core.Platform, fp, ident string) (*core.Device, error) {
	r.mu.Lock()
	r.idents = append(r.idents, ident)
	r.mu.Unlock()
	return r.fakeDevices.Identify(ctx, p, fp, ident)
}

func TestIdentifyBeforeParse(t *testing.T) {
	var rec *recordingDevices
	h := newHarness(t, func(c *Config) {
		rec = &recordingDevices{fakeDevices: c.Devices.(*fakeDevices)}
		c.Devices = rec
	})
	orphan := h.ca.IssueClient(t, "ORPHAN", &testutil.SharedRSAKey(t).PublicKey) // valid, not bound
	// An unbound certificate never reaches the parser: 401, not 400/413.
	for _, body := range [][]byte{[]byte("<SyncML><SyncHdr>"), []byte(strings.Repeat("<Atomic>", 100000))} {
		if r := h.do(orphan, body); r.Code != 401 || r.Body.Len() != 0 {
			t.Errorf("orphan cert: code = %d", r.Code)
		}
	}
	// Bound cert, Source of another device -> 401.
	other := bytes.Replace(readFixture(t, "first_session.xml"), []byte("<LocURI>"+testDeviceID+"</LocURI>"), []byte("<LocURI>OTHERDEVICE</LocURI>"), 1)
	if r := h.do(h.cert, other); r.Code != 401 {
		t.Errorf("mismatched source: code = %d", r.Code)
	}
	if r := h.do(h.cert, readFixture(t, "first_session.xml")); r.Code != 200 {
		t.Errorf("good: code = %d", r.Code)
	}
	for _, id := range rec.idents {
		if id != "" {
			t.Errorf("Identify must run by fingerprint before parsing, got identifier %q", id)
		}
	}
}

func TestOneSessionPerDeviceNoDoubleDelivery(t *testing.T) {
	h := newHarness(t, nil)
	c := h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	all200 := func(string) int { return 200 }

	respA := h.post(clientMsg("A1", "1", true, alert("1", AlertClientInitiated)))
	if len(opsOf(respA)) != 1 {
		t.Fatalf("A ops = %d", len(opsOf(respA)))
	}
	// A new session of the same device replaces A; A's in-flight command is
	// offered to it (A is no longer live).
	respB := h.post(clientMsg("B1", "1", true, alert("1", AlertClientInitiated)))
	if len(opsOf(respB)) != 1 {
		t.Fatalf("B ops = %d", len(opsOf(respB)))
	}
	if n := h.srv.sessions.len(); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
	// A follow-up of the replaced session gets no commands, reports nothing
	// and does not evict B.
	h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	respA2 := h.post(answer("A1", "2", respA, all200, nil))
	if len(opsOf(respA2)) != 0 || !respA2.SyncBody.Final {
		t.Fatalf("stale session got commands: %+v", opsOf(respA2))
	}
	if n := len(h.cmds.reportsCopy()); n != 0 {
		t.Fatalf("stale session reported %d results", n)
	}
	respB2 := h.post(answer("B1", "2", respB, all200, nil))
	reps := h.cmds.reportsCopy()
	if len(reps) != 1 || reps[0].CommandID != c.ID || reps[0].Status != core.CommandAcknowledged {
		t.Fatalf("reports = %+v", reps)
	}
	if len(opsOf(respB2)) != 1 {
		t.Errorf("B must get the next command, ops = %d", len(opsOf(respB2)))
	}
}

func TestEndedSessionIsNotReplayed(t *testing.T) {
	h := newHarness(t, nil)
	first := clientMsg("K", "1", true, alert("1", AlertClientInitiated))
	if resp := h.post(first); len(opsOf(resp)) != 0 {
		t.Fatal("no commands expected")
	}
	// The session ended (status-only answer). A new session reusing the
	// SessionID with an identical first message must be processed afresh.
	h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	if resp := h.post(first); len(opsOf(resp)) != 1 {
		t.Fatalf("stale response replayed for a new session: %+v", resp.SyncBody)
	}
	// A real retransmission (same MsgID, same bytes) of a live session is replayed.
	before := h.cmds.pendingCalls
	a := h.do(h.cert, first).Body.String()
	_ = a
	if h.cmds.pendingCalls != before {
		t.Errorf("retransmission re-processed")
	}
	// Same MsgID but different content is not a retransmission.
	other := clientMsg("K", "1", true, alert("1", AlertClientInitiated), alert("2", AlertClientEvent))
	h.post(other)
	if h.cmds.pendingCalls == before {
		t.Error("different message with the same MsgID was replayed")
	}
}

func TestLargeResponseNotCached(t *testing.T) {
	h := newHarness(t, nil)
	prof := winProfile(core.ProfileItem{LocURI: PolicyLocURI("A", "B"), Format: "chr", Type: "text/plain",
		Data: strings.Repeat("x", maxCachedResponse+1024)})
	h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandInstallProfile, ProfileID: "p1"}, prof)
	m := &SyncML{SyncHdr: SyncHdr{VerDTD: VerDTD, VerProto: VerProto, SessionID: "M", MsgID: "1",
		Source: &LocRef{LocURI: testDeviceID}, Meta: &Meta{MaxMsgSize: "100000000"}},
		SyncBody: SyncBody{Final: true, Commands: []Command{alert("1", AlertClientInitiated)}}}
	b, _ := m.Marshal()
	if resp := h.post(b); len(opsOf(resp)) != 1 {
		t.Fatal("expected the profile command")
	}
	h.srv.sessions.mu.Lock()
	cached := h.srv.sessions.devices[h.dev.ID].cur.lastResponse
	max := h.srv.sessions.devices[h.dev.ID].cur.maxMsgSize
	h.srv.sessions.mu.Unlock()
	if cached != nil {
		t.Errorf("response of %d+ bytes cached", maxCachedResponse)
	}
	if max != maxMaxMsgSize {
		t.Errorf("MaxMsgSize not capped: %d", max)
	}
}

func TestConcurrentSessions(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.cmds.add(t, h.dev.ID, core.CommandRequest{Type: core.CommandRestartDevice}, nil)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sid := fmt.Sprintf("S%d", i)
			rec := h.do(h.cert, clientMsg(sid, "1", true, alert("1", AlertClientInitiated)))
			if rec.Code != 200 {
				t.Errorf("code %d", rec.Code)
				return
			}
			m, err := ParseSyncML(rec.Body.Bytes())
			if err != nil {
				t.Error(err)
				return
			}
			rec = h.do(h.cert, answer(sid, "2", m, func(string) int { return 200 }, nil))
			if rec.Code != 200 {
				t.Errorf("code %d", rec.Code)
			}
		}(i)
	}
	wg.Wait()
	if n := len(h.cmds.reportsCopy()); n != 5 {
		t.Errorf("reports = %d, want 5 (each command acknowledged once)", n)
	}
}

func TestOutcomeLenientGets(t *testing.T) {
	tests := []struct {
		typ     core.CommandType
		verb    string
		code    int
		wantAck bool
	}{
		{core.CommandDeviceInformation, core.VerbGet, 404, true},
		{core.CommandDeviceInformation, core.VerbGet, 406, true},
		{core.CommandDeviceInformation, core.VerbGet, 500, false},
		{core.CommandWindowsRaw, core.VerbGet, 405, true},
		{core.CommandWindowsRaw, core.VerbReplace, 404, false},
		{core.CommandInstallProfile, core.VerbReplace, 404, false},
		{core.CommandInstallProfile, core.VerbReplace, 202, true},
		{core.CommandEraseDevice, core.VerbExec, 500, false},
	}
	for _, tt := range tests {
		cmd := &core.Command{Type: tt.typ, WindowsOps: []core.WindowsOp{{Verb: tt.verb, LocURI: "./x"}}}
		st, msg := outcome(cmd, []core.WindowsOpResult{{LocURI: "./x", Status: tt.code}})
		if (st == core.CommandAcknowledged) != tt.wantAck {
			t.Errorf("%s %s %d: status %s %q", tt.typ, tt.verb, tt.code, st, msg)
		}
		if !tt.wantAck && msg != fmt.Sprintf("./x: %d", tt.code) {
			t.Errorf("message %q", msg)
		}
	}
}

func TestCredHeaderAnswered212(t *testing.T) {
	h := newHarness(t, nil)
	m := &SyncML{SyncHdr: SyncHdr{VerDTD: VerDTD, VerProto: VerProto, SessionID: "K", MsgID: "1",
		Source: &LocRef{LocURI: testDeviceID}, Cred: &Cred{Meta: &Meta{Format: "b64", Type: "syncml:auth-md5"}, Data: "abc"}},
		SyncBody: SyncBody{Final: true, Commands: []Command{alert("1", AlertClientInitiated)}}}
	b, _ := m.Marshal()
	if s := statusesOf(h.post(b))[0]; s.Cmd != "SyncHdr" || s.Data != "212" {
		t.Fatalf("hdr status = %+v", s)
	}
}
