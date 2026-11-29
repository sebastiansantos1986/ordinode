package mdmserver

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/apple/commands"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func connectBody(t *testing.T, status, uuid string, extra map[string]any) []byte {
	m := map[string]any{"UDID": testUDID, "Status": status}
	if uuid != "" {
		m["CommandUUID"] = uuid
	}
	for k, v := range extra {
		m[k] = v
	}
	return mustJSON(t, m)
}

func TestConnectIdleReturnsPayload(t *testing.T) {
	e := newEnv(t, nil)
	e.enqueue(&core.Command{ID: "c1", Type: core.CommandDeviceInformation, ApplePayload: []byte("<plist>c1</plist>")})
	rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Idle", "", nil))
	if rec.Code != 200 || rec.Body.String() != "<plist>c1</plist>" {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/xml" {
		t.Errorf("Content-Type = %q", ct)
	}
	if len(e.cmds.reports) != 0 {
		t.Errorf("Idle must not report: %+v", e.cmds.reports)
	}
	if !reflect.DeepEqual(e.cmds.nextCalls, []nextCall{{testDevice, false}}) {
		t.Errorf("next calls = %+v", e.cmds.nextCalls)
	}
	if c := e.devices.calls[0]; c.Identifier != testUDID || c.Platform != core.PlatformMacOS {
		t.Errorf("identify = %+v", c)
	}
}

func TestConnectIdleWithStaleCommandUUIDIgnored(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Idle", "c-old", nil))
	if rec.Code != 200 || rec.Body.Len() != 0 || len(e.cmds.reports) != 0 {
		t.Fatalf("status %d body %q reports %d", rec.Code, rec.Body.String(), len(e.cmds.reports))
	}
}

func TestConnectEmptyQueue(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Idle", "", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
}

func TestConnectReports(t *testing.T) {
	chain := []map[string]any{
		{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain", "LocalizedDescription": "Unknown command", "USEnglishDescription": "Unknown command"},
		{"ErrorCode": 4, "ErrorDomain": "Other", "LocalizedDescription": "Nope"},
	}
	tests := []struct {
		name       string
		status     string
		extra      map[string]any
		wantStatus core.CommandStatus
		wantErrMsg string
		wantSkip   bool
	}{
		{"acknowledged", "Acknowledged", map[string]any{"QueryResponses": map[string]any{"DeviceName": "Mac"}}, core.CommandAcknowledged, "", false},
		{"error", "Error", map[string]any{"ErrorChain": chain}, core.CommandError, "MCMDMErrorDomain 12021: Unknown command; Other 4: Nope", false},
		{"command format error", "CommandFormatError", nil, core.CommandError, "", false},
		{"not now", "NotNow", nil, core.CommandNotNow, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.enqueue(&core.Command{ID: "c1", Status: core.CommandSent}, &core.Command{ID: "c2", ApplePayload: []byte("P2")})
			body := connectBody(t, tt.status, "c1", tt.extra)
			rec := e.signed(e.srv.ConnectHandler(), body)
			if rec.Code != 200 || rec.Body.String() != "P2" {
				t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
			}
			if len(e.cmds.reports) != 1 {
				t.Fatalf("reports = %d", len(e.cmds.reports))
			}
			want := core.CommandResult{CommandID: "c1", DeviceID: testDevice, Status: tt.wantStatus, Raw: body, ErrorMessage: tt.wantErrMsg}
			if !reflect.DeepEqual(e.cmds.reports[0], want) {
				t.Errorf("report = %+v\nwant %+v", e.cmds.reports[0], want)
			}
			if e.cmds.actors[0] != "device:"+testDevice {
				t.Errorf("actor = %q", e.cmds.actors[0])
			}
			if !reflect.DeepEqual(e.cmds.nextCalls, []nextCall{{testDevice, tt.wantSkip}}) {
				t.Errorf("next = %+v", e.cmds.nextCalls)
			}
		})
	}
}

// TestConnectNotNowSession walks a full session: the NotNow'd command is not
// offered again until the device starts a new session with Idle.
func TestConnectNotNowSession(t *testing.T) {
	e := newEnv(t, nil)
	e.enqueue(
		&core.Command{ID: "A", ApplePayload: []byte("PA")},
		&core.Command{ID: "B", ApplePayload: []byte("PB")},
	)
	h := e.srv.ConnectHandler()
	steps := []struct {
		status, uuid string
		wantBody     string
		wantSkip     bool
	}{
		{"Idle", "", "PA", false},
		{"NotNow", "A", "PB", true},
		{"Acknowledged", "B", "", true}, // A must not come back in this session
		{"Idle", "", "PA", false},       // new session: A is retried
		{"Acknowledged", "A", "", false},
	}
	for i, st := range steps {
		rec := e.signed(h, connectBody(t, st.status, st.uuid, nil))
		if rec.Code != 200 || rec.Body.String() != st.wantBody {
			t.Fatalf("step %d (%s %s): status %d body %q, want %q", i, st.status, st.uuid, rec.Code, rec.Body.String(), st.wantBody)
		}
		if got := e.cmds.nextCalls[len(e.cmds.nextCalls)-1].SkipNotNow; got != st.wantSkip {
			t.Fatalf("step %d skipNotNow = %v, want %v", i, got, st.wantSkip)
		}
	}
}

func TestNotNowSessionExpires(t *testing.T) {
	e := newEnv(t, nil)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.srv.now = func() time.Time { return now }
	e.srv.markNotNow("d")
	if !e.srv.inNotNowSession("d") {
		t.Fatal("expected session")
	}
	now = now.Add(notNowSessionTTL + time.Second)
	if e.srv.inNotNowSession("d") {
		t.Fatal("session should expire")
	}
	if len(e.srv.notNow) != 0 {
		t.Fatal("expired entry not removed")
	}
}

func TestConnectReportErrors(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode int
		wantNext bool
	}{
		{"not found is logged", fmt.Errorf("x: %w", core.ErrNotFound), 200, true},
		{"invalid is logged", core.ErrInvalid, 200, true},
		{"conflict is logged", core.ErrConflict, 200, true},
		{"store failure", errors.New("db down"), 500, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.cmds.reportErr = tt.err
			rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Acknowledged", "c1", nil))
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantCode)
			}
			if (len(e.cmds.nextCalls) > 0) != tt.wantNext {
				t.Errorf("next calls = %d", len(e.cmds.nextCalls))
			}
		})
	}
}

func TestConnectBadRequests(t *testing.T) {
	tests := []struct {
		name string
		body map[string]any
		want int
	}{
		{"missing status", map[string]any{"UDID": testUDID}, 400},
		{"unknown status", map[string]any{"UDID": testUDID, "Status": "Maybe", "CommandUUID": "c1"}, 400},
		{"ack without uuid", map[string]any{"UDID": testUDID, "Status": "Acknowledged"}, 400},
		{"missing udid", map[string]any{"Status": "Idle"}, 400},
		{"udid mismatch", map[string]any{"UDID": "OTHER", "Status": "Idle"}, 401},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			rec := e.signed(e.srv.ConnectHandler(), mustJSON(t, tt.body))
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			if len(e.cmds.reports)+len(e.cmds.nextCalls) != 0 {
				t.Error("command service called")
			}
		})
	}
	t.Run("malformed", func(t *testing.T) {
		e := newEnv(t, nil)
		if rec := e.signed(e.srv.ConnectHandler(), []byte("<<<")); rec.Code != 400 {
			t.Fatalf("status = %d", rec.Code)
		}
	})
	t.Run("parser stub", func(t *testing.T) {
		e := newEnv(t, nil)
		e.srv.parseResponse = func([]byte) (*commands.Response, error) { return nil, core.ErrNotImplemented }
		if rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Idle", "", nil)); rec.Code != 500 {
			t.Fatalf("status = %d", rec.Code)
		}
	})
}

func TestConnectEnrollmentID(t *testing.T) {
	e := newEnv(t, nil)
	e.devices.byFP[core.CertFingerprint(e.devCert.Raw)].Identifier = "ENR-9"
	rec := e.signed(e.srv.ConnectHandler(), mustJSON(t, map[string]any{"EnrollmentID": "ENR-9", "Status": "Idle"}))
	if rec.Code != 200 || e.devices.calls[0].Identifier != "ENR-9" {
		t.Fatalf("status %d calls %+v", rec.Code, e.devices.calls)
	}
}

func TestConnectUserChannel(t *testing.T) {
	e := newEnv(t, nil)
	e.enqueue(&core.Command{ID: "c1"})
	rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Acknowledged", "c1", map[string]any{"UserID": "U-1"}))
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	if len(e.cmds.reports)+len(e.cmds.nextCalls) != 0 {
		t.Error("user channel must not touch the device queue")
	}
}

func TestConnectNextErrors(t *testing.T) {
	e := newEnv(t, nil)
	e.cmds.nextErr = errors.New("db down")
	if rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Idle", "", nil)); rec.Code != 500 {
		t.Fatalf("status = %d", rec.Code)
	}

	e = newEnv(t, nil)
	e.enqueue(&core.Command{ID: "empty", ApplePayload: []byte{}})
	rec := e.signed(e.srv.ConnectHandler(), connectBody(t, "Idle", "", nil))
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	if len(e.cmds.reports) != 1 || e.cmds.reports[0].Status != core.CommandError || e.cmds.reports[0].CommandID != "empty" {
		t.Fatalf("payload-less command not failed: %+v", e.cmds.reports)
	}
}

func TestConnectConcurrent(t *testing.T) {
	e := newEnv(t, nil)
	h := e.srv.ConnectHandler()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st := "Idle"
			uuid := ""
			if i%2 == 0 {
				st, uuid = "NotNow", fmt.Sprintf("c%d", i)
			}
			b := connectBody(t, st, uuid, nil)
			if rec := e.signed(h, b); rec.Code != 200 {
				t.Errorf("status %d", rec.Code)
			}
		}(i)
	}
	wg.Wait()
}
