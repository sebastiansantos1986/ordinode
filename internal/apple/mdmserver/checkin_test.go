package mdmserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestNewValidation(t *testing.T) {
	ok := Config{
		Devices: &fakeDevices{}, Enrollments: &fakeEnrollments{}, Commands: &fakeCommands{},
		CA: &fakeCA{}, ServerURL: "https://h",
	}
	tests := []struct {
		name string
		mod  func(*Config)
		want bool
	}{
		{"complete", func(*Config) {}, true},
		{"no devices", func(c *Config) { c.Devices = nil }, false},
		{"no enrollments", func(c *Config) { c.Enrollments = nil }, false},
		{"no commands", func(c *Config) { c.Commands = nil }, false},
		{"no ca", func(c *Config) { c.CA = nil }, false},
		{"no server url", func(c *Config) { c.ServerURL = "" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := ok
			tt.mod(&cfg)
			s, err := New(cfg)
			if tt.want {
				if err != nil || s == nil {
					t.Fatalf("New: %v", err)
				}
				if s.cfg.ProfileIdentifier != DefaultProfileIdentifier {
					t.Errorf("ProfileIdentifier default = %q", s.cfg.ProfileIdentifier)
				}
				return
			}
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestRegisterRoutes(t *testing.T) {
	e := newEnv(t, nil)
	mux := http.NewServeMux()
	e.srv.Register(mux)
	for _, p := range []string{core.PathAppleEnroll, core.PathAppleCheckin, core.PathAppleConnect} {
		req := httptest.NewRequest(http.MethodDelete, p, nil)
		rec := serve(mux, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("DELETE %s = %d, want 405", p, rec.Code)
		}
	}
}

func TestMethodNotAllowed(t *testing.T) {
	e := newEnv(t, nil)
	for _, h := range []http.Handler{e.srv.CheckinHandler(), e.srv.ConnectHandler()} {
		for _, m := range []string{http.MethodGet, http.MethodDelete, http.MethodPatch} {
			rec := serve(h, httptest.NewRequest(m, "/x", nil))
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s = %d, want 405", m, rec.Code)
			}
			if got := rec.Header().Get("Allow"); got != "PUT, POST" {
				t.Errorf("Allow = %q", got)
			}
		}
	}
}

func TestCheckinAuthenticate(t *testing.T) {
	tests := []struct {
		name string
		msg  map[string]any
		want core.AppleAuthenticate
	}{
		{
			name: "device channel all fields",
			msg: map[string]any{
				"MessageType": "Authenticate", "UDID": testUDID, "Topic": testTopic,
				"SerialNumber": "C02XYZ", "Model": "Mac14,2", "ModelName": "MacBook Air",
				"ProductName": "Mac14,2", "OSVersion": "14.4", "BuildVersion": "23E214",
				"DeviceName": "Alice's Mac", "IMEI": "35 1234", "MEID": "A1000",
			},
			want: core.AppleAuthenticate{
				UDID: testUDID, Topic: testTopic, SerialNumber: "C02XYZ", Model: "Mac14,2",
				ModelName: "MacBook Air", ProductName: "Mac14,2", OSVersion: "14.4",
				BuildVersion: "23E214", DeviceName: "Alice's Mac", IMEI: "35 1234", MEID: "A1000",
			},
		},
		{
			name: "user enrollment id",
			msg:  map[string]any{"MessageType": "Authenticate", "EnrollmentID": "ENR-1", "Topic": testTopic},
			want: core.AppleAuthenticate{EnrollmentID: "ENR-1", Topic: testTopic},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, tt.msg))
			if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
				t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
			}
			if len(e.enr.authCalls) != 1 {
				t.Fatalf("AppleAuthenticate calls = %d", len(e.enr.authCalls))
			}
			if !reflect.DeepEqual(e.enr.authCalls[0], tt.want) {
				t.Errorf("msg = %+v\nwant %+v", e.enr.authCalls[0], tt.want)
			}
			if !e.enr.authCerts[0].Equal(e.devCert) {
				t.Error("Authenticate got wrong certificate")
			}
			if len(e.devices.calls) != 0 {
				t.Error("Authenticate must not call Identify")
			}
			if e.fca.verified != 1 {
				t.Errorf("CA.Verify calls = %d", e.fca.verified)
			}
		})
	}
}

func TestCheckinAuthenticateErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"token invalid", fmt.Errorf("x: %w", core.ErrTokenInvalid), http.StatusUnauthorized},
		{"unauthorized", core.ErrUnauthorized, http.StatusUnauthorized},
		{"invalid", core.ErrInvalid, http.StatusBadRequest},
		{"conflict", core.ErrConflict, http.StatusConflict},
		{"store down", errors.New("db down"), http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.enr.authErr = tt.err
			rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, map[string]any{"MessageType": "Authenticate", "UDID": testUDID}))
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
	t.Run("missing udid", func(t *testing.T) {
		e := newEnv(t, nil)
		rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, map[string]any{"MessageType": "Authenticate"}))
		if rec.Code != http.StatusBadRequest || len(e.enr.authCalls) != 0 {
			t.Fatalf("status = %d calls %d", rec.Code, len(e.enr.authCalls))
		}
	})
}

func TestCheckinTokenUpdate(t *testing.T) {
	token := []byte{0xde, 0xad, 0xbe, 0xef, 0x01}
	tests := []struct {
		name       string
		msg        map[string]any
		wantStatus int
		want       *core.AppleTokenUpdate
		identifier string
	}{
		{
			name: "full",
			msg: map[string]any{"MessageType": "TokenUpdate", "UDID": testUDID, "Topic": testTopic,
				"Token": token, "PushMagic": "magic-1", "UnlockToken": []byte("unlock"), "AwaitingConfiguration": true},
			wantStatus: 200, identifier: testUDID,
			want: &core.AppleTokenUpdate{Topic: testTopic, Token: token, PushMagic: "magic-1", UnlockToken: []byte("unlock"), AwaitingConfiguration: true},
		},
		{
			name:       "no unlock token stays nil",
			msg:        map[string]any{"MessageType": "TokenUpdate", "UDID": testUDID, "Topic": testTopic, "Token": token, "PushMagic": "m"},
			wantStatus: 200, identifier: testUDID,
			want: &core.AppleTokenUpdate{Topic: testTopic, Token: token, PushMagic: "m"},
		},
		{
			name:       "user channel ignored",
			msg:        map[string]any{"MessageType": "TokenUpdate", "UDID": testUDID, "UserID": "U-1", "Token": token, "PushMagic": "m"},
			wantStatus: 200, identifier: testUDID,
		},
		{
			name:       "missing token",
			msg:        map[string]any{"MessageType": "TokenUpdate", "UDID": testUDID, "PushMagic": "m"},
			wantStatus: 400, identifier: testUDID,
		},
		{
			name:       "missing push magic",
			msg:        map[string]any{"MessageType": "TokenUpdate", "UDID": testUDID, "Token": token},
			wantStatus: 400, identifier: testUDID,
		},
		{
			name:       "udid mismatch",
			msg:        map[string]any{"MessageType": "TokenUpdate", "UDID": "OTHER", "Token": token, "PushMagic": "m"},
			wantStatus: 401, identifier: "OTHER",
		},
		{
			name:       "missing udid",
			msg:        map[string]any{"MessageType": "TokenUpdate", "Token": token, "PushMagic": "m"},
			wantStatus: 400,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, tt.msg))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.identifier != "" {
				if len(e.devices.calls) != 1 {
					t.Fatalf("Identify calls = %d", len(e.devices.calls))
				}
				c := e.devices.calls[0]
				if c.Platform != core.PlatformMacOS || c.Fingerprint != core.CertFingerprint(e.devCert.Raw) || c.Identifier != tt.identifier {
					t.Errorf("Identify call = %+v", c)
				}
			}
			if tt.want == nil {
				if len(e.enr.tokenUpdates) != 0 {
					t.Fatalf("unexpected AppleTokenUpdate: %+v", e.enr.tokenUpdates)
				}
				return
			}
			if len(e.enr.tokenUpdates) != 1 {
				t.Fatalf("AppleTokenUpdate calls = %d", len(e.enr.tokenUpdates))
			}
			got := e.enr.tokenUpdates[0]
			if got.DeviceID != testDevice || got.Actor != "device:"+testDevice {
				t.Errorf("device/actor = %q/%q", got.DeviceID, got.Actor)
			}
			if !reflect.DeepEqual(got.Msg, *tt.want) {
				t.Errorf("msg = %+v\nwant %+v", got.Msg, *tt.want)
			}
		})
	}
}

func TestCheckinTokenUpdateServiceError(t *testing.T) {
	e := newEnv(t, nil)
	e.enr.tokenErr = errors.New("db down")
	rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, map[string]any{"MessageType": "TokenUpdate", "UDID": testUDID, "Token": []byte{1}, "PushMagic": "m"}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestCheckinCheckOut(t *testing.T) {
	e := newEnv(t, nil)
	e.srv.markNotNow(testDevice)
	rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, map[string]any{"MessageType": "CheckOut", "UDID": testUDID, "Topic": testTopic}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !reflect.DeepEqual(e.enr.checkOuts, []string{testDevice}) || e.enr.checkOutActor[0] != "device:"+testDevice {
		t.Fatalf("checkouts = %v actors %v", e.enr.checkOuts, e.enr.checkOutActor)
	}
	if e.srv.inNotNowSession(testDevice) {
		t.Error("CheckOut should clear NotNow session state")
	}

	e2 := newEnv(t, nil)
	e2.enr.checkOutErr = errors.New("boom")
	if rec := e2.signed(e2.srv.CheckinHandler(), mustJSON(t, map[string]any{"MessageType": "CheckOut", "UDID": testUDID})); rec.Code != 500 {
		t.Fatalf("service error status = %d", rec.Code)
	}
	e3 := newEnv(t, nil)
	if rec := e3.signed(e3.srv.CheckinHandler(), mustJSON(t, map[string]any{"MessageType": "CheckOut", "UDID": "nope"})); rec.Code != 401 || len(e3.enr.checkOuts) != 0 {
		t.Fatalf("mismatch status = %d", rec.Code)
	}
}

func TestCheckinOtherMessageTypes(t *testing.T) {
	tests := []struct {
		name     string
		msg      map[string]any
		want     int
		wantBody string
	}{
		{"user authenticate", map[string]any{"MessageType": "UserAuthenticate", "UDID": testUDID, "UserID": "U1"}, http.StatusGone, ""},
		{"set bootstrap token", map[string]any{"MessageType": "SetBootstrapToken", "UDID": testUDID}, http.StatusOK, ""},
		{"get bootstrap token", map[string]any{"MessageType": "GetBootstrapToken", "UDID": testUDID}, http.StatusOK, "<dict/>"},
		{"declarative management", map[string]any{"MessageType": "DeclarativeManagement", "UDID": testUDID}, http.StatusNotFound, ""},
		{"unknown", map[string]any{"MessageType": "Bogus", "UDID": testUDID}, http.StatusBadRequest, ""},
		{"missing", map[string]any{"UDID": testUDID}, http.StatusBadRequest, ""},
		{"bootstrap mismatch", map[string]any{"MessageType": "GetBootstrapToken", "UDID": "OTHER"}, http.StatusUnauthorized, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, tt.msg))
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			if tt.wantBody != "" && !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Errorf("body = %q", rec.Body.String())
			}
			if len(e.enr.authCalls)+len(e.enr.tokenUpdates)+len(e.enr.checkOuts) != 0 {
				t.Error("unexpected enrollment service call")
			}
		})
	}
}

func TestCheckinMalformedAndBodyLimits(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.signed(e.srv.CheckinHandler(), []byte("{not json")); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPut, "/x", bytes.NewReader(nil))
	if rec := serve(e.srv.CheckinHandler(), req); rec.Code != http.StatusBadRequest {
		t.Errorf("empty body: %d", rec.Code)
	}
	big := bytes.Repeat([]byte("a"), MaxBodyBytes+1)
	req = httptest.NewRequest(http.MethodPut, "/x", bytes.NewReader(big))
	if rec := serve(e.srv.ConnectHandler(), req); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too large: %d", rec.Code)
	}
}

// TestIdentity covers the identity procedure shared by check-in and connect.
func TestIdentity(t *testing.T) {
	body := func(t *testing.T) []byte {
		return mustJSON(t, map[string]any{"MessageType": "CheckOut", "UDID": testUDID})
	}
	type tc struct {
		name  string
		setup func(e *env, req *http.Request, b []byte)
		mod   func(*Config)
		want  int
	}
	foreign := testutil.NewCA(t)
	foreignCert := foreign.IssueClient(t, "MDM Identity", &testutil.SharedRSAKey(t).PublicKey)
	tests := []tc{
		{"signature ok", func(e *env, r *http.Request, b []byte) { r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, b)) }, nil, 200},
		{"signature with whitespace", func(e *env, r *http.Request, b []byte) {
			s := fakeSign(e.devCert, b)
			r.Header.Set(HeaderMdmSignature, s[:10]+"\n "+s[10:])
		}, nil, 200},
		{"signature unpadded", func(e *env, r *http.Request, b []byte) {
			r.Header.Set(HeaderMdmSignature, strings.TrimRight(fakeSign(e.devCert, b), "="))
		}, nil, 200},
		{"no credentials", func(*env, *http.Request, []byte) {}, nil, 401},
		{"empty signature header", func(_ *env, r *http.Request, _ []byte) { r.Header.Set(HeaderMdmSignature, "") }, nil, 401},
		{"bad base64", func(_ *env, r *http.Request, _ []byte) { r.Header.Set(HeaderMdmSignature, "!!!") }, nil, 401},
		{"signature over other body", func(e *env, r *http.Request, _ []byte) {
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, []byte("other")))
		}, nil, 401},
		{"foreign CA signer", func(_ *env, r *http.Request, b []byte) { r.Header.Set(HeaderMdmSignature, fakeSign(foreignCert, b)) }, nil, 401},
		{"revoked", func(e *env, r *http.Request, b []byte) {
			e.fca.revoked[core.CertFingerprint(e.devCert.Raw)] = true
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, b))
		}, nil, 401},
		{"CA verify transient error", func(e *env, r *http.Request, b []byte) {
			e.fca.verifyErr = errors.New("store unavailable")
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, b))
		}, nil, 500},
		{"identify unauthorized", func(e *env, r *http.Request, b []byte) {
			e.devices.err = core.ErrUnauthorized
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, b))
		}, nil, 401},
		{"identify transient", func(e *env, r *http.Request, b []byte) {
			e.devices.err = errors.New("db down")
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, b))
		}, nil, 500},
		{"unknown device cert", func(e *env, r *http.Request, b []byte) {
			other := e.ca.IssueClient(e.t, "MDM Identity", &e.devKey.PublicKey)
			r.Header.Set(HeaderMdmSignature, fakeSign(other, b))
		}, nil, 401},
		// Without Config.AllowMTLSIdentity an Mdm-Signature is mandatory.
		{"mTLS peer cert without signature (default)", func(e *env, r *http.Request, _ []byte) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{e.devCert}}
		}, nil, 401},
		{"proxy header cert without signature (default)", func(e *env, r *http.Request, _ []byte) {
			r.Header.Set("X-Client-Cert", strings.ReplaceAll(string(testutil.CertPEM(e.devCert)), "\n", " "))
			r.Header.Set(identity.DefaultProxySecretHeader, testProxySecret)
		}, nil, 401},
		{"mTLS peer cert (AllowMTLSIdentity)", func(e *env, r *http.Request, _ []byte) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{e.devCert}}
		}, func(c *Config) { c.AllowMTLSIdentity = true }, 200},
		{"mTLS foreign cert (AllowMTLSIdentity)", func(_ *env, r *http.Request, _ []byte) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{foreignCert}}
		}, func(c *Config) { c.AllowMTLSIdentity = true }, 401},
		{"proxy header cert (AllowMTLSIdentity)", func(e *env, r *http.Request, _ []byte) {
			r.Header.Set("X-Client-Cert", strings.ReplaceAll(string(testutil.CertPEM(e.devCert)), "\n", " "))
			r.Header.Set(identity.DefaultProxySecretHeader, testProxySecret)
		}, func(c *Config) { c.AllowMTLSIdentity = true }, 200},
		{"proxy header garbage (AllowMTLSIdentity)", func(_ *env, r *http.Request, _ []byte) {
			r.Header.Set("X-Client-Cert", "garbage")
			r.Header.Set(identity.DefaultProxySecretHeader, testProxySecret)
		}, func(c *Config) { c.AllowMTLSIdentity = true }, 401},
		{"signature wins over mTLS", func(e *env, r *http.Request, _ []byte) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{e.devCert}}
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, []byte("tampered")))
		}, func(c *Config) { c.AllowMTLSIdentity = true }, 401},
		{"binary plist body rejected", func(e *env, r *http.Request, _ []byte) {
			r.Body = io.NopCloser(strings.NewReader("bplist00garbage"))
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, []byte("bplist00garbage")))
		}, nil, 415},
		{"cms stub", func(e *env, r *http.Request, b []byte) {
			e.srv.verifyDetached = func([]byte, []byte) (*x509.Certificate, error) {
				return nil, fmt.Errorf("cms: %w", core.ErrNotImplemented)
			}
			r.Header.Set(HeaderMdmSignature, fakeSign(e.devCert, b))
		}, nil, 500},
	}
	for _, tt := range tests {
		for _, ep := range []string{"checkin", "connect"} {
			t.Run(tt.name+"/"+ep, func(t *testing.T) {
				e := newEnv(t, tt.mod)
				var b []byte
				var h http.Handler
				if ep == "checkin" {
					b, h = body(t), e.srv.CheckinHandler()
				} else {
					b, h = mustJSON(t, map[string]any{"UDID": testUDID, "Status": "Idle"}), e.srv.ConnectHandler()
				}
				req := httptest.NewRequest(http.MethodPost, "/x", bytes.NewReader(b))
				tt.setup(e, req, b)
				rec := serve(h, req)
				if rec.Code != tt.want {
					t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.want, rec.Body.String())
				}
				if tt.want != 200 && (len(e.enr.checkOuts) != 0 || len(e.cmds.nextCalls) != 0) {
					t.Error("service called despite failed identity")
				}
			})
		}
	}
}

func TestDecodeSignatureHeader(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"aGVsbG8=", "hello", false},
		{"aGVsbG8", "hello", false},
		{" aGVs\r\nbG8= ", "hello", false},
		{"", "", true},
		{"   ", "", true},
		{"@@@@", "", true},
	}
	for _, tt := range tests {
		got, err := decodeSignatureHeader(tt.in)
		if (err != nil) != tt.wantErr || string(got) != tt.want {
			t.Errorf("decode(%q) = %q, %v", tt.in, got, err)
		}
	}
}

func TestStatusForServiceError(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{core.ErrUnauthorized, 401},
		{core.ErrTokenInvalid, 401},
		{fmt.Errorf("w: %w", core.ErrInvalid), 400},
		{core.ErrNotFound, 404},
		{core.ErrConflict, 409},
		{context.DeadlineExceeded, 500},
	}
	for _, tt := range tests {
		if got := statusForServiceError(tt.err); got != tt.want {
			t.Errorf("%v -> %d, want %d", tt.err, got, tt.want)
		}
	}
}

// Authenticate / TokenUpdate whose Topic differs from the push certificate
// topic are rejected before reaching the services.
func TestCheckinTopicMismatch(t *testing.T) {
	for _, mt := range []string{"Authenticate", "TokenUpdate"} {
		t.Run(mt, func(t *testing.T) {
			e := newEnv(t, nil)
			rec := e.signed(e.srv.CheckinHandler(), mustJSON(t, map[string]any{
				"MessageType": mt, "UDID": testUDID, "Topic": "com.apple.mgmt.External.attacker",
				"Token": []byte{1}, "PushMagic": "m",
			}))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if len(e.enr.authCalls) != 0 || len(e.enr.tokenUpdates) != 0 {
				t.Error("service called despite topic mismatch")
			}
		})
	}
}
