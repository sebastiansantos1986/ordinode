package mdmserver

// Tests in this file use the real plist / cms / commands / enrollprofile
// implementations. They skip while those packages are still stubs.

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/apple/commands"
	"github.com/sebastiansantos1986/ordinode/internal/apple/enrollprofile"
	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// realEnv is newEnv with every seam restored to the production function.
func realEnv(t *testing.T, mod func(*Config)) *env {
	e := newEnv(t, mod)
	e.srv.decodePlist = plist.Unmarshal
	e.srv.parseResponse = commands.ParseResponse
	e.srv.verifyDetached = cmsVerifyDetached
	e.srv.generateProfile = enrollprofile.Generate
	e.srv.signProfile = enrollprofile.Sign
	return e
}

func plistBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := plist.Marshal(v)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("plist.Marshal: %v", err)
	}
	return b
}

func (e *env) cmsSigned(t *testing.T, h http.Handler, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	sig, err := cms.SignDetached(body, e.devCert, e.devKey, nil)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("cms.SignDetached: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, "/x", bytes.NewReader(body))
	req.Header.Set(HeaderMdmSignature, base64.StdEncoding.EncodeToString(sig))
	return serve(h, req)
}

func skipOnStubStatus(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	// Server answers 500 when a dependency is a stub; probe the deps.
	if rec.Code == http.StatusInternalServerError {
		_, err := commands.ParseResponse([]byte("x"))
		testutil.SkipIfNotImplemented(t, err)
		_, err = cms.VerifyDetached([]byte{0x30, 0}, nil)
		testutil.SkipIfNotImplemented(t, err)
	}
}

func TestRealCheckinFlow(t *testing.T) {
	e := realEnv(t, nil)
	h := e.srv.CheckinHandler()

	auth := plistBody(t, map[string]any{
		"MessageType": "Authenticate", "UDID": testUDID, "Topic": testTopic,
		"SerialNumber": "C02XYZ", "Model": "Mac14,2", "ModelName": "MacBook Air",
		"OSVersion": "14.4", "BuildVersion": "23E214", "DeviceName": "Mac",
	})
	rec := e.cmsSigned(t, h, auth)
	skipOnStubStatus(t, rec)
	if rec.Code != 200 {
		t.Fatalf("Authenticate status %d %s", rec.Code, rec.Body.String())
	}
	want := core.AppleAuthenticate{UDID: testUDID, Topic: testTopic, SerialNumber: "C02XYZ", Model: "Mac14,2",
		ModelName: "MacBook Air", OSVersion: "14.4", BuildVersion: "23E214", DeviceName: "Mac"}
	if len(e.enr.authCalls) != 1 || !reflect.DeepEqual(e.enr.authCalls[0], want) {
		t.Fatalf("auth calls = %+v", e.enr.authCalls)
	}

	tu := plistBody(t, map[string]any{
		"MessageType": "TokenUpdate", "UDID": testUDID, "Topic": testTopic,
		"Token": []byte{1, 2, 3, 4}, "PushMagic": "PM", "UnlockToken": []byte("UT"),
	})
	if rec := e.cmsSigned(t, h, tu); rec.Code != 200 {
		t.Fatalf("TokenUpdate status %d", rec.Code)
	}
	if len(e.enr.tokenUpdates) != 1 {
		t.Fatal("no token update")
	}
	got := e.enr.tokenUpdates[0].Msg
	if !bytes.Equal(got.Token, []byte{1, 2, 3, 4}) || got.PushMagic != "PM" || string(got.UnlockToken) != "UT" || got.Topic != testTopic {
		t.Errorf("token update = %+v", got)
	}

	// Tampered body with a signature over the original -> 401.
	sig, _ := cms.SignDetached(tu, e.devCert, e.devKey, nil)
	req := httptest.NewRequest(http.MethodPut, "/x", bytes.NewReader(append(tu, ' ')))
	req.Header.Set(HeaderMdmSignature, base64.StdEncoding.EncodeToString(sig))
	if rec := serve(h, req); rec.Code != http.StatusUnauthorized {
		t.Errorf("tampered status = %d", rec.Code)
	}

	ua := plistBody(t, map[string]any{"MessageType": "UserAuthenticate", "UDID": testUDID, "UserID": "U"})
	if rec := e.cmsSigned(t, h, ua); rec.Code != http.StatusGone {
		t.Errorf("UserAuthenticate status = %d", rec.Code)
	}
	co := plistBody(t, map[string]any{"MessageType": "CheckOut", "UDID": testUDID})
	if rec := e.cmsSigned(t, h, co); rec.Code != 200 || len(e.enr.checkOuts) != 1 {
		t.Errorf("CheckOut status = %d", rec.Code)
	}
}

func TestRealConnectFlow(t *testing.T) {
	e := realEnv(t, nil)
	payload, err := commands.DeviceInformation("c1", nil)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
	e.enqueue(&core.Command{ID: "c1", Type: core.CommandDeviceInformation, ApplePayload: payload})
	h := e.srv.ConnectHandler()

	rec := e.cmsSigned(t, h, plistBody(t, map[string]any{"UDID": testUDID, "Status": "Idle"}))
	skipOnStubStatus(t, rec)
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("Idle: status %d body %q", rec.Code, rec.Body.String())
	}
	var sent struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	if err := plist.Unmarshal(rec.Body.Bytes(), &sent); err != nil || sent.CommandUUID != "c1" || sent.Command.RequestType != "DeviceInformation" {
		t.Fatalf("payload = %+v, %v", sent, err)
	}

	ack := plistBody(t, map[string]any{
		"UDID": testUDID, "Status": "Error", "CommandUUID": "c1",
		"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain", "LocalizedDescription": "Bad"}},
	})
	rec = e.cmsSigned(t, h, ack)
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("Error report: status %d body %q", rec.Code, rec.Body.String())
	}
	if len(e.cmds.reports) != 1 {
		t.Fatal("no report")
	}
	r := e.cmds.reports[0]
	if r.Status != core.CommandError || r.CommandID != "c1" || r.ErrorMessage != "MCMDMErrorDomain 12021: Bad" || !bytes.Equal(r.Raw, ack) {
		t.Errorf("report = %+v", r)
	}
}

func TestRealEnrollProfile(t *testing.T) {
	e := realEnv(t, func(c *Config) { c.IncludeRootCA = true })
	rec := serve(e.srv.EnrollHandler(), httptest.NewRequest(http.MethodGet, core.PathAppleEnroll+"?token=s3cret", nil))
	if rec.Code == 500 {
		_, err := enrollprofile.Generate(enrollprofile.Options{})
		testutil.SkipIfNotImplemented(t, err)
	}
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	var prof struct {
		PayloadType       string
		PayloadIdentifier string
		PayloadContent    []map[string]any
	}
	err := plist.Unmarshal(rec.Body.Bytes(), &prof)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("profile does not parse: %v", err)
	}
	if prof.PayloadType != "Configuration" || prof.PayloadIdentifier != DefaultProfileIdentifier {
		t.Errorf("profile = %+v", prof)
	}
	types := map[string]bool{}
	for _, p := range prof.PayloadContent {
		if s, ok := p["PayloadType"].(string); ok {
			types[s] = true
		}
	}
	for _, want := range []string{"com.apple.mdm", "com.apple.security.scep", "com.apple.security.root"} {
		if !types[want] {
			t.Errorf("missing payload %s (have %v)", want, types)
		}
	}
}

func TestRealSignedEnrollProfile(t *testing.T) {
	e := realEnv(t, func(c *Config) { c.SignProfiles = true })
	rec := serve(e.srv.EnrollHandler(), httptest.NewRequest(http.MethodGet, core.PathAppleEnroll+"?token=s3cret", nil))
	if rec.Code == 500 {
		_, err := enrollprofile.Generate(enrollprofile.Options{})
		testutil.SkipIfNotImplemented(t, err)
		_, err = enrollprofile.Sign(nil, nil, nil, nil)
		testutil.SkipIfNotImplemented(t, err)
	}
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	sd, err := cms.Verify(rec.Body.Bytes())
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("signed profile does not verify: %v", err)
	}
	if s := sd.Signer(); s == nil || !s.Equal(e.ca.Cert) {
		t.Error("profile not signed by CA")
	}
}
