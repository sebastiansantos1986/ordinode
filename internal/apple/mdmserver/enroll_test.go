package mdmserver

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/apple/enrollprofile"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestEnrollHandler(t *testing.T) {
	tests := []struct {
		name     string
		mod      func(*Config)
		setup    func(*env)
		method   string
		query    string
		want     int
		wantBody string
	}{
		{name: "ok", query: "?token=s3cret", want: 200, wantBody: "<plist>profile</plist>"},
		{name: "head", method: http.MethodHead, query: "?token=s3cret", want: 200},
		{name: "signed", mod: func(c *Config) { c.SignProfiles = true }, query: "?token=s3cret", want: 200, wantBody: "SIGNED:<plist>profile</plist>"},
		{name: "missing token", query: "", want: 403},
		{name: "bad token", query: "?token=nope", want: 403},
		{name: "no topic", mod: func(c *Config) { c.Topic = "" }, query: "?token=s3cret", want: 503},
		{name: "no topic bad token", mod: func(c *Config) { c.Topic = "" }, query: "?token=nope", want: 403},
		{name: "check token transient", setup: func(e *env) { e.enr.checkTokenErr = errors.New("db") }, query: "?token=s3cret", want: 500},
		{name: "generate fails", setup: func(e *env) {
			e.srv.generateProfile = func(enrollprofile.Options) ([]byte, error) { return nil, errors.New("x") }
		}, query: "?token=s3cret", want: 500},
		{name: "sign without key", mod: func(c *Config) { c.SignProfiles = true }, setup: func(e *env) { e.fca.key = nil }, query: "?token=s3cret", want: 500},
		{name: "post", method: http.MethodPost, query: "?token=s3cret", want: 405},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, tt.mod)
			if tt.setup != nil {
				tt.setup(e)
			}
			m := tt.method
			if m == "" {
				m = http.MethodGet
			}
			rec := serve(e.srv.EnrollHandler(), httptest.NewRequest(m, core.PathAppleEnroll+tt.query, nil))
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want != 200 {
				return
			}
			if ct := rec.Header().Get("Content-Type"); ct != ProfileContentType {
				t.Errorf("Content-Type = %q", ct)
			}
			if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="enroll.mobileconfig"` {
				t.Errorf("Content-Disposition = %q", cd)
			}
			if tt.wantBody != "" && rec.Body.String() != tt.wantBody {
				t.Errorf("body = %q", rec.Body.String())
			}
			if m == http.MethodHead && rec.Body.Len() != 0 {
				t.Error("HEAD returned a body")
			}
		})
	}
}

func TestEnrollProfileOptions(t *testing.T) {
	for _, includeRoot := range []bool{false, true} {
		e := newEnv(t, func(c *Config) {
			c.IncludeRootCA = includeRoot
			c.Organization = "Acme"
			c.SignProfiles = true
		})
		rec := serve(e.srv.EnrollHandler(), httptest.NewRequest(http.MethodGet, core.PathAppleEnroll+"?token=s3cret", nil))
		if rec.Code != 200 || len(e.genOpts) != 1 {
			t.Fatalf("status %d gen %d", rec.Code, len(e.genOpts))
		}
		o := e.genOpts[0]
		checks := map[string][2]string{
			"Identifier":      {o.Identifier, DefaultProfileIdentifier},
			"Organization":    {o.Organization, "Acme"},
			"ServerURL":       {o.ServerURL, "https://mdm.example.com/mdm/apple/connect"},
			"CheckInURL":      {o.CheckInURL, "https://mdm.example.com/mdm/apple/checkin"},
			"Topic":           {o.Topic, testTopic},
			"SCEP.URL":        {o.SCEP.URL, "https://mdm.example.com/scep"},
			"SCEP.Challenge":  {o.SCEP.Challenge, "s3cret"},
			"SCEP.CommonName": {o.SCEP.CommonName, "MDM Identity"},
		}
		for k, v := range checks {
			if v[0] != v[1] {
				t.Errorf("%s = %q, want %q", k, v[0], v[1])
			}
		}
		if !o.SignMessage || !o.CheckOutWhenRemoved || o.AccessRights != 8191 {
			t.Errorf("flags: %+v", o)
		}
		if includeRoot {
			if len(o.RootCertificates) != 1 || !o.RootCertificates[0].Equal(e.ca.Cert) {
				t.Errorf("RootCertificates = %v", o.RootCertificates)
			}
		} else if len(o.RootCertificates) != 0 {
			t.Errorf("unexpected root certs")
		}
		if len(e.signArgs) != 1 || !e.signArgs[0].Equal(e.ca.Cert) {
			t.Errorf("sign not called with CA cert")
		}
	}
}
