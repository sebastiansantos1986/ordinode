package jamf

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// fakeComplianceJamf extends the deploy fake with scripts, extension
// attributes, groups and Classic API profiles / policies kept by name.
type fakeComplianceJamf struct {
	fakeDeployJamf
	cmu     sync.Mutex
	classic map[string]map[string]string // kind -> name -> XML
	ids     map[string]map[string]string // kind -> name -> id
}

func (f *fakeComplianceJamf) handler(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/v1/computer-groups":
		if f.deny == "/api/v1/computer-groups" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `[{"id":"7","name":"Test Macs","smartGroup":true},{"id":"3","name":"All Managed","smartGroup":true}]`)
		return
	case strings.HasPrefix(r.URL.Path, "/JSSResource/"):
		f.serveClassic(w, r)
		return
	case strings.HasPrefix(r.URL.Path, "/api/v1/scripts"), strings.HasPrefix(r.URL.Path, "/api/v1/computer-extension-attributes"):
		// Reuse the deploy fake by mapping onto a known collection shape.
		r2 := r.Clone(r.Context())
		kind := "/api/v3/computer-groups/static-groups"
		if strings.HasPrefix(r.URL.Path, "/api/v1/computer-extension-attributes") {
			kind = "/api/v3/computer-groups/smart-groups"
		}
		rest := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/api/v1/scripts"), "/api/v1/computer-extension-attributes")
		r2.URL.Path = kind + rest
		f.serve(w, r2)
		return
	}
	f.serve(w, r)
}

func (f *fakeComplianceJamf) serveClassic(w http.ResponseWriter, r *http.Request) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/JSSResource/"), "/")
	kind, by, key := parts[0], parts[1], parts[2]
	if f.deny == "/JSSResource/"+kind {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if f.classic[kind] == nil {
		f.classic[kind], f.ids[kind] = map[string]string{}, map[string]string{}
	}
	body, _ := io.ReadAll(r.Body)
	var doc struct {
		General struct {
			Name string `xml:"name"`
		} `xml:"general"`
	}
	_ = xml.Unmarshal(body, &doc)
	switch {
	case r.Method == http.MethodGet && by == "name":
		name, _ := url.PathUnescape(key)
		id, ok := f.ids[kind][name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `<x><general><id>%s</id><name>%s</name></general></x>`, id, name)
	case r.Method == http.MethodPost && key == "0":
		if _, dup := f.ids[kind][doc.General.Name]; dup {
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.nextID++
		id := fmt.Sprint(f.nextID)
		f.ids[kind][doc.General.Name], f.classic[kind][doc.General.Name] = id, string(body)
		f.writes = append(f.writes, "POST "+kind)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `<%s><id>%s</id></%s>`, kind, id, kind)
	case r.Method == http.MethodPut:
		f.classic[kind][doc.General.Name] = string(body)
		f.writes = append(f.writes, "PUT "+kind)
		fmt.Fprint(w, `<x/>`)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func newComplianceConnector(t *testing.T) (*Connector, *fakeComplianceJamf) {
	f := &fakeComplianceJamf{fakeDeployJamf: fakeDeployJamf{t: t, objs: map[string]map[string]map[string]any{}},
		classic: map[string]map[string]string{}, ids: map[string]map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, ClientID: "id", ClientSecret: "s", HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return c, f
}

func TestComplianceUpserts(t *testing.T) {
	c, f := newComplianceConnector(t)
	ctx := context.Background()
	gs, err := c.ComputerGroups(ctx)
	if err != nil || len(gs) != 2 || gs[0].Name != "All Managed" || gs[1].ID != "7" {
		t.Fatalf("groups %+v %v", gs, err)
	}
	sid, created, err := c.UpsertScript(ctx, "Ordinode check", "#!/bin/zsh\necho hi", "n")
	if err != nil || !created || sid == "" {
		t.Fatal(sid, created, err)
	}
	if _, created, err := c.UpsertScript(ctx, "Ordinode check", "#!/bin/zsh\necho v2", "n"); err != nil || created {
		t.Fatal("second upsert must update", created, err)
	}
	if _, created, err := c.UpsertExtensionAttribute(ctx, "Ordinode Compliance", "d", "#!/bin/zsh"); err != nil || !created {
		t.Fatal(created, err)
	}
	mc := []byte(`<?xml version="1.0"?><plist><dict><key>A</key><string>&lt;x&gt;</string></dict></plist>`)
	pid, created, err := c.UpsertProfile(ctx, "Ordinode · CIS · x", "desc", mc, "")
	if err != nil || !created || pid == "" {
		t.Fatal(pid, created, err)
	}
	if _, created, err := c.UpsertProfile(ctx, "Ordinode · CIS · x", "desc", mc, "7"); err != nil || created {
		t.Fatal("profile update", created, err)
	}
	doc := f.classic["osxconfigurationprofiles"]["Ordinode · CIS · x"]
	var parsed struct {
		General struct {
			Payloads string `xml:"payloads"`
		} `xml:"general"`
		Scope struct {
			Groups []struct {
				ID string `xml:"id"`
			} `xml:"computer_groups>computer_group"`
		} `xml:"scope"`
	}
	if err := xml.Unmarshal([]byte(doc), &parsed); err != nil || parsed.General.Payloads != string(mc) || len(parsed.Scope.Groups) != 1 || parsed.Scope.Groups[0].ID != "7" {
		t.Fatalf("profile XML %v %+v\n%s", err, parsed, doc)
	}
	if _, created, err := c.UpsertPolicy(ctx, "Ordinode check", sid, "7"); err != nil || !created {
		t.Fatal(created, err)
	}
	pol := f.classic["policies"]["Ordinode check"]
	for _, want := range []string{"<trigger_checkin>true</trigger_checkin>", "<frequency>Once every day</frequency>", "<id>" + sid + "</id>", "<recon>true</recon>"} {
		if !strings.Contains(pol, want) {
			t.Errorf("policy lacks %s: %s", want, pol)
		}
	}
	f.deny = "/JSSResource/policies"
	if _, _, err := c.UpsertPolicy(ctx, "Other", sid, "7"); !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "Policies") {
		t.Fatalf("missing privilege: %v", err)
	}
}
