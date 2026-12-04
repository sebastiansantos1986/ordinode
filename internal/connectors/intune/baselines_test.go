package intune

import (
	"archive/zip"
	"bytes"
	"context"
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

const winTemplate = "66df8dce-0166-4b82-92f7-1f74e3ca17a3_4"

type baselineGraph struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	posted   []map[string]any
	polls    int
	policies []map[string]any
	deny     bool
}

func zipCSV(t *testing.T, csv string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create("report.csv")
	w.Write([]byte("\ufeff" + csv))
	zw.Close()
	return b.Bytes()
}

func (g *baselineGraph) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/oauth2/v2.0/token"):
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3600}`)
		return
	case strings.HasPrefix(p, "/download/"):
		w.Header().Set("Content-Type", "application/zip")
		if strings.HasSuffix(p, "agg") {
			w.Write(zipCSV(g.t, "PolicyId,NumberOfCompliantDevices,NumberOfErrorDevices,NumberOfConflictDevices,NumberOfNotApplicableDevices,NumberOfInProgressDevices\nAAAAAAAA-0000-0000-0000-000000000001,700,12,3,40,5\n"))
		} else {
			w.Write(zipCSV(g.t, "DeviceName,IntuneDeviceId,UPN,PolicyStatus,PolicyStatus_loc,PspdpuLastModifiedTimeUtc\nPC-2,d2,b@x.com,5,Error,2026-12-03T10:00:00Z\nPC-1,d1,a@x.com,2,Succeeded,2026-12-03T09:00:00Z\n"))
		}
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if g.deny {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":"Forbidden","message":"Application is not authorized"}}`)
		return
	}
	switch {
	case p == "/beta/deviceManagement/configurationPolicyTemplates" && r.Method == http.MethodGet:
		if r.URL.Query().Get("$filter") != "templateFamily eq 'baseline'" {
			g.t.Errorf("filter %q", r.URL.Query().Get("$filter"))
		}
		fmt.Fprint(w, `{"value":[
 {"id":"66df8dce-0166-4b82-92f7-1f74e3ca17a3_3","baseId":"66df8dce-0166-4b82-92f7-1f74e3ca17a3","version":3,"displayName":"Security Baseline for Windows 10 and later","displayVersion":"23H2","lifecycleState":"active","platforms":"windows10","settingTemplateCount":300},
 {"id":"`+winTemplate+`","baseId":"66df8dce-0166-4b82-92f7-1f74e3ca17a3","version":4,"displayName":"Security Baseline for Windows 10 and later","displayVersion":"24H2","lifecycleState":"active","platforms":"windows10","settingTemplateCount":310},
 {"id":"aaaaaaaa-0000-0000-0000-000000000009_1","displayName":"Old baseline","lifecycleState":"deprecated","platforms":"windows10","version":1},
 {"id":"bbbbbbbb-0000-0000-0000-000000000009_1","displayName":"macOS thing","lifecycleState":"active","platforms":"macOS","version":1}]}`)
	case p == "/beta/deviceManagement/configurationPolicyTemplates('"+winTemplate+"')":
		fmt.Fprint(w, `{"id":"`+winTemplate+`","platforms":"windows10","technologies":"mdm"}`)
	case p == "/beta/deviceManagement/configurationPolicyTemplates('"+winTemplate+"')/settingTemplates":
		fmt.Fprint(w, `{"value":[
 {"settingInstanceTemplate":{"@odata.type":"#microsoft.graph.deviceManagementConfigurationChoiceSettingInstanceTemplate","settingDefinitionId":"device_vendor_msft_policy_config_defender_allowrealtimemonitoring","settingInstanceTemplateId":"t1",
   "choiceSettingValueTemplate":{"settingValueTemplateId":"v1","defaultValue":{"@odata.type":"#microsoft.graph.deviceManagementConfigurationChoiceSettingValueConstantDefaultTemplate","settingDefinitionOptionId":"device_vendor_msft_policy_config_defender_allowrealtimemonitoring_1",
     "children":[{"@odata.type":"#microsoft.graph.deviceManagementConfigurationSimpleSettingInstanceTemplate","settingDefinitionId":"child_int","settingInstanceTemplateId":"t2",
        "simpleSettingValueTemplate":{"@odata.type":"#microsoft.graph.deviceManagementConfigurationIntegerSettingValueTemplate","settingValueTemplateId":"v2","defaultValue":{"constantValue":15}}}]}}}},
 {"settingInstanceTemplate":{"@odata.type":"#microsoft.graph.deviceManagementConfigurationSimpleSettingInstanceTemplate","settingDefinitionId":"s_string","settingInstanceTemplateId":"t3",
   "simpleSettingValueTemplate":{"@odata.type":"#microsoft.graph.deviceManagementConfigurationStringSettingValueTemplate","settingValueTemplateId":"v3","defaultValue":{"constantValue":"O:BAG:BAD"}}}},
 {"settingInstanceTemplate":{"@odata.type":"#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstanceTemplate","settingDefinitionId":"group1","settingInstanceTemplateId":"t4"}},
 {"settingInstanceTemplate":{"@odata.type":"#microsoft.graph.deviceManagementConfigurationChoiceSettingInstanceTemplate","settingDefinitionId":"nodefault","settingInstanceTemplateId":"t5","choiceSettingValueTemplate":{"settingValueTemplateId":"v5"}}}]}`)
	case p == "/beta/deviceManagement/configurationPolicies" && r.Method == http.MethodGet:
		if !strings.Contains(r.URL.Query().Get("$filter"), "templateFamily eq 'baseline'") {
			g.t.Errorf("policy filter %q", r.URL.Query().Get("$filter"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"value": g.policies})
	case p == "/beta/deviceManagement/configurationPolicies" && r.Method == http.MethodPost:
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		g.posted = append(g.posted, m)
		id := fmt.Sprintf("CCCCCCCC-0000-0000-0000-%012d", len(g.posted))
		g.policies = append(g.policies, map[string]any{"id": id, "name": m["name"], "settingCount": len(m["settings"].([]any)),
			"templateReference": map[string]any{"templateId": winTemplate, "templateFamily": "baseline"}})
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":%q}`, id)
	case p == "/beta/deviceManagement/reports/exportJobs" && r.Method == http.MethodPost:
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		name := "dev"
		if m["reportName"] == "ConfigurationPolicyDeviceAggregates" {
			name = "agg"
		}
		fmt.Fprintf(w, `{"id":"job-%s","status":"notStarted"}`, name)
	case strings.HasPrefix(p, "/beta/deviceManagement/reports/exportJobs('"):
		g.polls++
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/beta/deviceManagement/reports/exportJobs('job-"), "')")
		if g.polls%2 == 1 {
			fmt.Fprintf(w, `{"id":"job-%s","status":"inProgress"}`, name)
			return
		}
		fmt.Fprintf(w, `{"id":"job-%s","status":"completed","url":"%s/download/%s"}`, name, g.srv.URL, name)
	default:
		g.t.Errorf("unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

func newBaselineConnector(t *testing.T) (*Connector, *baselineGraph) {
	g := &baselineGraph{t: t, policies: []map[string]any{{"id": "AAAAAAAA-0000-0000-0000-000000000001", "name": "Windows baseline", "settingCount": 300, "isAssigned": true,
		"lastModifiedDateTime": "2026-11-01T10:00:00Z", "templateReference": map[string]any{"templateId": winTemplate, "templateFamily": "baseline",
			"templateDisplayName": "Security Baseline for Windows 10 and later", "templateDisplayVersion": "24H2"}}}}
	g.srv = httptest.NewTLSServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.srv.Close)
	c, err := New(Config{TenantID: "tenant-1", ClientID: "client-1", ClientSecret: testSecret,
		GraphURL: g.srv.URL + "/v1.0", GraphBetaURL: g.srv.URL + "/beta", LoginURL: g.srv.URL, HTTP: g.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c.http.Sleep = func(ctx context.Context, d time.Duration) error { return ctx.Err() }
	return c, g
}

func TestBaselineTemplatesAndPolicies(t *testing.T) {
	c, _ := newBaselineConnector(t)
	ctx := context.Background()
	ts, err := c.BaselineTemplates(ctx)
	if err != nil || len(ts) != 1 || ts[0].ID != winTemplate || ts[0].Version != "24H2" || ts[0].Settings != 310 {
		t.Fatalf("%v %+v", err, ts)
	}
	ps, err := c.BaselinePolicies(ctx)
	if err != nil || len(ps) != 1 || ps[0].Status == nil || ps[0].Status.Succeeded != 700 || ps[0].Status.Error != 12 || ps[0].TemplateVersion != "24H2" || !ps[0].Assigned || ps[0].Modified == nil {
		t.Fatalf("%v %+v", err, ps)
	}
	devs, err := c.PolicyDevices(ctx, ps[0].ID)
	if err != nil || len(devs) != 2 || devs[0].DeviceName != "PC-1" || devs[1].Status != "Error" || devs[1].Updated == nil {
		t.Fatalf("%v %+v", err, devs)
	}
	if _, err := c.PolicyDevices(ctx, "x' or 1 eq 1"); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("policy ids are validated before going into a report filter")
	}
}

func TestCreateBaseline(t *testing.T) {
	c, g := newBaselineConnector(t)
	ctx := context.Background()
	id, n, skipped, created, err := c.CreateBaseline(ctx, winTemplate, "Ordinode · Windows baseline 24H2", "desc")
	if err != nil || !created || n != 2 || skipped != 2 || id == "" {
		t.Fatalf("%v %s %d %d %v", err, id, n, skipped, created)
	}
	body := g.posted[0]
	if body["platforms"] != "windows10" || body["technologies"] != "mdm" || body["templateReference"].(map[string]any)["templateId"] != winTemplate {
		t.Fatalf("body %+v", body)
	}
	first := body["settings"].([]any)[0].(map[string]any)["settingInstance"].(map[string]any)
	cv := first["choiceSettingValue"].(map[string]any)
	child := cv["children"].([]any)[0].(map[string]any)["simpleSettingValue"].(map[string]any)
	if first["@odata.type"] != "#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance" ||
		first["settingInstanceTemplateReference"].(map[string]any)["settingInstanceTemplateId"] != "t1" ||
		cv["value"] != "device_vendor_msft_policy_config_defender_allowrealtimemonitoring_1" ||
		cv["settingValueTemplateReference"].(map[string]any)["useTemplateDefault"] != true ||
		child["@odata.type"] != "#microsoft.graph.deviceManagementConfigurationIntegerSettingValue" || child["value"] != float64(15) {
		t.Fatalf("setting %+v", first)
	}
	second := body["settings"].([]any)[1].(map[string]any)["settingInstance"].(map[string]any)
	if second["simpleSettingValue"].(map[string]any)["value"] != "O:BAG:BAD" {
		t.Fatalf("string setting %+v", second)
	}
	// Same name again: found, not created twice.
	id2, _, _, created2, err := c.CreateBaseline(ctx, winTemplate, "Ordinode · Windows baseline 24H2", "desc")
	if err != nil || created2 || id2 != id || len(g.posted) != 1 {
		t.Fatalf("idempotent create: %v %v %s", err, created2, id2)
	}
	if _, _, _, _, err := c.CreateBaseline(ctx, "../x", "n", ""); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("template id validated")
	}
	g.deny = true
	if _, err := c.BaselineTemplates(ctx); !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "DeviceManagementConfiguration.Read.All") {
		t.Fatalf("missing permission: %v", err)
	}
}
