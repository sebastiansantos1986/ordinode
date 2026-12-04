package intune

// Intune security baselines (Microsoft Graph beta, Settings Catalog
// engine): templates (Microsoft's recommended values), baseline policies,
// their device status (reports export jobs) and creating a baseline policy
// from a template's default values.
//
// Entra app permissions: DeviceManagementConfiguration.Read.All to read;
// DeviceManagementConfiguration.ReadWrite.All to create.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var _ core.IntuneBaselines = (*Connector)(nil)

const (
	exportPoll    = 3 * time.Second
	exportTimeout = 3 * time.Minute
	maxExportZip  = 64 << 20
)

// send calls Graph with a JSON body. once: no retries (creates).
func (c *Connector) send(ctx context.Context, method, u string, body, out any, once bool) error {
	if !strings.HasPrefix(u, c.cfg.GraphURL+"/") && !strings.HasPrefix(u, c.cfg.GraphBetaURL+"/") {
		return &connectors.Error{Source: "Intune", Msg: "refused a non-Graph URL"}
	}
	tok, err := c.accessToken(ctx)
	if err != nil {
		return c.scrub(err)
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	h := c.http
	if once {
		cp := *c.http
		cp.Once = true
		h = &cp
	}
	_, resp, err := h.Do(ctx, req)
	if err != nil {
		if connectors.StatusOf(err) == http.StatusUnauthorized {
			c.token.Reset()
		}
		return explainGraph(c.scrub(err))
	}
	if out != nil && len(resp) > 0 {
		if err := json.Unmarshal(resp, out); err != nil {
			return &connectors.Error{Source: "Intune", Msg: "unexpected response"}
		}
	}
	return nil
}

// explainGraph names the missing permission on 403.
func explainGraph(err error) error {
	if connectors.StatusOf(err) == http.StatusForbidden {
		return fmt.Errorf("%w: Intune refused the request: grant the Ordinode app the Microsoft Graph application permission DeviceManagementConfiguration.ReadWrite.All (admin consent) in Entra ID: %v", core.ErrConflict, err)
	}
	return err
}

func (c *Connector) getBeta(ctx context.Context, path string, v any) error {
	err := c.graph(ctx, c.cfg.GraphBetaURL+path, nil, v)
	if connectors.StatusOf(err) == http.StatusForbidden {
		return fmt.Errorf("%w: Intune refused the request: grant the Ordinode app DeviceManagementConfiguration.Read.All (admin consent) in Entra ID", core.ErrConflict)
	}
	return err
}

// BaselineTemplates implements core.IntuneBaselines: the newest active
// version of each Windows security baseline template.
func (c *Connector) BaselineTemplates(ctx context.Context) ([]core.WindowsBaselineTemplate, error) {
	q := url.Values{"$filter": {"templateFamily eq 'baseline'"}, "$top": {"500"}}
	items, err := c.pages(ctx, c.cfg.GraphBetaURL+"/deviceManagement/configurationPolicyTemplates?"+q.Encode(), nil, 2000, nil)
	if connectors.StatusOf(err) == http.StatusForbidden {
		return nil, fmt.Errorf("%w: Intune refused the request: grant the Ordinode app DeviceManagementConfiguration.Read.All (admin consent) in Entra ID", core.ErrConflict)
	}
	if err != nil {
		return nil, err
	}
	best := map[string]struct {
		t core.WindowsBaselineTemplate
		v int
	}{}
	for _, raw := range items {
		var t struct {
			ID, BaseID, DisplayName, Description, DisplayVersion, LifecycleState, Platforms string
			Version, SettingTemplateCount                                                   int
		}
		if json.Unmarshal(raw, &t) != nil || t.ID == "" {
			continue
		}
		if t.LifecycleState != "" && !strings.EqualFold(t.LifecycleState, "active") {
			continue
		}
		if !strings.Contains(strings.ToLower(t.Platforms), "windows") {
			continue
		}
		base := firstNonEmpty(t.BaseID, strings.SplitN(t.ID, "_", 2)[0])
		if cur, ok := best[base]; ok && cur.v >= t.Version {
			continue
		}
		best[base] = struct {
			t core.WindowsBaselineTemplate
			v int
		}{core.WindowsBaselineTemplate{ID: t.ID, BaseID: base, Name: t.DisplayName, Version: t.DisplayVersion,
			Description: t.Description, Settings: t.SettingTemplateCount, Platform: t.Platforms}, t.Version}
	}
	out := make([]core.WindowsBaselineTemplate, 0, len(best))
	for _, b := range best {
		out = append(out, b.t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

type rawPolicy struct {
	ID                   string
	Name                 string
	Description          string
	SettingCount         int
	IsAssigned           bool
	LastModifiedDateTime string
	TemplateReference    struct {
		TemplateID             string
		TemplateFamily         string
		TemplateDisplayName    string
		TemplateDisplayVersion string
	}
}

func (c *Connector) listBaselinePolicies(ctx context.Context) ([]rawPolicy, error) {
	q := url.Values{
		"$filter": {"templateReference/templateFamily eq 'baseline'"},
		"$select": {"id,name,description,settingCount,isAssigned,lastModifiedDateTime,templateReference,platforms"},
		"$top":    {"500"},
	}
	items, err := c.pages(ctx, c.cfg.GraphBetaURL+"/deviceManagement/configurationPolicies?"+q.Encode(), nil, 5000, nil)
	if connectors.StatusOf(err) == http.StatusForbidden {
		return nil, fmt.Errorf("%w: Intune refused the request: grant the Ordinode app DeviceManagementConfiguration.Read.All (admin consent) in Entra ID", core.ErrConflict)
	}
	if err != nil {
		return nil, err
	}
	out := make([]rawPolicy, 0, len(items))
	for _, raw := range items {
		var p rawPolicy
		if json.Unmarshal(raw, &p) == nil && p.ID != "" {
			out = append(out, p)
		}
	}
	return out, nil
}

// PolicyURL is the Intune admin center page of a configuration policy.
func PolicyURL(id string) string {
	return "https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/PolicySummaryBlade/policyId/" + url.PathEscape(id) + "/isAssigned~/false/technology/mdm/templateId/"
}

// BaselinePolicies implements core.IntuneBaselines, with each policy's
// device status counts (one ConfigurationPolicyDeviceAggregates export).
func (c *Connector) BaselinePolicies(ctx context.Context) ([]core.WindowsBaselinePolicy, error) {
	raw, err := c.listBaselinePolicies(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.WindowsBaselinePolicy, 0, len(raw))
	for _, p := range raw {
		bp := core.WindowsBaselinePolicy{ID: p.ID, Name: p.Name, Description: p.Description, TemplateID: p.TemplateReference.TemplateID,
			TemplateName: p.TemplateReference.TemplateDisplayName, TemplateVersion: p.TemplateReference.TemplateDisplayVersion,
			Settings: p.SettingCount, Assigned: p.IsAssigned, URL: PolicyURL(p.ID)}
		if t, err := time.Parse(time.RFC3339, p.LastModifiedDateTime); err == nil {
			bp.Modified = &t
		}
		out = append(out, bp)
	}
	if len(out) == 0 {
		return out, nil
	}
	rows, err := c.exportReport(ctx, "ConfigurationPolicyDeviceAggregates", "(PolicyBaseTypeName eq 'DeviceManagementConfigurationPolicy')",
		[]string{"PolicyId", "NumberOfCompliantDevices", "NumberOfErrorDevices", "NumberOfConflictDevices", "NumberOfNotApplicableDevices", "NumberOfInProgressDevices"})
	if err != nil {
		// Policies without status are still useful.
		return out, fmt.Errorf("device status unavailable: %w", err)
	}
	byID := map[string]map[string]string{}
	for _, r := range rows {
		byID[strings.ToLower(r["PolicyId"])] = r
	}
	n := func(r map[string]string, k string) int { v, _ := strconv.Atoi(strings.TrimSpace(r[k])); return v }
	for i := range out {
		if r, ok := byID[strings.ToLower(out[i].ID)]; ok {
			out[i].Status = &core.PolicyStatusCounts{Succeeded: n(r, "NumberOfCompliantDevices"), Error: n(r, "NumberOfErrorDevices"),
				Conflict: n(r, "NumberOfConflictDevices"), NotApplicable: n(r, "NumberOfNotApplicableDevices"), InProgress: n(r, "NumberOfInProgressDevices")}
		}
	}
	return out, nil
}

// PolicyDevices implements core.IntuneBaselines.
func (c *Connector) PolicyDevices(ctx context.Context, policyID string) ([]core.PolicyDeviceState, error) {
	if !guidRE.MatchString(policyID) {
		return nil, fmt.Errorf("%w: invalid policy id", core.ErrInvalid)
	}
	rows, err := c.exportReport(ctx, "DeviceStatusesByConfigurationProfile", "(PolicyId eq '"+policyID+"')",
		[]string{"DeviceName", "IntuneDeviceId", "UPN", "PolicyStatus", "ReportStatus", "PspdpuLastModifiedTimeUtc"})
	if err != nil {
		return nil, err
	}
	out := make([]core.PolicyDeviceState, 0, len(rows))
	for _, r := range rows {
		st := firstNonEmpty(r["PolicyStatus_loc"], r["ReportStatus_loc"], r["ReportStatus"], r["PolicyStatus"])
		d := core.PolicyDeviceState{DeviceID: r["IntuneDeviceId"], DeviceName: r["DeviceName"], User: r["UPN"], Status: st}
		if t, err := time.Parse(time.RFC3339, strings.Replace(r["PspdpuLastModifiedTimeUtc"], " ", "T", 1)); err == nil {
			d.Updated = &t
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].DeviceName < out[j].DeviceName })
	return out, nil
}

// exportReport runs an Intune reports export job and returns its rows as
// column -> value maps (CSV inside the downloaded zip).
func (c *Connector) exportReport(ctx context.Context, report, filter string, sel []string) ([]map[string]string, error) {
	var job struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		URL    string `json:"url"`
	}
	body := map[string]any{"reportName": report, "filter": filter, "select": sel, "format": "csv"}
	base := c.cfg.GraphBetaURL + "/deviceManagement/reports/exportJobs"
	if err := c.send(ctx, http.MethodPost, base, body, &job, false); err != nil {
		if connectors.StatusOf(err) == http.StatusForbidden || strings.Contains(err.Error(), "ReadWrite.All") {
			return nil, fmt.Errorf("%w: Intune refused the report: grant the Ordinode app DeviceManagementConfiguration.Read.All (admin consent) in Entra ID", core.ErrConflict)
		}
		return nil, err
	}
	deadline := time.Now().Add(exportTimeout)
	for job.Status != "completed" {
		if job.Status == "failed" {
			return nil, &connectors.Error{Source: "Intune", Msg: "the " + report + " report failed in Intune"}
		}
		if time.Now().After(deadline) {
			return nil, &connectors.Error{Source: "Intune", Msg: "the " + report + " report took too long"}
		}
		if err := c.http.Sleep(ctx, exportPoll); err != nil {
			return nil, err
		}
		if err := c.getBeta(ctx, "/deviceManagement/reports/exportJobs('"+url.PathEscape(job.ID)+"')", &job); err != nil {
			return nil, err
		}
	}
	return c.downloadCSVZip(ctx, job.URL)
}

// downloadCSVZip fetches a report (pre-signed storage URL: no Graph token)
// and parses the first CSV in it.
func (c *Connector) downloadCSVZip(ctx context.Context, u string) ([]map[string]string, error) {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" || pu.Host == "" {
		return nil, &connectors.Error{Source: "Intune", Msg: "invalid report download link"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "*/*")
	_, body, err := c.http.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(body) > maxExportZip {
		return nil, &connectors.Error{Source: "Intune", Msg: "report too large"}
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return parseCSV(bytes.NewReader(body)) // some exports are plain CSV
	}
	for _, f := range zr.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return parseCSV(io.LimitReader(rc, maxExportZip*4))
		}
	}
	return nil, &connectors.Error{Source: "Intune", Msg: "report has no CSV"}
}

func parseCSV(r io.Reader) ([]map[string]string, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	header, err := cr.Read()
	if err == io.EOF {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for i := range header {
		header[i] = strings.TrimPrefix(strings.TrimSpace(header[i]), "\ufeff")
	}
	var out []map[string]string
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		m := make(map[string]string, len(header))
		for i, h := range header {
			if i < len(rec) {
				m[h] = rec[i]
			}
		}
		out = append(out, m)
	}
}

// ---------------------------------------------------------------------------
// Creating a baseline from a template

// CreateBaseline implements core.IntuneBaselines. The policy is created
// unassigned; an existing baseline policy with the same name is returned
// instead of creating a second one.
func (c *Connector) CreateBaseline(ctx context.Context, templateID, name, description string) (string, int, int, bool, error) {
	if !regexpTemplateID.MatchString(templateID) {
		return "", 0, 0, false, fmt.Errorf("%w: invalid template id", core.ErrInvalid)
	}
	existing, err := c.listBaselinePolicies(ctx)
	if err != nil {
		return "", 0, 0, false, err
	}
	for _, p := range existing {
		if p.Name == name {
			return p.ID, p.SettingCount, 0, false, nil
		}
	}
	var tmpl struct {
		ID, Platforms, Technologies string
	}
	if err := c.getBeta(ctx, "/deviceManagement/configurationPolicyTemplates('"+url.PathEscape(templateID)+"')", &tmpl); err != nil {
		return "", 0, 0, false, err
	}
	items, err := c.pages(ctx, c.cfg.GraphBetaURL+"/deviceManagement/configurationPolicyTemplates('"+url.PathEscape(templateID)+"')/settingTemplates?$expand=settingDefinitions&$top=1000", nil, 20000, nil)
	if err != nil {
		return "", 0, 0, false, explainGraph(err)
	}
	settings := []any{}
	skipped := 0
	for _, raw := range items {
		var st struct {
			SettingInstanceTemplate map[string]any `json:"settingInstanceTemplate"`
		}
		if json.Unmarshal(raw, &st) != nil || st.SettingInstanceTemplate == nil {
			skipped++
			continue
		}
		inst := instanceFromTemplate(st.SettingInstanceTemplate)
		if inst == nil {
			skipped++
			continue
		}
		settings = append(settings, map[string]any{"@odata.type": "#microsoft.graph.deviceManagementConfigurationSetting", "settingInstance": inst})
	}
	if len(settings) == 0 {
		return "", 0, skipped, false, fmt.Errorf("%w: the template has no settings with recommended values", core.ErrConflict)
	}
	body := map[string]any{
		"name":              name,
		"description":       description,
		"platforms":         firstNonEmpty(tmpl.Platforms, "windows10"),
		"technologies":      firstNonEmpty(tmpl.Technologies, "mdm"),
		"roleScopeTagIds":   []string{"0"},
		"templateReference": map[string]any{"templateId": templateID},
		"settings":          settings,
	}
	var res struct {
		ID string `json:"id"`
	}
	if err := c.send(ctx, http.MethodPost, c.cfg.GraphBetaURL+"/deviceManagement/configurationPolicies", body, &res, true); err != nil {
		return "", 0, skipped, false, err
	}
	return res.ID, len(settings), skipped, true, nil
}

// regexpTemplateID matches template IDs ("<guid>_<version>").
var regexpTemplateID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(_[0-9]+)?$`)

// odataType returns the short type name ("choiceSettingInstanceTemplate").
func odataType(m map[string]any) string {
	t, _ := m["@odata.type"].(string)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "#"), "microsoft.graph.deviceManagementConfiguration")
	return t
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func obj(m map[string]any, k string) map[string]any {
	o, _ := m[k].(map[string]any)
	return o
}

func valueRef(tmpl map[string]any) map[string]any {
	id := str(tmpl, "settingValueTemplateId")
	if id == "" {
		return nil
	}
	return map[string]any{"settingValueTemplateId": id, "useTemplateDefault": true}
}

// instanceFromTemplate builds a setting instance with the template's
// default (recommended) value; nil when the template has no default for it.
func instanceFromTemplate(t map[string]any) map[string]any {
	def := str(t, "settingDefinitionId")
	tid := str(t, "settingInstanceTemplateId")
	if def == "" {
		return nil
	}
	ref := map[string]any{"settingInstanceTemplateId": tid}
	switch odataType(t) {
	case "ChoiceSettingInstanceTemplate":
		vt := obj(t, "choiceSettingValueTemplate")
		dv := obj(vt, "defaultValue")
		opt := str(dv, "settingDefinitionOptionId")
		if opt == "" {
			return nil
		}
		children := []any{}
		if kids, ok := dv["children"].([]any); ok {
			for _, k := range kids {
				if km, ok := k.(map[string]any); ok {
					if ci := instanceFromTemplate(km); ci != nil {
						children = append(children, ci)
					}
				}
			}
		}
		val := map[string]any{"@odata.type": "#microsoft.graph.deviceManagementConfigurationChoiceSettingValue", "value": opt, "children": children}
		if r := valueRef(vt); r != nil {
			val["settingValueTemplateReference"] = r
		}
		return map[string]any{"@odata.type": "#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance",
			"settingDefinitionId": def, "settingInstanceTemplateReference": ref, "choiceSettingValue": val}
	case "SimpleSettingInstanceTemplate":
		vt := obj(t, "simpleSettingValueTemplate")
		dv := obj(vt, "defaultValue")
		if dv == nil {
			return nil
		}
		cv, ok := dv["constantValue"]
		if !ok || cv == nil {
			return nil
		}
		val := map[string]any{"value": cv}
		switch odataType(vt) {
		case "IntegerSettingValueTemplate":
			val["@odata.type"] = "#microsoft.graph.deviceManagementConfigurationIntegerSettingValue"
		case "StringSettingValueTemplate":
			val["@odata.type"] = "#microsoft.graph.deviceManagementConfigurationStringSettingValue"
		default:
			return nil
		}
		if r := valueRef(vt); r != nil {
			val["settingValueTemplateReference"] = r
		}
		return map[string]any{"@odata.type": "#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance",
			"settingDefinitionId": def, "settingInstanceTemplateReference": ref, "simpleSettingValue": val}
	}
	// Collections and groups have no single recommended value: left for
	// the admin to configure in Intune.
	return nil
}
