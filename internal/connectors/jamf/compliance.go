package jamf

// Compliance setup in Jamf Pro: the check script, the "Ordinode
// Compliance" extension attribute, the configuration profiles of a
// baseline and a daily policy. Every object is found by name and updated
// in place, so running setup again never creates duplicates.
//
// API role privileges: Create/Read/Update Scripts, Create/Read/Update
// Computer Extension Attributes, Create/Read/Update macOS Configuration
// Profiles, Create/Read/Update Policies, Read Smart/Static Computer Groups.

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var _ core.ComplianceDeployer = (*Connector)(nil)

// classic calls the Classic API (XML). It returns the body, or nil with no
// error for 404 on GET (not found).
func (c *Connector) classic(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	tok, err := c.accessToken(ctx)
	if err != nil {
		return nil, c.scrub(err)
	}
	var req *http.Request
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, c.cfg.URL+"/JSSResource"+path, bytes.NewReader(body))
	} else {
		req, err = http.NewRequestWithContext(ctx, method, c.cfg.URL+"/JSSResource"+path, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("jamf: invalid request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/xml")
	if body != nil {
		req.Header.Set("Content-Type", "application/xml")
	}
	_, resp, err := c.http.Do(ctx, req)
	if err != nil {
		if method == http.MethodGet && connectors.StatusOf(err) == http.StatusNotFound {
			return nil, nil
		}
		if connectors.StatusOf(err) == http.StatusUnauthorized {
			c.token.Reset()
		}
		return nil, c.explainCompliance(c.scrub(err), path)
	}
	return resp, nil
}

func (c *Connector) explainCompliance(err error, path string) error {
	if connectors.StatusOf(err) != http.StatusForbidden {
		return err
	}
	need := ""
	switch {
	case strings.Contains(path, "osxconfigurationprofiles"):
		need = "Create, Read and Update macOS Configuration Profiles"
	case strings.Contains(path, "policies"):
		need = "Create, Read and Update Policies"
	case strings.Contains(path, "/scripts"):
		need = "Create, Read and Update Scripts"
	case strings.Contains(path, "extension-attributes"):
		need = "Create, Read and Update Computer Extension Attributes"
	case strings.Contains(path, "computer-groups"):
		need = "Read Smart Computer Groups and Read Static Computer Groups"
	default:
		return c.explain(err, path)
	}
	return fmt.Errorf("%w: Jamf refused the request: add %s to the Ordinode API role in Jamf Pro (Settings › API roles and clients)", core.ErrConflict, need)
}

// ComputerGroups implements core.ComplianceDeployer.
func (c *Connector) ComputerGroups(ctx context.Context) ([]core.JamfGroup, error) {
	var list []struct {
		ID         any    `json:"id"`
		Name       string `json:"name"`
		SmartGroup bool   `json:"smartGroup"`
	}
	if err := c.api(ctx, http.MethodGet, "/api/v1/computer-groups", nil, &list); err != nil {
		return nil, c.explainCompliance(err, "/api/v1/computer-groups")
	}
	out := make([]core.JamfGroup, 0, len(list))
	for _, g := range list {
		out = append(out, core.JamfGroup{ID: connectors.Str(g.ID), Name: g.Name, Smart: g.SmartGroup})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// upsertJSON finds an object by name in a Jamf Pro API collection and
// updates it, or creates it.
func (c *Connector) upsertJSON(ctx context.Context, path, name string, body any) (string, bool, error) {
	id, err := c.findByName(ctx, path, name)
	if err != nil {
		return "", false, c.explainCompliance(err, path)
	}
	if id != "" {
		if err := c.api(ctx, http.MethodPut, path+"/"+url.PathEscape(id), body, nil); err != nil {
			return "", false, c.explainCompliance(err, path)
		}
		return id, false, nil
	}
	var res hrefResponse
	if err := c.api(ctx, http.MethodPost, path, body, &res); err != nil {
		return "", false, c.explainCompliance(err, path)
	}
	return connectors.Str(res.ID), true, nil
}

// UpsertScript implements core.ComplianceDeployer.
func (c *Connector) UpsertScript(ctx context.Context, name, contents, notes string) (string, bool, error) {
	return c.upsertJSON(ctx, "/api/v1/scripts", name, map[string]any{
		"name": name, "priority": "AFTER", "scriptContents": contents, "notes": notes,
		"info": "Created by Ordinode. Read-only compliance check; changes nothing.",
	})
}

// UpsertExtensionAttribute implements core.ComplianceDeployer.
func (c *Connector) UpsertExtensionAttribute(ctx context.Context, name, description, script string) (string, bool, error) {
	return c.upsertJSON(ctx, "/api/v1/computer-extension-attributes", name, map[string]any{
		"name": name, "description": description, "dataType": "STRING", "enabled": true,
		"inventoryDisplayType": "EXTENSION_ATTRIBUTES", "inputType": "SCRIPT", "scriptContents": script,
	})
}

type classicID struct {
	ID string `xml:"id"`
}

func (c *Connector) classicFind(ctx context.Context, kind, name string) (string, error) {
	b, err := c.classic(ctx, http.MethodGet, "/"+kind+"/name/"+url.PathEscape(name), nil)
	if err != nil || b == nil {
		return "", err
	}
	var v struct {
		General classicID `xml:"general"`
	}
	if err := xml.Unmarshal(b, &v); err != nil {
		return "", fmt.Errorf("jamf: unexpected response from %s", kind)
	}
	return v.General.ID, nil
}

func (c *Connector) classicUpsert(ctx context.Context, kind, name string, doc []byte) (string, bool, error) {
	id, err := c.classicFind(ctx, kind, name)
	if err != nil {
		return "", false, err
	}
	if id != "" {
		if _, err := c.classic(ctx, http.MethodPut, "/"+kind+"/id/"+url.PathEscape(id), doc); err != nil {
			return "", false, err
		}
		return id, false, nil
	}
	b, err := c.classic(ctx, http.MethodPost, "/"+kind+"/id/0", doc)
	if err != nil {
		return "", false, err
	}
	var v classicID
	_ = xml.Unmarshal(b, &v)
	return v.ID, true, nil
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func scopeXML(groupID string) string {
	if groupID == "" {
		return "<scope><all_computers>false</all_computers></scope>"
	}
	return "<scope><all_computers>false</all_computers><computer_groups><computer_group><id>" + xmlText(groupID) +
		"</id></computer_group></computer_groups></scope>"
}

// UpsertProfile implements core.ComplianceDeployer. groupID "" uploads the
// profile unscoped.
func (c *Connector) UpsertProfile(ctx context.Context, name, description string, mobileconfig []byte, groupID string) (string, bool, error) {
	doc := "<os_x_configuration_profile><general><name>" + xmlText(name) + "</name><description>" + xmlText(description) +
		"</description><distribution_method>Install Automatically</distribution_method><user_removable>false</user_removable>" +
		"<level>System</level><payloads>" + xmlText(string(mobileconfig)) + "</payloads></general>" + scopeXML(groupID) +
		"</os_x_configuration_profile>"
	return c.classicUpsert(ctx, "osxconfigurationprofiles", name, []byte(doc))
}

// UpsertPolicy implements core.ComplianceDeployer: runs the script at
// recurring check-in once a day, then updates inventory (so the extension
// attribute reports the new result), scoped to the group.
func (c *Connector) UpsertPolicy(ctx context.Context, name, scriptID, groupID string) (string, bool, error) {
	doc := "<policy><general><name>" + xmlText(name) + "</name><enabled>true</enabled><trigger_checkin>true</trigger_checkin>" +
		"<frequency>Once every day</frequency></general>" + scopeXML(groupID) +
		"<scripts><size>1</size><script><id>" + xmlText(scriptID) + "</id><priority>After</priority></script></scripts>" +
		"<maintenance><recon>true</recon></maintenance></policy>"
	return c.classicUpsert(ctx, "policies", name, []byte(doc))
}

// ConsoleURL implements core.ComplianceDeployer (links in results).
func (c *Connector) ConsoleURL() string { return strings.TrimRight(c.cfg.URL, "/") }
