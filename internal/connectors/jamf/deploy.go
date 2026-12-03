package jamf

// Deployments through Jamf Pro App Installers (Jamf App Catalog).
//
// For one plan ring Ordinode keeps three objects in Jamf, all named after
// the ring ("Ordinode · <plan> · <ring>"):
//
//  1. a static computer group with the ring's Macs (Jamf computer IDs);
//  2. a smart group "member of" that static group (App Installers can only
//     target smart groups);
//  3. an App Installers deployment of the title, enabled, installing
//     automatically and keeping the app updated, scoped to the smart group.
//
// Redeploying a ring updates the same objects; stopping disables the
// deployment (the app stays installed, Jamf stops pushing it). Every write
// is idempotent by name, so a retried request never creates duplicates.
//
// API role privileges: Read Computers (inventory, already required), plus
// Create/Read/Update Static Computer Groups, Create/Read/Update Smart
// Computer Groups and Create/Read/Update App Installers.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var _ core.AppDeployer = (*Connector)(nil)

const maxDeployComputers = 5000

// rsqlQuote quotes a value for an RSQL filter.
func rsqlQuote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

func (c *Connector) api(ctx context.Context, method, path string, body any, out any) error {
	tok, err := c.accessToken(ctx)
	if err != nil {
		return c.scrub(err)
	}
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	var req *http.Request
	if rdr != nil {
		req, err = http.NewRequestWithContext(ctx, method, c.cfg.URL+path, rdr)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, c.cfg.URL+path, nil)
	}
	if err != nil {
		return fmt.Errorf("jamf: invalid request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if rdr != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	_, resp, err := c.http.Do(ctx, req)
	if err != nil {
		if connectors.StatusOf(err) == http.StatusUnauthorized {
			c.token.Reset()
		}
		return c.explain(c.scrub(err), path)
	}
	if out != nil && len(resp) > 0 {
		if err := json.Unmarshal(resp, out); err != nil {
			return fmt.Errorf("jamf: unexpected response from %s", path)
		}
	}
	return nil
}

// explain turns a 403 into the privilege the API role is missing.
func (c *Connector) explain(err error, path string) error {
	if connectors.StatusOf(err) != http.StatusForbidden {
		return err
	}
	need := "the privileges listed in Settings › Integrations & sources › Jamf"
	switch {
	case strings.Contains(path, "/app-installers/"):
		need = "Create, Read and Update App Installers"
	case strings.Contains(path, "/static-groups"):
		need = "Create, Read and Update Static Computer Groups"
	case strings.Contains(path, "/smart-groups"):
		need = "Create, Read and Update Smart Computer Groups"
	}
	return fmt.Errorf("%w: Jamf refused the request: add %s to the Ordinode API role in Jamf Pro (Settings › API roles and clients)", core.ErrConflict, need)
}

// SearchAppTitles implements core.AppDeployer (Jamf App Catalog titles
// whose name contains q).
func (c *Connector) SearchAppTitles(ctx context.Context, q string) ([]core.AppTitle, error) {
	q = strings.TrimSpace(q)
	if q == "" || len(q) > 100 {
		return nil, fmt.Errorf("%w: type part of the app name", core.ErrInvalid)
	}
	filter := "titleName==" + rsqlQuote("*"+q+"*")
	var res struct {
		Results []struct {
			ID        string `json:"id"`
			TitleName string `json:"titleName"`
			Version   string `json:"version"`
			BundleID  string `json:"bundleId"`
			Publisher string `json:"publisher"`
		} `json:"results"`
	}
	if err := c.api(ctx, http.MethodGet, "/api/v1/app-installers/titles?page=0&page-size=50&sort=titleName%3Aasc&filter="+url.QueryEscape(filter), nil, &res); err != nil {
		return nil, err
	}
	out := make([]core.AppTitle, 0, len(res.Results))
	for _, t := range res.Results {
		out = append(out, core.AppTitle{ID: t.ID, Name: t.TitleName, Version: t.Version, BundleID: t.BundleID, Publisher: t.Publisher})
	}
	return out, nil
}

func (c *Connector) appTitle(ctx context.Context, id string) (*core.AppTitle, error) {
	var t struct {
		ID        string `json:"id"`
		TitleName string `json:"titleName"`
		Version   string `json:"version"`
		BundleID  string `json:"bundleId"`
		Publisher string `json:"publisher"`
	}
	if err := c.api(ctx, http.MethodGet, "/api/v1/app-installers/titles/"+url.PathEscape(id), nil, &t); err != nil {
		if connectors.StatusOf(err) == http.StatusNotFound {
			return nil, fmt.Errorf("%w: that app is not in the Jamf App Catalog", core.ErrInvalid)
		}
		return nil, err
	}
	return &core.AppTitle{ID: t.ID, Name: t.TitleName, Version: t.Version, BundleID: t.BundleID, Publisher: t.Publisher}, nil
}

// findByName returns the id of the first result named name, or "".
func (c *Connector) findByName(ctx context.Context, path, name string) (string, error) {
	var res struct {
		Results []struct {
			ID   any    `json:"id"`
			Name string `json:"name"`
		} `json:"results"`
	}
	u := path + "?page=0&page-size=10&filter=" + url.QueryEscape("name=="+rsqlQuote(name))
	if err := c.api(ctx, http.MethodGet, u, nil, &res); err != nil {
		return "", err
	}
	for _, r := range res.Results {
		if r.Name == name {
			return connectors.Str(r.ID), nil
		}
	}
	return "", nil
}

type hrefResponse struct {
	ID any `json:"id"`
}

// ensureStaticGroup creates or replaces the membership of a static group.
func (c *Connector) ensureStaticGroup(ctx context.Context, id, name string, computers []string) (string, error) {
	body := map[string]any{"name": name, "description": "Managed by Ordinode (update plan ring). Changes here are overwritten.", "siteId": "-1", "assignments": computers}
	const base = "/api/v3/computer-groups/static-groups"
	if id == "" {
		found, err := c.findByName(ctx, base, name)
		if err != nil {
			return "", err
		}
		id = found
	}
	if id != "" {
		if err := c.api(ctx, http.MethodPut, base+"/"+url.PathEscape(id), body, nil); err == nil {
			return id, nil
		} else if connectors.StatusOf(err) != http.StatusNotFound {
			return "", err
		}
	}
	var res hrefResponse
	if err := c.api(ctx, http.MethodPost, base, body, &res); err != nil {
		if connectors.StatusOf(err) == http.StatusUnprocessableEntity { // created by a retried request
			if found, ferr := c.findByName(ctx, base, name); ferr == nil && found != "" {
				return found, c.api(ctx, http.MethodPut, base+"/"+url.PathEscape(found), body, nil)
			}
		}
		return "", err
	}
	return connectors.Str(res.ID), nil
}

// ensureSmartGroup creates (once) a smart group of the members of a static group.
func (c *Connector) ensureSmartGroup(ctx context.Context, id, name, staticName string) (string, error) {
	const base = "/api/v3/computer-groups/smart-groups"
	body := map[string]any{"name": name, "description": "Managed by Ordinode: members of the static group " + staticName, "siteId": "-1",
		"criteria": []map[string]any{{"name": "Computer Group", "priority": 0, "andOr": "and", "searchType": "member of", "value": staticName}}}
	if id == "" {
		found, err := c.findByName(ctx, base, name)
		if err != nil {
			return "", err
		}
		id = found
	}
	if id != "" {
		if err := c.api(ctx, http.MethodPut, base+"/"+url.PathEscape(id), body, nil); err == nil {
			return id, nil
		} else if connectors.StatusOf(err) != http.StatusNotFound {
			return "", err
		}
	}
	var res hrefResponse
	if err := c.api(ctx, http.MethodPost, base, body, &res); err != nil {
		if connectors.StatusOf(err) == http.StatusUnprocessableEntity {
			if found, ferr := c.findByName(ctx, base, name); ferr == nil && found != "" {
				return found, nil
			}
		}
		return "", err
	}
	return connectors.Str(res.ID), nil
}

// DeployApp implements core.AppDeployer.
func (c *Connector) DeployApp(ctx context.Context, req core.AppDeployRequest) (*core.RingDeployment, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 200 {
		return nil, fmt.Errorf("%w: deployment name is required", core.ErrInvalid)
	}
	if len(req.ComputerIDs) == 0 {
		return nil, fmt.Errorf("%w: no Macs to deploy to", core.ErrInvalid)
	}
	if len(req.ComputerIDs) > maxDeployComputers {
		return nil, fmt.Errorf("%w: at most %d Macs per ring", core.ErrInvalid, maxDeployComputers)
	}
	title, err := c.appTitle(ctx, req.AppTitleID)
	if err != nil {
		return nil, err
	}
	prev := req.Existing
	if prev == nil {
		prev = &core.RingDeployment{}
	}
	staticName := name + " (members)"
	staticID, err := c.ensureStaticGroup(ctx, prev.StaticGroupID, staticName, req.ComputerIDs)
	if err != nil {
		return nil, err
	}
	smartID, err := c.ensureSmartGroup(ctx, prev.SmartGroupID, name, staticName)
	if err != nil {
		return nil, err
	}
	dep := map[string]any{
		"name": name, "enabled": true, "appTitleId": title.ID,
		"deploymentType": "INSTALL_AUTOMATICALLY", "updateBehavior": "AUTOMATIC",
		"siteId": "-1", "categoryId": "-1", "smartGroupId": smartID,
		"installPredefinedConfigProfiles": false, "triggerAdminNotifications": false,
	}
	const base = "/api/v1/app-installers/deployments"
	depID := prev.DeploymentID
	if depID == "" {
		if depID, err = c.findByName(ctx, base, name); err != nil {
			return nil, err
		}
	}
	if depID != "" {
		if err := c.api(ctx, http.MethodPut, base+"/"+url.PathEscape(depID), dep, nil); err != nil {
			if connectors.StatusOf(err) != http.StatusNotFound {
				return nil, err
			}
			depID = ""
		}
	}
	if depID == "" {
		var res hrefResponse
		if err := c.api(ctx, http.MethodPost, base, dep, &res); err != nil {
			return nil, err
		}
		depID = connectors.Str(res.ID)
	}
	return &core.RingDeployment{
		Tool: "jamf", AppTitleID: title.ID, AppTitle: title.Name, AppVersion: title.Version,
		StaticGroupID: staticID, SmartGroupID: smartID, DeploymentID: depID, GroupName: name,
		Computers: len(req.ComputerIDs), State: core.DeploymentDeployed, At: c.now().UTC(),
	}, nil
}

// StopAppDeployment implements core.AppDeployer: the deployment is disabled
// (apps stay installed; Jamf stops installing and updating them).
func (c *Connector) StopAppDeployment(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: nothing deployed", core.ErrInvalid)
	}
	path := "/api/v1/app-installers/deployments/" + url.PathEscape(id)
	var cur map[string]any
	if err := c.api(ctx, http.MethodGet, path, nil, &cur); err != nil {
		if connectors.StatusOf(err) == http.StatusNotFound {
			return nil // already gone
		}
		return err
	}
	cur["enabled"] = false
	return c.api(ctx, http.MethodPut, path, cur, nil)
}

// AppDeploymentStatus implements core.AppDeployer.
func (c *Connector) AppDeploymentStatus(ctx context.Context, id string) (map[string]any, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: nothing deployed", core.ErrInvalid)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out map[string]any
	if err := c.api(ctx, http.MethodGet, "/api/v1/app-installers/deployments/"+url.PathEscape(id)+"/installation-summary", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}
