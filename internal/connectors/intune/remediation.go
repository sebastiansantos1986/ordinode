package intune

// App updates through Intune Remediations (device health scripts) and
// winget. For one update plan ring Ordinode keeps one Remediation, named
// after the ring:
//
//   - detection: reads the app's version from the uninstall registry keys
//     (64- and 32-bit) and reports an issue when it is below the target;
//   - remediation: runs winget upgrade --id <package> --exact --silent as
//     SYSTEM, only on PCs where detection found an issue.
//
// It is assigned to one Entra group and runs every hour. Redeploying
// updates the same Remediation; stopping removes its assignment (nothing is
// uninstalled). Entra app permissions: DeviceManagementConfiguration.
// ReadWrite.All (Remediations) and Group.Read.All (choosing the group).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var _ core.WindowsAppDeployer = (*Connector)(nil)

var (
	wingetIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_\-]{1,120}$`)
	versionRE  = regexp.MustCompile(`^[0-9][0-9A-Za-z.\-+]{0,40}$`)
)

// psQuote quotes a value for a PowerShell single-quoted string.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// likeLiteral escapes PowerShell -like wildcards in a display name.
func likeLiteral(s string) string {
	r := strings.NewReplacer("`", "``", "*", "`*", "?", "`?", "[", "`[", "]", "`]")
	return r.Replace(s)
}

const psCompare = `function Compare-Ver([string]$a, [string]$b) {
  $x = @($a -split '[^0-9]+' | Where-Object { $_ -ne '' })
  $y = @($b -split '[^0-9]+' | Where-Object { $_ -ne '' })
  $n = [Math]::Max($x.Count, $y.Count)
  for ($i = 0; $i -lt $n; $i++) {
    $p = 0; $q = 0
    if ($i -lt $x.Count) { $p = [decimal]$x[$i] }
    if ($i -lt $y.Count) { $q = [decimal]$y[$i] }
    if ($p -lt $q) { return -1 }
    if ($p -gt $q) { return 1 }
  }
  return 0
}
`

// DetectionScript returns the detection script (exit 1 = issue found).
func DetectionScript(appMatch, target string) string {
	return fmt.Sprintf(`# Ordinode: is %[1]s below %[2]s? (exit 1 = update needed)
$ErrorActionPreference = 'SilentlyContinue'
$match = %[3]s
$target = %[4]s
%[5]s
$keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$apps = @(Get-ItemProperty -Path $keys | Where-Object { $_.DisplayName -like ($match + '*') -and $_.DisplayVersion })
if ($apps.Count -eq 0) { Write-Output "Not installed"; exit 0 }
$old = @($apps | Where-Object { (Compare-Ver $_.DisplayVersion $target) -lt 0 })
if ($old.Count -gt 0) {
  Write-Output ("Update needed: " + (($old | ForEach-Object { $_.DisplayName + ' ' + $_.DisplayVersion }) -join '; ') + " < $target")
  exit 1
}
Write-Output ("Up to date: " + (($apps | ForEach-Object { $_.DisplayVersion }) -join ', '))
exit 0
`, strings.ReplaceAll(appMatch, "\n", " "), target, psQuote(likeLiteral(appMatch)), psQuote(target), psCompare)
}

// RemediationScript returns the remediation script (winget as SYSTEM).
func RemediationScript(wingetID string) string {
	return fmt.Sprintf(`# Ordinode: update %[1]s with winget (runs as SYSTEM)
$id = %[2]s
$winget = Get-ChildItem -Path "$env:ProgramFiles\WindowsApps" -Filter 'Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe' -Directory -ErrorAction SilentlyContinue |
  Sort-Object Name | Select-Object -Last 1 | ForEach-Object { Join-Path $_.FullName 'winget.exe' }
if (-not $winget -or -not (Test-Path $winget)) { Write-Output "winget (App Installer) is not installed"; exit 1 }
$out = & $winget upgrade --id $id --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1
$code = $LASTEXITCODE
Write-Output (($out | Select-Object -Last 5) -join ' ')
# 0x8A15002B: no applicable upgrade (already current)
if ($code -eq 0 -or $code -eq -1978335189) { exit 0 }
exit 1
`, wingetID, psQuote(wingetID))
}

// SearchGroups implements core.WindowsAppDeployer: Entra groups whose name
// starts with q (first 25).
func (c *Connector) SearchGroups(ctx context.Context, q string) ([]core.DirectoryGroup, error) {
	v := url.Values{"$select": {"id,displayName,description"}, "$top": {"25"}}
	if q = strings.TrimSpace(q); q != "" {
		v.Set("$filter", "startswith(displayName,"+odataString(q)+")")
	}
	var res struct {
		Value []struct{ ID, DisplayName, Description string }
	}
	err := c.graph(ctx, c.cfg.GraphURL+"/groups?"+v.Encode(), nil, &res)
	if connectors.StatusOf(err) == http.StatusForbidden {
		return nil, fmt.Errorf("%w: Intune refused the request: grant the Ordinode app Group.Read.All (admin consent) in Entra ID", core.ErrConflict)
	}
	if err != nil {
		return nil, err
	}
	out := make([]core.DirectoryGroup, 0, len(res.Value))
	for _, g := range res.Value {
		out = append(out, core.DirectoryGroup{ID: g.ID, Name: g.DisplayName, Description: g.Description})
	}
	return out, nil
}

// odataString quotes a value for an OData filter.
func odataString(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (c *Connector) findRemediation(ctx context.Context, name string) (string, error) {
	items, err := c.pages(ctx, c.cfg.GraphBetaURL+"/deviceManagement/deviceHealthScripts?$select=id,displayName&$top=200", nil, 5000, nil)
	if err != nil {
		return "", explainGraph(err)
	}
	for _, raw := range items {
		var s struct{ ID, DisplayName string }
		if jsonUnmarshal(raw, &s) == nil && s.DisplayName == name {
			return s.ID, nil
		}
	}
	return "", nil
}

// DeployRemediation implements core.WindowsAppDeployer.
func (c *Connector) DeployRemediation(ctx context.Context, req core.WindowsDeployRequest) (*core.RingDeployment, error) {
	switch {
	case !wingetIDRE.MatchString(req.WingetID):
		return nil, fmt.Errorf("%w: invalid winget package ID %q", core.ErrInvalid, req.WingetID)
	case !versionRE.MatchString(req.TargetVersion):
		return nil, fmt.Errorf("%w: invalid target version %q", core.ErrInvalid, req.TargetVersion)
	case !guidRE.MatchString(req.GroupID):
		return nil, fmt.Errorf("%w: choose the Entra group", core.ErrInvalid)
	case strings.TrimSpace(req.AppMatch) == "" || len(req.AppMatch) > 200:
		return nil, fmt.Errorf("%w: the app name is missing", core.ErrInvalid)
	}
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	body := map[string]any{
		"@odata.type":              "#microsoft.graph.deviceHealthScript",
		"displayName":              req.Name,
		"description":              fmt.Sprintf("Created by Ordinode: updates %s to %s or later with winget (%s) on PCs below it.", req.AppMatch, req.TargetVersion, req.WingetID),
		"publisher":                "Ordinode",
		"runAs32Bit":               false,
		"runAsAccount":             "system",
		"enforceSignatureCheck":    false,
		"detectionScriptContent":   enc(DetectionScript(req.AppMatch, req.TargetVersion)),
		"remediationScriptContent": enc(RemediationScript(req.WingetID)),
		"roleScopeTagIds":          []string{"0"},
	}
	id := ""
	if req.Existing != nil && req.Existing.Tool == "intune" {
		id = req.Existing.DeploymentID
	}
	if id == "" {
		found, err := c.findRemediation(ctx, req.Name)
		if err != nil {
			return nil, err
		}
		id = found
	}
	base := c.cfg.GraphBetaURL + "/deviceManagement/deviceHealthScripts"
	if id != "" {
		if err := c.send(ctx, http.MethodPatch, base+"/"+url.PathEscape(id), body, nil, false); err != nil {
			return nil, err
		}
	} else {
		var res struct {
			ID string `json:"id"`
		}
		if err := c.send(ctx, http.MethodPost, base, body, &res, true); err != nil {
			return nil, err
		}
		id = res.ID
	}
	assign := map[string]any{"deviceHealthScriptAssignments": []any{map[string]any{
		"target":               map[string]any{"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": req.GroupID},
		"runRemediationScript": true,
		"runSchedule":          map[string]any{"@odata.type": "#microsoft.graph.deviceHealthScriptHourlySchedule", "interval": 1},
	}}}
	if err := c.send(ctx, http.MethodPost, base+"/"+url.PathEscape(id)+"/assign", assign, nil, false); err != nil {
		return nil, fmt.Errorf("the Remediation was saved but not assigned: %w", err)
	}
	return &core.RingDeployment{Tool: "intune", AppTitleID: req.WingetID, AppTitle: req.AppMatch, AppVersion: req.TargetVersion,
		DeploymentID: id, StaticGroupID: req.GroupID, GroupName: req.GroupName, State: core.DeploymentDeployed, At: c.now().UTC()}, nil
}

// StopRemediation implements core.WindowsAppDeployer (removes every
// assignment; the Remediation itself stays, unassigned).
func (c *Connector) StopRemediation(ctx context.Context, id string) error {
	if !guidRE.MatchString(id) {
		return fmt.Errorf("%w: invalid Remediation id", core.ErrInvalid)
	}
	return c.send(ctx, http.MethodPost, c.cfg.GraphBetaURL+"/deviceManagement/deviceHealthScripts/"+url.PathEscape(id)+"/assign",
		map[string]any{"deviceHealthScriptAssignments": []any{}}, nil, false)
}

// RemediationStatus implements core.WindowsAppDeployer (Intune's run
// summary: issues detected, remediated, errors…).
func (c *Connector) RemediationStatus(ctx context.Context, id string) (map[string]any, error) {
	if !guidRE.MatchString(id) {
		return nil, fmt.Errorf("%w: invalid Remediation id", core.ErrInvalid)
	}
	var s map[string]any
	if err := c.getBeta(ctx, "/deviceManagement/deviceHealthScripts/"+url.PathEscape(id)+"/runSummary", &s); err != nil {
		return nil, err
	}
	out := map[string]any{}
	keep := map[string]string{
		"noIssueDetectedDeviceCount":        "up to date",
		"issueDetectedDeviceCount":          "need the update",
		"issueRemediatedDeviceCount":        "updated",
		"issueReoccurredDeviceCount":        "update failed",
		"remediationScriptErrorDeviceCount": "update errors",
		"detectionScriptErrorDeviceCount":   "check errors",
		"detectionScriptPendingDeviceCount": "waiting to run",
		"remediationSkippedDeviceCount":     "skipped",
	}
	for k, label := range keep {
		if n, ok := connectors.Number(s[k]); ok {
			out[label] = int64(n)
		}
	}
	if t, ok := s["lastScriptRunDateTime"].(string); ok {
		if ts, err := time.Parse(time.RFC3339, t); err == nil && ts.Year() > 2000 {
			out["last run"] = ts.UTC().Format("2006-01-02 15:04 UTC")
		}
	}
	return out, nil
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
