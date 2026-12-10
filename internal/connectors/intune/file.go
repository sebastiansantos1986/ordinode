package intune

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// FileConnector is the Intune source in file mode (MDM_INTUNE_FILE or
// MDM_DEMO_DATA_DIR/intune.json, docs/DEMO-DATA.md). The file holds the
// Graph payloads the live connector reads:
//
//	{
//	  "managedDevices":  [ {Graph managedDevice}, ... ],        // or "value"
//	  "detectedApps":    { "<managedDevice id>": [ {"displayName", "version", "publisher"} ] },
//	  "deviceRunStates": [ {Remediation run state of Detect-InstalledKBs.ps1} ],   // optional
//	  "groups":          [ {"displayName": "...", "members": ["upn", ...]} ]       // optional
//	}
//
// Devices go through the live connector's normalizeDevice, apps are only
// "collected" for devices listed in detectedApps (as with Graph), and KB
// reports are parsed with ParseKBOutput. The file is re-read on every
// Collect. FileConnector never makes a network request and has none of the
// Intune write methods (CreateBaseline, DeployRemediation,
// AddPCsToPatchGroup, ...): the server wires Intune writes only for
// *Connector.
type FileConnector struct {
	path string
	now  func() time.Time

	devices, kbReports, groupsCap, appsCap *connectors.Capability

	mu     sync.Mutex
	groups []fileGroup // from the last successful Collect
}

type fileGroup struct {
	DisplayName string   `json:"displayName"`
	Members     []string `json:"members"`
}

var (
	_ core.SourceConnector = (*FileConnector)(nil)
	_ core.GroupResolver   = (*FileConnector)(nil)
)

// NewFile returns a file connector for path (absolute; the file need not
// exist yet).
func NewFile(path string) (*FileConnector, error) {
	p, err := connectors.CheckSourceFilePath(path)
	if err != nil {
		return nil, fmt.Errorf("intune: %w", err)
	}
	c := &FileConnector{
		path:      p,
		now:       time.Now,
		devices:   connectors.NewCapability("devices", "Managed devices", "local file"),
		kbReports: connectors.NewCapability("kb_reports", "Installed KB reports (Remediation)", "local file"),
		groupsCap: connectors.NewCapability("groups", "Group membership (for queries on Group)", "local file"),
		appsCap:   connectors.NewCapability("apps", "Installed apps (discovered)", "local file"),
	}
	return c, nil
}

// Path is the file the connector reads.
func (c *FileConnector) Path() string { return c.path }

// String names the file (there are no credentials).
func (c *FileConnector) String() string { return "intune.FileConnector{" + c.path + "}" }

// Kind implements core.SourceConnector.
func (c *FileConnector) Kind() core.SourceKind { return core.SourceIntune }

// Label implements core.SourceConnector.
func (c *FileConnector) Label() string { return "Microsoft Intune" + connectors.FileLabelSuffix }

// Capabilities implements core.SourceConnector.
func (c *FileConnector) Capabilities() []core.SourceCapability {
	return []core.SourceCapability{c.devices.Snapshot(), c.kbReports.Snapshot(), c.groupsCap.Snapshot(), c.appsCap.Snapshot()}
}

// ExportState implements core.SourceConnector (no state).
func (c *FileConnector) ExportState() ([]byte, error) { return nil, nil }

// ImportState implements core.SourceConnector. State saved by a live
// connector (app cache, group membership) is ignored.
func (c *FileConnector) ImportState([]byte) error { return nil }

// Collect implements core.SourceConnector.
func (c *FileConnector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	prog := connectors.NewProgress(progress)
	c.devices.Begin()
	recs, err := c.collect(ctx, prog)
	if err != nil {
		err = fmt.Errorf("Intune file: %w", err)
		c.devices.Finish(core.SourceStateError, err.Error(), c.now())
		return nil, err
	}
	return recs, nil
}

func (c *FileConnector) collect(ctx context.Context, prog *connectors.Progress) ([]core.SourceRecord, error) {
	top, mod, err := connectors.DecodeSourceFile(c.path)
	if err != nil {
		return nil, err
	}
	mode := connectors.FileSyncMode(c.path, mod)
	raws, ok, err := connectors.RawList(top, "managedDevices", "value", "")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%s has no \"managedDevices\" array", c.path)
	}

	// Installed apps per device (Graph detectedApps).
	type app struct {
		DisplayName string `json:"displayName"`
		Version     string `json:"version"`
		Publisher   string `json:"publisher"`
	}
	var appsByID map[string][]app
	appsInFile := false
	if raw, ok := top["detectedApps"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &appsByID); err != nil {
			return nil, fmt.Errorf("\"detectedApps\" must map device IDs to app lists: %v", err)
		}
		appsInFile = true
	}

	// KB reports (Remediation run states).
	var reports map[string]kbReport
	if states, ok, err := connectors.RawList(top, "deviceRunStates"); err != nil {
		return nil, err
	} else if ok {
		c.kbReports.Begin()
		reports = map[string]kbReport{}
		for _, raw := range states {
			v, err := connectors.DecodeJSON(raw)
			if err != nil {
				continue
			}
			c.kbReports.Observe(v)
			kbs := ParseKBOutput(connectors.StrAt(v, "preRemediationDetectionScriptOutput"))
			id := connectors.StrAt(v, "managedDevice", "id")
			if kbs != nil && id != "" {
				reports[id] = kbReport{kbs: kbs, at: connectors.Time(connectors.Get(v, "lastStateUpdateDateTime"))}
			}
		}
		c.kbReports.SetCount(len(reports))
		c.kbReports.SetSyncMode(mode)
		c.kbReports.Finish(core.SourceStateOK, "", c.now())
	} else {
		c.kbReports.Finish(core.SourceStateDisabled, "", c.now())
	}

	// Groups (for queries on Group).
	var groups []fileGroup
	if raw, ok := top["groups"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &groups); err != nil {
			return nil, fmt.Errorf("\"groups\" must be a list of {displayName, members}: %v", err)
		}
	}

	if appsInFile {
		c.appsCap.Begin()
	}
	records := make([]core.SourceRecord, 0, len(raws))
	appDevices := 0
	for i, raw := range raws {
		if i%500 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		v, err := connectors.DecodeJSON(raw)
		if err != nil {
			continue
		}
		p := NormalizePlatform(connectors.StrAt(v, "operatingSystem"))
		if p != "windows" && p != "macos" {
			continue
		}
		c.devices.Observe(v)
		id := connectors.StrAt(v, "id")
		list, has := appsByID[id]
		var apps []core.SourceApp
		if has {
			appDevices++
			apps = make([]core.SourceApp, 0, len(list))
			for _, a := range list {
				if a.DisplayName == "" {
					continue
				}
				if len(apps) < 3 {
					c.appsCap.Observe(a)
				}
				apps = append(apps, core.SourceApp{Name: a.DisplayName, Version: a.Version, Publisher: a.Publisher})
			}
		}
		rec := normalizeDevice(v, apps, has)
		rec.Raw = connectors.RedactJSON(raw)
		if r, ok := reports[id]; ok {
			rec.KBsCollected = true
			rec.ReportedKBs = r.kbs
			rec.ReportedKBsAt = r.at
		}
		records = append(records, rec)
	}
	if appsInFile {
		c.appsCap.SetCount(appDevices)
		c.appsCap.SetSyncMode(mode)
		c.appsCap.Finish(core.SourceStateOK, "", c.now())
	} else {
		c.appsCap.Finish(core.SourceStateDisabled, "", c.now())
	}
	c.devices.SetSyncMode(mode)
	c.devices.Finish(core.SourceStateOK, "", c.now())

	c.mu.Lock()
	c.groups = groups
	c.mu.Unlock()
	if len(groups) == 0 {
		c.groupsCap.Finish(core.SourceStateDisabled, "", c.now())
	} else {
		c.groupsCap.SetCount(len(groups))
		c.groupsCap.SetSyncMode(mode)
		c.groupsCap.Finish(core.SourceStateOK, "", c.now())
	}
	prog.Set("devices", "Devices "+connectors.FormatCount(len(records))+" from file")
	return records, nil
}

// ResolveGroups implements core.GroupResolver from the file's "groups"
// (as of the last Collect): "=" matches a group name exactly, starts_with
// and contains as their names say, all case-insensitive.
func (c *FileConnector) ResolveGroups(ctx context.Context, wanted []core.GroupCondition) (core.UserGroups, error) {
	wanted = normalizeConditions(wanted)
	c.mu.Lock()
	groups := c.groups
	c.mu.Unlock()
	out := core.UserGroups{}
	if len(wanted) == 0 {
		return out, nil
	}
	var matched []fileGroup
	for _, g := range groups {
		name := strings.ToLower(g.DisplayName)
		for _, w := range wanted {
			v := strings.ToLower(w.Value)
			if (w.Op == "=" && name == v) || (w.Op == "starts_with" && strings.HasPrefix(name, v)) || (w.Op == "contains" && strings.Contains(name, v)) {
				matched = append(matched, g)
				break
			}
		}
		if len(matched) == maxGroups {
			break
		}
	}
	for _, g := range matched {
		for _, m := range g.Members {
			if m = strings.ToLower(strings.TrimSpace(m)); m != "" && !contains(out[m], g.DisplayName) {
				out[m] = append(out[m], g.DisplayName)
			}
		}
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out, nil
}
