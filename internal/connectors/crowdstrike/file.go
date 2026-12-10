package crowdstrike

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// FileConfig configures NewFile.
type FileConfig struct {
	Path string // absolute path of the JSON file
	// IncludeServers keeps servers and domain controllers, as
	// Config.IncludeServers (MDM_CROWDSTRIKE_INCLUDE_SERVERS).
	IncludeServers bool
}

// FileConnector is the CrowdStrike source in file mode
// (MDM_CROWDSTRIKE_FILE or MDM_DEMO_DATA_DIR/crowdstrike.json,
// docs/DEMO-DATA.md). The file holds the Falcon API resources the live
// connector reads:
//
//	{
//	  "hosts":           [ {/devices/entities/devices/v2 resource}, ... ],
//	  "applications":    [ {/discover/combined/applications/v1 resource}, ... ],   // optional
//	  "vulnerabilities": [ {/spotlight/combined/vulnerabilities/v1 resource}, ... ] // optional
//	}
//
// Hosts, apps and findings go through the live connector's normalizeHost,
// normalizeApp / appKind / appHostID and normalizeVulnerability, with the
// same filters (Windows and macOS only, servers unless IncludeServers,
// applications only; findings with status open/reopen). Without an
// "applications" (or "vulnerabilities") member that capability is
// disabled, as when the API client lacks the scope. The file is re-read
// on every Collect; the connector makes no network request.
type FileConnector struct {
	cfg FileConfig
	now func() time.Time

	hostsCap, appsCap, vulnsCap *connectors.Capability
}

var _ core.SourceConnector = (*FileConnector)(nil)

// NewFile returns a file connector (the file need not exist yet).
func NewFile(cfg FileConfig) (*FileConnector, error) {
	p, err := connectors.CheckSourceFilePath(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("crowdstrike: %w", err)
	}
	cfg.Path = p
	return &FileConnector{
		cfg:      cfg,
		now:      time.Now,
		hostsCap: connectors.NewCapability("hosts", "Hosts", "local file"),
		appsCap:  connectors.NewCapability("apps", "Installed applications (Falcon Discover)", "local file"),
		vulnsCap: connectors.NewCapability("vulnerabilities", "Vulnerabilities (Falcon Spotlight)", "local file"),
	}, nil
}

// Path is the file the connector reads.
func (c *FileConnector) Path() string { return c.cfg.Path }

// String names the file (there are no credentials).
func (c *FileConnector) String() string { return "crowdstrike.FileConnector{" + c.cfg.Path + "}" }

// Kind implements core.SourceConnector.
func (c *FileConnector) Kind() core.SourceKind { return core.SourceCrowdStrike }

// Label implements core.SourceConnector.
func (c *FileConnector) Label() string { return "CrowdStrike Falcon" + connectors.FileLabelSuffix }

// Capabilities implements core.SourceConnector.
func (c *FileConnector) Capabilities() []core.SourceCapability {
	return []core.SourceCapability{c.hostsCap.Snapshot(), c.appsCap.Snapshot(), c.vulnsCap.Snapshot()}
}

// ExportState implements core.SourceConnector (no state).
func (c *FileConnector) ExportState() ([]byte, error) { return nil, nil }

// ImportState implements core.SourceConnector. State saved by a live
// connector (app and finding caches) is ignored.
func (c *FileConnector) ImportState([]byte) error { return nil }

// Collect implements core.SourceConnector.
func (c *FileConnector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	prog := connectors.NewProgress(progress)
	c.hostsCap.Begin()
	recs, err := c.collect(ctx, prog)
	if err != nil {
		err = fmt.Errorf("CrowdStrike file: %w", err)
		c.hostsCap.Finish(core.SourceStateError, err.Error(), c.now())
		return nil, err
	}
	return recs, nil
}

func (c *FileConnector) collect(ctx context.Context, prog *connectors.Progress) ([]core.SourceRecord, error) {
	top, mod, err := connectors.DecodeSourceFile(c.cfg.Path)
	if err != nil {
		return nil, err
	}
	mode := connectors.FileSyncMode(c.cfg.Path, mod)
	hosts, ok, err := connectors.RawList(top, "hosts", "resources", "")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%s has no \"hosts\" array", c.cfg.Path)
	}
	appRaws, appsInFile, err := connectors.RawList(top, "applications")
	if err != nil {
		return nil, err
	}
	vulnRaws, vulnsInFile, err := connectors.RawList(top, "vulnerabilities")
	if err != nil {
		return nil, err
	}

	var records []core.SourceRecord
	for i, raw := range hosts {
		if i%500 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		v, err := connectors.DecodeJSON(raw)
		if err != nil {
			continue
		}
		c.hostsCap.Observe(v)
		rec := normalizeHost(v)
		if rec.Platform != "windows" && rec.Platform != "macos" {
			continue
		}
		if !c.cfg.IncludeServers && serverRE.MatchString(rec.Sensor.ProductType) {
			continue
		}
		records = append(records, rec)
	}
	c.hostsCap.SetSyncMode(mode)
	c.hostsCap.Finish(core.SourceStateOK, "", c.now())

	// Applications: one entry per host and app name (the newest record
	// in file order wins, as an upgrade replaces the older record live).
	var apps map[string][]core.SourceApp
	if appsInFile {
		c.appsCap.Begin()
		type entry struct {
			aid string
			app core.SourceApp
		}
		index := map[string]entry{}
		var order []string
		skipped := 0
		for _, raw := range appRaws {
			v, err := connectors.DecodeJSON(raw)
			if err != nil {
				skipped++
				continue
			}
			c.appsCap.Observe(v)
			aid := appHostID(v)
			app := normalizeApp(v)
			if aid == "" || app.Name == "" || appKind(v) != "application" {
				skipped++
				continue
			}
			key := aid + "|" + app.Name
			if _, seen := index[key]; !seen {
				order = append(order, key)
			}
			index[key] = entry{aid: aid, app: app}
		}
		apps = map[string][]core.SourceApp{}
		for _, k := range order {
			e := index[k]
			apps[e.aid] = append(apps[e.aid], e.app)
		}
		for _, list := range apps {
			sort.Slice(list, func(i, j int) bool {
				if list[i].Name != list[j].Name {
					return list[i].Name < list[j].Name
				}
				return list[i].Version < list[j].Version
			})
		}
		c.appsCap.SetCount(len(index))
		c.appsCap.SetSyncMode(mode + "; " + connectors.FormatCount(skipped) + " libraries/extensions skipped")
		c.appsCap.Finish(core.SourceStateOK, "", c.now())
	} else {
		c.appsCap.Finish(core.SourceStateDisabled, "", c.now())
	}

	var vulns map[string][]core.Vulnerability
	if vulnsInFile {
		c.vulnsCap.Begin()
		vulns = map[string][]core.Vulnerability{}
		seen := map[string]bool{}
		n := 0
		for _, raw := range vulnRaws {
			v, err := connectors.DecodeJSON(raw)
			if err != nil {
				continue
			}
			c.vulnsCap.Observe(v)
			aid, vuln := normalizeVulnerability(v)
			if aid == "" || vuln.CVE == "" || (vuln.Status != "open" && vuln.Status != "reopen") {
				continue
			}
			key := connectors.StrAt(v, "id")
			if key == "" {
				key = aid + "|" + vuln.CVE
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			vulns[aid] = append(vulns[aid], vuln)
			n++
		}
		for _, list := range vulns {
			sort.Slice(list, func(i, j int) bool { return list[i].CVE < list[j].CVE })
		}
		c.vulnsCap.SetCount(n)
		c.vulnsCap.SetSyncMode(mode)
		c.vulnsCap.Finish(core.SourceStateOK, "", c.now())
	} else {
		c.vulnsCap.Finish(core.SourceStateDisabled, "", c.now())
	}

	for i := range records {
		if a, ok := apps[records[i].SourceID]; ok {
			records[i].AppsCollected = true
			records[i].Apps = a
		}
		if vulnsInFile {
			records[i].VulnerabilitiesCollected = true
			records[i].Vulnerabilities = vulns[records[i].SourceID]
			if records[i].Vulnerabilities == nil {
				records[i].Vulnerabilities = []core.Vulnerability{}
			}
		}
	}
	prog.Set("hosts", "Hosts "+connectors.FormatCount(len(records))+" from file")
	return records, nil
}
