// Package crowdstrike is the read-only CrowdStrike Falcon connector, ported
// from PatchOps integrations/crowdstrike.mjs: hosts
// (/devices/combined/devices/v1, scope Hosts: Read, required), installed
// applications (/discover/combined/applications/v1, Assets: Read,
// optional) and open vulnerabilities (/spotlight/combined/vulnerabilities/v1,
// Vulnerabilities: Read, optional). Each optional capability is tried
// independently; a missing scope is reported (no_permission), not fatal.
// The cloud (US-1, US-2, EU-1, GovCloud) is auto-detected from the
// x-cs-region header of the token response unless Cloud/BaseURL is set.
// Workstations only unless IncludeServers.
//
// OWNER: module M3 "connectors". Imports allowed: standard library,
// internal/core, internal/connectors.
package crowdstrike

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Clouds maps cloud names to API base URLs.
var Clouds = map[string]string{
	"us-1":     "https://api.crowdstrike.com",
	"us-2":     "https://api.us-2.crowdstrike.com",
	"eu-1":     "https://api.eu-1.crowdstrike.com",
	"us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
	"us-gov-2": "https://api.us-gov-2.crowdstrike.mil",
}

// Config holds the connector settings (ClientSecret is a credential).
type Config struct {
	ClientID               string
	ClientSecret           string
	Cloud                  string // "" = autodetect
	BaseURL                string // overrides Cloud (tests)
	IncludeServers         bool
	CollectApps            bool          // default true in config
	CollectVulnerabilities bool          // default true in config
	MaxApps                int           // 0 -> 500000
	MaxVulnerabilities     int           // 0 -> 250000
	FullSyncInterval       time.Duration // apps/CVEs full refresh; 0 -> 24h
	PageSize               int           // 100..10000, 0 -> 1000
	HTTP                   *http.Client
}

// Configured reports whether client ID and secret are set.
func (c Config) Configured() bool { return c.ClientID != "" && c.ClientSecret != "" }

// String never prints the secret.
func (c Config) String() string {
	return "crowdstrike.Config{ClientID:" + c.ClientID + " Cloud:" + c.Cloud + " ClientSecret:[redacted]}"
}

// GoString never prints the secret.
func (c Config) GoString() string { return c.String() }

// Connector implements core.SourceConnector.
type Connector struct {
	cfg Config
}

var _ core.SourceConnector = (*Connector)(nil)

// New validates cfg.
func New(cfg Config) (*Connector, error) { return nil, core.ErrNotImplemented }

// Kind implements core.SourceConnector.
func (c *Connector) Kind() core.SourceKind { return core.SourceCrowdStrike }

// Label implements core.SourceConnector.
func (c *Connector) Label() string { return "CrowdStrike Falcon" }

// Collect implements core.SourceConnector.
func (c *Connector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	return nil, core.ErrNotImplemented
}

// Capabilities implements core.SourceConnector (hosts, apps, vulnerabilities).
func (c *Connector) Capabilities() []core.SourceCapability { return nil }

// ExportState implements core.SourceConnector (detected base URL, per-host
// app/CVE caches, last full refresh time, "changed since" cursors).
func (c *Connector) ExportState() ([]byte, error) { return nil, core.ErrNotImplemented }

// ImportState implements core.SourceConnector.
func (c *Connector) ImportState(state []byte) error { return core.ErrNotImplemented }

// DarwinToMacMajor maps a Darwin major to the macOS major (Darwin 25 ->
// macOS 26; Darwin 20..24 -> 11..15).
func DarwinToMacMajor(darwin int) int {
	if darwin >= 25 {
		return darwin + 1
	}
	return darwin - 9
}

// OSVersion derives the OS version of a Falcon host record; approximate is
// true when only a partial version is known (precise sources then win).
func OSVersion(host json.RawMessage) (version string, approximate bool) { return "", true }

// NormalizeHost converts one Falcon host record.
func NormalizeHost(host json.RawMessage) (core.SourceRecord, error) {
	return core.SourceRecord{}, core.ErrNotImplemented
}

// AppKind classifies a Falcon asset: "application", "package" (libraries,
// dev packages) or "browser_extension". Only applications are kept.
func AppKind(app json.RawMessage) string { return "" }

// NormalizeVulnerability converts one Spotlight vulnerability (exploit
// status codes 0/30/60/90 -> Unproven/Available/Easily accessible/Actively
// used; KBs extracted from the remediation entities).
func NormalizeVulnerability(v json.RawMessage) (aid string, out core.Vulnerability, err error) {
	return "", core.Vulnerability{}, core.ErrNotImplemented
}
