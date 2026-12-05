// Package vulnscan is the inventory side of Ordinode's own vulnerability
// scanner (issue #13; design in docs/vuln-scanner.md): it turns an
// installed app as an agent, MDM or Jamf/Intune inventory reports it
// (display name, publisher, version, macOS bundle ID or Windows uninstall
// key) into a curated product with CPE-like keys ("google:chrome"), picks
// the version the public data uses, and compares versions against
// vulnerable ranges (dotted, semver-ish and Windows 4-part versions).
//
// The CVE data itself comes from internal/intel (NIST NVD per product
// CPE, FIRST EPSS) and internal/feeds (Apple SOFA, Microsoft MSRC, CISA
// KEV); internal/posture merges the findings with vendor (CrowdStrike)
// findings per device and CVE.
//
// Imports allowed: standard library, internal/core.
package vulnscan
