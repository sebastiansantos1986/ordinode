// Package demodata generates the synthetic demo fleet behind cmd/demo-data:
// the fictional company Acme (acme.example) with about 300 Macs and
// Windows PCs, written as the three file sources the server reads in file
// mode (jamf.json, intune.json, crowdstrike.json; docs/DEMO-DATA.md).
//
// Everything is invented: people, hostnames, serial numbers (all start
// with "ACM"), IDs and tenant. Public facts are used only where a demo
// needs them to be believable: product names, public release versions,
// public OS builds and real public CVE IDs, each listed only for versions
// it applies to (catalog.go).
//
// The output is a pure function of (seed, start date, initial size, day):
// day N is day 0 advanced N times, each day with its own seeded random
// stream, so the same inputs always give byte-identical files.
//
// OWNER: demo data. Imports: standard library only.
package demodata
