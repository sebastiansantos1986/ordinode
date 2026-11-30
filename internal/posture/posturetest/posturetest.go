// Package posturetest holds deterministic fixtures for posture, patching and
// API tests: a port of PatchOps' sample fleet generator
// (services/control-plane/src/integrations/sample-fleet.mjs) that returns
// SourceRecords for every source. It is for tests and local demos only and
// is never wired into the server (Ordinode shows no sample data).
//
// OWNER: module M1 "feeds+posture". Imports allowed: standard library,
// internal/core. May be imported by any *_test.go file.
package posturetest

import (
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SampleFleet returns a deterministic fleet of about 80 devices (Intune,
// Jamf, CrowdStrike, Ordinode MDM and agent records, ~70% correlated by
// serial) relative to now. Same now -> same records.
func SampleFleet(now time.Time) []core.SourceRecord { return nil }

// SampleTrackedPatches returns the sample tracked KBs (with build numbers).
func SampleTrackedPatches() []core.TrackedPatch { return nil }
