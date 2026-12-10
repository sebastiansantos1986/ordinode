package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// --- External source records and state ------------------------------------------

func sourceRecord(src core.SourceKind, id string) core.SourceRecord {
	return core.SourceRecord{
		Source:                   src,
		SourceID:                 id,
		Hostname:                 "host-" + id,
		SerialNumber:             "SER-" + id,
		Platform:                 "macos",
		Model:                    "MacBookPro18,1",
		Manufacturer:             "Apple",
		Architecture:             "arm64",
		OS:                       core.SourceOS{Name: "macOS", Version: "15.1", Build: "24B83"},
		OSApproximate:            true,
		User:                     core.SourceUser{Name: "Ann", Email: "ann@example.com"},
		LastCheckIn:              ptime(at(time.Hour)),
		EnrolledAt:               ptime(t0),
		Managed:                  pbool(true),
		Compliance:               "compliant",
		Encrypted:                pbool(false),
		Security:                 core.SourceSecurity{SIP: pbool(true), Gatekeeper: pbool(false), Firewall: pbool(true)},
		Ownership:                "company",
		AppsCollected:            true,
		Apps:                     []core.SourceApp{{Name: "Chrome", Version: "120.0", Publisher: "Google", BundleID: "com.google.Chrome", InstallSource: "applications"}},
		KBsCollected:             true,
		ReportedKBs:              []string{"KB5032190"},
		ReportedKBsAt:            ptime(at(time.Minute)),
		ExtensionAttributes:      []core.ExtensionAttribute{{Name: "Java", Value: "21"}},
		Sensor:                   &core.SensorInfo{Version: "7.10", RFM: true, Status: "normal", Contained: false, ProductType: "Workstation", Tags: []string{"a", "b"}},
		VulnerabilitiesCollected: true,
		Vulnerabilities: []core.Vulnerability{{
			CVE: "CVE-2024-0001", Source: "crowdstrike", Sources: []string{"crowdstrike"}, Severity: "high",
			Score: pfloat(8.8), ExPRT: "high", Exploit: "Available", KEV: true, Product: "Chrome",
			Status: "open", Remediation: []string{"Update"}, KBs: []string{"KB1"}, FixedIn: "121.0",
			FirstSeen: ptime(at(-time.Hour)), Description: "desc", URL: "https://example.com/cve",
		}},
		Raw: json.RawMessage(`{"id": "` + id + `", "nested": {"b": 1, "a": [true, null]}}`),
	}
}

// canonRecords canonicalizes the JSON parts of records for comparison.
func canonRecords(rs []core.SourceRecord) []core.SourceRecord {
	out := append([]core.SourceRecord(nil), rs...)
	for i := range out {
		out[i].Raw = canonJSON(out[i].Raw)
	}
	return out
}

func recordKeys(rs []core.SourceRecord) []string {
	return ids(rs, func(r core.SourceRecord) string { return string(r.Source) + "/" + r.SourceID })
}

func sourceStatus(src core.SourceKind) core.SourceStatus {
	return core.SourceStatus{
		Source: src, Label: "Label " + string(src), Configured: true, State: core.SourceStateOK, DeviceCount: 12,
		SyncedAt: ptime(at(time.Hour)), AttemptedAt: ptime(at(time.Hour)), Error: "", Progress: "done",
		Capabilities: []core.SourceCapability{{
			Name: "devices", Label: "Devices", Scope: "Device.Read.All", State: core.SourceStateOK, Count: 12,
			SyncedAt: ptime(at(time.Hour)), SyncMode: "full",
			Fields:  []core.FieldStat{{Field: "serial", Filled: 11, Pct: 91.7, Example: "C02X"}},
			Samples: []json.RawMessage{json.RawMessage(`{"serial":"C02X"}`)},
		}},
	}
}

func canonStatus(st core.SourceStatus) core.SourceStatus {
	caps := append([]core.SourceCapability(nil), st.Capabilities...)
	for i := range caps {
		caps[i].Samples = append([]json.RawMessage(nil), caps[i].Samples...)
		for j := range caps[i].Samples {
			caps[i].Samples[j] = canonJSON(caps[i].Samples[j])
		}
	}
	st.Capabilities = caps
	return st
}

var sourceTests = []fleetTest{
	{"ReplaceListRoundTrip", func(t *testing.T, s core.FullStore) {
		recs := []core.SourceRecord{sourceRecord(core.SourceJamf, "j2"), sourceRecord(core.SourceJamf, "j1")}
		recs[0].LastCheckIn = ptime(at(time.Hour).In(est))
		recs[0].Vulnerabilities[0].FirstSeen = ptime(at(-time.Hour).In(est))
		must(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, recs))
		want := []core.SourceRecord{sourceRecord(core.SourceJamf, "j1"), sourceRecord(core.SourceJamf, "j2")}
		// Mutating the input must not reach the store.
		recs[0].Apps[0].Version = "1"
		recs[0].Sensor.Tags[0] = "x"
		*recs[0].Managed = false
		recs[0].Raw[2] = 'X'
		got, err := s.ListSourceRecords(ctx, core.SourceJamf)
		must(t, err)
		wantEqual(t, canonRecords(got), canonRecords(want), "ListSourceRecords")
		got[0].Vulnerabilities[0].KBs[0] = "changed"
		*got[0].Vulnerabilities[0].Score = 0
		got[0].Raw[0] = ' '
		again, err := s.ListSourceRecords(ctx, core.SourceJamf)
		must(t, err)
		wantEqual(t, canonRecords(again), canonRecords(want), "list after mutating output")
		minimal := core.SourceRecord{Source: core.SourceIntune, SourceID: "i1"}
		must(t, s.ReplaceSourceRecords(ctx, core.SourceIntune, []core.SourceRecord{minimal}))
		got, err = s.ListSourceRecords(ctx, core.SourceIntune)
		must(t, err)
		wantEqual(t, got, []core.SourceRecord{minimal}, "minimal record")
	}},
	{"ReplaceIsFullSnapshotPerSource", func(t *testing.T, s core.FullStore) {
		must(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, []core.SourceRecord{
			sourceRecord(core.SourceJamf, "j1"), sourceRecord(core.SourceJamf, "j2")}))
		must(t, s.ReplaceSourceRecords(ctx, core.SourceCrowdStrike, []core.SourceRecord{
			sourceRecord(core.SourceCrowdStrike, "c1")}))
		must(t, s.ReplaceSourceRecords(ctx, core.SourceIntune, []core.SourceRecord{
			sourceRecord(core.SourceIntune, "Z"), sourceRecord(core.SourceIntune, "a")}))
		must(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, []core.SourceRecord{sourceRecord(core.SourceJamf, "j3")}))
		all, err := s.ListSourceRecords(ctx, "")
		must(t, err)
		wantIDs(t, recordKeys(all), []string{"crowdstrike/c1", "intune/Z", "intune/a", "jamf/j3"}, "all sources")
		must(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, nil))
		jamf, err := s.ListSourceRecords(ctx, core.SourceJamf)
		must(t, err)
		if len(jamf) != 0 {
			t.Fatalf("jamf after empty replace: %v", recordKeys(jamf))
		}
		all, err = s.ListSourceRecords(ctx, "")
		must(t, err)
		wantIDs(t, recordKeys(all), []string{"crowdstrike/c1", "intune/Z", "intune/a"}, "others untouched")
		if c, ok := s.(core.SourceRecordCounter); ok {
			for k, want := range map[core.SourceKind]int{core.SourceJamf: 0, core.SourceCrowdStrike: 1, core.SourceIntune: 2} {
				n, err := c.CountSourceRecords(ctx, k)
				must(t, err)
				if n != want {
					t.Fatalf("CountSourceRecords(%s) = %d, want %d", k, n, want)
				}
			}
		}
	}},
	{"ReplaceRejectsAndKeepsPrevious", func(t *testing.T, s core.FullStore) {
		must(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, []core.SourceRecord{sourceRecord(core.SourceJamf, "j1")}))
		for _, src := range []core.SourceKind{core.SourceMDM, core.SourceAgent, "", "bogus"} {
			wantErr(t, s.ReplaceSourceRecords(ctx, src, nil), core.ErrInvalid, "source "+string(src))
		}
		badRaw := sourceRecord(core.SourceJamf, "j3")
		badRaw.Raw = json.RawMessage(`{"unterminated":`)
		for name, recs := range map[string][]core.SourceRecord{
			"mismatched source": {sourceRecord(core.SourceJamf, "j2"), sourceRecord(core.SourceIntune, "i1")},
			"duplicate id":      {sourceRecord(core.SourceJamf, "j2"), sourceRecord(core.SourceJamf, "j2")},
			"invalid raw":       {sourceRecord(core.SourceJamf, "j2"), badRaw},
		} {
			wantErr(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, recs), core.ErrInvalid, name)
		}
		got, err := s.ListSourceRecords(ctx, core.SourceJamf)
		must(t, err)
		wantIDs(t, recordKeys(got), []string{"jamf/j1"}, "previous records kept")
	}},
	{"RawLimitAndNUL", func(t *testing.T, s core.FullStore) {
		big := sourceRecord(core.SourceCrowdStrike, "big")
		big.Raw = json.RawMessage(`{"pad":"` + strings.Repeat("x", 64<<10) + `"}`)
		small := sourceRecord(core.SourceCrowdStrike, "small")
		nul := sourceRecord(core.SourceCrowdStrike, "nul")
		nul.Hostname = "bad\x00host"
		nul.Raw = json.RawMessage(`{"k\u0000":"a\u0000b","esc":"\\u0000"}`)
		must(t, s.ReplaceSourceRecords(ctx, core.SourceCrowdStrike, []core.SourceRecord{big, small, nul}))
		got, err := s.ListSourceRecords(ctx, core.SourceCrowdStrike)
		must(t, err)
		wantIDs(t, recordKeys(got), []string{"crowdstrike/big", "crowdstrike/nul", "crowdstrike/small"}, "records")
		if got[0].Raw != nil {
			t.Fatalf("raw > 64 KiB kept (%d bytes)", len(got[0].Raw))
		}
		wantJSON(t, got[2].Raw, small.Raw, "small raw kept")
		// U+0000 may be kept (memory) or replaced by U+FFFD (Postgres JSONB).
		if h := got[1].Hostname; h != "bad\x00host" && h != "bad�host" {
			t.Fatalf("NUL hostname read back as %q", h)
		}
		var raw map[string]string
		must(t, json.Unmarshal(got[1].Raw, &raw))
		if raw["esc"] != `\u0000` {
			t.Fatalf("escaped backslash changed: %q", raw["esc"])
		}
	}},
	{"ConcurrentReplaceIsAtomic", func(t *testing.T, s core.FullStore) {
		setA := []core.SourceRecord{sourceRecord(core.SourceJamf, "a1"), sourceRecord(core.SourceJamf, "a2"), sourceRecord(core.SourceJamf, "a3")}
		setB := []core.SourceRecord{sourceRecord(core.SourceJamf, "b1"), sourceRecord(core.SourceJamf, "b2")}
		must(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, setA))
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(2)
			go func(i int) {
				defer wg.Done()
				for j := 0; j < 10; j++ {
					set := setA
					if (i+j)%2 == 0 {
						set = setB
					}
					if err := s.ReplaceSourceRecords(ctx, core.SourceJamf, set); err != nil {
						t.Errorf("replace: %v", err)
						return
					}
				}
			}(i)
			go func() {
				defer wg.Done()
				for j := 0; j < 10; j++ {
					got, err := s.ListSourceRecords(ctx, core.SourceJamf)
					if err != nil {
						t.Errorf("list: %v", err)
						return
					}
					keys := strings.Join(recordKeys(got), ",")
					if keys != "jamf/a1,jamf/a2,jamf/a3" && keys != "jamf/b1,jamf/b2" {
						t.Errorf("partial snapshot: %s", keys)
						return
					}
				}
			}()
		}
		wg.Wait()
	}},
	{"SourceState", func(t *testing.T, s core.FullStore) {
		_, err := s.GetSourceState(ctx, core.SourceIntune)
		wantErr(t, err, core.ErrNotFound, "never saved")
		st := &core.SourceState{Source: core.SourceIntune, Status: sourceStatus(core.SourceIntune),
			ConnectorState: []byte{0, 1, 2, 0xff}, UpdatedAt: at(time.Hour).In(est)}
		st.Status.SyncedAt = ptime(at(time.Hour).In(est))
		must(t, s.PutSourceState(ctx, st))
		want := &core.SourceState{Source: core.SourceIntune, Status: sourceStatus(core.SourceIntune),
			ConnectorState: []byte{0, 1, 2, 0xff}, UpdatedAt: at(time.Hour)}
		st.ConnectorState[0] = 9
		st.Status.Capabilities[0].Fields[0].Filled = 0
		got, err := s.GetSourceState(ctx, core.SourceIntune)
		must(t, err)
		got.Status = canonStatus(got.Status)
		want.Status = canonStatus(want.Status)
		wantEqual(t, got, want, "GetSourceState")
		got.Status.Capabilities[0].Samples[0][0] = ' '

		// Overwrite with a minimal state.
		min := &core.SourceState{Source: core.SourceIntune, Status: core.SourceStatus{State: core.SourceStateError, Error: "boom"}, UpdatedAt: at(2 * time.Hour)}
		must(t, s.PutSourceState(ctx, min))
		got, err = s.GetSourceState(ctx, core.SourceIntune)
		must(t, err)
		wantEqual(t, got, min, "overwritten state")
		must(t, s.PutSourceState(ctx, &core.SourceState{Source: core.SourceMDM, UpdatedAt: t0}))

		wantErr(t, s.PutSourceState(ctx, &core.SourceState{Source: "bogus", UpdatedAt: t0}), core.ErrInvalid, "bad source")
		bad := &core.SourceState{Source: core.SourceJamf, Status: sourceStatus(core.SourceJamf), UpdatedAt: t0}
		bad.Status.Capabilities[0].Samples[0] = json.RawMessage(`{`)
		wantErr(t, s.PutSourceState(ctx, bad), core.ErrInvalid, "invalid sample")
		_, err = s.GetSourceState(ctx, core.SourceJamf)
		wantErr(t, err, core.ErrNotFound, "rejected state not stored")
	}},
}

// --- Public feeds ------------------------------------------------------------------

var feedTests = []fleetTest{
	{"PutGet", func(t *testing.T, s core.FullStore) {
		_, err := s.GetFeedState(ctx, core.FeedKEV)
		wantErr(t, err, core.ErrNotFound, "never saved")
		st := &core.FeedState{Kind: core.FeedKEV, ETag: `W/"abc"`, LastModified: "Tue, 03 Mar 2026 10:00:00 GMT",
			FetchedAt: ptime(at(time.Hour).In(est)),
			Capability: core.SourceCapability{Name: "kev", Label: "CISA KEV", State: core.SourceStateOK, Count: 2,
				Samples: []json.RawMessage{json.RawMessage(`{"cve":"CVE-1"}`)}},
			Data:      json.RawMessage(`[{"cve": "CVE-1", "ransomware": true}, {"cve": "CVE-2"}]`),
			UpdatedAt: at(time.Hour)}
		must(t, s.PutFeedState(ctx, st))
		want := *st
		want.FetchedAt = ptime(at(time.Hour))
		want.Data = canonJSON(st.Data)
		want.Capability.Samples = []json.RawMessage{canonJSON(st.Capability.Samples[0])}
		st.Data[1] = ' '
		got, err := s.GetFeedState(ctx, core.FeedKEV)
		must(t, err)
		got.Data = canonJSON(got.Data)
		got.Capability.Samples[0] = canonJSON(got.Capability.Samples[0])
		wantEqual(t, got, &want, "GetFeedState")

		other := &core.FeedState{Kind: core.FeedApple, UpdatedAt: t0}
		must(t, s.PutFeedState(ctx, other))
		got, err = s.GetFeedState(ctx, core.FeedApple)
		must(t, err)
		wantEqual(t, got, other, "minimal feed state")
		if got.Data != nil {
			t.Fatalf("nil data read back as %q", got.Data)
		}
		// Overwrite.
		st2 := &core.FeedState{Kind: core.FeedKEV, ETag: "new", Data: json.RawMessage(`{"a":1}`), UpdatedAt: at(2 * time.Hour)}
		must(t, s.PutFeedState(ctx, st2))
		got, err = s.GetFeedState(ctx, core.FeedKEV)
		must(t, err)
		wantJSON(t, got.Data, st2.Data, "overwritten data")
		got.Data = st2.Data
		wantEqual(t, got, st2, "overwritten state")
	}},
	{"Invalid", func(t *testing.T, s core.FullStore) {
		wantErr(t, s.PutFeedState(ctx, &core.FeedState{Kind: "osv", UpdatedAt: t0}), core.ErrInvalid, "kind")
		wantErr(t, s.PutFeedState(ctx, &core.FeedState{Kind: core.FeedMicrosoft, Data: json.RawMessage("{x"), UpdatedAt: t0}),
			core.ErrInvalid, "data")
		_, err := s.GetFeedState(ctx, core.FeedMicrosoft)
		wantErr(t, err, core.ErrNotFound, "rejected state not stored")
	}},
}

// --- Patch catalog ----------------------------------------------------------------------

func catalogEntry(id, name string) *core.CatalogEntry {
	return &core.CatalogEntry{
		ID:              id,
		Identity:        core.SoftwareIdentity("macos", name, "com.example."+strings.ToLower(name), ""),
		Platform:        core.PlatformMacOS,
		Name:            name,
		Identifier:      "com.example." + strings.ToLower(name),
		ApprovedVersion: "1.2.3",
		Severity:        core.SeverityHigh,
		Source:          "administrator_baseline",
		CreatedAt:       t0,
		UpdatedAt:       t0,
	}
}

func catalogIDs(l []core.CatalogEntry) []string {
	return ids(l, func(e core.CatalogEntry) string { return e.ID })
}

var catalogTests = []fleetTest{
	{"CreateGetUpdateDelete", func(t *testing.T, s core.FullStore) {
		e := catalogEntry("c1", "Chrome")
		e.CreatedAt = t0.In(est)
		must(t, s.CreateCatalogEntry(ctx, e))
		want := catalogEntry("c1", "Chrome")
		e.Name = "mutated"
		got, err := s.GetCatalogEntry(ctx, "c1")
		must(t, err)
		wantEqual(t, got, want, "GetCatalogEntry")
		got.Name = "mutated"
		got, err = s.GetCatalogEntryByIdentity(ctx, want.Identity)
		must(t, err)
		wantEqual(t, got, want, "GetCatalogEntryByIdentity")

		u := catalogEntry("c1", "Chrome")
		u.ApprovedVersion = "2.0"
		u.Severity = core.SeverityCritical
		u.CreatedAt = at(time.Hour) // ignored
		u.UpdatedAt = at(2 * time.Hour)
		must(t, s.UpdateCatalogEntry(ctx, u))
		got, err = s.GetCatalogEntry(ctx, "c1")
		must(t, err)
		w2 := *u
		w2.CreatedAt = t0
		wantEqual(t, got, &w2, "after update")

		must(t, s.DeleteCatalogEntry(ctx, "c1"))
		_, err = s.GetCatalogEntry(ctx, "c1")
		wantErr(t, err, core.ErrNotFound, "deleted")
		must(t, s.CreateCatalogEntry(ctx, catalogEntry("c2", "Chrome"))) // identity free again
	}},
	{"ConflictsAndMissing", func(t *testing.T, s core.FullStore) {
		must(t, s.CreateCatalogEntry(ctx, catalogEntry("c1", "Chrome")))
		must(t, s.CreateCatalogEntry(ctx, catalogEntry("c2", "Slack")))
		dup := catalogEntry("c1", "Zoom")
		wantErr(t, s.CreateCatalogEntry(ctx, dup), core.ErrConflict, "duplicate ID")
		wantErr(t, s.CreateCatalogEntry(ctx, catalogEntry("c3", "Chrome")), core.ErrConflict, "duplicate identity")
		u := catalogEntry("c2", "Chrome")
		wantErr(t, s.UpdateCatalogEntry(ctx, u), core.ErrConflict, "update to taken identity")
		_, err := s.GetCatalogEntry(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "get")
		_, err = s.GetCatalogEntryByIdentity(ctx, "macos:nope")
		wantErr(t, err, core.ErrNotFound, "get by identity")
		wantErr(t, s.UpdateCatalogEntry(ctx, catalogEntry("nope", "Nope")), core.ErrNotFound, "update")
		wantErr(t, s.DeleteCatalogEntry(ctx, "nope"), core.ErrNotFound, "delete")
	}},
	{"Invalid", func(t *testing.T, s core.FullStore) {
		e := catalogEntry("c1", "Chrome")
		e.Platform = "linux"
		wantErr(t, s.CreateCatalogEntry(ctx, e), core.ErrInvalid, "platform")
		e = catalogEntry("c1", "Chrome")
		e.Severity = "none"
		wantErr(t, s.CreateCatalogEntry(ctx, e), core.ErrInvalid, "severity")
		must(t, s.CreateCatalogEntry(ctx, catalogEntry("c1", "Chrome")))
		e = catalogEntry("c1", "Chrome")
		e.Severity = ""
		wantErr(t, s.UpdateCatalogEntry(ctx, e), core.ErrInvalid, "update severity")
	}},
	{"ListOrder", func(t *testing.T, s core.FullStore) {
		for _, e := range []*core.CatalogEntry{
			catalogEntry("c5", "zoom"), catalogEntry("c4", "Adobe"), catalogEntry("c3", "bbedit"),
			catalogEntry("c2", "Chrome"), catalogEntry("c1", "chrome"),
		} {
			if e.ID == "c1" {
				e.Identity = "windows:chrome"
				e.Platform = core.PlatformWindows
			}
			must(t, s.CreateCatalogEntry(ctx, e))
		}
		list, err := s.ListCatalogEntries(ctx)
		must(t, err)
		wantIDs(t, catalogIDs(list), []string{"c4", "c3", "c1", "c2", "c5"}, "case-insensitive name, then ID")
		list[0].Name = "mutated"
		again, err := s.ListCatalogEntries(ctx)
		must(t, err)
		if again[0].Name != "Adobe" {
			t.Fatal("list returned a shared value")
		}
	}},
}

// --- Remediation drafts ------------------------------------------------------------------

func remediation(id, deviceID string, created time.Time) *core.Remediation {
	return &core.Remediation{
		ID: id, DeviceID: deviceID, CatalogID: "cat-1", SoftwareName: "Chrome",
		InstalledVersion: "119.0", TargetVersion: "120.0",
		Type: core.RemediationTypeInstallPkg, Status: core.RemediationStatusDraft,
		ExecutionMode: core.RemediationModeSimulation, CreatedBy: "admin", CreatedAt: created,
	}
}

var remediationTests = []fleetTest{
	{"CreateListOrderPaging", func(t *testing.T, s core.FullStore) {
		// DeviceID is a FleetDevice ID, not a foreign key.
		must(t, s.CreateRemediation(ctx, remediation("r1", "jamf:123", at(time.Minute).In(est))))
		must(t, s.CreateRemediation(ctx, remediation("r3", "dev-2", at(2*time.Minute))))
		must(t, s.CreateRemediation(ctx, remediation("r2", "dev-2", at(2*time.Minute))))
		must(t, s.CreateRemediation(ctx, remediation("r0", "jamf:123", t0)))
		wantErr(t, s.CreateRemediation(ctx, remediation("r1", "x", t0)), core.ErrConflict, "duplicate ID")
		bad := remediation("r9", "x", t0)
		bad.ExecutionMode = "execute"
		wantErr(t, s.CreateRemediation(ctx, bad), core.ErrInvalid, "non-simulation")

		list, err := s.ListRemediations(ctx, core.RemediationFilter{})
		must(t, err)
		rid := func(r core.Remediation) string { return r.ID }
		wantIDs(t, ids(list, rid), []string{"r2", "r3", "r1", "r0"}, "CreatedAt desc, then ID")
		wantEqual(t, &list[2], remediation("r1", "jamf:123", at(time.Minute)), "round trip")
		list, err = s.ListRemediations(ctx, core.RemediationFilter{DeviceID: "jamf:123"})
		must(t, err)
		wantIDs(t, ids(list, rid), []string{"r1", "r0"}, "device filter")
		list, err = s.ListRemediations(ctx, core.RemediationFilter{Page: core.Page{Limit: 2, Offset: 1}})
		must(t, err)
		wantIDs(t, ids(list, rid), []string{"r3", "r1"}, "paging")
		list, err = s.ListRemediations(ctx, core.RemediationFilter{DeviceID: "none"})
		must(t, err)
		wantIDs(t, ids(list, rid), []string{}, "no match")
	}},
}

// --- Update plans --------------------------------------------------------------------------

func updatePlan(id, name string, created time.Time) *core.UpdatePlan {
	return &core.UpdatePlan{
		ID: id, Name: name, App: `e/ Software f/ Name = "Google Chrome"`, Platform: "macos",
		TargetVersion: "120.0", Owner: "ops", Notes: "notes", Status: core.PlanStatusActive,
		Rings: []core.PlanRing{
			{Name: "Pilot", Devices: `e/ Device f/ Hostname starts_with "IT-"`, Start: "2026-03-01", Deadline: "2026-03-08"},
			{Name: "Everyone"},
		},
		CreatedAt: created, UpdatedAt: created,
	}
}

func planIDs(l []core.UpdatePlan) []string {
	return ids(l, func(p core.UpdatePlan) string { return p.ID })
}

var planTests = []fleetTest{
	{"CreateGetUpdateDelete", func(t *testing.T, s core.FullStore) {
		p := updatePlan("p1", "Chrome 120", t0.In(est))
		must(t, s.CreateUpdatePlan(ctx, p))
		want := updatePlan("p1", "Chrome 120", t0)
		p.Rings[0].Name = "mutated"
		got, err := s.GetUpdatePlan(ctx, "p1")
		must(t, err)
		wantEqual(t, got, want, "GetUpdatePlan")
		got.Rings[1].Name = "mutated"

		u := updatePlan("p1", "CHROME 120", at(time.Hour)) // case-only rename of itself is fine
		u.Status = core.PlanStatusPaused
		u.Rings = u.Rings[:1]
		u.UpdatedAt = at(2 * time.Hour)
		must(t, s.UpdateUpdatePlan(ctx, u))
		got, err = s.GetUpdatePlan(ctx, "p1")
		must(t, err)
		w := *u
		w.CreatedAt = t0
		wantEqual(t, got, &w, "after update")

		must(t, s.DeleteUpdatePlan(ctx, "p1"))
		_, err = s.GetUpdatePlan(ctx, "p1")
		wantErr(t, err, core.ErrNotFound, "deleted")
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p2", "chrome 120", t0))) // name free again
		empty := updatePlan("p3", "No rings", t0)
		empty.Rings = nil
		must(t, s.CreateUpdatePlan(ctx, empty))
		got, err = s.GetUpdatePlan(ctx, "p3")
		must(t, err)
		wantEqual(t, got, empty, "nil rings")
	}},
	{"ConflictsInvalidMissing", func(t *testing.T, s core.FullStore) {
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p1", "Chrome", t0)))
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p2", "Slack", t0)))
		wantErr(t, s.CreateUpdatePlan(ctx, updatePlan("p1", "Other", t0)), core.ErrConflict, "duplicate ID")
		wantErr(t, s.CreateUpdatePlan(ctx, updatePlan("p3", "cHROME", t0)), core.ErrConflict, "duplicate name")
		wantErr(t, s.UpdateUpdatePlan(ctx, updatePlan("p2", "CHROME", t0)), core.ErrConflict, "rename to taken name")
		bad := updatePlan("p4", "Bad", t0)
		bad.Status = "running"
		wantErr(t, s.CreateUpdatePlan(ctx, bad), core.ErrInvalid, "status")
		_, err := s.GetUpdatePlan(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "get")
		wantErr(t, s.UpdateUpdatePlan(ctx, updatePlan("nope", "Nope", t0)), core.ErrNotFound, "update")
		wantErr(t, s.DeleteUpdatePlan(ctx, "nope"), core.ErrNotFound, "delete")
	}},
	{"ListOrder", func(t *testing.T, s core.FullStore) {
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p3", "C", at(time.Minute))))
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p2", "B", at(time.Minute))))
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p9", "A", t0)))
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p1", "D", at(time.Hour))))
		list, err := s.ListUpdatePlans(ctx)
		must(t, err)
		wantIDs(t, planIDs(list), []string{"p9", "p2", "p3", "p1"}, "CreatedAt asc, then ID")
	}},
}

// --- Agent notifications ---------------------------------------------------------------------

func notification(id, deviceID string, created time.Time) *core.AgentNotification {
	return &core.AgentNotification{
		ID: id, DeviceID: deviceID, Title: "Update Chrome", Subtitle: "Security update", Body: "Please update.",
		Category: "ORDINODE_UPDATE", Presentation: "custom", Appearance: core.DefaultNotificationSettings(),
		Mode: core.NotificationModeSimulation, Status: core.NotificationQueued, CreatedBy: "admin", CreatedAt: created,
	}
}

func notificationAction(id, notificationID, deviceID string, received time.Time) *core.NotificationAction {
	return &core.NotificationAction{
		ActionID: id, NotificationID: notificationID, DeviceID: deviceID, AgentID: "agent-1",
		Platform: core.PlatformMacOS, Action: "defer", Mode: core.NotificationModeSimulation, ReceivedAt: received,
	}
}

var notificationTests = []fleetTest{
	{"CreateGetUpdate", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		n := notification("n1", "d1", t0.In(est))
		n.Appearance.AccentColor = "#FF0000"
		must(t, s.CreateNotification(ctx, n))
		want := notification("n1", "d1", t0)
		want.Appearance.AccentColor = "#FF0000"
		n.Appearance.AppName = "mutated"
		got, err := s.GetNotification(ctx, "n1")
		must(t, err)
		wantEqual(t, got, want, "GetNotification")

		u := *want
		u.Status = core.NotificationAcknowledged
		u.Action = "install_now"
		u.DeliveredAt = ptime(at(time.Minute).In(est))
		u.AcknowledgedAt = ptime(at(2 * time.Minute))
		u.Title = "ignored"
		u.Body = "ignored"
		u.DeviceID = "ignored"
		u.CreatedAt = at(time.Hour)
		must(t, s.UpdateNotification(ctx, &u))
		got, err = s.GetNotification(ctx, "n1")
		must(t, err)
		w := *want
		w.Status, w.Action = core.NotificationAcknowledged, "install_now"
		w.DeliveredAt, w.AcknowledgedAt = ptime(at(time.Minute)), ptime(at(2*time.Minute))
		wantEqual(t, got, &w, "update replaces only status/action/times")
		// Clearing works too.
		w.Status, w.Action, w.DeliveredAt, w.AcknowledgedAt = core.NotificationQueued, "", nil, nil
		must(t, s.UpdateNotification(ctx, &w))
		got, err = s.GetNotification(ctx, "n1")
		must(t, err)
		wantEqual(t, got, &w, "cleared")
	}},
	{"Errors", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		wantErr(t, s.CreateNotification(ctx, notification("n1", "missing", t0)), core.ErrNotFound, "missing device")
		must(t, s.CreateNotification(ctx, notification("n1", "d1", t0)))
		wantErr(t, s.CreateNotification(ctx, notification("n1", "d1", t0)), core.ErrConflict, "duplicate ID")
		wantErr(t, s.CreateNotification(ctx, notification("n1", "missing", t0)), core.ErrConflict, "conflict before FK")
		bad := notification("n2", "d1", t0)
		bad.Status = "sent"
		wantErr(t, s.CreateNotification(ctx, bad), core.ErrInvalid, "status")
		_, err := s.GetNotification(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "get")
		wantErr(t, s.UpdateNotification(ctx, notification("nope", "d1", t0)), core.ErrNotFound, "update")
		u := notification("n1", "d1", t0)
		u.Status = "bogus"
		wantErr(t, s.UpdateNotification(ctx, u), core.ErrInvalid, "update status")
	}},
	{"ListFiltersOrderPaging", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, macDevice("d2", "udid-2"))
		mk := func(id, dev, st string, created time.Duration) {
			n := notification(id, dev, at(created))
			n.Status = st
			must(t, s.CreateNotification(ctx, n))
		}
		mk("n1", "d1", core.NotificationQueued, 0)
		mk("n2", "d1", core.NotificationDelivered, time.Minute)
		mk("n4", "d2", core.NotificationQueued, 2*time.Minute)
		mk("n3", "d2", core.NotificationAcknowledged, 2*time.Minute)
		nid := func(n core.AgentNotification) string { return n.ID }
		cases := []struct {
			f    core.NotificationFilter
			want []string
		}{
			{core.NotificationFilter{}, []string{"n3", "n4", "n2", "n1"}},
			{core.NotificationFilter{DeviceID: "d1"}, []string{"n2", "n1"}},
			{core.NotificationFilter{Statuses: []string{core.NotificationQueued}}, []string{"n4", "n1"}},
			{core.NotificationFilter{DeviceID: "d2", Statuses: []string{core.NotificationQueued, core.NotificationDelivered}}, []string{"n4"}},
			{core.NotificationFilter{Page: core.Page{Limit: 1, Offset: 2}}, []string{"n2"}},
		}
		for i, c := range cases {
			got, err := s.ListNotifications(ctx, c.f)
			must(t, err)
			wantIDs(t, ids(got, nid), c.want, fmt.Sprintf("case %d", i))
		}
	}},
	{"Actions", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, macDevice("d2", "udid-2"))
		a := notificationAction("act-1", "n1", "d1", at(time.Minute).In(est))
		must(t, s.AddNotificationAction(ctx, a))
		want := notificationAction("act-1", "n1", "d1", at(time.Minute))
		a.Action = "mutated"
		got, err := s.GetNotificationAction(ctx, "act-1")
		must(t, err)
		wantEqual(t, got, want, "GetNotificationAction")
		wantErr(t, s.AddNotificationAction(ctx, notificationAction("act-1", "n2", "d2", t0)), core.ErrConflict, "idempotency")
		wantErr(t, s.AddNotificationAction(ctx, notificationAction("act-2", "n1", "missing", t0)), core.ErrNotFound, "missing device")
		bad := notificationAction("act-3", "n1", "d1", t0)
		bad.Mode = "execute"
		wantErr(t, s.AddNotificationAction(ctx, bad), core.ErrInvalid, "mode")
		_, err = s.GetNotificationAction(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "get")

		must(t, s.AddNotificationAction(ctx, notificationAction("act-5", "n2", "d2", at(time.Minute))))
		must(t, s.AddNotificationAction(ctx, notificationAction("act-4", "n2", "d1", at(time.Hour))))
		must(t, s.AddNotificationAction(ctx, notificationAction("act-0", "n1", "d1", t0)))
		aid := func(a core.NotificationAction) string { return a.ActionID }
		cases := []struct {
			f    core.NotificationActionFilter
			want []string
		}{
			{core.NotificationActionFilter{}, []string{"act-4", "act-1", "act-5", "act-0"}},
			{core.NotificationActionFilter{DeviceID: "d1"}, []string{"act-4", "act-1", "act-0"}},
			{core.NotificationActionFilter{NotificationID: "n2"}, []string{"act-4", "act-5"}},
			{core.NotificationActionFilter{DeviceID: "d1", NotificationID: "n1"}, []string{"act-1", "act-0"}},
			{core.NotificationActionFilter{Page: core.Page{Limit: 2, Offset: 1}}, []string{"act-1", "act-5"}},
		}
		for i, c := range cases {
			got, err := s.ListNotificationActions(ctx, c.f)
			must(t, err)
			wantIDs(t, ids(got, aid), c.want, fmt.Sprintf("case %d", i))
		}
	}},
	{"ConcurrentActionIdempotency", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		var (
			wg           sync.WaitGroup
			mu           sync.Mutex
			ok, conflict int
		)
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := s.AddNotificationAction(ctx, notificationAction("same", "n1", "d1", t0))
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					ok++
				case errors.Is(err, core.ErrConflict):
					conflict++
				default:
					t.Errorf("add: %v", err)
				}
			}()
		}
		wg.Wait()
		if ok != 1 || conflict != 9 {
			t.Fatalf("ok=%d conflict=%d, want 1/9", ok, conflict)
		}
	}},
}

// --- Settings ---------------------------------------------------------------------------------------

var settingTests = []fleetTest{
	{"PutGet", func(t *testing.T, s core.FullStore) {
		_, err := s.GetSetting(ctx, core.SettingAgentPolicy)
		wantErr(t, err, core.ErrNotFound, "unset")
		v := []byte(`{"inventory_interval_seconds": 900, "version": "pol_1", "list": [1, 2]}`)
		must(t, s.PutSetting(ctx, core.SettingAgentPolicy, v, t0.In(est)))
		orig := append([]byte(nil), v...)
		v[1] = 'X'
		got, err := s.GetSetting(ctx, core.SettingAgentPolicy)
		must(t, err)
		wantJSON(t, got, orig, "GetSetting")
		got[0] = ' '
		got, err = s.GetSetting(ctx, core.SettingAgentPolicy)
		must(t, err)
		wantJSON(t, got, orig, "after mutating output")
		must(t, s.PutSetting(ctx, core.SettingAgentPolicy, []byte(`[]`), at(time.Hour)))
		got, err = s.GetSetting(ctx, core.SettingAgentPolicy)
		must(t, err)
		wantJSON(t, got, []byte(`[]`), "overwrite")
		for _, js := range []string{`"str"`, `null`, `42`, `true`} {
			must(t, s.PutSetting(ctx, "k:"+js, []byte(js), t0))
			got, err := s.GetSetting(ctx, "k:"+js)
			must(t, err)
			wantJSON(t, got, []byte(js), "scalar "+js)
		}
	}},
	{"Invalid", func(t *testing.T, s core.FullStore) {
		wantErr(t, s.PutSetting(ctx, "k", []byte(`{`), t0), core.ErrInvalid, "invalid JSON")
		wantErr(t, s.PutSetting(ctx, "k", nil, t0), core.ErrInvalid, "nil value")
		wantErr(t, s.PutSetting(ctx, "", []byte(`{}`), t0), core.ErrInvalid, "empty key")
		_, err := s.GetSetting(ctx, "k")
		wantErr(t, err, core.ErrNotFound, "nothing stored")
	}},
}

// --- Daily metric series -------------------------------------------------------------------------------

func metric(series, date string, v int) core.MetricPoint {
	return core.MetricPoint{Series: series, Date: date, Value: json.RawMessage(fmt.Sprintf(`{"count": %d}`, v))}
}

func metricDates(l []core.MetricPoint) []string {
	return ids(l, func(p core.MetricPoint) string { return p.Date })
}

var metricTests = []fleetTest{
	{"PutListUpsertSince", func(t *testing.T, s core.FullStore) {
		empty, err := s.ListMetricPoints(ctx, core.MetricSeriesPosture, "")
		must(t, err)
		if len(empty) != 0 {
			t.Fatalf("empty series: %v", empty)
		}
		for _, d := range []string{"2026-03-03", "2026-01-31", "2026-03-01", "2025-12-31"} {
			must(t, s.PutMetricPoint(ctx, metric(core.MetricSeriesPosture, d, 1)))
		}
		must(t, s.PutMetricPoint(ctx, metric("plan:p1", "2026-03-02", 7)))
		p := metric(core.MetricSeriesPosture, "2026-03-01", 99)
		must(t, s.PutMetricPoint(ctx, p)) // upsert
		p.Value[0] = ' '
		list, err := s.ListMetricPoints(ctx, core.MetricSeriesPosture, "")
		must(t, err)
		wantIDs(t, metricDates(list), []string{"2025-12-31", "2026-01-31", "2026-03-01", "2026-03-03"}, "date order")
		wantJSON(t, list[2].Value, []byte(`{"count":99}`), "upserted value")
		if list[2].Series != core.MetricSeriesPosture {
			t.Fatalf("series %q", list[2].Series)
		}
		list[0].Value[0] = ' '
		list, err = s.ListMetricPoints(ctx, core.MetricSeriesPosture, "2026-02-01")
		must(t, err)
		wantIDs(t, metricDates(list), []string{"2026-03-01", "2026-03-03"}, "since")
		list, err = s.ListMetricPoints(ctx, core.MetricSeriesPosture, "2026-03-01")
		must(t, err)
		wantIDs(t, metricDates(list), []string{"2026-03-01", "2026-03-03"}, "since inclusive")
		list, err = s.ListMetricPoints(ctx, "plan:p1", "")
		must(t, err)
		wantIDs(t, metricDates(list), []string{"2026-03-02"}, "other series")
		wantJSON(t, list[0].Value, []byte(`{"count":7}`), "other value")
	}},
	{"PruneAndDelete", func(t *testing.T, s core.FullStore) {
		for i := 1; i <= 6; i++ {
			must(t, s.PutMetricPoint(ctx, metric("a", fmt.Sprintf("2026-01-%02d", i), i)))
			must(t, s.PutMetricPoint(ctx, metric("b", fmt.Sprintf("2026-01-%02d", i), i)))
		}
		must(t, s.PruneMetricPoints(ctx, "a", 4))
		list, err := s.ListMetricPoints(ctx, "a", "")
		must(t, err)
		wantIDs(t, metricDates(list), []string{"2026-01-03", "2026-01-04", "2026-01-05", "2026-01-06"}, "keep newest 4")
		must(t, s.PruneMetricPoints(ctx, "a", 10))
		list, err = s.ListMetricPoints(ctx, "a", "")
		must(t, err)
		if len(list) != 4 {
			t.Fatalf("prune with large keep removed points: %v", metricDates(list))
		}
		wantErr(t, s.PruneMetricPoints(ctx, "a", -1), core.ErrInvalid, "negative keep")
		must(t, s.PruneMetricPoints(ctx, "a", 0))
		list, err = s.ListMetricPoints(ctx, "a", "")
		must(t, err)
		if len(list) != 0 {
			t.Fatalf("keep 0: %v", metricDates(list))
		}
		must(t, s.PruneMetricPoints(ctx, "missing", 3))
		list, err = s.ListMetricPoints(ctx, "b", "")
		must(t, err)
		if len(list) != 6 {
			t.Fatalf("other series pruned: %v", metricDates(list))
		}
		must(t, s.DeleteMetricSeries(ctx, "b"))
		must(t, s.DeleteMetricSeries(ctx, "b")) // idempotent
		list, err = s.ListMetricPoints(ctx, "b", "")
		must(t, err)
		if len(list) != 0 {
			t.Fatalf("deleted series: %v", metricDates(list))
		}
	}},
	{"Invalid", func(t *testing.T, s core.FullStore) {
		for name, p := range map[string]core.MetricPoint{
			"empty series": metric("", "2026-01-01", 1),
			"bad date":     metric("a", "2026-1-1", 1),
			"bad month":    metric("a", "2026-13-01", 1),
			"timestamp":    metric("a", "2026-01-01T00:00:00Z", 1),
			"nil value":    {Series: "a", Date: "2026-01-01"},
			"bad value":    {Series: "a", Date: "2026-01-01", Value: json.RawMessage(`{`)},
		} {
			wantErr(t, s.PutMetricPoint(ctx, p), core.ErrInvalid, name)
		}
	}},
}

// --- Cascades --------------------------------------------------------------------------------------------

var cascadeTests = []fleetTest{
	{"DeleteDevice", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, macDevice("d2", "udid-2"))
		for _, dev := range []string{"d1", "d2"} {
			must(t, s.CreateAgent(ctx, agent("agent-"+dev, dev)))
			must(t, s.CreateNotification(ctx, notification("n-"+dev, dev, t0)))
			must(t, s.AddNotificationAction(ctx, notificationAction("act-"+dev, "n-"+dev, dev, t0)))
			must(t, s.CreateRemediation(ctx, remediation("rem-"+dev, dev, t0)))
		}
		must(t, s.CreateRemediation(ctx, remediation("rem-ext", "jamf:1", t0)))
		tok := agentToken("tok")
		tok.DeviceID = "d1"
		must(t, s.CreateAgentToken(ctx, tok))
		must(t, s.ReplaceSourceRecords(ctx, core.SourceJamf, []core.SourceRecord{sourceRecord(core.SourceJamf, "d1")}))
		must(t, s.CreateCatalogEntry(ctx, catalogEntry("c1", "Chrome")))
		must(t, s.CreateUpdatePlan(ctx, updatePlan("p1", "Plan", t0)))
		must(t, s.PutSetting(ctx, "k", []byte(`{}`), t0))
		must(t, s.PutMetricPoint(ctx, metric("posture", "2026-01-01", 1)))

		must(t, s.DeleteDevice(ctx, "d1"))

		_, err := s.GetAgent(ctx, "agent-d1")
		wantErr(t, err, core.ErrNotFound, "agent cascaded")
		_, err = s.GetNotification(ctx, "n-d1")
		wantErr(t, err, core.ErrNotFound, "notification cascaded")
		_, err = s.GetNotificationAction(ctx, "act-d1")
		wantErr(t, err, core.ErrNotFound, "action cascaded")
		rems, err := s.ListRemediations(ctx, core.RemediationFilter{})
		must(t, err)
		wantIDs(t, ids(rems, func(r core.Remediation) string { return r.ID }), []string{"rem-d2", "rem-ext"}, "remediations")
		// d2's rows and the independent tables are untouched.
		_, err = s.GetAgent(ctx, "agent-d2")
		must(t, err)
		_, err = s.GetNotification(ctx, "n-d2")
		must(t, err)
		_, err = s.GetNotificationAction(ctx, "act-d2")
		must(t, err)
		_, err = s.GetAgentToken(ctx, "tok")
		must(t, err)
		recs, err := s.ListSourceRecords(ctx, "")
		must(t, err)
		if len(recs) != 1 {
			t.Fatalf("source records: %v", recordKeys(recs))
		}
		_, err = s.GetCatalogEntry(ctx, "c1")
		must(t, err)
		_, err = s.GetUpdatePlan(ctx, "p1")
		must(t, err)
		_, err = s.GetSetting(ctx, "k")
		must(t, err)
		pts, err := s.ListMetricPoints(ctx, "posture", "")
		must(t, err)
		if len(pts) != 1 {
			t.Fatalf("metric points: %v", pts)
		}
	}},
	{"DeleteMissingDeviceKeepsRemediations", func(t *testing.T, s core.FullStore) {
		must(t, s.CreateRemediation(ctx, remediation("rem-ext", "jamf:1", t0)))
		wantErr(t, s.DeleteDevice(ctx, "jamf:1"), core.ErrNotFound, "missing device")
		rems, err := s.ListRemediations(ctx, core.RemediationFilter{})
		must(t, err)
		if len(rems) != 1 {
			t.Fatalf("remediations: %v", rems)
		}
	}},
}
