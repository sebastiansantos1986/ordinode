package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Conformance cases for core.FleetStore (PatchOps merge). See the package
// doc comment for the semantics pinned down here.

type fleetTest struct {
	name string
	fn   func(t *testing.T, s core.FullStore)
}

// fleet adapts FleetStore cases to the suite; a store that does not
// implement core.FullStore skips them.
func fleet(tests []fleetTest) []test {
	out := make([]test, len(tests))
	for i, ft := range tests {
		ft := ft
		out[i] = test{ft.name, func(t *testing.T, s core.Store) {
			fs, ok := s.(core.FullStore)
			if !ok {
				t.Skip("store does not implement core.FleetStore")
			}
			ft.fn(t, fs)
		}}
	}
	return out
}

// est is a non-UTC zone: inputs written in it must read back in UTC.
var est = time.FixedZone("EST", -5*3600)

func pint(v int) *int           { return &v }
func pint64(v int64) *int64     { return &v }
func pfloat(v float64) *float64 { return &v }

// canonJSON re-encodes JSON (sorted keys, compact) so values can be
// compared across stores (JSONB re-formats); invalid JSON is returned as is.
func canonJSON(b []byte) json.RawMessage {
	if b == nil {
		return nil
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return b
	}
	out, _ := json.Marshal(v)
	return out
}

func wantJSON(t *testing.T, got, want []byte, what string) {
	t.Helper()
	if string(canonJSON(got)) != string(canonJSON(want)) {
		t.Fatalf("%s: JSON got %s want %s", what, got, want)
	}
}

func ids[T any](items []T, id func(T) string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = id(it)
	}
	return out
}

// --- Device correlation (ListDevicesBySerial) ---------------------------------

func serialDevice(id string, p core.Platform, serial string, updated time.Time) *core.Device {
	var d *core.Device
	if p == core.PlatformWindows {
		d = winDevice(id, "win-"+id)
	} else {
		d = macDevice(id, "udid-"+id)
	}
	d.SerialNumber = serial
	d.CertFingerprint = "fp-" + id
	d.UpdatedAt = updated
	return d
}

var serialTests = []fleetTest{
	{"NormalizationAndOrder", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, serialDevice("m1", core.PlatformMacOS, "C02-XY Z12", at(time.Minute)))
		createDevice(t, s, serialDevice("m2", core.PlatformMacOS, "c02xyz12", at(3*time.Minute)))
		createDevice(t, s, serialDevice("m0", core.PlatformMacOS, "C02.xyz.12", at(3*time.Minute)))
		createDevice(t, s, serialDevice("m3", core.PlatformMacOS, "C02XYZ123", at(5*time.Minute)))
		createDevice(t, s, serialDevice("w1", core.PlatformWindows, "C02XYZ12", at(9*time.Minute)))
		got, err := s.ListDevicesBySerial(ctx, core.PlatformMacOS, " c02 xyz-12 ")
		must(t, err)
		wantIDs(t, ids(got, func(d core.Device) string { return d.ID }), []string{"m0", "m2", "m1"}, "mac by serial")
		wantEqual(t, &got[2], macDeviceWith("m1", "C02-XY Z12", at(time.Minute)), "device copy")
		got[0].SerialNumber = "changed"
		again, err := s.ListDevicesBySerial(ctx, core.PlatformMacOS, "C02XYZ12")
		must(t, err)
		if len(again) != 3 || again[0].SerialNumber != "C02.xyz.12" {
			t.Fatalf("store changed through returned value: %+v", again)
		}
		got, err = s.ListDevicesBySerial(ctx, core.PlatformWindows, "C02XYZ12")
		must(t, err)
		wantIDs(t, ids(got, func(d core.Device) string { return d.ID }), []string{"w1"}, "windows by serial")
		got, err = s.ListDevicesBySerial(ctx, core.PlatformMacOS, "NOPE99999")
		must(t, err)
		if len(got) != 0 {
			t.Fatalf("unknown serial: %v", got)
		}
	}},
	{"PlaceholdersNeverMatch", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, serialDevice("m1", core.PlatformMacOS, "To Be Filled By O.E.M.", t0))
		createDevice(t, s, serialDevice("m2", core.PlatformMacOS, "", t0))
		createDevice(t, s, serialDevice("m3", core.PlatformMacOS, "AB-12", t0))
		for _, q := range []string{"To Be Filled By O.E.M.", "TOBEFILLEDBYOEM", "", "N/A", "0", "AB12", "  "} {
			got, err := s.ListDevicesBySerial(ctx, core.PlatformMacOS, q)
			must(t, err)
			if got == nil || len(got) != 0 {
				t.Fatalf("query %q: got %v, want empty non-nil", q, got)
			}
		}
	}},
	{"NonASCIISerials", func(t *testing.T, s core.FullStore) {
		// strings.ToUpper maps U+0131 to "I"; other non-ASCII letters are dropped.
		createDevice(t, s, serialDevice("m1", core.PlatformMacOS, "ıabcde", t0))
		createDevice(t, s, serialDevice("m2", core.PlatformMacOS, "Äbcdef1", t0))
		createDevice(t, s, serialDevice("m3", core.PlatformMacOS, "über-serial", t0))
		got, err := s.ListDevicesBySerial(ctx, core.PlatformMacOS, "IABCDE")
		must(t, err)
		wantIDs(t, ids(got, func(d core.Device) string { return d.ID }), []string{"m1"}, "dotless i")
		got, err = s.ListDevicesBySerial(ctx, core.PlatformMacOS, "bcdef1")
		must(t, err)
		wantIDs(t, ids(got, func(d core.Device) string { return d.ID }), []string{"m2"}, "umlaut dropped")
	}},
	{"UnmanagedStatus", func(t *testing.T, s core.FullStore) {
		d := serialDevice("m1", core.PlatformMacOS, "C02UNMANAGED", t0)
		d.Status = core.DeviceStatusUnmanaged
		d.Identifier = core.AgentDeviceIdentifier(d.SerialNumber, "agt")
		d.Apple.UDID = ""
		createDevice(t, s, d)
		got, err := s.GetDevice(ctx, "m1")
		must(t, err)
		wantEqual(t, got, d, "unmanaged device")
		list, err := s.ListDevices(ctx, core.DeviceFilter{Status: core.DeviceStatusUnmanaged})
		must(t, err)
		wantIDs(t, ids(list, func(d core.Device) string { return d.ID }), []string{"m1"}, "status filter")
	}},
}

func macDeviceWith(id, serial string, updated time.Time) *core.Device {
	return serialDevice(id, core.PlatformMacOS, serial, updated)
}

// --- Agent enrollment tokens ----------------------------------------------------

func agentToken(id string) *core.AgentEnrollmentToken {
	return &core.AgentEnrollmentToken{
		ID:          id,
		SecretHash:  core.HashSecret("agent-secret-" + id),
		Description: "agent token " + id,
		ExpiresAt:   at(24 * time.Hour),
		CreatedAt:   t0,
	}
}

var agentTokenTests = []fleetTest{
	{"CreateGetRoundTrip", func(t *testing.T, s core.FullStore) {
		tok := agentToken("t1")
		tok.Platform = core.PlatformWindows
		tok.DeviceID = "dev-not-a-fk"
		tok.MaxUses = 3
		tok.Uses = 1
		tok.ExpiresAt = at(time.Hour).In(est)
		tok.LastUsedAt = ptime(at(time.Minute).In(est))
		tok.RevokedAt = ptime(at(2 * time.Minute))
		tok.CreatedAt = t0.In(est)
		must(t, s.CreateAgentToken(ctx, tok))
		want := *tok
		want.ExpiresAt = at(time.Hour)
		want.LastUsedAt = ptime(at(time.Minute))
		want.RevokedAt = ptime(at(2 * time.Minute))
		want.CreatedAt = t0
		*tok.LastUsedAt = at(99 * time.Hour)
		tok.Uses = 99

		got, err := s.GetAgentToken(ctx, "t1")
		must(t, err)
		wantEqual(t, got, &want, "GetAgentToken")
		*got.RevokedAt = t0
		got.Description = "x"
		got2, err := s.GetAgentTokenBySecretHash(ctx, want.SecretHash)
		must(t, err)
		wantEqual(t, got2, &want, "GetAgentTokenBySecretHash")

		must(t, s.CreateAgentToken(ctx, agentToken("t2")))
		got3, err := s.GetAgentToken(ctx, "t2")
		must(t, err)
		wantEqual(t, got3, agentToken("t2"), "minimal token")
	}},
	{"Missing", func(t *testing.T, s core.FullStore) {
		_, err := s.GetAgentToken(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetAgentToken")
		_, err = s.GetAgentTokenBySecretHash(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetAgentTokenBySecretHash")
		wantErr(t, s.RevokeAgentToken(ctx, "nope", t0), core.ErrNotFound, "RevokeAgentToken")
		wantErr(t, s.ConsumeAgentToken(ctx, "nope", t0), core.ErrNotFound, "ConsumeAgentToken")
		wantErr(t, s.ReleaseAgentToken(ctx, "nope"), core.ErrNotFound, "ReleaseAgentToken")
	}},
	{"SeparateFromMDMTokens", func(t *testing.T, s core.FullStore) {
		must(t, s.CreateAgentToken(ctx, agentToken("t1")))
		_, err := s.GetEnrollmentToken(ctx, "t1")
		wantErr(t, err, core.ErrNotFound, "agent token visible as MDM token")
		mdm := enrollmentToken("t1")
		mdm.SecretHash = agentToken("t1").SecretHash
		must(t, s.CreateEnrollmentToken(ctx, mdm)) // separate tables: no conflict
		list, err := s.ListAgentTokens(ctx, core.Page{})
		must(t, err)
		if len(list) != 1 {
			t.Fatalf("agent tokens: %v", list)
		}
	}},
	{"Duplicates", func(t *testing.T, s core.FullStore) {
		must(t, s.CreateAgentToken(ctx, agentToken("t1")))
		dup := agentToken("t1")
		dup.SecretHash = "different"
		wantErr(t, s.CreateAgentToken(ctx, dup), core.ErrConflict, "duplicate ID")
		dup = agentToken("t2")
		dup.SecretHash = agentToken("t1").SecretHash
		wantErr(t, s.CreateAgentToken(ctx, dup), core.ErrConflict, "duplicate secret hash")
	}},
	{"ListOrderAndPaging", func(t *testing.T, s core.FullStore) {
		for i, id := range []string{"a", "b", "c", "d", "e"} {
			tok := agentToken(id)
			tok.CreatedAt = at(time.Duration(i/2) * time.Minute) // a,b tie; c,d tie
			must(t, s.CreateAgentToken(ctx, tok))
		}
		list, err := s.ListAgentTokens(ctx, core.Page{})
		must(t, err)
		id := func(t core.AgentEnrollmentToken) string { return t.ID }
		wantIDs(t, ids(list, id), []string{"e", "c", "d", "a", "b"}, "order")
		list, err = s.ListAgentTokens(ctx, core.Page{Limit: 2, Offset: 1})
		must(t, err)
		wantIDs(t, ids(list, id), []string{"c", "d"}, "page")
		list, err = s.ListAgentTokens(ctx, core.Page{Limit: 2, Offset: 10})
		must(t, err)
		wantIDs(t, ids(list, id), []string{}, "past end")
		list, err = s.ListAgentTokens(ctx, core.Page{Limit: -1, Offset: -4})
		must(t, err)
		wantIDs(t, ids(list, id), []string{"e", "c", "d", "a", "b"}, "normalized page")
	}},
	{"RevokeKeepsFirst", func(t *testing.T, s core.FullStore) {
		must(t, s.CreateAgentToken(ctx, agentToken("t1")))
		must(t, s.RevokeAgentToken(ctx, "t1", at(time.Minute).In(est)))
		must(t, s.RevokeAgentToken(ctx, "t1", at(time.Hour)))
		got, err := s.GetAgentToken(ctx, "t1")
		must(t, err)
		wantEqual(t, got.RevokedAt, ptime(at(time.Minute)), "RevokedAt")
		wantErr(t, s.ConsumeAgentToken(ctx, "t1", at(2*time.Minute)), core.ErrTokenInvalid, "consume revoked")
	}},
	{"ConsumeRules", func(t *testing.T, s core.FullStore) {
		tok := agentToken("t1")
		tok.MaxUses = 2
		tok.ExpiresAt = at(time.Hour)
		must(t, s.CreateAgentToken(ctx, tok))
		must(t, s.ConsumeAgentToken(ctx, "t1", at(time.Minute)))
		must(t, s.ConsumeAgentToken(ctx, "t1", at(2*time.Minute).In(est)))
		wantErr(t, s.ConsumeAgentToken(ctx, "t1", at(3*time.Minute)), core.ErrTokenInvalid, "exhausted")
		got, err := s.GetAgentToken(ctx, "t1")
		must(t, err)
		if got.Uses != 2 {
			t.Fatalf("uses %d", got.Uses)
		}
		wantEqual(t, got.LastUsedAt, ptime(at(2*time.Minute)), "LastUsedAt")
		must(t, s.ReleaseAgentToken(ctx, "t1"))
		must(t, s.ConsumeAgentToken(ctx, "t1", at(4*time.Minute)))
		// Release never goes below zero.
		for i := 0; i < 4; i++ {
			must(t, s.ReleaseAgentToken(ctx, "t1"))
		}
		got, err = s.GetAgentToken(ctx, "t1")
		must(t, err)
		if got.Uses != 0 {
			t.Fatalf("uses after release %d", got.Uses)
		}
		// Expiry: valid strictly before ExpiresAt.
		wantErr(t, s.ConsumeAgentToken(ctx, "t1", at(time.Hour)), core.ErrTokenInvalid, "at == ExpiresAt")
		wantErr(t, s.ConsumeAgentToken(ctx, "t1", at(2*time.Hour)), core.ErrTokenInvalid, "after expiry")
		must(t, s.ConsumeAgentToken(ctx, "t1", at(time.Hour-time.Microsecond)))
		// Unlimited.
		u := agentToken("t2")
		must(t, s.CreateAgentToken(ctx, u))
		for i := 0; i < 5; i++ {
			must(t, s.ConsumeAgentToken(ctx, "t2", at(time.Minute)))
		}
		got, err = s.GetAgentToken(ctx, "t2")
		must(t, err)
		if got.Uses != 5 {
			t.Fatalf("unlimited uses %d", got.Uses)
		}
	}},
	{"ConcurrentConsume", func(t *testing.T, s core.FullStore) {
		tok := agentToken("t1")
		tok.MaxUses = 5
		must(t, s.CreateAgentToken(ctx, tok))
		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			ok, fail int
		)
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := s.ConsumeAgentToken(ctx, "t1", at(time.Minute))
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					ok++
				case errors.Is(err, core.ErrTokenInvalid):
					fail++
				default:
					t.Errorf("consume: %v", err)
				}
			}()
		}
		wg.Wait()
		if ok != 5 || fail != 15 {
			t.Fatalf("ok=%d fail=%d, want 5/15", ok, fail)
		}
		got, err := s.GetAgentToken(ctx, "t1")
		must(t, err)
		if got.Uses != 5 {
			t.Fatalf("uses %d", got.Uses)
		}
	}},
}

// --- Agents --------------------------------------------------------------------

func agent(id, deviceID string) *core.Agent {
	return &core.Agent{
		ID:                id,
		DeviceID:          deviceID,
		Platform:          core.PlatformMacOS,
		SerialNumber:      "C02" + deviceID,
		Hostname:          "host-" + id,
		AgentVersion:      "1.2.3",
		Status:            core.AgentStatusActive,
		CertFingerprint:   "agent-fp-" + id,
		CertSerial:        "serial-" + id,
		CertNotAfter:      ptime(at(90 * 24 * time.Hour)),
		EnrollmentTokenID: "tok-" + id,
		Health: core.AgentHealth{
			AssignedUser:   "user@example.com",
			Model:          "Mac14,2",
			Architecture:   "arm64",
			DiskEncrypted:  pbool(true),
			UptimeSeconds:  pint64(3600),
			LastRebootAt:   ptime(at(-time.Hour)),
			RebootPending:  pbool(false),
			BatteryPercent: pint(87),
			Online:         pbool(true),
			InstalledKBs:   []string{"KB5032190", "KB5031455"},
			InstalledKBsAt: ptime(at(time.Minute)),
		},
		EnrolledAt: t0,
		LastSeenAt: ptime(at(time.Minute)),
		CreatedAt:  t0,
		UpdatedAt:  at(time.Second),
	}
}

func agentIDs(list []core.Agent) []string {
	return ids(list, func(a core.Agent) string { return a.ID })
}

var agentTests = []fleetTest{
	{"CreateGetRoundTrip", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		a := agent("a1", "d1")
		a.Health.LastRebootAt = ptime(at(-time.Hour).In(est))
		a.EnrolledAt = t0.In(est)
		must(t, s.CreateAgent(ctx, a))
		want := agent("a1", "d1")
		// Mutating the input after Create must not change the stored agent.
		a.Health.InstalledKBs[0] = "KB0000000"
		*a.Health.DiskEncrypted = false
		*a.CertNotAfter = t0
		got, err := s.GetAgent(ctx, "a1")
		must(t, err)
		wantEqual(t, got, want, "GetAgent")
		got.Health.InstalledKBs[1] = "changed"
		*got.Health.BatteryPercent = 1
		*got.Health.InstalledKBsAt = t0
		got2, err := s.GetAgentByCertFingerprint(ctx, "agent-fp-a1")
		must(t, err)
		wantEqual(t, got2, want, "GetAgentByCertFingerprint")

		min := &core.Agent{ID: "a2", DeviceID: "d1", Platform: core.PlatformMacOS, Status: core.AgentStatusRevoked,
			EnrolledAt: t0, CreatedAt: t0, UpdatedAt: t0}
		must(t, s.CreateAgent(ctx, min))
		got3, err := s.GetAgent(ctx, "a2")
		must(t, err)
		wantEqual(t, got3, min, "minimal agent")
		if got3.Health.InstalledKBs != nil || got3.Health.Online != nil || got3.LastSeenAt != nil {
			t.Fatalf("zero health should stay zero: %+v", got3)
		}
	}},
	{"CreateRules", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		must(t, s.CreateAgent(ctx, agent("a1", "d1")))
		dup := agent("a1", "d1")
		dup.CertFingerprint = "other"
		wantErr(t, s.CreateAgent(ctx, dup), core.ErrConflict, "duplicate ID")
		dup = agent("a2", "d1")
		dup.CertFingerprint = "agent-fp-a1"
		wantErr(t, s.CreateAgent(ctx, dup), core.ErrConflict, "duplicate fingerprint")
		for _, id := range []string{"a3", "a4"} {
			a := agent(id, "d1")
			a.CertFingerprint = ""
			must(t, s.CreateAgent(ctx, a)) // empty fingerprints never conflict
		}
		wantErr(t, s.CreateAgent(ctx, agent("a5", "missing")), core.ErrNotFound, "missing device")
		bad := agent("a6", "d1")
		bad.Status = "bogus"
		wantErr(t, s.CreateAgent(ctx, bad), core.ErrInvalid, "bad status")
		bad = agent("a7", "d1")
		bad.Platform = "ios"
		wantErr(t, s.CreateAgent(ctx, bad), core.ErrInvalid, "bad platform")
		_, err := s.GetAgentByCertFingerprint(ctx, "")
		wantErr(t, err, core.ErrNotFound, "empty fingerprint")
	}},
	{"Missing", func(t *testing.T, s core.FullStore) {
		_, err := s.GetAgent(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetAgent")
		_, err = s.GetAgentByCertFingerprint(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetAgentByCertFingerprint")
		createDevice(t, s, macDevice("d1", "udid-1"))
		wantErr(t, s.UpdateAgent(ctx, agent("nope", "d1")), core.ErrNotFound, "UpdateAgent")
		wantErr(t, s.TouchAgent(ctx, "nope", t0), core.ErrNotFound, "TouchAgent")
		wantErr(t, s.DeleteAgent(ctx, "nope"), core.ErrNotFound, "DeleteAgent")
	}},
	{"Update", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, macDevice("d2", "udid-2"))
		must(t, s.CreateAgent(ctx, agent("a1", "d1")))
		b := agent("b1", "d1")
		must(t, s.CreateAgent(ctx, b))

		u := agent("a1", "d2") // adoption: DeviceID changes
		u.Hostname = "renamed"
		u.Status = core.AgentStatusRevoked
		u.RevokedAt = ptime(at(time.Hour))
		u.CertFingerprint = "agent-fp-new"
		u.CertNotAfter = nil
		u.Health = core.AgentHealth{Online: pbool(false), InstalledKBs: []string{"KB1234567"}}
		u.CreatedAt = at(1000 * time.Hour) // ignored
		u.UpdatedAt = at(2 * time.Hour)
		must(t, s.UpdateAgent(ctx, u))
		got, err := s.GetAgent(ctx, "a1")
		must(t, err)
		want := *u
		want.CreatedAt = t0
		wantEqual(t, got, &want, "after update")
		_, err = s.GetAgentByCertFingerprint(ctx, "agent-fp-a1")
		wantErr(t, err, core.ErrNotFound, "old fingerprint")

		u.CertFingerprint = "agent-fp-b1"
		wantErr(t, s.UpdateAgent(ctx, u), core.ErrConflict, "fingerprint taken")
		u.CertFingerprint = "agent-fp-new"
		u.DeviceID = "missing"
		wantErr(t, s.UpdateAgent(ctx, u), core.ErrNotFound, "missing device")
		got, err = s.GetAgent(ctx, "a1")
		must(t, err)
		wantEqual(t, got, &want, "failed updates change nothing")
	}},
	{"PendingLink", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, macDevice("d2", "udid-2"))
		a := agent("a1", "d1")
		a.PendingLink = &core.AgentPendingLink{CandidateDeviceID: "d2", ClaimedSerial: "C02CLAIM", RequestedAt: at(time.Minute).In(est)}
		must(t, s.CreateAgent(ctx, a))
		must(t, s.CreateAgent(ctx, agent("a2", "d1")))
		a.PendingLink.ClaimedSerial = "mutated" // the store keeps its own copy
		want := agent("a1", "d1")
		want.PendingLink = &core.AgentPendingLink{CandidateDeviceID: "d2", ClaimedSerial: "C02CLAIM", RequestedAt: at(time.Minute)}
		got, err := s.GetAgent(ctx, "a1")
		must(t, err)
		wantEqual(t, got, want, "pending link round trip")
		got.PendingLink.CandidateDeviceID = "changed"
		list, err := s.ListAgents(ctx, core.AgentFilter{PendingLink: true})
		must(t, err)
		wantIDs(t, agentIDs(list), []string{"a1"}, "PendingLink filter")
		wantEqual(t, &list[0], want, "listed pending agent")

		// A candidate device that does not exist is allowed (no FK).
		b := agent("a3", "d1")
		b.PendingLink = &core.AgentPendingLink{CandidateDeviceID: "gone", RequestedAt: t0}
		must(t, s.CreateAgent(ctx, b))

		// Approval: UpdateAgent clears the link and may move the agent.
		u := *want
		u.DeviceID, u.PendingLink = "d2", nil
		must(t, s.UpdateAgent(ctx, &u))
		got, err = s.GetAgent(ctx, "a1")
		must(t, err)
		if got.PendingLink != nil || got.DeviceID != "d2" {
			t.Fatalf("after approval: %+v", got)
		}
		list, err = s.ListAgents(ctx, core.AgentFilter{PendingLink: true})
		must(t, err)
		wantIDs(t, agentIDs(list), []string{"a3"}, "PendingLink filter after approval")
	}},
	{"Touch", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		a := agent("a1", "d1")
		must(t, s.CreateAgent(ctx, a))
		must(t, s.TouchAgent(ctx, "a1", at(time.Hour).In(est)))
		got, err := s.GetAgent(ctx, "a1")
		must(t, err)
		want := agent("a1", "d1")
		want.LastSeenAt = ptime(at(time.Hour))
		wantEqual(t, got, want, "touch sets only LastSeenAt")
	}},
	{"ListFiltersOrderPaging", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, winDevice("d2", "WIN-2"))
		mk := func(id, dev string, p core.Platform, st core.AgentStatus, host string, created time.Duration) {
			a := agent(id, dev)
			a.Platform, a.Status, a.Hostname = p, st, host
			a.SerialNumber = "SER-" + id
			a.CreatedAt = at(created)
			must(t, s.CreateAgent(ctx, a))
		}
		mk("a1", "d1", core.PlatformMacOS, core.AgentStatusActive, "Alpha-MBP", 0)
		mk("a2", "d1", core.PlatformMacOS, core.AgentStatusRevoked, "alpha-old", time.Minute)
		mk("a3", "d2", core.PlatformWindows, core.AgentStatusActive, "DESKTOP-B", time.Minute)
		mk("a4", "d2", core.PlatformWindows, core.AgentStatusRevoked, "desktop-c", 2*time.Minute)

		cases := []struct {
			f    core.AgentFilter
			want []string
		}{
			{core.AgentFilter{}, []string{"a4", "a2", "a3", "a1"}},
			{core.AgentFilter{Platform: core.PlatformWindows}, []string{"a4", "a3"}},
			{core.AgentFilter{Status: core.AgentStatusActive}, []string{"a3", "a1"}},
			{core.AgentFilter{DeviceID: "d1"}, []string{"a2", "a1"}},
			{core.AgentFilter{Search: "ALPHA"}, []string{"a2", "a1"}},
			{core.AgentFilter{Search: "ser-a3"}, []string{"a3"}},
			{core.AgentFilter{Search: "A4"}, []string{"a4"}},
			{core.AgentFilter{Search: "%"}, []string{}},
			{core.AgentFilter{Platform: core.PlatformMacOS, Status: core.AgentStatusRevoked}, []string{"a2"}},
			{core.AgentFilter{Page: core.Page{Limit: 2, Offset: 1}}, []string{"a2", "a3"}},
		}
		for i, c := range cases {
			got, err := s.ListAgents(ctx, c.f)
			must(t, err)
			wantIDs(t, agentIDs(got), c.want, fmt.Sprintf("case %d %+v", i, c.f))
		}
	}},
	{"Delete", func(t *testing.T, s core.FullStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		must(t, s.CreateAgent(ctx, agent("a1", "d1")))
		must(t, s.CreateAgent(ctx, agent("a2", "d1")))
		must(t, s.DeleteAgent(ctx, "a1"))
		_, err := s.GetAgent(ctx, "a1")
		wantErr(t, err, core.ErrNotFound, "deleted")
		_, err = s.GetDevice(ctx, "d1")
		must(t, err)
		// The fingerprint is free again.
		must(t, s.CreateAgent(ctx, agent("a1", "d1")))
	}},
}
