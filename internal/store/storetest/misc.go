package storetest

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var inventoryTests = []test{
	{"AddListRoundTrip", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		in := snapshot("s1", "d1", t0)
		must(t, s.AddInventorySnapshot(ctx, in))
		in.InstalledApps[0].Name = "mutated"
		in.Extra["Key"] = "mutated"
		*in.FileVaultEnabled = false
		in.EthernetMACs[0] = "mutated"
		l, err := s.ListInventorySnapshots(ctx, "d1", core.Page{})
		must(t, err)
		if len(l) != 1 {
			t.Fatalf("got %d snapshots", len(l))
		}
		wantEqual(t, &l[0], snapshot("s1", "d1", t0), "snapshot round trip")
		if l[0].ActivationLockEnabled != nil || l[0].IsSupervised == nil || *l[0].IsSupervised {
			t.Fatal("*bool fidelity lost (nil vs false)")
		}
		l[0].Profiles[0].Identifier = "mutated"
		l[0].Extra["new"] = "x"
		*l[0].IsSupervised = true
		l, _ = s.ListInventorySnapshots(ctx, "d1", core.Page{})
		wantEqual(t, &l[0], snapshot("s1", "d1", t0), "after mutating result")

		minimal := &core.InventorySnapshot{ID: "s2", DeviceID: "d1", Source: core.CommandProfileList, CollectedAt: at(time.Hour)}
		must(t, s.AddInventorySnapshot(ctx, minimal))
		l, _ = s.ListInventorySnapshots(ctx, "d1", core.Page{Limit: 1})
		wantEqual(t, &l[0], &core.InventorySnapshot{ID: "s2", DeviceID: "d1", Source: core.CommandProfileList, CollectedAt: at(time.Hour)}, "minimal snapshot")
	}},
	{"OrderingAndPagination", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		must(t, s.AddInventorySnapshot(ctx, snapshot("b", "d1", at(time.Hour))))
		must(t, s.AddInventorySnapshot(ctx, snapshot("a", "d1", at(time.Hour))))
		must(t, s.AddInventorySnapshot(ctx, snapshot("c", "d1", at(2*time.Hour))))
		must(t, s.AddInventorySnapshot(ctx, snapshot("d", "d1", at(0))))
		must(t, s.AddInventorySnapshot(ctx, snapshot("x", "d2", at(3*time.Hour))))
		l, err := s.ListInventorySnapshots(ctx, "d1", core.Page{})
		must(t, err)
		wantIDs(t, snapIDs(l), []string{"c", "a", "b", "d"}, "order")
		l, _ = s.ListInventorySnapshots(ctx, "d1", core.Page{Limit: 2, Offset: 1})
		wantIDs(t, snapIDs(l), []string{"a", "b"}, "page")
		l, _ = s.ListInventorySnapshots(ctx, "nobody", core.Page{})
		wantIDs(t, snapIDs(l), nil, "unknown device")
	}},
	{"PostureInventory", func(t *testing.T, s core.Store) {
		l, ok := s.(core.PostureInventoryLister)
		if !ok {
			t.Skip("store does not implement core.PostureInventoryLister")
		}
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		gone := macDevice("d3", "U3")
		gone.Status = core.DeviceStatusUnenrolled
		createDevice(t, s, gone)
		add := func(id, dev string, src core.CommandType, at time.Time, apps bool) {
			sn := snapshot(id, dev, at)
			sn.Source = src
			if !apps {
				sn.InstalledApps = nil
			}
			must(t, s.AddInventorySnapshot(ctx, sn))
		}
		// d1, newest first: a partial DeviceInformation (no apps), an
		// agent snapshot, an app list, an older app list, an older agent
		// snapshot and a full DeviceInformation with apps.
		add("a6", "d1", core.CommandDeviceInformation, at(6*time.Hour), false)
		add("a5", "d1", core.InventorySourceAgent, at(5*time.Hour), true)
		add("a4", "d1", core.CommandInstalledApplicationList, at(4*time.Hour), true)
		add("a3", "d1", core.CommandInstalledApplicationList, at(3*time.Hour), true)
		add("a2", "d1", core.InventorySourceAgent, at(2*time.Hour), true)
		add("a1", "d1", core.CommandDeviceInformation, at(time.Hour), true)
		add("b2", "d2", core.CommandSecurityInfo, at(time.Hour), true) // apps on another source: the first non-agent with apps
		add("b1", "d2", core.CommandSecurityInfo, at(time.Hour), true) // same time: lower ID first
		add("c1", "d3", core.CommandDeviceInformation, at(time.Hour), true)
		got, err := l.PostureInventory(ctx, 5)
		must(t, err)
		if _, ok := got["d3"]; ok || len(got) != 2 {
			t.Fatalf("devices %v (unenrolled d3 without an agent is skipped)", len(got))
		}
		// Equivalent to ListInventorySnapshots with the window, apps
		// only where core.PostureAppsKept says.
		for _, dev := range []string{"d1", "d2"} {
			want, err := s.ListInventorySnapshots(ctx, dev, core.Page{Limit: 5})
			must(t, err)
			keep := core.PostureAppsKept(want)
			for i := range want {
				if !keep[i] {
					want[i].InstalledApps = nil
				}
			}
			wantEqual(t, got[dev], want, dev+" window")
		}
		wantIDs(t, snapIDs(got["d1"]), []string{"a6", "a5", "a4", "a3", "a2"}, "d1 window of 5")
		for i, withApps := range []bool{false, true, true, false, false} {
			if (len(got["d1"][i].InstalledApps) > 0) != withApps {
				t.Errorf("d1 %s: apps kept %v", got["d1"][i].ID, !withApps)
			}
		}
		if len(got["d2"][0].InstalledApps) == 0 || got["d2"][0].ID != "b1" || len(got["d2"][1].InstalledApps) != 0 {
			t.Fatalf("d2: %+v", got["d2"])
		}
		// An unenrolled device with an active agent is read (its agent).
		if fs, ok := s.(core.FullStore); ok {
			must(t, fs.CreateAgent(ctx, &core.Agent{ID: "ag3", DeviceID: "d3", Platform: core.PlatformMacOS, Status: core.AgentStatusActive, EnrolledAt: t0, CreatedAt: t0, UpdatedAt: t0}))
			got, err = l.PostureInventory(ctx, 5)
			must(t, err)
			wantIDs(t, snapIDs(got["d3"]), []string{"c1"}, "unenrolled device with an agent")
		}
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		wantErr(t, s.AddInventorySnapshot(ctx, snapshot("s1", "missing", t0)), core.ErrNotFound, "missing device")
		createDevice(t, s, macDevice("d1", "U1"))
		must(t, s.AddInventorySnapshot(ctx, snapshot("s1", "d1", t0)))
		wantErr(t, s.AddInventorySnapshot(ctx, snapshot("s1", "d1", t0)), core.ErrConflict, "duplicate ID")
	}},
}

func snapIDs(l []core.InventorySnapshot) []string {
	var out []string
	for _, x := range l {
		out = append(out, x.ID)
	}
	return out
}

var auditTests = []test{
	{"AddListRoundTrip", func(t *testing.T, s core.Store) {
		e := auditEvent("e1", t0)
		must(t, s.AddAuditEvent(ctx, e))
		e.Details["k"] = "mutated"
		l, err := s.ListAuditEvents(ctx, core.AuditFilter{})
		must(t, err)
		if len(l) != 1 {
			t.Fatalf("%d events", len(l))
		}
		wantEqual(t, &l[0], auditEvent("e1", t0), "round trip")
		l[0].Details["k"] = "x"
		l, _ = s.ListAuditEvents(ctx, core.AuditFilter{})
		wantEqual(t, &l[0], auditEvent("e1", t0), "after mutating result")

		noDetails := auditEvent("e2", at(time.Second))
		noDetails.Details = nil
		must(t, s.AddAuditEvent(ctx, noDetails))
		l, _ = s.ListAuditEvents(ctx, core.AuditFilter{Page: core.Page{Limit: 1}})
		if l[0].ID != "e2" || len(l[0].Details) != 0 {
			t.Fatalf("got %+v", l[0])
		}
		wantErr(t, s.AddAuditEvent(ctx, auditEvent("e1", t0)), core.ErrConflict, "duplicate ID")
	}},
	{"FiltersOrderingPagination", func(t *testing.T, s core.Store) {
		mk := func(id string, tm time.Time, actor, action, tt, tid string) {
			e := &core.AuditEvent{ID: id, Time: tm, Actor: actor, Action: action, TargetType: tt, TargetID: tid}
			must(t, s.AddAuditEvent(ctx, e))
		}
		mk("e1", at(1*time.Minute), "admin", "device.enrolled", "device", "d1")
		mk("e2", at(2*time.Minute), "system", "command.queued", "command", "c1")
		mk("e4", at(3*time.Minute), "admin", "command.queued", "command", "c2")
		mk("e3", at(3*time.Minute), "api:t1", "device.deleted", "device", "d1")
		mk("e5", at(4*time.Minute), "admin", "profile.created", "profile", "p1")
		cases := []struct {
			f    core.AuditFilter
			want []string
		}{
			{core.AuditFilter{}, []string{"e5", "e3", "e4", "e2", "e1"}},
			{core.AuditFilter{TargetType: "device"}, []string{"e3", "e1"}},
			{core.AuditFilter{TargetType: "device", TargetID: "d1"}, []string{"e3", "e1"}},
			{core.AuditFilter{TargetID: "c2"}, []string{"e4"}},
			{core.AuditFilter{Actor: "admin"}, []string{"e5", "e4", "e1"}},
			{core.AuditFilter{Action: "command.queued"}, []string{"e4", "e2"}},
			{core.AuditFilter{Actor: "admin", Action: "command.queued"}, []string{"e4"}},
			{core.AuditFilter{Since: ptime(at(3 * time.Minute))}, []string{"e5", "e3", "e4"}}, // inclusive
			{core.AuditFilter{Since: ptime(at(10 * time.Minute))}, nil},
			{core.AuditFilter{Page: core.Page{Limit: 2, Offset: 1}}, []string{"e3", "e4"}},
			{core.AuditFilter{Actor: "nobody"}, nil},
		}
		for i, c := range cases {
			l, err := s.ListAuditEvents(ctx, c.f)
			must(t, err)
			ids := make([]string, 0, len(l))
			for _, e := range l {
				ids = append(ids, e.ID)
			}
			wantIDs(t, ids, c.want, "audit case "+itoa(i))
		}
	}},
}

var apiTokenTests = []test{
	{"CreateGetList", func(t *testing.T, s core.Store) {
		tok := apiToken("t1", "ci")
		must(t, s.CreateAPIToken(ctx, tok))
		*tok.ExpiresAt = t0
		got, err := s.GetAPITokenByHash(ctx, apiToken("t1", "ci").TokenHash)
		must(t, err)
		wantEqual(t, got, apiToken("t1", "ci"), "GetAPITokenByHash")
		*got.ExpiresAt = t0
		got, _ = s.GetAPITokenByHash(ctx, apiToken("t1", "ci").TokenHash)
		wantEqual(t, got, apiToken("t1", "ci"), "after mutating result")

		noExp := apiToken("t2", "noexp")
		noExp.ExpiresAt = nil
		noExp.CreatedAt = at(time.Minute)
		must(t, s.CreateAPIToken(ctx, noExp))
		tie := apiToken("t0", "tie")
		tie.CreatedAt = at(time.Minute)
		must(t, s.CreateAPIToken(ctx, tie))
		l, err := s.ListAPITokens(ctx, core.Page{})
		must(t, err)
		ids := []string{}
		for _, x := range l {
			ids = append(ids, x.ID)
		}
		wantIDs(t, ids, []string{"t0", "t2", "t1"}, "ListAPITokens")
		if l[1].ExpiresAt != nil {
			t.Fatal("ExpiresAt should be nil")
		}
		l, _ = s.ListAPITokens(ctx, core.Page{Limit: 1, Offset: 2})
		if len(l) != 1 || l[0].ID != "t1" {
			t.Fatalf("page: %+v", l)
		}
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		_, err := s.GetAPITokenByHash(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetAPITokenByHash")
		wantErr(t, s.RevokeAPIToken(ctx, "nope", t0), core.ErrNotFound, "RevokeAPIToken")
		wantErr(t, s.TouchAPIToken(ctx, "nope", t0), core.ErrNotFound, "TouchAPIToken")
		must(t, s.CreateAPIToken(ctx, apiToken("t1", "ci")))
		dup := apiToken("t2", "ci")
		wantErr(t, s.CreateAPIToken(ctx, dup), core.ErrConflict, "duplicate name")
		dup = apiToken("t3", "other")
		dup.TokenHash = apiToken("t1", "ci").TokenHash
		wantErr(t, s.CreateAPIToken(ctx, dup), core.ErrConflict, "duplicate hash")
		dup = apiToken("t1", "third")
		wantErr(t, s.CreateAPIToken(ctx, dup), core.ErrConflict, "duplicate ID")
	}},
	{"RevokeTouch", func(t *testing.T, s core.Store) {
		must(t, s.CreateAPIToken(ctx, apiToken("t1", "ci")))
		hash := apiToken("t1", "ci").TokenHash
		must(t, s.TouchAPIToken(ctx, "t1", at(time.Minute)))
		must(t, s.TouchAPIToken(ctx, "t1", at(2*time.Minute)))
		must(t, s.RevokeAPIToken(ctx, "t1", at(time.Hour)))
		must(t, s.RevokeAPIToken(ctx, "t1", at(2*time.Hour)))
		got, err := s.GetAPITokenByHash(ctx, hash)
		must(t, err)
		want := apiToken("t1", "ci")
		want.LastUsedAt = ptime(at(2 * time.Minute))
		want.RevokedAt = ptime(at(time.Hour))
		wantEqual(t, got, want, "after touch+revoke")
	}},
}

var lifecycleTests = []test{
	{"Ping", func(t *testing.T, s core.Store) {
		must(t, s.Ping(ctx))
	}},
}
