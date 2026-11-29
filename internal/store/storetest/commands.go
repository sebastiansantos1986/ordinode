package storetest

import (
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var commandTests = []test{
	{"CreateAssignsSeq", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		var last int64
		for i, dev := range []string{"d1", "d2", "d1", "d2", "d1"} {
			c := command("c"+itoa(i), dev)
			c.Seq = 1_000_000 - int64(i) // caller value is ignored
			must(t, s.CreateCommand(ctx, c))
			if c.Seq <= last {
				t.Fatalf("Seq not strictly increasing: %d after %d", c.Seq, last)
			}
			last = c.Seq
			got, err := s.GetCommand(ctx, c.ID)
			must(t, err)
			if got.Seq != c.Seq {
				t.Fatalf("stored Seq %d != assigned %d", got.Seq, c.Seq)
			}
		}
	}},
	{"CreateGetRoundTrip", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, winDevice("w1", "W1"))
		mc := command("m1", "d1")
		mc.ProfileID = "p1"
		mc.Type = core.CommandInstallProfile
		mc.Result = []byte("<result/>")
		mc.ErrorMessage = "err"
		mc.Attempts = 2
		mc.SentAt = ptime(at(time.Minute))
		mc.CompletedAt = ptime(at(2 * time.Minute))
		must(t, s.CreateCommand(ctx, mc))
		want := *mc
		want.SentAt = ptime(at(time.Minute))
		want.CompletedAt = ptime(at(2 * time.Minute))
		want.ApplePayload = append([]byte(nil), mc.ApplePayload...)
		want.Result = []byte("<result/>")
		mc.ApplePayload[0] = 'X'
		mc.Result[0] = 'X'
		*mc.SentAt = t0
		got, err := s.GetCommand(ctx, "m1")
		must(t, err)
		wantEqual(t, got, &want, "GetCommand macOS")

		wc := winCommand("x1", "w1")
		wc.WindowsResults = []core.WindowsOpResult{{LocURI: "./DevInfo/Man", Status: 200, Format: "chr", Data: "Microsoft"}, {LocURI: "./x", Status: 404}}
		must(t, s.CreateCommand(ctx, wc))
		wantW := winCommand("x1", "w1")
		wantW.Seq = wc.Seq
		wantW.WindowsResults = []core.WindowsOpResult{{LocURI: "./DevInfo/Man", Status: 200, Format: "chr", Data: "Microsoft"}, {LocURI: "./x", Status: 404}}
		wc.WindowsOps[0].LocURI = "mutated"
		wc.WindowsResults[0].Data = "mutated"
		got, err = s.GetCommand(ctx, "x1")
		must(t, err)
		wantEqual(t, got, wantW, "GetCommand windows")
		got.WindowsOps[1].Data = "mutated"
		got.WindowsResults[1].Status = 1
		got, _ = s.GetCommand(ctx, "x1")
		wantEqual(t, got, wantW, "after mutating GetCommand result")
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		wantErr(t, s.CreateCommand(ctx, command("c1", "missing")), core.ErrNotFound, "CreateCommand for missing device")
		_, err := s.GetCommand(ctx, "c1")
		wantErr(t, err, core.ErrNotFound, "GetCommand")
		wantErr(t, s.UpdateCommand(ctx, command("c1", "missing")), core.ErrNotFound, "UpdateCommand")
		createDevice(t, s, macDevice("d1", "U1"))
		must(t, s.CreateCommand(ctx, command("c1", "d1")))
		wantErr(t, s.CreateCommand(ctx, command("c1", "d1")), core.ErrConflict, "duplicate command ID")
	}},
	{"Update", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		c := command("c1", "d1")
		c.ProfileID = "p"
		must(t, s.CreateCommand(ctx, c))
		seq := c.Seq

		u := command("c1", "d2") // DeviceID change must be ignored
		u.Seq = seq + 100
		u.Type = core.CommandRestartDevice
		u.Platform = core.PlatformWindows
		u.ProfileID = "other"
		u.CreatedAt = at(time.Hour)
		u.Status = core.CommandAcknowledged
		u.ApplePayload = []byte("new payload")
		u.WindowsOps = []core.WindowsOp{{Verb: core.VerbExec, LocURI: "./a"}}
		u.Result = []byte("result")
		u.WindowsResults = []core.WindowsOpResult{{LocURI: "./a", Status: 202}}
		u.ErrorMessage = "msg"
		u.Attempts = 3
		u.UpdatedAt = at(2 * time.Hour)
		u.SentAt = ptime(at(time.Minute))
		u.CompletedAt = ptime(at(2 * time.Minute))
		must(t, s.UpdateCommand(ctx, u))

		got, err := s.GetCommand(ctx, "c1")
		must(t, err)
		want := command("c1", "d1")
		want.Seq = seq
		want.ProfileID = "p"
		want.Status = core.CommandAcknowledged
		want.ApplePayload = []byte("new payload")
		want.WindowsOps = []core.WindowsOp{{Verb: core.VerbExec, LocURI: "./a"}}
		want.Result = []byte("result")
		want.WindowsResults = []core.WindowsOpResult{{LocURI: "./a", Status: 202}}
		want.ErrorMessage = "msg"
		want.Attempts = 3
		want.UpdatedAt = at(2 * time.Hour)
		want.SentAt = ptime(at(time.Minute))
		want.CompletedAt = ptime(at(2 * time.Minute))
		wantEqual(t, got, want, "after UpdateCommand")

		// Clearing optional fields works.
		u2 := *want
		u2.SentAt, u2.CompletedAt, u2.Result, u2.WindowsOps, u2.WindowsResults, u2.ErrorMessage = nil, nil, nil, nil, nil, ""
		u2.Status = core.CommandQueued
		must(t, s.UpdateCommand(ctx, &u2))
		got, _ = s.GetCommand(ctx, "c1")
		if got.SentAt != nil || got.CompletedAt != nil || len(got.Result) != 0 || len(got.WindowsOps) != 0 || len(got.WindowsResults) != 0 || got.ErrorMessage != "" {
			t.Fatalf("optional fields not cleared: %+v", got)
		}
		// Still listed under the original device.
		l, _ := s.ListCommands(ctx, core.CommandFilter{DeviceID: "d1"})
		if len(l) != 1 {
			t.Fatal("command moved device")
		}
	}},
	{"ListCommands", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		specs := []struct {
			id     string
			dev    string
			typ    core.CommandType
			status core.CommandStatus
		}{
			{"c0", "d1", core.CommandDeviceInformation, core.CommandAcknowledged},
			{"c1", "d1", core.CommandSecurityInfo, core.CommandQueued},
			{"c2", "d2", core.CommandDeviceInformation, core.CommandQueued},
			{"c3", "d1", core.CommandDeviceInformation, core.CommandNotNow},
			{"c4", "d1", core.CommandDeviceLock, core.CommandError},
			{"c5", "d1", core.CommandDeviceInformation, core.CommandSent},
		}
		for _, sp := range specs {
			c := command(sp.id, sp.dev)
			c.Type, c.Status = sp.typ, sp.status
			// CreatedAt deliberately out of order: listing is by Seq.
			c.CreatedAt = at(-time.Duration(len(sp.id)) * time.Hour)
			must(t, s.CreateCommand(ctx, c))
		}
		cases := []struct {
			f    core.CommandFilter
			want []string
		}{
			{core.CommandFilter{}, []string{"c5", "c4", "c3", "c2", "c1", "c0"}},
			{core.CommandFilter{DeviceID: "d1"}, []string{"c5", "c4", "c3", "c1", "c0"}},
			{core.CommandFilter{DeviceID: "d2"}, []string{"c2"}},
			{core.CommandFilter{DeviceID: "none"}, nil},
			{core.CommandFilter{Statuses: []core.CommandStatus{core.CommandQueued}}, []string{"c2", "c1"}},
			{core.CommandFilter{Statuses: []core.CommandStatus{core.CommandQueued, core.CommandSent, core.CommandNotNow}, DeviceID: "d1"}, []string{"c5", "c3", "c1"}},
			{core.CommandFilter{Type: core.CommandDeviceInformation}, []string{"c5", "c3", "c2", "c0"}},
			{core.CommandFilter{Type: core.CommandDeviceInformation, DeviceID: "d1", Statuses: []core.CommandStatus{core.CommandAcknowledged}}, []string{"c0"}},
			{core.CommandFilter{Page: core.Page{Limit: 2}}, []string{"c5", "c4"}},
			{core.CommandFilter{Page: core.Page{Limit: 2, Offset: 2}}, []string{"c3", "c2"}},
			{core.CommandFilter{DeviceID: "d1", Page: core.Page{Limit: 10, Offset: 4}}, []string{"c0"}},
			{core.CommandFilter{Page: core.Page{Offset: 6}}, nil},
		}
		for i, c := range cases {
			l, err := s.ListCommands(ctx, c.f)
			must(t, err)
			wantIDs(t, commandIDs(l), c.want, "ListCommands case "+itoa(i))
		}
	}},
	{"NextCommands", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		statuses := []core.CommandStatus{core.CommandQueued, core.CommandSent, core.CommandNotNow,
			core.CommandAcknowledged, core.CommandQueued, core.CommandCanceled, core.CommandError, core.CommandNotNow}
		for i, st := range statuses {
			c := command("c"+itoa(i), "d1")
			c.Status = st
			c.CreatedAt = at(-time.Duration(i) * time.Minute) // order must come from Seq
			must(t, s.CreateCommand(ctx, c))
			if i == 2 {
				must(t, s.CreateCommand(ctx, command("other", "d2")))
			}
		}
		deliverable := []core.CommandStatus{core.CommandQueued, core.CommandSent, core.CommandNotNow}
		l, err := s.NextCommands(ctx, "d1", deliverable, 10)
		must(t, err)
		wantIDs(t, commandIDs(l), []string{"c0", "c1", "c2", "c4", "c7"}, "deliverable")
		l, err = s.NextCommands(ctx, "d1", deliverable, 2)
		must(t, err)
		wantIDs(t, commandIDs(l), []string{"c0", "c1"}, "limit 2")
		l, err = s.NextCommands(ctx, "d1", deliverable, 0)
		must(t, err)
		wantIDs(t, commandIDs(l), []string{"c0"}, "limit 0 means 1")
		l, err = s.NextCommands(ctx, "d1", deliverable, -3)
		must(t, err)
		wantIDs(t, commandIDs(l), []string{"c0"}, "negative limit means 1")
		l, err = s.NextCommands(ctx, "d1", []core.CommandStatus{core.CommandQueued, core.CommandSent}, 10)
		must(t, err)
		wantIDs(t, commandIDs(l), []string{"c0", "c1", "c4"}, "skip notnow")
		l, err = s.NextCommands(ctx, "d1", []core.CommandStatus{core.CommandNotNow}, 10)
		must(t, err)
		wantIDs(t, commandIDs(l), []string{"c2", "c7"}, "notnow only")
		l, err = s.NextCommands(ctx, "d2", deliverable, 10)
		must(t, err)
		wantIDs(t, commandIDs(l), []string{"other"}, "other device")
		l, err = s.NextCommands(ctx, "nobody", deliverable, 10)
		must(t, err)
		wantIDs(t, commandIDs(l), nil, "unknown device")

		// Full fidelity and copy isolation.
		l, _ = s.NextCommands(ctx, "d1", deliverable, 1)
		want := command("c0", "d1")
		want.Seq = l[0].Seq
		wantEqual(t, &l[0], want, "NextCommands item")
		l[0].ApplePayload[0] = 'X'
		got, _ := s.GetCommand(ctx, "c0")
		wantEqual(t, got, want, "after mutating NextCommands result")

		// Status changes take effect.
		got.Status = core.CommandAcknowledged
		must(t, s.UpdateCommand(ctx, got))
		l, _ = s.NextCommands(ctx, "d1", deliverable, 1)
		wantIDs(t, commandIDs(l), []string{"c1"}, "after ack")
	}},
	{"ConcurrentCreate", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		const n = 40
		var wg sync.WaitGroup
		errs := make(chan error, n)
		seqs := make([]int64, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				c := command("c"+itoa(i), "d1")
				if err := s.CreateCommand(ctx, c); err != nil {
					errs <- err
					return
				}
				seqs[i] = c.Seq
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		for i := 1; i < n; i++ {
			if seqs[i] == seqs[i-1] {
				t.Fatalf("duplicate Seq %d", seqs[i])
			}
		}
		l, err := s.ListCommands(ctx, core.CommandFilter{DeviceID: "d1", Page: core.Page{Limit: n}})
		must(t, err)
		if len(l) != n {
			t.Fatalf("listed %d", len(l))
		}
		for i := 1; i < len(l); i++ {
			if l[i].Seq >= l[i-1].Seq {
				t.Fatal("ListCommands not in Seq descending order")
			}
		}
	}},
}

func commandIDs(l []core.Command) []string {
	var out []string
	for _, c := range l {
		out = append(out, c.ID)
	}
	return out
}
