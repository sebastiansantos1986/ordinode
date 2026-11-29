package storetest

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var deviceTests = []test{
	{"CreateGetRoundTripMacOS", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "UDID-1"))
		got, err := s.GetDevice(ctx, "d1")
		must(t, err)
		wantEqual(t, got, macDevice("d1", "UDID-1"), "GetDevice")
	}},
	{"CreateGetRoundTripWindows", func(t *testing.T, s core.Store) {
		createDevice(t, s, winDevice("w1", "WinDevID-1"))
		got, err := s.GetDevice(ctx, "w1")
		must(t, err)
		wantEqual(t, got, winDevice("w1", "WinDevID-1"), "GetDevice")
	}},
	{"MinimalDeviceRoundTrip", func(t *testing.T, s core.Store) {
		d := &core.Device{ID: "m", Platform: core.PlatformMacOS, Status: core.DeviceStatusPending,
			Identifier: "X", CreatedAt: t0, UpdatedAt: t0}
		createDevice(t, s, d)
		got, err := s.GetDevice(ctx, "m")
		must(t, err)
		if got.EnrolledAt != nil || got.LastSeenAt != nil {
			t.Fatalf("optional times should be nil: %+v", got)
		}
		if got.Apple == nil {
			t.Fatal("Apple must be non-nil for macOS device")
		}
		if got.Apple.TokenUpdatedAt != nil || len(got.Apple.Token) != 0 || len(got.Apple.UnlockToken) != 0 || got.Apple.PushMagic != "" {
			t.Fatalf("Apple state should be zero: %+v", got.Apple)
		}
	}},
	{"SubStructsFollowPlatform", func(t *testing.T, s core.Store) {
		m := macDevice("m", "U1")
		m.Apple = nil
		m.Windows = &core.WindowsDeviceState{HWDevID: "bogus"}
		createDevice(t, s, m)
		w := winDevice("w", "W1")
		w.Windows = nil
		w.Apple = &core.AppleDeviceState{UDID: "bogus", Token: []byte{1}}
		createDevice(t, s, w)

		gm, err := s.GetDevice(ctx, "m")
		must(t, err)
		if gm.Apple == nil || gm.Windows != nil {
			t.Fatalf("macOS device: Apple=%v Windows=%v; want non-nil/nil", gm.Apple, gm.Windows)
		}
		wantEqual(t, *gm.Apple, core.AppleDeviceState{}, "macOS Apple state")
		gw, err := s.GetDevice(ctx, "w")
		must(t, err)
		if gw.Windows == nil || gw.Apple != nil {
			t.Fatalf("windows device: Apple=%v Windows=%v; want nil/non-nil", gw.Apple, gw.Windows)
		}
		wantEqual(t, *gw.Windows, core.WindowsDeviceState{}, "windows state")

		// Same rule through the list and lookup paths.
		list, err := s.ListDevices(ctx, core.DeviceFilter{})
		must(t, err)
		for _, d := range list {
			if (d.Apple != nil) != (d.Platform == core.PlatformMacOS) || (d.Windows != nil) != (d.Platform == core.PlatformWindows) {
				t.Fatalf("ListDevices: sub-structs do not follow platform for %s", d.ID)
			}
		}
		byFP, err := s.GetDeviceByCertFingerprint(ctx, "fp-w")
		must(t, err)
		if byFP.Windows == nil || byFP.Apple != nil {
			t.Fatal("GetDeviceByCertFingerprint: sub-structs do not follow platform")
		}
	}},
	{"TimesReturnedInUTC", func(t *testing.T, s core.Store) {
		zone := time.FixedZone("UTC+5", 5*3600)
		d := macDevice("d", "U")
		d.CreatedAt = t0.In(zone)
		d.UpdatedAt = t0.In(zone)
		d.EnrolledAt = ptime(t0.In(zone))
		d.Apple.TokenUpdatedAt = ptime(t0.In(zone))
		createDevice(t, s, d)
		got, err := s.GetDevice(ctx, "d")
		must(t, err)
		want := macDevice("d", "U")
		want.EnrolledAt = ptime(t0)
		want.UpdatedAt = t0
		want.Apple.TokenUpdatedAt = ptime(t0)
		wantEqual(t, got, want, "GetDevice") // diff also checks Location == UTC
	}},
	{"GetMissing", func(t *testing.T, s core.Store) {
		_, err := s.GetDevice(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetDevice")
		_, err = s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "nope")
		wantErr(t, err, core.ErrNotFound, "GetDeviceByIdentifier")
		_, err = s.GetDeviceByCertFingerprint(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetDeviceByCertFingerprint")
	}},
	{"DuplicateID", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d", "U1"))
		d := macDevice("d", "U2")
		d.CertFingerprint = "other"
		wantErr(t, s.CreateDevice(ctx, d), core.ErrConflict, "CreateDevice duplicate ID")
	}},
	{"DuplicateIdentifier", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		d := macDevice("d2", "U1")
		wantErr(t, s.CreateDevice(ctx, d), core.ErrConflict, "CreateDevice duplicate (platform, identifier)")
		// Same identifier on the other platform is fine.
		createDevice(t, s, winDevice("w1", "U1"))
		// Failed create must not have stored anything.
		_, err := s.GetDevice(ctx, "d2")
		wantErr(t, err, core.ErrNotFound, "GetDevice after failed create")
	}},
	{"WindowsIdentifierCaseInsensitive", func(t *testing.T, s core.Store) {
		createDevice(t, s, winDevice("w1", "AbCdEf-0123"))
		got, err := s.GetDeviceByIdentifier(ctx, core.PlatformWindows, "abcdef-0123")
		must(t, err)
		if got.ID != "w1" || got.Identifier != "AbCdEf-0123" {
			t.Fatalf("got %s/%q; want w1 with identifier stored as received", got.ID, got.Identifier)
		}
		got, err = s.GetDeviceByIdentifier(ctx, core.PlatformWindows, "ABCDEF-0123")
		must(t, err)
		if got.ID != "w1" {
			t.Fatalf("got %s", got.ID)
		}
		wantErr(t, s.CreateDevice(ctx, winDevice("w2", "ABCDEF-0123")), core.ErrConflict, "CreateDevice case variant")
		_, err = s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "AbCdEf-0123")
		wantErr(t, err, core.ErrNotFound, "lookup on other platform")
	}},
	{"MacOSIdentifierExactLookup", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "UDID-ABC"))
		got, err := s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "UDID-ABC")
		must(t, err)
		wantEqual(t, got, macDevice("d1", "UDID-ABC"), "GetDeviceByIdentifier")
		_, err = s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "udid-abc")
		wantErr(t, err, core.ErrNotFound, "macOS lookup is exact")
		_, err = s.GetDeviceByIdentifier(ctx, core.PlatformWindows, "UDID-ABC")
		wantErr(t, err, core.ErrNotFound, "lookup on other platform")
	}},
	{"CertFingerprint", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		got, err := s.GetDeviceByCertFingerprint(ctx, "fp-d1")
		must(t, err)
		if got.ID != "d1" {
			t.Fatalf("got %s", got.ID)
		}
		_, err = s.GetDeviceByCertFingerprint(ctx, "FP-D1")
		wantErr(t, err, core.ErrNotFound, "fingerprint lookup is exact")

		dup := macDevice("d2", "U2")
		dup.CertFingerprint = "fp-d1"
		wantErr(t, s.CreateDevice(ctx, dup), core.ErrConflict, "duplicate fingerprint")

		// Empty fingerprints are not unique and never match.
		for _, id := range []string{"e1", "e2"} {
			d := macDevice(id, "U-"+id)
			d.CertFingerprint = ""
			createDevice(t, s, d)
		}
		_, err = s.GetDeviceByCertFingerprint(ctx, "")
		wantErr(t, err, core.ErrNotFound, "empty fingerprint lookup")
	}},
	{"Update", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		u := macDevice("d1", "U1-new")
		u.Status = core.DeviceStatusUnenrolled
		u.SerialNumber = "S"
		u.DeviceName = "N"
		u.Model = "M"
		u.OSVersion = "15.0"
		u.EnrollmentTokenID = "tok2"
		u.CertFingerprint = "fp-new"
		u.Apple = &core.AppleDeviceState{UDID: "U1-new", Topic: "t2", Token: []byte{9}, PushMagic: "pm2"}
		u.EnrolledAt = nil
		u.LastSeenAt = ptime(at(time.Hour))
		u.UpdatedAt = at(time.Hour)
		must(t, s.UpdateDevice(ctx, u))
		got, err := s.GetDevice(ctx, "d1")
		must(t, err)
		want := macDevice("d1", "U1-new")
		want.Status = core.DeviceStatusUnenrolled
		want.SerialNumber, want.DeviceName, want.Model, want.OSVersion = "S", "N", "M", "15.0"
		want.EnrollmentTokenID = "tok2"
		want.CertFingerprint = "fp-new"
		want.Apple = &core.AppleDeviceState{UDID: "U1-new", Topic: "t2", Token: []byte{9}, PushMagic: "pm2"}
		want.EnrolledAt = nil
		want.LastSeenAt = ptime(at(time.Hour))
		want.UpdatedAt = at(time.Hour)
		wantEqual(t, got, want, "after UpdateDevice")

		// Lookups follow the new values.
		if _, err := s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "U1-new"); err != nil {
			t.Fatalf("lookup by new identifier: %v", err)
		}
		_, err = s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "U1")
		wantErr(t, err, core.ErrNotFound, "lookup by old identifier")
		if _, err := s.GetDeviceByCertFingerprint(ctx, "fp-new"); err != nil {
			t.Fatalf("lookup by new fingerprint: %v", err)
		}
		_, err = s.GetDeviceByCertFingerprint(ctx, "fp-d1")
		wantErr(t, err, core.ErrNotFound, "lookup by old fingerprint")
	}},
	{"UpdateMissing", func(t *testing.T, s core.Store) {
		wantErr(t, s.UpdateDevice(ctx, macDevice("nope", "U")), core.ErrNotFound, "UpdateDevice")
	}},
	{"UpdateUniqueness", func(t *testing.T, s core.Store) {
		createDevice(t, s, winDevice("w1", "ID-1"))
		createDevice(t, s, winDevice("w2", "ID-2"))
		u := winDevice("w2", "id-1")
		wantErr(t, s.UpdateDevice(ctx, u), core.ErrConflict, "UpdateDevice identifier collision")
		u = winDevice("w2", "ID-2")
		u.CertFingerprint = "fp-w1"
		wantErr(t, s.UpdateDevice(ctx, u), core.ErrConflict, "UpdateDevice fingerprint collision")
		// Unchanged after failed updates.
		got, err := s.GetDevice(ctx, "w2")
		must(t, err)
		wantEqual(t, got, winDevice("w2", "ID-2"), "after failed updates")
		// Re-saving a device with its own identifier/fingerprint is fine,
		// including a case change of a Windows identifier.
		must(t, s.UpdateDevice(ctx, winDevice("w2", "id-2")))
	}},
	{"Touch", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		must(t, s.TouchDevice(ctx, "d1", at(time.Hour)))
		got, err := s.GetDevice(ctx, "d1")
		must(t, err)
		want := macDevice("d1", "U1")
		want.LastSeenAt = ptime(at(time.Hour))
		wantEqual(t, got, want, "after TouchDevice")
		wantErr(t, s.TouchDevice(ctx, "nope", t0), core.ErrNotFound, "TouchDevice")
	}},
	{"ListOrderingAndPagination", func(t *testing.T, s core.Store) {
		// CreatedAt descending, then ID ascending.
		for i, id := range []string{"c", "a", "b", "d", "e"} {
			d := macDevice(id, "U-"+id)
			switch id {
			case "a", "b", "c":
				d.CreatedAt = at(time.Hour) // tie
			default:
				d.CreatedAt = at(time.Duration(i) * time.Minute)
			}
			createDevice(t, s, d)
		}
		// d at +3m, e at +4m
		list, err := s.ListDevices(ctx, core.DeviceFilter{})
		must(t, err)
		wantIDs(t, deviceIDs(list), []string{"a", "b", "c", "e", "d"}, "ListDevices order")

		list, err = s.ListDevices(ctx, core.DeviceFilter{Page: core.Page{Limit: 2}})
		must(t, err)
		wantIDs(t, deviceIDs(list), []string{"a", "b"}, "page 1")
		list, err = s.ListDevices(ctx, core.DeviceFilter{Page: core.Page{Limit: 2, Offset: 2}})
		must(t, err)
		wantIDs(t, deviceIDs(list), []string{"c", "e"}, "page 2")
		list, err = s.ListDevices(ctx, core.DeviceFilter{Page: core.Page{Limit: 2, Offset: 4}})
		must(t, err)
		wantIDs(t, deviceIDs(list), []string{"d"}, "page 3")
		list, err = s.ListDevices(ctx, core.DeviceFilter{Page: core.Page{Limit: 2, Offset: 10}})
		must(t, err)
		wantIDs(t, deviceIDs(list), nil, "past the end")
		list, err = s.ListDevices(ctx, core.DeviceFilter{Page: core.Page{Limit: -1, Offset: -5}})
		must(t, err)
		wantIDs(t, deviceIDs(list), []string{"a", "b", "c", "e", "d"}, "normalized page")
	}},
	{"ListFilters", func(t *testing.T, s core.Store) {
		a := macDevice("a", "UDID-AAA")
		a.DeviceName = "Alice's MacBook"
		a.SerialNumber = "SER-111"
		a.CreatedAt = at(3 * time.Second)
		b := macDevice("b", "UDID-BBB")
		b.DeviceName = "Bob"
		b.SerialNumber = "ser-222"
		b.Status = core.DeviceStatusPending
		b.CreatedAt = at(2 * time.Second)
		w := winDevice("w", "WIN-ccc")
		w.DeviceName = "DESKTOP-X"
		w.SerialNumber = "Z"
		w.CreatedAt = at(1 * time.Second)
		for _, d := range []*core.Device{a, b, w} {
			createDevice(t, s, d)
		}
		cases := []struct {
			f    core.DeviceFilter
			want []string
		}{
			{core.DeviceFilter{}, []string{"a", "b", "w"}},
			{core.DeviceFilter{Platform: core.PlatformMacOS}, []string{"a", "b"}},
			{core.DeviceFilter{Platform: core.PlatformWindows}, []string{"w"}},
			{core.DeviceFilter{Status: core.DeviceStatusPending}, []string{"b"}},
			{core.DeviceFilter{Status: core.DeviceStatusUnenrolled}, nil},
			{core.DeviceFilter{Search: "macbook"}, []string{"a"}},   // name
			{core.DeviceFilter{Search: "SER-2"}, []string{"b"}},     // serial, case-insensitive
			{core.DeviceFilter{Search: "ser-"}, []string{"a", "b"}}, // serial
			{core.DeviceFilter{Search: "win-C"}, []string{"w"}},     // identifier
			{core.DeviceFilter{Search: "udid"}, []string{"a", "b"}},
			{core.DeviceFilter{Search: "'"}, []string{"a"}}, // quote is literal
			{core.DeviceFilter{Search: "%"}, nil},           // no wildcard semantics
			{core.DeviceFilter{Search: "_"}, nil},
			{core.DeviceFilter{Search: "nothing"}, nil},
			{core.DeviceFilter{Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled, Search: "a"}, []string{"a"}},
			{core.DeviceFilter{Platform: core.PlatformMacOS, Page: core.Page{Limit: 1, Offset: 1}}, []string{"b"}},
		}
		for i, c := range cases {
			list, err := s.ListDevices(ctx, c.f)
			must(t, err)
			wantIDs(t, deviceIDs(list), c.want, "filter case "+itoa(i))
		}
	}},
	{"DeleteCascades", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		must(t, s.CreateProfile(ctx, macProfile("p1", "prof")))
		for _, dev := range []string{"d1", "d2"} {
			must(t, s.CreateCommand(ctx, command("cmd-"+dev, dev)))
			must(t, s.CreateAssignment(ctx, assignment("p1", dev, t0)))
			must(t, s.CreateEnrollment(ctx, &core.Enrollment{ID: "en-" + dev, DeviceID: dev, Platform: core.PlatformMacOS, StartedAt: t0}))
			must(t, s.AddInventorySnapshot(ctx, snapshot("snap-"+dev, dev, t0)))
			must(t, s.CreateCertificate(ctx, certificate("serial-"+dev, dev)))
		}
		must(t, s.AddAuditEvent(ctx, auditEvent("ev1", t0)))

		must(t, s.DeleteDevice(ctx, "d1"))
		_, err := s.GetDevice(ctx, "d1")
		wantErr(t, err, core.ErrNotFound, "GetDevice after delete")
		_, err = s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "U1")
		wantErr(t, err, core.ErrNotFound, "GetDeviceByIdentifier after delete")
		_, err = s.GetDeviceByCertFingerprint(ctx, "fp-d1")
		wantErr(t, err, core.ErrNotFound, "GetDeviceByCertFingerprint after delete")
		_, err = s.GetCommand(ctx, "cmd-d1")
		wantErr(t, err, core.ErrNotFound, "command cascaded")
		cmds, err := s.ListCommands(ctx, core.CommandFilter{DeviceID: "d1"})
		must(t, err)
		if len(cmds) != 0 {
			t.Fatalf("commands of deleted device still listed: %d", len(cmds))
		}
		_, err = s.GetAssignment(ctx, "p1", "d1")
		wantErr(t, err, core.ErrNotFound, "assignment cascaded")
		ens, err := s.ListEnrollments(ctx, "d1")
		must(t, err)
		if len(ens) != 0 {
			t.Fatal("enrollments not cascaded")
		}
		snaps, err := s.ListInventorySnapshots(ctx, "d1", core.Page{})
		must(t, err)
		if len(snaps) != 0 {
			t.Fatal("snapshots not cascaded")
		}
		// Certificates and audit are kept.
		c, err := s.GetCertificateBySerial(ctx, "serial-d1")
		must(t, err)
		if c.DeviceID != "d1" {
			t.Fatalf("certificate DeviceID changed to %q", c.DeviceID)
		}
		evs, err := s.ListAuditEvents(ctx, core.AuditFilter{})
		must(t, err)
		if len(evs) != 1 {
			t.Fatalf("audit events: %d", len(evs))
		}
		// The other device is untouched.
		if _, err := s.GetCommand(ctx, "cmd-d2"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetAssignment(ctx, "p1", "d2"); err != nil {
			t.Fatal(err)
		}
		ens, _ = s.ListEnrollments(ctx, "d2")
		snaps, _ = s.ListInventorySnapshots(ctx, "d2", core.Page{})
		if len(ens) != 1 || len(snaps) != 1 {
			t.Fatal("other device's children affected")
		}
		// Identifier and fingerprint are free again.
		createDevice(t, s, macDevice("d1b", "U1"))
		got, err := s.GetDeviceByCertFingerprint(ctx, "fp-d1b")
		must(t, err)
		if got.ID != "d1b" {
			t.Fatal("wrong device")
		}

		wantErr(t, s.DeleteDevice(ctx, "d1"), core.ErrNotFound, "DeleteDevice twice")
	}},
	{"DeepCopy", func(t *testing.T, s core.Store) {
		in := macDevice("d1", "U1")
		must(t, s.CreateDevice(ctx, in))
		// Mutating the caller's value after Create must not affect the store.
		in.DeviceName = "changed"
		in.Apple.Token[0] = 0
		in.Apple.UnlockToken = append(in.Apple.UnlockToken[:0], 9)
		in.Apple.UDID = "changed"
		*in.EnrolledAt = at(99 * time.Hour)
		*in.Apple.TokenUpdatedAt = at(99 * time.Hour)
		got, err := s.GetDevice(ctx, "d1")
		must(t, err)
		wantEqual(t, got, macDevice("d1", "U1"), "after mutating Create input")

		// Mutating returned values must not affect the store.
		got.DeviceName = "x"
		got.Apple.Token[1] = 0
		got.Apple.UnlockToken[0] = 7
		got.Apple.PushMagic = "x"
		*got.EnrolledAt = at(50 * time.Hour)
		*got.LastSeenAt = at(50 * time.Hour)
		*got.Apple.TokenUpdatedAt = at(50 * time.Hour)
		got2, err := s.GetDevice(ctx, "d1")
		must(t, err)
		wantEqual(t, got2, macDevice("d1", "U1"), "after mutating GetDevice result")

		for _, get := range []func() (*core.Device, error){
			func() (*core.Device, error) { return s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "U1") },
			func() (*core.Device, error) { return s.GetDeviceByCertFingerprint(ctx, "fp-d1") },
			func() (*core.Device, error) {
				l, err := s.ListDevices(ctx, core.DeviceFilter{})
				if err != nil || len(l) != 1 {
					t.Fatalf("ListDevices: %v %d", err, len(l))
				}
				return &l[0], nil
			},
		} {
			d, err := get()
			must(t, err)
			d.Apple.Token[2] = 0
			d.Apple.UnlockToken[1] = 0
			*d.EnrolledAt = at(70 * time.Hour)
			d.Apple.UDID = "y"
		}
		got3, err := s.GetDevice(ctx, "d1")
		must(t, err)
		wantEqual(t, got3, macDevice("d1", "U1"), "after mutating lookup/list results")

		// Update input is copied too.
		u := macDevice("d1", "U1")
		must(t, s.UpdateDevice(ctx, u))
		u.Apple.Token[0] = 1
		*u.LastSeenAt = at(80 * time.Hour)
		got4, err := s.GetDevice(ctx, "d1")
		must(t, err)
		wantEqual(t, got4, macDevice("d1", "U1"), "after mutating Update input")

		w := winDevice("w1", "W1")
		must(t, s.CreateDevice(ctx, w))
		w.Windows.HWDevID = "changed"
		gw, err := s.GetDevice(ctx, "w1")
		must(t, err)
		gw.Windows.OSEdition = "changed"
		gw2, err := s.GetDevice(ctx, "w1")
		must(t, err)
		wantEqual(t, gw2, winDevice("w1", "W1"), "windows deep copy")
	}},
}

func deviceIDs(l []core.Device) []string {
	var out []string
	for _, d := range l {
		out = append(out, d.ID)
	}
	return out
}

func itoa(i int) string {
	const digits = "0123456789"
	if i < 10 {
		return digits[i : i+1]
	}
	return itoa(i/10) + digits[i%10:i%10+1]
}
