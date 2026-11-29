package storetest

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var profileTests = []test{
	{"CreateGetRoundTrip", func(t *testing.T, s core.Store) {
		mp := macProfile("p1", "wifi")
		must(t, s.CreateProfile(ctx, mp))
		mp.MobileConfig[0] = 'X'
		got, err := s.GetProfile(ctx, "p1")
		must(t, err)
		wantEqual(t, got, macProfile("p1", "wifi"), "macOS profile")
		got.MobileConfig[1] = 'X'
		got, _ = s.GetProfile(ctx, "p1")
		wantEqual(t, got, macProfile("p1", "wifi"), "after mutating result")

		wp := winProfile("p2", "pw")
		must(t, s.CreateProfile(ctx, wp))
		wp.WindowsItems[0].Data = "mutated"
		got, err = s.GetProfile(ctx, "p2")
		must(t, err)
		wantEqual(t, got, winProfile("p2", "pw"), "windows profile")
		got.WindowsItems[1].LocURI = "mutated"
		got, _ = s.GetProfile(ctx, "p2")
		wantEqual(t, got, winProfile("p2", "pw"), "after mutating result")
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		_, err := s.GetProfile(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetProfile")
		wantErr(t, s.UpdateProfile(ctx, macProfile("nope", "x")), core.ErrNotFound, "UpdateProfile")
		wantErr(t, s.DeleteProfile(ctx, "nope"), core.ErrNotFound, "DeleteProfile")

		must(t, s.CreateProfile(ctx, macProfile("p1", "same")))
		wantErr(t, s.CreateProfile(ctx, macProfile("p2", "same")), core.ErrConflict, "duplicate (platform, name)")
		wantErr(t, s.CreateProfile(ctx, macProfile("p1", "other")), core.ErrConflict, "duplicate ID")
		must(t, s.CreateProfile(ctx, winProfile("p3", "same"))) // other platform OK
	}},
	{"Update", func(t *testing.T, s core.Store) {
		must(t, s.CreateProfile(ctx, macProfile("p1", "a")))
		must(t, s.CreateProfile(ctx, macProfile("p2", "b")))
		u := macProfile("p1", "a2")
		u.Description = "new"
		u.Identifier = "com.example.new"
		u.MobileConfig = []byte("new")
		u.Version = 2
		u.UpdatedAt = at(time.Hour)
		u.CreatedAt = at(5 * time.Hour) // ignored
		must(t, s.UpdateProfile(ctx, u))
		got, err := s.GetProfile(ctx, "p1")
		must(t, err)
		want := macProfile("p1", "a2")
		want.Description = "new"
		want.Identifier = "com.example.new"
		want.MobileConfig = []byte("new")
		want.Version = 2
		want.UpdatedAt = at(time.Hour)
		wantEqual(t, got, want, "after UpdateProfile")

		wantErr(t, s.UpdateProfile(ctx, macProfile("p2", "a2")), core.ErrConflict, "rename onto existing name")
		got, _ = s.GetProfile(ctx, "p2")
		wantEqual(t, got, macProfile("p2", "b"), "unchanged after failed update")

		must(t, s.CreateProfile(ctx, winProfile("w1", "w")))
		uw := winProfile("w1", "w")
		uw.WindowsItems = uw.WindowsItems[:1]
		uw.Version = 3
		must(t, s.UpdateProfile(ctx, uw))
		got, _ = s.GetProfile(ctx, "w1")
		if len(got.WindowsItems) != 1 || got.Version != 3 {
			t.Fatalf("windows update: %+v", got)
		}
	}},
	{"List", func(t *testing.T, s core.Store) {
		for _, p := range []*core.Profile{
			macProfile("1", "charlie"), macProfile("2", "alpha"), winProfile("3", "bravo"), winProfile("4", "alpha"),
		} {
			must(t, s.CreateProfile(ctx, p))
		}
		l, err := s.ListProfiles(ctx, core.ProfileFilter{})
		must(t, err)
		names := profileNames(l)
		// Name ascending; equal names across platforms may come in any order.
		if len(names) != 4 || names[0] != "alpha" || names[1] != "alpha" || names[2] != "bravo" || names[3] != "charlie" {
			t.Fatalf("ListProfiles order %v", names)
		}
		l, err = s.ListProfiles(ctx, core.ProfileFilter{Platform: core.PlatformMacOS})
		must(t, err)
		wantIDs(t, profileIDs(l), []string{"2", "1"}, "macOS profiles")
		wantEqual(t, &l[0], macProfile("2", "alpha"), "listed profile")
		l, err = s.ListProfiles(ctx, core.ProfileFilter{Platform: core.PlatformWindows, Page: core.Page{Limit: 1, Offset: 1}})
		must(t, err)
		wantIDs(t, profileIDs(l), []string{"3"}, "windows page 2")
		l, err = s.ListProfiles(ctx, core.ProfileFilter{Page: core.Page{Offset: 10}})
		must(t, err)
		wantIDs(t, profileIDs(l), nil, "past end")
	}},
	{"DeleteCascadesAssignments", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		must(t, s.CreateProfile(ctx, macProfile("p1", "a")))
		must(t, s.CreateProfile(ctx, macProfile("p2", "b")))
		must(t, s.CreateAssignment(ctx, assignment("p1", "d1", t0)))
		must(t, s.CreateAssignment(ctx, assignment("p2", "d1", t0)))
		c := command("c1", "d1")
		c.ProfileID = "p1"
		must(t, s.CreateCommand(ctx, c))

		must(t, s.DeleteProfile(ctx, "p1"))
		_, err := s.GetProfile(ctx, "p1")
		wantErr(t, err, core.ErrNotFound, "GetProfile after delete")
		_, err = s.GetAssignment(ctx, "p1", "d1")
		wantErr(t, err, core.ErrNotFound, "assignment cascaded")
		l, _ := s.ListAssignments(ctx, core.AssignmentFilter{DeviceID: "d1"})
		if len(l) != 1 || l[0].ProfileID != "p2" {
			t.Fatalf("remaining assignments: %+v", l)
		}
		// Commands are kept.
		got, err := s.GetCommand(ctx, "c1")
		must(t, err)
		if got.ProfileID != "p1" {
			t.Fatal("command ProfileID changed")
		}
		// Name is free again.
		must(t, s.CreateProfile(ctx, macProfile("p1b", "a")))
	}},
}

func profileIDs(l []core.Profile) []string {
	var out []string
	for _, p := range l {
		out = append(out, p.ID)
	}
	return out
}

func profileNames(l []core.Profile) []string {
	var out []string
	for _, p := range l {
		out = append(out, p.Name)
	}
	return out
}

var assignmentTests = []test{
	{"CreateGetUpdateDelete", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		must(t, s.CreateProfile(ctx, macProfile("p1", "a")))
		a := assignment("p1", "d1", t0)
		a.LastCommandID = "c1"
		must(t, s.CreateAssignment(ctx, a))
		a.Status = core.AssignmentFailed
		got, err := s.GetAssignment(ctx, "p1", "d1")
		must(t, err)
		want := assignment("p1", "d1", t0)
		want.LastCommandID = "c1"
		wantEqual(t, got, want, "GetAssignment")

		// Duplicate create is a conflict and leaves the original intact.
		dup := assignment("p1", "d1", at(time.Hour))
		dup.Status = core.AssignmentInstalled
		wantErr(t, s.CreateAssignment(ctx, dup), core.ErrConflict, "duplicate assignment")
		got, _ = s.GetAssignment(ctx, "p1", "d1")
		wantEqual(t, got, want, "after duplicate create")

		u := assignment("p1", "d1", at(9*time.Hour)) // CreatedAt ignored
		u.Status = core.AssignmentInstalled
		u.InstalledVersion = 3
		u.LastCommandID = "c2"
		u.UpdatedAt = at(time.Hour)
		must(t, s.UpdateAssignment(ctx, u))
		got, _ = s.GetAssignment(ctx, "p1", "d1")
		want.Status = core.AssignmentInstalled
		want.InstalledVersion = 3
		want.LastCommandID = "c2"
		want.UpdatedAt = at(time.Hour)
		wantEqual(t, got, want, "after UpdateAssignment")
		got.Status = core.AssignmentPending
		got2, _ := s.GetAssignment(ctx, "p1", "d1")
		wantEqual(t, got2, want, "after mutating result")

		must(t, s.DeleteAssignment(ctx, "p1", "d1"))
		_, err = s.GetAssignment(ctx, "p1", "d1")
		wantErr(t, err, core.ErrNotFound, "after delete")
		wantErr(t, s.DeleteAssignment(ctx, "p1", "d1"), core.ErrNotFound, "delete twice")
		// Re-assigning after delete works.
		must(t, s.CreateAssignment(ctx, assignment("p1", "d1", t0)))
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		must(t, s.CreateProfile(ctx, macProfile("p1", "a")))
		wantErr(t, s.CreateAssignment(ctx, assignment("missing", "d1", t0)), core.ErrNotFound, "missing profile")
		wantErr(t, s.CreateAssignment(ctx, assignment("p1", "missing", t0)), core.ErrNotFound, "missing device")
		_, err := s.GetAssignment(ctx, "p1", "d1")
		wantErr(t, err, core.ErrNotFound, "GetAssignment")
		wantErr(t, s.UpdateAssignment(ctx, assignment("p1", "d1", t0)), core.ErrNotFound, "UpdateAssignment")
		wantErr(t, s.DeleteAssignment(ctx, "p1", "d1"), core.ErrNotFound, "DeleteAssignment")
	}},
	{"List", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		for _, p := range []string{"p1", "p2", "p3"} {
			must(t, s.CreateProfile(ctx, macProfile(p, p)))
		}
		must(t, s.CreateAssignment(ctx, assignment("p3", "d1", at(1*time.Minute))))
		must(t, s.CreateAssignment(ctx, assignment("p1", "d1", at(3*time.Minute))))
		must(t, s.CreateAssignment(ctx, assignment("p2", "d1", at(2*time.Minute))))
		must(t, s.CreateAssignment(ctx, assignment("p1", "d2", at(0))))
		l, err := s.ListAssignments(ctx, core.AssignmentFilter{DeviceID: "d1"})
		must(t, err)
		wantIDs(t, assignmentKeys(l), []string{"p3/d1", "p2/d1", "p1/d1"}, "by device (CreatedAt asc)")
		l, err = s.ListAssignments(ctx, core.AssignmentFilter{ProfileID: "p1"})
		must(t, err)
		wantIDs(t, assignmentKeys(l), []string{"p1/d2", "p1/d1"}, "by profile")
		l, err = s.ListAssignments(ctx, core.AssignmentFilter{ProfileID: "p1", DeviceID: "d1"})
		must(t, err)
		wantIDs(t, assignmentKeys(l), []string{"p1/d1"}, "both")
		wantEqual(t, &l[0], assignment("p1", "d1", at(3*time.Minute)), "listed assignment")
		l, err = s.ListAssignments(ctx, core.AssignmentFilter{DeviceID: "nobody"})
		must(t, err)
		wantIDs(t, assignmentKeys(l), nil, "none")
	}},
}

func assignmentKeys(l []core.Assignment) []string {
	var out []string
	for _, a := range l {
		out = append(out, a.ProfileID+"/"+a.DeviceID)
	}
	return out
}
