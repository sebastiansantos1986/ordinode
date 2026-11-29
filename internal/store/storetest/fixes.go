package storetest

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Cases added with migration 0002 (unenrolling status, re-enroll approval,
// macOS case-sensitive identifiers, conditional command updates, profile
// filter, token release).
func init() {
	deviceTests = append(deviceTests,
		test{"MacOSIdentifierCaseSensitiveUnique", func(t *testing.T, s core.Store) {
			createDevice(t, s, macDevice("d1", "udid-abc"))
			// A case variant is a different macOS device.
			createDevice(t, s, macDevice("d2", "UDID-ABC"))
			got, err := s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "UDID-ABC")
			must(t, err)
			if got.ID != "d2" {
				t.Fatalf("got %s, want d2", got.ID)
			}
			got, err = s.GetDeviceByIdentifier(ctx, core.PlatformMacOS, "udid-abc")
			must(t, err)
			if got.ID != "d1" {
				t.Fatalf("got %s, want d1", got.ID)
			}
			wantErr(t, s.CreateDevice(ctx, macDevice("d3", "udid-abc")), core.ErrConflict, "exact duplicate")
			// Update to a case variant of another macOS device is allowed,
			// to an exact duplicate is not.
			d := macDevice("d2", "udid-abc")
			wantErr(t, s.UpdateDevice(ctx, d), core.ErrConflict, "update to duplicate")
		}},
		test{"UnenrollingAndReenrollFieldsRoundTrip", func(t *testing.T, s core.Store) {
			d := macDevice("d1", "U1")
			createDevice(t, s, d)
			d.Status = core.DeviceStatusUnenrolling
			d.UnenrollRequestedAt = ptime(at(time.Hour))
			d.UnenrollReason = "admin"
			d.ReenrollAllowedUntil = ptime(at(2 * time.Hour))
			d.UpdatedAt = at(time.Hour)
			must(t, s.UpdateDevice(ctx, d))
			got, err := s.GetDevice(ctx, "d1")
			must(t, err)
			wantEqual(t, got, d, "GetDevice")
			list, err := s.ListDevices(ctx, core.DeviceFilter{Status: core.DeviceStatusUnenrolling})
			must(t, err)
			wantIDs(t, deviceIDs(list), []string{"d1"}, "list unenrolling")
			d.UnenrollRequestedAt, d.UnenrollReason, d.ReenrollAllowedUntil = nil, "", nil
			d.Status = core.DeviceStatusUnenrolled
			must(t, s.UpdateDevice(ctx, d))
			got, err = s.GetDevice(ctx, "d1")
			must(t, err)
			wantEqual(t, got, d, "GetDevice after clearing")
			w := winDevice("w1", "W1")
			w.ReenrollAllowedUntil = ptime(at(time.Minute))
			createDevice(t, s, w)
			gw, err := s.GetDevice(ctx, "w1")
			must(t, err)
			wantEqual(t, gw, w, "GetDevice windows")
		}},
	)
	tokenTests = append(tokenTests,
		test{"ReleaseEnrollmentToken", func(t *testing.T, s core.Store) {
			tok := enrollmentToken("t1")
			tok.MaxUses = 1
			must(t, s.CreateEnrollmentToken(ctx, tok))
			must(t, s.ConsumeEnrollmentToken(ctx, "t1", at(time.Second)))
			wantErr(t, s.ConsumeEnrollmentToken(ctx, "t1", at(time.Second)), core.ErrTokenInvalid, "exhausted")
			must(t, s.ReleaseEnrollmentToken(ctx, "t1"))
			got, err := s.GetEnrollmentToken(ctx, "t1")
			must(t, err)
			if got.Uses != 0 {
				t.Fatalf("uses = %d", got.Uses)
			}
			must(t, s.ConsumeEnrollmentToken(ctx, "t1", at(time.Second)))
			// Never below zero.
			must(t, s.ReleaseEnrollmentToken(ctx, "t1"))
			must(t, s.ReleaseEnrollmentToken(ctx, "t1"))
			got, err = s.GetEnrollmentToken(ctx, "t1")
			must(t, err)
			if got.Uses != 0 {
				t.Fatalf("uses = %d after double release", got.Uses)
			}
			wantErr(t, s.ReleaseEnrollmentToken(ctx, "missing"), core.ErrNotFound, "missing")
		}},
	)
	commandTests = append(commandTests,
		test{"UpdateCommandIfStatus", func(t *testing.T, s core.Store) {
			createDevice(t, s, macDevice("d1", "U1"))
			c := command("c1", "d1")
			must(t, s.CreateCommand(ctx, c))
			// Admin cancels...
			canceled := *c
			canceled.Status = core.CommandCanceled
			canceled.CompletedAt = ptime(at(time.Second))
			canceled.UpdatedAt = at(time.Second)
			must(t, s.UpdateCommandIfStatus(ctx, &canceled, core.CommandQueued))
			// ... while a stale delivery tries to mark it sent.
			sent := *c
			sent.Status = core.CommandSent
			sent.Attempts = 1
			sent.SentAt = ptime(at(2 * time.Second))
			sent.UpdatedAt = at(2 * time.Second)
			wantErr(t, s.UpdateCommandIfStatus(ctx, &sent, core.CommandQueued), core.ErrConflict, "stale from status")
			got, err := s.GetCommand(ctx, "c1")
			must(t, err)
			if got.Status != core.CommandCanceled || got.Attempts != 0 || got.SentAt != nil {
				t.Fatalf("canceled command flipped: %+v", got)
			}
			must(t, s.UpdateCommandIfStatus(ctx, &sent, core.CommandCanceled))
			wantErr(t, s.UpdateCommandIfStatus(ctx, command("nope", "d1"), core.CommandQueued), core.ErrNotFound, "missing")
		}},
		test{"ListCommandsByProfileID", func(t *testing.T, s core.Store) {
			createDevice(t, s, macDevice("d1", "U1"))
			for i, pid := range []string{"p1", "p2", "p1", ""} {
				c := command("c"+itoa(i), "d1")
				c.Type = core.CommandInstallProfile
				c.ProfileID = pid
				must(t, s.CreateCommand(ctx, c))
			}
			got, err := s.ListCommands(ctx, core.CommandFilter{DeviceID: "d1", ProfileID: "p1", Statuses: []core.CommandStatus{core.CommandQueued}})
			must(t, err)
			ids := make([]string, len(got))
			for i, c := range got {
				ids[i] = c.ID
			}
			wantIDs(t, ids, []string{"c2", "c0"}, "profile filter")
		}},
	)
}
