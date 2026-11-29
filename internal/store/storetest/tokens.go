package storetest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var tokenTests = []test{
	{"CreateGetRoundTrip", func(t *testing.T, s core.Store) {
		tok := enrollmentToken("t1")
		tok.MaxUses = 5
		tok.Uses = 2
		tok.Platform = core.PlatformWindows
		tok.ExpiresAt = ptime(at(time.Hour))
		tok.LastUsedAt = ptime(at(time.Minute))
		tok.RevokedAt = ptime(at(2 * time.Minute))
		must(t, s.CreateEnrollmentToken(ctx, tok))
		want := *tok
		want.ExpiresAt = ptime(at(time.Hour))
		want.LastUsedAt = ptime(at(time.Minute))
		want.RevokedAt = ptime(at(2 * time.Minute))
		// mutate caller input after create
		*tok.ExpiresAt = at(99 * time.Hour)
		tok.Uses = 99

		got, err := s.GetEnrollmentToken(ctx, "t1")
		must(t, err)
		wantEqual(t, got, &want, "GetEnrollmentToken")
		got.Uses = 42
		*got.ExpiresAt = t0
		got2, err := s.GetEnrollmentTokenBySecretHash(ctx, want.SecretHash)
		must(t, err)
		wantEqual(t, got2, &want, "GetEnrollmentTokenBySecretHash")

		min := enrollmentToken("t2")
		must(t, s.CreateEnrollmentToken(ctx, min))
		got3, err := s.GetEnrollmentToken(ctx, "t2")
		must(t, err)
		wantEqual(t, got3, enrollmentToken("t2"), "minimal token")
		if got3.ExpiresAt != nil || got3.RevokedAt != nil || got3.LastUsedAt != nil {
			t.Fatal("optional times should be nil")
		}
	}},
	{"AnyPlatform", func(t *testing.T, s core.Store) {
		tok := enrollmentToken("t1")
		tok.Platform = ""
		must(t, s.CreateEnrollmentToken(ctx, tok))
		got, err := s.GetEnrollmentToken(ctx, "t1")
		must(t, err)
		if got.Platform != "" {
			t.Fatalf("platform %q", got.Platform)
		}
	}},
	{"Missing", func(t *testing.T, s core.Store) {
		_, err := s.GetEnrollmentToken(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetEnrollmentToken")
		_, err = s.GetEnrollmentTokenBySecretHash(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetEnrollmentTokenBySecretHash")
		wantErr(t, s.RevokeEnrollmentToken(ctx, "nope", t0), core.ErrNotFound, "RevokeEnrollmentToken")
		wantErr(t, s.ConsumeEnrollmentToken(ctx, "nope", t0), core.ErrNotFound, "ConsumeEnrollmentToken")
	}},
	{"Duplicates", func(t *testing.T, s core.Store) {
		must(t, s.CreateEnrollmentToken(ctx, enrollmentToken("t1")))
		dup := enrollmentToken("t1")
		dup.SecretHash = "different"
		wantErr(t, s.CreateEnrollmentToken(ctx, dup), core.ErrConflict, "duplicate ID")
		dup = enrollmentToken("t2")
		dup.SecretHash = enrollmentToken("t1").SecretHash
		wantErr(t, s.CreateEnrollmentToken(ctx, dup), core.ErrConflict, "duplicate secret hash")
	}},
	{"List", func(t *testing.T, s core.Store) {
		for i, id := range []string{"a", "b", "c", "d"} {
			tok := enrollmentToken(id)
			tok.CreatedAt = at(time.Duration(i) * time.Minute)
			must(t, s.CreateEnrollmentToken(ctx, tok))
		}
		tie := enrollmentToken("0")
		tie.CreatedAt = at(3 * time.Minute) // ties with d, sorts first by ID
		must(t, s.CreateEnrollmentToken(ctx, tie))
		l, err := s.ListEnrollmentTokens(ctx, core.Page{})
		must(t, err)
		wantIDs(t, tokenIDs(l), []string{"0", "d", "c", "b", "a"}, "ListEnrollmentTokens")
		l, err = s.ListEnrollmentTokens(ctx, core.Page{Limit: 2, Offset: 1})
		must(t, err)
		wantIDs(t, tokenIDs(l), []string{"d", "c"}, "ListEnrollmentTokens page")
		l[0].Description = "mutated"
		got, _ := s.GetEnrollmentToken(ctx, "d")
		if got.Description != "token d" {
			t.Fatal("list result aliases stored token")
		}
	}},
	{"Revoke", func(t *testing.T, s core.Store) {
		must(t, s.CreateEnrollmentToken(ctx, enrollmentToken("t1")))
		must(t, s.RevokeEnrollmentToken(ctx, "t1", at(time.Hour)))
		got, err := s.GetEnrollmentToken(ctx, "t1")
		must(t, err)
		want := enrollmentToken("t1")
		want.RevokedAt = ptime(at(time.Hour))
		wantEqual(t, got, want, "after revoke")
		// Second revoke keeps the first time and does not fail.
		must(t, s.RevokeEnrollmentToken(ctx, "t1", at(2*time.Hour)))
		got, err = s.GetEnrollmentToken(ctx, "t1")
		must(t, err)
		wantEqual(t, got, want, "after second revoke")
	}},
	{"ConsumeLimited", func(t *testing.T, s core.Store) {
		tok := enrollmentToken("t1")
		tok.MaxUses = 2
		must(t, s.CreateEnrollmentToken(ctx, tok))
		must(t, s.ConsumeEnrollmentToken(ctx, "t1", at(time.Minute)))
		got, _ := s.GetEnrollmentToken(ctx, "t1")
		if got.Uses != 1 || got.LastUsedAt == nil || !got.LastUsedAt.Equal(at(time.Minute)) {
			t.Fatalf("after first consume: uses=%d last=%v", got.Uses, got.LastUsedAt)
		}
		must(t, s.ConsumeEnrollmentToken(ctx, "t1", at(2*time.Minute)))
		err := s.ConsumeEnrollmentToken(ctx, "t1", at(3*time.Minute))
		wantErr(t, err, core.ErrTokenInvalid, "exhausted")
		wantErr(t, err, core.ErrUnauthorized, "exhausted (ErrUnauthorized)")
		got, _ = s.GetEnrollmentToken(ctx, "t1")
		want := enrollmentToken("t1")
		want.MaxUses = 2
		want.Uses = 2
		want.LastUsedAt = ptime(at(2 * time.Minute))
		wantEqual(t, got, want, "failed consume changes nothing")
	}},
	{"ConsumeUnlimited", func(t *testing.T, s core.Store) {
		must(t, s.CreateEnrollmentToken(ctx, enrollmentToken("t1")))
		for i := 0; i < 5; i++ {
			must(t, s.ConsumeEnrollmentToken(ctx, "t1", at(time.Duration(i)*time.Second)))
		}
		got, _ := s.GetEnrollmentToken(ctx, "t1")
		if got.Uses != 5 || !got.LastUsedAt.Equal(at(4*time.Second)) {
			t.Fatalf("uses=%d last=%v", got.Uses, got.LastUsedAt)
		}
	}},
	{"ConsumeRevoked", func(t *testing.T, s core.Store) {
		must(t, s.CreateEnrollmentToken(ctx, enrollmentToken("t1")))
		must(t, s.RevokeEnrollmentToken(ctx, "t1", at(time.Minute)))
		wantErr(t, s.ConsumeEnrollmentToken(ctx, "t1", at(2*time.Minute)), core.ErrTokenInvalid, "revoked")
		// Revocation is not time-dependent: revoked "in the future" is still revoked.
		must(t, s.CreateEnrollmentToken(ctx, enrollmentToken("t2")))
		must(t, s.RevokeEnrollmentToken(ctx, "t2", at(time.Hour)))
		wantErr(t, s.ConsumeEnrollmentToken(ctx, "t2", t0), core.ErrTokenInvalid, "revoked")
		got, _ := s.GetEnrollmentToken(ctx, "t1")
		if got.Uses != 0 || got.LastUsedAt != nil {
			t.Fatal("failed consume changed the token")
		}
	}},
	{"ConsumeExpiry", func(t *testing.T, s core.Store) {
		tok := enrollmentToken("t1")
		tok.ExpiresAt = ptime(at(time.Hour))
		must(t, s.CreateEnrollmentToken(ctx, tok))
		must(t, s.ConsumeEnrollmentToken(ctx, "t1", at(time.Hour-time.Microsecond)))
		wantErr(t, s.ConsumeEnrollmentToken(ctx, "t1", at(time.Hour)), core.ErrTokenInvalid, "at expiry instant")
		wantErr(t, s.ConsumeEnrollmentToken(ctx, "t1", at(2*time.Hour)), core.ErrTokenInvalid, "after expiry")
		got, _ := s.GetEnrollmentToken(ctx, "t1")
		if got.Uses != 1 {
			t.Fatalf("uses=%d", got.Uses)
		}
	}},
	{"ConsumeConcurrent", func(t *testing.T, s core.Store) {
		const maxUses, workers = 3, 24
		tok := enrollmentToken("t1")
		tok.MaxUses = maxUses
		must(t, s.CreateEnrollmentToken(ctx, tok))
		single := enrollmentToken("single")
		single.MaxUses = 1
		must(t, s.CreateEnrollmentToken(ctx, single))

		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := map[string]int{}
		var unexpected []error
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			for _, id := range []string{"t1", "single"} {
				wg.Add(1)
				go func(id string) {
					defer wg.Done()
					<-start
					err := s.ConsumeEnrollmentToken(ctx, id, at(time.Minute))
					mu.Lock()
					defer mu.Unlock()
					switch {
					case err == nil:
						ok[id]++
					case errors.Is(err, core.ErrTokenInvalid):
					default:
						unexpected = append(unexpected, err)
					}
				}(id)
			}
		}
		close(start)
		wg.Wait()
		if len(unexpected) > 0 {
			t.Fatalf("unexpected errors: %v", unexpected)
		}
		if ok["t1"] != maxUses || ok["single"] != 1 {
			t.Fatalf("successful consumes: %v; want t1=%d single=1", ok, maxUses)
		}
		got, _ := s.GetEnrollmentToken(ctx, "t1")
		if got.Uses != maxUses {
			t.Fatalf("Uses=%d want %d", got.Uses, maxUses)
		}
		got, _ = s.GetEnrollmentToken(ctx, "single")
		if got.Uses != 1 {
			t.Fatalf("single Uses=%d", got.Uses)
		}
	}},
}

func tokenIDs(l []core.EnrollmentToken) []string {
	var out []string
	for _, x := range l {
		out = append(out, x.ID)
	}
	return out
}

var enrollmentTests = []test{
	{"CreateListEnd", func(t *testing.T, s core.Store) {
		createDevice(t, s, macDevice("d1", "U1"))
		createDevice(t, s, macDevice("d2", "U2"))
		e1 := &core.Enrollment{ID: "e1", DeviceID: "d1", Platform: core.PlatformMacOS, EnrollmentTokenID: "tok",
			CertFingerprint: "fp1", StartedAt: at(1 * time.Minute), EndedAt: ptime(at(2 * time.Minute)), EndReason: "checkout"}
		e2 := &core.Enrollment{ID: "e2", DeviceID: "d1", Platform: core.PlatformMacOS, CertFingerprint: "fp2", StartedAt: at(3 * time.Minute)}
		e3 := &core.Enrollment{ID: "e3", DeviceID: "d2", Platform: core.PlatformMacOS, StartedAt: at(4 * time.Minute)}
		for _, e := range []*core.Enrollment{e1, e2, e3} {
			must(t, s.CreateEnrollment(ctx, e))
		}
		e1.EndReason = "mutated"
		l, err := s.ListEnrollments(ctx, "d1")
		must(t, err)
		want := []core.Enrollment{
			{ID: "e2", DeviceID: "d1", Platform: core.PlatformMacOS, CertFingerprint: "fp2", StartedAt: at(3 * time.Minute)},
			{ID: "e1", DeviceID: "d1", Platform: core.PlatformMacOS, EnrollmentTokenID: "tok",
				CertFingerprint: "fp1", StartedAt: at(1 * time.Minute), EndedAt: ptime(at(2 * time.Minute)), EndReason: "checkout"},
		}
		wantEqual(t, l, want, "ListEnrollments")
		*l[1].EndedAt = t0
		l[0].EndReason = "x"

		must(t, s.EndActiveEnrollments(ctx, "d1", at(time.Hour), "reenrolled"))
		l, err = s.ListEnrollments(ctx, "d1")
		must(t, err)
		want[0].EndedAt = ptime(at(time.Hour))
		want[0].EndReason = "reenrolled"
		wantEqual(t, l, want, "after EndActiveEnrollments (ended one unchanged)")
		// Other device untouched.
		l, _ = s.ListEnrollments(ctx, "d2")
		if len(l) != 1 || l[0].EndedAt != nil {
			t.Fatal("other device's enrollment modified")
		}
		// No active ones / unknown device: no error.
		must(t, s.EndActiveEnrollments(ctx, "d1", at(2*time.Hour), "again"))
		must(t, s.EndActiveEnrollments(ctx, "unknown", at(2*time.Hour), "again"))
		l, _ = s.ListEnrollments(ctx, "d1")
		wantEqual(t, l, want, "second EndActiveEnrollments is a no-op")
		l, err = s.ListEnrollments(ctx, "unknown")
		must(t, err)
		if len(l) != 0 {
			t.Fatal("unknown device has enrollments")
		}
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		wantErr(t, s.CreateEnrollment(ctx, &core.Enrollment{ID: "e1", DeviceID: "missing", Platform: core.PlatformMacOS, StartedAt: t0}),
			core.ErrNotFound, "CreateEnrollment for missing device")
		createDevice(t, s, macDevice("d1", "U1"))
		must(t, s.CreateEnrollment(ctx, &core.Enrollment{ID: "e1", DeviceID: "d1", Platform: core.PlatformMacOS, StartedAt: t0}))
		wantErr(t, s.CreateEnrollment(ctx, &core.Enrollment{ID: "e1", DeviceID: "d1", Platform: core.PlatformMacOS, StartedAt: t0}),
			core.ErrConflict, "duplicate enrollment ID")
	}},
}

var certificateTests = []test{
	{"CreateGetRoundTrip", func(t *testing.T, s core.Store) {
		c := certificate("0a1b", "")
		c.RevokedAt = ptime(at(time.Hour))
		must(t, s.CreateCertificate(ctx, c))
		c.DER[0] = 'X'
		c.Subject = "mutated"
		want := certificate("0a1b", "")
		want.RevokedAt = ptime(at(time.Hour))
		got, err := s.GetCertificateBySerial(ctx, "0a1b")
		must(t, err)
		wantEqual(t, got, want, "GetCertificateBySerial")
		got.DER[0] = 'Y'
		*got.RevokedAt = t0
		got, err = s.GetCertificateByFingerprint(ctx, want.Fingerprint)
		must(t, err)
		wantEqual(t, got, want, "GetCertificateByFingerprint")
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		_, err := s.GetCertificateBySerial(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetCertificateBySerial")
		_, err = s.GetCertificateByFingerprint(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetCertificateByFingerprint")
		wantErr(t, s.BindCertificate(ctx, "nope", "d1"), core.ErrNotFound, "BindCertificate")
		wantErr(t, s.RevokeCertificate(ctx, "nope", t0), core.ErrNotFound, "RevokeCertificate")

		must(t, s.CreateCertificate(ctx, certificate("01", "")))
		dup := certificate("01", "")
		dup.Fingerprint = "other"
		wantErr(t, s.CreateCertificate(ctx, dup), core.ErrConflict, "duplicate serial")
		dup = certificate("02", "")
		dup.Fingerprint = certificate("01", "").Fingerprint
		wantErr(t, s.CreateCertificate(ctx, dup), core.ErrConflict, "duplicate fingerprint")
		_, err = s.GetCertificateBySerial(ctx, "02")
		wantErr(t, err, core.ErrNotFound, "failed create stored nothing")
	}},
	{"BindRevokeList", func(t *testing.T, s core.Store) {
		// No FK on certificates.device_id: binding to any string works.
		for i, serial := range []string{"a1", "a2", "a3"} {
			c := certificate(serial, "")
			c.CreatedAt = at(time.Duration(i) * time.Minute)
			must(t, s.CreateCertificate(ctx, c))
		}
		must(t, s.CreateCertificate(ctx, certificate("b1", "other")))
		must(t, s.BindCertificate(ctx, certificate("a1", "").Fingerprint, "dev"))
		must(t, s.BindCertificate(ctx, certificate("a3", "").Fingerprint, "dev"))
		got, _ := s.GetCertificateBySerial(ctx, "a1")
		if got.DeviceID != "dev" {
			t.Fatalf("DeviceID %q", got.DeviceID)
		}
		l, err := s.ListCertificates(ctx, "dev")
		must(t, err)
		var serials []string
		for _, c := range l {
			serials = append(serials, c.Serial)
		}
		wantIDs(t, serials, []string{"a3", "a1"}, "ListCertificates")
		l[0].DER[0] = 0
		got, _ = s.GetCertificateBySerial(ctx, "a3")
		if got.DER[0] != 'd' {
			t.Fatal("list result aliases stored DER")
		}
		l, _ = s.ListCertificates(ctx, "nobody")
		if len(l) != 0 {
			t.Fatal("unexpected certificates")
		}

		// Rebinding moves it.
		must(t, s.BindCertificate(ctx, certificate("a1", "").Fingerprint, "dev2"))
		l, _ = s.ListCertificates(ctx, "dev")
		if len(l) != 1 || l[0].Serial != "a3" {
			t.Fatalf("after rebind: %v", l)
		}

		must(t, s.RevokeCertificate(ctx, "a3", at(time.Hour)))
		must(t, s.RevokeCertificate(ctx, "a3", at(2*time.Hour)))
		got, _ = s.GetCertificateBySerial(ctx, "a3")
		want := certificate("a3", "dev")
		want.CreatedAt = at(2 * time.Minute)
		want.RevokedAt = ptime(at(time.Hour))
		wantEqual(t, got, want, "after revoke (first time kept)")
	}},
}
