package core

import (
	"context"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Architect-owned tests for the shared helpers. Do not edit.

func TestNewID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := NewID()
		if !re.MatchString(id) {
			t.Fatalf("bad uuid %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate %q", id)
		}
		seen[id] = true
	}
}

func TestSecretsAndHashes(t *testing.T) {
	s := RandomSecret()
	if len(s) != 43 || strings.ContainsAny(s, "+/=") {
		t.Fatalf("bad secret %q", s)
	}
	if HashSecret("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("HashSecret mismatch")
	}
	if CertFingerprint([]byte("abc")) != HashSecret("abc") {
		t.Fatal("CertFingerprint mismatch")
	}
	if SerialString(big.NewInt(255)) != "ff" || SerialString(nil) != "" {
		t.Fatal("SerialString mismatch")
	}
}

func TestErrors(t *testing.T) {
	if !errors.Is(ErrTokenInvalid, ErrUnauthorized) {
		t.Fatal("ErrTokenInvalid must match ErrUnauthorized")
	}
	if !errors.Is(ErrNotImplemented, errors.ErrUnsupported) {
		t.Fatal("ErrNotImplemented must be errors.ErrUnsupported")
	}
}

func TestPageNormalize(t *testing.T) {
	if p := (Page{}).Normalize(); p.Limit != DefaultPageLimit || p.Offset != 0 {
		t.Fatal(p)
	}
	if p := (Page{Limit: 10000, Offset: -3}).Normalize(); p.Limit != MaxPageLimit || p.Offset != 0 {
		t.Fatal(p)
	}
}

func TestURLs(t *testing.T) {
	if got := JoinURL("https://h.example/", PathSCEP); got != "https://h.example/scep" {
		t.Fatal(got)
	}
	if got := AppleEnrollURL("https://h.example", "a b"); got != "https://h.example/mdm/apple/enroll?token=a+b" {
		t.Fatal(got)
	}
	got := WindowsEnrollURL("https://h.example:8443")
	if !strings.HasPrefix(got, "ms-device-enrollment:?") || !strings.Contains(got, "enroll%40h.example") ||
		!strings.Contains(got, "servername=https%3A%2F%2Fh.example%3A8443%2FEnrollmentServer%2FDiscovery.svc") {
		t.Fatal(got)
	}
}

func TestActorAndClock(t *testing.T) {
	ctx := context.Background()
	if ActorFromContext(ctx) != ActorSystem {
		t.Fatal("default actor")
	}
	if ActorFromContext(WithActor(ctx, "api:x")) != "api:x" {
		t.Fatal("actor")
	}
	c := NewFixedClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	c.Advance(time.Hour)
	if c.Now().Hour() != 1 {
		t.Fatal("clock")
	}
}

func TestStubsBuild(t *testing.T) {
	if _, err := NewServices(Deps{}); !errors.Is(err, ErrInvalid) {
		t.Fatal("expected ErrInvalid without store")
	}
}
