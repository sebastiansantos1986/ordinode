package connectors

import (
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

type nopStore struct{ Store }

func TestNewServiceRequiresStore(t *testing.T) {
	_, err := NewService(Config{})
	testutil.SkipIfNotImplemented(t, err)
	if err == nil {
		t.Fatal("NewService without a store must fail")
	}
	s, err := NewService(Config{Store: nopStore{}})
	if err != nil {
		t.Fatal(err)
	}
	if s.Syncing() {
		t.Fatal("no sync running yet")
	}
	_ = core.ExternalSourceKinds
}
