package agentapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestNewServiceValidates(t *testing.T) {
	_, err := NewService(ServiceConfig{})
	testutil.SkipIfNotImplemented(t, err)
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func TestParseCSRRejectsGarbage(t *testing.T) {
	_, err := ParseCSR([]byte("not a csr"))
	testutil.SkipIfNotImplemented(t, err)
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func TestRegisterMountsPrefix(t *testing.T) {
	mux := http.NewServeMux()
	(&Handler{}).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, core.PathAgentPolicy, nil))
	if rec.Code == http.StatusNotFound {
		t.Fatal("agent prefix not mounted")
	}
}
