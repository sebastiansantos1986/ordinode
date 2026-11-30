package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestVersionFlag(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, func(string) string { return "" }, &out, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ordinode "+version) {
		t.Errorf("output %q", out.String())
	}
}

func TestConfigErrors(t *testing.T) {
	err := run(context.Background(), nil, func(string) string { return "" }, io.Discard, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "server_url") {
		t.Errorf("missing server_url: %v", err)
	}
	if err := run(context.Background(), []string{"-config", "/nonexistent.json"}, func(string) string { return "" }, io.Discard, io.Discard, nil); err == nil {
		t.Error("missing config file accepted")
	}
	if err := run(context.Background(), []string{"extra"}, func(string) string { return "" }, io.Discard, io.Discard, nil); err == nil {
		t.Error("extra args accepted")
	}
}

// TestRunServesAndShutsDown starts the real server on a free port and stops
// it with context cancellation (graceful shutdown).
func TestRunServesAndShutsDown(t *testing.T) {
	env := map[string]string{
		"MDM_SERVER_URL":  "http://127.0.0.1",
		"MDM_LISTEN_ADDR": "127.0.0.1:0",
		"MDM_DATA_DIR":    t.TempDir(),
		"MDM_LOG_LEVEL":   "debug",
		"MDM_CVE_FEEDS":   "false", // no network in tests
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	errc := make(chan error, 1)
	var logs syncBuffer
	go func() { errc <- run(ctx, nil, func(k string) string { return env[k] }, io.Discard, &logs, ready) }()

	var addr string
	select {
	case addr = <-ready:
	case err := <-errc:
		testutil.SkipIfNotImplemented(t, err)
		t.Fatalf("run: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("server did not start")
	}
	res, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("healthz: %d %q", res.StatusCode, body)
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("run returned %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("server did not shut down")
	}
	if !strings.Contains(logs.String(), "shutting down") {
		t.Errorf("no shutdown log")
	}
}
