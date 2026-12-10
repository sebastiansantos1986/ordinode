package memlimit

import (
	"errors"
	"math"
	"runtime/debug"
	"testing"
)

func files(m map[string]string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		if v, ok := m[name]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no such file")
	}
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestConfigure(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })

	// cgroup v2 limit, no GOMEMLIMIT: 85% of it.
	debug.SetMemoryLimit(math.MaxInt64)
	r := Configure(env(nil), files(map[string]string{"/sys/fs/cgroup/memory.max": "9961472000\n"}))
	if r.Source != "cgroup" || r.Container != 9961472000 || r.Limit != want(9961472000) || debug.SetMemoryLimit(-1) != r.Limit {
		t.Fatalf("v2: %+v (runtime %d)", r, debug.SetMemoryLimit(-1))
	}
	// cgroup v1.
	debug.SetMemoryLimit(math.MaxInt64)
	r = Configure(env(nil), files(map[string]string{"/sys/fs/cgroup/memory/memory.limit_in_bytes": "1073741824"}))
	if r.Source != "cgroup" || r.Limit != want(1073741824) {
		t.Fatalf("v1: %+v", r)
	}
	// Unlimited container / no cgroup: nothing set.
	for _, f := range []map[string]string{{"/sys/fs/cgroup/memory.max": "max"}, {"/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712"}, nil} {
		debug.SetMemoryLimit(math.MaxInt64)
		if r = Configure(env(nil), files(f)); r.Source != "none" || r.Limit != math.MaxInt64 {
			t.Fatalf("unlimited %v: %+v", f, r)
		}
	}
	// GOMEMLIMIT wins (the runtime applied it; here simulated).
	debug.SetMemoryLimit(8 << 30)
	r = Configure(env(map[string]string{"GOMEMLIMIT": "8GiB"}), files(map[string]string{"/sys/fs/cgroup/memory.max": "9961472000"}))
	if r.Source != "GOMEMLIMIT" || r.Limit != 8<<30 || r.Container != 9961472000 {
		t.Fatalf("GOMEMLIMIT: %+v", r)
	}
	// GOMEMLIMIT=off: no limit, on purpose; the cgroup default is not applied.
	debug.SetMemoryLimit(math.MaxInt64)
	r = Configure(env(map[string]string{"GOMEMLIMIT": "off"}), files(map[string]string{"/sys/fs/cgroup/memory.max": "9961472000"}))
	if r.Source != "none" || r.Limit != math.MaxInt64 || debug.SetMemoryLimit(-1) != math.MaxInt64 {
		t.Fatalf("GOMEMLIMIT=off: %+v", r)
	}
	// v2 file missing (cgroup v1 host): the v1 file is used; garbage reads as none.
	debug.SetMemoryLimit(math.MaxInt64)
	if r = Configure(env(nil), files(map[string]string{"/sys/fs/cgroup/memory/memory.limit_in_bytes": "2147483648\n"})); r.Source != "cgroup" || r.Container != 2147483648 {
		t.Fatalf("v1 with newline: %+v", r)
	}
	for _, v := range []string{"", "\n", "garbage", "-1", "0"} {
		debug.SetMemoryLimit(math.MaxInt64)
		if r = Configure(env(nil), files(map[string]string{"/sys/fs/cgroup/memory.max": v})); r.Source != "none" {
			t.Fatalf("memory.max %q: %+v", v, r)
		}
	}
}

func want(container int64) int64 { return int64(float64(container) * ContainerShare) }
