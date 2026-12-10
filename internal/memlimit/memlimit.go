// Package memlimit sets the Go runtime's soft memory limit.
//
// GOMEMLIMIT (a byte count with an optional B/KiB/MiB/GiB/TiB suffix) is
// read by the Go runtime itself; with it the garbage collector runs more
// often as the heap approaches the limit instead of letting the heap grow
// to twice the live data (GOGC=100). Without GOMEMLIMIT a process in a
// memory-limited container (docker compose mem_limit, cgroup v1 or v2)
// gets a limit of 85% of the container limit, so a burst of allocations
// makes the GC work harder before the kernel's OOM killer is involved.
// The rest of the container limit is left for goroutine stacks, runtime
// overhead and memory not yet returned to the OS.
//
// A soft limit does not cap live data: if the live heap alone exceeds it,
// the process still grows (and the container limit, not the VM, stops it).
package memlimit

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// ContainerShare is the fraction of the container memory limit used as
// the Go soft memory limit when GOMEMLIMIT is not set.
const ContainerShare = 0.85

// cgroup files holding the memory limit (v2, then v1).
var cgroupFiles = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

// Result says what Configure did.
type Result struct {
	// Limit is the soft memory limit in effect (math.MaxInt64 = none).
	Limit int64
	// Source: "GOMEMLIMIT", "cgroup" or "none" (also GOMEMLIMIT=off).
	Source string
	// Container is the container memory limit read from the cgroup (0 =
	// none found or unlimited).
	Container int64
}

// Configure applies the default described in the package comment and
// returns the limit in effect. getenv and readFile are os.Getenv and
// os.ReadFile (tests replace them).
func Configure(getenv func(string) string, readFile func(string) ([]byte, error)) Result {
	if getenv == nil {
		getenv = os.Getenv
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	container := containerLimit(readFile)
	if strings.TrimSpace(getenv("GOMEMLIMIT")) != "" {
		// The runtime parsed it at start (an invalid value makes the
		// runtime exit before main runs). GOMEMLIMIT=off means no limit,
		// on purpose: report it as none rather than as a limit of 8 EiB.
		limit := debug.SetMemoryLimit(-1)
		if limit == math.MaxInt64 {
			return Result{Limit: limit, Source: "none", Container: container}
		}
		return Result{Limit: limit, Source: "GOMEMLIMIT", Container: container}
	}
	if container <= 0 {
		return Result{Limit: debug.SetMemoryLimit(-1), Source: "none"}
	}
	limit := int64(float64(container) * ContainerShare)
	debug.SetMemoryLimit(limit)
	return Result{Limit: limit, Source: "cgroup", Container: container}
}

// containerLimit returns the cgroup memory limit in bytes, 0 when there is
// none ("max", a v1 "unlimited" value near MaxInt64, or no cgroup file).
func containerLimit(readFile func(string) ([]byte, error)) int64 {
	for _, f := range cgroupFiles {
		b, err := readFile(f)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(string(b))
		if s == "" || s == "max" {
			return 0
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 || n >= math.MaxInt64/2 {
			return 0 // v1 reports "unlimited" as a huge page-rounded number
		}
		return n
	}
	return 0
}
