package posture

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Memory of a snapshot build on a tenant with many CrowdStrike Spotlight
// findings (the live server was OOM-killed at ~11.5 GB; the connector
// caps are 500,000 apps and 250,000 findings). The snapshot is kept for
// the lifetime of the process and rebuilt every 2 minutes, so both what
// it retains and what one build allocates are bounded here.

// heavyVulnService is benchService with findingsPerHost Spotlight
// findings on every CrowdStrike record.
func heavyVulnService(tb testing.TB, copies, findingsPerHost int) *Service {
	tb.Helper()
	ctx := context.Background()
	svc := benchService(tb, copies)
	st := svc.cfg.Sources.(*storeSources).store
	recs, err := st.ListSourceRecords(ctx, core.SourceCrowdStrike)
	if err != nil {
		tb.Fatal(err)
	}
	score := 8.8
	for i := range recs {
		vs := make([]core.Vulnerability, 0, findingsPerHost)
		for k := 0; k < findingsPerHost; k++ {
			vs = append(vs, core.Vulnerability{CVE: fmt.Sprintf("CVE-%d-%05d", 2018+k%8, (k*37+i)%40000), Source: core.VulnSourceCrowdStrike,
				Severity: core.SeverityHigh, Score: &score, ExPRT: "medium", Exploit: "Unproven", Status: "open",
				Product:     fmt.Sprintf("Google Chrome %d.0.6778.86", 100+k%30),
				Remediation: []string{fmt.Sprintf("Update Google Chrome to version %d.0.6778.140 or later", 101+k%30)}})
		}
		recs[i].Vulnerabilities, recs[i].VulnerabilitiesCollected = vs, true
	}
	if err := st.ReplaceSourceRecords(ctx, core.SourceCrowdStrike, recs); err != nil {
		tb.Fatal(err)
	}
	return svc
}

func liveHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func deviceVulns(snap *core.PostureSnapshot) int {
	n := 0
	for i := range snap.Devices {
		n += len(snap.Devices[i].Vulnerabilities)
	}
	return n
}

// TestSnapshotBuildMemory bounds the bytes a snapshot retains and a build
// allocates per device vulnerability (go test -run BuildMemory -v prints
// the numbers). Before the fix: ~750 B retained and ~2,950 B allocated
// per device vulnerability; after: ~590 B and ~2,280 B.
func TestSnapshotBuildMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("large fleet")
	}
	if raceEnabled {
		t.Skip("the race detector inflates allocations")
	}
	ctx := context.Background()
	svc := heavyVulnService(t, 5, 160) // ~400 devices, ~150,000 device vulnerabilities
	first, err := svc.Snapshot(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	second, err := svc.Snapshot(ctx, true) // the service now holds second, the test first
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	both := liveHeap()
	n := deviceVulns(first)
	runtime.KeepAlive(first)
	first = nil
	retained := both - liveHeap() // the heap without the first snapshot
	runtime.KeepAlive(second)
	if n < 100000 {
		t.Fatalf("only %d device vulnerabilities", n)
	}
	perRetained, perAlloc := float64(retained)/float64(n), float64(allocated)/float64(n)
	t.Logf("%d devices, %d device vulnerabilities: snapshot retains %.1f MB (%.0f B each), one build allocates %.1f MB (%.0f B each)",
		len(second.Devices), n, float64(retained)/(1<<20), perRetained, float64(allocated)/(1<<20), perAlloc)
	if perRetained > 680 {
		t.Errorf("snapshot retains %.0f B per device vulnerability (limit 680)", perRetained)
	}
	if perAlloc > 2600 {
		t.Errorf("a build allocates %.0f B per device vulnerability (limit 2600)", perAlloc)
	}
}

// BenchmarkSnapshotHeavyVulns: allocations of one build on ~1,600
// devices with 250,000 CrowdStrike findings (the connector cap):
//
//	go test -run xxx -bench SnapshotHeavyVulns -benchmem ./internal/posture
func BenchmarkSnapshotHeavyVulns(b *testing.B) {
	svc := heavyVulnService(b, 20, 162)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.Snapshot(ctx, true); err != nil {
			b.Fatal(err)
		}
	}
}

func TestVulnShareReadOnly(t *testing.T) {
	sh := newVulnShare()
	a, b := sh.single("crowdstrike"), sh.single("crowdstrike")
	if &a[0] != &b[0] || cap(a) != 1 {
		t.Fatal("single-source lists are not shared")
	}
	a = append(a, "ordinode") // must copy, not write into the shared array
	if b[0] != "crowdstrike" || len(sh.single("crowdstrike")) != 1 || &a[0] == &b[0] {
		t.Fatal("append wrote into the shared list")
	}
	var nilShare *vulnShare
	if l := nilShare.single("x"); len(l) != 1 || l[0] != "x" {
		t.Fatal(l)
	}
}
