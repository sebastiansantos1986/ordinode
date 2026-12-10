//go:build race

package posture

// raceEnabled: the race detector multiplies allocations, so memory bounds
// (TestSnapshotBuildMemory) do not apply.
const raceEnabled = true
