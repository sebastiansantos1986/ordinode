package crowdstrike

import "testing"

// DarwinToMacMajor is implemented by the architect (pure mapping used by
// the contract docs); the rest is module M3's.
func TestDarwinToMacMajor(t *testing.T) {
	for darwin, mac := range map[int]int{25: 26, 24: 15, 22: 13, 20: 11} {
		if got := DarwinToMacMajor(darwin); got != mac {
			t.Errorf("Darwin %d -> %d, want %d", darwin, got, mac)
		}
	}
}
