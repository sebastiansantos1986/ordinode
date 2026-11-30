package api

import (
	"strings"
	"testing"
)

// TestFleetRoutesWellFormed checks the architect's route table itself;
// module M6 adds the test that every route is actually served.
func TestFleetRoutesWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range FleetRoutes {
		switch r.Method {
		case "GET", "POST", "PUT", "DELETE":
		default:
			t.Errorf("%s %s: bad method", r.Method, r.Pattern)
		}
		if r.Pattern == "" || strings.HasPrefix(r.Pattern, "/") || r.Service == "" {
			t.Errorf("bad route %+v", r)
		}
		k := r.Method + " " + r.Pattern
		if seen[k] {
			t.Errorf("duplicate route %s", k)
		}
		seen[k] = true
	}
}
