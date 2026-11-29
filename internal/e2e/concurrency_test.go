package e2e

import (
	"fmt"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// TestConcurrentDevices enrolls and manages several Macs and PCs at once
// against one server (run with -race).
func TestConcurrentDevices(t *testing.T) {
	e := newEnv(t)
	const n = 6
	var mu sync.Mutex
	ids := map[string]bool{}
	t.Run("group", func(t *testing.T) {
		for i := 0; i < n; i++ {
			t.Run(fmt.Sprintf("mac%d", i), func(t *testing.T) {
				t.Parallel()
				ec := *e
				ec.t = t
				m, d := enrollMac(t, &ec)
				var c core.Command
				ec.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/lock", map[string]any{"pin": "000000"}, &c)
				cmd := m.idle()
				if cmd == nil || cmd["CommandUUID"] != c.ID {
					t.Fatalf("got %v", cmd)
				}
				m.ack(cmd)
				if st := ec.command(c.ID).Status; st != core.CommandAcknowledged {
					t.Errorf("status %s", st)
				}
				mu.Lock()
				ids[d.ID] = true
				mu.Unlock()
			})
			t.Run(fmt.Sprintf("win%d", i), func(t *testing.T) {
				t.Parallel()
				ec := *e
				ec.t = t
				w, d := enrollWindows(t, &ec)
				var c core.Command
				ec.mustAPI(201, "POST", "/devices/"+d.ID+"/actions/restart", nil, &c)
				if ops := w.runSession(nil); len(ops) != 1 {
					t.Fatalf("ops %+v", ops)
				}
				if st := ec.command(c.ID).Status; st != core.CommandAcknowledged {
					t.Errorf("status %s", st)
				}
				mu.Lock()
				ids[d.ID] = true
				mu.Unlock()
			})
		}
	})
	if len(ids) != 2*n {
		t.Errorf("%d distinct devices, want %d", len(ids), 2*n)
	}
	var l list[core.Device]
	e.mustAPI(200, "GET", "/devices?limit=500", nil, &l)
	if len(l.Items) != 2*n {
		t.Errorf("API lists %d devices", len(l.Items))
	}
}
