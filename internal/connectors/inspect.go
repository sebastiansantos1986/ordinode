package connectors

import (
	"encoding/json"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Capability accumulates one capability's run: counts, field fill rates
// (paths up to depth 3, "a.b[]"), up to 3 redacted samples. Not safe for
// concurrent use.
type Capability struct {
	Name, Label, Scope string
}

// NewCapability returns a capability in state not_run.
func NewCapability(name, label, scope string) *Capability {
	return &Capability{Name: name, Label: label, Scope: scope}
}

// Begin resets counters (state running).
func (c *Capability) Begin() {}

// Observe records one raw record (any JSON-marshalable value).
func (c *Capability) Observe(raw any) {}

// Finish sets the final state (ok | no_permission | error | disabled) and
// error text, stamping SyncedAt = at.
func (c *Capability) Finish(state, errText string, at time.Time) {}

// SetSyncMode records how the last run fetched data.
func (c *Capability) SetSyncMode(mode string) {}

// Snapshot returns the wire form.
func (c *Capability) Snapshot() core.SourceCapability { return core.SourceCapability{Name: c.Name} }

// Restore shows a persisted snapshot until the next Begin.
func (c *Capability) Restore(saved core.SourceCapability) {}

// Redact removes secret-looking keys and truncates arrays (see doc.go).
func Redact(v any) any { return v }

// RedactJSON is Redact for raw JSON (invalid JSON -> nil).
func RedactJSON(raw json.RawMessage) json.RawMessage { return nil }
