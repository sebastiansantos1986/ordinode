package connectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const (
	maxFieldDepth  = 3
	maxSamples     = 3
	maxRedactItems = 15
	maxExampleLen  = 80
)

// StateRunning is the transient capability state between Begin and Finish.
const StateRunning = "running"

// Capability accumulates one capability's run: counts, field fill rates
// (paths up to depth 3, "a.b[]"), up to 3 redacted samples. Not safe for
// concurrent use.
//
// (Implementation note: the methods are in fact guarded by a mutex, because
// the source service reads Snapshot while a sync is running.)
type Capability struct {
	Name, Label, Scope string

	mu       sync.Mutex
	state    string
	count    int
	errText  string
	syncedAt *time.Time
	syncMode string
	total    int
	filled   map[string]int
	examples map[string]string
	samples  []json.RawMessage
	restored *core.SourceCapability
}

// NewCapability returns a capability in state not_run.
func NewCapability(name, label, scope string) *Capability {
	return &Capability{Name: name, Label: label, Scope: scope, state: core.SourceStateNotRun}
}

// Begin resets counters (state running).
func (c *Capability) Begin() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = StateRunning
	c.count, c.total = 0, 0
	c.errText = ""
	c.syncMode = ""
	c.filled = map[string]int{}
	c.examples = map[string]string{}
	c.samples = nil
	c.restored = nil
}

// Observe records one raw record (any JSON-marshalable value).
func (c *Capability) Observe(raw any) {
	v, ok := toGeneric(raw)
	if !ok {
		c.mu.Lock()
		c.count++
		c.total++
		c.mu.Unlock()
		return
	}
	seen := map[string]bool{}
	walkFields(v, "", 0, seen)
	// Samples and field examples come from the redacted record, so secret
	// keys and secret attribute values never reach a capability status.
	redacted := Redact(v)
	var sample json.RawMessage
	c.mu.Lock()
	need := len(c.samples) < maxSamples
	c.mu.Unlock()
	if need {
		if b, err := json.Marshal(redacted); err == nil {
			sample = b
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.filled == nil {
		c.filled = map[string]int{}
		c.examples = map[string]string{}
	}
	c.count++
	c.total++
	for path := range seen {
		c.filled[path]++
		if _, ok := c.examples[path]; !ok {
			if ex, ok := exampleAt(redacted, path); ok {
				c.examples[path] = ex
			}
		}
	}
	if sample != nil && len(c.samples) < maxSamples {
		c.samples = append(c.samples, sample)
	}
}

// SetCount overrides the record count (e.g. groups found, KB reports).
func (c *Capability) SetCount(n int) {
	c.mu.Lock()
	c.count = n
	c.mu.Unlock()
}

// Finish sets the final state (ok | no_permission | error | disabled) and
// error text, stamping SyncedAt = at.
func (c *Capability) Finish(state, errText string, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = state
	c.errText = errText
	t := at.UTC()
	c.syncedAt = &t
	c.restored = nil
}

// SetSyncMode records how the last run fetched data.
func (c *Capability) SetSyncMode(mode string) {
	c.mu.Lock()
	c.syncMode = mode
	c.mu.Unlock()
}

// State returns the current state.
func (c *Capability) State() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Snapshot returns the wire form.
func (c *Capability) Snapshot() core.SourceCapability {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == core.SourceStateNotRun && c.restored != nil {
		out := cloneCapability(*c.restored)
		out.Name, out.Label, out.Scope = c.Name, c.Label, c.Scope
		return out
	}
	out := core.SourceCapability{
		Name: c.Name, Label: c.Label, Scope: c.Scope,
		State: c.state, Count: c.count, Error: c.errText, SyncMode: c.syncMode,
	}
	if c.syncedAt != nil {
		t := *c.syncedAt
		out.SyncedAt = &t
	}
	for path, n := range c.filled {
		fs := core.FieldStat{Field: path, Filled: n, Example: c.examples[path]}
		if c.total > 0 {
			fs.Pct = math.Round(float64(n)/float64(c.total)*1000) / 10
		}
		out.Fields = append(out.Fields, fs)
	}
	sort.Slice(out.Fields, func(i, j int) bool { return out.Fields[i].Field < out.Fields[j].Field })
	for _, s := range c.samples {
		out.Samples = append(out.Samples, append(json.RawMessage(nil), s...))
	}
	return out
}

// Restore shows a persisted snapshot until the next Begin.
func (c *Capability) Restore(saved core.SourceCapability) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != core.SourceStateNotRun {
		return
	}
	cp := cloneCapability(saved)
	c.restored = &cp
}

func cloneCapability(in core.SourceCapability) core.SourceCapability {
	out := in
	if in.SyncedAt != nil {
		t := *in.SyncedAt
		out.SyncedAt = &t
	}
	out.Fields = append([]core.FieldStat(nil), in.Fields...)
	out.Samples = nil
	for _, s := range in.Samples {
		out.Samples = append(out.Samples, append(json.RawMessage(nil), s...))
	}
	return out
}

// toGeneric converts raw into the generic JSON form (map[string]any,
// []any, json.Number, string, bool, nil).
func toGeneric(raw any) (any, bool) {
	var b []byte
	switch r := raw.(type) {
	case json.RawMessage:
		b = r
	case []byte:
		b = r
	default:
		var err error
		if b, err = json.Marshal(raw); err != nil {
			return nil, false
		}
	}
	v, err := DecodeJSON(b)
	if err != nil {
		return nil, false
	}
	return v, true
}

func isEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	}
	return false
}

func walkFields(v any, path string, depth int, seen map[string]bool) {
	if isEmpty(v) {
		return
	}
	switch x := v.(type) {
	case []any:
		seen[path+"[]"] = true
		if depth < maxFieldDepth {
			for i, item := range x {
				if i >= 5 {
					break
				}
				walkFields(item, path+"[]", depth+1, seen)
			}
		}
	case map[string]any:
		if depth >= maxFieldDepth {
			seen[path] = true
			return
		}
		for k, child := range x {
			p := k
			if path != "" {
				p = path + "." + k
			}
			walkFields(child, p, depth+1, seen)
		}
	default:
		seen[path] = true
	}
}

func exampleAt(root any, path string) (string, bool) {
	v := root
	for _, key := range strings.Split(path, ".") {
		if v == nil {
			return "", false
		}
		clean := strings.TrimSuffix(key, "[]")
		var next any
		if m, ok := v.(map[string]any); ok {
			next = m[clean]
		} else if clean == "" {
			next = v
		} else {
			return "", false
		}
		if strings.HasSuffix(key, "[]") {
			if arr, ok := next.([]any); ok {
				if len(arr) == 0 {
					return "", false
				}
				next = arr[0]
			}
		}
		v = next
	}
	switch x := v.(type) {
	case string:
		return truncateRunes(x, maxExampleLen), true
	case json.Number:
		return truncateRunes(x.String(), maxExampleLen), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	}
	return "", false
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

var secretKey = regexp.MustCompile(`(?i)secret|password|token|recovery_?key|private`)

// SecretAttributeName matches the name of an extension/custom attribute
// whose value is a secret (Jamf "LAPS Password", "FileVault Recovery Key",
// "Device PIN", ...). Such attributes keep their name, but their value is
// under value/values, which key-name redaction alone does not catch.
var SecretAttributeName = regexp.MustCompile(`(?i)passw|passcode|secret|token|key|laps|recovery|pin(\b|_)`)

// secretAttribute reports whether m is a {name, value|values} attribute
// whose name looks secret.
func secretAttribute(m map[string]any) bool {
	name, _ := m["name"].(string)
	if name == "" {
		name, _ = m["displayName"].(string)
	}
	if name == "" || !SecretAttributeName.MatchString(name) {
		return false
	}
	_, v := m["value"]
	_, vs := m["values"]
	return v || vs
}

// attributeValueKeys are redacted in a secret attribute.
var attributeValueKeys = map[string]bool{"value": true, "values": true}

// Redact removes secret-looking keys and truncates arrays (see doc.go).
func Redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		secretAttr := secretAttribute(x)
		for k, child := range x {
			if secretKey.MatchString(k) || secretAttr && attributeValueKeys[k] {
				out[k] = "[redacted]"
			} else {
				out[k] = Redact(child)
			}
		}
		return out
	case []any:
		n := len(x)
		if n > maxRedactItems {
			out := make([]any, 0, maxRedactItems+1)
			for _, item := range x[:maxRedactItems] {
				out = append(out, Redact(item))
			}
			return append(out, "… "+FormatCount(n-maxRedactItems)+" more")
		}
		out := make([]any, n)
		for i, item := range x {
			out[i] = Redact(item)
		}
		return out
	case nil, string, bool, json.Number, float64, int, int64:
		return x
	case json.RawMessage:
		if r := RedactJSON(x); r != nil {
			return r
		}
		return nil
	default:
		g, ok := toGeneric(v)
		if !ok {
			return nil
		}
		return Redact(g)
	}
}

// RedactJSON is Redact for raw JSON (invalid JSON -> nil).
func RedactJSON(raw json.RawMessage) json.RawMessage {
	v, err := DecodeJSON(raw)
	if err != nil {
		return nil
	}
	b, err := json.Marshal(Redact(v))
	if err != nil {
		return nil
	}
	return b
}

// DecodeJSON decodes raw into the generic JSON form, keeping numbers as
// json.Number. Trailing data is an error.
func DecodeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}
