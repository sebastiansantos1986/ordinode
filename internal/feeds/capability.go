package feeds

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// capability is the per-feed status shown in Data sources (PatchOps
// inspect.mjs Capability: field fill rates and up to 3 redacted samples).
type capability struct {
	name, label, scope string
	state              string
	count              int
	err                string
	syncedAt           *time.Time
	syncMode           string
	total              int
	counts             map[string]int
	examples           map[string]string
	samples            []json.RawMessage
}

func newCapability(name, label, scope string) *capability {
	return &capability{name: name, label: label, scope: scope, state: core.SourceStateNotRun}
}

func (c *capability) begin() {
	c.total, c.count, c.err, c.syncMode = 0, 0, "", ""
	c.counts, c.examples, c.samples = map[string]int{}, map[string]string{}, nil
	c.state = core.SourceStateSyncing
}

func (c *capability) finish(state, err string, at time.Time) {
	c.state, c.err = state, err
	t := at.UTC()
	c.syncedAt = &t
}

// observe records one raw record (any JSON-marshalable value).
func (c *capability) observe(raw any) {
	c.count++
	c.total++
	b, err := json.Marshal(raw)
	if err != nil {
		return
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return
	}
	seen := map[string]string{}
	walk(v, "", 0, seen)
	if c.counts == nil {
		c.counts, c.examples = map[string]int{}, map[string]string{}
	}
	for path, ex := range seen {
		c.counts[path]++
		if _, ok := c.examples[path]; !ok && ex != "" {
			c.examples[path] = ex
		}
	}
	if len(c.samples) < 3 {
		if rb, err := json.Marshal(redact(v)); err == nil {
			c.samples = append(c.samples, rb)
		}
	}
}

const maxDepth = 3

func walk(v any, path string, depth int, seen map[string]string) {
	switch x := v.(type) {
	case nil:
		return
	case string:
		if x == "" {
			return
		}
	case []any:
		if len(x) == 0 {
			return
		}
		p := path + "[]"
		if _, ok := seen[p]; !ok {
			seen[p] = scalarExample(x[0])
		}
		if depth < maxDepth {
			for _, item := range x[:min(5, len(x))] {
				walk(item, p, depth+1, seen)
			}
		}
		return
	case map[string]any:
		if depth >= maxDepth {
			if _, ok := seen[path]; !ok {
				seen[path] = ""
			}
			return
		}
		for k, child := range x {
			p := k
			if path != "" {
				p = path + "." + k
			}
			walk(child, p, depth+1, seen)
		}
		return
	}
	if _, ok := seen[path]; !ok || seen[path] == "" {
		seen[path] = scalarExample(v)
	}
}

func scalarExample(v any) string {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		s = strconv.FormatBool(x)
	default:
		return ""
	}
	r := []rune(s)
	if len(r) > 80 {
		r = r[:80]
	}
	return string(r)
}

var reSecretKey = regexp.MustCompile(`(?i)secret|password|token|recovery_?key|private`)

// redact removes values that look like secrets and shortens long lists.
func redact(v any) any {
	switch x := v.(type) {
	case []any:
		n := len(x)
		if n > 15 {
			out := make([]any, 0, 16)
			for _, item := range x[:15] {
				out = append(out, redact(item))
			}
			return append(out, fmt.Sprintf("… %d more", n-15))
		}
		out := make([]any, n)
		for i, item := range x {
			out[i] = redact(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, child := range x {
			if reSecretKey.MatchString(k) {
				out[k] = "[redacted]"
			} else {
				out[k] = redact(child)
			}
		}
		return out
	}
	return v
}

// snapshot returns the core form.
func (c *capability) snapshot() core.SourceCapability {
	out := core.SourceCapability{Name: c.name, Label: c.label, Scope: c.scope, State: c.state, Count: c.count, Error: c.err, SyncMode: c.syncMode}
	if c.syncedAt != nil {
		t := *c.syncedAt
		out.SyncedAt = &t
	}
	for field, n := range c.counts {
		pct := 0.0
		if c.total > 0 {
			pct = math.Round(float64(n)/float64(c.total)*1000) / 10
		}
		out.Fields = append(out.Fields, core.FieldStat{Field: field, Filled: n, Pct: pct, Example: c.examples[field]})
	}
	sort.Slice(out.Fields, func(i, j int) bool { return out.Fields[i].Field < out.Fields[j].Field })
	for _, s := range c.samples {
		out.Samples = append(out.Samples, append(json.RawMessage(nil), s...))
	}
	return out
}

// restore shows a persisted capability until the next refresh replaces it.
func (c *capability) restore(saved core.SourceCapability) {
	if c.state != core.SourceStateNotRun || saved.State == "" {
		return
	}
	c.state, c.count, c.err, c.syncMode = saved.State, saved.Count, saved.Error, saved.SyncMode
	if saved.SyncedAt != nil {
		t := *saved.SyncedAt
		c.syncedAt = &t
	}
	c.total = 0
	c.counts, c.examples = map[string]int{}, map[string]string{}
	for _, f := range saved.Fields {
		c.counts[f.Field] = f.Filled
		c.examples[f.Field] = f.Example
		if f.Pct > 0 {
			if t := int(math.Round(float64(f.Filled) * 100 / f.Pct)); t > c.total {
				c.total = t
			}
		}
	}
	c.samples = nil
	for _, s := range saved.Samples {
		c.samples = append(c.samples, append(json.RawMessage(nil), s...))
	}
}
