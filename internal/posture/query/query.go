package query

import (
	"fmt"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Error is a syntax or validation error with the 0-based character position
// (-1 when not tied to a position). errors.Is(err, core.ErrInvalid) is true.
type Error struct {
	Msg      string
	Position int
}

func (e *Error) Error() string {
	if e.Position < 0 {
		return e.Msg
	}
	return fmt.Sprintf("%s (at character %d)", e.Msg, e.Position+1)
}

// Unwrap makes errors.Is(err, core.ErrInvalid) work.
func (e *Error) Unwrap() error { return core.ErrInvalid }

// Node is one expression node. JSON form (sent to the console's visual
// builder by GET /api/v1/posture/query/parse):
//
//	{"type":"filter","field":"Platform","op":"=","value":"windows"}
//	{"type":"filter","field":"Name","op":"contains_any","values":["a","b"]}
//	{"type":"relation","negate":true,"clause":{...Clause}}
//	{"type":"and"|"or","items":[...Node]}
type Node struct {
	Type   string   `json:"type"`
	Field  string   `json:"field,omitempty"` // canonical field name
	Op     string   `json:"op,omitempty"`    // lower-case operator
	Value  *string  `json:"value,omitempty"` // nil for exists / not_exists and lists
	Values []string `json:"values,omitempty"`
	Negate bool     `json:"negate,omitempty"`
	Clause *Clause  `json:"clause,omitempty"`
	Items  []Node   `json:"items,omitempty"`
}

// Clause is "e/ <Entity> <expr>". Expr nil = match everything.
type Clause struct {
	Entity string `json:"entity"` // canonical entity name
	Expr   *Node  `json:"expr,omitempty"`
}

// Joined is one top-level clause and how it joins the previous result.
type Joined struct {
	Join   string `json:"join,omitempty"` // "" (first), "and", "or"
	Clause Clause `json:"clause"`
}

// Query is a parsed top-level query (every clause is on Device).
type Query []Joined

// Entities (canonical names).
const (
	EntityDevice             = "Device"
	EntityApp                = "App" // alias Software
	EntitySecurityPatch      = "SecurityPatch"
	EntityMissingPatch       = "MissingPatch"
	EntityVulnerability      = "Vulnerability"
	EntityExtensionAttribute = "ExtensionAttribute"
	EntityUser               = "User"
	EntityGroup              = "Group"
	EntitySoftwareRule       = "SoftwareRule"
	EntityIssue              = "Issue"
)

// Parse parses a top-level query.
func Parse(src string) (Query, error) { return nil, core.ErrNotImplemented }

// ParseEntityClause parses a clause on a non-device entity (e.g. a rule's
// detection "e/ Software f/ Name contains Forcepoint"); entity "" accepts
// any related entity, otherwise the clause must be on that entity.
func ParseEntityClause(src, entity string) (*Clause, error) { return nil, core.ErrNotImplemented }

// Run returns the indexes of the devices matching q (in input order).
func Run(q Query, devices []core.FleetDevice, now time.Time) []int { return nil }

// MatchDevice reports whether one device matches q.
func MatchDevice(q Query, d *core.FleetDevice, now time.Time) bool { return false }

// MatchApp reports whether an app matches an App clause.
func MatchApp(c *Clause, app core.SourceApp, now time.Time) bool { return false }

// GroupValue is the breakdown bucket of a Device field: bools Yes/No/Unknown,
// dates "≤ 1 day" / "≤ 7 days" / "≤ 30 days" / "> 30 days" / "Never",
// empty -> "Unknown". Unknown field -> *Error.
func GroupValue(d *core.FleetDevice, field string, now time.Time) (string, error) {
	return "", core.ErrNotImplemented
}

// Describe renders a plain-English summary ("Windows devices, seen in the
// last 7 days, with software whose name contains “chrome”.").
func Describe(q Query) string { return "" }

// DescribeClause renders one clause.
func DescribeClause(c *Clause) string { return "" }

// Reference documents every entity, field, operator and suggestion
// (GET /api/v1/posture/config "reference").
func Reference() map[string]core.QueryEntity { return nil }

// ReferencedGroups extracts the Group conditions of the sources (queries
// that fail to parse are ignored), deduplicated.
func ReferencedGroups(sources []string) []core.GroupCondition { return nil }

// Normalize collapses whitespace (the key of query metric series).
func Normalize(src string) string { return "" }
