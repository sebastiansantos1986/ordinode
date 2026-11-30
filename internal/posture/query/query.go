package query

import (
	"fmt"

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

// isList reports whether the filter value was a parenthesised list.
func (n *Node) isList() bool { return n.Value == nil && n.Values != nil }

// expected returns the filter's value(s) as PatchOps passes them to compare.
func (n *Node) expected() []string {
	if n.Value != nil {
		return []string{*n.Value}
	}
	return n.Values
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
