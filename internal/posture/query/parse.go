package query

import (
	"context"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxQueryLength is the longest query (in characters) Parse accepts. Longer
// input is rejected before any scanning.
const MaxQueryLength = 4000

// Operators, longest / most specific first (PatchOps OPERATORS order).
var operators = []string{"not_contains_any", "not_contains_all", "not_starts_with", "not_ends_with",
	"not_contains", "contains_any", "contains_all", "not_in", "starts_with", "ends_with", "not_exists",
	"contains", "exists", "in", "!=", ">=", "<=", "=", ">", "<", "~"}

func unaryOp(op string) bool { return op == "exists" || op == "not_exists" }

// negatedOp maps an operator written after "!" to its negation.
func negatedOp(op string) (string, bool) {
	switch op {
	case "contains", "~":
		return "not_contains", true
	case "in":
		return "not_in", true
	case "exists":
		return "not_exists", true
	case "contains_any", "contains_all", "starts_with", "ends_with":
		return "not_" + op, true
	case "not_contains":
		return "contains", true
	case "not_in":
		return "in", true
	case "not_exists":
		return "exists", true
	case "not_contains_any", "not_contains_all", "not_starts_with", "not_ends_with":
		return strings.TrimPrefix(op, "not_"), true
	}
	return "", false
}

// isSpace matches JavaScript's \s.
func isSpace(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' }

// isWord matches JavaScript's \w.
func isWord(r rune) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// Rune-level matchers over in[k:]. Each returns the end index or -1.

func litCI(in []rune, k int, lit string) int {
	for _, c := range lit {
		if k >= len(in) || unicode.ToLower(in[k]) != c {
			return -1
		}
		k++
	}
	return k
}

func spaces(in []rune, k int) int {
	if k >= len(in) || !isSpace(in[k]) {
		return -1
	}
	for k < len(in) && isSpace(in[k]) {
		k++
	}
	return k
}

func boundary(in []rune, k int) bool { return k >= len(in) || !isWord(in[k]) }

// relAt matches (not\s+|!)?r/ and reports the negation.
func relAt(in []rune, k int) (end int, negate bool) {
	if e := litCI(in, k, "not"); e >= 0 {
		if s := spaces(in, e); s >= 0 {
			if r := litCI(in, s, "r/"); r >= 0 {
				return r, true
			}
		}
	}
	if e := litCI(in, k, "!r/"); e >= 0 {
		return e, true
	}
	if e := litCI(in, k, "r/"); e >= 0 {
		return e, false
	}
	return -1, false
}

// joinAt matches (and|or)\s+e/ (a new top-level clause).
func joinAt(in []rune, k int) int {
	for _, w := range []string{"and", "or"} {
		if e := litCI(in, k, w); e >= 0 {
			if s := spaces(in, e); s >= 0 {
				if r := litCI(in, s, "e/"); r >= 0 {
					return r
				}
			}
		}
	}
	return -1
}

// orAt matches or\b.
func orAt(in []rune, k int) int {
	if e := litCI(in, k, "or"); e >= 0 && boundary(in, e) {
		return e
	}
	return -1
}

// termStartAt matches f/ | !?r/ | not\s+r/.
func termStartAt(in []rune, k int) bool {
	if litCI(in, k, "f/") >= 0 {
		return true
	}
	e, _ := relAt(in, k)
	return e >= 0
}

// valueStop finds where a bare value ends (PatchOps' stop regex):
// whitespace before f/, r/, a clause join or an OR before a term; a ")"; or
// whitespace before "(" that opens a group of terms.
func valueStop(in []rune, from int) int {
	for i := from; i < len(in); i++ {
		if in[i] == ')' {
			return i
		}
		if !isSpace(in[i]) {
			continue
		}
		// Every position of a whitespace run sees the same j, so test the
		// run once (at its first space) and then skip it: linear time.
		j := spaces(in, i)
		switch {
		case termStartAt(in, j), joinAt(in, j) >= 0:
			return i
		}
		if e := litCI(in, j, "or"); e >= 0 {
			if s := spaces(in, e); s >= 0 && s < len(in) && (termStartAt(in, s) || in[s] == '(') {
				return i
			}
		}
		if j < len(in) && in[j] == '(' {
			k := j + 1
			for k < len(in) && isSpace(in[k]) {
				k++
			}
			if termStartAt(in, k) {
				return i
			}
		}
		i = j - 1
	}
	return -1
}

type parser struct {
	ctx   context.Context
	in    []rune
	pos   int
	steps int
}

// checkCtx reports cancellation of the request context every few terms.
func (p *parser) checkCtx() error {
	if p.ctx == nil {
		return nil
	}
	p.steps++
	if p.steps%32 != 0 {
		return nil
	}
	return p.ctx.Err()
}

func (p *parser) skip() {
	for p.pos < len(p.in) && isSpace(p.in[p.pos]) {
		p.pos++
	}
}

func (p *parser) errf(msg string, pos int) error { return &Error{Msg: msg, Position: pos} }

func (p *parser) peekLit(lit string) bool {
	p.skip()
	return litCI(p.in, p.pos, lit) >= 0
}

func (p *parser) parseValue() (val string, list []string, isList bool, err error) {
	p.skip()
	if p.pos < len(p.in) && p.in[p.pos] == '(' {
		start := p.pos
		depth := 0
		for ; p.pos < len(p.in); p.pos++ {
			if p.in[p.pos] == '(' {
				depth++
			}
			if p.in[p.pos] == ')' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if depth != 0 {
			return "", nil, false, p.errf("Unclosed value list", start)
		}
		inner := string(p.in[start+1 : p.pos])
		p.pos++
		items := []string{}
		for _, item := range strings.Split(inner, ",") {
			item = strings.TrimFunc(item, isSpace)
			item = trimQuotes(item)
			if item != "" {
				items = append(items, item)
			}
		}
		return "", items, true, nil
	}
	if p.pos < len(p.in) && (p.in[p.pos] == '"' || p.in[p.pos] == '\'' || p.in[p.pos] == '“') {
		closer := p.in[p.pos]
		if closer == '“' {
			closer = '”'
		}
		end := -1
		for k := p.pos + 1; k < len(p.in); k++ {
			if p.in[k] == closer {
				end = k
				break
			}
		}
		if end < 0 {
			return "", nil, false, p.errf("Unclosed quote", p.pos)
		}
		v := string(p.in[p.pos+1 : end])
		p.pos = end + 1
		return v, nil, false, nil
	}
	stop := valueStop(p.in, p.pos)
	end := len(p.in)
	if stop >= 0 {
		end = stop
	}
	v := strings.TrimFunc(string(p.in[p.pos:end]), isSpace)
	p.pos = end
	if v == "" {
		return "", nil, false, p.errf("Missing value", p.pos)
	}
	return v, nil, false, nil
}

// trimQuotes removes one leading and one trailing ' or " (PatchOps
// /^["']|["']$/g).
func trimQuotes(s string) string {
	if strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "'") {
		s = s[1:]
	}
	if strings.HasSuffix(s, `"`) || strings.HasSuffix(s, "'") {
		s = s[:len(s)-1]
	}
	return s
}

func (p *parser) parseFilter(e *entityDef) (*Node, error) {
	p.pos += 2 // "f/"
	p.skip()
	fieldStart := p.pos
	end := p.pos
	if end < len(p.in) && (isWord(p.in[end]) && !(p.in[end] >= '0' && p.in[end] <= '9')) {
		end++
		for end < len(p.in) && (isWord(p.in[end]) || p.in[end] == '.') {
			end++
		}
	}
	if end == fieldStart {
		return nil, p.errf("Expected a field name after f/", p.pos)
	}
	fieldName := string(p.in[fieldStart:end])
	p.pos = end
	f, err := resolveField(e, fieldName, fieldStart)
	if err != nil {
		return nil, err
	}
	p.skip()
	op := ""
	// "!op" negates any word operator: !contains_any, !in, !starts_with, !exists…
	// ("!=" is its own operator).
	bang := false
	if p.pos < len(p.in) && p.in[p.pos] == '!' && p.pos+1 < len(p.in) && p.in[p.pos+1] != '=' {
		bang = true
		p.pos++
	}
	for _, cand := range operators {
		if isWord(rune(cand[0])) {
			if k := litCI(p.in, p.pos, cand); k >= 0 && boundary(p.in, k) {
				op = cand
				break
			}
		} else if strings.HasPrefix(string(p.in[p.pos:min(len(p.in), p.pos+len(cand))]), cand) {
			op = cand
			break
		}
	}
	if op == "" {
		return nil, p.errf(`Expected an operator after "`+fieldName+`" (=, !=, <, >, contains, contains_any, in, exists…)`, p.pos)
	}
	p.pos += len([]rune(op))
	if bang {
		neg, ok := negatedOp(op)
		if !ok {
			return nil, p.errf(`"!`+op+`" is not an operator; use != or a word operator such as !contains_any`, p.pos-len([]rune(op))-1)
		}
		op = neg
	}
	node := &Node{Type: "filter", Field: f.name, Op: op}
	if unaryOp(op) {
		return node, nil
	}
	valueStart := p.pos
	v, list, isList, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	if isList {
		node.Values = list
	} else {
		node.Value = &v
	}
	if err := validateValue(f, op, node.expected()); err != nil {
		err.(*Error).Position = valueStart
		for err.(*Error).Position < len(p.in) && isSpace(p.in[err.(*Error).Position]) {
			err.(*Error).Position++
		}
		return nil, err
	}
	return node, nil
}

func (p *parser) parseTerm(e *entityDef) (*Node, error) {
	if err := p.checkCtx(); err != nil {
		return nil, err
	}
	if p.peekLit("f/") {
		return p.parseFilter(e)
	}
	p.skip()
	if end, negate := relAt(p.in, p.pos); end >= 0 {
		p.pos = end
		if !p.peekLit("(") {
			return nil, p.errf(`Expected "(" after r/`, p.pos)
		}
		p.pos++
		inner, err := p.parseClause()
		if err != nil {
			return nil, err
		}
		if e.relation(inner.Entity) == nil {
			rel := e.relationNames()
			if rel == "" {
				rel = "none"
			}
			return nil, p.errf(e.name+" has no related "+inner.Entity+". Related entities: "+rel, p.pos)
		}
		if !p.peekLit(")") {
			return nil, p.errf(`Expected ")" to close r/ (`, p.pos)
		}
		p.pos++
		return &Node{Type: "relation", Negate: negate, Clause: inner}, nil
	}
	if p.peekLit("(") {
		start := p.pos
		p.pos++
		expr, err := p.parseExpr(e)
		if err != nil {
			return nil, err
		}
		if expr == nil {
			return nil, p.errf("Empty parentheses", start)
		}
		if !p.peekLit(")") {
			return nil, p.errf(`Expected ")" to close the group`, p.pos)
		}
		p.pos++
		return expr, nil
	}
	return nil, nil
}

func (p *parser) atAndStop() bool {
	p.skip()
	return joinAt(p.in, p.pos) >= 0 || orAt(p.in, p.pos) >= 0 || (p.pos < len(p.in) && p.in[p.pos] == ')')
}

func (p *parser) parseAnd(e *entityDef) (*Node, error) {
	var items []Node
	for {
		if p.atAndStop() || p.pos >= len(p.in) {
			break
		}
		term, err := p.parseTerm(e)
		if err != nil {
			return nil, err
		}
		if term == nil {
			break
		}
		items = append(items, *term)
	}
	switch len(items) {
	case 0:
		return nil, nil
	case 1:
		return &items[0], nil
	}
	return &Node{Type: "and", Items: items}, nil
}

func (p *parser) parseExpr(e *entityDef) (*Node, error) {
	var items []Node
	first, err := p.parseAnd(e)
	if err != nil {
		return nil, err
	}
	if first != nil {
		items = append(items, *first)
	}
	for {
		p.skip()
		if orAt(p.in, p.pos) < 0 || joinAt(p.in, p.pos) >= 0 {
			break
		}
		p.pos = orAt(p.in, p.pos)
		next, err := p.parseAnd(e)
		if err != nil {
			return nil, err
		}
		if next == nil {
			return nil, p.errf(`Expected a condition after "OR"`, p.pos)
		}
		items = append(items, *next)
	}
	switch len(items) {
	case 0:
		return nil, nil
	case 1:
		return &items[0], nil
	}
	return &Node{Type: "or", Items: items}, nil
}

func (p *parser) parseClause() (*Clause, error) {
	p.skip()
	start := p.pos
	if litCI(p.in, p.pos, "e/") < 0 {
		return nil, p.errf(`Expected "e/" followed by an entity, e.g. "e/ Device"`, p.pos)
	}
	p.pos += 2
	p.skip()
	end := p.pos
	for end < len(p.in) && ((p.in[end] >= 'a' && p.in[end] <= 'z') || (p.in[end] >= 'A' && p.in[end] <= 'Z') || p.in[end] == '_') {
		end++
	}
	if end == p.pos {
		return nil, p.errf("Expected an entity name after e/", p.pos)
	}
	name := string(p.in[p.pos:end])
	p.pos = end
	e, err := resolveEntity(name, start)
	if err != nil {
		return nil, err
	}
	expr, err := p.parseExpr(e)
	if err != nil {
		return nil, err
	}
	return &Clause{Entity: e.name, Expr: expr}, nil
}

// Parse parses a top-level query.
//
// Grammar (case-insensitive keywords):
//
//	query   := clause (("and" | "or") clause)*
//	clause  := "e/" Entity expr
//	expr    := andExpr ("OR" andExpr)*
//	andExpr := term term*
//	term    := "f/" Field op value | ["!" | "not"] "r/" "(" clause ")" | "(" expr ")"
//
// Queries longer than MaxQueryLength characters are rejected.
func Parse(src string) (Query, error) { return ParseContext(context.Background(), src) }

// ParseContext is Parse that stops when ctx is done (returning ctx.Err()).
func ParseContext(ctx context.Context, src string) (Query, error) {
	if !IsLegacy(src) {
		legacy, err := Translate(src)
		if err != nil {
			return nil, err
		}
		q, err := parseLegacy(ctx, legacy)
		if err != nil {
			if e, ok := err.(*Error); ok {
				return nil, &Error{Msg: e.Msg, Position: 0}
			}
			return nil, err
		}
		return q, nil
	}
	return parseLegacy(ctx, src)
}

func parseLegacy(ctx context.Context, src string) (Query, error) {
	if err := checkLength(src); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return parse(ctx, src)
}

// checkLength rejects src longer than MaxQueryLength characters without
// scanning more than a bounded prefix of it.
func checkLength(src string) error {
	if len(src) > utf8.UTFMax*MaxQueryLength || utf8.RuneCountInString(src) > MaxQueryLength {
		return &Error{Msg: "Query is too long (max " + strconv.Itoa(MaxQueryLength) + " characters)", Position: -1}
	}
	return nil
}

func parse(ctx context.Context, src string) (Query, error) {
	p := &parser{ctx: ctx, in: []rune(src)}
	first, err := p.parseClause()
	if err != nil {
		return nil, err
	}
	q := Query{{Clause: *first}}
	for {
		p.skip()
		if joinAt(p.in, p.pos) < 0 {
			break
		}
		join := "and"
		if litCI(p.in, p.pos, "or") >= 0 {
			join = "or"
		}
		p.pos += len(join)
		c, err := p.parseClause()
		if err != nil {
			return nil, err
		}
		q = append(q, Joined{Join: join, Clause: *c})
	}
	p.skip()
	if p.pos < len(p.in) {
		end := min(len(p.in), p.pos+20)
		return nil, p.errf(`Unexpected text "`+string(p.in[p.pos:end])+`"`, p.pos)
	}
	for _, j := range q {
		if j.Clause.Entity != EntityDevice {
			return nil, p.errf(`Top-level queries must start with "e/ Device"`, 0)
		}
	}
	return q, nil
}

// ParseEntityClause parses a clause on a non-device entity (e.g. a rule's
// detection "e/ Software f/ Name contains Forcepoint"); entity "" accepts
// any related entity, otherwise the clause must be on that entity.
func ParseEntityClause(src, entity string) (*Clause, error) {
	if err := checkLength(src); err != nil {
		return nil, err
	}
	q, err := parse(context.Background(), "e/ Device r/ ( "+src+" )")
	if err != nil {
		return nil, err
	}
	var c *Clause
	if len(q) == 1 && q[0].Clause.Expr != nil && q[0].Clause.Expr.Type == "relation" && !q[0].Clause.Expr.Negate {
		c = q[0].Clause.Expr.Clause
	}
	if c == nil || (entity != "" && c.Entity != entity) {
		return nil, &Error{Msg: "Expected a condition on " + entity, Position: -1}
	}
	return c, nil
}

// Normalize collapses whitespace (the key of query metric series).
func Normalize(src string) string { return strings.Join(strings.FieldsFunc(src, isSpace), " ") }
