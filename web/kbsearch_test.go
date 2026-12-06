package web

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/docs"
)

// kbHarness loads kbsynonyms.js and kbsearch.js under node, builds the
// index from the real knowledge base (every article README.md lists) and
// runs body with S = window.OrdinodeKBSearch, SYN = the synonyms, IDX = the
// index and INPUT = the parsed input. It returns stdout.
func kbHarness(t *testing.T, body string, input any) []byte {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	var libs []string
	for _, name := range []string{"kbsynonyms.js", "kbsearch.js"} {
		src, err := fs.ReadFile(FS(), name)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, src, 0o600); err != nil {
			t.Fatal(err)
		}
		libs = append(libs, "require("+strconvQuote(p)+");")
	}
	kb := docs.KB()
	readme, err := fs.ReadFile(kb, "README.md")
	if err != nil {
		t.Fatal(err)
	}
	type article struct {
		Slug string `json:"slug"`
		MD   string `json:"md"`
	}
	var arts []article
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`\]\(([a-z0-9-]+)\.md\)`).FindAllStringSubmatch(string(readme), -1) {
		if seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		b, err := fs.ReadFile(kb, m[1]+".md")
		if err != nil {
			t.Fatal(err)
		}
		arts = append(arts, article{m[1], string(b)})
	}
	in, _ := json.Marshal(map[string]any{"articles": arts, "input": input})
	script := "global.window = {};\n" + strings.Join(libs, "\n") + "\n" +
		"var S = window.OrdinodeKBSearch, SYN = window.OrdinodeKBSynonyms;\n" +
		"var ALL = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n" +
		"var IDX = S.buildIndex(ALL.articles), INPUT = ALL.input;\n" + body
	cmd := exec.Command(node, "-e", script)
	cmd.Stdin = strings.NewReader(string(in))
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("node: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("node: %v", err)
	}
	return out
}

type kbHit struct {
	Slug    string `json:"slug"`
	Title   string `json:"title"`
	Heading string `json:"heading"`
	Anchor  string `json:"anchor"`
	Snippet struct {
		Text  string   `json:"text"`
		Marks [][2]int `json:"marks"`
	} `json:"snippet"`
	HeadingMarks [][2]int `json:"headingMarks"`
}

func kbSearch(t *testing.T, queries []string) map[string][]kbHit {
	t.Helper()
	out := kbHarness(t, `
var res = {};
INPUT.forEach(function (q) { res[q] = S.search(IDX, q, SYN); });
process.stdout.write(JSON.stringify(res));
`, queries)
	var res map[string][]kbHit
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// TestKBSearch covers typos, prefixes, synonyms (Jamf and Intune names
// included), ranking and highlighting against the real articles.
func TestKBSearch(t *testing.T) {
	cases := []struct {
		query, slug, anchor string // the first result ("-": the article's opening, no anchor)
	}{
		// Exact words; a heading match beats text only.
		{"smart group", "smart-and-static-groups", "-"},
		{"create a smart group", "smart-and-static-groups", "create-a-smart-group"},
		{"static group", "smart-and-static-groups", "-"},
		{"create static group", "smart-and-static-groups", "create-a-static-group"},
		// Typos: one edit (transposition too) for words of 5+ letters.
		{"smrat group", "smart-and-static-groups", ""},
		{"instal agnet", "install-the-agent", "-"},
		{"install the agent on a mac", "install-the-agent", ""},
		{"vulnerabilites", "fix-first-and-vulnerabilities", ""},
		{"crowdstirke", "connect-jamf-intune-crowdstrike", ""},
		// Prefixes.
		{"enrol", "install-the-agent", ""},
		{"dashbo", "", ""},
		// Synonyms.
		{"notification", "send-user-popups", ""},
		{"notifcation", "send-user-popups", ""},
		{"alert message", "send-user-popups", ""},
		{"smart computer group", "smart-and-static-groups", "-"},
		{"smrat computer group", "smart-and-static-groups", "-"},
		{"dynamic group", "smart-and-static-groups", ""},
		{"extension attribute", "track-a-software-rollout", "5-create-one-device-rule-per-version"},
		{"jamf policy", "install-the-agent", "3-deploy-to-many-macs-with-jamf-optional"},
		{"widget", "", ""},
		{"exposure", "fix-first-and-vulnerabilities", ""},
		{"cve", "fix-first-and-vulnerabilities", "vulnerabilities-every-open-cve"},
		// A word mentioned once is enough when the knowledge base rarely
		// uses it, or when it is the whole query.
		{"Notifier", "send-user-popups", ""},
		{"Regina", "send-user-popups", ""},
		{"FileVault", "search-and-save", ""},
		// Stop words are ignored.
		{"how do I send a popup", "send-user-popups", ""},
	}
	// No answer: the only match is a word mentioned once in passing (the
	// "Lock" icon in a list), or a generic word alone does not cover it.
	none := []string{"printer toner xyzzy", "", "how do i lock a computer", "lock", "lockout", "wake on lan", "bitlocker recovery key computer"}
	queries := append([]string{}, none...)
	for _, c := range cases {
		queries = append(queries, c.query)
	}
	res := kbSearch(t, queries)
	for _, c := range cases {
		hits := res[c.query]
		if len(hits) == 0 {
			t.Errorf("%q: no results", c.query)
			continue
		}
		top := hits[0]
		if c.slug != "" && top.Slug != c.slug {
			t.Errorf("%q: first result %s#%s (%s), want %s", c.query, top.Slug, top.Anchor, top.Heading, c.slug)
		}
		if c.anchor == "-" && top.Anchor != "" {
			t.Errorf("%q: first result %s#%s, want the article's opening section", c.query, top.Slug, top.Anchor)
		}
		if c.anchor != "" && c.anchor != "-" && top.Anchor != c.anchor {
			t.Errorf("%q: first result %s#%s, want #%s", c.query, top.Slug, top.Anchor, c.anchor)
		}
		perArticle := map[string]int{}
		for _, h := range hits {
			perArticle[h.Slug]++
			if perArticle[h.Slug] > 2 {
				t.Errorf("%q: more than two results from %s", c.query, h.Slug)
			}
			for _, m := range h.Snippet.Marks {
				if m[0] < 0 || m[1] > len([]rune(h.Snippet.Text))+1 || m[0] >= m[1] {
					t.Errorf("%q: bad mark %v in %q", c.query, m, h.Snippet.Text)
				}
			}
		}
	}
	if hits := res["dashbo"]; len(hits) == 0 || !strings.Contains(strings.ToLower(hits[0].Heading+hits[0].Snippet.Text), "dashboard") {
		t.Errorf("prefix dashbo: %+v", res["dashbo"])
	}
	if hits := res["widget"]; len(hits) == 0 {
		t.Error("widget (synonym of dashboard) found nothing")
	}
	for _, q := range none {
		if hits := res[q]; len(hits) != 0 {
			t.Errorf("%q found %d results, want none (first %s#%s)", q, len(hits), hits[0].Slug, hits[0].Anchor)
		}
	}
	// The matched words are highlighted in the heading.
	top := res["create a smart group"][0]
	if len(top.HeadingMarks) != 3 {
		t.Errorf("smart group: heading marks %v in %q", top.HeadingMarks, top.Heading)
	}
}

// TestKBSearchRanking: a title match outranks a heading match, which
// outranks a match in the text.
func TestKBSearchRanking(t *testing.T) {
	out := kbHarness(t, `
var idx = S.buildIndex([
  {slug: 'body', md: '# Other\n\n## Intro\n\nSomething about the rollout and the rollout plan.\n'},
  {slug: 'heading', md: '# Another\n\n## Rollout steps\n\nText.\n'},
  {slug: 'title', md: '# Rollout guide\n\nIntro text.\n\n## Part\n\nMore.\n'}
]);
process.stdout.write(JSON.stringify(S.search(idx, 'rollout', []).map(function (r) { return r.slug + '#' + r.anchor; })));
`, nil)
	var got []string
	_ = json.Unmarshal(out, &got)
	want := []string{"title#", "heading#rollout-steps", "body#intro"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ranking %v, want %v", got, want)
	}
}

// TestKBSearchHelpers: edit distance, anchors (GitHub style, repeats
// numbered) and the "try" suggestion for a misspelt query.
func TestKBSearchHelpers(t *testing.T) {
	out := kbHarness(t, `
var used = {};
process.stdout.write(JSON.stringify({
  d: [S.dist('agent', 'agnet', 2), S.dist('install', 'instal', 2), S.dist('abc', 'xyz12', 1)],
  a: [S.anchor('### 1. Open **Groups**'.replace(/^#+ /, ''), used), S.anchor('1. Open Groups', used), S.anchor('Integrations & sources', used), S.anchor('Fix first: what to patch first', used)],
  s: S.suggest(IDX, 'jamg', SYN).concat(S.suggest(IDX, 'printer setup', SYN)),
  q: [S.quality('lock', 'lockout'), S.quality('ab', 'abc'), S.quality('popup', 'popups')]
}));
`, nil)
	var got struct {
		D []int     `json:"d"`
		A []string  `json:"a"`
		S []string  `json:"s"`
		Q []float64 `json:"q"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.D[0] != 1 || got.D[1] != 1 || got.D[2] != 2 {
		t.Errorf("dist = %v", got.D)
	}
	want := []string{"1-open-groups", "1-open-groups-1", "integrations--sources", "fix-first-what-to-patch-first"}
	if strings.Join(got.A, ",") != strings.Join(want, ",") {
		t.Errorf("anchors %v, want %v", got.A, want)
	}
	// "jamg" -> "jamf"; "printer setup" has no close words that find anything.
	if len(got.S) != 1 || got.S[0] != "jamf" {
		t.Errorf("suggest = %v", got.S)
	}
	if got.Q[0] <= 0 || got.Q[1] != 0 || got.Q[2] <= 0 {
		t.Errorf("quality = %v", got.Q)
	}
}

// Every "?" page link (help.js CONTEXT) points at an article in the index
// and at a section that exists in it.
func TestKBContextLinks(t *testing.T) {
	src, err := fs.ReadFile(FS(), "help.js")
	if err != nil {
		t.Fatal(err)
	}
	entry := regexp.MustCompile(`\[/\^([^,]+)\$/, '([a-z0-9-]+)', '([a-z0-9_-]*)', '[^']+'\]`)
	var links [][2]string
	for _, m := range entry.FindAllStringSubmatch(string(src), -1) {
		links = append(links, [2]string{m[2], m[3]})
	}
	if len(links) < 9 {
		t.Fatalf("found %d CONTEXT entries in help.js", len(links))
	}
	out := kbHarness(t, `
var have = {};
IDX.docs.forEach(function (d) { have[d.slug] = true; have[d.slug + '#' + d.anchor] = true; });
process.stdout.write(JSON.stringify(INPUT.map(function (l) { return !!have[l[0]] && (!l[1] || !!have[l[0] + '#' + l[1]]); })));
`, links)
	var ok []bool
	_ = json.Unmarshal(out, &ok)
	for i, l := range links {
		if i >= len(ok) || !ok[i] {
			t.Errorf("help.js CONTEXT links to %s#%s, which does not exist", l[0], l[1])
		}
	}
	for _, page := range []string{`\/groups`, `\/popups`, `\/agents`, `\/enrollment`, `\/settings\/sources`, `\/posture\/explore`, `\/fix-first`, `\/posture\/vulnerabilities`, `\/posture\/macos-updates`, `\/posture\/dashboards`} {
		if !strings.Contains(string(src), "[/^"+page) {
			t.Errorf("help.js CONTEXT has no entry for %s", page)
		}
	}
}
