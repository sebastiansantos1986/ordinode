package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// layoutHarness runs body under node with L = window.OrdinodeDashLayout and
// INPUT = input; body prints JSON with console.log. The result is decoded
// into out.
func layoutHarness(t *testing.T, body string, input, out any) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := fs.ReadFile(FS(), "dashlayout.js")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "dashlayout.js")
	if err := os.WriteFile(p, src, 0o600); err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(input)
	script := "global.window = {};\nrequire(" + strconvQuote(p) + ");\n" +
		"var L = window.OrdinodeDashLayout;\n" +
		"var INPUT = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n" + body
	cmd := exec.Command(node, "-e", script)
	cmd.Stdin = bytes.NewReader(in)
	b, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("node: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("node: %v", err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("output %s: %v", b, err)
	}
}

// The PUT body built from GET posture/dashboards/{id} keeps every field of
// every widget and series, and nothing else: PUT decodes strictly (unknown
// fields are a 400), so this is checked against the Go types.
func TestDashLayoutToDashboardRoundTrip(t *testing.T) {
	change := 3
	want := core.Dashboard{ID: "dash_abc123", Name: "Acme security", Widgets: []core.Widget{
		{ID: "w_one", Title: "Forcepoint DLP", Type: "breakdown", GroupBy: "Platform", Size: "medium",
			Series: []core.WidgetSeries{{Label: "Installed", Query: "e/ Device", Tone: "good"}, {Label: "Missing", Query: "e/ Device f/ Platform = macos", Tone: "bad"}}},
		{ID: "w_two", Title: "Old widget", Type: "trend", Size: "normal", Series: []core.WidgetSeries{{Label: "x", Query: "e/ Device", Tone: "neutral"}}},
		{ID: "w_three", Title: "No size", Type: "number", Series: []core.WidgetSeries{{Label: "y", Query: "e/ Device", Tone: "warn"}}},
	}}
	dd := core.DashboardData{GeneratedAt: time.Now(), Dashboard: core.DashboardRef{ID: want.ID, Name: want.Name, WidgetCount: 3}}
	for _, w := range want.Widgets {
		wd := core.WidgetData{Widget: w, Warning: "w", Error: "e"}
		for _, s := range w.Series {
			wd.Series = append(wd.Series, core.SeriesData{WidgetSeries: s, Count: 7, Description: "d", Trend: []core.TrendPoint{{Date: "2026-12-01", Count: 1}},
				Change: &change, ChangeSince: "2026-11-28", Groups: []core.GroupCount{{Label: "macOS", Count: 2}}, Devices: []core.FleetDeviceSummary{{}}})
		}
		dd.Widgets = append(dd.Widgets, wd)
	}
	var raw json.RawMessage
	layoutHarness(t, "console.log(JSON.stringify(L.toDashboard(INPUT)));", dd, &raw)
	var got core.Dashboard
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("PUT body %s does not decode strictly: %v", raw, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip lost fields:\n got %+v\nwant %+v", got, want)
	}
	// Every JSON field of Widget and WidgetSeries is written by toDashboard
	// (a field added to the Go type must be added there too).
	for _, typ := range []reflect.Type{reflect.TypeOf(core.Widget{}), reflect.TypeOf(core.WidgetSeries{})} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
			if !bytes.Contains(raw, []byte(`"`+name+`":`)) {
				t.Errorf("toDashboard does not write %s.%s", typ.Name(), name)
			}
		}
	}
}

func TestDashLayoutPureFunctions(t *testing.T) {
	var got map[string]any
	layoutHarness(t, `
var a = ['a','b','c','d','e','f'];
var out = {
  move13: L.move(a, 1, 3).join(''), move50: L.move(a, 5, 0).join(''), moveClamp: L.move(a, 0, 99).join(''), moveBad: L.move(a, 9, 0).join(''),
  unchanged: a.join(''),
  sizes: [{size:'small'},{size:'Medium'},{size:'wide'},{size:'normal',type:'donut'},{type:'table'},{size:'normal',type:'trend'},{size:'huge',type:'number'}].map(L.effectiveSize).join(','),
  legacy: [L.isLegacy([{size:'normal'},{size:'wide'},{}]), L.isLegacy([{size:'normal'},{size:'small'}]), L.isLegacy([])],
  moved: L.movedText('Forcepoint DLP', 2, 6),
  sized: L.sizeText('Forcepoint DLP', 'wide'),
  same: [L.sameLayout([{id:'a',size:'small'}],[{id:'a',size:'small'}]), L.sameLayout([{id:'a',size:'small'}],[{id:'a',size:'wide'}])],
  scroll: [L.autoScrollStep(55, 52, 900, 60, 20), L.autoScrollStep(400, 52, 900, 60, 20), L.autoScrollStep(899, 52, 900, 60, 20), L.autoScrollStep(-50, 52, 900, 60, 20)]
};
// A 3-column grid: row 1 a b c (b is tall), row 2 d e, row 3 f (wide).
function r(l, t, w, h) { return {left: l, top: t, right: l + w, bottom: t + h}; }
var rects = [r(0,0,100,100), r(110,0,100,250), r(220,0,100,100), r(0,260,100,100), r(110,260,100,100), r(0,370,320,80)];
out.drop = [
  L.dropIndex(rects, 10, 50),   // left half of a -> before a
  L.dropIndex(rects, 90, 50),   // right half of a -> before b
  L.dropIndex(rects, 300, 50),  // right half of c -> after c (before d)
  L.dropIndex(rects, 50, 200),  // below a, but row 1 reaches 250 -> before b
  L.dropIndex(rects, 300, 300), // right of e -> after e (before f)
  L.dropIndex(rects, 10, 400),  // left of f -> before f
  L.dropIndex(rects, 300, 400), // right half of f -> at the end
  L.dropIndex(rects, 10, 900),  // below everything -> at the end
  L.dropIndex([], 0, 0)
];
// applyLayout: new order and sizes; a widget added meanwhile stays at the
// end; one deleted meanwhile is left out; other fields are kept.
var body = {id:'dash_x', name:'N', widgets:[
  {id:'w_a', title:'A', type:'donut', size:'normal', series:[{label:'l', query:'q', tone:'good'}]},
  {id:'w_b', title:'B', type:'table', series:[{label:'l', query:'q', tone:'bad'}]},
  {id:'w_new', title:'New', type:'number', series:[]}]};
var res = L.applyLayout(body, [{id:'w_b', size:'medium'}, {id:'w_gone', size:'wide'}, {id:'w_a', size:'small'}]);
out.apply = res.widgets.map(function (w) { return w.id + ':' + w.size; }).join(' ');
out.applyKeeps = res.widgets[1].series[0].tone + ' ' + res.id + ' ' + res.name + ' ' + body.widgets[0].size;
console.log(JSON.stringify(out));
`, nil, &got)
	want := map[string]any{
		"move13": "acdbef", "move50": "fabcde", "moveClamp": "bcdefa", "moveBad": "abcdef", "unchanged": "abcdef",
		"sizes":      "small,medium,wide,medium,wide,wide,medium",
		"legacy":     []any{true, false, true},
		"moved":      "Moved Forcepoint DLP to position 3 of 6",
		"sized":      "Forcepoint DLP is now wide (full row)",
		"same":       []any{true, false},
		"scroll":     []any{-19.0, 0.0, 20.0, -20.0},
		"drop":       []any{0.0, 1.0, 3.0, 1.0, 5.0, 5.0, 6.0, 6.0, 0.0},
		"apply":      "w_b:medium w_a:small w_new:medium",
		"applyKeeps": "good dash_x N normal",
	}
	for k, v := range want {
		if !reflect.DeepEqual(got[k], v) {
			t.Errorf("%s = %#v, want %#v", k, got[k], v)
		}
	}
}
