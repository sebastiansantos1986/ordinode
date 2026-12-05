// Ordinode console — dashboard layout (issue #25), pure functions.
//
// window.OrdinodeDashLayout (frozen): widget sizes, reordering, the PUT body
// of a dashboard, and where a dragged widget lands. No DOM here: fleet.js
// draws the edit mode and calls these. Tested under node by
// web/dashlayout_test.go.
(function () {
  'use strict';

  // Sizes a widget can have in the layout editor. "normal" (and no size) is
  // what dashboards saved before issue #25 have. Their grid is auto-fill
  // (380-420px columns): two widgets a row on a laptop, the full row for
  // tables and trends. In the editor they start as Medium (half) and Wide;
  // such dashboards keep the old grid until their layout is saved.
  var SIZES = [['small', 'Small (1/3)'], ['medium', 'Medium (1/2)'], ['wide', 'Wide (full row)']];
  var SIZE_NAMES = { small: 'Small', medium: 'Medium', wide: 'Wide' };

  function isSize(s) { return s === 'small' || s === 'medium' || s === 'wide'; }

  // effectiveSize is the size a widget is shown at.
  function effectiveSize(w) {
    var s = String((w && w.size) || '').trim().toLowerCase();
    if (isSize(s)) return s;
    return w && (w.type === 'table' || w.type === 'trend') ? 'wide' : 'medium';
  }

  // isLegacy: no widget has a size chosen in the layout editor, so the
  // dashboard keeps the grid it always had (auto-fill columns).
  function isLegacy(widgets) {
    return !(widgets || []).some(function (w) { var s = String(w.size || '').toLowerCase(); return s === 'small' || s === 'medium'; });
  }

  // move returns a copy of list with the item at from moved to index to
  // (an index in the result). Out-of-range indexes are clamped.
  function move(list, from, to) {
    var out = list.slice();
    if (from < 0 || from >= out.length) return out;
    to = Math.max(0, Math.min(out.length - 1, to));
    var x = out.splice(from, 1)[0];
    out.splice(to, 0, x);
    return out;
  }

  // toDashboard turns GET posture/dashboards/{id} (DashboardData: evaluated
  // widgets with counts, trends, devices…) back into the Dashboard that PUT
  // takes. PUT rejects unknown fields, so exactly the Widget and
  // WidgetSeries fields are kept (web/dashlayout_test.go checks this against
  // the Go types).
  function toDashboard(dd) {
    return {
      id: dd.dashboard.id, name: dd.dashboard.name,
      widgets: (dd.widgets || []).map(function (w) {
        return { id: w.id, title: w.title, type: w.type, group_by: w.group_by || undefined, size: w.size || undefined,
          series: (w.series || []).map(function (s) { return { label: s.label, query: s.query, tone: s.tone }; }) };
      })
    };
  }

  // snapshot is the layout of a list of widgets: [{id, size}] in order,
  // sizes as shown.
  function snapshot(widgets) {
    return (widgets || []).map(function (w) { return { id: w.id, size: effectiveSize(w) }; });
  }

  function sameLayout(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i].id !== b[i].id || a[i].size !== b[i].size) return false;
    return true;
  }

  // applyLayout puts the widgets of body (a Dashboard, freshly read) in the
  // order of layout and gives each its size. Widgets someone added since the
  // editor opened keep their place at the end; widgets removed since are
  // left out. Every other field is kept as it is.
  function applyLayout(body, layout) {
    var byId = {};
    (body.widgets || []).forEach(function (w) { byId[w.id] = w; });
    var used = {};
    var out = [];
    layout.forEach(function (l) {
      var w = byId[l.id];
      if (!w || used[l.id]) return;
      used[l.id] = true;
      var nw = Object.assign({}, w, { size: isSize(l.size) ? l.size : effectiveSize(w) });
      out.push(nw);
    });
    (body.widgets || []).forEach(function (w) {
      if (used[w.id]) return;
      out.push(Object.assign({}, w, { size: effectiveSize(w) }));
    });
    return Object.assign({}, body, { widgets: out });
  }

  // dropIndex says where a dragged widget lands. rects are the other
  // widgets' boxes ({left, top, right, bottom}) in order (the dragged one
  // and the placeholder left out); the result is an index into that list
  // (rects.length = at the end). Boxes whose tops are within 4px are one
  // row; a row reaches down to its tallest box. Above a row's bottom, the
  // widget goes before the first box of that row whose middle is right of
  // the pointer, or after the row's last box.
  function dropIndex(rects, x, y) {
    var rows = [];
    rects.forEach(function (r, i) {
      var row = rows.length ? rows[rows.length - 1] : null;
      if (row && Math.abs(r.top - row.top) <= 4) {
        row.items.push(i);
        row.bottom = Math.max(row.bottom, r.bottom);
      } else {
        rows.push({ top: r.top, bottom: r.bottom, items: [i] });
      }
    });
    for (var k = 0; k < rows.length; k++) {
      var row = rows[k];
      if (y > row.bottom) continue;
      for (var j = 0; j < row.items.length; j++) {
        var r = rects[row.items[j]];
        if (x < (r.left + r.right) / 2) return row.items[j];
      }
      return row.items[row.items.length - 1] + 1;
    }
    return rects.length;
  }

  // inside: the point is in the box (with a margin of pad pixels).
  function inside(r, x, y, pad) {
    pad = pad || 0;
    return !!r && x >= r.left - pad && x <= r.right + pad && y >= r.top - pad && y <= r.bottom + pad;
  }

  // autoScrollStep is how far to scroll (px, negative = up) when the
  // pointer is at y in a viewport from top to bottom: up to max px within
  // edge px of either edge, faster closer to it, 0 elsewhere.
  function autoScrollStep(y, top, bottom, edge, max) {
    edge = edge || 60; max = max || 18;
    if (y < top + edge) return -Math.ceil(max * Math.min(1, (top + edge - y) / edge));
    if (y > bottom - edge) return Math.ceil(max * Math.min(1, (y - (bottom - edge)) / edge));
    return 0;
  }

  // Screen reader announcements.
  function movedText(title, index, count) { return 'Moved ' + title + ' to position ' + (index + 1) + ' of ' + count; }
  function sizeText(title, size) { return title + ' is now ' + (SIZE_NAMES[size] || size).toLowerCase() + (size === 'wide' ? ' (full row)' : size === 'medium' ? ' (half a row)' : ' (a third of a row)'); }
  function positionText(index, count) { return 'Position ' + (index + 1) + ' of ' + count; }

  window.OrdinodeDashLayout = Object.freeze({
    SIZES: Object.freeze(SIZES.map(function (s) { return Object.freeze(s); })),
    isSize: isSize, effectiveSize: effectiveSize, isLegacy: isLegacy, move: move,
    toDashboard: toDashboard, snapshot: snapshot, sameLayout: sameLayout, applyLayout: applyLayout,
    dropIndex: dropIndex, inside: inside, autoScrollStep: autoScrollStep,
    movedText: movedText, sizeText: sizeText, positionText: positionText
  });
})();
