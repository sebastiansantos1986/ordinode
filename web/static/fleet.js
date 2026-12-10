// Ordinode Console: Security posture screens (Posture, Dashboards, Search,
// Vulnerabilities, Device rules) and Settings › Integrations & sources.
// Ported from the PatchOps console; rendered with the helpers of app.js
// (window.Ordinode). Same security rule as app.js: data is only ever
// inserted as text through h(), never as HTML.
(function () {
  'use strict';

  var O = window.Ordinode;
  if (!O) return;
  var h = O.h, add = O.add, clear = O.clear, api = O.api, get = O.get, items = O.items, enc = O.enc;
  var button = O.button, pill = O.pill, statusText = O.statusText, table = O.table, tableCard = O.tableCard;
  var crumbs = O.crumbs, pageHead = O.pageHead, actionButton = O.actionButton, field = O.field, select = O.select;
  var timeEl = O.timeEl, fmtAgo = O.fmtAgo, plural = O.plural, toast = O.toast, errMsg = O.errMsg, dash = O.dash;
  var platformLabel = O.platformLabel, srOnly = O.srOnly, kvGrid = O.kvGrid, present = O.present;

  // ---------------------------------------------------------------------
  // Shared vocabulary

  var SEVERITY = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', healthy: 'Healthy', none: 'None' };
  var RISK_ORDER = ['critical', 'high', 'medium', 'low', 'healthy'];
  var OS_STATUS = {
    current: ['Current', 'green'], update_available: ['Update available', 'orange'], older_release: ['Older release', 'orange'],
    below_minimum: ['Below minimum', 'red'], unsupported: ['Unsupported', 'red'], unknown: ['Unknown', 'gray']
  };
  var OS_ORDER = ['current', 'update_available', 'older_release', 'below_minimum', 'unsupported', 'unknown'];
  var SOURCE_STATE = {
    ok: ['Live', 'green'], syncing: ['Syncing', 'blue'], pending: ['Pending', 'blue'], stale: ['Stale', 'orange'], error: ['Error', 'red'],
    not_configured: ['Not connected', 'gray'], disabled: ['Disabled', 'gray'], no_permission: ['No permission', 'orange'], not_run: ['Not run', 'gray']
  };

  // Colour only where action is needed: critical red, high orange, the rest
  // neutral.
  function calmColor(s) { return s === 'critical' ? 'red' : s === 'high' ? 'orange' : 'gray'; }
  function sevPill(s) { return pill(SEVERITY[s] || s || 'Unknown', calmColor(s)); }
  function riskText(s) { return statusText(SEVERITY[s] || s || 'Unknown', calmColor(s)); }
  function osStatus(s) { var v = OS_STATUS[s] || OS_STATUS.unknown; return statusText(v[0], v[1]); }
  function sourceState(st) { var v = SOURCE_STATE[st] || [st || 'Unknown', 'gray']; return pill(v[0], v[1]); }
  function pct(v) { return v === null || v === undefined ? '—' : (Math.round(v * 10) / 10) + '%'; }
  function nf(n) { return Number(n || 0).toLocaleString(); }
  function osLabel(os, platform) {
    os = os || {};
    var n = os.name || platformLabel(platform);
    return os.version ? n + ' ' + os.version : n;
  }
  function boolText(b, yes, no) { return b === true ? (yes || 'Yes') : b === false ? (no || 'No') : 'Unknown'; }
  function w5(fraction) {
    var p = Math.round(Math.max(0, Math.min(1, fraction || 0)) * 20) * 5;
    if (fraction > 0 && p === 0) p = 5;
    return 'w' + p;
  }
  function meter(value, color) {
    return h('span', { class: 'bar bar-' + color, 'aria-hidden': 'true' }, h('span', { class: w5((value || 0) / 100) }));
  }
  function meterColor(v) { return v === null || v === undefined ? 'gray' : v >= 90 ? 'green' : v >= 75 ? 'orange' : 'red'; }

  // fleetDeviceHref links a merged device: the Ordinode computer record when
  // there is one, else the posture-only device page.
  function fleetDeviceHref(fd, tab) {
    return fd.device_id ? '#/devices/' + enc(fd.device_id) + (tab ? '?tab=' + tab : '') : '#/posture/devices/' + enc(fd.id);
  }

  function exploreHref(q) { return '#/posture/explore?q=' + enc(q); }

  // ---------------------------------------------------------------------
  // SVG charts (attributes and classes only: the CSP forbids inline styles)

  var NS = 'http://www.w3.org/2000/svg';
  function s(tag, attrs, kids) {
    var el = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { if (attrs[k] !== null && attrs[k] !== undefined) el.setAttribute(k, String(attrs[k])); });
    (kids || []).forEach(function (k) { if (k) el.append(k); });
    return el;
  }

  // donut draws a ring of {label, count, tone}; tone is a colour class.
  function donut(series, label, opts) {
    opts = opts || {};
    var total = series.reduce(function (a, x) { return a + (x.count || 0); }, 0);
    var r = 15.9155, c = 100; // circumference 100 makes dash lengths percentages
    var off = 25;
    var kids = [s('circle', { cx: 21, cy: 21, r: r, class: 'ring-bg' })];
    // A small gap (the surface shows through) separates slices when there
    // are several; tiny slices keep at least a sliver.
    var slices = series.filter(function (x) { return x.count > 0; }).length;
    var gap = slices > 1 ? 0.9 : 0;
    series.forEach(function (x) {
      if (!x.count || !total) return;
      var len = (x.count / total) * c;
      var drawn = Math.max(0.4, len - gap);
      kids.push(s('circle', { cx: 21, cy: 21, r: r, class: 'ring tone-' + (x.tone || 'neutral'), 'stroke-dasharray': drawn.toFixed(2) + ' ' + (c - drawn).toFixed(2), 'stroke-dashoffset': off.toFixed(2) }));
      off -= len;
      if (off < 0) off += c;
    });
    var centerText = opts.center != null ? String(opts.center) : nf(total);
    var numEl = s('text', { x: 21, y: opts.word ? 22.2 : 23.5, class: 'ring-num' + (opts.center ? (centerText.length > 4 ? ' big long' : ' big') : ''), 'text-anchor': 'middle' });
    kids.push(numEl);
    var wordEl = null;
    if (opts.word) { wordEl = s('text', { x: 21, y: 27.5, class: 'ring-word ' + (opts.wordTone || ''), 'text-anchor': 'middle' }); kids.push(wordEl); }
    var svgEl = s('svg', { viewBox: '0 0 42 42', class: 'donut', role: 'img', 'aria-label': (label || 'Chart') + ': ' + series.map(function (x) { return shown(x.label) + ' ' + x.count; }).join(', ') }, kids);
    numEl.textContent = centerText;
    if (wordEl) wordEl.textContent = opts.word;
    return svgEl;
  }

  // shown is how a stored value is displayed in breakdowns and legends:
  // platform keys ("windows", "macos") get their product names; everything
  // else is shown as is. Stored values and queries are unchanged.
  var SHOWN = { macos: 'macOS', windows: 'Windows', ios: 'iOS', ipados: 'iPadOS' };
  function shown(label) {
    var t = String(label == null ? '' : label);
    return Object.prototype.hasOwnProperty.call(SHOWN, t) ? SHOWN[t] : t;
  }

  function legend(series, hrefFn) {
    var total = series.reduce(function (a, x) { return a + (x.count || 0); }, 0) || 1;
    return h('ul', { class: 'legend' }, series.map(function (x) {
      var kids = [h('i', { class: 'swatch tone-' + (x.tone || 'neutral'), 'aria-hidden': 'true' }), h('span', { class: 'legend-label', text: shown(x.label), title: shown(x.label) }),
        h('b', { text: nf(x.count) }), h('span', { class: 'muted small', text: ' ' + Math.round((x.count / total) * 1000) / 10 + '%' })];
      var href = hrefFn ? hrefFn(x) : null;
      return h('li', null, href ? h('a', { href: href }, kids) : kids);
    }));
  }

  // columns draws vertical bars (one per series) with counts and labels.
  function columns(series, label, hrefFn) {
    var max = Math.max.apply(null, series.map(function (x) { return x.count || 0; }).concat([1]));
    var n = Math.max(1, series.length), W = 100 * n, H = 120, gap = 44, bw = (W - gap * (n + 1)) / n;
    var kids = [];
    series.forEach(function (x, i) {
      var hgt = Math.max(2, Math.round(((x.count || 0) / max) * (H - 4)));
      kids.push(s('rect', { x: (gap + i * (bw + gap)).toFixed(1), y: H - hgt, width: bw.toFixed(1), height: hgt, rx: 3, class: 'col tone-' + (x.tone || 'neutral') }));
    });
    var svgEl = s('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'columns', preserveAspectRatio: 'none', role: 'img', 'aria-label': (label || 'Chart') + ': ' + series.map(function (x) { return shown(x.label) + ' ' + x.count; }).join(', ') }, kids);
    return h('div', { class: 'columns-wrap' }, svgEl, h('div', { class: 'columns-legend cols-' + Math.min(n, 8) }, series.map(function (x) {
      var href = hrefFn ? hrefFn(x) : null;
      var inner = [h('b', { text: nf(x.count) }), h('span', { text: shown(x.label), title: shown(x.label) })];
      return href ? h('a', { href: href }, inner) : h('div', null, inner);
    })));
  }

  // meters draws thin progress bars with the share of each series.
  function meters(series, hrefFn) {
    var total = series.reduce(function (a, x) { return a + (x.count || 0); }, 0) || 1;
    return h('ul', { class: 'meters' }, series.map(function (x) {
      var pctv = Math.round(((x.count || 0) / total) * 1000) / 10;
      var href = hrefFn ? hrefFn(x) : null;
      var name = [h('i', { class: 'swatch tone-' + (x.tone || 'neutral'), 'aria-hidden': 'true' }), shown(x.label)];
      return h('li', { class: 'meter-row' }, href ? h('a', { href: href }, name) : h('span', null, name),
        h('span', null, h('b', { text: nf(x.count) }), h('span', { class: 'muted', text: ' · ' + pctv + '%' })),
        h('span', { class: 'meter', 'aria-hidden': 'true' }, h('span', { class: 'tone-' + (x.tone || 'neutral') + ' ' + w5((x.count || 0) / total) })));
    }));
  }

  // lineChart draws one or more series [{label, tone, points:[{date, value}]}].
  function lineChart(series, label, opts) {
    opts = opts || {};
    var W = 320, H = opts.height || 80, padT = 6, padB = 4;
    var all = [];
    series.forEach(function (x) { x.points.forEach(function (p) { all.push(p.value); }); });
    var n = series.length ? Math.max.apply(null, series.map(function (x) { return x.points.length; })) : 0;
    if (n < 2) return h('p', { class: 'muted small', text: opts.empty || 'The trend appears after a second daily data point.' });
    var min = opts.min != null ? opts.min : Math.min.apply(null, all);
    var max = opts.max != null ? opts.max : Math.max.apply(null, all);
    if (max === min) { max += 1; min = Math.max(0, min - 1); }
    var x = function (i, len) { return 2 + (i / Math.max(1, len - 1)) * (W - 8); };
    var y = function (v) { return padT + (1 - (v - min) / (max - min)) * (H - padT - padB); };
    var kids = [s('line', { x1: 0, x2: W, y1: H - padB, y2: H - padB, class: 'axis' })];
    series.forEach(function (sr) {
      var pts = sr.points;
      var d = pts.map(function (p, i) { return (i ? 'L' : 'M') + x(i, pts.length).toFixed(1) + ',' + y(p.value).toFixed(1); }).join('');
      kids.push(s('path', { d: d, class: 'line tone-' + (sr.tone || 'neutral') }));
    });
    var first = series[0].points[0], lastP = series[0].points[series[0].points.length - 1];
    var desc = series.map(function (sr) { var p = sr.points; return sr.label + ' from ' + p[0].value + ' to ' + p[p.length - 1].value; }).join('; ');
    // The SVG stretches to the card width (lines keep their stroke width);
    // the date labels are HTML so they are not stretched with it.
    return h('div', { class: 'linechart-wrap' },
      s('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'linechart', preserveAspectRatio: 'none', role: 'img', 'aria-label': label + ': ' + desc }, kids),
      h('div', { class: 'axis-dates', 'aria-hidden': 'true' }, h('span', { text: shortDate(first.date) }), h('span', { text: shortDate(lastP.date) })));
  }

  function shortDate(d) {
    var t = Date.parse(String(d) + 'T12:00:00');
    return isNaN(t) ? String(d) : new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  }

  // barList renders [{label, count, tone, href}] as horizontal bars.
  function barList(rows, total) {
    var max = total || Math.max.apply(null, rows.map(function (r) { return r.count; }).concat([1]));
    return h('ul', { class: 'bars' }, rows.map(function (r) {
      return h('li', { class: 'bar-row' },
        r.href ? h('a', { href: r.href, text: shown(r.label) }) : h('span', { text: shown(r.label) }),
        h('span', { class: 'bar bar-' + (r.tone || 'blue'), 'aria-hidden': 'true' }, h('span', { class: w5(r.count / max) })),
        h('span', { class: 'bar-num', text: nf(r.count) }));
    }));
  }

  function toneColor(t) { return t === 'good' ? 'green' : t === 'bad' ? 'red' : t === 'warn' ? 'orange' : 'blue'; }

  // ---------------------------------------------------------------------
  // Posture

  function sourcesStrip(sources) {
    if (!sources || !sources.length) return null;
    return h('ul', { class: 'source-strip', 'aria-label': 'Data sources' }, sources.map(function (src) {
      var sub = src.state === 'ok' ? plural(src.device_count || 0, 'device') + ' · synced ' + fmtAgo(src.synced_at)
        : src.state === 'syncing' ? (src.progress || 'Syncing…')
          : src.state === 'stale' ? 'Last good sync ' + fmtAgo(src.synced_at)
            : src.state === 'not_configured' ? 'Not connected' : src.error || (SOURCE_STATE[src.state] || [src.state])[0];
      return h('li', { class: 'source-chip' },
        h('div', null, h('b', { text: src.label || O.SOURCE_LABELS[src.source] || src.source }), h('div', { class: 'cell-sub', text: sub })),
        sourceState(src.state));
    }));
  }

  function statusBanner(data) {
    var srcs = data.sources || [];
    var problems = srcs.filter(function (x) { return x.error && x.configured !== false; });
    var active = srcs.filter(function (x) { return x.state === 'syncing'; });
    if (problems.length) {
      return h('details', { class: 'warn banner' },
        h('summary', { text: problems.length === 1 ? (problems[0].label || problems[0].source) + ' needs attention' : problems.length + ' data sources need attention' }),
        problems.map(function (x) { return h('p', null, h('b', { text: (x.label || x.source) + ': ' }), x.error); }),
        problems.some(function (x) { return x.state === 'stale'; }) ? h('p', { text: 'Showing the last successful sync until the next attempt.' }) : null);
    }
    if (active.length || data.syncing || data.feeds_progress) {
      return h('p', { class: 'notice', role: 'status' }, 'Refreshing device data',
        active.length ? ': ' + active.map(function (x) { return (x.label || x.source) + ' ' + (x.progress || 'starting…'); }).join(' · ') : '',
        data.feeds_progress ? ' · ' + data.feeds_progress : '', '. This page updates by itself.');
    }
    return null;
  }

  // App paths CSV: computer, app path, and Jamf / Intune / CrowdStrike check-ins.
  function appPathsURL(params) {
    var tz = '';
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { tz = ''; }
    var q = new URLSearchParams();
    Object.keys(params).forEach(function (k) { if (params[k]) q.set(k, params[k]); });
    if (tz) q.set('tz', tz);
    return '/posture/app-paths.csv?' + q.toString();
  }

  function appPathsCard(names) {
    var listId = 'app-paths-names';
    var appIn = h('input', { type: 'text', list: listId, placeholder: 'BeyondTrust', autocomplete: 'off', 'aria-label': 'Application name' });
    var dl = h('datalist', { id: listId }, (names || []).slice(0, 1500).map(function (n) { return h('option', { value: n }); }));
    var plat = select([['', 'All platforms'], ['windows', 'Windows'], ['macos', 'macOS']], '');
    var show = select([['all', 'All computers'], ['installed', 'Installed only'], ['missing', 'Missing only']], 'all');
    var err = h('p', { class: 'form-error', role: 'alert' });
    appIn.addEventListener('input', function () { err.textContent = ''; });
    var btn = button('Download CSV', null, 'btn-primary');
    btn.addEventListener('click', O.busy(btn, function () {
      var app = appIn.value.trim();
      if (!app) { err.textContent = 'Enter an application name.'; appIn.focus(); return null; }
      return O.download(appPathsURL({ app: app, platform: plat.value, show: show.value }), 'app-paths.csv')
        .catch(function (e) { err.textContent = errMsg(e); });
    }));
    return h('section', { class: 'card', 'aria-labelledby': 'pst-paths' },
      h('div', { class: 'card-head' }, h('h2', { id: 'pst-paths', text: 'Export app paths' })),
      h('p', { class: 'card-note', text: 'One row per computer: where the app is installed, and when the computer last checked in to Jamf, Intune and CrowdStrike.' }),
      h('div', { class: 'form-row' }, field('Application', appIn), field('Platform', plat), field('Computers', show)),
      dl, err,
      h('div', { class: 'form-actions' }, btn));
  }

  function viewPosture(ctx) {
    var q = ctx.query;
    var filt = { q: q.get('q') || '', platform: q.get('platform') || '', risk: q.get('risk') || '', source: q.get('source') || '', issue: q.get('issue') || '', app: q.get('app') || '', appPlatform: q.get('app_platform') || '' };
    var limit = 50;
    // The device table is paged and filtered by the server.
    function deviceParams(offset) {
      return { q: filt.q, platform: filt.platform, risk: filt.risk, source: filt.source, issue: filt.issue, app: filt.app, app_platform: filt.appPlatform, offset: offset || '', limit: limit };
    }
    // A bad deep-link filter (400) must not break the rest of the page.
    var firstPage = get('/posture/devices', deviceParams(0)).catch(function (e) { return { items: [], count: 0, total: 0, error: errMsg(e) }; });
    // 3rd-party apps card (apprisk.js): optional, left out when the server
    // does not have the view yet.
    var appRisk = window.OrdinodeAppRisk ? get('/posture/app-risk/summary').catch(function () { return null; }) : Promise.resolve(null);
    return Promise.all([get('/posture/summary'), firstPage, appRisk]).then(function (res) {
      var data = res[0];
      var sum = data.summary || {};
      var settings = data.settings || {};

      // Header actions.
      var syncBtn = actionButton('Sync now', 'btn-primary', function () {
        toast('Syncing every source; this can take a minute…');
        return api('POST', '/posture/sync', { full: false }).then(function () { toast('Sync finished'); ctx.reload(); });
      });
      var exportBtn = button('Export CSV', null);
      exportBtn.addEventListener('click', O.busy(exportBtn, function () { return O.download('/posture/export.csv', 'posture.csv'); }));

      // Score.
      var score = sum.score;
      var grade = score == null ? ['No devices', 'gray'] : score >= 85 ? ['Good', 'green'] : score >= 70 ? ['Fair', 'orange'] : ['At risk', 'red'];
      var attention = ((sum.by_risk || {}).critical || 0) + ((sum.by_risk || {}).high || 0);
      var trend = (data.trend || []).map(function (p) { return { date: p.date, value: p.score }; });
      var scoreCard = h('section', { class: 'card', 'aria-labelledby': 'pst-score' },
        h('div', { class: 'card-head' }, h('h2', { id: 'pst-score', text: 'Posture score' }), pill(grade[0], grade[1])),
        h('div', { class: 'score' }, h('span', { class: 'score-value', text: score == null ? '—' : String(score) }), h('span', { class: 'score-of', text: '/ 100' })),
        h('p', { class: 'card-note', text: !sum.devices ? 'No devices yet.' : attention ? nf(attention) + ' of ' + nf(sum.devices) + ' devices need attention.' : 'All ' + nf(sum.devices) + ' devices are in good shape.' }),
        lineChart([{ label: 'Score', tone: 'neutral', points: trend }], 'Posture score trend', { min: 0, max: 100 }),
        h('details', { class: 'small' }, h('summary', { text: 'How it is scored' }),
          h('p', { class: 'muted', text: '100 means no open issues. Each device loses 40 points per critical, 20 per high, 8 per medium and 3 per low issue; the score is the average over all devices.' })));

      var byRisk = sum.by_risk || {};
      var healthCard = h('section', { class: 'card', 'aria-labelledby': 'pst-health' },
        h('div', { class: 'card-head' }, h('h2', { id: 'pst-health', text: 'Device health' }), h('span', { class: 'muted small', text: nf(sum.windows) + ' Windows · ' + nf(sum.macos) + ' macOS' })),
        sum.devices ? h('div', { class: 'chart-row' },
          donut(RISK_ORDER.map(function (k) { return { label: SEVERITY[k], count: byRisk[k] || 0, tone: k }; }), 'Devices by risk level'),
          legend(RISK_ORDER.map(function (k) { return { key: k, label: SEVERITY[k], count: byRisk[k] || 0, tone: k }; }), function (x) { return '#/posture?risk=' + x.key; }))
          : emptyFleet());

      var behindInstalls = data.behind_installs || 0;
      var kpis = [
        ['Disk encrypted', sum.encrypted_pct, nf(data.unencrypted) + ' unencrypted', '#/posture/explore?q=' + enc('e/ Device f/ Encrypted = false'), 'lock'],
        ['Intune compliant', sum.compliant_pct, nf(data.noncompliant) + ' non-compliant', null, 'check'],
        ['OS current', sum.os_current_pct, nf(data.os_unsupported) + ' unsupported', null, 'computer'],
        ['Checked in ≤ 7 days', sum.checked_in_7d_pct, 'Stale after ' + (settings.stale_days || 14) + ' days', null, 'pulse'],
        ['Apps current', sum.apps_current_pct, nf(behindInstalls) + ' outdated installs', '#/findings', 'apps']
      ];
      var kpiRow = h('div', { class: 'stats' }, kpis.map(function (k) {
        var mc = meterColor(k[1]);
        var kids = [O.tileIcon(k[4], mc === 'orange' ? 'amber' : mc), h('div', { class: 'stat-label', text: k[0] }), h('div', { class: 'stat-value', text: pct(k[1]) }), meter(k[1], mc),
          h('div', { class: 'stat-sub', text: k[1] == null ? 'No data from connected sources' : k[2] })];
        return k[3] ? h('a', { class: 'stat has-icon', href: k[3] }, kids) : h('div', { class: 'stat has-icon' }, kids);
      }));

      // Top risks.
      var risks = (data.top_risks || []).slice(0, 8);
      var riskMax = Math.max.apply(null, risks.map(function (r) { return r.count; }).concat([1]));
      var risksCard = h('section', { class: 'card', 'aria-labelledby': 'pst-risks' },
        h('h2', { id: 'pst-risks', text: 'Top risks' }),
        h('p', { class: 'card-note', text: 'Ranked by severity × devices affected. Select one to filter the device list.' }),
        risks.length ? h('ul', { class: 'risk-list' }, risks.map(function (r) {
          var plat = r.platforms || {};
          return h('li', null, h('a', { href: '#/posture?issue=' + enc(r.id), class: 'risk-row', 'data-issue': r.id, onClick: function (ev) { ev.preventDefault(); setFilter({ issue: r.id, app: '', app_platform: '' }); } },
            sevPill(r.severity),
            h('span', { class: 'risk-title' }, h('b', { text: r.title }), h('span', { class: 'cell-sub', text: [plat.macos ? plat.macos + ' Mac' : '', plat.windows ? plat.windows + ' Windows' : ''].filter(Boolean).join(' · ') })),
            h('span', { class: 'bar bar-' + O.sevColor(r.severity), 'aria-hidden': 'true' }, h('span', { class: w5(r.count / riskMax) })),
            h('b', { class: 'bar-num', text: nf(r.count) })));
        })) : h('div', { class: 'empty-state' }, h('p', { text: 'No open risks.' })));

      // Coverage.
      var c = data.coverage || {};
      var cov = [
        ['In Ordinode MDM', c.in_mdm, 'of ' + nf(sum.devices) + ' devices', false],
        ['Ordinode Agent installed', c.with_agent, nf(c.without_agent) + ' without', false],
        ['Macs in Jamf', c.in_jamf, 'of ' + nf(sum.macos) + ' Macs', false],
        ['Devices in Intune', c.in_intune, 'of ' + nf(sum.devices) + ' devices', false],
        ['In CrowdStrike', c.in_crowdstrike, nf(c.crowdstrike_reporting) + ' reported in 7 days', false],
        ['With app inventory', c.app_inventory, 'from any source', false],
        ['Macs missing from Jamf', c.macs_missing_jamf, 'seen only by other sources', c.macs_missing_jamf > 0],
        ['PCs missing from Intune', c.pcs_missing_intune, 'seen only by other sources', c.pcs_missing_intune > 0]
      ];
      var covCard = h('section', { class: 'card', 'aria-labelledby': 'pst-cov' },
        h('h2', { id: 'pst-cov', text: 'Sources & coverage' }),
        sourcesStrip(data.sources),
        h('dl', { class: 'cov-grid' }, cov.map(function (x) {
          return h('div', { class: x[3] ? 'cov alert' : 'cov' }, h('dt', { text: x[0] }), h('dd', null, h('b', { text: nf(x[1]) }), h('span', { class: 'cell-sub', text: x[2] })));
        })),
        h('a', { href: '#/settings/sources', class: 'small', text: 'Manage integrations & sources' }));

      // OS currency.
      var base = data.baselines || {};
      var osPlatforms = [['macos', 'macOS'], ['windows', 'Windows']].filter(function (p) { return (data.os || {})[p[0]] && data.os[p[0]].length; });
      var osCard = h('section', { class: 'card', 'aria-labelledby': 'pst-os' },
        h('h2', { id: 'pst-os', text: 'OS currency' }),
        h('p', { class: 'card-note', text: 'Latest: macOS ' + (base.macos_latest || '—') + ' · Windows ' + (base.windows_latest || '—') +
          (base.published ? ' (published by Apple / Microsoft)' : ' (newest seen on your devices)') + '.' }),
        osPlatforms.length ? osPlatforms.map(function (p) {
          var byStatus = (data.os_status || {})[p[0]] || {};
          var devCount = Object.keys(byStatus).reduce(function (a, k) { return a + byStatus[k]; }, 0);
          var series = OS_ORDER.map(function (st) {
            return { key: st, label: OS_STATUS[st][0], count: byStatus[st] || 0, tone: OS_STATUS[st][1] === 'green' ? 'good' : OS_STATUS[st][1] === 'red' ? 'bad' : OS_STATUS[st][1] === 'orange' ? 'warn' : 'neutral' };
          }).filter(function (x) { return x.count; });
          var versions = data.os[p[0]].slice().sort(function (a, b) { return b.count - a.count; });
          return h('div', { class: 'os-block' },
            h('h3', { text: p[1] + ' · ' + plural(devCount, 'device') }),
            h('div', { class: 'chart-row' }, donut(series, p[1] + ' OS status'), legend(series, function (x) { return exploreHref('e/ Device f/ Platform = ' + p[0] + ' f/ OSStatus = ' + x.key); })),
            h('details', null, h('summary', { text: 'Versions in use (' + versions.length + ')' }),
              h('div', { class: 'inner-table' }, table('', p[1] + ' versions', ['Version', 'Devices', 'Status'], versions.map(function (v) {
                return h('tr', null, h('td', null, v.version && v.version !== 'Unknown' ? h('a', { href: exploreHref('e/ Device f/ Platform = ' + p[0] + ' f/ OSVersion = ' + v.version), text: (v.name ? v.name + ' ' : '') + v.version }) : 'Unknown'),
                  h('td', { text: nf(v.count) }), h('td', null, osStatus(v.status)));
              })))));
        }) : h('p', { class: 'muted', text: 'No OS data yet.' }));

      // Outdated applications.
      var behind = data.apps_behind || [];
      var appsAll = false;
      var appsBody = h('div');
      function drawApps() {
        clear(appsBody);
        var rows = (appsAll ? behind : behind.slice(0, 8)).map(function (a) {
          return h('tr', null,
            h('td', { class: 'wrap-sm' }, h('a', { href: '#/posture?app=' + enc(a.name) + '&app_platform=' + a.platform, onClick: function (ev) { ev.preventDefault(); setFilter({ app: a.name, app_platform: a.platform, issue: '' }); }, text: a.name }),
              h('div', { class: 'cell-sub', text: platformLabel(a.platform) + (a.watchlisted ? ' · high-exposure app' : '') })),
            h('td', { text: nf(a.installs) }),
            h('td', null, h('b', { text: nf(a.behind) }), h('span', { class: 'muted small', text: ' (' + Math.round((a.behind / Math.max(1, a.installs)) * 100) + '%)' })),
            h('td', null, a.target_version || '—', h('div', { class: 'cell-sub', text: a.target_source === 'approved_baseline' ? 'approved baseline' : 'newest on your devices' })),
            h('td', null, sevPill(a.severity)),
            h('td', { class: 'right' }, h('a', { class: 'btn btn-small', 'data-write': true, href: '#/update-plans/new?app=' + enc(a.name) + '&platform=' + enc(a.platform) + '&target=' + enc(a.target_version || '') }, 'Plan update')));
        });
        appsBody.append(h('div', { class: 'inner-table' }, table('tbl-min-560', 'Outdated applications', ['Application', 'Installs', 'Behind', 'Target', 'Severity', srOnly('Actions')], rows, 'Every inventoried app is on its target version.')));
        if (behind.length > 8) appsBody.append(button(appsAll ? 'Show top 8' : 'Show all (' + behind.length + ')', function () { appsAll = !appsAll; drawApps(); O.applyRole(appsBody); }, 'btn-small'));
      }
      drawApps();
      var appsCard = h('section', { class: 'card', 'aria-labelledby': 'pst-apps' },
        h('h2', { id: 'pst-apps', text: 'Outdated applications' }),
        h('p', { class: 'card-note', text: 'Compared with your approved baseline (Patch catalog), or the newest version already deployed on your devices.' }),
        appsBody);

      // Device list with filters.
      var search = h('input', { type: 'search', 'aria-label': 'Search devices', placeholder: 'Search device, user, serial or app', value: filt.q, name: 'q' });
      var platSel = select([['', 'All platforms'], ['macos', 'macOS'], ['windows', 'Windows']], filt.platform, { 'aria-label': 'Platform', name: 'platform' });
      var riskSel = select([['', 'All risk levels']].concat(RISK_ORDER.map(function (k) { return [k, SEVERITY[k]]; })), filt.risk, { 'aria-label': 'Risk level', name: 'risk' });
      var srcSel = select([['', 'All sources'], ['mdm', 'In Ordinode MDM'], ['agent', 'Has Ordinode Agent'], ['no-agent', 'No Ordinode Agent'], ['intune', 'In Intune'], ['jamf', 'In Jamf'], ['crowdstrike', 'In CrowdStrike']], filt.source, { 'aria-label': 'Source', name: 'source' });
      var chipSlot = h('span');
      var countEl = h('span', { class: 'grow' });
      var listBody = h('tbody');
      var foot = h('div', { class: 'table-foot' });
      var shown = 0;
      var listSeq = 0;
      var listGen = 0; // bumped for every new first page

      function setFilter(changes) {
        Object.keys(changes).forEach(function (k) { filt[k === 'app_platform' ? 'appPlatform' : k] = changes[k]; });
        O.setQuery(function (sq) {
          Object.keys(changes).forEach(function (k) { if (changes[k]) sq.set(k, changes[k]); else sq.delete(k); });
        });
        loadDevices(0);
        listCard.scrollIntoView({ block: 'start' });
      }
      var issueTitles = {};
      (data.top_risks || []).forEach(function (r) { issueTitles[r.id] = r.title; });
      // loadDevices fetches one page (offset 0 replaces the table); answers
      // to superseded requests are dropped.
      function loadDevices(offset) {
        var seq = ++listSeq;
        // A new first page (filter or search changed): the old "Show more"
        // belongs to the previous list, so remove it until the new list is in.
        if (!offset) { listGen++; clear(foot); foot.append(h('span', { class: 'muted', text: 'Loading…' })); }
        return get('/posture/devices', deviceParams(offset)).then(function (pg) {
          if (seq === listSeq && ctx.alive()) drawDevices(pg, offset > 0);
        }, function (e) {
          if (seq !== listSeq || !ctx.alive()) return;
          if (offset > 0) toast(errMsg(e), true); else drawDevices({ items: [], count: 0, total: 0, error: errMsg(e) }, false);
        });
      }
      function drawDevices(pg, more) {
        var list = pg.items || [];
        if (pg.issue_title) issueTitles[filt.issue] = pg.issue_title;
        if (!more) { clear(listBody); shown = 0; }
        var firstNew = null;
        clear(chipSlot);
        if (filt.issue || filt.app) {
          chipSlot.append(button((filt.issue ? (issueTitles[filt.issue] || filt.issue) : 'Outdated ' + filt.app) + ' ✕', function () { setFilter({ issue: '', app: '', app_platform: '' }); }, 'btn-small chip', { 'aria-label': 'Clear filter' }));
        }
        shown += list.length;
        list.forEach(function (d) {
          var top = (d.issues || [])[0];
          var link = h('a', { class: 'name', href: fleetDeviceHref(d, 'posture'), text: d.hostname || d.serial_number || d.id });
          if (!firstNew) firstNew = link;
          listBody.append(h('tr', null,
            h('td', { class: 'cell-trunc' }, link,
              O.trunc([(d.user || {}).name || (d.user || {}).email, d.serial_number].filter(Boolean).join(' · '))),
            h('td', null, osLabel(d.os, d.platform), h('div', { class: 'cell-sub', text: (OS_STATUS[d.os_status] || OS_STATUS.unknown)[0] })),
            h('td', { text: O.sourceList(d.sources).map(function (k) { return O.sourceTag(d.sources, k); }).join(' · ') || '—' }),
            h('td', null, timeEl(d.last_check_in, true)),
            h('td', { text: boolText(d.encrypted) }),
            h('td', null, riskText(d.risk_level), h('div', { class: 'cell-sub', text: 'score ' + d.risk_score })),
            h('td', { class: 'wrap' }, top ? [top.title, h('span', { class: 'muted small', text: ' · ' + (SEVERITY[top.severity] || top.severity || '').toLowerCase() }), (d.issues.length > 1 ? h('span', { class: 'muted small', text: ' +' + (d.issues.length - 1) + ' more' }) : null)] : h('span', { class: 'muted', text: 'No issues' }))));
        });
        if (!pg.count) {
          listBody.append(h('tr', null, pg.error
            ? h('td', { class: 'empty', colspan: 7 }, 'These filters are not valid (the link may be old). ',
                button('Clear filters', function () { platSel.value = ''; riskSel.value = ''; srcSel.value = ''; search.value = ''; filt.q = ''; setFilter({ q: '', platform: '', risk: '', source: '', issue: '', app: '', app_platform: '' }); }, 'btn-link'))
            : h('td', { class: 'empty', colspan: 7, text: pg.total ? 'No devices match these filters.' : 'No devices yet. Enroll computers, install the Ordinode Agent or connect a source under Settings › Integrations & sources.' })));
        }
        if (more && firstNew) firstNew.focus();
        clear(countEl);
        countEl.append(h('b', { text: nf(pg.count) }), pg.count === pg.total ? ' devices' : ' of ' + nf(pg.total) + ' devices');
        clear(foot);
        foot.append(h('span', { class: 'muted', text: 'Showing ' + nf(Math.min(shown, pg.count)) + ' of ' + nf(pg.count) }));
        if (pg.next_offset != null) {
          var moreBtn = button('Show more', null, 'btn-small');
          var gen = listGen;
          moreBtn.addEventListener('click', O.busy(moreBtn, function () { return gen === listGen ? loadDevices(pg.next_offset) : null; }));
          foot.append(moreBtn);
        }
      }
      var timer = null;
      search.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { filt.q = search.value.trim(); O.setQuery(function (sq) { if (filt.q) sq.set('q', filt.q); else sq.delete('q'); }); loadDevices(0); }, 250); });
      platSel.addEventListener('change', function () { setFilter({ platform: platSel.value }); });
      riskSel.addEventListener('change', function () { setFilter({ risk: riskSel.value }); });
      srcSel.addEventListener('change', function () { setFilter({ source: srcSel.value }); });
      var listCard = h('section', { class: 'table-card', id: 'devices', 'aria-label': 'Devices' },
        h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, O.svg([['circle', { cx: '11', cy: '11', r: '7' }], ['path', { d: 'm20 20-3.5-3.5' }]], 14), search), platSel, riskSel, srcSel, chipSlot, countEl),
        h('div', { class: 'scroll-x' }, h('table', { class: 'tbl tbl-min-960' }, h('caption', { class: 'sr-only', text: 'Devices' }),
          h('thead', null, h('tr', null, ['Device', 'OS', 'Sources', 'Last check-in', 'Encrypted', 'Risk', 'Top issue'].map(function (t) { return h('th', { scope: 'col', text: t }); }))), listBody)),
        foot);
      drawDevices(res[1], false);

      var updated = h('span', null, 'Updated ', timeEl(data.generated_at, true));
      ctx.mount(crumbs([['Security posture'], ['Posture']]),
        pageHead('Posture', null, [updated, exportBtn, syncBtn]),
        statusBanner(data),
        h('div', { class: 'dash-grid' }, scoreCard, healthCard, res[2] ? window.OrdinodeAppRisk.summaryCard(res[2]) : null),
        kpiRow,
        h('div', { class: 'dash-grid' }, risksCard, covCard),
        h('div', { class: 'dash-grid' }, osCard, appsCard),
        appPathsCard(data.app_names || []),
        listCard);
      if (filt.issue || filt.app || filt.risk) listCard.scrollIntoView({ block: 'start' });

      // While a sync runs, poll quietly.
      if (data.syncing || (data.sources || []).some(function (x) { return x.state === 'syncing'; })) {
        setTimeout(function () { if (ctx.alive()) ctx.reload(); }, 8000);
      }
    });
  }

  function emptyFleet() {
    return h('div', { class: 'empty-state' }, h('p', { text: 'No devices yet.' }),
      h('p', { class: 'small', text: 'Enroll computers, install the Ordinode Agent, or connect Intune, Jamf or CrowdStrike.' }),
      h('div', { class: 'actions' }, h('a', { class: 'btn', href: '#/agents' }, 'Install the agent'), h('a', { class: 'btn', href: '#/settings/sources' }, 'Connect a source')));
  }

  // ---------------------------------------------------------------------
  // Merged device (posture view of one device)

  // conflictNote is one plain-words line for a FleetDevice conflict.
  function conflictNote(c, agentOnly) {
    var vals = c.values || {}, lbl = function (k) { return O.SOURCE_LABELS[k] || k; };
    var others = Object.keys(vals).filter(function (k) { return k !== c.used; }).map(function (k) { return lbl(k) + ' reports ' + vals[k]; }).join(', ');
    var text;
    switch (c.field) {
      case 'os_version':
        text = 'OS versions differ: ' + lbl(c.used) + ' ' + vals[c.used] + ' is used; ' + others +
          (c.note === 'rollback' ? '. That is the most recent report and it is lower: if the device was reimaged or restored, its vulnerabilities are those of the lower version.' : '.');
        break;
      case 'hostname': text = 'Names differ: ' + lbl(c.used) + ' calls it ' + vals[c.used] + ' (used); ' + others + '.'; break;
      case 'serial_number': text = 'Serial numbers differ: ' + lbl(c.used) + ' ' + vals[c.used] + ' is used; ' + others + '.'; break;
      case 'encrypted':
        text = 'Disk encryption differs: ' + lbl(c.used) + ' says ' + (vals[c.used] === 'true' ? 'on' : 'off') + ' (used); ' +
          Object.keys(vals).filter(function (k) { return k !== c.used; }).map(function (k) { return lbl(k) + ' says ' + (vals[k] === 'true' ? 'on' : 'off'); }).join(', ') + '.';
        break;
      case 'apps': text = 'App lists differ: ' + lbl(c.used) + ' ' + vals[c.used] + ' (used); ' + others + '.'; break;
      case 'serial_claim':
        text = c.reason === 'unconfirmed'
          ? 'Our agent reports this serial number and the same name, so the computer is counted once. Its data isn\'t used and popups don\'t go to it: its token doesn\'t match computers by serial number.'
          : c.reason === 'ambiguous'
            ? 'More than one of our agents reports this serial number (' + (vals.agent || '') + '), so none was joined to this computer.'
            : agentOnly
              ? 'This agent reports the serial number of a computer in ' + lbl(c.used) + ', but couldn\'t be confirmed (different name, or only the model matches), so it is listed separately.'
              : 'Our agent reports this serial number (' + (vals.agent || '') + ') but couldn\'t be confirmed (different name, or only the model matches), so it is listed as a separate computer.';
        break;
      default:
        if (!c.field) return null;
        text = c.field.replace(/_/g, ' ') + ' differs: ' + lbl(c.used) + ' ' + (vals[c.used] || '') + ' is used; ' + others + '.';
    }
    return h('p', { class: 'small text-orange', role: 'note', text: text });
  }

  // fleetDeviceSections renders a FleetDevice: issues, sources, apps behind,
  // rules, patches, vulnerabilities, apps and the raw source records.
  function fleetDeviceSections(fd) {
    var out = [];
    var srcRows = Object.keys(fd.sources || {}).map(function (k) {
      var p = fd.sources[k] || {};
      return h('tr', null, h('td', { text: O.sourceTag(fd.sources, k, O.SOURCE_LABELS) }), h('td', { class: 'mono', text: O.short(p.id) || '—' }),
        h('td', null, timeEl(p.last_check_in, true)), h('td', { text: p.os_version || '—' }),
        h('td', { text: (p.compliance && p.compliance !== 'unknown' ? p.compliance : '') || (p.managed === true ? 'Managed' : p.managed === false ? 'Not managed' : '—') }));
    });
    out.push(h('div', { class: 'grid-2' },
      h('section', { class: 'card', 'aria-label': 'Risk' },
        h('div', { class: 'card-head' }, h('h2', { text: 'Risk' }), riskText(fd.risk_level)),
        kvGrid(present([
          ['Risk score', String(fd.risk_score)],
          ['OS', osLabel(fd.os, fd.platform)],
          ['OS status', osStatus(fd.os_status)],
          ['Disk encryption', boolText(fd.encrypted, 'On', 'Off')],
          ['Compliance', fd.compliance || undefined],
          ['Last check-in', fd.last_check_in ? timeEl(fd.last_check_in, true) : 'Never'],
          ['Firewall', fd.security && fd.security.firewall != null ? boolText(fd.security.firewall, 'On', 'Off') : undefined],
          ['CrowdStrike sensor', fd.crowdstrike ? (fd.crowdstrike.version || 'Installed') + (fd.crowdstrike_reporting ? ' · reporting' : ' · not reporting') : undefined],
          ['Primary user', (fd.user || {}).name || (fd.user || {}).email || undefined],
          ['Serial number', fd.serial_number || undefined, 'mono']
        ]), 'kv-1')),
      h('section', { class: 'card', 'aria-label': 'Issues' },
        h('h2', { text: 'Issues (' + (fd.issues || []).length + ')' }),
        (fd.issues || []).length ? h('ul', { class: 'issue-list' }, fd.issues.map(function (i) {
          return h('li', null, sevPill(i.severity), h('div', null, h('b', { text: i.title }), i.detail ? h('div', { class: 'cell-sub', text: i.detail }) : null));
        })) : h('p', { class: 'text-green', text: 'No open issues.' }))));
    // Fields the sources disagree on (os_version "rollback": the most
    // recent report is lower than the version used), and agents that
    // report this serial number (serial_claim, see posture.Merge).
    var agentOnly = Object.keys(fd.sources || {}).join() === 'agent';
    var osConf = (fd.conflicts || []).map(function (c) { return conflictNote(c, agentOnly); }).filter(Boolean);
    out.push(tableCard('Seen by', table('tbl-min-560', 'Sources', ['Source', 'Source ID', 'Last check-in', 'OS version', 'State'], srcRows, 'No source reports this device.'),
      osConf.length ? h('div', null, osConf) : null));
    if ((fd.apps_behind || []).length) {
      out.push(tableCard('Applications behind target', table('tbl-min-560', 'Applications behind target', ['Application', 'Installed', 'Target', 'Severity'], fd.apps_behind.map(function (a) {
        return h('tr', null, h('td', { text: a.name }), h('td', { text: a.version }), h('td', null, a.target_version, h('div', { class: 'cell-sub', text: a.target_source === 'approved_baseline' ? 'approved baseline' : 'newest on your devices' })), h('td', null, sevPill(a.severity)));
      }))));
    }
    if ((fd.software || []).length) {
      out.push(tableCard('Device rules', table('tbl-min-560', 'Device rules', ['Rule', 'Mode', 'Status', 'Match'], fd.software.map(function (r) {
        var ok = (r.mode === 'required' && r.status === 'installed') || (r.mode === 'prohibited' && r.status === 'missing');
        return h('tr', null, h('td', null, r.name, h('div', { class: 'cell-sub', text: r.kind === 'os' ? 'OS rule' : 'Software rule' })), h('td', { text: r.mode === 'prohibited' ? 'Prohibited' : 'Required' }),
          h('td', null, r.status === 'unknown' ? statusText('Unknown', 'gray') : statusText(ok ? 'Pass' : 'Fail', ok ? 'green' : 'red')),
          h('td', { text: r.match ? r.match.name + ' ' + (r.match.version || '') : '—' }));
      }))));
    }
    if ((fd.patches || []).length) {
      out.push(tableCard('Windows updates', table('tbl-min-560', 'Windows updates', ['Update', 'Severity', 'Status', 'How we know'], fd.patches.map(function (p) {
        return h('tr', null, h('td', null, h('span', { class: 'mono', text: p.kb }), p.title ? h('div', { class: 'cell-sub', text: p.title }) : null), h('td', null, sevPill(p.severity)),
          h('td', null, statusText(p.status === 'installed' ? 'Installed' : p.status === 'missing' ? 'Missing' : 'Unknown', p.status === 'installed' ? 'green' : p.status === 'missing' ? 'red' : 'gray')),
          h('td', { text: p.method === 'build' ? 'OS build ≥ ' + (p.required_build || '?') : p.method === 'reported' ? 'Reported installed KBs' : p.method === 'spotlight' ? 'CrowdStrike Spotlight' : '—' }));
      }))));
    }
    if ((fd.vulnerabilities || []).length) {
      out.push(tableCard('Vulnerabilities (' + fd.vulnerabilities.length + ')', table('tbl-min-720', 'Vulnerabilities', ['CVE', 'Severity', 'CVSS', 'Exploit', 'Product', 'Fix', 'Source'], fd.vulnerabilities.slice(0, 300).map(function (v) {
        return h('tr', null, h('td', { class: 'mono', text: v.cve }), h('td', null, sevPill(String(v.severity || '').toLowerCase())), h('td', { text: v.score != null ? String(v.score) : '—' }),
          h('td', null, v.kev ? pill('CISA KEV', 'red') : (v.exploit || '—')), h('td', { class: 'wrap-sm', text: v.product || '—' }),
          h('td', { class: 'wrap-sm', text: v.fixed_in || (v.kbs || []).join(', ') || (v.remediation || []).join(', ') || '—' }),
          h('td', { class: 'muted', text: sourceText(v.sources || [v.source || 'crowdstrike'], v.feed ? [v.feed] : []) }));
      }))));
    }
    if ((fd.apps || []).length) {
      out.push(h('details', { class: 'card' }, h('summary', { text: 'Installed applications (' + fd.apps.length + ', from ' + (O.SOURCE_LABELS[fd.apps_source] || fd.apps_source || 'inventory') + ')' }),
        h('div', { class: 'inner-table' }, table('tbl-min-560', 'Installed applications', ['Name', 'Version', 'Publisher'], fd.apps.slice(0, 1000).map(function (a) {
          return h('tr', null, h('td', { text: a.name }), h('td', { text: a.version || '—' }), h('td', { text: a.publisher || '—' }));
        })))));
    }
    var raw = fd.raw || {};
    if (Object.keys(raw).length) {
      out.push(h('details', { class: 'card' }, h('summary', { text: 'Raw source records (secrets redacted)' }),
        Object.keys(raw).map(function (k) {
          return [h('h3', { text: O.SOURCE_LABELS[k] || k }), h('pre', { class: 'code', text: JSON.stringify(raw[k], null, 2) })];
        })));
    }
    return out;
  }

  function viewFleetDevice(ctx, id) {
    return get('/posture/devices/' + enc(id)).then(function (fd) {
      if (fd.device_id && fd.device_id !== id) { location.replace('#/devices/' + enc(fd.device_id) + '?tab=posture'); return null; }
      ctx.mount(crumbs([['Security posture'], ['Posture', '#/posture'], [fd.hostname || id]]),
        pageHead(fd.hostname || fd.serial_number || id, platformLabel(fd.platform) + ' · ' + (fd.model || 'Unknown model') + ' · not enrolled in Ordinode'),
        h('p', { class: 'notice', text: 'This device is reported only by external sources. Install the Ordinode Agent or enroll it in MDM to manage it here.' }),
        fleetDeviceSections(fd));
      return null;
    });
  }

  O.deviceTab({
    id: 'posture', label: 'Posture',
    render: function (d) {
      return get('/posture/devices/' + enc(d.id)).then(function (fd) {
        return fleetDeviceSections(fd);
      }, function (e) {
        if (e.status === 404) return h('div', { class: 'empty-state' }, h('p', { text: 'This computer is not in the posture data yet.' }), h('p', { class: 'small', text: 'Posture is computed from MDM inventory, the Ordinode Agent and connected sources; it refreshes every few minutes.' }));
        throw e;
      });
    }
  });

  // ---------------------------------------------------------------------
  // Search (route #/posture/explore): criteria rows, never query text.

  var C = window.OrdinodeCriteria;
  var L = window.OrdinodeDashLayout;
  // QUICK_PICKS start a search from plain-words rows.
  var QUICK_PICKS = [
    ['Macs without FileVault', [{ crit: 'platform', op: 'is', value: 'macos' }, { crit: 'encrypted', op: 'is', value: 'false' }]],
    ['Windows 11 seen this week', [{ crit: 'platform', op: 'is', value: 'windows' }, { crit: 'osrelease', op: 'is', value: '11' }, { crit: 'seen', op: 'within', value: '7' }]],
    ['CrowdStrike not reporting', [{ crit: 'seen', op: 'within', value: '7' }, { crit: 'csreporting', op: 'is', value: 'false' }]],
    ['Critical vulnerabilities', [{ crit: 'vuln', op: 'has', value: 'critical' }]],
    ['Not checked in for 30 days', [{ crit: 'seen', op: 'over', value: '30' }]],
    ['High or critical risk', [{ crit: 'risk', op: 'is', value: 'critical,high' }]]
  ];
  function groupBySelect(value, props) {
    return select([['', 'No breakdown']].concat(C.GROUP_BY), value || '', props);
  }

  function viewExplore(ctx) {
    return get('/posture/config').then(function (cfg) {
      var results = h('div', { 'aria-live': 'polite' });
      var groupSel = groupBySelect(ctx.query.get('group_by'), { 'aria-label': 'Break down by', name: 'group_by' });
      var timer = null, seq = 0, lastQuery = null;
      var b = C.builder({ query: ctx.query.get('q') || '', count: false, title: 'Search criteria', onChange: function () { clearTimeout(timer); timer = setTimeout(run, 450); } });
      groupSel.addEventListener('change', function () { run(); });

      function run() {
        var src = b.query();
        var my = ++seq;
        lastQuery = src;
        O.setQuery(function (sq) { if (src && src !== 'e/ Device') sq.set('q', src); else sq.delete('q'); if (groupSel.value) sq.set('group_by', groupSel.value); else sq.delete('group_by'); });
        clear(results);
        results.append(h('p', { class: 'loading', role: 'status', text: 'Searching…' }));
        return get('/posture/query', { q: src, group_by: groupSel.value, limit: 500 }).then(function (r) {
          if (my !== seq) return;
          clear(results);
          var devRows = (r.devices || []).map(function (d) {
            return h('tr', null, h('td', null, h('a', { class: 'name', href: fleetDeviceHref(d, 'posture'), text: d.hostname || d.id })), h('td', { text: platformLabel(d.platform) }),
              h('td', { text: osLabel(d.os, d.platform) }), h('td', { text: (d.user || {}).name || (d.user || {}).email || '—' }), h('td', null, timeEl(d.last_check_in, true)), h('td', null, riskText(d.risk_level)));
          });
          results.append(h('section', { class: 'card', 'aria-label': 'Result' },
            h('div', { class: 'card-head' }, h('h2', null, nf(r.count) + ' of ' + nf(r.total) + ' computers match'), button('Export CSV', function () { exportDevices(r.devices || []); }, 'btn-small')),
            r.warning ? h('p', { class: 'warn', text: r.warning }) : null,
            // Search reads the posture snapshot, refreshed every 2 minutes.
            !r.total || !r.count ? h('p', { class: 'muted small search-new-hint', text: 'New computers can take up to 2 minutes to appear.' }) : null,
            (r.groups || []).length ? barList(r.groups.map(function (g) { return { label: g.label, count: g.count, tone: 'blue' }; }), Math.max(1, r.count)) : null));
          results.append(tableCard(null, table('tbl-min-720', 'Matching computers', ['Computer', 'Platform', 'OS', 'User', 'Last check-in', 'Risk'], devRows, 'No computers match.'),
            r.count > devRows.length ? h('p', { class: 'card-note', text: 'Showing the first ' + devRows.length + '. Export CSV has them all.' }) : null));
        }, function (e) {
          if (my !== seq) return;
          clear(results);
          if (O.isUnavailable(e)) { results.append(h('p', { class: 'notice', text: 'Search is not available on this server yet (HTTP 501).' })); return; }
          results.append(h('p', { class: 'error-box', role: 'alert', text: errMsg(e) }));
        });
      }

      var saveSlot = h('div');
      function checked() {
        var msg = b.validate();
        if (msg) { toast(msg, true); return null; }
        return b.query();
      }
      var saveBtn = button('Save to dashboard', function () { var q = checked(); if (q) saveToDashboard(saveSlot, q, groupSel.value, cfg.dashboards || []); }, '', { 'data-write': true });
      var groupBtn = actionButton('Save as smart group', '', function () {
        var q = checked();
        if (!q) return null;
        var name = window.prompt('Name of the new smart group');
        if (!name || !name.trim()) return null;
        return api('POST', '/groups', { name: name.trim(), kind: 'smart', query: q }).then(function (g) {
          toast('Smart group created');
          location.hash = '#/groups/' + enc(g.id);
        });
      }, { 'data-write': true });

      ctx.mount(crumbs([['Security posture'], ['Search']]),
        pageHead('Search', 'Find computers across Intune, Jamf, CrowdStrike and Ordinode'),
        h('section', { class: 'card', 'aria-labelledby': 'search-h' },
          h('div', { class: 'card-head' }, h('h2', { id: 'search-h', text: 'Which computers?' })),
          h('div', { class: 'examples' }, h('span', { class: 'muted small', text: 'Start from: ' }), QUICK_PICKS.map(function (x) {
            return h('button', { type: 'button', class: 'btn-link small', onClick: function () { b.setRows(x[1], 'all'); } }, x[0]);
          })),
          b.el,
          h('div', { class: 'actions' }, h('label', { class: 'inline-field' }, 'Break down by', groupSel), saveBtn, groupBtn),
          saveSlot),
        results);
      b.ready.then(function () { if (lastQuery === null) run(); });
    });
  }

  function exportDevices(list) {
    var rows = [['Device', 'Serial number', 'Platform', 'OS', 'User', 'Last check-in', 'Risk level', 'Risk score', 'Sources']];
    list.forEach(function (d) {
      rows.push([d.hostname, d.serial_number, d.platform, osLabel(d.os, d.platform), (d.user || {}).email || (d.user || {}).name, d.last_check_in || '', d.risk_level, d.risk_score, O.sourceList(d.sources).map(function (k) { return O.sourceTag(d.sources, k, {}); }).join(' ')]);
    });
    O.saveBlob(new Blob([rows.map(function (r) { return r.map(O.csvCell).join(','); }).join('\r\n')], { type: 'text/csv' }), 'devices.csv');
  }

  // dashboardBody converts DashboardData back into a Dashboard for PUT
  // (dashlayout.js, tested against the Go types).
  function dashboardBody(dd) { return L.toDashboard(dd); }

  function saveToDashboard(slot, query, groupBy, dashboards) {
    clear(slot);
    if (!query) { toast('Enter a query first', true); return; }
    var dsel = select(dashboards.map(function (d) { return [d.id, d.name]; }).concat([['', 'New dashboard…']]), dashboards.length ? dashboards[0].id : '');
    var title = h('input', { type: 'text', maxlength: '80', value: 'Devices matching query' });
    var type = select([['number', 'Number'], ['donut', 'Donut'], ['breakdown', 'Breakdown'], ['trend', 'Trend'], ['table', 'Table']], groupBy ? 'breakdown' : 'number');
    var save = actionButton('Add widget', 'btn-primary btn-small', function () {
      var widget = { title: title.value.trim() || 'Widget', type: type.value, group_by: type.value === 'breakdown' ? (groupBy || 'Platform') : undefined, series: [{ label: title.value.trim() || 'Devices', query: query, tone: 'neutral' }] };
      var p = dsel.value ? get('/posture/dashboards/' + enc(dsel.value)).then(function (dd) {
        var body = dashboardBody(dd);
        body.widgets.push(widget);
        return api('PUT', '/posture/dashboards/' + enc(dsel.value), body);
      }) : api('POST', '/posture/dashboards', { name: 'My dashboard', widgets: [widget] });
      return p.then(function (d) { toast('Widget added'); location.hash = '#/posture/dashboards/' + enc(d.id); });
    });
    slot.append(h('div', { class: 'confirm' }, h('h3', { text: 'Save to dashboard' }),
      h('div', { class: 'form-row' }, field('Dashboard', dsel), field('Widget title', title), field('Type', type)),
      h('div', { class: 'form-actions' }, save, button('Cancel', function () { clear(slot); }))));
  }

  // ---------------------------------------------------------------------
  // Dashboards

  // starterDashboards are ready-made dashboards, written with the criteria
  // builder's rows (so every widget opens in the builder).
  function starterDashboards(rules) {
    function q(rows, match) { return C.toQuery(rows, match); }
    function sr(label, tone, rows, match) { return { label: label, tone: tone, query: q(rows, match) }; }
    var plat = function (p) { return { crit: 'platform', op: 'is', value: p }; };
    var seen = function (d) { return { crit: 'seen', op: 'within', value: String(d) }; };
    var vulns = { name: 'Vulnerability scanners', widgets: [
      { title: 'Which scanner finds vulnerabilities', type: 'bars', series: [
        sr('Found by CrowdStrike', 'neutral', [{ crit: 'vuln', op: 'has', value: 'crowdstrike' }]),
        sr('Found by Ordinode', 'neutral', [{ crit: 'vuln', op: 'has', value: 'ordinode' }]),
        sr('Found by both', 'good', [{ crit: 'vuln', op: 'has', value: 'both' }])] },
      { title: 'Critical vulnerabilities', type: 'donut', series: [
        sr('Windows - critical', 'bad', [plat('windows'), { crit: 'vuln', op: 'has', value: 'critical' }]),
        sr('macOS - critical', 'bad', [plat('macos'), { crit: 'vuln', op: 'has', value: 'critical' }]),
        sr('No critical vulnerability', 'good', [seen(30), { crit: 'vuln', op: 'has_not', value: 'critical' }])] },
      { title: 'Computers with actively exploited vulnerabilities', type: 'trend', series: [sr('Computers exposed', 'bad', [{ crit: 'exploited', op: 'gt', value: '0' }])] },
      { title: 'Known exploited (CISA KEV) by platform', type: 'breakdown', group_by: 'Platform', series: [sr('Computers', 'bad', [{ crit: 'vuln', op: 'has', value: 'kev' }])] }] };
    var agents = { name: 'Security agents', widgets: [] };
    (rules || []).filter(function (r) { return r.kind !== 'os' && r.mode !== 'prohibited'; }).slice(0, 6).forEach(function (r) {
      var rr = function (op) { return { crit: 'rule', op: op, value: r.name }; };
      agents.widgets.push({ title: r.name, type: 'donut', series: [
        sr('Installed', 'good', [seen(30), rr('installed')]), sr('Missing', 'bad', [seen(30), rr('missing')]), sr('No data', 'neutral', [seen(30), rr('unknown')])] });
    });
    agents.widgets.push({ title: 'CrowdStrike sensor reporting', type: 'donut', series: [
      sr('Windows - reporting', 'good', [plat('windows'), seen(7), { crit: 'csreporting', op: 'is', value: 'true' }]),
      sr('macOS - reporting', 'good', [plat('macos'), seen(7), { crit: 'csreporting', op: 'is', value: 'true' }]),
      sr('Windows - not reporting', 'bad', [plat('windows'), seen(7), { crit: 'csreporting', op: 'is', value: 'false' }]),
      sr('macOS - not reporting', 'bad', [plat('macos'), seen(7), { crit: 'csreporting', op: 'is', value: 'false' }])] });
    agents.widgets.push({ title: 'Ordinode Agent coverage', type: 'meters', series: [
      sr('With the Ordinode Agent', 'good', [seen(30), { crit: 'source', op: 'yes', value: 'Ordinode Agent' }]),
      sr('Without the Ordinode Agent', 'warn', [seen(30), { crit: 'source', op: 'no', value: 'Ordinode Agent' }])] });
    var patch = { name: 'Patch status', widgets: [
      { title: 'OS update status', type: 'donut', series: [
        sr('Up to date', 'good', [seen(30), { crit: 'osstatus', op: 'is', value: 'current' }]),
        sr('Update available', 'warn', [seen(30), { crit: 'osstatus', op: 'is', value: 'update_available' }]),
        sr('Older release', 'warn', [seen(30), { crit: 'osstatus', op: 'is', value: 'older_release' }]),
        sr('Below minimum or unsupported', 'bad', [{ crit: 'osstatus', op: 'is', value: 'below_minimum' }, { crit: 'osstatus', op: 'is', value: 'unsupported' }], 'any')] },
      { title: 'Windows missing a tracked update', type: 'number', series: [sr('Missing an update', 'bad', [plat('windows'), seen(7), { crit: 'missingkb', op: 'any' }])] },
      { title: 'OS updates waiting to install', type: 'number', series: [sr('Updates waiting', 'warn', [{ crit: 'updates', op: 'any' }])] },
      { title: 'Not restarted in 14 days', type: 'trend', series: [sr('Not restarted', 'warn', [{ crit: 'rebooted', op: 'over', value: '14' }])] },
      { title: 'Windows by release', type: 'breakdown', group_by: 'OSRelease', series: [sr('Windows seen in 30 days', 'neutral', [plat('windows'), seen(30)])] }] };
    var mu = function (v) { return { crit: 'macupdate', op: 'is', value: v }; };
    var macos = { name: 'macOS updates', widgets: [
      { title: 'macOS update needed', type: 'donut', series: [
        sr('Up to date', 'good', [plat('macos'), seen(30), mu('up_to_date')]),
        sr('Security update', 'warn', [plat('macos'), seen(30), mu('security_update')]),
        sr('Major upgrade', 'bad', [plat('macos'), seen(30), mu('major_upgrade')]),
        sr('Hardware unsupported', 'bad', [plat('macos'), seen(30), mu('unsupported')])] },
      { title: 'Macs whose update closes actively exploited CVEs', type: 'trend', series: [sr('Macs exposed', 'bad', [plat('macos'), { crit: 'macexploited', op: 'gt', value: '0' }])] },
      { title: 'Macs whose update closes 10 or more CVEs', type: 'number', series: [sr('Macs', 'warn', [plat('macos'), { crit: 'maccves', op: 'ge', value: '10' }])] },
      { title: 'Macs needing an update by macOS release', type: 'breakdown', group_by: 'OSRelease', series: [sr('Macs needing an update', 'warn', [plat('macos'), mu('security_update,major_upgrade,unsupported')])] }] };
    return [vulns, agents, patch, macos];
  }
  function starterButton(have, cls) {
    return actionButton('Add starter dashboards', cls || '', function () {
      return get('/posture/config').then(function (cfg) {
        var todo = starterDashboards(cfg.software_rules || []).filter(function (d) { return have.indexOf(d.name) < 0; });
        return todo.reduce(function (p, d) { return p.then(function (first) { return api('POST', '/posture/dashboards', d).then(function (x) { return first || x; }); }); }, Promise.resolve(null));
      }).then(function (first) {
        toast('Starter dashboards added');
        if (first) location.hash = '#/posture/dashboards/' + enc(first.id); else O.render();
      });
    }, { 'data-write': true, title: 'Vulnerability scanners, Security agents, Patch status and macOS updates' });
  }

  function viewDashboards(ctx) {
    return get('/posture/dashboards').then(function (r) {
      var list = items(r);
      if (list.length && !ctx.query.get('all')) { location.replace('#/posture/dashboards/' + enc(list[0].id)); return null; }
      var names = list.map(function (d) { return d.name; });
      var missing = starterDashboards([]).some(function (d) { return names.indexOf(d.name) < 0; });
      ctx.mount(crumbs([['Dashboards', '#/posture/dashboards?all=1'], ['All dashboards']]),
        pageHead('Dashboards', 'Charts of your computers, built from criteria', [list.length && missing ? starterButton(names) : null, newDashboardButton()]),
        list.length ? tableCard(null, table('', 'Dashboards', ['Dashboard', 'Widgets'], list.map(function (d) {
          return h('tr', null, h('td', null, h('a', { class: 'name', href: '#/posture/dashboards/' + enc(d.id), text: d.name })), h('td', { text: String(d.widget_count) }));
        }))) : h('section', { class: 'card' }, h('div', { class: 'empty-state' }, h('p', { text: 'No dashboards yet.' }),
          h('p', { class: 'small', text: 'Start with four ready-made dashboards: Vulnerability scanners (CrowdStrike and Ordinode), Security agents, Patch status and macOS updates. You can change every chart afterwards.' }),
          h('p', null, starterButton(names, 'btn-primary')))));
      return null;
    });
  }

  function newDashboardButton() {
    return actionButton('+ New dashboard', 'btn-primary', function () {
      var name = window.prompt('Name of the new dashboard');
      if (!name || !name.trim()) return null;
      return api('POST', '/posture/dashboards', { name: name.trim(), widgets: [] }).then(function (d) { toast('Dashboard created'); location.hash = '#/posture/dashboards/' + enc(d.id); });
    });
  }

  function viewDashboard(ctx, id) {
    return Promise.all([get('/posture/dashboards/' + enc(id)), O.soft(get('/posture/dashboards')), get('/posture/config').catch(function () { return {}; })]).then(function (r) {
      var dd = r[0], list = items(r[1]), cfg = r[2] || {};
      var body = dashboardBody(dd);
      function saveBody(msg) { return api('PUT', '/posture/dashboards/' + enc(id), body).then(function () { toast(msg); ctx.reload(); }); }
      // One tab per dashboard, like Settings; "All" lists them.
      var tabs = h('nav', { class: 'tabs subnav', 'aria-label': 'Dashboards' });
      list.forEach(function (d) {
        var a = h('a', { class: 'tab', href: '#/posture/dashboards/' + enc(d.id), text: d.name });
        if (d.id === id) a.setAttribute('aria-current', 'page');
        tabs.append(a);
      });
      if (list.length > 6) tabs.append(h('a', { class: 'tab', href: '#/posture/dashboards?all=1', text: 'All (' + list.length + ')' }));
      var addSlot = h('div');
      var widgets = dd.widgets || [];
      var legacy = L.isLegacy(widgets);
      var grid = h('div', { class: 'widget-grid' + (legacy ? '' : ' sized') });
      var canLayout = !O.isViewer() && widgets.length > 0;
      var layoutHelpId = O.nextId ? O.nextId('layout-help') : 'layout-help';
      var cards = {}; // widget id -> {el, w, bar, pos, earlier, later, size, handle}
      var TYPES = [['donut', 'Pie'], ['bars', 'Bars'], ['meters', 'Meters'], ['number', 'Number'], ['trend', 'Trend'], ['breakdown', 'Breakdown'], ['table', 'Table']];
      widgets.forEach(function (w, i) {
        var editRow = h('div', { class: 'widget-edit no-print', hidden: true });
        var rm = h('button', { type: 'button', class: 'icon-sq', 'data-write': true, 'aria-label': 'Remove widget ' + w.title, title: 'Remove', onClick: function () {
          if (!window.confirm('Remove the widget "' + w.title + '"?')) return;
          body.widgets.splice(i, 1);
          saveBody('Widget removed').catch(function (e) { toast(errMsg(e), true); });
        } }, '✕');
        var ed = h('button', { type: 'button', class: 'icon-sq', 'data-write': true, 'aria-label': 'Change chart for ' + w.title, 'aria-expanded': 'false', title: 'Change chart', onClick: function () {
          editRow.hidden = !editRow.hidden;
          ed.setAttribute('aria-expanded', editRow.hidden ? 'false' : 'true');
        } }, '✎');
        var titleIn = h('input', { type: 'text', class: 'input', maxlength: '80', value: w.title, 'aria-label': 'Widget title' });
        editRow.append(h('span', { class: 'muted small', text: 'Show as' }));
        TYPES.forEach(function (t) {
          editRow.append(h('button', { type: 'button', class: 'seg-type', 'aria-pressed': w.type === t[0] ? 'true' : 'false', onClick: function () {
            if (w.type === t[0]) return;
            body.widgets[i].type = t[0];
            if (t[0] === 'breakdown' && !body.widgets[i].group_by) body.widgets[i].group_by = 'Platform';
            saveBody('Chart changed to ' + t[1].toLowerCase()).catch(function (e) { toast(errMsg(e), true); });
          } }, t[1]));
        });
        editRow.append(titleIn, button('Rename', function () {
          var t = titleIn.value.trim(); if (!t || t === w.title) return;
          body.widgets[i].title = t;
          saveBody('Widget renamed').catch(function (e) { toast(errMsg(e), true); });
        }, 'btn-small'), button('Edit criteria', function () {
          widgetForm(addSlot, cfg, function (nw) { body.widgets[i] = nw; return saveBody('Widget saved'); }, body.widgets[i]);
        }, 'btn-small'));
        var tools = h('span', { class: 'widget-tools no-print' }, ed, rm);
        var c = { w: w, tools: tools, editRow: editRow, editBtn: ed };
        if (canLayout) c.bar = layoutBar(c);
        c.el = h('section', { class: 'card widget', 'data-widget': w.id, 'aria-label': w.title },
          c.bar || null,
          h('div', { class: 'card-head' }, h('h2', { text: w.title }), tools),
          editRow,
          renderWidget(w));
        sizeClass(c.el, legacy ? null : L.effectiveSize(w), w);
        cards[w.id] = c;
        grid.append(c.el);
      });
      if (!widgets.length) grid.append(h('section', { class: 'card span-all' }, h('div', { class: 'empty-state' }, h('p', { text: 'This dashboard has no widgets yet.' }), h('p', { class: 'small', text: 'Use Add widget, or save a search from Search.' }))));

      // sizeClass lays a card out: size null = the grid dashboards had
      // before sizes (auto-fill columns; tables, trends and "wide" the row).
      function sizeClass(el, size, w) {
        el.classList.remove('span-all', 'size-small', 'size-medium', 'size-wide');
        if (size) el.classList.add('size-' + size);
        else if (w.size === 'wide' || w.type === 'table' || w.type === 'trend') el.classList.add('span-all');
      }

      // ---- Layout editor (issue #25) ---------------------------------
      // edit: null, or {orig, layout} ([{id, size}] as opened / as now).
      var edit = null;
      var live = h('div', { class: 'sr-only layout-live', 'aria-live': 'polite', 'aria-atomic': 'true' });
      function announce(msg) {
        live.textContent = '';
        setTimeout(function () { live.textContent = msg; }, 30);
      }
      var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      function dirty() { return !!edit && !L.sameLayout(edit.orig, edit.layout); }
      function indexOf(wid) { for (var k = 0; k < edit.layout.length; k++) if (edit.layout[k].id === wid) return k; return -1; }

      function layoutBar(c) {
        var title = c.w.title;
        c.handle = h('button', { type: 'button', class: 'drag-handle', 'aria-label': 'Move ' + title, 'aria-describedby': layoutHelpId, title: 'Drag to move' },
          O.svg([['circle', { cx: '9', cy: '6', r: '1.3' }], ['circle', { cx: '15', cy: '6', r: '1.3' }], ['circle', { cx: '9', cy: '12', r: '1.3' }],
            ['circle', { cx: '15', cy: '12', r: '1.3' }], ['circle', { cx: '9', cy: '18', r: '1.3' }], ['circle', { cx: '15', cy: '18', r: '1.3' }]], 18));
        c.pos = h('span', { class: 'layout-pos' });
        c.earlier = h('button', { type: 'button', class: 'icon-sq layout-step', 'aria-label': 'Move ' + title + ' earlier', title: 'Move earlier', onClick: function () { moveBy(c, -1, 'earlier'); } }, '←');
        c.later = h('button', { type: 'button', class: 'icon-sq layout-step', 'aria-label': 'Move ' + title + ' later', title: 'Move later', onClick: function () { moveBy(c, 1, 'later'); } }, '→');
        c.size = select(L.SIZES, L.effectiveSize(c.w), { class: 'layout-size', 'aria-label': 'Size of ' + title });
        c.size.addEventListener('change', function () {
          edit.layout[indexOf(c.w.id)].size = c.size.value;
          sync(true);
          announce(L.sizeText(title, c.size.value));
        });
        c.handle.addEventListener('keydown', function (e) {
          var k = indexOf(c.w.id), n = edit.layout.length, to = -1;
          if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') to = k - 1;
          else if (e.key === 'ArrowRight' || e.key === 'ArrowDown') to = k + 1;
          else if (e.key === 'Home') to = 0;
          else if (e.key === 'End') to = n - 1;
          else return;
          e.preventDefault();
          if (to < 0 || to >= n || to === k) return;
          moveTo(c, to, 'handle');
        });
        c.handle.addEventListener('pointerdown', function (e) { startDrag(c, e); });
        return h('div', { class: 'layout-bar no-print', hidden: true }, c.handle, c.pos,
          h('span', { class: 'layout-move' }, c.earlier, c.later), c.size);
      }

      function moveBy(c, d, focus) { moveTo(c, indexOf(c.w.id) + d, focus); }
      function moveTo(c, to, focus) {
        var from = indexOf(c.w.id), n = edit.layout.length;
        to = Math.max(0, Math.min(n - 1, to));
        if (to === from) return;
        edit.layout = L.move(edit.layout, from, to);
        sync(true);
        var target = focus === 'earlier' ? c.earlier : focus === 'later' ? c.later : c.handle;
        (target.disabled ? c.handle : target).focus();
        announce(L.movedText(c.w.title, to, n));
      }

      // sync puts the cards in layout order and size (animated: each card
      // glides from where it was, unless reduced motion is asked for).
      function sync(animate) {
        var before = {};
        if (animate && !reduceMotion) Object.keys(cards).forEach(function (k) { before[k] = cards[k].el.getBoundingClientRect(); });
        var focused = document.activeElement;
        var kids = Array.prototype.filter.call(grid.children, function (x) { return x.hasAttribute('data-widget'); });
        var inOrder = kids.length === edit.layout.length && edit.layout.every(function (l, k) { return kids[k] === cards[l.id].el; });
        edit.layout.forEach(function (l, k) {
          var c = cards[l.id];
          if (!inOrder) grid.append(c.el);
          sizeClass(c.el, l.size, c.w);
          if (c.size.value !== l.size) c.size.value = l.size;
          c.pos.textContent = (k + 1) + ' of ' + edit.layout.length;
          c.earlier.disabled = k === 0;
          c.later.disabled = k === edit.layout.length - 1;
        });
        if (focused && focused !== document.activeElement && grid.contains(focused) && !focused.disabled) focused.focus({ preventScroll: true });
        layoutState.textContent = dirty() ? 'Unsaved changes' : 'No changes yet';
        layoutState.classList.toggle('is-dirty', dirty());
        if (saveLayout) saveLayout.disabled = !dirty();
        if (animate && !reduceMotion) Object.keys(before).forEach(function (k) { glide(cards[k].el, before[k]); });
      }
      function glide(el, from) {
        if (!el.animate) return;
        var to = el.getBoundingClientRect();
        var dx = from.left - to.left, dy = from.top - to.top;
        if (!dx && !dy) return;
        el.animate([{ transform: 'translate(' + dx + 'px,' + dy + 'px)' }, { transform: 'none' }], { duration: 180, easing: 'ease-out' });
      }

      // ---- Drag and drop with Pointer Events (mouse, touch, pen) ------
      var drag = null;
      function others(el) {
        return Array.prototype.filter.call(grid.children, function (x) { return x.hasAttribute('data-widget') && x !== el; });
      }
      function startDrag(c, e) {
        if (!edit || drag || (e.pointerType === 'mouse' && e.button !== 0)) return;
        e.preventDefault();
        c.handle.setPointerCapture(e.pointerId);
        drag = { card: c, id: e.pointerId, x0: e.clientX, y0: e.clientY, x: e.clientX, y: e.clientY, started: false, from: indexOf(c.w.id) };
        c.handle.addEventListener('pointermove', onMove);
        c.handle.addEventListener('pointerup', onUp);
        c.handle.addEventListener('pointercancel', onCancel);
        c.handle.addEventListener('lostpointercapture', onCancel);
      }
      function begin() {
        var el = drag.card.el, rect = el.getBoundingClientRect();
        drag.started = true;
        drag.offX = drag.x0 - rect.left; drag.offY = drag.y0 - rect.top;
        drag.ph = h('div', { class: 'widget-placeholder size-' + edit.layout[drag.from].size, 'aria-hidden': 'true' }, h('span', { text: 'Drop here' }));
        // Sizes in pixels go through the CSSOM (allowed by style-src 'self').
        drag.ph.style.height = rect.height + 'px';
        grid.insertBefore(drag.ph, el);
        el.style.width = rect.width + 'px';
        el.style.height = rect.height + 'px';
        el.classList.add('dragging');
        grid.classList.add('is-dragging');
        document.addEventListener('keydown', onKey, true);
        place();
        drag.raf = requestAnimationFrame(scrollLoop);
        announce('Picked up ' + drag.card.w.title + '. ' + L.positionText(drag.from, edit.layout.length));
      }
      function onMove(e) {
        if (!drag || e.pointerId !== drag.id) return;
        drag.x = e.clientX; drag.y = e.clientY;
        if (!drag.started) {
          if (Math.abs(drag.x - drag.x0) + Math.abs(drag.y - drag.y0) < 5) return;
          begin();
        }
        place();
      }
      // place moves the floating card under the pointer and the placeholder
      // to where the card would land; the other cards reflow around it.
      function place() {
        drag.card.el.style.transform = 'translate(' + (drag.x - drag.offX) + 'px,' + (drag.y - drag.offY) + 'px)';
        if (L.inside(drag.ph.getBoundingClientRect(), drag.x, drag.y, 0)) return;
        var rest = others(drag.card.el);
        var to = L.dropIndex(rest.map(function (x) { return x.getBoundingClientRect(); }), drag.x, drag.y);
        var now = placeholderIndex(rest, drag.ph);
        if (to === now) return;
        var before = reduceMotion ? null : rest.map(function (x) { return x.getBoundingClientRect(); });
        grid.insertBefore(drag.ph, rest[to] || null);
        if (before) rest.forEach(function (x, k) { glide(x, before[k]); });
        // Positions as they would be after the drop.
        var n = rest.length + 1, k = 0;
        Array.prototype.forEach.call(grid.children, function (x) {
          if (x === drag.ph) drag.card.pos.textContent = (++k) + ' of ' + n;
          else if (rest.indexOf(x) >= 0) cards[x.getAttribute('data-widget')].pos.textContent = (++k) + ' of ' + n;
        });
      }
      function placeholderIndex(rest, ph) {
        var n = 0;
        for (var x = grid.firstChild; x && x !== ph; x = x.nextSibling) if (rest.indexOf(x) >= 0) n++;
        return n;
      }
      function scrollLoop() {
        if (!drag || !drag.started) return;
        var top = (document.querySelector('.topbar') || { getBoundingClientRect: function () { return { bottom: 0 }; } }).getBoundingClientRect().bottom;
        var step = L.autoScrollStep(drag.y, Math.max(0, top), window.innerHeight, 70, 20);
        if (step) { window.scrollBy(0, step); place(); }
        drag.raf = requestAnimationFrame(scrollLoop);
      }
      function finish(drop) {
        var d = drag, c = d.card;
        drag = null;
        c.handle.removeEventListener('pointermove', onMove);
        c.handle.removeEventListener('pointerup', onUp);
        c.handle.removeEventListener('pointercancel', onCancel);
        c.handle.removeEventListener('lostpointercapture', onCancel);
        if (c.handle.hasPointerCapture && c.handle.hasPointerCapture(d.id)) c.handle.releasePointerCapture(d.id);
        if (!d.started) return;
        cancelAnimationFrame(d.raf);
        document.removeEventListener('keydown', onKey, true);
        var floating = c.el.getBoundingClientRect();
        var to = placeholderIndex(others(c.el), d.ph);
        d.ph.remove();
        c.el.classList.remove('dragging');
        grid.classList.remove('is-dragging');
        c.el.style.transform = ''; c.el.style.width = ''; c.el.style.height = '';
        if (drop && to !== d.from) {
          edit.layout = L.move(edit.layout, d.from, to);
          sync(false);
          announce(L.movedText(c.w.title, to, edit.layout.length));
        } else {
          sync(false);
          announce(drop ? c.w.title + ' stays at position ' + (d.from + 1) : 'Move cancelled. ' + c.w.title + ' is back at position ' + (d.from + 1));
        }
        if (!reduceMotion) glide(c.el, floating);
        c.handle.focus({ preventScroll: true });
      }
      function onUp(e) { if (drag && e.pointerId === drag.id) finish(true); }
      function onCancel(e) { if (drag && (!e || e.pointerId === undefined || e.pointerId === drag.id)) finish(false); }
      function onKey(e) { if (e.key === 'Escape' && drag) { e.preventDefault(); e.stopPropagation(); finish(false); } }

      // ---- Entering and leaving edit mode -----------------------------
      var layoutState = h('span', { class: 'layout-state' });
      var help = h('p', { id: layoutHelpId, class: 'notice layout-help no-print', hidden: true },
        'Drag a widget by its handle (mouse or touch), or focus the handle and use the arrow keys; Home and End move it to the start or the end. ',
        'Earlier, Later and the size menu do the same. Nobody else sees the change until you save.');
      var editBtn = canLayout ? button('Edit layout', function () { enterEdit(); }, 'no-print', { 'data-write': true }) : null;
      var saveLayout = canLayout ? actionButton('Save layout', 'btn-primary no-print', function () { return saveEdit(); }) : null;
      var cancelLayout = canLayout ? button('Cancel', function () { cancelEdit(); }, 'no-print') : null;
      var editActions = canLayout ? h('span', { class: 'layout-actions no-print', hidden: true }, layoutState, cancelLayout, saveLayout) : null;

      function enterEdit() {
        widgets.forEach(function (w) { var c = cards[w.id]; c.editRow.hidden = true; c.editBtn.setAttribute('aria-expanded', 'false'); });
        clear(addSlot);
        var snap = L.snapshot(widgets);
        edit = { orig: snap, layout: snap.map(function (l) { return { id: l.id, size: l.size }; }) };
        grid.classList.add('sized', 'editing');
        headActions.forEach(function (a) { if (a) a.hidden = true; });
        editActions.hidden = false;
        help.hidden = false;
        Object.keys(cards).forEach(function (k) { cards[k].bar.hidden = false; cards[k].tools.hidden = true; });
        sync(false);
        O.guardLeave(function () { return dirty() ? 'Leave without saving? Your layout changes to "' + dd.dashboard.name + '" will be lost.' : ''; });
        cards[edit.layout[0].id].handle.focus();
        announce('Editing the layout of ' + dd.dashboard.name + '. ' + widgets.length + ' widgets.');
      }
      function leaveEdit() {
        edit = null;
        O.guardLeave(null);
        grid.classList.remove('editing');
        grid.classList.toggle('sized', !legacy);
        headActions.forEach(function (a) { if (a) a.hidden = false; });
        editActions.hidden = true;
        help.hidden = true;
        Object.keys(cards).forEach(function (k) { cards[k].bar.hidden = true; cards[k].tools.hidden = false; });
      }
      function cancelEdit() {
        if (!edit) return;
        var changed = dirty();
        edit.layout = edit.orig.map(function (l) { return { id: l.id, size: l.size }; });
        sync(changed);
        widgets.forEach(function (w) { sizeClass(cards[w.id].el, legacy ? null : L.effectiveSize(w), w); });
        leaveEdit();
        editBtn.focus();
        announce(changed ? 'Layout changes discarded' : 'Left layout editing');
      }
      // saveEdit reads the dashboard again (someone may have added or
      // changed a widget meanwhile), applies the new order and sizes to it
      // and PUTs the whole dashboard.
      function saveEdit() {
        if (!edit) return null;
        var layout = edit.layout.slice();
        return get('/posture/dashboards/' + enc(id)).then(function (fresh) {
          return api('PUT', '/posture/dashboards/' + enc(id), L.applyLayout(dashboardBody(fresh), layout));
        }).then(function () {
          edit = null;
          O.guardLeave(null);
          toast('Layout saved');
          ctx.reload();
        });
      }

      var addBtn = button('Add widget', function () { widgetForm(addSlot, cfg, function (w) { body.widgets.push(w); return saveBody('Widget added'); }); }, 'btn-primary', { 'data-write': true });
      var headActions = [
        actionButton('Rename', 'no-print', function () {
          var n = window.prompt('New name', dd.dashboard.name);
          if (!n || !n.trim()) return null;
          body.name = n.trim();
          return saveBody('Dashboard renamed');
        }),
        actionButton('Delete', 'btn-danger-outline no-print', function () {
          if (!window.confirm('Delete the dashboard "' + dd.dashboard.name + '"?')) return null;
          return api('DELETE', '/posture/dashboards/' + enc(id)).then(function () { toast('Dashboard deleted'); location.hash = '#/posture/dashboards?all=1'; });
        }),
        button('Print', function () { window.print(); }, 'no-print'),
        editBtn,
        newDashboardButton(),
        addBtn];
      ctx.mount(tabs, crumbs([['Dashboards', '#/posture/dashboards?all=1'], [dd.dashboard.name]]),
        pageHead(dd.dashboard.name, null, [h('span', null, 'Updated ', timeEl(dd.generated_at, true))].concat(headActions, [editActions])),
        help, live, addSlot, grid);
      return null;
    });
  }

  var TONES = [['neutral', 'Blue'], ['good', 'Green (good)'], ['warn', 'Orange (warning)'], ['bad', 'Red (needs action)']];
  var WIDGET_TYPES = [['donut', 'Pie'], ['bars', 'Bars'], ['meters', 'Meters'], ['number', 'Number'], ['breakdown', 'Breakdown'], ['trend', 'Trend'], ['table', 'Table']];
  var MULTI_SERIES = { donut: true, bars: true, meters: true, trend: true };

  // widgetForm adds (or, with w, edits) a widget: a title, a chart type and
  // one or more series, each a label, a colour and criteria.
  function widgetForm(slot, cfg, onSave, w) {
    clear(slot);
    var editing = !!w;
    var sugg = editing ? [] : (cfg.suggested_widgets || []);
    var pick = select([['', 'Blank widget']].concat(sugg.map(function (s2, i) { return [String(i), s2.widget.title + (s2.rule ? ' (rule ' + s2.rule + ')' : '')]; })), '', { 'aria-label': 'Start from' });
    var title = h('input', { type: 'text', maxlength: '80', placeholder: 'e.g. Unencrypted Macs', value: w ? w.title : '' });
    var type = select(WIDGET_TYPES, w ? w.type : 'donut');
    var group = groupBySelect(w ? w.group_by || 'Platform' : 'Platform', null);
    group.options[0].text = 'Choose a field';
    var groupField = field('Break down by', group);
    var seriesBox = h('div', { class: 'series-list' });
    var typeHint = h('p', { class: 'card-note' });
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var series = [];

    function addSeries(s2, focus) {
      if (series.length >= 8) { toast('A widget has at most 8 series', true); return; }
      var x = {
        label: h('input', { type: 'text', maxlength: '60', value: s2 ? s2.label : '', placeholder: 'e.g. Not encrypted', 'aria-label': 'Series label' }),
        tone: select(TONES, s2 ? s2.tone || 'neutral' : 'neutral', { 'aria-label': 'Series color' }),
        crit: C.builder({ query: s2 ? s2.query : '', title: 'Series criteria' })
      };
      x.el = h('fieldset', { class: 'series' },
        h('legend', { class: 'sr-only', text: 'Series' }),
        h('div', { class: 'series-head' }, h('span', { class: 'swatch-dot', 'aria-hidden': 'true' }), field('Label', x.label), field('Color', x.tone),
          h('button', { type: 'button', class: 'icon-sq', 'aria-label': 'Remove this series', title: 'Remove series', onClick: function () {
            if (series.length <= 1) { toast('A widget needs at least one series', true); return; }
            series.splice(series.indexOf(x), 1); x.el.remove(); sync();
          } }, '✕')),
        x.crit.el);
      x.tone.addEventListener('change', function () { x.el.setAttribute('data-tone', x.tone.value); });
      x.el.setAttribute('data-tone', x.tone.value);
      series.push(x);
      seriesBox.append(x.el);
      sync();
      if (focus) x.label.focus();
    }
    function setSeries(list) {
      series.forEach(function (x) { x.el.remove(); });
      series = [];
      (list && list.length ? list : [null]).forEach(function (s2) { addSeries(s2); });
    }
    var addBtn = button('+ Add series', function () { addSeries(null, true); }, 'btn-small');
    function sync() {
      groupField.hidden = type.value !== 'breakdown';
      var multi = MULTI_SERIES[type.value];
      addBtn.hidden = !multi;
      typeHint.textContent = multi ? 'Each series is one slice, bar or line: give it a label, a color and its criteria.' :
        type.value === 'breakdown' ? 'Counts the computers that match, split by the field you choose.' :
        type.value === 'table' ? 'Lists the computers that match.' : 'Shows how many computers match.';
      series.forEach(function (x, i) { x.el.hidden = !multi && i > 0; });
    }
    type.addEventListener('change', sync);
    pick.addEventListener('change', function () {
      var s2 = sugg[parseInt(pick.value, 10)];
      if (!s2) return;
      title.value = s2.widget.title; type.value = s2.widget.type;
      if (s2.widget.group_by) group.value = s2.widget.group_by;
      setSeries(s2.widget.series || []);
    });
    setSeries(w ? w.series : null);

    var save = actionButton(editing ? 'Save widget' : 'Add widget', 'btn-primary', function () {
      errEl.textContent = '';
      var t = title.value.trim();
      if (!t) { errEl.textContent = 'Give the widget a title.'; title.focus(); return null; }
      var used = MULTI_SERIES[type.value] ? series : series.slice(0, 1);
      for (var i = 0; i < used.length; i++) {
        var msg = used[i].crit.validate();
        if (msg) { errEl.textContent = (used.length > 1 ? 'Series ' + (i + 1) + ': ' : '') + msg; return null; }
      }
      if (type.value === 'breakdown' && !group.value) { errEl.textContent = 'Choose what to break down by.'; group.focus(); return null; }
      var out = { id: w ? w.id : undefined, title: t, type: type.value, group_by: type.value === 'breakdown' ? group.value : undefined, size: w ? w.size : undefined,
        series: used.map(function (x, i) { return { label: x.label.value.trim() || (used.length > 1 ? 'Series ' + (i + 1) : t), query: x.crit.query(), tone: x.tone.value }; }) };
      return onSave(out).catch(function (e) { errEl.textContent = errMsg(e); });
    });
    C.whenReady([save], series.map(function (x) { return x.crit; }));
    slot.append(h('section', { class: 'card widget-form', 'aria-labelledby': 'wf-h' }, h('h2', { id: 'wf-h', text: editing ? 'Edit widget' : 'Add widget' }),
      sugg.length ? field('Start from', pick) : null,
      h('div', { class: 'form-row' }, field('Title', title), field('Chart', type), groupField),
      typeHint, seriesBox, h('div', null, addBtn),
      errEl, h('div', { class: 'form-actions' }, save, button('Cancel', function () { clear(slot); }))));
    sync();
    title.focus();
    slot.scrollIntoView({ block: 'start' });
  }

  // Number widgets get the icon square of the visual system, coloured by
  // the series colour.
  var TONE_ICON = { good: 'green', bad: 'red', warn: 'orange', neutral: 'blue' };
  var NUMBER_ICON = { good: 'check', bad: 'shield', warn: 'outdated', neutral: 'computer' };

  // renderWidget draws an evaluated widget.
  function renderWidget(w) {
    if (w.error) return h('p', { class: 'error-box', text: w.error });
    var series = w.series || [];
    var first = series[0] || {};
    var note = [w.warning ? h('p', { class: 'warn small', text: w.warning }) : null];
    var link = function (s2) { return s2.query ? exploreHref(s2.query) : null; };
    switch (w.type) {
      case 'number':
        return [h('div', { class: 'big-num-row' }, O.tileIcon(NUMBER_ICON[first.tone] || 'chart', TONE_ICON[first.tone] || 'blue'), h('div', { class: 'big-num' }, h('a', { href: link(first), text: nf(first.count) }),
          first.change != null ? h('span', { class: 'delta ' + (first.change > 0 ? 'up' : first.change < 0 ? 'down' : ''), text: (first.change > 0 ? '+' : '') + first.change + (first.change_since ? ' since ' + shortDate(first.change_since) : '') }) : null)),
          first.description ? h('p', { class: 'card-note', text: first.description }) : null, note];
      case 'donut':
        var ds = series.map(function (s2) { return { label: s2.label, count: s2.count, tone: s2.tone || 'neutral', query: s2.query }; });
        var dTotal = ds.reduce(function (a, x) { return a + (x.count || 0); }, 0);
        var lead = ds[0] || {};
        var dOpts = ds.length > 1 && dTotal ? { center: (Math.round((lead.count || 0) / dTotal * 1000) / 10) + '%', word: String(lead.label || '').length <= 10 ? lead.label : '', wordTone: lead.tone } : {};
        return [h('div', { class: 'chart-row' }, donut(ds, w.title, dOpts), legend(ds, function (x) { return link(x); })), note];
      case 'bars':
        var bs = series.map(function (s2) { return { label: s2.label, count: s2.count, tone: s2.tone || 'neutral', query: s2.query }; });
        return [columns(bs, w.title, function (x) { return link(x); }), note];
      case 'meters':
        var ms = series.map(function (s2) { return { label: s2.label, count: s2.count, tone: s2.tone || 'neutral', query: s2.query }; });
        return [meters(ms, function (x) { return link(x); }), note];
      case 'breakdown':
        return [(first.groups || []).length ? barList(first.groups.map(function (g) { return { label: g.label, count: g.count, tone: toneColor(first.tone) }; }), Math.max(1, first.count)) : h('p', { class: 'muted', text: 'No devices match.' }), note];
      case 'trend':
        return [lineChart(series.map(function (s2) { return { label: s2.label, tone: s2.tone, points: (s2.trend || []).map(function (p) { return { date: p.date, value: p.count }; }) }; }), w.title, { height: 110 }),
          legend(series.map(function (s2) { return { label: s2.label, count: s2.count, tone: s2.tone || 'neutral', query: s2.query }; }), function (x) { return link(x); }), note];
      case 'table':
        return [h('div', { class: 'inner-table' }, table('tbl-min-560', w.title, ['Device', 'OS', 'User', 'Last check-in', 'Risk'], (first.devices || []).map(function (d) {
          return h('tr', null, h('td', null, h('a', { href: fleetDeviceHref(d, 'posture'), text: d.hostname || d.id })), h('td', { text: osLabel(d.os, d.platform) }),
            h('td', { text: (d.user || {}).name || '—' }), h('td', null, timeEl(d.last_check_in, true)), h('td', null, riskText(d.risk_level)));
        }), 'No devices match.')), first.count > (first.devices || []).length ? h('p', { class: 'card-note' }, 'Showing ' + (first.devices || []).length + ' of ' + nf(first.count) + '. ', h('a', { href: link(first), text: 'Open in Search' })) : null, note];
    }
    return h('p', { class: 'muted', text: 'Unknown widget type ' + w.type });
  }

  // ---------------------------------------------------------------------
  // Vulnerabilities

  // feedsLine: one muted line with each feed's age ("Feeds: Apple 5 h ago ·
  // Microsoft 5 h ago"); a feed that is not live says so in words.
  var FEED_SHORT = { apple: 'Apple', microsoft: 'Microsoft', nvd: 'NIST NVD', kev: 'CISA KEV', epss: 'FIRST EPSS', crowdstrike: 'CrowdStrike' };
  function feedsLine(feeds) {
    if (!feeds.length) return null;
    var parts = [];
    feeds.forEach(function (f, i) {
      var name = FEED_SHORT[f.kind] || FEED_SHORT[f.name] || f.label || f.kind;
      var when = f.state === 'syncing' ? 'downloading…' : f.state === 'ok' || f.state === 'stale' ? (f.synced_at ? fmtAgo(f.synced_at) : 'not yet') : (SOURCE_STATE[f.state] || [f.state || 'unknown'])[0].toLowerCase();
      var bad = f.state === 'error' || f.state === 'stale' || f.state === 'no_permission';
      if (i) parts.push(' · ');
      parts.push(h('span', { class: bad ? 'text-orange' : null, title: (f.label || name) + (f.count ? ' · ' + nf(f.count) + ' records' : '') + (f.error ? ' · ' + f.error : '') + (f.synced_at ? ' · updated ' + O.fmtTime(f.synced_at) : '') },
        name + ' ' + when));
    });
    return h('p', { class: 'muted small feeds-line' }, 'Feeds: ', parts);
  }

  // productCell: the first affected product on one line, "+N more" with the
  // full list in the tooltip.
  function productCell(products) {
    var list = products || [];
    if (!list.length) return h('td', { text: '—' });
    return h('td', { class: 'one-line', title: list.join('\n') },
      h('span', { class: 'trunc-inline', text: list[0] }),
      list.length > 1 ? h('span', { class: 'muted small', text: ' +' + (list.length - 1) + ' more' }) : null);
  }

  function viewVulnerabilities(ctx) {
    return get('/posture/vulnerabilities').then(function (rep) {
      var sum = rep.summary || {};
      var list = sum.list || [];
      var kev = list.filter(function (v) { return v.kev; }).length;
      var crit = list.filter(function (v) { return String(v.severity).toLowerCase() === 'critical'; }).length;
      var tiles = h('div', { class: 'stats' },
        O.statTile('Unique CVEs', nf(sum.unique), nf(sum.total) + ' open findings', null, ['shield', 'blue']),
        O.statTile('Critical', nf(crit), 'CVEs rated critical', null, ['shield', crit ? 'red' : 'gray']),
        O.statTile('Known exploited', nf(kev), 'In the CISA KEV catalog', null, ['pulse', kev ? 'orange' : 'gray']),
        O.statTile('Devices reporting', nf(sum.devices_reporting), 'with vulnerability data', null, ['computer', 'gray']));
      var feeds = (rep.feeds || []).concat(rep.intel || [], rep.source && rep.source.name ? [Object.assign({ kind: 'crowdstrike' }, rep.source)] : []);
      var feedLine = feedsLine(feeds);

      var qText = h('input', { type: 'search', placeholder: 'Search CVE, product or KB', 'aria-label': 'Search vulnerabilities', value: ctx.query.get('q') || '' });
      var sev = select([['', 'All severities'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], '', { 'aria-label': 'Severity' });
      var expl = select([['', 'Any exploit status'], ['kev', 'Known exploited (CISA KEV)'], ['available', 'Exploit available or worse']], '', { 'aria-label': 'Exploitation' });
      var src = select([['', 'All sources'], ['crowdstrike', 'CrowdStrike'], ['ordinode', 'Ordinode scanner'], ['nvd', 'Ordinode: apps (NIST NVD)'],
        ['apple', 'Ordinode: macOS (Apple)'], ['microsoft', 'Ordinode: Windows (Microsoft)'], ['ordinode-only', 'Only Ordinode found it'], ['crowdstrike-only', 'Only CrowdStrike found it']], '', { 'aria-label': 'Source' });
      var pri = select([['', 'Any priority'], ['fix_now', 'Fix now'], ['this_week', 'This week'], ['this_month', 'This month'], ['watch', 'Watch']], '', { 'aria-label': 'Priority' });
      var tbody = h('tbody');
      var foot = h('div', { class: 'table-foot' });
      var PAGE = 50, shown = PAGE;
      function draw() {
        var t = qText.value.trim().toLowerCase();
        var rows = list.filter(function (v) {
          if (sev.value && String(v.severity).toLowerCase() !== sev.value) return false;
          if (pri.value && v.priority !== pri.value) return false;
          if (expl.value === 'kev' && !v.kev) return false;
          if (expl.value === 'available' && !(v.kev || /available|easily|actively/i.test(v.exploit || ''))) return false;
          if (src.value && !sourceMatches(v, src.value)) return false;
          if (!t) return true;
          return [v.cve].concat(v.products || [], v.kbs || []).some(function (x) { return String(x || '').toLowerCase().indexOf(t) >= 0; });
        });
        clear(tbody);
        rows.slice(0, shown).forEach(function (v) {
          tbody.append(h('tr', null,
            h('td', { class: 'mono' }, h('a', { href: 'https://nvd.nist.gov/vuln/detail/' + enc(v.cve), target: '_blank', rel: 'noopener', text: v.cve })),
            h('td', null, priorityPill(v.priority), h('div', { class: 'cell-sub', text: 'Risk ' + (v.risk || 0) })),
            h('td', { text: SEVERITY[String(v.severity || '').toLowerCase()] || v.severity || '—' }),
            h('td', { text: v.score != null ? String(v.score) : '—' }),
            h('td', { text: v.epss != null ? epssText(v.epss) : '—', title: 'Chance of exploitation in the next 30 days (FIRST EPSS)' }),
            h('td', null, v.kev ? h('b', { text: 'Known exploited', title: 'In the CISA Known Exploited Vulnerabilities catalog' }) : (v.exploit || '—')),
            productCell(v.products),
            h('td', null, h('a', { href: exploreHref('e/ Device r/ ( e/ Vulnerability f/ CVE = ' + v.cve + ' )'), text: nf(v.devices) })),
            h('td', { class: 'wrap-sm', text: v.fixed_in || (v.kbs || []).join(', ') || (v.remediation || []).join(', ') || '—' }),
            h('td', { class: 'muted', text: sourceText(v.sources, v.feeds) || '—' })));
        });
        if (!rows.length) tbody.append(h('tr', null, h('td', { class: 'empty', colspan: 10, text: list.length ? 'No vulnerabilities match these filters.' : 'No vulnerability data yet. The Ordinode scanner needs the Apple, Microsoft and NIST NVD feeds (loading after the first start) and app inventory from the Ordinode Agent, MDM, Jamf or Intune.' })));
        clear(foot);
        foot.append(h('span', { class: 'muted', text: 'Showing ' + nf(Math.min(shown, rows.length)) + ' of ' + nf(rows.length) }));
        if (rows.length > shown) foot.append(button('Show more', function () { shown += PAGE; draw(); }, 'btn-small'));
      }
      [qText, sev, pri, expl, src].forEach(function (el) { el.addEventListener(el === qText ? 'input' : 'change', function () { shown = PAGE; draw(); }); });
      draw();
      ctx.mount(crumbs([['Security posture'], ['Vulnerabilities']]),
        pageHead('Vulnerabilities', 'Open CVEs ranked by risk, found by the Ordinode scanner (apps: NIST NVD; macOS and Windows: Apple / Microsoft) and CrowdStrike Spotlight, with CISA KEV and EPSS', [
          h('a', { class: 'btn btn-primary', href: '#/fix-first' }, 'Fix first')]),
        rep.feeds_loading || rep.intel_loading ? h('p', { class: 'notice', role: 'status', text: (rep.intel_progress || 'The vulnerability feeds are still loading') + '; counts will grow.' }) : null,
        tiles, feeds.length ? feedLine : null,
        h('section', { class: 'table-card', 'aria-label': 'Vulnerabilities' },
          h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, qText), pri, sev, expl, src),
          h('div', { class: 'scroll-x' }, h('table', { class: 'tbl tbl-min-960' }, h('caption', { class: 'sr-only', text: 'Vulnerabilities' }),
            h('thead', null, h('tr', null, ['CVE', 'Priority', 'Severity', 'CVSS', 'EPSS', 'Exploit', 'Affected product', 'Devices', 'Fix', 'Source'].map(function (t) { return h('th', { scope: 'col', text: t }); }))), tbody)),
          foot),
        comparisonCard(rep.comparison));
    });
  }

  // ---------------------------------------------------------------------
  // Fix first: ranked recommendations (what to patch first and why)

  var PRIORITY = { fix_now: ['Fix now', 'red'], this_week: ['This week', 'orange'], this_month: ['This month', 'gray'], watch: ['Watch', 'gray'] };
  function priorityPill(p) { var v = PRIORITY[p] || PRIORITY.watch; return pill(v[0], v[1]); }
  function epssText(x) { var p = x * 100; return (p >= 10 ? p.toFixed(0) : p >= 1 ? p.toFixed(1) : p.toFixed(2)) + '%'; }
  var SOURCE_NAMES = { ordinode: 'Ordinode', nvd: 'NIST NVD', crowdstrike: 'CrowdStrike', apple: 'Apple', microsoft: 'Microsoft' };

  // sourceText names who found a CVE and, for Ordinode, the public data
  // it used: "CrowdStrike, Ordinode (NIST NVD)".
  function sourceText(sources, feeds) {
    var f = (feeds || []).map(function (x) { return FEED_SHORT[x] || x; }).join(', ');
    return (sources || []).map(function (x) {
      return (SOURCE_NAMES[x] || x) + (x === 'ordinode' && f ? ' (' + f + ')' : '');
    }).join(', ');
  }

  // sourceMatches is the Vulnerabilities source filter. Feeds were
  // sources before the Ordinode scanner, so they match in either list.
  function sourceMatches(v, want) {
    var s = v.sources || [], f = v.feeds || [];
    var has = function (x) { return s.indexOf(x) >= 0; };
    if (want === 'ordinode-only') return has('ordinode') && !has('crowdstrike');
    if (want === 'crowdstrike-only') return has('crowdstrike') && !has('ordinode');
    return has(want) || f.indexOf(want) >= 0;
  }

  // comparisonCard: Ordinode's scanner against CrowdStrike Spotlight on the
  // devices both cover (device + CVE findings), to judge its accuracy.
  function comparisonCard(c) {
    if (!c || !c.devices) return null;
    var rows = (c.products || []).map(function (p) {
      return h('tr', null, h('td', { text: p.product }), h('td', { text: nf(p.both) }), h('td', { text: nf(p.ordinode_only) }), h('td', { text: nf(p.crowdstrike_only) }));
    });
    return h('details', { class: 'card' },
      h('summary', { text: 'Ordinode scanner compared with CrowdStrike (' + plural(c.devices, 'device') + ' with both)' }),
      h('p', { class: 'small' }, 'Findings (device + CVE): ', h('b', { text: nf(c.both) }), ' found by both, ', h('b', { text: nf(c.ordinode_only) }),
        ' only by Ordinode, ', h('b', { text: nf(c.crowdstrike_only) }), ' only by CrowdStrike for products Ordinode scans; ',
        nf(c.not_covered) + ' CrowdStrike findings are for products Ordinode does not scan yet.'),
      h('p', { class: 'muted small' }, 'Differences per product show where to check the matching; see ', h('a', { href: '#/help/fix-first-and-vulnerabilities?s=6-compare-ordinode-with-crowdstrike', text: 'Compare Ordinode with CrowdStrike' }), ' in the Knowledge Base. CrowdStrike may also list CVEs it has not re-checked since an update.'),
      rows.length ? h('div', { class: 'inner-table' }, h('table', { class: 'tbl' }, h('caption', { class: 'sr-only', text: 'Comparison per product' }),
        h('thead', null, h('tr', null, ['Product', 'Both', 'Only Ordinode', 'Only CrowdStrike'].map(function (t) { return h('th', { scope: 'col', text: t }); }))),
        h('tbody', null, rows))) : null);
  }

  function recActions(r) {
    var acts = [];
    var appName = ((r.plan_app || '').match(/"([^"]+)"/) || [])[1];
    if (r.kind === 'app' && appName && (r.platform === 'macos' || r.platform === 'windows')) {
      var qs = new URLSearchParams({ app: appName, platform: r.platform });
      if (r.target) qs.set('target', r.target);
      acts.push(h('a', { class: 'btn btn-small btn-primary', 'data-write': true, href: '#/update-plans/new?' + qs.toString() }, 'Create update plan'));
      var inv = new URLSearchParams({ name: appName, platform: r.platform });
      acts.push(h('a', { class: 'btn btn-small', href: '#/apps?' + inv.toString() }, 'See devices'));
    } else if ((r.top_cves || []).length) {
      acts.push(h('a', { class: 'btn btn-small', href: exploreHref('e/ Device r/ ( e/ Vulnerability f/ CVE = ' + r.top_cves[0] + ' )') }, 'See devices'));
    }
    if (r.kind === 'os' && r.platform === 'macos') {
      // macOS updates lists every Mac with the release that fixes it.
      var mq = new URLSearchParams({ status: 'needs_update' });
      var major = (/^macOS (\d+)$/.exec(r.product || '') || [])[1];
      if (major) mq.set('major', major);
      if (r.exploited) mq.set('exploited', 'true');
      acts.unshift(h('a', { class: 'btn btn-small btn-primary', href: '#/posture/macos-updates?' + mq.toString() }, 'See Macs to update'));
      acts.push(h('a', { class: 'btn btn-small', href: '#/patch-tuesday' }, 'Patch Tuesday'));
    }
    return acts;
  }

  function recCard(r, rank) {
    var facts = [
      ['Devices', nf(r.devices)], ['CVEs', nf(r.cves)],
      ['Actively exploited', nf(r.exploited)], ['Critical', nf(r.critical)],
      ['Exploit chance (30 days)', r.max_epss != null ? epssText(r.max_epss) : '—'], ['Risk', String(r.risk) + ' / 100']];
    var acts = recActions(r);
    // The first action is the card's primary button; the rest go in Details.
    var primary = acts[0] || null;
    if (primary && primary.classList.contains('btn-primary') === false) primary.classList.add('btn-primary');
    var nums = [plural(r.devices || 0, 'device'), plural(r.exploited || 0, 'exploited CVE'), 'risk ' + r.risk + ' / 100'];
    return h('article', { class: 'card rec-card rec-' + (r.priority || 'watch'), 'aria-label': r.title },
      h('div', { class: 'rec-row' },
        h('span', { class: 'rec-rank', text: '#' + rank }),
        h('div', { class: 'rec-main' },
          h('h3', { class: 'rec-title', text: r.title }),
          h('p', { class: 'rec-nums' }, priorityPill(r.priority), ' ',
            h('span', { class: 'muted small', text: nums.join(' · ') + ' · ' + (r.kind === 'os' ? 'Operating system' : 'App') + ' · ' + platformLabel(r.platform) }))),
        h('div', { class: 'rec-act' }, primary)),
      h('details', { class: 'rec-devices' }, h('summary', { text: 'Details' + ((r.worst_devices || []).length ? ' and devices' : '') }),
        h('div', { class: 'rec-detail' },
          r.why ? h('p', { class: 'rec-why', text: r.why }) : null,
          h('dl', { class: 'rec-facts' }, facts.map(function (f) { return h('div', null, h('dt', { text: f[0] }), h('dd', { text: f[1] })); })),
          r.remediation && !r.target ? h('p', { class: 'small', text: 'How to fix: ' + r.remediation }) : null,
          r.outdated ? h('p', { class: 'small' }, h('b', { text: plural(r.outdated, 'device') + ' very outdated' }),
            ' (3 or more major versions behind ' + r.target + '). They carry most of these CVEs: update them first or check whether the app is still needed.') : null,
          (r.worst_devices || []).length ? h('div', { class: 'inner-table' }, h('table', { class: 'tbl' }, h('caption', { class: 'sr-only', text: 'Devices with the most vulnerabilities' }),
            h('thead', null, h('tr', null, ['Device', 'User', 'Installed', 'CVEs'].map(function (t) { return h('th', { scope: 'col', text: t }); }))),
            h('tbody', null, r.worst_devices.map(function (d) {
              return h('tr', null, h('td', null, h('a', { href: '#/posture/devices/' + enc(d.id), text: d.hostname })),
                h('td', null, O.trunc(d.user || '—', 'trunc-cell')),
                h('td', null, h('span', { class: 'mono', text: d.version || '—' }), d.outdated ? [' ', pill('Very outdated', 'red')] : null),
                h('td', { text: nf(d.cves) }));
            })))) : null,
          (r.top_cves || []).length ? h('p', { class: 'small' }, h('span', { class: 'muted', text: 'Top CVEs: ' }),
            r.top_cves.map(function (c, i) { return [i ? ', ' : '', h('a', { class: 'mono', href: 'https://nvd.nist.gov/vuln/detail/' + enc(c), target: '_blank', rel: 'noopener', text: c })]; })) : null,
          h('p', { class: 'muted small', text: 'Source: ' + sourceText(r.sources, r.feeds) }),
          acts.length > 1 ? h('div', { class: 'form-actions' }, acts.slice(1)) : null)));
  }

  function viewFixFirst(ctx) {
    return get('/posture/vulnerabilities').then(function (rep) {
      var recs = rep.recommendations || [];
      var q = ctx.query;
      var plat = select([['', 'Macs and Windows'], ['macos', 'Macs'], ['windows', 'Windows']], q.get('platform') || '', { 'aria-label': 'Platform' });
      var pri = select([['', 'Any priority'], ['fix_now', 'Fix now'], ['this_week', 'This week'], ['this_month', 'This month'], ['watch', 'Watch']], q.get('priority') || '', { 'aria-label': 'Priority' });
      var kind = select([['', 'Apps and OS'], ['app', 'Apps'], ['os', 'Operating system']], q.get('kind') || '', { 'aria-label': 'Kind' });
      var listEl = h('div', { class: 'rec-list' });
      var moreEl = h('div', { class: 'table-foot' });
      var PAGE = 20, shown = PAGE;
      var count = function (p) { return recs.filter(function (r) { return r.priority === p; }).length; };
      var exploited = recs.reduce(function (n, r) { return n + (r.exploited || 0); }, 0);
      var tiles = h('div', { class: 'stats' },
        O.statTile('Fix now', nf(count('fix_now')), 'fixes that clear actively exploited CVEs', null),
        O.statTile('This week', nf(count('this_week')), 'critical or likely to be exploited', null),
        O.statTile('Exploited CVEs', nf(exploited), 'across the suggested fixes', null),
        O.statTile('Fixes suggested', nf(recs.length), 'ranked by risk and reach', null));
      function draw() {
        clear(listEl);
        clear(moreEl);
        var rows = recs.filter(function (r) {
          return (!plat.value || r.platform === plat.value) && (!pri.value || r.priority === pri.value) && (!kind.value || r.kind === kind.value);
        });
        if (!rows.length) {
          listEl.append(h('p', { class: 'empty card', text: recs.length ? 'No suggestions match these filters.' :
            (rep.intel_loading || rep.feeds_loading ? 'Ordinode is still downloading vulnerability data (' + (rep.intel_progress || 'feeds') + '). Suggestions appear as it arrives.' :
              'No open vulnerabilities found. Nothing to fix right now.') }));
          return;
        }
        rows.slice(0, shown).forEach(function (r, i) { listEl.append(recCard(r, i + 1)); });
        O.applyRole(listEl);
        moreEl.append(h('span', { class: 'muted', text: 'Showing ' + nf(Math.min(shown, rows.length)) + ' of ' + nf(rows.length) }));
        if (rows.length > shown) {
          moreEl.append(button('Show ' + Math.min(PAGE, rows.length - shown) + ' more', function () {
            var first = shown;
            shown += PAGE;
            draw();
            var next = listEl.children[first] && listEl.children[first].querySelector('.rec-title');
            if (next) { next.setAttribute('tabindex', '-1'); next.focus({ preventScroll: true }); }
          }, 'btn-small'));
        }
      }
      [plat, pri, kind].forEach(function (el) { el.addEventListener('change', function () { shown = PAGE; draw(); }); });
      draw();
      var intel = (rep.intel || []).concat(rep.feeds || []);
      var strip = h('ul', { class: 'source-strip' }, intel.map(function (f) {
        return h('li', { class: 'source-chip' }, h('div', null, h('b', { text: f.label || f.kind }),
          h('div', { class: 'cell-sub', text: f.state === 'syncing' ? 'Downloading…' : f.synced_at ? 'Updated ' + fmtAgo(f.synced_at) + (f.count ? ' · ' + nf(f.count) + ' records' : '') : (f.error || '') })), sourceState(f.state));
      }));
      ctx.mount(crumbs([['Security posture'], ['Fix first']]),
        pageHead('Fix first', 'What to patch first and why: every open vulnerability on your Macs and PCs, grouped into the fix that clears it and ranked by exploitation, severity and how many devices it reaches', [
          h('a', { class: 'btn', href: '#/posture/vulnerabilities' }, 'All vulnerabilities')]),
        rep.intel_loading ? h('p', { class: 'notice', role: 'status', text: (rep.intel_progress || 'Downloading vulnerability data') + '. The first download takes a few minutes; suggestions update as it arrives.' }) : null,
        tiles,
        h('div', { class: 'toolbar' }, plat, pri, kind),
        listEl, moreEl,
        h('details', { class: 'card' }, h('summary', { text: 'How Ordinode ranks fixes' }),
          h('p', { class: 'small', text: 'Each CVE gets a risk score from 0 to 100: its severity (CVSS × 7), plus its chance of being exploited in the next 30 days (FIRST EPSS), plus 10 when a public exploit exists. CVEs in the CISA Known Exploited Vulnerabilities catalog score at least 85.' }),
          h('p', { class: 'small', text: 'Fix now = the update clears at least one actively exploited CVE (CISA KEV). This week = critical or likely to be exploited. This month = high. Within each, fixes are ordered by how many exploited CVEs they clear, the highest exploit chance, critical CVEs and how many devices they reach.' }),
          h('p', { class: 'small', text: 'CVEs are grouped into the update that clears them (an app or the OS on one platform); CrowdStrike and NIST names for the same app are merged. The Ordinode scanner finds app vulnerabilities in the NIST National Vulnerability Database for about 30 common apps (browsers, Zoom, Slack, Teams, Webex, Acrobat, 7-Zip and more) at the versions the Ordinode Agent, MDM, Jamf or Intune report, and macOS and Windows vulnerabilities in Apple and Microsoft security data. A CVE that CrowdStrike also reports is counted once.' }),
          strip));
    });
  }

  // ---------------------------------------------------------------------
  // Compliance: macOS benchmarks (macOS Security Compliance Project)

  var ENFORCE = { profile: ['Profile', 'blue'], script: ['Check script', 'gray'], manual: ['Manual', 'gray'], inherent: ['Built in', 'green'] };
  // enforceText: how a rule is enforced, as plain text (the result column
  // carries the row's one colour).
  function enforceText(e) { var v = ENFORCE[e] || [e, 'gray']; return h('span', { text: v[0] }); }

  function resultBar(r) {
    if (!r.scored) return h('span', { class: 'muted small', text: 'Not scored' });
    var total = r.pass + r.fail + r.unknown;
    if (!total) return h('span', { class: 'muted small', text: '—' });
    if (!r.pass && !r.fail) return h('span', { class: 'muted small', text: 'No result yet' });
    return h('div', null,
      r.fail ? statusText(nf(r.fail) + ' failing', 'red') : h('span', { text: 'Passing' }),
      h('div', { class: 'cell-sub', text: nf(r.pass) + ' pass' + (r.unknown ? ' · ' + nf(r.unknown) + ' no result' : '') + (r.source === 'inventory' ? ' · from Jamf inventory' : '') }));
  }

  // jamfSetupPanel: one-click compliance setup in Jamf (admin only).
  function jamfSetupPanel(slot, rep, baseline, macos, title, selected) {
    clear(slot);
    var err = h('p', { class: 'form-error', role: 'alert' });
    var groupSel = select([['', 'Loading Jamf groups…']], '', { 'aria-label': 'Jamf computer group' });
    groupSel.disabled = true;
    var groupFind = h('input', { type: 'search', placeholder: 'Type to filter groups', 'aria-label': 'Filter Jamf groups' });
    var allGroups = [];
    function drawGroups() {
      var t = groupFind.value.trim().toLowerCase(), keep = groupSel.value;
      clear(groupSel);
      var shown = allGroups.filter(function (g) { return !t || g.name.toLowerCase().indexOf(t) >= 0; });
      groupSel.append(h('option', { value: '', text: shown.length ? 'Choose a computer group (' + shown.length + ')…' : 'No group matches' }));
      shown.slice(0, 300).forEach(function (g) { groupSel.append(h('option', { value: g.id, text: g.name + (g.smart ? ' (smart)' : ' (static)') })); });
      if (keep && shown.some(function (g) { return g.id === keep; })) groupSel.value = keep;
      else if (shown.length === 1) groupSel.value = shown[0].id;
    }
    groupFind.addEventListener('input', drawGroups);
    get('/compliance/jamf/groups').then(function (r) {
      allGroups = items(r);
      drawGroups();
      groupSel.disabled = false;
    }, function (e) { err.textContent = errMsg(e); });
    var ids = Object.keys(selected).filter(function (k) { return selected[k]; });
    var chkCheck = h('input', { type: 'checkbox', id: 'js-check' }); chkCheck.checked = true;
    var chkProf = h('input', { type: 'checkbox', id: 'js-prof' });
    var scopeNo = h('input', { type: 'radio', name: 'js-scope', id: 'js-scope-no', value: 'no' }); scopeNo.checked = true;
    var scopeYes = h('input', { type: 'radio', name: 'js-scope', id: 'js-scope-yes', value: 'yes' });
    var confirmBox = h('input', { type: 'checkbox', id: 'js-ok' });
    var resultEl = h('div');
    var go = button('Set up in Jamf', null, 'btn-primary', { 'data-write': true });
    var nProfiles = ids.length ? 'the profiles of the ' + plural(ids.length, 'selected rule') : 'all ' + plural(rep.profiles, 'profile');
    go.addEventListener('click', O.busy(go, function () {
      err.textContent = '';
      if (!chkCheck.checked && !chkProf.checked) { err.textContent = 'Choose the compliance check, the profiles, or both.'; return null; }
      if ((chkCheck.checked || scopeYes.checked && chkProf.checked) && !groupSel.value) { err.textContent = 'Choose the Jamf computer group.'; return null; }
      if (!confirmBox.checked) { err.textContent = 'Tick the confirmation box first.'; return null; }
      var body = { baseline: baseline, macos: macos, group_id: groupSel.value, check: chkCheck.checked, profiles: chkProf.checked, scope_profiles: chkProf.checked && scopeYes.checked };
      if (ids.length) body.rules = ids;
      return api('POST', '/compliance/jamf/setup', body).then(function (res) {
        clear(resultEl);
        var its = res.items || [];
        var kinds = { script: 'Script', extension_attribute: 'Extension attribute', policy: 'Policy', profile: 'Profile' };
        resultEl.append(h('p', null, res.failed ? statusText(plural(res.failed, 'item') + ' failed', 'red') : statusText('Done', 'green'),
          ' ' + plural(its.filter(function (i) { return i.action === 'created'; }).length, 'object') + ' created, ' +
          its.filter(function (i) { return i.action === 'updated'; }).length + ' updated in Jamf.'),
          table('tbl-min-560', 'Jamf setup result', ['What', 'Name', 'Result'], its.map(function (i) {
            return h('tr', null, h('td', { text: kinds[i.kind] || i.kind }),
              h('td', { class: 'wrap' }, i.url ? h('a', { href: i.url, target: '_blank', rel: 'noopener', text: i.name || '—' }) : (i.name || '—')),
              h('td', null, i.action === 'failed' ? h('span', null, statusText('Failed', 'red'), h('div', { class: 'cell-sub', text: i.error })) : statusText(i.action === 'created' ? 'Created' : 'Updated', 'green')));
          }), ''),
          chkCheck.checked ? h('p', { class: 'card-note', text: 'The Macs in the group run the check at their next check-in (once a day). Results appear here after the next Jamf sync.' }) : null);
        toast(res.failed ? 'Jamf setup finished with errors' : 'Set up in Jamf');
      }, function (e) { err.textContent = errMsg(e); });
    }));
    slot.append(h('div', { class: 'card deploy-card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Set up ' + title + ' (macOS ' + macos + ') in Jamf' }), button('Close', function () { clear(slot); }, 'btn-small')),
      field('Find a Jamf computer group', groupFind),
      field('Jamf computer group', groupSel, 'Use a small test group first. The check policy runs on it; the profiles can be scoped to it too.'),
      h('label', { class: 'check', for: 'js-check' }, chkCheck, h('span', null, h('b', { text: 'Compliance check. ' }), 'Script, "' + (rep.ea_name || 'Ordinode Compliance') + '" extension attribute, and a policy that runs it daily on the group. Read-only: it changes nothing on the Macs.')),
      h('label', { class: 'check', for: 'js-prof' }, chkProf, h('span', null, h('b', { text: 'Configuration profiles. ' }), 'Upload ' + nProfiles + '. These change settings on the Macs (for example password rules, screen lock, sharing).')),
      h('div', { class: 'radio-row' },
        h('label', { class: 'check', for: 'js-scope-no' }, scopeNo, ' Upload unscoped: I scope them in Jamf when ready (safest)'),
        h('label', { class: 'check', for: 'js-scope-yes' }, scopeYes, ' Scope them to the group now')),
      h('label', { class: 'check', for: 'js-ok' }, confirmBox, ' I understand Ordinode creates or updates these objects in Jamf Pro (found by name, never duplicated).'),
      err, h('div', { class: 'form-actions' }, go), resultEl));
    slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // Windows compliance: Intune security baselines (Microsoft recommended values).
  function viewComplianceWindows(ctx) {
    var refresh = ctx.query.get('refresh') === '1';
    var head = [crumbs([['Security posture'], ['Compliance']]),
      pageHead('Compliance', 'Windows security baselines in Microsoft Intune: Microsoft’s recommended settings, which ones you have deployed, and how every PC is doing', [
        h('a', { class: 'btn', href: '#/compliance?platform=windows&refresh=1' }, 'Refresh from Intune')]),
      h('div', { class: 'toolbar' }, platformTabs('windows'))];
    var loading = h('p', { class: 'notice', role: 'status', text: 'Reading baselines and device status from Intune (this can take up to a minute)…' });
    ctx.mount.apply(null, head.concat([loading]));
    return get('/compliance/windows', refresh ? { refresh: '1' } : null).then(function (rep) {
      var pols = rep.policies || [], tmps = rep.templates || [];
      var sum = function (k) { return pols.reduce(function (n, p) { return n + ((p.status || {})[k] || 0); }, 0); };
      var tiles = h('div', { class: 'stats' },
        O.statTile('Baselines in Intune', nf(pols.length), pols.filter(function (p) { return p.assigned; }).length + ' assigned', null),
        O.statTile('PCs', nf(rep.pcs), 'Windows devices Ordinode sees', null),
        O.statTile('PCs with errors', nf(sum('error')), 'a baseline setting failed to apply', null),
        O.statTile('Conflicts', nf(sum('conflict')), 'two policies set the same setting differently', null));
      var devSlot = h('div');
      function showDevices(p) {
        clear(devSlot);
        devSlot.append(h('p', { class: 'notice', role: 'status', text: 'Loading device status for "' + p.name + '" from Intune…' }));
        get('/compliance/windows/policies/' + enc(p.id) + '/devices').then(function (r) {
          var list = items(r);
          var bad = function (d) { return /error|conflict|fail|not ?compliant/i.test(d.status || ''); };
          list.sort(function (a, b) { return (bad(b) ? 1 : 0) - (bad(a) ? 1 : 0); });
          clear(devSlot);
          devSlot.append(h('section', { class: 'card' },
            h('div', { class: 'card-head' }, h('h2', { text: p.name + ' · ' + plural(list.length, 'device') }), button('Close', function () { clear(devSlot); }, 'btn-small')),
            table('tbl-min-720', 'Baseline device status', ['Device', 'User', 'Status', 'Updated'], list.slice(0, 1000).map(function (d) {
              return h('tr', null, h('td', { text: d.device_name || d.device_id }), h('td', { text: d.user || '—' }),
                h('td', null, bad(d) ? statusText(d.status, 'red') : /succeed|compliant/i.test(d.status) ? statusText(d.status, 'green') : h('span', { text: d.status || '—' })),
                h('td', null, d.updated ? timeEl(d.updated, true) : '—'));
            }), 'No devices are assigned this baseline yet.')));
          devSlot.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, function (e) { clear(devSlot); devSlot.append(h('p', { class: 'form-error', role: 'alert', text: errMsg(e) })); });
      }
      var polTable = tableCard('Baselines in your Intune', table('tbl-min-960', 'Intune baselines', ['Baseline', 'Template', 'Assigned', 'Succeeded', 'Errors', 'Conflicts', 'Not applicable', 'In progress', ''],
        pols.map(function (p) {
          var st = p.status || {};
          return h('tr', null,
            h('td', { class: 'wrap' }, h('a', { href: p.url, target: '_blank', rel: 'noopener', text: p.name }), h('div', { class: 'cell-sub', text: plural(p.settings, 'setting') + (p.modified ? ' · changed ' + fmtAgo(p.modified) : '') })),
            h('td', { class: 'wrap' }, (p.template_name || '—') + (p.template_version ? ' · ' + p.template_version : '')),
            h('td', null, p.assigned ? pill('Assigned', 'green') : pill('Not assigned', 'gray')),
            h('td', { text: p.status ? nf(st.succeeded) : '—' }),
            h('td', null, p.status && st.error ? statusText(nf(st.error), 'red') : (p.status ? '0' : '—')),
            h('td', null, p.status && st.conflict ? statusText(nf(st.conflict), 'orange') : (p.status ? '0' : '—')),
            h('td', { text: p.status ? nf(st.not_applicable) : '—' }),
            h('td', { text: p.status ? nf(st.in_progress) : '—' }),
            h('td', null, button('Devices', function () { showDevices(p); }, 'btn-small')));
        }), 'No security baselines in Intune yet. Create one from Microsoft’s recommended baselines below.'));
      var latest = {};
      pols.forEach(function (p) { latest[p.template_id] = true; });
      var tmplCards = h('div', { class: 'rec-list' }, tmps.map(function (t) {
        var have = latest[t.id];
        var older = !have && pols.some(function (p) { return p.template_name === t.name; });
        var msg = h('p', { class: 'small' });
        var act = null;
        if (rep.can_create) {
          act = button(have ? 'Create another copy' : 'Create in Intune (unassigned)', null, have ? 'btn-small' : 'btn-small btn-primary', { 'data-write': true });
          act.addEventListener('click', O.busy(act, function () {
            if (!window.confirm('Create "' + t.name + ' ' + t.version + '" in Intune with Microsoft’s recommended values?\n\nIt is created unassigned: it changes nothing on any PC until you assign it to a group in Intune.')) return null;
            msg.textContent = 'Creating in Intune…';
            return api('POST', '/compliance/windows/baselines', { template_id: t.id }).then(function (r) {
              clear(msg);
              msg.append(statusText(r.created ? 'Created' : 'Already in Intune', 'green'), ' ', h('a', { href: r.url, target: '_blank', rel: 'noopener', text: r.name }),
                ' · ' + plural(r.settings, 'setting') + (r.skipped ? ' (' + r.skipped + ' have no single recommended value; set them in Intune if you need them)' : '') + '. Assign it to a test group in Intune first.');
              toast(r.created ? 'Baseline created in Intune' : 'Baseline already in Intune');
            }, function (e) { clear(msg); msg.append(h('span', { class: 'form-error', role: 'alert', text: errMsg(e) })); });
          }));
        }
        return h('article', { class: 'card rec-card' },
          h('div', { class: 'rec-head' }, have ? pill('Deployed', 'green') : older ? pill('Older version deployed', 'orange') : pill('Not deployed', 'gray'),
            h('span', { class: 'muted small', text: 'Version ' + (t.version || '—') + ' · ' + plural(t.settings, 'setting') })),
          h('h3', { class: 'rec-title', text: t.name }),
          t.description ? h('p', { class: 'rec-why', text: t.description }) : null,
          h('div', { class: 'rec-foot' }, h('span', { class: 'muted small', text: rep.can_create ? 'Created unassigned with Microsoft’s recommended values.' : 'To create it from Ordinode, set MDM_INTUNE_WRITE=true and grant DeviceManagementConfiguration.ReadWrite.All.' }), act),
          msg);
      }));
      ctx.mount.apply(null, head.concat([
        (rep.errors || []).length ? h('p', { class: 'notice', role: 'status', text: rep.errors.join(' · ') }) : null,
        tiles, polTable, devSlot,
        h('h2', { class: 'section-title', text: 'Microsoft recommended baselines' }),
        h('p', { class: 'muted small', text: 'Templates Intune offers for your tenant, newest version of each. Settings come from Microsoft; Ordinode fills in Microsoft’s recommended value for every setting.' }),
        tmps.length ? tmplCards : h('p', { class: 'empty card', text: 'Intune returned no Windows baseline templates.' }),
        h('p', { class: 'muted small', text: 'Read ' + fmtAgo(rep.generated_at) + ' from Intune (cached for 10 minutes).' })]));
    }, function (e) {
      var msg = errMsg(e);
      ctx.mount.apply(null, head.concat([h('section', { class: 'card' }, h('h2', { text: 'Ordinode cannot read Intune baselines yet' }),
        h('p', { class: 'form-error', role: 'alert', text: msg }),
        h('p', { class: 'small', text: 'In Entra ID › App registrations › the Ordinode app › API permissions, add the Microsoft Graph application permission DeviceManagementConfiguration.Read.All (ReadWrite.All to also create baselines) and grant admin consent. Then press Refresh from Intune.' }))]));
    });
  }

  function platformTabs(active) {
    return h('div', { class: 'seg', role: 'tablist', 'aria-label': 'Platform' },
      h('a', { class: 'seg-btn' + (active === 'macos' ? ' on' : ''), role: 'tab', 'aria-selected': String(active === 'macos'), href: '#/compliance' }, 'macOS'),
      h('a', { class: 'seg-btn' + (active === 'windows' ? ' on' : ''), role: 'tab', 'aria-selected': String(active === 'windows'), href: '#/compliance?platform=windows' }, 'Windows'));
  }

  function viewCompliance(ctx) {
    var q = ctx.query;
    if (q.get('platform') === 'windows') return viewComplianceWindows(ctx);
    var baseline = q.get('baseline') || 'cis_lvl1';
    var macos = q.get('macos') || '';
    return Promise.all([get('/compliance/baselines'), get('/compliance/report', { baseline: baseline, macos: macos })]).then(function (res) {
      var baselines = items(res[0]);
      var rep = res[1];
      macos = rep.macos;
      function go(b, m) { location.hash = '#/compliance?' + new URLSearchParams({ baseline: b, macos: m }).toString(); }
      var bSel = select(baselines.map(function (b) { return [b.id, b.title]; }), baseline, { 'aria-label': 'Baseline' });
      var vSel = select(['27', '26', '15'].map(function (v) { return [v, 'macOS ' + v + ' (' + plural((rep.macs_by_version || {})[v] || 0, 'Mac') + ')']; }), macos, { 'aria-label': 'macOS version' });
      bSel.addEventListener('change', function () { go(bSel.value, vSel.value); });
      vSel.addEventListener('change', function () { go(bSel.value, vSel.value); });
      var title = (rep.baseline || {}).title || baseline;
      var base = { baseline: baseline, macos: macos };
      function dl(label, path, params, file, cls) {
        var b = button(label, null, cls || 'btn-small');
        b.addEventListener('click', O.busy(b, function () { return O.download(path + '?' + new URLSearchParams(params).toString(), file); }));
        return b;
      }
      var selected = {};
      var selecting = false;
      var selBtn = button('Download profiles for selected rules', null, 'btn-small btn-primary');
      selBtn.disabled = true;
      selBtn.addEventListener('click', O.busy(selBtn, function () {
        var ids = Object.keys(selected).filter(function (k) { return selected[k]; });
        return O.download('/compliance/profiles.zip' + '?' + new URLSearchParams(Object.assign({ rules: ids.join(',') }, base)).toString(), 'profiles.zip');
      }));
      function updateSel() {
        var n = Object.keys(selected).filter(function (k) { return selected[k]; }).length;
        selBtn.disabled = !n;
        selBtn.textContent = n ? 'Download profiles for ' + plural(n, 'selected rule') : 'Download profiles for selected rules';
      }
      // Profile checkboxes only show after "Select profiles to download".
      var selCtl = h('span', { class: 'sel-ctl' });
      function drawSelCtl() {
        clear(selCtl);
        if (!selecting) {
          selCtl.append(button('Select profiles to download', function () { selecting = true; drawSelCtl(); drawRules(); var b = listEl.querySelector('input[type=checkbox]'); if (b) b.focus(); }, 'btn-small'));
          return;
        }
        updateSel();
        selCtl.append(selBtn, button('Cancel', function () { selecting = false; selected = {}; drawSelCtl(); drawRules(); }, 'btn-small'));
      }

      var rules = rep.rules || [];
      var tiles = h('div', { class: 'stats' },
        O.statTile(rep.partial && rep.score != null ? 'Partial score' : 'Compliance score', rep.score != null ? rep.score + '%' : '—',
          rep.score == null ? 'no results yet' : rep.partial ? 'only FileVault, Gatekeeper, SIP and firewall (from Jamf) until the check runs' : 'passing checks on macOS ' + macos + ' Macs', null),
        O.statTile('Rules failing', nf(rep.rules_failing), 'of ' + nf(rules.filter(function (r) { return r.scored; }).length) + ' scored rules', null),
        O.statTile('Macs with full results', nf(rep.script_macs) + ' / ' + nf(rep.macs), 'running the Ordinode check', null),
        O.statTile('Profiles to deploy', nf(rep.profiles), 'enforce ' + nf(rules.filter(function (r) { return r.enforcement === 'profile'; }).length) + ' rules', null));

      var jamfSlot = h('div');
      var setupCard = h('div', { class: 'setup-card' },
        rep.jamf_setup ? h('div', { class: 'card-head' }, h('h2', { id: 'cmp-setup', text: rep.script_macs ? 'Keep Jamf up to date' : 'Get full results' }),
          button('Set up in Jamf', function () { jamfSetupPanel(jamfSlot, rep, baseline, macos, title, selected); }, 'btn-primary', { 'data-write': true })) : null,
        rep.jamf_setup ? h('p', { class: 'small', text: 'Ordinode creates the check script, the "' + (rep.ea_name || 'Ordinode Compliance') + '" extension attribute, a daily policy and (if you choose) the profiles in Jamf for you. Or do it by hand:' }) : null,
        jamfSlot,
        h(rep.jamf_setup ? 'h3' : 'h2', { id: rep.jamf_setup ? null : 'cmp-setup', text: rep.jamf_setup ? 'By hand' : (rep.script_macs ? 'Deploy and keep checking' : 'Get full results in 3 steps') }),
        h('ol', { class: 'steps' },
          h('li', null, h('b', { text: 'Enforce the settings. ' }), 'Download the configuration profiles and upload them to Jamf Pro (Computers › Configuration Profiles › Upload). Scope them to a test group first.',
            h('div', { class: 'form-actions' }, dl('Download ' + plural(rep.profiles, 'profile') + ' (.zip)', '/compliance/profiles.zip', base, 'profiles.zip', 'btn-small btn-primary'),
              h('span', { class: 'muted small', text: 'Or pick rules: Select profiles to download, above the rules.' }))),
          h('li', null, h('b', { text: 'Check every Mac. ' }), 'Add the check script to Jamf (Settings › Scripts) and run it from a policy: trigger Recurring check-in, once a day, scoped to your macOS ' + macos + ' Macs. It only reads settings; it changes nothing.',
            h('div', { class: 'form-actions' }, dl('Download check script', '/compliance/script', Object.assign({ kind: 'check' }, base), 'check.sh'))),
          h('li', null, h('b', { text: 'Report the results. ' }), 'Create a computer extension attribute named "' + (rep.ea_name || 'Ordinode Compliance') + '" (data type String, input type Script) with this script. Ordinode reads it at the next Jamf sync and scores every rule on every Mac.',
            h('div', { class: 'form-actions' }, dl('Download extension attribute', '/compliance/script', Object.assign({ kind: 'ea' }, base), 'ea.sh')))),
        !rep.script_macs ? h('p', { class: 'card-note', text: 'Until then, Ordinode scores the rules it can see in Jamf inventory (FileVault, Gatekeeper, System Integrity Protection, firewall).' }) : null);
      var partial = rep.partial || !rep.script_macs;
      var setup = h('details', { class: 'card setup-banner' + (partial ? ' is-partial' : '') },
        h('summary', null, partial ? [h('b', { text: 'Partial results.' }), ' Finish setup →'] : 'Setup and downloads'),
        setupCard);

      var qText = h('input', { type: 'search', placeholder: 'Search rules, CIS or NIST IDs', 'aria-label': 'Search rules' });
      var stSel = select([['', 'Any result'], ['fail', 'Failing'], ['pass', 'Passing'], ['unknown', 'No result yet']], '', { 'aria-label': 'Result' });
      var enSel = select([['', 'Any enforcement'], ['profile', 'Profile'], ['script', 'Check script'], ['manual', 'Manual'], ['inherent', 'Built in']], '', { 'aria-label': 'Enforcement' });
      var listEl = h('div');
      var failFirst = function (a, b) { return (b.fail ? 1 : 0) - (a.fail ? 1 : 0); };
      // A group with failing rules opens on just those; the rest are a click away.
      var showAll = {};
      function drawRules() {
        clear(listEl);
        var t = qText.value.trim().toLowerCase();
        var rows = rules.filter(function (r) {
          if (enSel.value && r.enforcement !== enSel.value) return false;
          if (stSel.value === 'fail' && !r.fail) return false;
          if (stSel.value === 'pass' && (r.fail || !r.pass)) return false;
          if (stSel.value === 'unknown' && (r.pass || r.fail || !r.scored)) return false;
          if (!t) return true;
          return [r.id, r.title].concat(r.cis || [], r.nist || []).some(function (x) { return String(x).toLowerCase().indexOf(t) >= 0; });
        });
        var sections = [];
        rows.forEach(function (r) { if (sections.indexOf(r.section) < 0) sections.push(r.section); });
        var failCount = function (sec) { return rows.filter(function (r) { return r.section === sec && r.fail; }).length; };
        // Groups with failing rules first (stable otherwise); only they open.
        sections = sections.map(function (sec, i) { return [sec, i, failCount(sec)]; })
          .sort(function (a, b) { return (b[2] ? 1 : 0) - (a[2] ? 1 : 0) || a[1] - b[1]; }).map(function (x) { return x[0]; });
        var narrowed = !!(t || stSel.value || enSel.value);
        if (!rows.length) listEl.append(h('p', { class: 'empty card', text: 'No rules match these filters.' }));
        sections.forEach(function (sec) {
          var rs = rows.filter(function (r) { return r.section === sec; }).sort(failFirst);
          var failing = rs.filter(function (r) { return r.fail; }).length;
          var open = failing > 0 || sections.length === 1 || (narrowed && rows.length <= 25);
          var total = rs.length;
          var hiddenN = failing && !narrowed && !selecting && !showAll[sec] ? total - failing : 0;
          if (hiddenN) rs = rs.filter(function (r) { return r.fail; });
          var moreBtn = hiddenN ? h('div', { class: 'group-more' }, button('Show the ' + plural(hiddenN, 'other rule') + ' in ' + sec, function () { showAll[sec] = true; drawRules(); }, 'btn-small')) : null;
          listEl.append(h('details', { class: 'card rule-group', open: open ? true : null },
            h('summary', null, h('b', { text: sec }), ' · ' + plural(total, 'rule') + (failing ? ' · ' : ''), failing ? statusText(failing + ' failing', 'red') : null),
            h('div', { class: 'inner-table' }, h('table', { class: 'tbl tbl-min-960' },
              h('thead', null, h('tr', null, (selecting ? [srOnly('Select')] : []).concat(['Rule', 'How it is enforced', 'Value', 'Result']).map(function (x) { return x instanceof Node ? h('th', { scope: 'col', class: 'check' }, x) : h('th', { scope: 'col', text: x }); }))),
              h('tbody', null, rs.map(function (r) {
                var box = null;
                if (selecting && r.enforcement === 'profile') {
                  box = h('input', { type: 'checkbox', 'aria-label': 'Select ' + r.title });
                  box.checked = !!selected[r.id];
                  box.addEventListener('change', function () { selected[r.id] = box.checked; updateSel(); });
                }
                var more = h('details', { class: 'rule-more' }, h('summary', { text: 'Details' }),
                  r.discussion ? h('p', { class: 'small pre-wrap', text: r.discussion }) : null,
                  r.fix ? h('p', { class: 'small', text: 'How to fix: ' + r.fix }) : null,
                  r.value_hint ? h('p', { class: 'small', text: 'Value: ' + r.value_hint }) : null,
                  r.check ? h('div', null, h('div', { class: 'cell-sub', text: 'Check (expected: ' + r.expected + ')' }), h('pre', { class: 'code-block', text: r.check })) : null,
                  (r.nist || []).length ? h('p', { class: 'cell-sub', text: 'NIST 800-53: ' + r.nist.join(', ') }) : null);
                return h('tr', null,
                  selecting ? h('td', { class: 'check' }, box) : null,
                  h('td', { class: 'wrap' }, h('b', { text: r.title }), h('div', { class: 'cell-sub mono', text: r.id + ((r.cis || []).length ? ' · CIS ' + r.cis.join(', ') : '') }), more),
                  h('td', null, enforceText(r.enforcement), r.severity ? h('div', { class: 'cell-sub', text: 'STIG severity: ' + r.severity }) : null),
                  h('td', { class: 'mono', text: r.value || '—' }),
                  h('td', null, resultBar(r)));
              })))), moreBtn));
        });
      }
      [qText].forEach(function (el) { el.addEventListener('input', drawRules); });
      [stSel, enSel].forEach(function (el) { el.addEventListener('change', drawRules); });
      drawSelCtl();
      drawRules();

      var devs = rep.devices || [];
      var devTable = h('details', { class: 'card' }, h('summary', null, h('b', { text: 'Macs' }), ' · ' + plural(devs.length, 'Mac') + ' on macOS ' + macos + ' (lowest score first)'),
        h('div', { class: 'inner-table' }, table('tbl-min-720', 'Mac compliance', ['Mac', 'User', 'macOS', 'Score', 'Failing rules', 'Results from'], devs.slice(0, 500).map(function (d) {
          return h('tr', null, h('td', null, h('a', { href: '#/posture/devices/' + enc(d.id), text: d.hostname })),
            h('td', null, O.trunc(d.user || '—', 'trunc-cell')), h('td', { text: d.os || '—' }),
            h('td', { text: d.score != null ? d.score + '%' : '—' }),
            h('td', { class: 'wrap-sm', title: (d.failed || []).join(', '), text: d.fail ? nf(d.fail) : (d.score != null ? '0' : '—') }),
            h('td', null, d.source === 'script' ? h('span', null, 'Check script', d.checked_at ? h('div', { class: 'cell-sub' }, timeEl(d.checked_at, true)) : null) : d.source === 'inventory' ? 'Jamf inventory' : '—'));
        }), 'No Macs on macOS ' + macos + '.')));

      ctx.mount(crumbs([['Security posture'], ['Compliance']]),
        pageHead('Compliance', 'macOS security benchmarks: ' + title + ' on macOS ' + macos + '. Rules from the macOS Security Compliance Project (NIST, Apple, CIS, DISA).', []),
        h('div', { class: 'toolbar' }, platformTabs('macos'), bSel, vSel),
        tiles, setup,
        h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, qText), stSel, enSel, h('span', { class: 'grow' }), selCtl),
        listEl, devTable,
        h('p', { class: 'muted small', text: 'Rules: ' + (rep.source || 'macOS Security Compliance Project') + '. CIS Benchmark references are mapping IDs only.' }));
    });
  }

  // ---------------------------------------------------------------------
  // Device rules (software / OS rules, tracked Windows updates)

  function tallyCell(t, platform, mode) {
    var x = (t || {})[platform];
    if (!x) return h('td', null, dash());
    var good = mode === 'prohibited' ? (x.missing || 0) : (x.installed || 0);
    var bad = mode === 'prohibited' ? (x.installed || 0) : (x.missing || 0);
    return h('td', null, h('span', { class: 'text-green', text: nf(good) + ' pass' }), ' · ', h('span', { class: bad ? 'text-red' : 'muted', text: nf(bad) + ' fail' }),
      x.unknown ? h('div', { class: 'cell-sub', text: nf(x.unknown) + ' unknown' }) : null);
  }

  function stripRule(r) {
    return { id: r.id, kind: r.kind, name: r.name, mode: r.mode, severity: r.severity, scope: r.scope || undefined, detect: r.detect || {}, detect_source: r.detect_source || undefined, platforms: r.platforms || {} };
  }
  function stripPatch(p) { return { kb: p.kb, title: p.title || undefined, builds: p.builds || [], severity: p.severity, released: p.released || undefined }; }

  function viewRules(ctx) {
    return get('/posture/config').then(function (cfg) {
      var rules = cfg.software_rules || [];
      var patches = cfg.tracked_patches || [];
      var kb = cfg.kb_reporting || {};
      var editSlot = h('div');
      var patchSlot = h('div');

      function saveRules(list, msg) {
        return api('PUT', '/posture/software-rules', { items: list.map(stripRule) }).then(function () { C.invalidate(); toast(msg); ctx.reload(); });
      }
      function savePatches(list, msg) {
        return api('PUT', '/posture/tracked-patches', { items: list.map(stripPatch) }).then(function () { toast(msg); ctx.reload(); });
      }

      var ruleRows = rules.map(function (r, i) {
        var detect = Object.keys(r.detect_text || r.detect || {}).map(function (p) { return platformLabel(p) + ': ' + ((r.detect_text || {})[p] || r.detect[p]); });
        return h('tr', null,
          h('td', { class: 'wrap-sm' }, h('b', { text: r.name }), h('div', { class: 'cell-sub', text: r.kind === 'os' ? 'OS rule' : 'Software rule' })),
          h('td', null, pill(r.mode === 'prohibited' ? 'Prohibited' : 'Required', r.mode === 'prohibited' ? 'red' : 'blue'), ' ', sevPill(r.severity)),
          h('td', { class: 'wrap' }, detect.map(function (t) { return h('div', { class: 'cell-sub', text: t }); }), r.detect_source === 'crowdstrike' ? h('div', { class: 'cell-sub', text: 'A reporting CrowdStrike sensor counts as installed' }) : null,
            r.scope_text || r.scope ? h('div', { class: 'cell-sub', text: 'Scope: ' + (r.scope_text || r.scope) }) : null),
          tallyCell(r.tally, 'macos', r.mode), tallyCell(r.tally, 'windows', r.mode),
          h('td', { class: 'right nowrap' },
            r.kind === 'os' ? null : (function () {
              var b = button('Paths CSV', null, 'btn-link', { 'aria-label': 'Download app paths CSV for ' + r.name, title: 'Computer, app path, and Jamf / Intune / CrowdStrike check-ins' });
              b.addEventListener('click', O.busy(b, function () {
                return O.download(appPathsURL({ rule: r.id }), 'app-paths.csv').catch(function (e) { toast(errMsg(e)); });
              }));
              return b;
            })(),
            r.kind === 'os' ? null : ' ',
            button('Edit', function () { ruleForm(editSlot, r, function (nr) { var list = rules.slice(); list[i] = nr; return saveRules(list, 'Rule saved'); }); }, 'btn-link', { 'data-write': true, 'aria-label': 'Edit ' + r.name }),
            ' ',
            actionButton('Delete', 'btn-link', function () {
              if (!window.confirm('Delete the rule "' + r.name + '"?')) return null;
              var list = rules.slice(); list.splice(i, 1);
              return saveRules(list, 'Rule deleted');
            }, { 'aria-label': 'Delete ' + r.name })));
      });
      var patchRows = patches.map(function (p, i) {
        var t = p.tally || {};
        return h('tr', null,
          h('td', { class: 'wrap-sm' }, h('b', { class: 'mono', text: p.kb }), p.title ? h('div', { class: 'cell-sub', text: p.title }) : null, p.released ? h('div', { class: 'cell-sub', text: 'Released ' + p.released }) : null),
          h('td', { class: 'mono', text: (p.builds || []).join(', ') || '—' }),
          h('td', null, sevPill(p.severity)),
          h('td', { class: 'text-green', text: nf(t.installed) }), h('td', { class: t.missing ? 'text-red' : null, text: nf(t.missing) }), h('td', { text: nf(t.unknown) }),
          h('td', { class: 'right nowrap' },
            button('Edit', function () { patchForm(patchSlot, p, function (np) { var list = patches.slice(); list[i] = np; return savePatches(list, 'Update saved'); }); }, 'btn-link', { 'data-write': true, 'aria-label': 'Edit ' + p.kb }),
            ' ',
            actionButton('Stop tracking', 'btn-link', function () {
              if (!window.confirm('Stop tracking ' + p.kb + '?')) return null;
              var list = patches.slice(); list.splice(i, 1);
              return savePatches(list, 'Update removed');
            }, { 'aria-label': 'Stop tracking ' + p.kb })));
      });

      ctx.mount(crumbs([['Security posture'], ['Device rules']]),
        pageHead('Device rules', 'What must be installed or removed, which OS versions you allow, and which Windows updates you track'),
        h('section', { class: 'table-card', 'aria-labelledby': 'rules-h' },
          h('div', { class: 'card-head pad' }, h('h2', { id: 'rules-h', class: 'panel-title', text: 'Software and OS rules' }),
            button('+ Add rule', function () { ruleForm(editSlot, null, function (nr) { return saveRules(rules.concat([nr]), 'Rule added'); }); }, 'btn-primary btn-small', { 'data-write': true })),
          h('p', { class: 'card-note pad-x', text: 'Software rules say what must be installed or removed, recognised by name, version or a reporting CrowdStrike sensor. OS rules set the versions you allow. Unknown means the source sent no data for that device.' }),
          editSlot,
          h('div', { class: 'scroll-x' }, table('tbl-min-960', 'Software and OS rules', ['Rule', 'Requirement', 'How it is detected', 'Mac', 'Windows', srOnly('Actions')], ruleRows, 'No rules yet. Add one to require or prohibit software.'))),
        h('section', { class: 'table-card', 'aria-labelledby': 'kb-h' },
          h('div', { class: 'card-head pad' }, h('h2', { id: 'kb-h', class: 'panel-title', text: 'Tracked Windows updates' }),
            button('+ Track an update', function () { patchForm(patchSlot, null, function (np) { return savePatches(patches.concat([np]), 'Update tracked'); }); }, 'btn-primary btn-small', { 'data-write': true })),
          h('p', { class: 'card-note pad-x', text: 'Each cumulative KB moves Windows to a known build (for example 26100.7171). Every PC at or above that build counts as patched. ' +
            (kb.configured ? 'Exact installed-KB reports come from ' + nf(kb.devices) + ' devices.' : 'Exact installed-KB reports come from the Ordinode Agent or an Intune remediation script.') + (kb.error ? ' ' + kb.error : '') }),
          patchSlot,
          h('div', { class: 'scroll-x' }, table('tbl-min-720', 'Tracked Windows updates', ['Update', 'Builds', 'Severity', 'Installed', 'Missing', 'Unknown', srOnly('Actions')], patchRows, 'No updates tracked yet.'))));
    });
  }

  function ruleForm(slot, r, onSave) {
    clear(slot);
    r = r || { kind: 'software', mode: 'required', severity: 'high', detect: {}, platforms: { macos: true, windows: true } };
    var name = h('input', { type: 'text', maxlength: '80', value: r.name || '', placeholder: 'e.g. Okta Verify' });
    var kind = select([['software', 'Software'], ['os', 'Operating system']], r.kind);
    var mode = select([['required', 'Required'], ['prohibited', 'Prohibited']], r.mode);
    var sev = select([['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], r.severity || 'high');
    var mac = h('input', { type: 'checkbox', checked: !!(r.platforms || {}).macos });
    var win = h('input', { type: 'checkbox', checked: !!(r.platforms || {}).windows });
    // Detection: software rules name the app (any of a few names, an
    // optional minimum version); OS rules are criteria on the computer.
    var det = {};
    ['macos', 'windows'].forEach(function (p) {
      var saved = (r.detect || {})[p] || '';
      var isOS = r.kind === 'os';
      det[p] = {
        app: C.appPicker({ clause: isOS ? '' : saved, multi: true, version: true, label: 'Detect on ' + platformLabel(p) }),
        os: C.builder({ query: isOS ? saved : '', count: false, compact: true, title: 'Compliant ' + platformLabel(p) + ' computers', empty: 'No criteria yet.' })
      };
    });
    var cs = h('input', { type: 'checkbox', checked: r.detect_source === 'crowdstrike' });
    var scope = C.builder({ query: r.scope || '', title: 'Scope', empty: 'No criteria: every computer is checked.' });
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var preview = h('div', { 'aria-live': 'polite' });
    var detectBox = h('div', { class: 'grid-2' });
    function hints() {
      var os = kind.value === 'os';
      clear(detectBox);
      ['macos', 'windows'].forEach(function (p) {
        detectBox.append(h('div', { class: 'field' }, h('span', { text: os ? 'Compliant on ' + platformLabel(p) + ' when' : 'Installed on ' + platformLabel(p) + ' when the app' }), os ? det[p].os.el : det[p].app.el));
      });
    }
    kind.addEventListener('change', hints);
    hints();
    function collect() {
      var out = { id: r.id || undefined, kind: kind.value, name: name.value.trim(), mode: mode.value, severity: sev.value, scope: undefined,
        detect: {}, detect_source: cs.checked ? 'crowdstrike' : (r.id ? 'off' : undefined), platforms: { macos: mac.checked, windows: win.checked } };
      if (!out.name) throw new Error('Enter a name.');
      if (!mac.checked && !win.checked) throw new Error('Choose at least one platform.');
      var sm = scope.validate();
      if (sm) throw new Error('Scope: ' + sm);
      if (!scope.isEmpty()) out.scope = scope.query();
      // A platform that is not ticked keeps its detection (as before the
      // builder), so ticking it again later does not lose it.
      ['macos', 'windows'].forEach(function (p) {
        var ed = out.kind === 'os' ? det[p].os : det[p].app;
        var saved = r.kind === out.kind ? (r.detect || {})[p] : '';
        var m = ed.validate();
        if (m) {
          if (out.platforms[p]) throw new Error(platformLabel(p) + ': ' + m);
          if (saved) out.detect[p] = saved;
          return;
        }
        var v = out.kind === 'os' ? (ed.isEmpty() ? '' : ed.query()) : ed.value();
        if (v) out.detect[p] = v;
      });
      return out;
    }
    var prevBtn = actionButton('Preview', '', function () {
      errEl.textContent = '';
      var body;
      try { body = collect(); } catch (e) { errEl.textContent = e.message; return null; }
      return api('POST', '/posture/software-rules/preview', body).then(function (p) {
        clear(preview);
        var ex = p.examples || {};
        preview.append(h('div', { class: 'inner-table' }, table('', 'Preview', ['Platform', 'Installed', 'Missing', 'Unknown'], Object.keys(p.tally || {}).map(function (pl) {
          var t = p.tally[pl] || {};
          return h('tr', null, h('td', { text: platformLabel(pl) }), h('td', { text: nf(t.installed) }), h('td', { text: nf(t.missing) }), h('td', { text: nf(t.unknown) }));
        }), 'No devices in scope.')));
        // One line of example computers per status (append() would turn an
        // array into "[object HTMLParagraphElement],…").
        var STATUS = { installed: 'Installed', missing: 'Missing', unknown: 'Unknown' };
        Object.keys(ex).forEach(function (k) {
          if (!(ex[k] || []).length) return;
          preview.append(h('p', { class: 'small' }, h('b', { text: 'Examples, ' + (STATUS[k] || k).toLowerCase() + ': ' }), ex[k].map(function (d) {
            return (d.hostname || d.id) + (d.platform ? ' (' + platformLabel(d.platform) + (d.match ? ', ' + d.match.name + (d.match.version ? ' ' + d.match.version : '') : '') + ')' : '');
          }).join(', ')));
        });
      }, function (e) { errEl.textContent = errMsg(e); });
    });
    var save = actionButton(r.id ? 'Save rule' : 'Add rule', 'btn-primary', function () {
      errEl.textContent = '';
      var body;
      try { body = collect(); } catch (e) { errEl.textContent = e.message; return null; }
      return onSave(body).catch(function (e) { errEl.textContent = errMsg(e); });
    });
    slot.append(h('div', { class: 'confirm wide' }, h('h3', { text: r.id ? 'Edit rule' : 'New rule' }),
      h('div', { class: 'form-row' }, field('Name', name), field('Kind', kind), field('Requirement', mode), field('Severity', sev)),
      h('div', { class: 'actions' }, h('label', { class: 'check' }, mac, 'macOS'), h('label', { class: 'check' }, win, 'Windows'), h('label', { class: 'check' }, cs, 'A reporting CrowdStrike sensor counts as installed')),
      detectBox,
      h('div', { class: 'field' }, h('span', { text: 'Scope: check only these computers' }), scope.el),
      errEl, preview,
      h('div', { class: 'form-actions' }, save, prevBtn, button('Cancel', function () { clear(slot); }))));
    C.whenReady([save, prevBtn], [scope, det.macos.app, det.macos.os, det.windows.app, det.windows.os]);
    name.focus();
  }

  function patchForm(slot, p, onSave) {
    clear(slot);
    p = p || { severity: 'high', builds: [] };
    var kbIn = h('input', { type: 'text', class: 'mono', value: p.kb || '', placeholder: 'KB5032190' });
    var title = h('input', { type: 'text', maxlength: '120', value: p.title || '' });
    var builds = h('input', { type: 'text', class: 'mono', value: (p.builds || []).join(', '), placeholder: '26100.7171, 22631.6199' });
    var sev = select([['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], p.severity || 'high');
    var rel = h('input', { type: 'date', value: p.released || '' });
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var save = actionButton(p.kb ? 'Save' : 'Track update', 'btn-primary', function () {
      errEl.textContent = '';
      var body = { kb: kbIn.value.trim().toUpperCase(), title: title.value.trim(), builds: builds.value.split(/[\s,]+/).filter(Boolean), severity: sev.value, released: rel.value || undefined };
      if (!/^(KB)?\d{6,8}$/.test(body.kb)) { errEl.textContent = 'Enter a KB number, e.g. KB5032190.'; return null; }
      if (!/^KB/.test(body.kb)) body.kb = 'KB' + body.kb;
      if (body.builds.some(function (b) { return !/^\d{5}\.\d+$/.test(b); })) { errEl.textContent = 'Builds look like 26100.7171 (feature build.revision).'; return null; }
      return onSave(body).catch(function (e) { errEl.textContent = errMsg(e); });
    });
    slot.append(h('div', { class: 'confirm wide' }, h('h3', { text: p.kb ? 'Edit ' + p.kb : 'Track a Windows update' }),
      h('div', { class: 'form-row' }, field('KB', kbIn), field('Title', title), field('Severity', sev), field('Released', rel)),
      field('Builds', builds, 'The OS build(s) this KB produces; PCs at or above count as patched. Leave empty to rely on installed-KB reports.'),
      errEl, h('div', { class: 'form-actions' }, save, button('Cancel', function () { clear(slot); }))));
    kbIn.focus();
  }

  // ---------------------------------------------------------------------
  // Settings › Integrations & sources

  var SOURCE_HELP = {
    intune: ['Microsoft Intune', 'intune_tenant_id, intune_client_id, intune_client_secret (MDM_INTUNE_*)', 'Read-only Microsoft Graph application permissions: DeviceManagementManagedDevices.Read.All; GroupMember.Read.All and User.Read.All for Entra ID group criteria; optionally DeviceManagementConfiguration.Read.All for exact installed-update lists.'],
    jamf: ['Jamf Pro', 'jamf_url, jamf_client_id, jamf_client_secret (MDM_JAMF_*)', 'A Jamf Pro API client with read-only computer inventory privileges.'],
    crowdstrike: ['CrowdStrike Falcon', 'crowdstrike_client_id, crowdstrike_client_secret, crowdstrike_cloud (MDM_CROWDSTRIKE_*)', 'An API client with Hosts: Read, plus Assets: Read (installed applications) and Vulnerabilities: Read (Spotlight).']
  };

  function syncButtons(src, after) {
    return [
      actionButton('Sync now', 'btn-small', function () {
        return api('POST', '/sources/sync', { source: src.source, full: false }).then(function () { toast((src.label || src.source) + ': sync started'); after(); });
      }, { disabled: src.configured === false, 'aria-label': 'Sync ' + (src.label || src.source) + ' now' }),
      actionButton('Full resync', 'btn-small', function () {
        return api('POST', '/sources/sync', { source: src.source, full: true }).then(function () { toast((src.label || src.source) + ': full resync started'); after(); });
      }, { disabled: src.configured === false, 'aria-label': 'Full resync of ' + (src.label || src.source) })
    ];
  }

  function viewSources(ctx) {
    return get('/sources').then(function (r) {
      var list = items(r);
      var feeds = r.feeds || [];
      var cards = list.map(function (src) {
        var help = SOURCE_HELP[src.source];
        var ext = !!help;
        return h('section', { class: 'card', 'aria-label': src.label || src.source },
          h('div', { class: 'card-head' }, h('h2', null, src.label || O.SOURCE_LABELS[src.source] || src.source), sourceState(src.state)),
          kvGrid(present([
            ['Credentials', ext ? (src.configured ? pill('Configured', 'green') : pill('Not configured', 'gray')) : 'Built in'],
            ['Devices', nf(src.device_count)],
            ['Last successful sync', src.synced_at ? timeEl(src.synced_at, true) : 'Never'],
            ['Last attempt', src.attempted_at ? timeEl(src.attempted_at, true) : undefined],
            ['Progress', src.progress || undefined],
            ['Error', src.error || undefined, 'text-red']
          ]), 'kv-1'),
          ext && !src.configured ? h('p', { class: 'card-note', text: 'Set ' + help[1] + ' in the server configuration and restart. ' + help[2] + ' Credentials are never stored in the database or shown here.' }) : null,
          h('div', { class: 'actions' }, ext ? syncButtons(src, function () { setTimeout(function () { if (ctx.alive()) ctx.reload(); }, 1500); }) : null,
            h('a', { class: 'btn btn-small', href: '#/settings/sources/' + enc(src.source) }, 'Details')));
      });
      var feedRows = feeds.map(function (f) {
        return h('tr', null, h('td', null, h('b', { text: f.label || f.kind }), h('div', { class: 'cell-sub', text: f.kind === 'apple' ? 'SOFA macOS feed' : f.kind === 'microsoft' ? 'MSRC security updates' : f.kind === 'kev' ? 'CISA Known Exploited Vulnerabilities' : '' })),
          h('td', null, sourceState(f.state)), h('td', { text: nf(f.count) }), h('td', null, timeEl(f.synced_at, true)), h('td', { class: 'wrap-sm', text: f.error || f.sync_mode || '—' }));
      });
      var refresh = actionButton('Refresh feeds', 'btn-small', function () {
        return api('POST', '/feeds/refresh').then(function () { toast('Feed refresh started'); setTimeout(function () { if (ctx.alive()) ctx.reload(); }, 1500); });
      });
      var syncAll = actionButton('Sync all now', 'btn-primary', function () {
        return api('POST', '/sources/sync', { full: false }).then(function () { toast('Sync of every configured source started'); setTimeout(function () { if (ctx.alive()) ctx.reload(); }, 1500); });
      });
      ctx.mount(crumbs([['Settings'], ['Integrations & sources']]),
        pageHead('Integrations & sources', 'Read-only connections that add devices, apps and vulnerabilities to posture', [syncAll]),
        h('p', { class: 'card-note', text: 'Sources are matched by serial number, or by host name when a record has no serial number. An Ordinode Agent joins another source’s record only when its token matches by serial number, is bound to that computer, or an admin approves the link. Intune and CrowdStrike are only read; Jamf is only read unless update plans deploy apps through Jamf (MDM_JAMF_DEPLOY).' }),
        list.length ? h('div', { class: 'grid-2' }, cards) : h('section', { class: 'card' }, h('p', { class: 'muted', text: 'No sources are known to this server.' })),
        tableCard('Public vulnerability feeds', table('tbl-min-720', 'Public vulnerability feeds', ['Feed', 'State', 'Records', 'Updated', 'Notes'], feedRows, 'Feeds are turned off on this server (cve_feeds).'),
          h('div', { class: 'table-foot' }, h('span', { class: 'muted', text: 'Checked daily with conditional requests.' }), refresh)));
      if (list.some(function (x) { return x.state === 'syncing'; })) setTimeout(function () { if (ctx.alive()) ctx.reload(); }, 5000);
    });
  }

  function viewSource(ctx, source) {
    return get('/sources/' + enc(source)).then(function (src) {
      var caps = src.capabilities || [];
      var capCards = caps.map(function (c) {
        return h('section', { class: 'card', 'aria-label': c.label || c.name },
          h('div', { class: 'card-head' }, h('h2', null, c.label || c.name), sourceState(c.state)),
          kvGrid(present([
            ['Permission / scope', c.scope || undefined, 'mono'], ['Records', nf(c.count)], ['Synced', c.synced_at ? timeEl(c.synced_at, true) : 'Never'],
            ['Sync mode', c.sync_mode || undefined], ['Error', c.error || undefined, 'text-red']
          ]), 'kv-1'),
          (c.fields || []).length ? h('details', null, h('summary', { text: 'Field fill rates (' + c.fields.length + ')' }),
            h('div', { class: 'inner-table' }, table('', 'Fields', ['Field', 'Filled', 'Example'], c.fields.map(function (f) {
              return h('tr', null, h('td', { class: 'mono', text: f.field }), h('td', null, h('span', { class: 'bar bar-blue mini', 'aria-hidden': 'true' }, h('span', { class: w5(f.pct / 100) })), ' ' + Math.round(f.pct) + '%'),
                h('td', { class: 'wrap-sm mono', text: f.example || '' }));
            })))) : null,
          (c.samples || []).length ? h('details', null, h('summary', { text: 'Sample records (' + c.samples.length + ', secrets redacted)' }),
            c.samples.map(function (smp) { return h('pre', { class: 'code', text: JSON.stringify(smp, null, 2) }); })) : null);
      });
      var after = function () { setTimeout(function () { if (ctx.alive()) ctx.reload(); }, 1500); };
      ctx.mount(crumbs([['Settings'], ['Integrations & sources', '#/settings/sources'], [src.label || source]]),
        pageHead(src.label || source, plural(src.device_count || 0, 'device') + (src.synced_at ? ' · synced ' + fmtAgo(src.synced_at) : ''),
          SOURCE_HELP[source] ? syncButtons(src, after) : []),
        src.error ? h('p', { class: 'error-box', text: src.error }) : null,
        caps.length ? h('div', { class: 'grid-2' }, capCards) : h('section', { class: 'card' }, h('p', { class: 'muted', text: src.configured === false ? 'Not configured.' : 'No capability data yet. Run a sync.' })));
    });
  }

  // ---------------------------------------------------------------------
  // Routes

  // ---------------------------------------------------------------------
  // App inventory: every app on every computer, both platforms.

  function viewAppInventory(ctx) {
    var q = ctx.query;
    var filt = { names: q.getAll('name'), app: q.get('app') || '', version: q.get('version') || '', platform: q.get('platform') || '', sort: q.get('sort') || 'computer', show: q.get('show') === 'missing' ? 'missing' : '' };
    var pageSize = 50;
    var shown = pageSize;
    var appIn = h('input', { type: 'search', 'aria-label': 'Find applications', placeholder: 'Find apps to add, e.g. Okta Verify', value: filt.names.length ? '' : filt.app, name: 'app', autocomplete: 'off' });
    var verIn = h('input', { type: 'search', 'aria-label': 'Version', placeholder: 'Versions: 30.9, 30.8.136 or <30.9', value: filt.version, name: 'version', class: 'input-narrow' });
    var platSel = select([['', 'Windows and macOS'], ['windows', 'Windows'], ['macos', 'macOS']], filt.platform, { 'aria-label': 'Platform' });
    var sortSel = select([['computer', 'Sort by computer'], ['app', 'Sort by application'], ['version', 'Sort by version']], filt.sort, { 'aria-label': 'Sort' });
    var showSel = select([['', 'Computers with the app'], ['missing', 'Computers missing the app']], filt.show, { 'aria-label': 'Show' });
    var body = h('tbody');
    var countEl = h('span', { class: 'count', role: 'status' });
    var foot = h('div', { class: 'table-foot' });
    var stats = h('div', { class: 'stats' });
    var selectedSlot = h('div', { class: 'chip-list selected-apps', 'aria-label': 'Selected applications' });
    var pickSlot = h('div');
    var versionsSlot = h('div');
    var err = h('p', { class: 'form-error', role: 'alert' });
    var seq = 0, pickSeq = 0;

    function search(extra) {
      var sq = new URLSearchParams();
      if (filt.names.length) filt.names.forEach(function (n) { sq.append('name', n); });
      else if (filt.app) sq.set('app', filt.app);
      if (filt.version) sq.set('version', filt.version);
      if (filt.platform) sq.set('platform', filt.platform);
      if (filt.sort && filt.sort !== 'computer') sq.set('sort', filt.sort);
      if (filt.show) sq.set('show', filt.show);
      Object.keys(extra || {}).forEach(function (k) { if (extra[k] !== '' && extra[k] != null) sq.set(k, extra[k]); });
      return sq;
    }
    function syncURL() {
      O.setQuery(function (sq) {
        ['name', 'app', 'version', 'platform', 'sort', 'show'].forEach(function (k) { sq.delete(k); });
        search().forEach(function (v, k) { sq.append(k, v); });
      });
    }
    function ts(t) { return t ? timeEl(t, true) : dash(); }
    function stat(label, value, sub) {
      return h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-value', text: value }), sub ? h('div', { class: 'stat-sub', text: sub }) : null);
    }
    function refresh() { syncURL(); shown = pageSize; drawSelected(); load(); }
    function hasName(n) { return filt.names.some(function (x) { return x.toLowerCase() === n.toLowerCase(); }); }
    function addName(n) { if (!hasName(n)) { filt.names.push(n); filt.app = ''; refresh(); loadPicks(); } }
    function removeName(n) { filt.names = filt.names.filter(function (x) { return x.toLowerCase() !== n.toLowerCase(); }); refresh(); loadPicks(); }

    function drawSelected() {
      clear(selectedSlot);
      if (!filt.names.length) return;
      selectedSlot.append(h('span', { class: 'muted small', text: 'Showing ' + filt.names.length + (filt.names.length === 1 ? ' app:' : ' apps as one:') }));
      filt.names.forEach(function (n) {
        selectedSlot.append(button(n + ' ✕', function () { removeName(n); }, 'btn-small chip chip-on', { 'aria-label': 'Remove ' + n }));
      });
    }

    // Suggestions: apps whose name contains the typed text (every version, the chosen platform).
    function loadPicks() {
      var my = ++pickSeq;
      var text = appIn.value.trim();
      if (!text) { clear(pickSlot); return null; }
      var sq = new URLSearchParams({ app: text, limit: '1' });
      if (filt.platform) sq.set('platform', filt.platform);
      return get('/posture/apps?' + sq.toString()).then(function (r) {
        if (my !== pickSeq || !ctx.alive()) return;
        clear(pickSlot);
        var list = r.apps || [];
        pickSlot.append(h('section', { class: 'card', 'aria-labelledby': 'inv-pick' },
          h('div', { class: 'card-head' }, h('h2', { id: 'inv-pick', text: 'Applications matching “' + text + '”' }),
            list.length > 1 ? button('Add all ' + list.length, function () {
              list.forEach(function (a) { if (!hasName(a.value)) filt.names.push(a.value); });
              filt.app = ''; refresh(); loadPicks();
            }, 'btn-small') : null),
          list.length ? h('div', { class: 'chip-list' }, list.map(function (a) {
            var on = hasName(a.value);
            return button((on ? '✓ ' : '+ ') + a.value + ' · ' + platformLabel(a.platform) + ' · ' + nf(a.devices), function () { if (on) removeName(a.value); else addName(a.value); },
              'btn-small chip' + (on ? ' chip-on' : ''), { 'aria-pressed': on ? 'true' : 'false' });
          })) : h('p', { class: 'muted', text: 'No applications match.' }),
          h('p', { class: 'card-note', text: 'Pick every name the app uses (Windows and macOS often differ). The table treats them as one app.' })));
      }, function () {});
    }

    function load() {
      var my = ++seq;
      err.textContent = '';
      if (filt.show === 'missing' && !filt.names.length && !filt.app) {
        clear(body); clear(stats); clear(versionsSlot); clear(countEl); clear(foot);
        body.append(h('tr', null, h('td', { class: 'empty', colspan: 8, text: 'Find and pick the applications first; this view then lists the computers that have none of them.' })));
        return null;
      }
      return get('/posture/apps?' + search({ limit: shown }).toString()).then(function (r) {
        if (my !== seq || !ctx.alive()) return;
        var plat = r.by_platform || {};
        var without = r.without_apps || {};
        var filtered = filt.names.length || filt.app || filt.version;
        clear(stats);
        if (r.missing) {
          var mb = r.missing_by_platform || {};
          stats.append(
            stat('Computers missing the app', nf(r.total), nf(r.computers) + ' have it'),
            stat('Windows missing', nf(mb.windows || 0), nf(plat.windows || 0) + ' have it'),
            stat('macOS missing', nf(mb.macos || 0), nf(plat.macos || 0) + ' have it'));
        } else stats.append(
          stat(filtered ? 'Computers with a match' : 'Computers with apps', nf(r.computers), nf(r.total) + ' installs'),
          stat('Windows', nf(plat.windows || 0), without.windows ? nf(without.windows) + ' without app inventory' : 'All have app inventory'),
          stat('macOS', nf(plat.macos || 0), without.macos ? nf(without.macos) + ' without app inventory' : 'All have app inventory'));

        clear(versionsSlot);
        if ((r.versions || []).length) {
          var vmax = Math.max.apply(null, r.versions.map(function (v) { return v.devices; }).concat([1]));
          var picked = {};
          String(filt.version || '').split(',').forEach(function (p) { p = p.trim(); if (p.charAt(0) === '=') picked[p.slice(1)] = true; });
          var typed = filt.version && !Object.keys(picked).length;
          function applyPicked() {
            var list = Object.keys(picked).filter(function (k) { return picked[k]; });
            filt.version = list.map(function (v) { return '=' + v; }).join(',');
            verIn.value = filt.version;
            refresh();
          }
          var allVals = r.versions.filter(function (v) { return v.value !== '(no version)'; }).map(function (v) { return v.value; });
          versionsSlot.append(h('section', { class: 'card', 'aria-labelledby': 'inv-ver' },
            h('div', { class: 'card-head' }, h('h2', { id: 'inv-ver', text: 'Versions' }),
              h('span', { class: 'ver-actions' },
                h('span', { class: 'muted small', text: Object.keys(picked).length ? Object.keys(picked).length + ' selected' : (typed ? 'Filtered by ' + filt.version : 'Tick the versions to show') }),
                button('Select all', function () { allVals.forEach(function (v) { picked[v] = true; }); applyPicked(); }, 'btn-small'),
                button('Clear', function () { picked = {}; applyPicked(); }, 'btn-small'))),
            h('ul', { class: 'ver-list' }, r.versions.map(function (v, idx) {
              var val = v.value === '(no version)' ? '' : v.value;
              var id = 'ver-' + idx;
              var cb = h('input', { type: 'checkbox', id: id, disabled: !val });
              cb.checked = !!picked[val];
              cb.addEventListener('change', function () { picked[val] = cb.checked; if (!cb.checked) delete picked[val]; applyPicked(); });
              return h('li', null, h('label', { class: 'ver-row ver-check' + (cb.checked ? ' is-on' : ''), for: id }, cb,
                h('span', { class: 'ver-name' }, h('span', { class: 'mono', text: v.value }), ' ', h('span', { class: 'muted small', text: platformLabel(v.platform) })),
                h('span', { class: 'ver-bar' }, h('span', { class: w5(v.devices / vmax) })),
                h('span', { class: 'ver-count', text: nf(v.devices) })));
            }))));
        } else if (!filt.names.length && !filt.app && (r.apps || []).length) {
          versionsSlot.append(h('section', { class: 'card', 'aria-labelledby': 'inv-top' },
            h('div', { class: 'card-head' }, h('h2', { id: 'inv-top', text: filt.version ? 'Applications at this version' : 'Most installed' }), h('span', { class: 'muted small', text: 'Select to add' })),
            h('div', { class: 'chip-list' }, r.apps.slice(0, 30).map(function (a) {
              return button('+ ' + a.value + ' · ' + platformLabel(a.platform) + ' · ' + nf(a.devices), function () { addName(a.value); }, 'btn-small chip');
            }))));
        }

        clear(body);
        (r.rows || []).forEach(function (x) {
          body.append(h('tr', null,
            h('td', { class: 'cell-trunc' }, h('a', { class: 'name', href: '#/posture/devices/' + enc(x.device_id), text: x.computer || x.serial || x.device_id }),
              O.trunc([x.user, x.serial].filter(Boolean).join(' · '))),
            h('td', { text: platformLabel(x.platform) }),
            h('td', { class: 'wrap-sm' },
              x.status === 'missing' ? h('span', { class: 'text-red', text: 'Not installed' })
                : x.status === 'no_inventory' ? h('span', { class: 'muted', text: 'No app inventory' })
                : [h('b', { text: x.app }), x.status === 'other_version' ? h('div', { class: 'cell-sub text-orange', text: 'Other version installed' }) : (x.publisher ? h('div', { class: 'cell-sub', text: x.publisher }) : null)]),
            h('td', { class: 'mono', text: x.version || '—' }),
            h('td', { class: 'mono small' }, x.path ? O.trunc(x.path, 'trunc-path') : '—'),
            h('td', null, ts(x.jamf_last_check_in)),
            h('td', null, ts(x.intune_last_check_in)),
            h('td', null, ts(x.crowdstrike_last_seen))));
        });
        if (!(r.rows || []).length) {
          body.append(h('tr', null, h('td', { class: 'empty', colspan: 8, text: r.missing ? 'Every computer has one of these apps.' : filtered || filt.platform ? 'No apps match these filters.' : 'No app inventory yet. Connect CrowdStrike, Jamf or Intune under Settings › Integrations & sources.' })));
        }
        clear(countEl);
        if (r.missing) countEl.append(h('b', { text: nf(r.total) }), ' computers missing');
        else countEl.append(h('b', { text: nf(r.total) }), ' installs on ', h('b', { text: nf(r.computers) }), ' computers');
        clear(foot);
        foot.append(h('span', { class: 'muted', text: 'Showing ' + nf(Math.min(r.rows.length, r.total)) + ' of ' + nf(r.total) }));
        if (r.total > r.rows.length) foot.append(button('Show more', function () { shown += pageSize; load(); }, 'btn-small'));
      }, function (e) { if (my === seq) err.textContent = errMsg(e); });
    }

    var timer = null;
    appIn.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(function () {
        // With apps picked, the box only finds more apps; without, it also filters the table.
        if (!filt.names.length) { filt.app = appIn.value.trim(); refresh(); }
        loadPicks();
      }, 300);
    });
    appIn.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { appIn.value = ''; clear(pickSlot); } });
    verIn.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { filt.version = verIn.value.trim(); refresh(); }, 300); });
    platSel.addEventListener('change', function () { filt.platform = platSel.value; refresh(); loadPicks(); });
    sortSel.addEventListener('change', function () { filt.sort = sortSel.value; refresh(); });
    showSel.addEventListener('change', function () { filt.show = showSel.value; refresh(); });

    var csvBtn = button('Download CSV', null);
    csvBtn.addEventListener('click', O.busy(csvBtn, function () {
      var tz = '';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { tz = ''; }
      return O.download('/posture/apps.csv?' + search({ tz: tz }).toString(), 'app-inventory.csv').catch(function (e) { toast(errMsg(e)); });
    }));
    var biSlot = h('div');
    var biBtn = button('Power BI', function () {
      clear(biSlot);
      var params = {};
      search({ tz: (function () { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { return ''; } })() }).forEach(function (v, k) {
        if (params[k] === undefined) params[k] = v; else params[k] = [].concat(params[k], v);
      });
      var PBI = window.OrdinodePowerBI;
      if (PBI) biSlot.append(PBI.panel(PBI.m('api/v1/posture/apps.csv', params, 'Ordinode app inventory' + (filt.names.length ? ': ' + filt.names.slice(0, 3).join(', ') + (filt.names.length > 3 ? '…' : '') : ''))));
      biSlot.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    var clearBtn = button('Clear filters', function () {
      filt.names = []; filt.app = ''; filt.version = ''; filt.platform = '';
      appIn.value = ''; verIn.value = ''; platSel.value = '';
      clear(pickSlot); refresh();
    }, 'btn-small');

    var listCard = h('section', { class: 'table-card', 'aria-label': 'App inventory' },
      h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, O.svg([['circle', { cx: '11', cy: '11', r: '7' }], ['path', { d: 'm20 20-3.5-3.5' }]], 14), appIn), verIn, showSel, platSel, sortSel, clearBtn, countEl),
      selectedSlot,
      err,
      h('div', { class: 'scroll-x' }, h('table', { class: 'tbl tbl-min-960' }, h('caption', { class: 'sr-only', text: 'App inventory' }),
        h('thead', null, h('tr', null, ['Computer', 'Platform', 'Application', 'Version', 'Path', 'Jamf check-in', 'Intune check-in', 'CrowdStrike seen'].map(function (t) { return h('th', { scope: 'col', text: t }); }))), body)),
      foot);

    ctx.mount(crumbs([['Computers'], ['App inventory']]),
      pageHead('App inventory', 'Find an app, pick every name it uses on Windows and macOS, then tick the versions to show (or type them: 30.9 starts with, =30.9.208 exact, <30.9, >=30.9; separate several with commas).', [biBtn, csvBtn]),
      stats,
      pickSlot,
      versionsSlot,
      listCard,
      biSlot);
    drawSelected();
    if (appIn.value) loadPicks();
    return load();
  }

  // ---------------------------------------------------------------------
  // Encryption: FileVault (Jamf, Intune) and BitLocker (Intune) status.

  var ENC_LABEL = { encrypted: 'Encrypted', not_encrypted: 'Not encrypted', in_progress: 'In progress', unknown: 'Unknown', encrypting: 'Encrypting', decrypting: 'Decrypting' };
  var ENC_TONE = { encrypted: 'green', not_encrypted: 'red', in_progress: 'orange', encrypting: 'orange', decrypting: 'orange', unknown: 'gray' };

  function viewEncryption(ctx) {
    var q = ctx.query;
    // The table opens on the computers that need action (Not encrypted);
    // status=all in the URL shows every computer.
    var defaulted = !q.get('status');
    var filt = { status: q.get('status') || 'not_encrypted', platform: q.get('platform') || '', source: q.get('source') || '', q: q.get('q') || '' };
    var PAGE = 50, shown = PAGE;
    var statusSel = select([['all', 'All statuses'], ['not_encrypted', 'Not encrypted'], ['in_progress', 'In progress'], ['unknown', 'Unknown'], ['encrypted', 'Encrypted'], ['disagree', 'Sources disagree']], filt.status, { 'aria-label': 'Status' });
    var platSel = select([['', 'Windows and macOS'], ['macos', 'macOS (FileVault)'], ['windows', 'Windows (BitLocker)']], filt.platform, { 'aria-label': 'Platform' });
    var srcSel = select([['', 'Any source'], ['jamf', 'Reported by Jamf'], ['intune', 'Reported by Intune']], filt.source, { 'aria-label': 'Source' });
    var searchIn = h('input', { type: 'search', placeholder: 'Computer, user or serial', 'aria-label': 'Search', value: filt.q });
    var refreshed = h('p', { class: 'refreshed', 'aria-live': 'polite' }), srcTimes = null;
    function fmtStamp(t) {
      if (!t) return 'not yet';
      var d = new Date(t);
      return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' }) + ' at ' + d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    }
    get('/sources').then(function (list) {
      var parts = items(list).filter(function (x) { return (x.source === 'jamf' || x.source === 'intune') && x.configured; }).map(function (x) {
        return (x.source === 'jamf' ? 'Jamf ' : 'Intune ') + (x.synced_at ? fmtStamp(x.synced_at) : 'not synced');
      });
      if (parts.length) { srcTimes = h('span', { class: 'muted', text: ' · ' + parts.join(' · ') }); if (refreshed.childNodes.length) refreshed.append(srcTimes); }
    }, function () {});
    var top = h('div'), body = h('tbody'), foot = h('div', { class: 'table-foot' }), countEl = h('span', { class: 'count', role: 'status' });
    var err = h('p', { class: 'form-error', role: 'alert' });
    var seq = 0;

    function params(extra) {
      var p = {};
      Object.keys(filt).forEach(function (k) { if (filt[k] && !(k === 'status' && filt[k] === 'all')) p[k] = filt[k]; });
      Object.keys(extra || {}).forEach(function (k) { p[k] = extra[k]; });
      return p;
    }
    function setFilter(ch) {
      defaulted = false;
      Object.keys(ch).forEach(function (k) { filt[k] = ch[k]; });
      statusSel.value = filt.status; platSel.value = filt.platform; srcSel.value = filt.source;
      O.setQuery(function (sq) { ['status', 'platform', 'source', 'q'].forEach(function (k) { if (filt[k] && !(k === 'status' && filt[k] === 'not_encrypted')) sq.set(k, filt[k]); else sq.delete(k); }); });
      shown = PAGE; load();
    }
    function pct(c) { return c && c.pct != null ? c.pct.toFixed(c.pct % 1 ? 1 : 0) + '%' : '—'; }
    var ENC_ICON = { Encrypted: ['lock', 'green'], 'Not encrypted': ['shield', 'red'], 'In progress': ['clock', 'amber'], Unknown: ['unknown', 'gray'] };
    function stat(label, value, sub, onClick, tone) {
      var ic = ENC_ICON[label];
      var el = h(onClick ? 'button' : 'div', { type: onClick ? 'button' : null, class: 'stat' + (ic ? ' has-icon' : '') + (onClick ? ' stat-link' : '') + (tone ? ' stat-' + tone : ''), onClick: onClick || null },
        ic ? O.tileIcon(ic[0], label === 'Not encrypted' && tone !== 'bad' ? 'gray' : ic[1]) : null,
        h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-value', text: value }), sub ? h('div', { class: 'stat-sub', text: sub }) : null);
      return el;
    }
    function encSeries(c) {
      c = c || { encrypted: 0, not_encrypted: 0, in_progress: 0, unknown: 0 };
      return [{ key: 'encrypted', label: 'Encrypted', count: c.encrypted, tone: 'good' }, { key: 'not_encrypted', label: 'Not encrypted', count: c.not_encrypted, tone: 'bad' },
        { key: 'in_progress', label: 'In progress', count: c.in_progress, tone: 'warn' }, { key: 'unknown', label: 'Unknown', count: c.unknown, tone: 'unknown' }].filter(function (x) { return x.count || x.key !== 'in_progress'; });
    }
    function encRing(c) {
      if (!c || c.pct == null) return {};
      var word = c.pct >= 95 ? ['Secure', 'good'] : c.pct >= 80 ? ['Watch', 'warn'] : ['At risk', 'bad'];
      return { center: pct(c), word: word[0], wordTone: word[1] };
    }
    function pieCard(title, c, plat) {
      var ser = encSeries(c);
      return h('section', { class: 'card', 'aria-label': title },
        h('div', { class: 'card-head' }, h('h2', { text: title }), h('span', { class: 'enc-pct', text: pct(c) + ' encrypted' })),
        h('div', { class: 'chart-row' }, donut(ser, title, encRing(c)), legend(ser, function (x) {
          var sq = new URLSearchParams({ status: x.key }); if (plat) sq.set('platform', plat);
          return '#/encryption?' + sq.toString();
        })));
    }
    function sourceCard(r) {
      var bs = r.by_source || {};
      var names = { jamf: 'Jamf (FileVault)', intune: 'Intune', agent: 'Ordinode Agent', mdm: 'Ordinode MDM' };
      var rows = Object.keys(bs).sort().map(function (k) {
        var c = bs[k];
        return h('tr', null, h('td', null, h('button', { type: 'button', class: 'btn-link', onClick: function () { setFilter({ source: k }); }, text: names[k] || k })),
          h('td', { class: 'right', text: nf(c.encrypted) }), h('td', { class: 'right', text: nf(c.not_encrypted) }), h('td', { class: 'right', text: nf(c.in_progress) }), h('td', { class: 'right', text: pct(c) }));
      });
      var det = h('details', { class: 'card enc-sources' },
        h('summary', null, 'Sources', h('span', { class: 'muted small', text: ' · What each source says · ' + (r.all.disagree ? plural(r.all.disagree, 'computer') + ' where they disagree' : 'sources agree') })),
        r.all.disagree ? h('p', { class: 'small' }, button('Show the ' + plural(r.all.disagree, 'computer') + ' where sources disagree', function () { setFilter({ status: 'disagree' }); }, 'btn-small')) : null,
        h('table', { class: 'tbl' }, h('caption', { class: 'sr-only', text: 'What each source says' }), h('thead', null, h('tr', null, ['Source', 'Encrypted', 'Not encrypted', 'In progress', '%'].map(function (t, i) { return h('th', { scope: 'col', class: i ? 'right' : null, text: t }); }))),
          h('tbody', null, rows.length ? rows : [h('tr', null, h('td', { colspan: 5, class: 'empty', text: 'No source reports encryption yet.' }))])));
      det.open = srcOpen;
      det.addEventListener('toggle', function () { srcOpen = det.open; });
      return det;
    }
    var srcOpen = false;
    // encStatus: red / orange only when action is needed; encrypted and
    // unknown are plain text.
    function encStatus(st) {
      var label = ENC_LABEL[st] || st || 'Unknown';
      var tone = ENC_TONE[st];
      // Filtered to one status: every row says the same, so no colour.
      var single = ENC_LABEL[filt.status] && filt.status !== 'all';
      if (!single && (tone === 'red' || tone === 'orange')) return pill(label, tone);
      return h('span', { class: tone === 'gray' ? 'muted' : null, text: label });
    }
    function disagreeNote(src) {
      var names = { jamf: 'Jamf', intune: 'Intune', agent: 'Agent', mdm: 'MDM' };
      var parts = Object.keys(src).filter(function (k) { return src[k] && src[k].state; }).map(function (k) { return (names[k] || k) + ': ' + (ENC_LABEL[src[k].state] || src[k].state).toLowerCase(); });
      return h('div', { class: 'cell-sub', title: 'The sources report different states' }, 'Sources disagree (' + parts.join(', ') + ')');
    }

    function load() {
      var my = ++seq;
      err.textContent = '';
      return get('/posture/encryption', params({ limit: shown })).then(function (r) {
        if (my !== seq || !ctx.alive()) return;
        var a = r.all, bp = r.by_platform || {};
        // Nothing to fix: open on every computer instead of an empty table.
        if (defaulted && filt.status === 'not_encrypted' && !a.not_encrypted) {
          defaulted = false; filt.status = 'all'; statusSel.value = 'all'; load(); return;
        }
        clear(top);
        top.append(
          h('div', { class: 'stats' },
            stat('Encrypted', pct(a), nf(a.encrypted) + ' of ' + nf(a.total - a.unknown) + ' with a known status', function () { setFilter({ status: 'encrypted' }); }, 'good'),
            stat('Not encrypted', nf(a.not_encrypted), 'Need FileVault or BitLocker', function () { setFilter({ status: 'not_encrypted' }); }, a.not_encrypted ? 'bad' : null),
            stat('In progress', nf(a.in_progress), 'FileVault encrypting or decrypting', function () { setFilter({ status: 'in_progress' }); }),
            stat('Unknown', nf(a.unknown), 'No source reports encryption', function () { setFilter({ status: 'unknown' }); })),
          h('div', { class: 'dash-grid enc-grid' }, pieCard('All computers', a, ''), pieCard('macOS · FileVault', bp.macos, 'macos'), pieCard('Windows · BitLocker', bp.windows, 'windows')),
          sourceCard(r));
        clear(refreshed);
        refreshed.append(O.svg([['circle', { cx: '12', cy: '12', r: '9' }], ['path', { d: 'M12 7v5l3 2' }]], 14), ' Data refreshed ',
          h('b', { text: fmtStamp(r.generated_at) }), r.generated_at ? h('span', { class: 'muted', text: ' (' + fmtAgo(r.generated_at) + ')' }) : null);
        if (srcTimes) refreshed.append(srcTimes);
        clear(body);
        (r.rows || []).forEach(function (x) {
          var src = x.sources || {};
          body.append(h('tr', null,
            h('td', { class: 'cell-trunc' }, h('a', { class: 'name', href: '#/posture/devices/' + enc(x.device_id), text: x.computer || x.serial || x.device_id }),
              O.trunc([x.user, x.serial].filter(Boolean).join(' · '))),
            h('td', null, platformLabel(x.platform), h('div', { class: 'cell-sub', text: x.method })),
            h('td', null, encStatus(x.status), x.disagree ? disagreeNote(src) : null),
            h('td', null, x.last_seen ? timeEl(x.last_seen, true) : dash())));
        });
        if (!(r.rows || []).length) body.append(h('tr', null, h('td', { class: 'empty', colspan: 4, text: 'No computers match.' })));
        clear(countEl); countEl.append(h('b', { text: nf(r.total) }), ' computers');
        clear(foot);
        foot.append(h('span', { class: 'muted', text: 'Showing ' + nf(Math.min(r.rows.length, r.total)) + ' of ' + nf(r.total) }));
        if (r.total > r.rows.length) foot.append(button('Show more', function () { shown += PAGE; load(); }, 'btn-small'));
      }, function (e) { if (my === seq) err.textContent = errMsg(e); });
    }

    statusSel.addEventListener('change', function () { setFilter({ status: statusSel.value }); });
    platSel.addEventListener('change', function () { setFilter({ platform: platSel.value }); });
    srcSel.addEventListener('change', function () { setFilter({ source: srcSel.value }); });
    var t = null;
    searchIn.addEventListener('input', function () { clearTimeout(t); t = setTimeout(function () { setFilter({ q: searchIn.value.trim() }); }, 300); });
    var csvBtn = button('Download CSV', null);
    csvBtn.addEventListener('click', O.busy(csvBtn, function () {
      var p = params(); try { p.tz = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { /* no tz */ }
      return O.download('/posture/encryption.csv?' + new URLSearchParams(p).toString(), 'encryption.csv').catch(function (e) { toast(errMsg(e), true); });
    }));
    var clearBtn = button('Clear filters', function () { searchIn.value = ''; setFilter({ status: 'all', platform: '', source: '', q: '' }); }, 'btn-small');

    ctx.mount(crumbs([['Security posture'], ['Encryption']]),
      pageHead('Encryption', 'FileVault on Macs and BitLocker on Windows, from Jamf and Intune. Click any number to see the computers.', [csvBtn]),
      refreshed,
      top,
      h('section', { class: 'table-card', 'aria-label': 'Computers' },
        h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, O.svg([['circle', { cx: '11', cy: '11', r: '7' }], ['path', { d: 'm20 20-3.5-3.5' }]], 14), searchIn), statusSel, platSel, srcSel, clearBtn, countEl),
        err,
        h('div', { class: 'scroll-x' }, h('table', { class: 'tbl tbl-min-720' }, h('caption', { class: 'sr-only', text: 'Encryption by computer' }),
          h('thead', null, h('tr', null, ['Computer', 'Platform', 'Status', 'Last seen'].map(function (x) { return h('th', { scope: 'col', text: x }); }))), body)),
        foot));
    return load();
  }

  // ---------------------------------------------------------------------
  // macOS updates (issue #27): which macOS release fixes each Mac, the OS
  // CVEs it closes, Apple support and hardware. Read-only: there is no
  // button that installs anything (issue #27, Phase 0).

  var MAC_UPDATE = {
    up_to_date: ['Up to date', 'gray'], security_update: ['Security update', 'orange'], major_upgrade: ['Major upgrade', 'red'],
    unsupported: ['Hardware unsupported', 'red'], unknown: ['Unknown', 'gray']
  };
  var MAC_SOURCES = [['', 'Managed by: any'], ['mdm', 'Ordinode MDM'], ['agent', 'Ordinode Agent'], ['jamf', 'Jamf'], ['intune', 'Intune'], ['crowdstrike', 'CrowdStrike']];

  function macUpdateStatus(st) {
    var v = MAC_UPDATE[st] || MAC_UPDATE.unknown;
    return v[1] === 'gray' ? h('span', { class: st === 'unknown' ? 'muted' : null, text: v[0] }) : pill(v[0], v[1]);
  }
  function macVersionText(v) { return v ? 'macOS ' + v : '—'; }

  function viewMacUpdates(ctx) {
    var q = ctx.query;
    var filt = { status: q.get('status') || '', source: q.get('source') || '', exploited: q.get('exploited') === 'true' ? 'true' : '',
      min_cves: q.get('min_cves') || '', major: q.get('major') || '', q: q.get('q') || '' };
    var PAGE = 50, loaded = 0, seq = 0;
    var statusSel = select([['', 'All Macs'], ['needs_update', 'Need an update'], ['security_update', 'Need a security update'], ['major_upgrade', 'Need a major upgrade'],
      ['unsupported', 'Hardware unsupported'], ['up_to_date', 'Up to date'], ['unknown', 'Unknown']], filt.status, { 'aria-label': 'Status' });
    var srcSel = select(MAC_SOURCES, filt.source, { 'aria-label': 'Managed by' });
    var cvesSel = select([['', 'Any number of CVEs'], ['1', 'Closes 1 or more CVEs'], ['5', 'Closes 5 or more'], ['10', 'Closes 10 or more'], ['25', 'Closes 25 or more']], filt.min_cves, { 'aria-label': 'CVEs closed' });
    var majorSel = select([['', 'Any macOS release']].concat(filt.major ? [[filt.major, 'macOS ' + filt.major]] : []), filt.major, { 'aria-label': 'macOS release' });
    var explBox = h('input', { type: 'checkbox', id: 'mu-exploited', checked: filt.exploited === 'true' });
    var searchIn = h('input', { type: 'search', placeholder: 'Computer, user or serial', 'aria-label': 'Search', value: filt.q });
    var top = h('div'), jamfSlot = h('div'), body = h('tbody'), foot = h('div', { class: 'table-foot' }), countEl = h('span', { class: 'count', role: 'status' });
    var err = h('p', { class: 'form-error', role: 'alert' });
    var refreshed = h('p', { class: 'refreshed', 'aria-live': 'polite' });

    function params(extra) {
      var p = { platform: 'macos' };
      Object.keys(filt).forEach(function (k) { if (filt[k]) p[k] = filt[k]; });
      Object.keys(extra || {}).forEach(function (k) { p[k] = extra[k]; });
      return p;
    }
    function setFilter(ch) {
      Object.keys(ch).forEach(function (k) { filt[k] = ch[k]; });
      statusSel.value = filt.status; srcSel.value = filt.source; cvesSel.value = filt.min_cves; majorSel.value = filt.major; explBox.checked = filt.exploited === 'true';
      if (ch.q !== undefined && searchIn.value.trim() !== filt.q) searchIn.value = filt.q;
      O.setQuery(function (sq) { Object.keys(filt).forEach(function (k) { if (filt[k]) sq.set(k, filt[k]); else sq.delete(k); }); });
      load();
    }
    function stat(label, value, sub, onClick, tone, pressed) {
      return h('button', { type: 'button', class: 'stat stat-link' + (tone ? ' stat-' + tone : ''), 'aria-pressed': pressed ? 'true' : 'false', onClick: onClick },
        h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-value', text: value }), sub ? h('div', { class: 'stat-sub', text: sub }) : null);
    }
    function toggleStatus(st) { return function () { setFilter({ status: filt.status === st ? '' : st }); }; }

    // targetCell: "current → target", then the status and one short reason.
    function targetCell(x) {
      var from = x.current_source ? 'Reported by ' + (O.SOURCE_LABELS[x.current_source] || x.current_source) : null;
      var kids = [h('span', { class: 'mono', title: from, text: x.current || '—' })];
      if (x.target) kids.push(h('span', { 'aria-hidden': 'true', text: ' → ' }), srOnly(' should move to '), h('b', { class: 'mono', text: x.target }));
      var why = '';
      if (x.status === 'unsupported') why = 'runs macOS ' + x.hardware_max_major + ' at most: replace it';
      else if (x.status === 'major_upgrade' && x.check_hardware) {
        // Model unknown: the target stays on its own macOS; a newer one may not install.
        why = 'macOS ' + x.major + ' no longer gets security fixes · check the hardware' +
          (x.major_target ? ': macOS ' + String(x.major_target).split('.')[0] + ' only if this model supports it' : '');
      } else if (x.status === 'major_upgrade') why = 'macOS ' + x.major + ' no longer gets security fixes' + (x.hardware === 'unknown' ? ' · hardware support unknown' : '');
      else if (x.status === 'up_to_date' && x.major_target) why = 'macOS ' + String(x.major_target).split('.')[0] + ' available';
      return h('td', null, h('div', null, kids), h('div', { class: 'cell-sub' }, macUpdateStatus(x.status), why ? (x.status === 'up_to_date' ? ' · ' : ' ') + why : null));
    }
    function linkCell(x) {
      if (x.jamf_url) {
        return h('td', null, h('a', { class: 'btn btn-small', href: x.jamf_url, target: '_blank', rel: 'noopener noreferrer' }, 'Open in Jamf', srOnly(' for ' + (x.computer || x.serial) + ' (opens in a new tab)')));
      }
      return h('td', null, h('a', { class: 'btn btn-small', href: '#/posture/devices/' + enc(x.device_id) }, 'Details', srOnly(' for ' + (x.computer || x.serial))));
    }

    function jamfCard(r) {
      var c = (r.by_source || {}).jamf;
      clear(jamfSlot);
      if (!c || !c.total) return;
      var need = c.security_update + c.major_upgrade + c.unsupported;
      var dl = button('Download serials (CSV)', null, 'btn-small');
      dl.addEventListener('click', O.busy(dl, function () {
        var p = params({ format: 'jamf_serials' });
        if (!p.status) p.status = 'needs_update';
        delete p.platform;
        return O.download('/posture/os-updates.csv?' + new URLSearchParams(p).toString(), 'jamf-serials.csv').catch(function (e) { toast(errMsg(e), true); });
      }));
      jamfSlot.append(h('section', { class: 'card', 'aria-labelledby': 'mu-jamf-h' },
        h('div', { class: 'card-head' }, h('h2', { id: 'mu-jamf-h', text: 'Macs managed by Jamf' }),
          h('span', { class: 'muted small', text: plural(need, 'Mac') + ' of ' + nf(c.total) + ' need an update' })),
        h('p', { class: 'small', text: 'Ordinode does not change anything in Jamf. To update these Macs with Jamf Pro’s own managed software updates, download their serial numbers, ' +
          'import them into a static computer group in Jamf Pro, and send the update to that group.' }),
        h('p', { class: 'small muted', text: 'The download follows the filters above (all Macs that need an update when no status is chosen) and keeps only Macs that Jamf reports.' +
          (r.jamf_links ? ' Each Jamf Mac in the table has an Open in Jamf link.' : '') }),
        h('div', { class: 'form-actions' }, dl)));
    }

    // load(true) appends the next page ("Show more"); the server returns at
    // most 1,000 rows per call, so pages are fetched by offset.
    function load(more) {
      var my = ++seq;
      err.textContent = '';
      return get('/posture/os-updates', params({ offset: more ? loaded : 0, limit: PAGE })).then(function (r) {
        if (my !== seq || !ctx.alive()) return;
        var a = r.all || {};
        // macOS releases the targets come from (newest first).
        var majors = Object.keys(r.latest || {}).map(Number).filter(function (m) { return m > 0; }).sort(function (x, y) { return y - x; });
        if (filt.major && majors.indexOf(Number(filt.major)) < 0) majors.push(Number(filt.major));
        clear(majorSel);
        [['', 'Any macOS release']].concat(majors.map(function (m) { return [String(m), 'macOS ' + m]; })).forEach(function (o) { majorSel.append(h('option', { value: o[0], text: o[1] })); });
        majorSel.value = filt.major;
        clear(top);
        var latest = r.latest_major ? 'Newest: macOS ' + (r.latest || {})[String(r.latest_major)] : '';
        add(top, [
          r.from === 'fleet' && a.total ? h('p', { class: 'notice', role: 'status', text: 'Apple’s release data (SOFA feed) is not loaded, so targets are the newest macOS versions seen on your own Macs and CVE counts may be missing. Check Settings › Integrations & sources › Public vulnerability feeds.' }) : null,
          h('div', { class: 'stats' },
            stat('Up to date', nf(a.up_to_date), 'on the latest security release', toggleStatus('up_to_date'), null, filt.status === 'up_to_date'),
            stat('Need a security update', nf(a.security_update), 'same major, newer release', toggleStatus('security_update'), a.security_update ? 'warn' : null, filt.status === 'security_update'),
            stat('Need a major upgrade', nf(a.major_upgrade), 'major no longer gets security fixes', toggleStatus('major_upgrade'), a.major_upgrade ? 'bad' : null, filt.status === 'major_upgrade'),
            stat('Unsupported', nf(a.unsupported), 'hardware cannot run a supported macOS', toggleStatus('unsupported'), a.unsupported ? 'bad' : null, filt.status === 'unsupported')),
          h('p', { class: 'small' },
            h('b', { text: nf(a.cves_closed) }), ' OS vulnerability findings close when these Macs update; ',
            a.exploited ? h('button', { type: 'button', class: 'btn-link', onClick: function () { setFilter({ exploited: 'true' }); }, text: plural(a.exploited, 'Mac') + ' carry actively exploited CVEs' }) : 'no Mac carries an actively exploited OS CVE',
            '. ', latest ? latest + '. ' : '',
            a.unknown ? plural(a.unknown, 'Mac') + ' without a known macOS version. ' : '',
            a.hardware_unknown && r.model_data ? plural(a.hardware_unknown, 'Mac') + ' with a model Apple’s list does not name (hardware support unknown).' : '',
            !r.model_data && a.total ? 'Hardware support is unknown until Apple’s model list (SOFA) is loaded.' : '')]);
        jamfCard(r);
        clear(refreshed);
        refreshed.append(O.svg([['circle', { cx: '12', cy: '12', r: '9' }], ['path', { d: 'M12 7v5l3 2' }]], 14), ' Data refreshed ',
          r.generated_at ? h('b', { text: fmtAgo(r.generated_at) }) : h('b', { text: 'not yet' }));
        if (!more) { clear(body); loaded = 0; }
        loaded += (r.rows || []).length;
        (r.rows || []).forEach(function (x) {
          body.append(h('tr', null,
            h('td', { class: 'cell-trunc' }, h('a', { class: 'name', href: '#/posture/devices/' + enc(x.device_id), text: x.computer || x.serial || x.device_id }),
              O.trunc([x.model, x.serial].filter(Boolean).join(' · '))),
            h('td', null, O.trunc(x.user || '—', 'trunc-cell')),
            targetCell(x),
            h('td', { class: 'right' }, x.status === 'unknown' && !x.cves_closed ? dash() : x.cves_closed ? nf(x.cves_closed) : h('span', { class: 'muted', text: '0' })),
            h('td', { class: 'right' }, x.exploited_closed ? pill(nf(x.exploited_closed), 'red') : h('span', { class: 'muted', text: '0' })),
            h('td', null, (x.managed_by || []).map(function (k) { return O.SOURCE_SHORT[k] || k; }).join(', ') || '—'),
            linkCell(x)));
        });
        if (!loaded) body.append(h('tr', null, h('td', { class: 'empty', colspan: 7, text: a.total ? 'No Macs match these filters.' : 'No Macs yet. Macs appear here from Ordinode MDM, the Ordinode Agent, Jamf, Intune or CrowdStrike.' })));
        clear(countEl); countEl.append(h('b', { text: nf(r.total) }), ' Macs');
        clear(foot);
        foot.append(h('span', { class: 'muted', text: 'Showing ' + nf(Math.min(loaded, r.total)) + ' of ' + nf(r.total) }));
        if (r.total > loaded && (r.rows || []).length) foot.append(button('Show more', function () { load(true); }, 'btn-small'));
      }, function (e) { if (my === seq) err.textContent = errMsg(e); });
    }

    statusSel.addEventListener('change', function () { setFilter({ status: statusSel.value }); });
    srcSel.addEventListener('change', function () { setFilter({ source: srcSel.value }); });
    cvesSel.addEventListener('change', function () { setFilter({ min_cves: cvesSel.value }); });
    majorSel.addEventListener('change', function () { setFilter({ major: majorSel.value }); });
    explBox.addEventListener('change', function () { setFilter({ exploited: explBox.checked ? 'true' : '' }); });
    var t = null;
    searchIn.addEventListener('input', function () { clearTimeout(t); t = setTimeout(function () { setFilter({ q: searchIn.value.trim() }); }, 300); });
    var csvBtn = button('Download CSV', null);
    csvBtn.addEventListener('click', O.busy(csvBtn, function () {
      var p = params(); delete p.platform;
      try { p.tz = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { /* no tz */ }
      return O.download('/posture/os-updates.csv?' + new URLSearchParams(p).toString(), 'macos-updates.csv').catch(function (e) { toast(errMsg(e), true); });
    }));
    var clearBtn = button('Clear filters', function () { searchIn.value = ''; setFilter({ status: '', source: '', exploited: '', min_cves: '', major: '', q: '' }); }, 'btn-small');

    ctx.mount(crumbs([['Security posture'], ['Vulnerabilities', '#/posture/vulnerabilities'], ['macOS updates']]),
      pageHead('macOS updates', 'Which macOS release fixes each Mac and how many vulnerabilities that closes, whoever manages the Mac. Read-only: Ordinode installs nothing.', [csvBtn]),
      refreshed,
      top,
      h('section', { class: 'table-card', 'aria-label': 'Macs' },
        h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, O.svg([['circle', { cx: '11', cy: '11', r: '7' }], ['path', { d: 'm20 20-3.5-3.5' }]], 14), searchIn),
          statusSel, majorSel, srcSel, cvesSel, h('label', { class: 'check', for: 'mu-exploited' }, explBox, ' Actively exploited only'), clearBtn, countEl),
        err,
        h('div', { class: 'scroll-x' }, h('table', { class: 'tbl tbl-min-960' }, h('caption', { class: 'sr-only', text: 'macOS updates by Mac' }),
          h('thead', null, h('tr', null, [['Computer'], ['User'], ['macOS: current → target'], ['CVEs closed', 'right'], ['Exploited', 'right'], ['Managed by'], [h('span', { class: 'sr-only', text: 'Link' })]].map(function (x) {
            return h('th', { scope: 'col', class: x[1] || null }, x[0]);
          }))), body)),
        foot),
      jamfSlot,
      h('details', { class: 'card' }, h('summary', { text: 'Where these numbers come from' }),
        h('p', { class: 'small', text: 'Current version: the macOS version Ordinode MDM, Jamf, the Ordinode Agent, Intune or CrowdStrike reports (the most precise and freshest source wins; the source is named under the version).' }),
        h('p', { class: 'small', text: 'Target: the latest security release of the same major in Apple’s release data (the SOFA feed). A major more than two releases behind the newest no longer gets security fixes; then the target is the newest major the Mac can run.' }),
        h('p', { class: 'small', text: 'CVEs closed: the open OS vulnerabilities on the Mac (Apple security releases and CrowdStrike) that the target fixes. Exploited: those on the CISA Known Exploited Vulnerabilities list or that Apple says may have been actively exploited.' }),
        h('p', { class: 'small', text: 'Hardware: Apple’s list of supported models per macOS (SOFA), found by the model identifier any source reports (for example MacBookPro14,1) or by the model name. ' +
          'When the model is not known, hardware support is unknown and the target stays on the Mac’s own macOS until you check which macOS the hardware can run.' }),
        h('p', { class: 'small' }, 'More in the Knowledge Base: ', h('a', { href: '#/help/macos-updates', text: 'Find Macs that need a macOS update' }), '.')));
    return load();
  }

  O.route(/^\/posture$/, viewPosture, 'posture', 'Posture');
  O.route(/^\/posture\/devices\/([^/]+)$/, viewFleetDevice, 'posture', 'Device posture');
  O.route(/^\/posture\/explore$/, viewExplore, 'explore', 'Search');
  O.route(/^\/posture\/dashboards$/, viewDashboards, 'dashboards', 'Dashboards');
  O.route(/^\/posture\/dashboards\/([^/]+)$/, viewDashboard, 'dashboards', 'Dashboard');
  O.route(/^\/posture\/vulnerabilities$/, viewVulnerabilities, 'vulnerabilities', 'Vulnerabilities');
  O.route(/^\/posture\/macos-updates$/, viewMacUpdates, 'macos-updates', 'macOS updates');
  O.route(/^\/fix-first$/, viewFixFirst, 'fixfirst', 'Fix first');
  O.route(/^\/compliance$/, viewCompliance, 'compliance', 'Compliance');
  O.route(/^\/posture\/rules$/, viewRules, 'rules', 'Device rules');
  O.route(/^\/encryption$/, viewEncryption, 'encryption', 'Encryption');
  O.route(/^\/apps$/, viewAppInventory, 'apps', 'App inventory');
  O.route(/^\/settings\/sources$/, viewSources, 'sources', 'Integrations & sources');
  O.route(/^\/settings\/sources\/([^/]+)$/, viewSource, 'sources', 'Integration');

  // Shared with patching.js.
  window.OrdinodeFleet = { columns: columns, meters: meters, shown: shown, sevPill: sevPill, riskText: riskText, osLabel: osLabel, nf: nf, pct: pct, donut: donut, legend: legend, lineChart: lineChart, barList: barList, w5: w5, fleetDeviceHref: fleetDeviceHref, exploreHref: exploreHref };
})();
