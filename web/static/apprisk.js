// Ordinode Console: Security posture › Vulnerabilities › 3rd-party apps.
// One page for the third-party applications on Windows PCs and Macs: how
// many are compliant, outdated or vulnerable, how severe, and a table with
// the latest version and the top CVE of each app. Patching is not built
// yet: "Patch now", "Bulk patch" and "Patch policies" are placeholders,
// shown disabled with "Coming with patching". Same security rules as
// app.js: data is only ever inserted as text through h(), never as HTML.
(function () {
  'use strict';

  var O = window.Ordinode, F = window.OrdinodeFleet;
  if (!O || !F) return;
  var h = O.h, clear = O.clear, api = O.api, get = O.get, enc = O.enc, button = O.button, select = O.select;
  var pill = O.pill, toast = O.toast, errMsg = O.errMsg, fmtAgo = O.fmtAgo, plural = O.plural;
  var nf = F.nf, donut = F.donut, legend = F.legend, barList = F.barList;

  // API (Atlas, dev/apps-api): /posture/app-risk is the dedicated alias of
  // the app risk view (/posture/apps stays the App inventory).
  var LIST = '/posture/app-risk';
  var CSV = '/posture/app-risk.csv';
  var SOON = 'Coming with patching';

  var STATUS = { vulnerable: ['Vulnerable', 'red'], outdated: ['Outdated', 'amber'], compliant: ['Compliant', 'green'], unknown: ['Unknown', 'gray'] };
  var STATUS_ORDER = ['vulnerable', 'outdated', 'compliant', 'unknown'];
  var SEV = { critical: ['Critical', 'red'], high: ['High', 'orange'], medium: ['Medium', 'amber'], low: ['Low', 'blue'], none: ['None', 'gray'] };
  var SEV_ORDER = ['critical', 'high', 'medium', 'low'];
  var SEV_TONE = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };
  var RANGES = [['', 'All time'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['90d', 'Last 90 days']];
  var PAGE_SIZES = [['25', '25 per page'], ['50', '50 per page'], ['100', '100 per page']];
  var FILTER_KEYS = ['platform', 'q', 'status', 'severity', 'auto_update', 'manageable', 'range', 'sort'];
  var SORTS = [['risk', 'Sort: risk'], ['name', 'Sort: name'], ['devices', 'Sort: devices'], ['cvss', 'Sort: CVSS'], ['cves', 'Sort: CVEs']];
  var MANAGE = { agent: 'Ordinode Agent', jamf: 'Jamf', intune: 'Intune', none: 'Not manageable' };
  var LATEST_SOURCE = { catalog: 'Patch catalog', fleet: 'Newest on devices', nvd: 'Fix in NIST NVD', vendor: 'Vendor fix' };
  var OVERVIEW_KEY = 'ordinode.appRisk.overview';

  var ICON_WINDOWS = [['rect', { x: '4', y: '5', width: '16', height: '14', rx: '1.5' }], ['path', { d: 'M4 9h16M12 9v10' }]];
  var ICON_LAPTOP = [['rect', { x: '5', y: '5', width: '14', height: '10', rx: '1.5' }], ['path', { d: 'M3 19h18' }]];
  var ICON_INFO = [['circle', { cx: '12', cy: '12', r: '8.5' }], ['path', { d: 'M12 11v5.5M12 7.6v.1' }]];
  var ICON_SCAN = [['path', { d: 'M4 12a8 8 0 0 1 13.7-5.6L20 8.5M20 4v4.5h-4.5M20 12a8 8 0 0 1-13.7 5.6L4 15.5M4 20v-4.5h4.5' }]];
  var ICON_DOWNLOAD = [['path', { d: 'M12 4v11m0 0 4.5-4.5M12 15l-4.5-4.5M5 19.5h14' }]];
  var ICON_SEARCH = [['circle', { cx: '11', cy: '11', r: '7' }], ['path', { d: 'm20 20-3.5-3.5' }]];
  var ICON_CAL = [['rect', { x: '4', y: '5.5', width: '16', height: '14', rx: '2' }], ['path', { d: 'M4 10h16M8.5 3.5v4M15.5 3.5v4' }]];

  function statusPill(st) { var v = STATUS[st] || STATUS.unknown; return pill(v[0], v[1]); }
  function sevPill(sv) { var v = SEV[sv] || SEV.none; return pill(v[0], v[1]); }
  function osText(p) { return p === 'macos' ? 'macOS' : p === 'windows' ? 'Windows' : p === 'all' || p === 'both' ? 'Windows and macOS' : (p || '—'); }
  function osCell(p) { return h('span', { class: 'ar-os' }, O.svg(p === 'windows' ? ICON_WINDOWS : ICON_LAPTOP, 16), osText(p)); }
  function cvssText(x) { return x == null || x === '' ? '—' : (Math.round(Number(x) * 10) / 10).toFixed(1); }
  function pctText(n, total) { return total ? Math.round((n / total) * 1000) / 10 + '%' : '0%'; }

  // initials: two letters for an app without an icon ("Google Chrome" →
  // GC, "7-Zip" → 7Z); hue: a stable tint from the name.
  function initials(name) {
    var words = String(name || '?').replace(/[^A-Za-z0-9 ]+/g, ' ').trim().split(/\s+/).filter(Boolean);
    if (!words.length) return '?';
    return (words.length === 1 ? words[0].slice(0, 2) : words[0].charAt(0) + words[1].charAt(0)).toUpperCase();
  }
  function hue(name) {
    var n = 0, t = String(name || '');
    for (var i = 0; i < t.length; i++) n = (n * 31 + t.charCodeAt(i)) % 997;
    return 'h' + (n % 5);
  }

  // sourceNames: the sources the summary was built from, as words
  // ("Jamf/Intune/CrowdStrike"). Accepts names or {source, label}.
  function sourceNames(list) {
    return (list || []).map(function (x) {
      var k = typeof x === 'string' ? x : (x && (x.source || x.name)) || '';
      return (x && x.label) || O.SOURCE_SHORT[k] || k;
    }).filter(Boolean);
  }

  // softButton: a placeholder that stays focusable (so its tooltip and
  // description reach keyboard and screen-reader users) but does nothing.
  function softButton(label, cls, why, describe) {
    var b = h('button', { type: 'button', class: 'btn ' + (cls || ''), 'aria-disabled': 'true', title: why, 'data-soon': 'patching' }, label, describe ? O.srOnly(' (' + why + ')') : null);
    b.addEventListener('click', function (e) { e.preventDefault(); toast(why); });
    return b;
  }

  // rangeSince turns "30d" into the first day of the range (sent as from=;
  // the API accepts it but keeps no per-app history yet).
  function rangeSince(r) {
    var m = /^(\d+)d$/.exec(r || '');
    if (!m) return '';
    return new Date(Date.now() - parseInt(m[1], 10) * 86400000).toISOString().slice(0, 10);
  }

  function viewAppRisk(ctx) {
    // The live address: setFilter writes the filters there before a reload
    // (ctx.query is the address as it was when the page first rendered).
    var q = O.currentPath().query;
    var filt = {};
    FILTER_KEYS.forEach(function (k) { filt[k] = q.get(k) || ''; });
    if (['windows', 'macos'].indexOf(filt.platform) < 0) filt.platform = '';
    var limit = parseInt(q.get('limit'), 10) || 25;
    if ([25, 50, 100].indexOf(limit) < 0) limit = 25;
    var offset = Math.max(0, parseInt(q.get('offset'), 10) || 0);

    function params(extra) {
      var p = { platform: filt.platform || 'all', sort: filt.sort || 'risk' };
      ['q', 'status', 'severity', 'auto_update', 'manageable'].forEach(function (k) { if (filt[k]) p[k] = filt[k]; });
      var since = rangeSince(filt.range);
      if (since) { p.from = since; p.to = new Date().toISOString().slice(0, 10); }
      return Object.assign(p, extra || {});
    }

    return get(LIST, params({ offset: offset, limit: limit })).then(function (data) {
      if (!ctx.alive()) return;
      var selected = {}; // app id -> true (Bulk patch, when it ships)
      var seq = 0;

      // ---- Header bar ------------------------------------------------
      var platBtns = h('div', { class: 'segmented', role: 'group', 'aria-label': 'Platform' });
      [['windows', 'Windows'], ['macos', 'Mac'], ['', 'All']].forEach(function (p) {
        platBtns.append(h('button', { type: 'button', 'aria-pressed': filt.platform === p[0] ? 'true' : 'false', 'data-platform': p[0], onClick: function () { setFilter({ platform: p[0] }); } }, p[1]));
      });
      var rangeSel = select(RANGES, filt.range, { 'aria-label': 'Date range' });
      rangeSel.addEventListener('change', function () { setFilter({ range: rangeSel.value }); });
      var rangeBox = h('label', { class: 'ar-range', title: 'Trends coming: per-app history is not kept yet, so every range shows today’s numbers' }, O.svg(ICON_CAL, 15), rangeSel);
      var scanState = h('span', { class: 'ar-scan', role: 'status' });
      var scanBtn = O.actionButton('Scan now', 'btn-primary', function () {
        return api('POST', '/posture/scan').then(function (job) {
          job = job || {};
          if (job.throttled) {
            var mins = Math.max(1, Math.ceil((job.retry_after || 0) / 60));
            toast(job.status === 'running' ? 'A scan is already running. The numbers update when it finishes.' : 'A scan ran a moment ago. Try again in ' + plural(mins, 'minute') + '.');
          } else {
            toast('Scan started. The numbers update when it finishes.');
          }
          if (job.status === 'running') watchScan();
        });
      }, { title: 'Sync the sources and check installed apps against the latest versions and CVEs again (not for read-only users; once every 5 minutes)' });
      scanBtn.prepend(O.svg(ICON_SCAN, 15));
      var policiesBtn = softButton('Patch policies', '', SOON, true);
      var exportBtn = button([O.svg(ICON_DOWNLOAD, 15), 'Export'], null, '', { title: 'Download the filtered list as CSV' });
      exportBtn.addEventListener('click', O.busy(exportBtn, function () {
        var p = params();
        try { p.tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { p.tz = ''; }
        return O.download(CSV + '?' + new URLSearchParams(p).toString(), 'third-party-apps.csv').catch(function (e) { toast(errMsg(e), true); });
      }));
      var srcs = sourceNames(data.sources);
      var cov = data.coverage_pct;
      var chip = h('span', { class: 'ar-chip' }, h('i', { class: 'ar-live', 'aria-hidden': 'true' }),
        plural(data.devices || 0, 'device') + (srcs.length ? ' · synced with ' + srcs.join('/') : ''));
      var meta = h('div', { class: 'ar-meta' }, chip,
        h('span', { title: data.generated_at ? 'Updated ' + O.fmtTime(data.generated_at) + (data.last_scan_at ? ' · last scan ' + O.fmtTime(data.last_scan_at) : '') : null },
          'Updated ' + fmtAgo(data.generated_at).replace(/^Just now$/, 'just now') + (cov != null ? ' · ' + Math.round(cov) + '% coverage' : '')));
      var bar = h('section', { class: 'card ar-bar', 'aria-label': 'View and actions' }, platBtns, rangeBox, scanBtn, policiesBtn, exportBtn, scanState, meta);
      // watchScan: while a scan runs, say so and reload when it is done.
      var watching = false;
      function watchScan() {
        if (watching) return;
        watching = true;
        scanState.textContent = 'Scanning…';
        (function poll() {
          setTimeout(function () {
            if (!ctx.alive()) return;
            get('/posture/scan').then(function (job) {
              if (!ctx.alive()) return;
              if (job && job.status === 'running') { poll(); return; }
              watching = false;
              scanState.textContent = '';
              if (job && job.status === 'failed') toast('The scan did not finish: ' + (job.error || 'see the server log'), true);
              else { ctx.focus = false; ctx.reload(); }
            }, function () { watching = false; scanState.textContent = ''; });
          }, 5000);
        })();
      }
      if (data.scan && data.scan.status === 'running') watchScan();
      var rangeNote = filt.range ? h('p', { class: 'notice small ar-note', role: 'note', text: 'History per app is coming: for now every range shows today’s numbers.' }) : null;

      // ---- Application compliance (overview) -------------------------
      var sum = data.summary || {};
      var comp = sum.compliance || {};
      var compSeries = [
        { key: 'compliant', label: 'Compliant', count: comp.compliant || 0, tone: 'good' },
        { key: 'outdated', label: 'Outdated', count: comp.not_compliant || 0, tone: 'medium' },
        { key: 'vulnerable', label: 'Vulnerable', count: comp.vulnerable || 0, tone: 'critical' },
        { key: 'unknown', label: 'Unknown', count: comp.unknown || 0, tone: 'gray' }];
      var compTotal = compSeries.reduce(function (a, x) { return a + x.count; }, 0);
      var statusHref = function (x) { return '#/posture/third-party-apps?' + linkQuery({ status: x.key }); };
      var compPanel = h('div', { class: 'ar-panel' }, h('h3', { text: 'Compliance' }),
        compTotal ? h('div', { class: 'chart-row' },
          donut(compSeries, 'Application compliance', { center: pctText(comp.compliant || 0, compTotal), word: 'Compliant', wordTone: 'good' }),
          legend(compSeries, statusHref))
          : h('p', { class: 'muted', text: 'No applications inventoried yet.' }));

      function tile(label, value, sub, icon, tone, status) {
        var el = h(status ? 'button' : 'div', { type: status ? 'button' : null, class: 'stat has-icon' + (status ? ' stat-link' : ''),
          'aria-pressed': status ? (filt.status === status ? 'true' : 'false') : null, 'data-status': status || null,
          onClick: status ? function () { setFilter({ status: filt.status === status ? '' : status }); } : null },
        O.tileIcon(icon, tone), h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-value', text: nf(value) }), sub ? h('div', { class: 'stat-sub', text: sub }) : null);
        return el;
      }
      var tilesPanel = h('div', { class: 'ar-panel ar-panel-tiles' }, h('h3', { text: 'At a glance' }),
        h('div', { class: 'ar-tiles' },
          tile('Total applications', sum.total_apps, 'Windows and macOS', 'apps', 'blue', null),
          tile('Outdated', sum.outdated, 'Newer version available', 'outdated', sum.outdated ? 'amber' : 'gray', 'outdated'),
          tile('Vulnerable', sum.vulnerable, sum.kev_apps ? nf(sum.kev_apps) + ' actively exploited' : 'With open CVEs', 'shield', sum.vulnerable ? 'red' : 'gray', 'vulnerable'),
          tile('Devices affected', sum.devices_affected, 'Run an outdated or vulnerable app', 'computer', 'gray', null)));

      var sevData = sum.severity || {};
      var sevSeries = SEV_ORDER.map(function (k) { return { key: k, label: SEV[k][0], count: sevData[k] || 0, tone: SEV_TONE[k] }; });
      var sevTotal = sevSeries.reduce(function (a, x) { return a + x.count; }, 0);
      var cveSev = sum.cve_severity || {};
      var cveCount = SEV_ORDER.reduce(function (a, k) { return a + (cveSev[k] || 0); }, 0);
      var sevPanel = h('div', { class: 'ar-panel' }, h('h3', { text: 'Vulnerability severity' }),
        h('p', { class: 'card-note', text: 'Vulnerable apps by their most severe CVE' + (cveCount ? ' · ' + nf(cveCount) + ' distinct CVEs' : '') }),
        sevTotal ? h('div', { class: 'chart-row' }, donut(sevSeries, 'Vulnerable applications by severity', { center: nf(sevTotal), word: 'Apps', wordTone: '' }),
          legend(sevSeries, function (x) { return '#/posture/third-party-apps?' + linkQuery({ severity: x.key }); }))
          : h('p', { class: 'muted', text: 'No open CVEs in third-party apps.' }));

      var cvssByCve = !!(sum.cve_cvss && sum.cve_cvss.length);
      var cvss = (cvssByCve ? sum.cve_cvss : sum.cvss || []).map(function (b) {
        var lo = parseFloat(String(b.range));
        var tone = lo >= 9 ? 'red' : lo >= 7 ? 'orange' : lo >= 4 ? 'amber' : 'blue';
        return { label: String(b.range), count: b.count || 0, tone: tone };
      });
      var cvssPanel = h('div', { class: 'ar-panel' }, h('h3', { text: 'CVSS score distribution' }),
        h('p', { class: 'card-note', text: cvssByCve ? 'Distinct open CVEs by score' : 'Vulnerable apps by the score of their top CVE' }),
        cvss.length ? [barList(cvss), O.srOnly('CVSS score distribution: ' + cvss.map(function (b) { return b.label + ': ' + b.count; }).join(', '))]
          : h('p', { class: 'muted', text: 'No scored CVEs.' }));

      var overviewOpen = true;
      try { overviewOpen = localStorage.getItem(OVERVIEW_KEY) !== 'hidden'; } catch (e) { overviewOpen = true; }
      var toggleText = h('span', { class: 'ar-toggle', text: overviewOpen ? 'Hide overview' : 'Show overview' });
      var overview = h('details', { class: 'card ar-overview', open: overviewOpen ? '' : null },
        h('summary', null, h('h2', { text: 'Application compliance' }), toggleText),
        h('div', { class: 'ar-grid' }, compPanel, tilesPanel, sevPanel, cvssPanel));
      overview.addEventListener('toggle', function () {
        toggleText.textContent = overview.open ? 'Hide overview' : 'Show overview';
        try { localStorage.setItem(OVERVIEW_KEY, overview.open ? 'shown' : 'hidden'); } catch (e) { /* private mode */ }
      });

      // ---- Applications inventory: filters ---------------------------
      var search = h('input', { type: 'search', name: 'q', value: filt.q, placeholder: 'Search an app or a CVE', 'aria-label': 'Search an app or a CVE' });
      var platSel = select([['', 'All platforms'], ['windows', 'Windows'], ['macos', 'macOS']], filt.platform, { 'aria-label': 'Platform filter' });
      var statusSel = select([['', 'All statuses']].concat(STATUS_ORDER.map(function (k) { return [k, STATUS[k][0]]; })), filt.status, { 'aria-label': 'Status' });
      var sevSel = select([['', 'All severities']].concat(SEV_ORDER.map(function (k) { return [k, SEV[k][0]]; })).concat([['none', 'No CVEs']]), filt.severity, { 'aria-label': 'Severity' });
      var autoSel = select([['', 'Auto update: any'], ['on', 'Auto update on'], ['off', 'Auto update off'], ['unknown', 'Auto update not reported']], filt.auto_update, { 'aria-label': 'Auto update' });
      var manSel = select([['', 'Manageability: any'], ['agent', 'By the Ordinode Agent'], ['jamf', 'By Jamf'], ['intune', 'By Intune'], ['none', 'Not manageable']], filt.manageable, { 'aria-label': 'Manageability' });
      var sortSel = select(SORTS, filt.sort || 'risk', { 'aria-label': 'Sort' });
      sortSel.addEventListener('change', function () { setFilter({ sort: sortSel.value === 'risk' ? '' : sortSel.value }); });
      var resetBtn = button('Reset filters', function () {
        search.value = '';
        setFilter({ platform: '', q: '', status: '', severity: '', auto_update: '', manageable: '', range: '', sort: '' });
      }, 'btn-small');
      platSel.addEventListener('change', function () { setFilter({ platform: platSel.value }); });
      statusSel.addEventListener('change', function () { setFilter({ status: statusSel.value }); });
      sevSel.addEventListener('change', function () { setFilter({ severity: sevSel.value }); });
      autoSel.addEventListener('change', function () { setFilter({ auto_update: autoSel.value }); });
      manSel.addEventListener('change', function () { setFilter({ manageable: manSel.value }); });
      var timer = null;
      search.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () { if (search.value.trim() !== filt.q) setFilter({ q: search.value.trim() }); }, 300);
      });

      // ---- Patch & vulnerability table -------------------------------
      var countEl = h('span', { class: 'muted', role: 'status' });
      var selEl = h('span', { class: 'sel-count' });
      var bulkBtn = softButton('Bulk patch', 'btn-small', SOON, true);
      var allBox = h('input', { type: 'checkbox', 'aria-label': 'Select all applications on this page' });
      var tbody = h('tbody');
      var foot = h('div', { class: 'table-foot' });
      var rowsOnPage = [];
      allBox.addEventListener('change', function () {
        rowsOnPage.forEach(function (r) { r.box.checked = allBox.checked; mark(r, allBox.checked); });
        syncSel();
      });
      function mark(r, on) {
        if (on) selected[r.id] = true; else delete selected[r.id];
        r.tr.classList.toggle('selected', on);
      }
      function syncSel() {
        var n = Object.keys(selected).length;
        selEl.textContent = n ? n + ' selected' : '';
        var onPage = rowsOnPage.filter(function (r) { return r.box.checked; }).length;
        allBox.checked = !!rowsOnPage.length && onPage === rowsOnPage.length;
        allBox.indeterminate = onPage > 0 && onPage < rowsOnPage.length;
      }

      var infoReturn = null;
      function drawTable(pg) {
        clear(tbody);
        rowsOnPage = [];
        var list = pg.items || [];
        list.forEach(function (a) {
          var box = h('input', { type: 'checkbox', 'aria-label': 'Select ' + a.name, checked: !!selected[a.id] });
          var vers = a.installed_versions || [];
          var verCell = vers.length ? [h('span', { class: 'mono', text: vers[0] }),
            (a.version_count || vers.length) > 1 ? h('div', { class: 'cell-sub', title: vers.join(', ') + ((a.version_count || 0) > vers.length ? ', …' : ''), text: '+' + ((a.version_count || vers.length) - 1) + ' more version' + ((a.version_count || vers.length) > 2 ? 's' : '') }) : null] : O.dash();
          var latest = a.latest_version ? [h('div', { class: 'ar-exp' }, h('span', { class: 'muted small', text: 'Latest' }), h('span', { class: 'ar-latest mono', text: a.latest_version })),
            LATEST_SOURCE[a.latest_source] ? h('div', { class: 'cell-sub ar-line', title: LATEST_SOURCE[a.latest_source], text: LATEST_SOURCE[a.latest_source] }) : null] : h('span', { class: 'muted', text: 'No version source' });
          var sevCell = a.cves ? [h('div', null, sevPill(a.severity), a.kev ? h('span', { class: 'pill pill-red pill-plain ar-kev', title: 'On the CISA Known Exploited Vulnerabilities list', text: 'Exploited' }) : null),
            a.top_cve ? h('div', { class: 'ar-cve', text: a.top_cve }) : null,
            h('div', { class: 'cell-sub', text: (a.top_cvss != null ? 'CVSS ' + cvssText(a.top_cvss) + ' · ' : '') + nf(a.cves) + ' applicable' })] : [sevPill('none'), h('div', { class: 'cell-sub', text: 'No open CVEs' })];
          var info = h('button', { type: 'button', class: 'icon-sq', title: 'Details', 'aria-label': 'Details for ' + a.name, 'aria-haspopup': 'dialog', onClick: function () { infoReturn = info; openPanel(a); } }, O.svg(ICON_INFO, 16));
          var patch = softButton('Patch now', 'btn-small', SOON, false);
          patch.setAttribute('aria-label', 'Patch ' + a.name + ' now (' + SOON.toLowerCase() + ')');
          var tr = h('tr', null,
            h('td', { class: 'check' }, box),
            h('td', null, h('div', { class: 'ar-app' }, h('span', { class: 'ar-initials ' + hue(a.name), 'aria-hidden': 'true', text: initials(a.name) }),
              h('div', { class: 'ar-wrap' }, h('div', { class: 'ar-name ar-line', title: a.name, text: a.name }), h('div', { class: 'cell-sub ar-line', title: [a.publisher, a.devices != null ? plural(a.devices, 'device') : ''].filter(Boolean).join(' · '), text: [a.publisher, a.devices != null ? plural(a.devices, 'device') : ''].filter(Boolean).join(' · ') })))),
            h('td', null, statusPill(a.status), a.hint ? h('div', { class: 'cell-sub ar-line', title: a.hint, text: a.hint }) : null),
            h('td', null, verCell),
            h('td', null, osCell(a.platform)),
            h('td', null, latest),
            h('td', null, sevCell),
            h('td', null, h('span', { class: 'ar-actions' }, patch, info)));
          var r = { id: a.id, tr: tr, box: box };
          box.addEventListener('change', function () { mark(r, box.checked); syncSel(); });
          if (selected[a.id]) tr.classList.add('selected');
          rowsOnPage.push(r);
          tbody.append(tr);
        });
        if (!list.length) {
          var any = FILTER_KEYS.some(function (k) { return filt[k]; });
          tbody.append(h('tr', null, h('td', { class: 'empty', colspan: 8 }, any ? ['No applications match these filters. ', button('Reset filters', function () { resetBtn.click(); }, 'btn-link')]
            : 'No third-party applications yet. They appear once the Ordinode Agent, Jamf, Intune or CrowdStrike report installed apps.')));
        }
        syncSel();
        pg.offset = pg.offset || 0;
        var total = pg.total || 0, from = total ? pg.offset + 1 : 0, to = Math.min(total, pg.offset + list.length);
        countEl.textContent = plural(total, 'application');
        clear(foot);
        var sizeSel = select(PAGE_SIZES, String(limit), { 'aria-label': 'Rows per page' });
        sizeSel.addEventListener('change', function () { limit = parseInt(sizeSel.value, 10); O.setQuery(function (sq) { sq.set('limit', String(limit)); sq.delete('offset'); }); load(0); });
        var prev = button('Previous', function () { load(Math.max(0, pg.offset - limit)); }, 'btn-small', { disabled: pg.offset <= 0 });
        var next = button('Next', function () { load(pg.offset + limit); }, 'btn-small', { disabled: to >= total });
        var page = Math.floor(pg.offset / limit) + 1, pages = Math.max(1, Math.ceil(total / limit));
        foot.append(h('span', { text: total ? 'Showing ' + nf(from) + '–' + nf(to) + ' of ' + nf(total) : 'Nothing to show' }),
          h('span', { class: 'pager' }, sizeSel, prev, h('span', { class: 'muted', text: 'Page ' + page + ' of ' + pages }), next));
      }

      function load(off) {
        var my = ++seq;
        offset = off;
        O.setQuery(function (sq) { if (off) sq.set('offset', String(off)); else sq.delete('offset'); });
        return get(LIST, params({ offset: off, limit: limit })).then(function (pg) {
          if (my !== seq || !ctx.alive()) return;
          drawTable(pg);
        }, function (e) { if (my === seq) toast(errMsg(e), true); });
      }

      // setFilter changes filters (in the URL too). Platform, range and
      // search change the summary as well, so the page reloads; the other
      // filters only reload the table.
      function setFilter(ch) {
        var whole = false;
        Object.keys(ch).forEach(function (k) { if (filt[k] !== ch[k]) { if (k === 'platform' || k === 'range' || k === 'q') whole = true; filt[k] = ch[k]; } });
        O.setQuery(function (sq) {
          FILTER_KEYS.forEach(function (k) { if (filt[k]) sq.set(k, filt[k]); else sq.delete(k); });
          sq.delete('offset');
        });
        if (whole) { ctx.focus = false; ctx.reload(); return; }
        statusSel.value = filt.status; sevSel.value = filt.severity; autoSel.value = filt.auto_update; manSel.value = filt.manageable; sortSel.value = filt.sort || 'risk';
        Array.prototype.forEach.call(tilesPanel.querySelectorAll('[data-status]'), function (b) { b.setAttribute('aria-pressed', b.getAttribute('data-status') === filt.status ? 'true' : 'false'); });
        load(0);
      }
      function linkQuery(ch) {
        var p = new URLSearchParams();
        FILTER_KEYS.forEach(function (k) { var v = Object.prototype.hasOwnProperty.call(ch, k) ? ch[k] : filt[k]; if (v) p.set(k, v); });
        return p.toString();
      }

      // ---- Side panel: the app's devices and CVEs ---------------------
      var drawerEls = null;
      function closePanel() {
        if (!drawerEls) return;
        drawerEls.scrim.remove(); drawerEls.panel.remove();
        document.removeEventListener('keydown', drawerEls.onKey, true);
        window.removeEventListener('hashchange', closePanel);
        drawerEls = null;
        if (infoReturn && document.body.contains(infoReturn)) infoReturn.focus();
      }
      function openPanel(a) {
        closePanel();
        var hid = O.nextId('ar-panel');
        var body = h('div', { class: 'drawer-body' }, h('p', { class: 'loading', role: 'status', text: 'Loading devices…' }));
        var closeBtn = h('button', { type: 'button', class: 'icon-sq', 'aria-label': 'Close', title: 'Close (Esc)', onClick: closePanel }, '✕');
        var panel = h('div', { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': hid },
          h('div', { class: 'drawer-head' }, h('span', { class: 'ar-initials ' + hue(a.name), 'aria-hidden': 'true', text: initials(a.name) }),
            h('div', null, h('h2', { id: hid, text: a.name }), h('div', { class: 'cell-sub', text: [a.publisher, osText(a.platform)].filter(Boolean).join(' · ') })), closeBtn),
          body);
        var scrim = h('div', { class: 'drawer-scrim', onClick: closePanel });
        var onKey = function (e) {
          if (e.key === 'Escape') { e.preventDefault(); closePanel(); return; }
          if (e.key !== 'Tab') return;
          var f = Array.prototype.filter.call(panel.querySelectorAll('a[href], button, input, select, [tabindex="0"]'), function (x) { return !x.disabled && x.offsetParent !== null; });
          if (!f.length) return;
          if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
          else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
          else if (!panel.contains(document.activeElement)) { e.preventDefault(); f[0].focus(); }
        };
        document.addEventListener('keydown', onKey, true);
        // The panel lives on <body>, outside the page: a link in it (a
        // device, a CVE) or Back must not leave it over the next page.
        window.addEventListener('hashchange', closePanel);
        document.body.append(scrim, panel);
        drawerEls = { scrim: scrim, panel: panel, onKey: onKey };
        closeBtn.focus();

        var facts = h('dl', { class: 'drawer-facts' },
          h('div', null, h('dt', { text: 'Devices' }), h('dd', { text: nf(a.devices) })),
          h('div', null, h('dt', { text: 'Vulnerable / outdated' }), h('dd', { text: nf(a.devices_vulnerable) + ' / ' + nf(a.devices_outdated) })),
          h('div', null, h('dt', { text: 'Open CVEs' }), h('dd', { text: nf(a.cves) })));
        var status = h('div', { class: 'chips' }, statusPill(a.status), a.cves ? sevPill(a.severity) : null,
          a.kev ? h('span', { class: 'pill pill-red pill-plain', text: 'Actively exploited' }) : null,
          h('span', { class: 'pill pill-gray pill-plain', text: a.auto_update === 'on' ? 'Auto update on' : a.auto_update === 'off' ? 'Auto update off' : 'Auto update not reported' }),
          h('span', { class: 'pill pill-gray pill-plain', text: !a.manageable || a.manageable === 'none' ? 'Not manageable' : 'Manageable by ' + (MANAGE[a.manageable] || a.manageable) }));
        var versions = h('p', { class: 'small' }, 'Installed: ', h('span', { class: 'mono', text: (a.installed_versions || []).join(', ') || '—' }),
          (a.version_count || 0) > (a.installed_versions || []).length ? ' and ' + ((a.version_count || 0) - a.installed_versions.length) + ' more' : '',
          a.latest_version ? [' · latest ', h('span', { class: 'ar-latest mono', text: a.latest_version }), LATEST_SOURCE[a.latest_source] ? ' · ' + LATEST_SOURCE[a.latest_source] : ''] : null);

        get('/posture/app-risk/' + enc(a.id) + '/devices').then(function (r) {
          if (!drawerEls || drawerEls.panel !== panel) return;
          clear(body);
          var devs = (r && (r.items || r.devices)) || [];
          var cves = (r && r.cves) || [];
          body.append(status, facts, versions, a.hint ? h('p', { class: 'card-note', text: a.hint }) : null);
          // CVEs: the full list when the API sends it, else the top one.
          body.append(h('h3', { text: 'CVEs' + (a.cves ? ' (' + nf(a.cves) + ')' : '') }));
          if (cves.length) {
            body.append(h('div', { class: 'inner-table' }, O.table('', a.name + ' CVEs', ['CVE', 'Severity', 'CVSS', 'Fixed in'], cves.slice(0, 200).map(function (c) {
              var id = c.cve || c.id;
              return h('tr', null, h('td', null, h('a', { class: 'mono', href: '#/posture/vulnerabilities?q=' + enc(id), text: id }), c.kev ? h('div', { class: 'cell-sub', text: 'Actively exploited' }) : null),
                h('td', null, sevPill(String(c.severity || '').toLowerCase())), h('td', { text: cvssText(c.cvss != null ? c.cvss : c.score) }), h('td', { class: 'mono', text: c.fixed_in || '—' }));
            }))));
          } else if (a.top_cve) {
            body.append(h('p', { class: 'small' }, 'Most severe: ', h('a', { class: 'mono', href: '#/posture/vulnerabilities?q=' + enc(a.top_cve), text: a.top_cve }),
              (a.top_cvss != null ? ' · CVSS ' + cvssText(a.top_cvss) : '') + (a.top_cve_devices ? ' · on ' + plural(a.top_cve_devices, 'device') : '') + '. ',
              h('a', { href: '#/posture/vulnerabilities?q=' + enc(a.name), text: 'See all its CVEs in Vulnerabilities' })));
          } else {
            body.append(h('p', { class: 'muted small', text: 'No open CVEs for the installed versions.' }));
          }
          body.append(h('h3', { text: 'Devices (' + nf(r && r.total != null ? r.total : devs.length) + ')' }));
          body.append(h('div', { class: 'inner-table' }, O.table('', a.name + ' devices', ['Device', 'Version', 'Status', 'Last check-in'], devs.slice(0, 500).map(function (d) {
            var user = d.user && typeof d.user === 'object' ? d.user.name || d.user.email : d.user;
            var name = d.name || d.hostname || d.serial || d.serial_number || d.id;
            var href = d.device_id || d.fleet_id || d.id ? F.fleetDeviceHref({ device_id: d.device_id, id: d.fleet_id || d.id }) : null;
            return h('tr', null,
              h('td', { class: 'cell-trunc' }, href ? h('a', { class: 'name', href: href, text: name }) : name, user ? O.trunc(user) : null),
              h('td', { class: 'mono', text: d.version || d.installed_version || '—' }),
              h('td', null, statusPill(d.status || 'unknown'), d.cves ? h('div', { class: 'cell-sub', title: d.top_cve || null, text: plural(d.cves, 'CVE') }) : null),
              h('td', null, O.timeEl(d.last_seen || d.last_check_in || d.last_seen_at, true)));
          }), 'No devices reported this app.')));
          var note = h('p', { class: 'card-note' }, 'Patching from Ordinode is not available yet. Until then, update the app with Jamf, Intune or an ', h('a', { href: '#/update-plans', text: 'update plan' }), '.');
          body.append(note);
        }, function (e) {
          if (!drawerEls || drawerEls.panel !== panel) return;
          clear(body);
          body.append(status, facts, versions, h('p', { class: 'error-box', role: 'alert', text: 'Devices could not be loaded: ' + errMsg(e) }));
        });
      }

      var invCard = h('section', { class: 'table-card', 'aria-labelledby': 'ar-inv' },
        h('div', { class: 'ar-head' }, h('div', null, h('h2', { id: 'ar-inv', text: 'Applications inventory' }), countEl), h('span', { class: 'actions' }, selEl, resetBtn, bulkBtn)),
        h('div', { class: 'ar-filters', role: 'search', 'aria-label': 'Filter applications' },
          h('label', { class: 'filter-box' }, O.svg(ICON_SEARCH, 14), search), platSel, statusSel, sevSel, autoSel, manSel, sortSel),
        h('div', { class: 'scroll-x' }, h('table', { class: 'tbl tbl-min-960' }, h('caption', { class: 'sr-only', text: 'Patch & vulnerability table' }),
          h('thead', null, h('tr', null, h('th', { class: 'check', scope: 'col' }, allBox),
            ['Application', 'Status', 'Installed version', 'OS', 'Exposure', 'Severity', 'Action'].map(function (t) { return h('th', { scope: 'col', text: t }); }))), tbody)),
        foot);
      drawTable(data);

      ctx.mount(O.crumbs([['Security posture'], ['Vulnerabilities', '#/posture/vulnerabilities'], ['3rd-party apps']]),
        O.pageHead('3rd-party apps', 'Third-party applications on your Windows PCs and Macs: which are outdated or vulnerable, and how badly.', []),
        bar, rangeNote, overview, invCard);
    });
  }

  // summaryCard: the compliance donut and the vulnerable / outdated counts
  // of GET /posture/app-risk/summary, for overview pages (Posture).
  function summaryCard(data) {
    var sum = (data && data.summary) || {};
    var comp = sum.compliance || {};
    var series = [
      { key: 'compliant', label: 'Compliant', count: comp.compliant || 0, tone: 'good' },
      { key: 'outdated', label: 'Outdated', count: comp.not_compliant || 0, tone: 'medium' },
      { key: 'vulnerable', label: 'Vulnerable', count: comp.vulnerable || 0, tone: 'critical' },
      { key: 'unknown', label: 'Unknown', count: comp.unknown || 0, tone: 'gray' }];
    var total = series.reduce(function (a, x) { return a + x.count; }, 0);
    return h('section', { class: 'card', 'aria-labelledby': 'pst-apprisk' },
      h('div', { class: 'card-head' }, h('h2', { id: 'pst-apprisk', text: '3rd-party apps' }), h('a', { href: '#/posture/third-party-apps', text: 'Open 3rd-party apps' })),
      total ? h('div', { class: 'chart-row' },
        donut(series, '3rd-party app compliance', { center: pctText(comp.compliant || 0, total), word: 'Compliant', wordTone: 'good' }),
        legend(series, function (x) { return '#/posture/third-party-apps?status=' + x.key; }))
        : h('p', { class: 'muted', text: 'No third-party apps inventoried yet.' }),
      total ? h('p', { class: 'card-note', text: nf(sum.total_apps) + ' apps · ' + nf(sum.devices_affected) + ' devices run an outdated or vulnerable app' + (sum.kev_apps ? ' · ' + nf(sum.kev_apps) + ' apps with actively exploited CVEs' : '') + '.' }) : null);
  }
  // window.Ordinode is frozen; fleet.js reads this when it is there.
  window.OrdinodeAppRisk = Object.freeze({ summaryCard: summaryCard });

  O.route(/^\/posture\/third-party-apps$/, viewAppRisk, 'third-party-apps', '3rd-party apps');
})();
