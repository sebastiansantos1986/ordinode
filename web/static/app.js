// MDM admin console: a small vanilla-JS single page app over /api/v1.
//
// Security rule for this file: untrusted data (anything that came from the
// API or from a device) is only ever inserted with textContent / DOM APIs
// through h() below — never with innerHTML. Links go through safeHref().
(function () {
  'use strict';

  var TOKEN_KEY = 'mdm.apiToken';
  // The UI lives at <base>/ui/; the API at <base>/api/v1.
  var BASE = location.pathname.replace(/\/ui(\/.*)?$/, '/');
  var API = BASE + 'api/v1';

  var state = { info: null, route: 0, restoreFocus: null };

  // ---------------------------------------------------------------------
  // DOM helpers

  function h(tag, props) {
    var el = document.createElement(tag);
    if (props) {
      Object.keys(props).forEach(function (k) {
        var v = props[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = String(v);
        else if (k === 'href') el.setAttribute('href', safeHref(v));
        else if (k === 'value') el.value = v;
        else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'required' || k === 'multiple') el[k] = !!v;
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      });
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }

  function add(el, kid) {
    if (kid === null || kid === undefined || kid === false) return;
    if (Array.isArray(kid)) { kid.forEach(function (k) { add(el, k); }); return; }
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }

  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

  // safeHref allows only: in-page fragments ("#..."), same-origin absolute
  // paths ("/x", but not "//host" or "/\\host", which browsers treat as
  // another origin), absolute http(s) URLs and the Windows enrollment
  // scheme. Anything else (javascript:, data:, relative tricks) becomes "#".
  function safeHref(v) {
    var s = String(v);
    if (/[\\\u0000-\u001f\u007f]/.test(s)) return '#';
    if (s.charAt(0) === '#') return s;
    if (s.charAt(0) === '/') return s.charAt(1) === '/' ? '#' : s;
    var m = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(s);
    if (!m) return '#';
    var scheme = m[1].toLowerCase();
    if (scheme === 'http' || scheme === 'https') {
      try { return new URL(s).host ? s : '#'; } catch (e) { return '#'; }
    }
    if (scheme === 'ms-device-enrollment') return s;
    return '#';
  }

  var uid = 0;
  function nextId(prefix) { uid += 1; return (prefix || 'f') + '-' + uid; }

  function field(label, input, hint) {
    var hintEl = null;
    if (hint) {
      hintEl = h('span', { class: 'field-hint', id: nextId('hint'), text: hint });
      input.setAttribute('aria-describedby', hintEl.id);
    }
    return h('label', { class: 'field' }, label, input, hintEl);
  }

  function select(options, value, props) {
    var s = h('select', props || {});
    options.forEach(function (o) {
      var opt = h('option', { value: o[0], text: o[1] });
      if (o[0] === value) opt.selected = true;
      s.append(opt);
    });
    return s;
  }

  function button(label, onClick, cls, props) {
    var p = Object.assign({ type: 'button', class: 'btn ' + (cls || ''), onClick: onClick }, props || {});
    return h('button', p, label);
  }

  function pill(text, color) { return h('span', { class: 'pill pill-' + color, text: text }); }

  function platformLabel(p) { return p === 'macos' ? 'macOS' : p === 'windows' ? 'Windows' : (p || 'Any'); }
  function platformEl(p) { return h('span', { class: 'plat plat-' + (p || 'any'), text: platformLabel(p) }); }

  function table(cls, caption, headers, rows, emptyText) {
    var thead = h('thead', null, h('tr', null, headers.map(function (t) {
      return h('th', { scope: 'col' }, t);
    })));
    var tbody = h('tbody');
    if (!rows.length) {
      tbody.append(h('tr', null, h('td', { class: 'empty', colspan: headers.length, text: emptyText || 'Nothing here yet.' })));
    } else {
      rows.forEach(function (r) { tbody.append(r); });
    }
    return h('table', { class: cls || '' }, caption ? h('caption', { class: 'sr-only', text: caption }) : null, thead, tbody);
  }

  // ---------------------------------------------------------------------
  // Formatting

  function parseTime(s) { var t = s ? Date.parse(s) : NaN; return isNaN(t) ? null : t; }

  function fmtTime(s) {
    var t = parseTime(s);
    if (t === null) return '—';
    return new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }

  function fmtDate(s) {
    var t = parseTime(s);
    return t === null ? '—' : new Date(t).toLocaleDateString(undefined, { dateStyle: 'medium' });
  }

  function fmtAgo(s) {
    var t = parseTime(s);
    if (t === null) return 'Never';
    var d = (Date.now() - t) / 1000;
    if (d < 0) d = 0;
    if (d < 60) return 'Just now';
    if (d < 3600) return Math.floor(d / 60) + ' min ago';
    if (d < 86400) return Math.floor(d / 3600) + ' h ago';
    if (d < 86400 * 30) return Math.floor(d / 86400) + ' d ago';
    return fmtDate(s);
  }

  function timeEl(s, relative) {
    var t = parseTime(s);
    if (t === null) return h('span', { class: 'muted', text: relative ? 'Never' : '—' });
    return h('time', { datetime: new Date(t).toISOString(), title: fmtTime(s), text: relative ? fmtAgo(s) : fmtTime(s) });
  }

  function fmtBytes(n) {
    if (!n && n !== 0) return '—';
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    var v = Number(n);
    while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
    return (i ? v.toFixed(v < 10 ? 1 : 0) : v) + ' ' + units[i];
  }

  function onOff(b) { return b === true ? 'On' : b === false ? 'Off' : '—'; }

  // ---------------------------------------------------------------------
  // API client

  function ApiError(status, code, message) {
    this.status = status; this.code = code; this.message = message;
  }
  ApiError.prototype = Object.create(Error.prototype);

  function qs(params) {
    var p = new URLSearchParams();
    Object.keys(params || {}).forEach(function (k) {
      var v = params[k];
      if (Array.isArray(v)) v.forEach(function (x) { if (x !== '' && x != null) p.append(k, x); });
      else if (v !== '' && v !== null && v !== undefined) p.append(k, v);
    });
    var s = p.toString();
    return s ? '?' + s : '';
  }

  function api(method, path, body, token) {
    var t = token || sessionStorage.getItem(TOKEN_KEY);
    var opts = { method: method, headers: { 'Accept': 'application/json' }, cache: 'no-store', credentials: 'omit' };
    if (t) opts.headers.Authorization = 'Bearer ' + t;
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(API + path, opts).catch(function () {
      throw new ApiError(0, 'network', 'Cannot reach the server.');
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }
        if (!res.ok) {
          var e = data && data.error ? data.error : {};
          var err = new ApiError(res.status, e.code || '', e.message || ('Request failed (HTTP ' + res.status + ')'));
          if (res.status === 401 && !token) signOut('Your token is invalid or has expired. Sign in again.');
          throw err;
        }
        return data;
      });
    });
  }

  function get(path, params) { return api('GET', path + qs(params)); }
  function items(data) { return (data && Array.isArray(data.items)) ? data.items : []; }
  function enc(s) { return encodeURIComponent(s); }

  // ---------------------------------------------------------------------
  // Toast

  var toastTimer = null;
  function toast(msg, isError) {
    var t = document.getElementById('toast');
    t.textContent = msg;
    t.className = 'toast' + (isError ? ' toast-error' : '');
    t.setAttribute('role', isError ? 'alert' : 'status');
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, isError ? 7000 : 4000);
  }

  function errMsg(e) { return (e && e.message) ? e.message : String(e); }

  function copyText(text, label) {
    var done = function () { toast((label || 'Value') + ' copied'); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { toast('Copy failed; select the text and copy it manually', true); });
    } else {
      var ta = h('textarea', { class: 'sr-only', 'aria-hidden': 'true' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { toast('Copy failed', true); }
      ta.remove();
    }
  }

  function secretBox(value, label) {
    return h('div', { class: 'secret' },
      h('code', { text: value, 'aria-label': label }),
      button('Copy', function () { copyText(value, label); }, 'btn-small'));
  }

  // ---------------------------------------------------------------------
  // Auth / shell

  function signOut(message) {
    sessionStorage.removeItem(TOKEN_KEY);
    state.info = null;
    showLogin(message || '');
  }

  function showLogin(message) {
    document.getElementById('shell').hidden = true;
    document.getElementById('login').hidden = false;
    document.getElementById('login-error').textContent = message || '';
    var input = document.getElementById('login-token');
    input.value = '';
    input.focus();
  }

  function showShell() {
    document.getElementById('login').hidden = true;
    document.getElementById('shell').hidden = false;
  }

  function setupLogin() {
    var form = document.getElementById('login-form');
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var input = document.getElementById('login-token');
      var errEl = document.getElementById('login-error');
      var token = input.value.trim();
      if (!token) { errEl.textContent = 'Paste an API token.'; input.focus(); return; }
      var btn = form.querySelector('button[type="submit"]');
      btn.disabled = true;
      errEl.textContent = '';
      api('GET', '/info', undefined, token).then(function (info) {
        sessionStorage.setItem(TOKEN_KEY, token);
        state.info = info;
        input.value = '';
        showShell();
        if (!location.hash || location.hash === '#' || location.hash === '#/') location.hash = '#/devices';
        else render();
      }, function (e) {
        errEl.textContent = e.status === 401 ? 'That token was not accepted.' : errMsg(e);
        input.focus();
      }).then(function () { btn.disabled = false; });
    });
    document.getElementById('signout').addEventListener('click', function () { signOut(''); });
  }

  function loadInfo() {
    if (state.info) return Promise.resolve(state.info);
    return get('/info').then(function (i) { state.info = i; return i; });
  }

  // ---------------------------------------------------------------------
  // Router

  var routes = [
    [/^\/devices$/, viewDevices, 'devices'],
    [/^\/devices\/([^/]+)$/, viewDevice, 'devices'],
    [/^\/profiles$/, viewProfiles, 'profiles'],
    [/^\/profiles\/new\/(macos|windows)$/, viewProfileNew, 'profiles'],
    [/^\/profiles\/([^/]+)\/edit$/, viewProfileEdit, 'profiles'],
    [/^\/profiles\/([^/]+)$/, viewProfile, 'profiles'],
    [/^\/commands$/, viewCommands, 'commands'],
    [/^\/enrollment$/, viewEnrollment, 'enrollment'],
    [/^\/audit$/, viewAudit, 'audit'],
    [/^\/settings$/, viewSettings, 'settings']
  ];

  function currentPath() {
    var hsh = location.hash.replace(/^#/, '');
    var q = hsh.indexOf('?');
    return { path: q >= 0 ? hsh.slice(0, q) : hsh, query: new URLSearchParams(q >= 0 ? hsh.slice(q + 1) : '') };
  }

  function render() {
    if (!sessionStorage.getItem(TOKEN_KEY)) { showLogin(''); return; }
    showShell();
    var cur = currentPath();
    var match = null, view = null, section = '';
    for (var i = 0; i < routes.length; i++) {
      var m = routes[i][0].exec(cur.path);
      if (m) { match = m; view = routes[i][1]; section = routes[i][2]; break; }
    }
    if (!view) { location.replace('#/devices'); return; }
    document.querySelectorAll('.nav-link').forEach(function (a) {
      if (a.getAttribute('data-section') === section) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
    state.route += 1;
    var token = state.route;
    var main = clear(document.getElementById('main'));
    main.append(h('p', { class: 'loading', text: 'Loading…' }));
    var ctx = {
      main: main,
      query: cur.query,
      alive: function () { return token === state.route; },
      mount: function () {
        if (!ctx.alive()) return;
        clear(main);
        for (var j = 0; j < arguments.length; j++) add(main, arguments[j]);
        var h1 = main.querySelector('h1');
        if (h1) {
          h1.setAttribute('tabindex', '-1');
          document.title = h1.textContent + ' · MDM admin';
        }
        var sel = state.restoreFocus;
        state.restoreFocus = null;
        var target = sel ? main.querySelector(sel) : null;
        if (target) {
          target.focus();
          if (target.setSelectionRange && target.value) target.setSelectionRange(target.value.length, target.value.length);
        } else if (h1 && ctx.focus) {
          h1.focus({ preventScroll: true });
        }
      },
      focus: true,
      reload: function () { if (ctx.alive()) { ctx.focus = false; view.apply(null, [ctx].concat(match.slice(1).map(decodeURIComponent))); } }
    };
    Promise.resolve().then(function () {
      return view.apply(null, [ctx].concat(match.slice(1).map(decodeURIComponent)));
    }).catch(function (e) {
      if (!ctx.alive() || (e && e.status === 401)) return;
      ctx.mount(h('div', { class: 'page-head' }, h('h1', { text: 'Something went wrong' })),
        h('p', { class: 'error-box', role: 'alert', text: errMsg(e) }),
        button('Try again', function () { render(); }));
    });
  }

  function pageHead(title, subtitle, actions) {
    return h('div', { class: 'page-head' },
      h('div', null, h('h1', { text: title }), subtitle ? h('p', { class: 'subtitle', text: subtitle }) : null),
      actions && actions.length ? h('div', { class: 'actions' }, actions) : null);
  }

  // Busy wrapper for async button actions.
  function busy(btn, fn) {
    return function () {
      if (btn.disabled) return;
      btn.disabled = true;
      Promise.resolve().then(fn).catch(function (e) { toast(errMsg(e), true); })
        .then(function () { btn.disabled = false; });
    };
  }

  function actionButton(label, cls, fn, props) {
    var b = button(label, null, cls, props);
    b.addEventListener('click', busy(b, fn));
    return b;
  }

  // ---------------------------------------------------------------------
  // Status helpers

  var DELIVERABLE = ['queued', 'sent', 'notnow'];
  var DEVICE_STATUSES = [['', 'Any status'], ['enrolled', 'Enrolled'], ['pending', 'Enrolling'], ['unenrolling', 'Unenrolling'], ['unenrolled', 'Unenrolled']];

  function commandPill(status) {
    switch (status) {
      case 'queued': return pill('Queued', 'blue');
      case 'sent': return pill('Sent', 'blue');
      case 'acknowledged': return pill('Acknowledged', 'green');
      case 'error': return pill('Error', 'red');
      case 'notnow': return pill('NotNow', 'orange');
      case 'canceled': return pill('Canceled', 'gray');
    }
    return pill(status || 'Unknown', 'gray');
  }

  function deviceState(d, pending) {
    if (d.status === 'unenrolled') return ['Unenrolled', 'gray'];
    if (d.status === 'unenrolling') return ['Unenrolling', 'orange'];
    if (d.status === 'pending') return ['Enrolling', 'blue'];
    var seen = parseTime(d.last_seen_at);
    if (seen !== null && Date.now() - seen > 7 * 86400 * 1000) return ['Not seen 7d+', 'orange'];
    if (pending > 0) return ['Command pending', 'blue'];
    return ['Managed', 'green'];
  }

  function deviceName(d) { return d.device_name || d.serial_number || d.identifier || d.id; }
  function deviceUser(d) {
    if (d.windows && d.windows.enrolled_user) return d.windows.enrolled_user;
    return d.model || '';
  }

  function pendingByDevice(cmds) {
    var m = {};
    cmds.forEach(function (c) { m[c.device_id] = (m[c.device_id] || 0) + 1; });
    return m;
  }

  function fetchPending() {
    return get('/commands', { status: DELIVERABLE, limit: 500 }).then(function (d) {
      return { list: items(d), more: d && d.next_offset != null };
    }, function () { return { list: [], more: false, failed: true }; });
  }

  // ---------------------------------------------------------------------
  // Devices

  function viewDevices(ctx) {
    var platform = ctx.query.get('platform') || '';
    var search = ctx.query.get('search') || '';
    var status = ctx.query.get('status') || '';
    var limit = 100;

    return Promise.all([
      get('/devices', { platform: platform, search: search, status: status, limit: limit }),
      get('/devices', { limit: 500 }),
      fetchPending()
    ]).then(function (res) {
      var list = items(res[0]);
      var next = res[0] && res[0].next_offset;
      var all = items(res[1]);
      var pending = res[2];
      var byDev = pendingByDevice(pending.list);
      var more = res[1] && res[1].next_offset != null ? '+' : '';

      var stats = h('div', { class: 'stats' },
        stat('Enrolled', all.filter(function (d) { return d.status === 'enrolled'; }).length + more),
        stat('macOS', all.filter(function (d) { return d.platform === 'macos'; }).length + more),
        stat('Windows', all.filter(function (d) { return d.platform === 'windows'; }).length + more),
        stat('Commands pending', pending.failed ? '—' : pending.list.length + (pending.more ? '+' : '')));

      var searchInput = h('input', { type: 'search', placeholder: 'Name, serial or identifier', value: search, name: 'search' });
      var statusSel = select(DEVICE_STATUSES, status, { name: 'status' });
      statusSel.addEventListener('change', function () { go(platform, searchInput.value.trim()); });
      var form = h('form', { class: 'toolbar', role: 'search', onSubmit: function (ev) { ev.preventDefault(); go(platform, searchInput.value.trim()); } },
        h('label', { class: 'field field-grow' }, 'Search', searchInput),
        field('Status', statusSel),
        h('div', { class: 'segmented', role: 'group', 'aria-label': 'Platform' },
          [['', 'All'], ['macos', 'macOS'], ['windows', 'Windows']].map(function (p) {
            return button(p[1], function () { go(p[0], searchInput.value.trim()); }, '', { 'aria-pressed': platform === p[0] ? 'true' : 'false', 'data-plat': p[0] });
          })),
        h('button', { type: 'submit', class: 'sr-only' }, 'Search'));
      var timer = null;
      searchInput.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () { go(platform, searchInput.value.trim()); }, 400);
      });

      function go(p, s) {
        var q = new URLSearchParams();
        if (p) q.set('platform', p);
        if (s) q.set('search', s);
        if (statusSel.value) q.set('status', statusSel.value);
        var target = '#/devices' + (q.toString() ? '?' + q.toString() : '');
        if (location.hash === target) return;
        // Re-render in place and keep focus where the user is working.
        state.restoreFocus = document.activeElement === searchInput ? 'input[type="search"]'
          : document.activeElement === statusSel ? 'select[name="status"]' : '[data-plat="' + p + '"]';
        history.replaceState(null, '', target);
        render();
      }

      var tbody = [];
      function rowFor(d) {
        var st = deviceState(d, byDev[d.id] || 0);
        return h('tr', null,
          h('td', { class: 'primary-cell' },
            h('a', { href: '#/devices/' + enc(d.id), class: 'cell-title', text: deviceName(d) }),
            deviceUser(d) ? h('div', { class: 'cell-sub', text: deviceUser(d) }) : null),
          h('td', null, platformEl(d.platform)),
          h('td', { text: d.os_version || '—' }),
          h('td', { class: 'mono', text: d.serial_number || '—' }),
          h('td', null, timeEl(d.last_seen_at, true)),
          h('td', null, pill(st[0], st[1])));
      }
      list.forEach(function (d) { tbody.push(rowFor(d)); });
      var tbl = table('table-wide', 'Devices', ['Device', 'Platform', 'OS version', 'Serial', 'Last check-in', 'Status'], tbody,
        search || platform || status ? 'No devices match.' : 'No devices yet. Create an enrollment link to enroll the first one.');
      var wrap = h('div', { class: 'table-wrap' }, tbl);
      if (next != null) {
        var foot = h('div', { class: 'table-foot' });
        var offset = next;
        var moreBtn = actionButton('Load more', '', function () {
          return get('/devices', { platform: platform, search: search, status: status, limit: limit, offset: offset }).then(function (d) {
            var body = tbl.querySelector('tbody');
            items(d).forEach(function (x) { list.push(x); body.append(rowFor(x)); });
            offset = d.next_offset;
            if (offset == null) foot.remove();
          });
        });
        foot.append(moreBtn);
        wrap.append(foot);
      }

      ctx.mount(
        pageHead('Devices', 'Every enrolled Mac and Windows PC', [
          button('Export CSV', function () { exportCSV(list, byDev); }),
          h('a', { class: 'btn btn-primary', href: '#/enrollment' }, 'New enrollment link')
        ]),
        stats, form, wrap);
    });
  }

  function stat(label, value) {
    return h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-value', text: String(value) }));
  }

  function csvCell(v) {
    var s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // spreadsheet formula injection
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function exportCSV(list, byDev) {
    var rows = [['Device', 'Platform', 'Status', 'OS version', 'Serial', 'Model', 'Identifier', 'Last check-in', 'Enrolled']];
    list.forEach(function (d) {
      rows.push([deviceName(d), platformLabel(d.platform), deviceState(d, byDev[d.id] || 0)[0], d.os_version, d.serial_number,
        d.model, d.identifier, d.last_seen_at || '', d.enrolled_at || '']);
    });
    var csv = rows.map(function (r) { return r.map(csvCell).join(','); }).join('\r\n');
    var blob = new Blob([csv], { type: 'text/csv' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'devices.csv';
    document.body.append(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  // ---------------------------------------------------------------------
  // Device detail

  function viewDevice(ctx, id) {
    var did = enc(id);
    return get('/devices/' + did).then(function (d) {
      return Promise.all([
        get('/devices/' + did + '/inventory', { limit: 25 }).catch(function () { return { items: [] }; }),
        get('/devices/' + did + '/assignments').catch(function () { return { items: [] }; }),
        get('/devices/' + did + '/commands', { limit: 50 }),
        get('/profiles', { platform: d.platform, limit: 500 }).catch(function () { return { items: [] }; }),
        get('/audit', { action: 'command.queued', limit: 500 }).catch(function () { return { items: [] }; })
      ]).then(function (r) {
        renderDevice(ctx, d, items(r[0]), items(r[1]), items(r[2]), items(r[3]), items(r[4]));
      });
    });
  }

  function latest(snaps, key) {
    for (var i = 0; i < snaps.length; i++) {
      var v = snaps[i][key];
      if (v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length)) return v;
    }
    return undefined;
  }

  function renderDevice(ctx, d, snaps, assignments, cmds, profiles, audit) {
    var isMac = d.platform === 'macos';
    var enrolled = d.status === 'enrolled';
    var pendingCount = cmds.filter(function (c) { return DELIVERABLE.indexOf(c.status) >= 0; }).length;
    var st = deviceState(d, pendingCount);
    var queuedBy = {};
    audit.forEach(function (e) { if (e.target_type === 'command' && !queuedBy[e.target_id]) queuedBy[e.target_id] = e.actor; });
    var profileById = {};
    profiles.forEach(function (p) { profileById[p.id] = p; });

    var confirmSlot = h('div');

    function enqueue(req, label) {
      return api('POST', '/devices/' + enc(d.id) + '/commands', req).then(function () {
        toast((label || req.type) + ' queued');
        ctx.reload();
      });
    }

    function refreshInventory() {
      var types = isMac ? ['DeviceInformation', 'SecurityInfo', 'InstalledApplicationList', 'ProfileList'] : ['DeviceInformation'];
      return types.reduce(function (p, t) {
        return p.then(function () { return api('POST', '/devices/' + enc(d.id) + '/commands', { type: t }); });
      }, Promise.resolve()).then(function () { toast('Inventory refresh queued'); ctx.reload(); });
    }

    var noun = isMac ? 'Mac' : 'PC';
    var actions = [
      actionButton('Refresh inventory', '', refreshInventory, { disabled: !enrolled }),
      button('Restart', function () {
        openConfirm(confirmSlot, {
          title: 'Restart this ' + noun + '?',
          body: isMac ? 'The Mac restarts at its next check-in. Unsaved work may be lost.' : 'The PC restarts at its next management session. Unsaved work may be lost.',
          confirmLabel: 'Restart device',
          onConfirm: function () { return enqueue({ type: 'RestartDevice' }, 'Restart'); }
        });
      }, '', { disabled: !enrolled }),
      // Remote lock is macOS only: Windows has no lock command in this version.
      isMac ? button('Lock', function () {
        openConfirm(confirmSlot, {
          title: 'Lock this Mac?',
          body: 'The Mac locks at its next check-in and needs this PIN to unlock.',
          confirmLabel: 'Lock device',
          pin: true, message: true,
          onConfirm: function (v) { return enqueue({ type: 'DeviceLock', pin: v.pin, message: v.message }, 'Lock'); }
        });
      }, '', { disabled: !enrolled }) : button('Lock', null, '', {
        disabled: true, title: 'Remote lock is not supported for Windows devices in this version.',
        'aria-describedby': 'winlock-note'
      }),
      button('Erase', function () {
        openConfirm(confirmSlot, {
          title: 'Erase this ' + noun + '?',
          body: isMac ? 'This removes all data and settings from the device. It cannot be undone. The PIN is needed to unlock it after erase.'
            : 'This resets the PC and removes all data, apps and settings. It cannot be undone.',
          confirmLabel: 'Erase device', danger: true,
          pin: isMac,
          typeToConfirm: isMac ? deviceName(d) : 'ERASE',
          onConfirm: function (v) { return enqueue({ type: 'EraseDevice', pin: v.pin }, 'Erase'); }
        });
      }, 'btn-danger-outline', { disabled: !enrolled })
    ];

    var sub = [platformLabel(d.platform), d.os_version || null, d.serial_number ? 'Serial ' + d.serial_number : null, deviceUser(d) || null]
      .filter(Boolean).join(' · ');

    var head = h('div', { class: 'page-head' },
      h('div', null,
        h('div', { class: 'title-row' }, h('h1', { text: deviceName(d) }), pill(st[0], st[1])),
        h('p', { class: 'subtitle', text: sub })),
      h('div', { class: 'actions' }, actions));

    var notice = !enrolled ? h('p', { class: 'notice', text: d.status === 'pending'
      ? 'This device is still enrolling; commands can be sent once enrollment completes.'
      : d.status === 'unenrolling'
        ? 'Unenroll requested: the device was told to remove management and becomes unenrolled when it confirms (at its next check-in).'
        : 'This device is unenrolled; it no longer accepts commands.' }) : null;
    var winLockNote = !isMac ? h('p', { class: 'muted small', id: 'winlock-note',
      text: 'Remote lock is not supported for Windows devices in this version. Use Erase for a lost PC.' }) : null;

    // Inventory.
    var g = function (k) { return latest(snaps, k); };
    var model = g('model_name') ? g('model_name') + (g('model') ? ' (' + g('model') + ')' : '') : (d.model || '—');
    var storageFree = g('storage_free_bytes'), storageTotal = g('storage_total_bytes');
    var rows = [
      ['Model', model],
      ['OS', [g('os_name'), g('os_version') || d.os_version].filter(Boolean).join(' ') || '—'],
      ['OS build', g('build_version') || (d.apple && d.apple.build_version) || '—']
    ];
    var diskEnc = g('disk_encryption_enabled');
    if (isMac) {
      if (diskEnc === undefined) diskEnc = g('filevault_enabled');
      rows.push(['Disk encryption (FileVault)', onOff(diskEnc)], ['Firewall', onOff(g('firewall_enabled'))],
        ['SIP', onOff(g('sip_enabled'))]);
    } else {
      rows.push(['Disk encryption (BitLocker)', onOff(diskEnc)]);
      rows.push(['Manufacturer', g('manufacturer') || '—'],
        ['Edition', (d.windows && d.windows.os_edition) || '—'],
        ['Firmware', g('firmware_version') || '—']);
      if (g('memory_bytes')) rows.push(['Memory', fmtBytes(g('memory_bytes'))]);
    }
    rows.push(['Storage free', storageFree ? fmtBytes(storageFree) + (storageTotal ? ' of ' + fmtBytes(storageTotal) : '') : '—']);
    if (g('wifi_mac')) rows.push(['Wi-Fi MAC', g('wifi_mac')]);
    rows.push(['Enrolled', fmtDate(d.enrolled_at)], ['Last check-in', d.last_seen_at ? fmtAgo(d.last_seen_at) : 'Never'],
      ['Identifier', d.identifier || '—']);
    if (!isMac && d.windows && d.windows.enrolled_user) rows.push(['Enrolled user', d.windows.enrolled_user]);

    var dl = h('dl', { class: 'kv' }, rows.map(function (r) {
      return [h('dt', { text: r[0] }), h('dd', { class: r[0] === 'Identifier' ? 'mono' : null, text: r[1] })];
    }));
    var invCard = h('section', { class: 'card', 'aria-labelledby': 'inv-title' },
      h('h2', { id: 'inv-title', text: 'Inventory' }), dl,
      snaps.length ? h('p', { class: 'muted small', text: 'Last report ' + fmtAgo(snaps[0].collected_at) }) : h('p', { class: 'muted small', text: 'No inventory reported yet.' }),
      appsDetails(g('installed_apps')), profilesDetails(g('profiles')), extraDetails(snaps));

    // Profiles card.
    var assignedIds = {};
    assignments.forEach(function (a) { assignedIds[a.profile_id] = true; });
    var available = profiles.filter(function (p) { return !assignedIds[p.id]; });
    var assignSlot = h('div');
    var assignBtn = button('Assign profile', function () {
      clear(assignSlot);
      if (!available.length) { assignSlot.append(h('p', { class: 'muted', text: profiles.length ? 'Every ' + platformLabel(d.platform) + ' profile is already assigned.' : 'No ' + platformLabel(d.platform) + ' profiles yet. Create one under Profiles.' })); return; }
      var sel = select(available.map(function (p) { return [p.id, p.name]; }), available[0].id);
      var save = actionButton('Assign', 'btn-primary btn-small', function () {
        return api('PUT', '/profiles/' + enc(sel.value) + '/assignments/' + enc(d.id)).then(function () { toast('Profile assigned'); ctx.reload(); });
      });
      assignSlot.append(h('div', { class: 'toolbar' }, field('Profile', sel), save, button('Cancel', function () { clear(assignSlot); assignBtn.focus(); }, 'btn-small')));
      sel.focus();
    }, 'btn-primary');
    var profList = h('ul', { class: 'list' }, assignments.map(function (a) {
      var p = profileById[a.profile_id];
      var color = a.status === 'installed' ? 'text-green' : a.status === 'failed' ? 'text-red' : 'text-blue';
      var label = a.status === 'installed' ? 'Installed' : a.status === 'failed' ? 'Failed' : 'Queued';
      if (a.status === 'installed' && p && a.installed_version && a.installed_version < p.version) { label = 'Update queued'; color = 'text-blue'; }
      return h('li', null,
        h('a', { href: '#/profiles/' + enc(a.profile_id), text: p ? p.name : a.profile_id }),
        h('span', { class: 'list-actions' }, h('span', { class: color, text: label }),
          actionButton('Remove', 'btn-link', function () {
            if (!window.confirm('Remove "' + (p ? p.name : a.profile_id) + '" from this device?')) return null;
            return api('DELETE', '/profiles/' + enc(a.profile_id) + '/assignments/' + enc(d.id)).then(function () { toast('Profile unassigned'); ctx.reload(); });
          }, { 'aria-label': 'Remove ' + (p ? p.name : a.profile_id) })));
    }));
    var profCard = h('section', { class: 'card', 'aria-labelledby': 'prof-title' },
      h('div', { class: 'card-head' }, h('h2', { id: 'prof-title', text: 'Profiles' }), assignBtn),
      assignSlot,
      assignments.length ? profList : h('p', { class: 'muted', text: 'No profiles assigned.' }));

    // Command history.
    var histRows = cmds.map(function (c) {
      var canCancel = DELIVERABLE.indexOf(c.status) >= 0;
      return h('tr', null,
        h('td', { class: 'mono primary-cell' }, c.type, c.error_message ? h('div', { class: 'cell-sub text-red', text: c.error_message }) : null),
        h('td', { text: queuedBy[c.id] || '—' }),
        h('td', null, timeEl(c.created_at, true)),
        h('td', null, commandPill(c.status)),
        h('td', null, canCancel ? actionButton('Cancel', 'btn-link', function () {
          return api('POST', '/commands/' + enc(c.id) + '/cancel').then(function () { toast('Command canceled'); ctx.reload(); });
        }, { 'aria-label': 'Cancel ' + c.type }) : null));
    });
    var hist = h('section', { class: 'table-wrap', 'aria-labelledby': 'hist-title' },
      h('h2', { id: 'hist-title', text: 'Command history' }),
      table('table-mid', 'Command history', ['Command', 'Queued by', 'Queued', 'Status', h('span', { class: 'sr-only', text: 'Actions' })], histRows, 'No commands yet.'));

    // Management.
    var manage = h('section', { class: 'card', 'aria-labelledby': 'manage-title' },
      h('h2', { id: 'manage-title', text: 'Manage' }),
      h('div', { class: 'actions' },
        actionButton('Unenroll', 'btn-small', function () {
          if (!window.confirm('Unenroll ' + deviceName(d) + '? The device is told to remove management (managed profiles and settings are removed) at its next check-in. ' +
            'When it confirms it becomes unenrolled: pending commands are canceled and its certificates revoked.')) return null;
          return api('POST', '/devices/' + enc(d.id) + '/unenroll').then(function () { toast('Unenroll requested'); ctx.reload(); });
        }, { disabled: d.status === 'unenrolled' || d.status === 'unenrolling' }),
        actionButton('Allow re-enrollment', 'btn-small', function () {
          if (!window.confirm('Allow re-enrollment of ' + deviceName(d) + '? The next enrollment that presents this device\u2019s identifier (' +
            (d.identifier || d.id) + ') replaces its current certificate and takes over this device record. ' +
            'The approval is used once and expires after a limited time (24 hours by default). ' +
            'Only do this when you are re-enrolling this device yourself, e.g. after a reinstall.')) return null;
          return api('POST', '/devices/' + enc(d.id) + '/allow-reenroll').then(function (nd) {
            toast(nd && nd.reenroll_allowed_until ? 'Re-enrollment allowed until ' + fmtTime(nd.reenroll_allowed_until) : 'Re-enrollment allowed');
            ctx.reload();
          });
        }, { disabled: d.status === 'unenrolled' }),
        actionButton('Delete device', 'btn-small btn-danger-outline', function () {
          if (!window.confirm('Delete ' + deviceName(d) + ' and its history? It can enroll again later as a new device.')) return null;
          return api('DELETE', '/devices/' + enc(d.id)).then(function () { toast('Device deleted'); location.hash = '#/devices'; });
        })),
      h('p', { class: 'muted small', text: 'A device that is still enrolled cannot enroll again (for example after reinstalling macOS or resetting Windows) ' +
        'until you allow re-enrollment, so a leaked enrollment secret cannot take over an existing device.' }),
      d.reenroll_allowed_until ? h('p', { class: 'notice', text: 'Re-enrollment allowed until ' + fmtTime(d.reenroll_allowed_until) + '.' }) : null,
      d.status === 'unenrolling' && d.unenroll_requested_at ? h('p', { class: 'muted small', text: 'Unenroll requested ' + fmtAgo(d.unenroll_requested_at) + '.' }) : null);

    ctx.mount(h('a', { class: 'back-link', href: '#/devices' }, '← All devices'), head, notice, winLockNote, confirmSlot,
      h('div', { class: 'grid-2' }, invCard, profCard), hist, manage);
  }

  function appsDetails(apps) {
    if (!apps || !apps.length) return null;
    var filter = h('input', { type: 'search', class: 'input', placeholder: 'Filter apps', 'aria-label': 'Filter installed apps' });
    var body = h('tbody');
    function fill() {
      clear(body);
      var q = filter.value.trim().toLowerCase();
      apps.filter(function (a) { return !q || (a.name + ' ' + (a.identifier || '')).toLowerCase().indexOf(q) >= 0; }).slice(0, 500).forEach(function (a) {
        body.append(h('tr', null, h('td', { class: 'primary-cell' }, a.name, a.identifier ? h('div', { class: 'cell-sub', text: a.identifier }) : null),
          h('td', { text: a.short_version || a.version || '—' })));
      });
    }
    filter.addEventListener('input', fill);
    fill();
    return h('details', null, h('summary', null, 'Installed apps (' + apps.length + ')'),
      h('div', { class: 'table-inner' }, filter,
        h('table', null, h('thead', null, h('tr', null, h('th', { scope: 'col', text: 'App' }), h('th', { scope: 'col', text: 'Version' }))), body)));
  }

  function profilesDetails(list) {
    if (!list || !list.length) return null;
    return h('details', null, h('summary', null, 'Profiles reported by device (' + list.length + ')'),
      h('ul', { class: 'list' }, list.map(function (p) {
        return h('li', null, h('span', null, p.display_name || p.identifier, h('div', { class: 'cell-sub', text: p.identifier })),
          h('span', { class: 'muted small', text: p.is_managed ? 'Managed' : 'Unmanaged' }));
      })));
  }

  function extraDetails(snaps) {
    var merged = {};
    for (var i = snaps.length - 1; i >= 0; i--) {
      var e = snaps[i].extra || {};
      Object.keys(e).forEach(function (k) { merged[k] = e[k]; });
    }
    var keys = Object.keys(merged).sort();
    if (!keys.length) return null;
    return h('details', null, h('summary', null, 'All reported values (' + keys.length + ')'),
      h('dl', { class: 'kv' }, keys.map(function (k) {
        return [h('dt', { class: 'mono small', text: k }), h('dd', { class: 'mono small', text: merged[k] })];
      })));
  }

  // Inline confirmation panel (role=dialog) with optional PIN / message /
  // type-to-confirm fields.
  function openConfirm(slot, o) {
    clear(slot);
    var titleId = nextId('dlg');
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var pin = o.pin ? h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'off', placeholder: '000000', maxlength: '6', pattern: '[0-9]{6}', class: 'pin-input', required: true }) : null;
    var msg = o.message ? h('input', { type: 'text', maxlength: '200', placeholder: 'Optional, shown on the lock screen' }) : null;
    var typed = o.typeToConfirm ? h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false' }) : null;
    var prev = document.activeElement;
    function close() { clear(slot); if (prev && prev.focus) prev.focus(); }
    var ok = button(o.confirmLabel, null, o.danger ? 'btn-danger' : 'btn-primary');
    ok.addEventListener('click', busy(ok, function () {
      errEl.textContent = '';
      var v = {};
      if (pin) {
        v.pin = pin.value.trim();
        if (!/^[0-9]{6}$/.test(v.pin)) { errEl.textContent = 'Enter a 6-digit PIN.'; pin.focus(); return null; }
      }
      if (msg) v.message = msg.value.trim();
      if (typed && typed.value.trim() !== String(o.typeToConfirm).trim()) { errEl.textContent = 'Type ' + o.typeToConfirm + ' to confirm.'; typed.focus(); return null; }
      return o.onConfirm(v).then(function () { clear(slot); }, function (e) { errEl.textContent = errMsg(e); });
    }));
    var panel = h('div', { class: 'confirm' + (o.danger ? ' confirm-danger' : ''), role: 'dialog', 'aria-modal': 'false', 'aria-labelledby': titleId },
      h('h2', { id: titleId, text: o.title }),
      h('p', { text: o.body }),
      pin ? field('6-digit PIN', pin) : null,
      msg ? field('Message', msg) : null,
      typed ? field('Type ' + o.typeToConfirm + ' to confirm', typed) : null,
      errEl,
      h('div', { class: 'actions' }, ok, button('Cancel', close)));
    panel.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { ev.preventDefault(); close(); } });
    slot.append(panel);
    (pin || typed || ok).focus();
    panel.scrollIntoView({ block: 'nearest' });
  }

  // ---------------------------------------------------------------------
  // Profiles

  function viewProfiles(ctx) {
    var platform = ctx.query.get('platform') || '';
    return get('/profiles', { platform: platform, limit: 500 }).then(function (data) {
      var list = items(data);
      var rows = list.map(function (p) {
        return h('tr', null,
          h('td', { class: 'primary-cell' }, h('a', { class: 'cell-title', href: '#/profiles/' + enc(p.id), text: p.name }),
            p.description ? h('div', { class: 'cell-sub', text: p.description }) : null),
          h('td', null, platformEl(p.platform)),
          h('td', { class: p.platform === 'macos' ? 'mono' : null, text: p.platform === 'macos' ? (p.identifier || '—') : ((p.windows_items || []).length + ' settings') }),
          h('td', { text: 'v' + p.version }),
          h('td', null, timeEl(p.updated_at, true)));
      });
      ctx.mount(
        pageHead('Profiles', 'Configuration delivered to devices', [
          h('a', { class: 'btn', href: '#/profiles/new/windows' }, 'New Windows profile'),
          h('a', { class: 'btn btn-primary', href: '#/profiles/new/macos' }, 'New macOS profile')
        ]),
        h('div', { class: 'segmented', role: 'group', 'aria-label': 'Platform' },
          [['', 'All'], ['macos', 'macOS'], ['windows', 'Windows']].map(function (p) {
            return h('a', { class: 'btn', href: '#/profiles' + (p[0] ? '?platform=' + p[0] : ''), 'aria-pressed': platform === p[0] ? 'true' : 'false', role: 'button' }, p[1]);
          })),
        h('div', { class: 'table-wrap' }, table('table-mid', 'Profiles', ['Name', 'Platform', 'Identifier / settings', 'Version', 'Updated'], rows,
          'No profiles yet.')));
    });
  }

  function viewProfile(ctx, id) {
    return get('/profiles/' + enc(id)).then(function (p) {
      return Promise.all([
        get('/profiles/' + enc(id) + '/assignments'),
        get('/devices', { platform: p.platform, limit: 500 })
      ]).then(function (r) { renderProfile(ctx, p, items(r[0]), items(r[1])); });
    });
  }

  function renderProfile(ctx, p, assignments, devices) {
    var devById = {};
    devices.forEach(function (d) { devById[d.id] = d; });
    var assigned = {};
    assignments.forEach(function (a) { assigned[a.device_id] = a; });

    var info = [['Platform', platformLabel(p.platform)], ['Version', 'v' + p.version], ['Created', fmtTime(p.created_at)], ['Updated', fmtTime(p.updated_at)]];
    if (p.platform === 'macos') info.splice(1, 0, ['Identifier', p.identifier || '—']);
    var infoCard = h('section', { class: 'card', 'aria-labelledby': 'pinfo' }, h('h2', { id: 'pinfo', text: 'Details' }),
      h('dl', { class: 'kv' }, info.map(function (r) { return [h('dt', { text: r[0] }), h('dd', { text: r[1] })]; })),
      p.platform === 'windows' && (p.windows_items || []).length ? h('details', { open: true }, h('summary', null, 'Settings (' + p.windows_items.length + ')'),
        h('div', { class: 'table-inner' }, h('table', null,
          h('thead', null, h('tr', null, ['LocURI', 'Format', 'Value'].map(function (t) { return h('th', { scope: 'col', text: t }); }))),
          h('tbody', null, p.windows_items.map(function (it) {
            return h('tr', null, h('td', { class: 'mono', text: it.loc_uri }), h('td', { text: it.format }), h('td', { class: 'mono', text: it.data }));
          }))))) : null);

    var aRows = assignments.map(function (a) {
      var d = devById[a.device_id];
      var color = a.status === 'installed' ? 'green' : a.status === 'failed' ? 'red' : 'blue';
      return h('tr', null,
        h('td', { class: 'primary-cell' }, h('a', { href: '#/devices/' + enc(a.device_id), text: d ? deviceName(d) : a.device_id })),
        h('td', null, pill(a.status === 'pending' ? 'Queued' : a.status.charAt(0).toUpperCase() + a.status.slice(1), color)),
        h('td', { text: a.installed_version ? 'v' + a.installed_version : '—' }),
        h('td', null, actionButton('Unassign', 'btn-link', function () {
          return api('DELETE', '/profiles/' + enc(p.id) + '/assignments/' + enc(a.device_id)).then(function () { toast('Unassigned'); ctx.reload(); });
        }, { 'aria-label': 'Unassign ' + (d ? deviceName(d) : a.device_id) })));
    });

    var candidates = devices.filter(function (d) { return !assigned[d.id] && d.status !== 'unenrolled'; });
    var checks = candidates.map(function (d) {
      var cb = h('input', { type: 'checkbox', value: d.id });
      return { cb: cb, el: h('label', { class: 'check' }, cb, deviceName(d), d.status === 'pending' ? h('span', { class: 'muted small', text: ' (enrolling)' }) : null) };
    });
    var assignCard = h('section', { class: 'card', 'aria-labelledby': 'passign' },
      h('h2', { id: 'passign', text: 'Assign to devices' }),
      candidates.length ? h('fieldset', { class: 'items' }, h('legend', { class: 'sr-only', text: 'Devices' }), checks.map(function (c) { return c.el; })) :
        h('p', { class: 'muted', text: 'No other ' + platformLabel(p.platform) + ' devices to assign.' }),
      candidates.length ? h('div', { class: 'actions' }, actionButton('Assign selected', 'btn-primary', function () {
        var ids = checks.filter(function (c) { return c.cb.checked; }).map(function (c) { return c.cb.value; });
        if (!ids.length) { toast('Select at least one device', true); return null; }
        var failed = 0;
        return ids.reduce(function (pr, did) {
          return pr.then(function () { return api('PUT', '/profiles/' + enc(p.id) + '/assignments/' + enc(did)).catch(function () { failed++; }); });
        }, Promise.resolve()).then(function () {
          toast(failed ? failed + ' of ' + ids.length + ' assignments failed' : 'Assigned to ' + ids.length + ' device' + (ids.length > 1 ? 's' : ''), failed > 0);
          ctx.reload();
        });
      })) : null);

    ctx.mount(
      h('a', { class: 'back-link', href: '#/profiles' }, '← All profiles'),
      pageHead(p.name, p.description || null, [
        h('a', { class: 'btn', href: '#/profiles/' + enc(p.id) + '/edit' }, 'Edit'),
        actionButton('Delete', 'btn-danger-outline', function () {
          if (!window.confirm('Delete "' + p.name + '"? It is removed from ' + assignments.length + ' assigned device(s).')) return null;
          return api('DELETE', '/profiles/' + enc(p.id)).then(function () { toast('Profile deleted'); location.hash = '#/profiles'; });
        })
      ]),
      h('div', { class: 'grid-2' }, infoCard, assignCard),
      h('section', { class: 'table-wrap', 'aria-labelledby': 'passigned' }, h('h2', { id: 'passigned', text: 'Assigned devices' }),
        table('table-mid', 'Assigned devices', ['Device', 'Status', 'Installed', h('span', { class: 'sr-only', text: 'Actions' })], aRows, 'Not assigned to any device.')));
  }

  function viewProfileNew(ctx, platform) {
    renderProfileForm(ctx, { platform: platform, name: '', description: '', windows_items: [] }, true);
  }

  function viewProfileEdit(ctx, id) {
    return get('/profiles/' + enc(id)).then(function (p) { renderProfileForm(ctx, p, false); });
  }

  function arrayBufferToBase64(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }

  var FORMATS = [['int', 'int'], ['chr', 'chr'], ['bool', 'bool'], ['b64', 'b64'], ['xml', 'xml']];

  function renderProfileForm(ctx, p, isNew) {
    var isMac = p.platform === 'macos';
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var name = h('input', { type: 'text', required: true, maxlength: '200', value: p.name });
    var desc = h('input', { type: 'text', maxlength: '500', value: p.description || '' });
    var file = isMac ? h('input', { type: 'file', accept: '.mobileconfig,application/x-apple-aspen-config,application/xml', required: isNew }) : null;

    var itemsBox = h('div', { class: 'items' });
    var rowsState = [];
    function addRow(it) {
      it = it || { loc_uri: '', format: 'int', data: '', verb: 'Replace' };
      var n = rowsState.length + 1;
      var r = {
        loc: h('input', { type: 'text', class: 'mono', spellcheck: 'false', placeholder: './Device/Vendor/MSFT/Policy/Config/…', value: it.loc_uri }),
        fmt: select(FORMATS, it.format || 'chr'),
        val: h('input', { type: 'text', spellcheck: 'false', value: it.data || '' }),
        verb: select([['Replace', 'Replace'], ['Add', 'Add']], it.verb || 'Replace')
      };
      r.el = h('div', { class: 'item-row', role: 'group', 'aria-label': 'Setting ' + n },
        h('label', { class: 'field field-locuri' }, 'LocURI', r.loc),
        h('label', { class: 'field' }, 'Format', r.fmt),
        h('label', { class: 'field field-value' }, 'Value', r.val),
        h('label', { class: 'field' }, 'Verb', r.verb),
        button('Remove', function () {
          rowsState.splice(rowsState.indexOf(r), 1);
          r.el.remove();
          if (!rowsState.length) addRow();
        }, 'btn-small', { 'aria-label': 'Remove setting ' + n }));
      rowsState.push(r);
      itemsBox.append(r.el);
      return r;
    }
    if (!isMac) {
      (p.windows_items && p.windows_items.length ? p.windows_items : [null]).forEach(function (it) { addRow(it); });
    }

    function collect() {
      var body = { name: name.value.trim(), description: desc.value.trim(), platform: p.platform };
      if (!body.name) throw new Error('Enter a name.');
      if (isMac) {
        var f = file.files && file.files[0];
        if (!f) {
          if (isNew || !p.mobileconfig) throw new Error('Choose a .mobileconfig file.');
          body.mobileconfig = p.mobileconfig;
          return Promise.resolve(body);
        }
        if (f.size > 16 * 1024 * 1024) throw new Error('The profile is larger than 16 MB.');
        return f.arrayBuffer().then(function (buf) { body.mobileconfig = arrayBufferToBase64(buf); return body; });
      }
      body.windows_items = [];
      rowsState.forEach(function (r, i) {
        var loc = r.loc.value.trim(), val = r.val.value.trim(), fmt = r.fmt.value;
        if (!loc && !val) return;
        var where = 'Setting ' + (i + 1) + ': ';
        if (loc.indexOf('./') !== 0) throw new Error(where + 'LocURI must start with "./" (e.g. ./Device/Vendor/MSFT/…).');
        if (fmt === 'int' && !/^-?[0-9]+$/.test(val)) throw new Error(where + 'int values must be whole numbers.');
        if (fmt === 'bool' && val !== 'true' && val !== 'false') throw new Error(where + 'bool values must be true or false.');
        var item = { loc_uri: loc, format: fmt, data: val };
        if (r.verb.value !== 'Replace') item.verb = r.verb.value;
        body.windows_items.push(item);
      });
      if (!body.windows_items.length) throw new Error('Add at least one setting.');
      return Promise.resolve(body);
    }

    var submit = h('button', { type: 'submit', class: 'btn btn-primary' }, isNew ? 'Create profile' : 'Save changes');
    var form = h('form', { class: 'form card', novalidate: true },
      h('div', { class: 'form-row' }, field('Name', name), field('Description', desc)),
      isMac ? field(isNew ? '.mobileconfig file' : 'Replace .mobileconfig (optional)', file,
        'Upload a configuration profile exported from Apple Configurator or another tool. Signed profiles are accepted.') : null,
      !isMac ? h('fieldset', { class: 'items' }, h('legend', { class: 'section-title', text: 'Settings' }),
        h('p', { class: 'muted small', text: 'Each row sets one CSP node, e.g. ./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength (int 8).' }),
        itemsBox, h('div', null, button('Add setting', function () { addRow().loc.focus(); }, 'btn-small'))) : null,
      !isNew ? h('p', { class: 'muted small', text: 'Saving creates version ' + (p.version + 1) + ' and re-sends it to every assigned device.' }) : null,
      errEl,
      h('div', { class: 'actions' }, submit, h('a', { class: 'btn', href: isNew ? '#/profiles' : '#/profiles/' + enc(p.id) }, 'Cancel')));
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      if (submit.disabled) return;
      errEl.textContent = '';
      submit.disabled = true;
      Promise.resolve().then(collect).then(function (body) {
        return isNew ? api('POST', '/profiles', body) : api('PUT', '/profiles/' + enc(p.id), body);
      }).then(function (saved) {
        toast(isNew ? 'Profile created' : 'Profile saved');
        location.hash = '#/profiles/' + enc(saved && saved.id ? saved.id : p.id);
      }, function (e) { errEl.textContent = errMsg(e); }).then(function () { submit.disabled = false; });
    });

    ctx.mount(h('a', { class: 'back-link', href: isNew ? '#/profiles' : '#/profiles/' + enc(p.id) }, '← Back'),
      pageHead(isNew ? 'New ' + platformLabel(p.platform) + ' profile' : 'Edit ' + p.name,
        isMac ? 'Installed with the InstallProfile MDM command' : 'Delivered as OMA-DM Replace/Add operations'), form);
  }

  // ---------------------------------------------------------------------
  // Commands

  var COMMAND_TYPES = ['DeviceInformation', 'SecurityInfo', 'InstalledApplicationList', 'ProfileList', 'InstallProfile',
    'RemoveProfile', 'DeviceLock', 'EraseDevice', 'RestartDevice', 'Unenroll', 'WindowsRaw'];

  function viewCommands(ctx) {
    var status = ctx.query.get('status') || '';
    var type = ctx.query.get('type') || '';
    var limit = 100;
    return Promise.all([
      get('/commands', { status: status === 'pending' ? DELIVERABLE : status, type: type, limit: limit }),
      get('/devices', { limit: 500 }).catch(function () { return { items: [] }; })
    ]).then(function (r) {
      var list = items(r[0]);
      var next = r[0] && r[0].next_offset;
      var devById = {};
      items(r[1]).forEach(function (d) { devById[d.id] = d; });

      var statusSel = select([['', 'All statuses'], ['pending', 'Pending (queued, sent, NotNow)'], ['queued', 'Queued'], ['sent', 'Sent'],
        ['acknowledged', 'Acknowledged'], ['error', 'Error'], ['notnow', 'NotNow'], ['canceled', 'Canceled']], status);
      var typeSel = select([['', 'All types']].concat(COMMAND_TYPES.map(function (t) { return [t, t]; })), type);
      function apply() {
        var q = new URLSearchParams();
        if (statusSel.value) q.set('status', statusSel.value);
        if (typeSel.value) q.set('type', typeSel.value);
        location.hash = '#/commands' + (q.toString() ? '?' + q.toString() : '');
      }
      statusSel.addEventListener('change', apply);
      typeSel.addEventListener('change', apply);

      function rowFor(c) {
        var d = devById[c.device_id];
        return h('tr', null,
          h('td', { class: 'mono primary-cell' }, c.type, c.error_message ? h('div', { class: 'cell-sub text-red', text: c.error_message }) : null),
          h('td', null, h('a', { href: '#/devices/' + enc(c.device_id), text: d ? deviceName(d) : c.device_id }), h('div', { class: 'cell-sub' }, platformLabel(c.platform))),
          h('td', null, commandPill(c.status)),
          h('td', { text: String(c.attempts || 0) }),
          h('td', null, timeEl(c.created_at, true)),
          h('td', null, timeEl(c.completed_at, false)),
          h('td', null, DELIVERABLE.indexOf(c.status) >= 0 ? actionButton('Cancel', 'btn-link', function () {
            return api('POST', '/commands/' + enc(c.id) + '/cancel').then(function () { toast('Command canceled'); ctx.reload(); });
          }, { 'aria-label': 'Cancel ' + c.type }) : null));
      }
      var tbl = table('table-wide', 'Commands', ['Command', 'Device', 'Status', 'Attempts', 'Queued', 'Completed', h('span', { class: 'sr-only', text: 'Actions' })],
        list.map(rowFor), 'No commands match.');
      var wrap = h('div', { class: 'table-wrap' }, tbl);
      if (next != null) {
        var offset = next;
        var foot = h('div', { class: 'table-foot' }, actionButton('Load more', '', function () {
          return get('/commands', { status: status === 'pending' ? DELIVERABLE : status, type: type, limit: limit, offset: offset }).then(function (d) {
            items(d).forEach(function (c) { tbl.querySelector('tbody').append(rowFor(c)); });
            offset = d.next_offset;
            if (offset == null) foot.remove();
          });
        }));
        wrap.append(foot);
      }
      ctx.mount(pageHead('Commands', 'Queued and completed commands across all devices'),
        h('div', { class: 'toolbar' }, field('Status', statusSel), field('Type', typeSel)), wrap);
    });
  }

  // ---------------------------------------------------------------------
  // Enrollment

  function tokenState(t) {
    if (t.revoked_at) return ['Revoked', 'gray'];
    var exp = parseTime(t.expires_at);
    if (exp !== null && exp <= Date.now()) return ['Expired', 'orange'];
    if (t.max_uses > 0 && t.uses >= t.max_uses) return ['Used up', 'gray'];
    return ['Active', 'green'];
  }

  function viewEnrollment(ctx) {
    return Promise.all([loadInfo(), get('/enrollment-tokens', { limit: 500 })]).then(function (r) {
      var info = r[0] || {};
      var tokens = items(r[1]);
      var serverURL = info.server_url || location.origin;
      var host = '';
      try { host = new URL(serverURL).host; } catch (e) { host = serverURL; }

      var revealSlot = h('div', { 'aria-live': 'polite' });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var desc = h('input', { type: 'text', maxlength: '200', placeholder: 'e.g. Finance laptops' });
      var plat = select([['macos', 'macOS'], ['windows', 'Windows'], ['', 'Any platform']], 'macos');
      var uses = h('input', { type: 'number', min: '0', step: '1', value: '1', inputmode: 'numeric' });
      var days = h('input', { type: 'number', min: '0', step: '1', value: '7', inputmode: 'numeric' });
      var submit = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Create enrollment token');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Description', desc), field('Platform', plat)),
        h('div', { class: 'form-row' }, field('Maximum devices', uses, '0 = unlimited'), field('Expires after (days)', days, '0 = never')),
        errEl, h('div', null, submit));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        var maxUses = parseInt(uses.value, 10), d = parseInt(days.value, 10);
        if (isNaN(maxUses) || maxUses < 0) { errEl.textContent = 'Maximum devices must be 0 or more.'; uses.focus(); return; }
        if (isNaN(d) || d < 0) { errEl.textContent = 'Expiry must be 0 or more days.'; days.focus(); return; }
        var body = { description: desc.value.trim(), platform: plat.value, max_uses: maxUses };
        if (d > 0) body.expires_at = new Date(Date.now() + d * 86400 * 1000).toISOString();
        submit.disabled = true;
        api('POST', '/enrollment-tokens', body).then(function (res) {
          showEnrollment(revealSlot, res, host, info);
          desc.value = '';
          refreshTokens();
        }, function (e) { errEl.textContent = errMsg(e); }).then(function () { submit.disabled = false; });
      });

      var tokenWrap = h('div', { class: 'table-wrap' });
      function renderTokens(list) {
        clear(tokenWrap);
        tokenWrap.append(h('h2', { text: 'Enrollment tokens' }), table('table-wide', 'Enrollment tokens', ['Description', 'Platform', 'Uses', 'Expires', 'Last used', 'Status', h('span', { class: 'sr-only', text: 'Actions' })],
          list.map(function (t) {
            var s = tokenState(t);
            return h('tr', null,
              h('td', { class: 'primary-cell' }, t.description || h('span', { class: 'muted', text: 'No description' }), h('div', { class: 'cell-sub', text: 'Created ' + fmtDate(t.created_at) })),
              h('td', null, platformEl(t.platform)),
              h('td', { text: t.uses + ' / ' + (t.max_uses || '∞') }),
              h('td', { text: t.expires_at ? fmtTime(t.expires_at) : 'Never' }),
              h('td', null, timeEl(t.last_used_at, true)),
              h('td', null, pill(s[0], s[1])),
              h('td', null, !t.revoked_at ? actionButton('Revoke', 'btn-link', function () {
                if (!window.confirm('Revoke this enrollment token? Devices already enrolled stay enrolled.')) return null;
                return api('DELETE', '/enrollment-tokens/' + enc(t.id)).then(function () { toast('Token revoked'); refreshTokens(); });
              }, { 'aria-label': 'Revoke ' + (t.description || 'token') }) : null));
          }), 'No enrollment tokens yet.'));
      }
      function refreshTokens() {
        return get('/enrollment-tokens', { limit: 500 }).then(function (d) { renderTokens(items(d)); }, function (e) { toast(errMsg(e), true); });
      }
      renderTokens(tokens);

      var pushWarn = info.push_configured === false ? h('p', { class: 'warn', text: 'No APNs push certificate is configured, so Macs cannot enroll yet. See the README section “Apple push certificate”.' }) : null;

      ctx.mount(pageHead('Enrollment', 'Create a token, then enroll Macs with a profile download and PCs from Windows Settings'),
        pushWarn,
        h('section', { class: 'card', 'aria-labelledby': 'new-token' }, h('h2', { id: 'new-token', text: 'New enrollment token' }), form),
        revealSlot, tokenWrap);
    });
  }

  function showEnrollment(slot, res, host, info) {
    clear(slot);
    var t = res.token || {};
    var parts = [h('h2', { tabindex: '-1', text: 'Enrollment token created' }),
      h('p', { class: 'warn', text: 'The secret is shown only once. Copy what you need now.' }),
      h('div', null, h('div', { class: 'field-hint', text: 'Secret' }), secretBox(res.secret, 'Secret'))];
    if (res.apple_enroll_url && t.platform !== 'windows') {
      parts.push(h('div', null, h('h3', { class: 'section-title', text: 'macOS' }),
        h('ol', { class: 'steps' },
          h('li', null, 'On the Mac, open this link in Safari: ', h('a', { href: res.apple_enroll_url, rel: 'noopener noreferrer', text: 'Download enrollment profile' }), '.'),
          h('li', null, 'Open System Settings › General › Device Management (Profiles), select the downloaded profile and click Install.'),
          h('li', null, 'The Mac appears under Devices within a minute.')),
        secretBox(res.apple_enroll_url, 'Profile download link'),
        info && info.push_configured === false ? h('p', { class: 'warn', text: 'APNs is not configured: the profile download will fail until a push certificate is set.' }) : null));
    }
    if (t.platform !== 'macos') {
      parts.push(h('div', null, h('h3', { class: 'section-title', text: 'Windows' }),
        h('ol', { class: 'steps' },
          h('li', null, 'Open Settings › Accounts › Access work or school.'),
          h('li', null, 'Choose “Enroll only in device management”.'),
          h('li', null, 'Email address: any address, e.g. user@', emailDomain(host), '. If asked for a server address, enter ', h('code', { text: host }), '.'),
          h('li', null, 'When asked for credentials, enter any user name and the secret above as the password.')),
        h('div', { class: 'field-hint', text: 'Server address' }), secretBox(host, 'Server address'),
        res.windows_enroll_url ? h('p', { class: 'small' }, 'Or open this link on the PC: ', h('a', { href: res.windows_enroll_url, text: 'Start Windows enrollment' })) : null,
        h('p', { class: 'muted small', text: 'Automatic discovery from an email address needs a DNS name enterpriseenrollment.<your domain> pointing at this server.' })));
    }
    parts.push(h('div', null, button('Done', function () { clear(slot); })));
    var box = h('section', { class: 'reveal', 'aria-label': 'New enrollment token' }, parts);
    slot.append(box);
    box.querySelector('h2').focus();
  }

  // Best guess at the users' email domain: mdm.example.com -> example.com.
  function emailDomain(host) {
    var name = host.replace(/:\d+$/, '');
    if (/^[0-9.]+$/.test(name) || name.indexOf(':') >= 0) return 'example.com';
    var labels = name.split('.');
    return labels.length > 2 ? labels.slice(1).join('.') : name;
  }

  // ---------------------------------------------------------------------
  // Audit log

  function viewAudit(ctx) {
    var q = ctx.query;
    var filters = { action: q.get('action') || '', target_type: q.get('target_type') || '', actor: q.get('actor') || '', target_id: q.get('target_id') || '' };
    var limit = 100;
    // Resolve api:token:<id> actors to token names (bootstrap only).
    var names = loadInfo().then(function (info) {
      return info && info.can_manage_api_tokens ? get('/api-tokens', { limit: 500 }).then(items) : [];
    }).catch(function () { return []; });
    return Promise.all([get('/audit', Object.assign({ limit: limit }, filters)), names]).then(function (res) {
      var data = res[0];
      var tokenName = {};
      res[1].forEach(function (t) { tokenName['api:token:' + t.id] = t.name; });
      var list = items(data);
      var next = data && data.next_offset;
      var action = h('input', { type: 'text', value: filters.action, placeholder: 'e.g. command.queued' });
      var ttype = select([['', 'Any'], ['device', 'Device'], ['command', 'Command'], ['profile', 'Profile'], ['enrollment_token', 'Enrollment token'], ['api_token', 'API token']], filters.target_type);
      var actor = h('input', { type: 'text', value: filters.actor, placeholder: 'e.g. api:bootstrap' });
      var form = h('form', { class: 'toolbar', onSubmit: function (ev) {
        ev.preventDefault();
        var p = new URLSearchParams();
        if (action.value.trim()) p.set('action', action.value.trim());
        if (ttype.value) p.set('target_type', ttype.value);
        if (actor.value.trim()) p.set('actor', actor.value.trim());
        location.hash = '#/audit' + (p.toString() ? '?' + p.toString() : '');
      } }, field('Action', action), field('Target', ttype), field('Actor', actor), h('button', { type: 'submit', class: 'btn' }, 'Filter'));

      function targetEl(e) {
        if (e.target_type === 'device') return h('a', { href: '#/devices/' + enc(e.target_id), text: 'device ' + short(e.target_id) });
        if (e.target_type === 'profile') return h('a', { href: '#/profiles/' + enc(e.target_id), text: 'profile ' + short(e.target_id) });
        return h('span', { text: (e.target_type || '') + ' ' + short(e.target_id) });
      }
      function rowFor(e) {
        var det = e.details || {};
        return h('tr', null,
          h('td', { class: 'nowrap' }, timeEl(e.time, false)),
          h('td', null, e.actor || '—', tokenName[e.actor] ? h('div', { class: 'cell-sub', text: 'token “' + tokenName[e.actor] + '”' }) : null),
          h('td', { class: 'mono primary-cell', text: e.action }),
          h('td', null, targetEl(e)),
          h('td', null, Object.keys(det).sort().map(function (k) { return h('div', { class: 'cell-sub' }, h('span', { class: 'mono', text: k + '=' }), det[k]); })));
      }
      var tbl = table('table-wide', 'Audit log', ['Time', 'Actor', 'Action', 'Target', 'Details'], list.map(rowFor), 'No audit events match.');
      var wrap = h('div', { class: 'table-wrap' }, tbl);
      if (next != null) {
        var offset = next;
        var foot = h('div', { class: 'table-foot' }, actionButton('Load more', '', function () {
          return get('/audit', Object.assign({ limit: limit, offset: offset }, filters)).then(function (d) {
            items(d).forEach(function (e) { tbl.querySelector('tbody').append(rowFor(e)); });
            offset = d.next_offset;
            if (offset == null) foot.remove();
          });
        }));
        wrap.append(foot);
      }
      ctx.mount(pageHead('Audit log', 'Every change made by admins, API tokens and devices'), form, wrap);
    });
  }

  function short(id) { id = String(id || ''); return id.length > 12 ? id.slice(0, 8) + '…' : id; }

  // ---------------------------------------------------------------------
  // Settings

  function viewSettings(ctx) {
    return get('/info').then(function (info) {
      info = info || {};
      state.info = info;
      if (!info.can_manage_api_tokens) return [info, null];
      return get('/api-tokens', { limit: 500 }).then(function (t) { return [info, t]; });
    }).then(function (r) {
      var info = r[0];
      var tokens = items(r[1]);

      var infoCard = h('section', { class: 'card', 'aria-labelledby': 'srv' }, h('h2', { id: 'srv', text: 'Server' }),
        h('dl', { class: 'kv' },
          h('dt', { text: 'Version' }), h('dd', { text: info.version || '—' }),
          h('dt', { text: 'Server URL' }), h('dd', { class: 'mono', text: info.server_url || '—' }),
          h('dt', { text: 'Platforms' }), h('dd', { text: (info.platforms || []).map(platformLabel).join(', ') || '—' }),
          h('dt', { text: 'APNs push' }), h('dd', null, info.push_configured ? pill('Configured', 'green') : pill('Not configured', 'orange')),
          info.apns_topic ? [h('dt', { text: 'APNs topic' }), h('dd', { class: 'mono', text: info.apns_topic })] : null,
          h('dt', { text: 'Signed in as' }), h('dd', { class: 'mono', text: info.actor || '—' })));

      if (!info.can_manage_api_tokens) {
        ctx.mount(pageHead('Settings', 'Server information and admin API tokens'),
          infoCard,
          h('section', { class: 'card', 'aria-labelledby': 'api-only' }, h('h2', { id: 'api-only', text: 'API tokens' }),
            h('p', { class: 'notice', text: 'API tokens can only be created, listed and revoked when signed in with the bootstrap admin token (MDM_ADMIN_TOKEN). ' +
              'You are signed in with an API token.' })));
        return;
      }

      var revealSlot = h('div', { 'aria-live': 'polite' });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var name = h('input', { type: 'text', required: true, maxlength: '100', placeholder: 'e.g. ci-automation' });
      var days = h('input', { type: 'number', min: '1', max: '365', step: '1', value: '90', inputmode: 'numeric' });
      var submit = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Create API token');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Name', name), field('Expires after (days)', days, '1 to 365 days; API tokens always expire')), errEl, h('div', null, submit));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        var n = name.value.trim(), d = parseInt(days.value, 10);
        if (!n) { errEl.textContent = 'Enter a name.'; name.focus(); return; }
        if (n.toLowerCase() === 'bootstrap') { errEl.textContent = 'The name “bootstrap” is reserved.'; name.focus(); return; }
        if (isNaN(d) || d < 1 || d > 365) { errEl.textContent = 'Expiry must be between 1 and 365 days.'; days.focus(); return; }
        var body = { name: n, expires_at: new Date(Date.now() + d * 86400 * 1000).toISOString() };
        submit.disabled = true;
        api('POST', '/api-tokens', body).then(function (res) {
          clear(revealSlot);
          var box = h('section', { class: 'reveal', 'aria-label': 'New API token' },
            h('h2', { tabindex: '-1', text: 'API token “' + ((res.token && res.token.name) || n) + '” created' }),
            h('p', { class: 'warn', text: 'The token is shown only once. Store it in a password manager.' }),
            secretBox(res.secret, 'API token'),
            h('div', null, button('Done', function () { clear(revealSlot); })));
          revealSlot.append(box);
          box.querySelector('h2').focus();
          name.value = '';
          return get('/api-tokens', { limit: 500 }).then(function (dd) { renderTokens(items(dd)); });
        }, function (e) { errEl.textContent = errMsg(e); }).then(function () { submit.disabled = false; });
      });

      var tokenWrap = h('div', { class: 'table-wrap' });
      function renderTokens(list) {
        clear(tokenWrap);
        tokenWrap.append(h('h2', { text: 'API tokens' }),
          h('p', { class: 'muted small', text: 'API tokens can use every admin endpoint except API token management. In the audit log they appear as api:token:<id>.' }),
          table('table-wide', 'API tokens', ['Name', 'Prefix', 'Created', 'Last used', 'Expires', 'Status', h('span', { class: 'sr-only', text: 'Actions' })],
          list.map(function (t) {
            var exp = parseTime(t.expires_at);
            var s = t.revoked_at ? ['Revoked', 'gray'] : (exp !== null && exp <= Date.now()) ? ['Expired', 'orange'] : ['Active', 'green'];
            return h('tr', null,
              h('td', { class: 'primary-cell' }, h('span', { class: 'cell-title', text: t.name }), h('div', { class: 'cell-sub mono', text: 'api:token:' + t.id })),
              h('td', { class: 'mono', text: (t.prefix || '') + '…' }),
              h('td', { text: fmtDate(t.created_at) }),
              h('td', null, timeEl(t.last_used_at, true)),
              h('td', { text: t.expires_at ? fmtDate(t.expires_at) : 'Never' }),
              h('td', null, pill(s[0], s[1])),
              h('td', null, !t.revoked_at ? actionButton('Revoke', 'btn-link', function () {
                if (!window.confirm('Revoke API token "' + t.name + '"? Anything using it stops working immediately.')) return null;
                return api('DELETE', '/api-tokens/' + enc(t.id)).then(function () {
                  toast('Token revoked');
                  return get('/api-tokens', { limit: 500 }).then(function (dd) { renderTokens(items(dd)); });
                });
              }, { 'aria-label': 'Revoke ' + t.name }) : null));
          }), 'No API tokens yet.'));
      }
      renderTokens(tokens);

      ctx.mount(pageHead('Settings', 'Server information and admin API tokens'),
        infoCard,
        h('section', { class: 'card', 'aria-labelledby': 'new-api' }, h('h2', { id: 'new-api', text: 'New API token' }), form),
        revealSlot, tokenWrap);
    });
  }

  // ---------------------------------------------------------------------
  // Boot

  function boot() {
    setupLogin();
    window.addEventListener('hashchange', render);
    if (!sessionStorage.getItem(TOKEN_KEY)) { showLogin(''); return; }
    if (!location.hash || location.hash === '#' || location.hash === '#/') location.replace('#/devices');
    render();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
