// Ordinode Console: a small vanilla-JS single page app over /api/v1.
//
// Security rule for this file: untrusted data (anything that came from the
// API or from a device) is only ever inserted with textContent / DOM APIs
// through h() below — never with innerHTML. Links go through safeHref().
(function () {
  'use strict';

  var TOKEN_KEY = 'mdm.apiToken';
  var THEME_KEY = 'ordinode.theme';
  // Dark is the default; light is opt-in and remembered in this browser.
  function currentTheme() { try { return localStorage.getItem(THEME_KEY) === 'light' ? 'light' : 'dark'; } catch (e) { return 'dark'; } }
  function applyTheme(t) {
    if (t === 'light') document.documentElement.setAttribute('data-theme', 'light');
    else document.documentElement.removeAttribute('data-theme');
  }
  applyTheme(currentTheme());
  var PRODUCT = 'Ordinode Console';
  // The UI lives at <base>/ui/; the API at <base>/api/v1.
  var BASE = location.pathname.replace(/\/ui(\/.*)?$/, '/');
  var API = BASE + 'api/v1';

  // auth: null (signed out), 'session' (username/password, cookie) or
  // 'token' (API token kept in sessionStorage for this tab).
  var state = { info: null, route: 0, restoreFocus: null, flash: null, auth: null, loginPanel: 'password' };
  var READ_ONLY_TIP = 'Viewers have read-only access';
  var deviceTabs = [];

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

  // svg builds a small decorative icon (static markup only, never data).
  function svg(paths, size) {
    var NS = 'http://www.w3.org/2000/svg';
    var s = document.createElementNS(NS, 'svg');
    s.setAttribute('width', String(size || 24));
    s.setAttribute('height', String(size || 24));
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('fill', 'none');
    s.setAttribute('stroke', 'currentColor');
    s.setAttribute('stroke-width', '1.8');
    s.setAttribute('stroke-linecap', 'round');
    s.setAttribute('aria-hidden', 'true');
    s.setAttribute('focusable', 'false');
    paths.forEach(function (p) {
      var el = document.createElementNS(NS, p[0]);
      Object.keys(p[1]).forEach(function (k) { el.setAttribute(k, p[1][k]); });
      s.append(el);
    });
    return s;
  }
  var ICON_COMPUTER = [['rect', { x: '4', y: '5', width: '16', height: '11', rx: '1.5' }], ['path', { d: 'M2 19h20' }]];
  var ICON_SEARCH = [['circle', { cx: '11', cy: '11', r: '7' }], ['path', { d: 'm20 20-3.5-3.5' }]];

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

  // pill: a small label. Neutral (gray) unless a colour is given; keep red
  // and orange for real failures and action needed, at most one per row.
  function pill(text, color) { return h('span', { class: 'pill pill-' + (color || 'gray'), text: text }); }
  function statusText(text, color) { return h('span', { class: 'st st-' + color, text: text }); }

  function platformLabel(p) { return p === 'macos' ? 'macOS' : p === 'windows' ? 'Windows' : (p || 'Any'); }
  function dash() { return h('span', { class: 'muted', text: '—' }); }

  // table builds a dense data table. headers: strings or Nodes.
  function table(cls, caption, headers, rows, emptyText) {
    var thead = h('thead', null, h('tr', null, headers.map(function (t) {
      return t instanceof Node && t.tagName === 'TH' ? t : h('th', { scope: 'col' }, t);
    })));
    var tbody = h('tbody');
    if (!rows.length) {
      tbody.append(h('tr', null, h('td', { class: 'empty', colspan: headers.length, text: emptyText || 'Nothing here yet.' })));
    } else {
      rows.forEach(function (r) { tbody.append(r); });
    }
    return h('table', { class: 'tbl ' + (cls || '') }, caption ? h('caption', { class: 'sr-only', text: caption }) : null, thead, tbody);
  }

  function srOnly(text) { return h('span', { class: 'sr-only', text: text }); }

  // trunc shows long secondary text (emails, serials) on one line with an
  // ellipsis; the full value is in the tooltip.
  function trunc(text, cls) {
    var t = String(text == null ? '' : text);
    return h('div', { class: 'trunc ' + (cls || 'cell-sub'), title: t || null, text: t });
  }

  // tableCard wraps a table in the white card with an optional heading and
  // horizontal scrolling on narrow screens.
  function tableCard(title, tbl, extra, id) {
    var hid = id || nextId('tc');
    return h('section', { class: 'table-card', 'aria-labelledby': title ? hid : null },
      title ? h('h2', { id: hid, text: title }) : null,
      extra || null,
      h('div', { class: 'scroll-x' }, tbl));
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
    if (d < 86400 * 30) { var n = Math.floor(d / 86400); return n + (n === 1 ? ' day ago' : ' days ago'); }
    return fmtDate(s);
  }

  function timeEl(s, relative, never) {
    var t = parseTime(s);
    if (t === null) return h('span', { class: 'muted', text: relative ? (never || 'Never') : '—' });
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

  function onOff(b) { return b === true ? 'On' : b === false ? 'Off' : undefined; }
  function enabled(b) { return b === true ? 'Enabled' : b === false ? 'Disabled' : undefined; }
  function yesNo(b) { return b === true ? 'Yes' : b === false ? 'No' : undefined; }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }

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

  // api calls /api/v1. The console session travels in an HttpOnly cookie
  // (credentials: 'same-origin'); in API-token mode the token from this tab
  // is sent as a bearer header. Every request carries the CSRF header the
  // server requires for cookie-authenticated writes. token: use this bearer
  // token instead of the stored one. quiet: a 401 does not sign out (sign-in
  // and setup calls handle their own errors).
  function api(method, path, body, token, quiet) {
    var t = token || sessionStorage.getItem(TOKEN_KEY);
    var opts = { method: method, headers: { 'Accept': 'application/json', 'X-Requested-With': 'ordinode' }, cache: 'no-store', credentials: 'same-origin' };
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
          if (res.status === 401 && !token && !quiet && state.auth) {
            signOut(state.auth === 'token' ? 'Your token is invalid or has expired. Sign in again.' : 'Your session has ended. Sign in again.');
          }
          throw err;
        }
        return data;
      });
    });
  }

  function get(path, params) { return api('GET', path + qs(params)); }
  function items(data) { return (data && Array.isArray(data.items)) ? data.items : []; }
  function enc(s) { return encodeURIComponent(s); }
  function soft(p) { return p.catch(function () { return { items: [] }; }); }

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

  // signOut forgets the local credentials and shows the sign-in screen.
  // The server session (if any) is ended by signOutClicked.
  function signOut(message) {
    sessionStorage.removeItem(TOKEN_KEY);
    state.info = null;
    state.auth = null;
    if (openMenuClose) openMenuClose(false);
    clear(document.getElementById('user-slot'));
    document.getElementById('toast').hidden = true;
    showLogin(message || '');
  }

  function signOutClicked() {
    var wasSession = state.auth === 'session';
    var done = function () { signOut(''); };
    if (!wasSession) { done(); return; }
    api('POST', '/auth/logout', undefined, null, true).then(done, done);
  }

  // showLogin shows the sign-in screen: the first-admin setup while no
  // console user exists, otherwise the username/password form (or the API
  // token form when chosen).
  function showLogin(message) {
    document.getElementById('shell').hidden = true;
    document.getElementById('login').hidden = false;
    document.title = 'Sign in · ' + PRODUCT;
    showPanel(state.loginPanel, message);
    api('GET', '/auth/setup', undefined, null, true).then(function (st) {
      if (st && st.needs_setup && !state.auth && state.loginPanel !== 'token') showPanel('setup', message);
    }, function () {});
  }

  var PANELS = { password: ['login-form', 'login-username', 'login-error'], token: ['token-form', 'login-token', 'token-error'], setup: ['setup-form', 'setup-token', 'setup-error'] };

  function showPanel(name, message) {
    Object.keys(PANELS).forEach(function (k) {
      var form = document.getElementById(PANELS[k][0]);
      form.hidden = k !== name;
      if (k !== name) form.reset();
    });
    var p = PANELS[name];
    document.getElementById(p[2]).textContent = message || '';
    if (name === 'setup') document.title = 'Create the first admin account · ' + PRODUCT;
    var input = document.getElementById(p[1]);
    input.focus();
  }

  function showShell() {
    document.getElementById('login').hidden = true;
    document.getElementById('shell').hidden = false;
  }

  function actorLabel(actor) {
    var a = String(actor || '');
    var m = /^api:token:(.+)$/.exec(a);
    if (m) return 'API token ' + short(m[1]);
    m = /^user:(.+)$/.exec(a);
    if (m) {
      var me = state.info && state.info.user;
      if (me && me.id === m[1]) return me.display_name || me.username;
      return state.userNames && state.userNames[m[1]] ? state.userNames[m[1]] : 'User ' + short(m[1]);
    }
    if (/^device:/.test(a)) return 'Computer (automatic)';
    return a.replace(/^api:/, '') || 'unknown';
  }

  function roleLabel(r) { return r === 'admin' ? 'Admin' : r === 'viewer' ? 'Viewer' : (r || '—'); }

  // isViewer: the signed-in console user may only read.
  function isViewer() { return !!(state.info && state.info.role === 'viewer'); }

  // applyRole disables every write control ([data-write]) below root for
  // viewers, with a tooltip. The server enforces the same rule (403).
  function applyRole(root) {
    if (!isViewer() || !root) return;
    root.querySelectorAll('[data-write]').forEach(function (el) {
      el.setAttribute('title', READ_ONLY_TIP);
      el.setAttribute('aria-disabled', 'true');
      if (el.tagName === 'A') {
        el.removeAttribute('href');
        el.setAttribute('role', 'link');
      } else {
        el.disabled = true;
      }
      // A "+ New" toggle's form card is of no use to a viewer.
      var card = el.getAttribute('aria-controls') ? document.getElementById(el.getAttribute('aria-controls')) : null;
      if (card && card.tagName === 'SECTION') card.hidden = true;
    });
  }

  function updateUserChip() {
    var info = state.info || {};
    var slot = clear(document.getElementById('user-slot'));
    var u = info.user || null;
    var label = u ? (u.display_name || u.username) : actorLabel(info.actor);
    var initials = u ? label.split(/\s+/).map(function (w) { return w.charAt(0); }).join('').replace(/[^A-Za-z0-9]/g, '').slice(0, 2)
      : (/^API token/.test(label) ? 'AT' : label.replace(/[^A-Za-z0-9]/g, '').slice(0, 2));
    var who = u ? u.username + ' · ' + roleLabel(u.role) : (info.actor || 'unknown');
    var mb = menuButton([h('span', { class: 'avatar', 'aria-hidden': 'true', text: initials || '?' }),
      h('span', { class: 'user-name', text: label }), h('span', { class: 'user-caret', 'aria-hidden': 'true', text: '▾' })],
    'user-chip', function () {
      var list = [{ note: 'Signed in as ' + who }];
      if (u) list.push({ label: 'Change password', onSelect: function () { location.hash = '#/account'; } });
      else list.push({ label: 'Account', onSelect: function () { location.hash = '#/account'; } });
      list.push({ label: currentTheme() === 'dark' ? 'Light theme' : 'Dark theme', onSelect: function () {
        var t = currentTheme() === 'dark' ? 'light' : 'dark';
        try { localStorage.setItem(THEME_KEY, t); } catch (e) { /* storage blocked: applies until reload */ }
        applyTheme(t);
      } });
      list.push({ label: 'Sign out', onSelect: signOutClicked });
      return list;
    }, { right: true, 'aria-label': 'Account menu: ' + label, title: 'Signed in as ' + who, id: 'user-menu' });
    slot.append(mb);
  }

  // Sidebar links to pages that are empty on this server stay hidden until
  // they have data (cheap limit=1 list calls after sign-in). Their routes
  // still work by URL; the link shows while its page is open.
  var EMPTY_NAV = { profiles: '/profiles', commands: '/commands', enrollment: '/enrollment-tokens',
    findings: '/findings', catalog: '/catalog', remediations: '/remediations' };
  function navLink(section) { return document.querySelector('#sidebar a.nav-link[data-section="' + section + '"]'); }
  function syncNavLink(a) { a.hidden = a.getAttribute('data-empty') === 'true' && a.getAttribute('aria-current') !== 'page'; }
  function checkNavCount(section) {
    var a = navLink(section);
    function set(empty) {
      subnavEmpty[section] = empty;
      if (a) { a.setAttribute('data-empty', empty ? 'true' : 'false'); syncNavLink(a); }
    }
    api('GET', EMPTY_NAV[section] + qs({ limit: 1 }), undefined, null, true).then(function (d) {
      set(!items(d).length);
    }, function (e) {
      // 501: the feature is off on this server. Other errors: keep the link.
      set(isUnavailable(e));
    });
  }
  function checkEmptyNav() { Object.keys(EMPTY_NAV).forEach(checkNavCount); }

  // enter shows the console after a successful sign-in.
  function enter(auth) {
    state.auth = auth;
    state.info = null;
    state.loginPanel = auth === 'token' ? 'token' : 'password';
    showShell();
    checkEmptyNav();
    if (!location.hash || location.hash === '#' || location.hash === '#/') location.hash = '#/dashboard';
    else render();
  }

  function loginMessage(e) {
    if (e.status === 401) return 'Invalid username or password.';
    if (e.status === 429) return 'Too many sign-in attempts. Wait a few minutes and try again.';
    return errMsg(e);
  }

  function setupLogin() {
    // Username / password.
    var form = document.getElementById('login-form');
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var user = document.getElementById('login-username');
      var pw = document.getElementById('login-password');
      var errEl = document.getElementById('login-error');
      if (!user.value.trim()) { errEl.textContent = 'Enter your username.'; user.focus(); return; }
      if (!pw.value) { errEl.textContent = 'Enter your password.'; pw.focus(); return; }
      var btn = form.querySelector('button[type="submit"]');
      btn.disabled = true;
      errEl.textContent = '';
      api('POST', '/auth/login', { username: user.value.trim(), password: pw.value }, null, true).then(function () {
        pw.value = '';
        enter('session');
      }, function (e) {
        errEl.textContent = loginMessage(e);
        pw.value = '';
        pw.focus();
      }).then(function () { btn.disabled = false; });
    });

    // API token.
    var tform = document.getElementById('token-form');
    tform.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var input = document.getElementById('login-token');
      var errEl = document.getElementById('token-error');
      var token = input.value.trim();
      if (!token) { errEl.textContent = 'Paste an API token.'; input.focus(); return; }
      var btn = tform.querySelector('button[type="submit"]');
      btn.disabled = true;
      errEl.textContent = '';
      api('GET', '/info', undefined, token, true).then(function () {
        sessionStorage.setItem(TOKEN_KEY, token);
        input.value = '';
        enter('token');
      }, function (e) {
        errEl.textContent = e.status === 401 ? 'That token was not accepted.' : errMsg(e);
        input.focus();
      }).then(function () { btn.disabled = false; });
    });

    // First-admin setup.
    var sform = document.getElementById('setup-form');
    sform.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var tok = document.getElementById('setup-token');
      var user = document.getElementById('setup-username');
      var disp = document.getElementById('setup-display');
      var pw = document.getElementById('setup-password');
      var pw2 = document.getElementById('setup-confirm');
      var errEl = document.getElementById('setup-error');
      var username = user.value.trim().toLowerCase();
      var bad = function (msg, el) { errEl.textContent = msg; el.focus(); };
      if (!tok.value.trim()) return bad('Paste the bootstrap token (MDM_ADMIN_TOKEN).', tok);
      if (!USERNAME_RE.test(username)) return bad('The username must be 3–64 characters: a–z, 0–9 and . _ @ -', user);
      var pwErr = passwordProblem(pw.value, username);
      if (pwErr) return bad(pwErr, pw);
      if (pw.value !== pw2.value) return bad('The passwords do not match.', pw2);
      var btn = sform.querySelector('button[type="submit"]');
      btn.disabled = true;
      errEl.textContent = '';
      var creds = { username: username, password: pw.value };
      api('POST', '/auth/setup', { username: username, password: pw.value, display_name: disp.value.trim() }, tok.value.trim(), true).then(function () {
        tok.value = '';
        return api('POST', '/auth/login', creds, null, true).then(function () {
          toast('Admin account created');
          enter('session');
        });
      }, function (e) {
        if (e.status === 409) { state.loginPanel = 'password'; showPanel('password', 'The first admin account already exists. Sign in instead.'); return; }
        errEl.textContent = e.status === 401 ? 'That bootstrap token was not accepted.' : e.status === 403 ? 'Use the bootstrap token from MDM_ADMIN_TOKEN, not an API token.' : errMsg(e);
      }).then(function () { btn.disabled = false; pw.value = ''; pw2.value = ''; });
    });

    document.getElementById('use-token').addEventListener('click', function () { state.loginPanel = 'token'; showPanel('token'); });
    document.getElementById('setup-use-token').addEventListener('click', function () { state.loginPanel = 'token'; showPanel('token'); });
    document.getElementById('use-password').addEventListener('click', function () { state.loginPanel = 'password'; showLogin(''); });
  }

  var USERNAME_RE = /^[a-z0-9._@-]{3,64}$/;

  // passwordProblem mirrors the server's policy (core.ValidatePassword).
  function passwordProblem(pw, username) {
    var n = Array.from(pw).length;
    if (n < 12) return 'The password must be at least 12 characters.';
    if (n > 256) return 'The password must be at most 256 characters.';
    if (username && pw.trim().toLowerCase() === username.trim().toLowerCase()) return 'The password must not be the username.';
    return '';
  }

  function setNav(open) {
    var shell = document.getElementById('shell');
    var tgl = document.getElementById('menu-toggle');
    shell.classList.toggle('nav-open', open);
    document.getElementById('scrim').hidden = !open;
    tgl.setAttribute('aria-expanded', open ? 'true' : 'false');
    tgl.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
    if (open) {
      var first = document.querySelector('#sidebar a');
      if (first) first.focus();
    }
  }

  function setupShell() {
    var tgl = document.getElementById('menu-toggle');
    tgl.addEventListener('click', function () { setNav(tgl.getAttribute('aria-expanded') !== 'true'); });
    document.getElementById('scrim').addEventListener('click', function () { setNav(false); });
    document.getElementById('sidebar').addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && document.getElementById('shell').classList.contains('nav-open')) { setNav(false); tgl.focus(); }
    });
    // The skip link must not change the hash (it is the router).
    document.querySelector('.skip-link').addEventListener('click', function (ev) {
      ev.preventDefault();
      var main = document.getElementById('main');
      main.focus();
    });
    // Global search filters the computer inventory.
    var gs = document.getElementById('global-search');
    var gform = document.getElementById('global-search-form');
    var timer = null;
    function go() {
      var q = new URLSearchParams();
      var cur = currentPath();
      if (cur.path === '/devices') {
        ['platform', 'status', 'limit', 'sort', 'dir'].forEach(function (k) { if (cur.query.get(k)) q.set(k, cur.query.get(k)); });
      }
      if (gs.value.trim()) q.set('search', gs.value.trim());
      var target = '#/devices' + (q.toString() ? '?' + q.toString() : '');
      if (location.hash === target) return;
      if (cur.path === '/devices') { history.replaceState(null, '', target); render(); } else location.hash = target;
    }
    gform.addEventListener('submit', function (ev) { ev.preventDefault(); clearTimeout(timer); go(); });
    gs.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(go, 400);
    });
  }

  function loadInfo() {
    if (state.info) return Promise.resolve(state.info);
    return get('/info').then(function (i) { state.info = i; updateUserChip(); return i; });
  }

  // ---------------------------------------------------------------------
  // Router

  var routes = [
    [/^\/dashboard$/, viewDashboard, 'dashboard'],
    [/^\/devices$/, viewDevices, 'devices'],
    [/^\/devices\/([^/]+)$/, viewDevice, 'devices'],
    [/^\/profiles$/, viewProfiles, 'profiles'],
    [/^\/profiles\/new\/(macos|windows)$/, viewProfileNew, 'profiles'],
    [/^\/profiles\/([^/]+)\/edit$/, viewProfileEdit, 'profiles'],
    [/^\/profiles\/([^/]+)$/, viewProfile, 'profiles'],
    [/^\/commands$/, viewCommands, 'commands'],
    [/^\/enrollment$/, viewEnrollment, 'enrollment'],
    [/^\/audit$/, viewAudit, 'audit'],
    [/^\/settings$/, viewSettings, 'settings'],
    [/^\/settings\/users$/, viewUsers, 'users'],
    [/^\/account$/, viewAccount, 'account']
  ];

  function currentPath() {
    var hsh = location.hash.replace(/^#/, '');
    var q = hsh.indexOf('?');
    return { path: q >= 0 ? hsh.slice(0, q) : hsh, query: new URLSearchParams(q >= 0 ? hsh.slice(q + 1) : '') };
  }

  // setQuery rewrites the current hash's query without re-rendering.
  function setQuery(mut) {
    var cur = currentPath();
    mut(cur.query);
    var s = cur.query.toString();
    history.replaceState(null, '', '#' + cur.path + (s ? '?' + s : ''));
  }

  // Pages that are not in the sidebar live under a parent entry and are
  // reached through tabs at the top of the page (SUBNAV). PARENT says which
  // sidebar entry stays highlighted.
  var SUBNAV = {
    posture: [['posture', '#/posture', 'Overview'], ['explore', '#/posture/explore', 'Search'], ['rules', '#/posture/rules', 'Device rules']],
    'patch-tuesday': [['patch-tuesday', '#/patch-tuesday', 'Patch Tuesday'], ['findings', '#/findings', 'Findings'], ['catalog', '#/catalog', 'Patch catalog'], ['remediations', '#/remediations', 'Remediation drafts']],
    popups: [['popups', '#/popups', 'User popups'], ['notifications', '#/notifications', 'Patch notifications']],
    evidence: [['evidence', '#/reports/evidence', 'Evidence reports'], ['audit', '#/audit', 'Audit log']],
    sources: [['sources', '#/settings/sources', 'Integrations & sources'], ['agents', '#/agents', 'Agents'], ['agent-settings', '#/settings/agent', 'Agent settings'], ['enrollment', '#/enrollment', 'Enrollment invitations'], ['users', '#/settings/users', 'Users'], ['settings', '#/settings', 'API tokens']]
  };
  var PARENT = {};
  Object.keys(SUBNAV).forEach(function (k) { SUBNAV[k].forEach(function (t) { PARENT[t[0]] = k; }); });
  var subnavEmpty = {}; // tab section -> true when its list is empty on this server
  function subnav(section) {
    var tabs = SUBNAV[PARENT[section]];
    if (!tabs) return null;
    var nav = h('nav', { class: 'tabs subnav', 'aria-label': 'Section' });
    tabs.forEach(function (t) {
      if (subnavEmpty[t[0]] && t[0] !== section) return;
      var a = h('a', { class: 'tab', href: t[1], text: t[2] });
      if (t[0] === section) a.setAttribute('aria-current', 'page');
      nav.append(a);
    });
    return nav.children.length > 1 ? nav : null;
  }

  function render() {
    if (!state.auth) { showLogin(''); return; }
    showShell();
    if (state.info) updateUserChip();
    var cur = currentPath();
    var match = null, view = null, section = '', routeTitle = '';
    for (var i = 0; i < routes.length; i++) {
      var m = routes[i][0].exec(cur.path);
      if (m) { match = m; view = routes[i][1]; section = routes[i][2]; routeTitle = routes[i][3] || ''; break; }
    }
    if (!view) { location.replace('#/dashboard'); return; }
    document.querySelectorAll('#sidebar a[data-section]').forEach(function (a) {
      var sec = a.getAttribute('data-section');
      var was = a.getAttribute('aria-current') === 'page';
      if (sec === (PARENT[section] || section)) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
      if (EMPTY_NAV[sec]) {
        syncNavLink(a);
        // Leaving a page that was empty: it may have data now.
        if (was && sec !== section && a.getAttribute('data-empty') === 'true') checkNavCount(sec);
      }
    });
    if (document.getElementById('shell').classList.contains('nav-open')) setNav(false);
    var gs = document.getElementById('global-search');
    if (document.activeElement !== gs) gs.value = section === 'devices' && cur.path === '/devices' ? (cur.query.get('search') || '') : '';
    state.route += 1;
    var token = state.route;
    var main = clear(document.getElementById('main'));
    main.append(h('p', { class: 'loading', role: 'status', text: 'Loading…' }));
    var ctx = {
      main: main,
      query: cur.query,
      alive: function () { return token === state.route; },
      mount: function () {
        if (!ctx.alive()) return;
        clear(main);
        if (state.flash) { add(main, state.flash); state.flash = null; }
        var sn = subnav(section);
        if (sn) add(main, sn);
        for (var j = 0; j < arguments.length; j++) add(main, arguments[j]);
        applyRole(main);
        var h1 = main.querySelector('h1');
        if (h1) {
          h1.setAttribute('tabindex', '-1');
          document.title = h1.textContent + ' · ' + PRODUCT;
        }
        var sel = state.restoreFocus;
        state.restoreFocus = null;
        var target = sel ? main.querySelector(sel) : null;
        if (target) {
          target.focus();
          if (target.setSelectionRange && target.value) target.setSelectionRange(target.value.length, target.value.length);
        } else if (h1 && ctx.focus && document.activeElement !== gs) {
          h1.focus({ preventScroll: true });
        }
      },
      focus: true,
      reload: function () { if (ctx.alive()) { ctx.focus = false; view.apply(null, [ctx].concat(match.slice(1).map(decodeURIComponent))); } }
    };
    // The caller's role is known before a view renders (viewers get
    // read-only controls).
    loadInfo().then(function () {
      if (!ctx.alive()) return null;
      return view.apply(null, [ctx].concat(match.slice(1).map(decodeURIComponent)));
    }).catch(function (e) {
      if (!ctx.alive() || (e && e.status === 401)) return;
      if (e && e.status === 501) {
        ctx.mount(notAvailable(routeTitle || 'This page', e));
        return;
      }
      ctx.mount(pageHead(routeTitle || 'Something went wrong'),
        h('p', { class: 'error-box', role: 'alert', text: errMsg(e) }),
        h('div', null, button('Try again', function () { render(); })));
    });
  }

  // notAvailable is the page shown when the server answers 501: the feature
  // exists in the console but its service is not enabled (or not built yet)
  // on this server.
  function notAvailable(title, e) {
    return [pageHead(title),
      h('section', { class: 'card empty-card', role: 'status' },
        h('h2', { text: 'Not available yet' }),
        h('p', { class: 'muted', text: 'This server does not provide this feature yet (HTTP 501). It appears here automatically once the server is updated or the feature is enabled in its configuration.' }),
        e && e.message ? h('p', { class: 'muted small', text: 'Server message: ' + e.message }) : null,
        h('div', null, button('Try again', function () { render(); })))];
  }

  // isUnavailable: the API answered 501 (service not enabled / not built).
  function isUnavailable(e) { return !!(e && e.status === 501); }

  // download fetches an authenticated file (CSV, JSON) and saves it. A plain
  // link would not carry the API token in token mode.
  function download(path, filename) {
    var t = sessionStorage.getItem(TOKEN_KEY);
    var headers = { 'X-Requested-With': 'ordinode' };
    if (t) headers.Authorization = 'Bearer ' + t;
    return fetch(API + path, { headers: headers, cache: 'no-store', credentials: 'same-origin' }).catch(function () {
      throw new ApiError(0, 'network', 'Cannot reach the server.');
    }).then(function (res) {
      if (!res.ok) {
        return res.text().then(function (text) {
          var e = {};
          try { e = (JSON.parse(text) || {}).error || {}; } catch (x) { e = {}; }
          throw new ApiError(res.status, e.code || '', res.status === 501 ? 'Not available on this server yet.' : (e.message || 'Download failed (HTTP ' + res.status + ')'));
        });
      }
      var cd = res.headers.get('Content-Disposition') || '';
      var m = /filename="?([^";]+)"?/.exec(cd);
      return res.blob().then(function (blob) { saveBlob(blob, m ? m[1] : filename); });
    });
  }

  function saveBlob(blob, filename) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = String(filename || 'download').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_');
    document.body.append(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  function crumbs(parts) {
    var kids = [];
    parts.forEach(function (p, i) {
      if (i) kids.push(h('span', { class: 'sep', 'aria-hidden': 'true', text: '›' }));
      if (p[1] && i < parts.length - 1) kids.push(h('a', { href: p[1], text: p[0] }));
      else kids.push(h('span', { 'aria-current': i === parts.length - 1 ? 'page' : null, text: p[0] }));
    });
    return h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' }, kids);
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

  // actionButton runs a state-changing action (disabled for viewers).
  function actionButton(label, cls, fn, props) {
    var b = button(label, null, cls, Object.assign({ 'data-write': true }, props || {}));
    b.addEventListener('click', busy(b, fn));
    return b;
  }

  // menuButton is a button that opens a small menu (role=menu) of
  // actions. items: {label, onSelect, disabled, danger, note}.
  var openMenuClose = null;
  function menuButton(label, cls, itemsFn, props) {
    var menuId = nextId('menu');
    var bp = Object.assign({}, props || {});
    var right = bp.right;
    delete bp.right;
    var btn = button(label, null, cls, Object.assign({ 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-controls': menuId }, bp));
    var menu = h('div', { class: 'menu' + (right ? ' menu-right' : ''), role: 'menu', id: menuId, hidden: true, 'aria-label': bp['aria-label'] || label });
    var wrap = h('div', { class: 'menu-wrap' }, btn, menu);
    function close(focusBtn) {
      menu.hidden = true;
      btn.setAttribute('aria-expanded', 'false');
      document.removeEventListener('click', outside, true);
      if (openMenuClose === close) openMenuClose = null;
      if (focusBtn) btn.focus();
    }
    function outside(ev) { if (!wrap.contains(ev.target)) close(false); }
    function entries() { return Array.prototype.slice.call(menu.querySelectorAll('[role="menuitem"]')); }
    function open() {
      if (openMenuClose) openMenuClose(false);
      clear(menu);
      itemsFn().forEach(function (it) {
        if (it.note) { menu.append(h('div', { class: 'menu-note', text: it.note })); return; }
        var mi = h('button', { type: 'button', role: 'menuitem', tabindex: '-1', class: it.danger ? 'danger' : null,
          'aria-disabled': it.disabled ? 'true' : null, title: it.title || null, text: it.label });
        mi.addEventListener('click', function () {
          if (it.disabled) return;
          close(false);
          it.onSelect();
        });
        menu.append(mi);
      });
      menu.hidden = false;
      btn.setAttribute('aria-expanded', 'true');
      openMenuClose = close;
      document.addEventListener('click', outside, true);
      var first = entries()[0];
      if (first) first.focus();
    }
    btn.addEventListener('click', function () { if (menu.hidden) open(); else close(true); });
    btn.addEventListener('keydown', function (ev) {
      if ((ev.key === 'ArrowDown' || ev.key === 'Enter' || ev.key === ' ') && menu.hidden && !btn.disabled) { ev.preventDefault(); open(); }
    });
    menu.addEventListener('keydown', function (ev) {
      var list = entries();
      var i = list.indexOf(document.activeElement);
      if (ev.key === 'Escape') { ev.preventDefault(); close(true); }
      else if (ev.key === 'ArrowDown') { ev.preventDefault(); list[(i + 1) % list.length].focus(); }
      else if (ev.key === 'ArrowUp') { ev.preventDefault(); list[(i - 1 + list.length) % list.length].focus(); }
      else if (ev.key === 'Home') { ev.preventDefault(); list[0].focus(); }
      else if (ev.key === 'End') { ev.preventDefault(); list[list.length - 1].focus(); }
      else if (ev.key === 'Tab') { close(false); }
    });
    wrap.button = btn;
    return wrap;
  }

  // ---------------------------------------------------------------------
  // Status helpers

  var DELIVERABLE = ['queued', 'sent', 'notnow'];
  var DEVICE_STATUSES = [['', 'All statuses'], ['enrolled', 'Managed'], ['pending', 'Enrolling'], ['unenrolling', 'Unenrolling'], ['unenrolled', 'Unenrolled'], ['unmanaged', 'Agent only']];

  var COMMAND_LABELS = {
    DeviceInformation: 'Update inventory', SecurityInfo: 'Security info', InstalledApplicationList: 'Installed application list',
    ProfileList: 'Profile list', InstallProfile: 'Install configuration profile', RemoveProfile: 'Remove configuration profile',
    DeviceLock: 'Lock computer', EraseDevice: 'Wipe computer', RestartDevice: 'Restart computer', Unenroll: 'Remove MDM management',
    WindowsRaw: 'OMA-DM operations'
  };
  function commandLabel(t) { return COMMAND_LABELS[t] || t; }
  function commandCell(c) {
    return h('td', { class: 'wrap' }, h('span', { class: 'st', text: commandLabel(c.type) }),
      h('div', { class: 'cell-sub mono', text: c.type }),
      c.error_message ? h('div', { class: 'cell-sub text-red', text: c.error_message }) : null);
  }

  function commandStatus(status) {
    switch (status) {
      case 'queued': return statusText('Pending', 'orange');
      case 'sent': return statusText('Sent', 'blue');
      case 'acknowledged': return statusText('Completed', 'green');
      case 'error': return statusText('Failed', 'red');
      case 'notnow': return statusText('Not now', 'orange');
      case 'canceled': return statusText('Canceled', 'gray');
    }
    return statusText(status || 'Unknown', 'gray');
  }

  function managedState(d) {
    switch (d.status) {
      case 'enrolled': return ['Managed', 'green'];
      case 'pending': return ['Enrolling', 'orange'];
      case 'unenrolling': return ['Unenrolling', 'red'];
      case 'unenrolled': return ['Unenrolled', 'gray'];
      case 'unmanaged': return ['Agent only', 'gray'];
    }
    return [d.status || 'Unknown', 'gray'];
  }

  function seenClass(s) {
    var t = parseTime(s);
    if (t === null) return 'dot';
    var age = Date.now() - t;
    if (age < 86400 * 1000) return 'dot dot-ok';
    if (age < 7 * 86400 * 1000) return 'dot dot-warn';
    return 'dot dot-stale';
  }

  function deviceName(d) { return d.device_name || d.serial_number || d.identifier || d.id; }
  function deviceUser(d) { return (d.windows && d.windows.enrolled_user) || ''; }
  function encryptionName(p) { return p === 'macos' ? 'FileVault' : p === 'windows' ? 'BitLocker' : 'Disk encryption'; }

  function fetchPending() {
    return get('/commands', { status: DELIVERABLE, limit: 500 }).then(function (d) {
      return { list: items(d), more: d && d.next_offset != null };
    }, function () { return { list: [], more: false, failed: true }; });
  }

  // matchesSearch mirrors the server's device search (case-insensitive
  // substring of name, serial number and identifier).
  function matchesSearch(d, s) {
    if (!s) return true;
    s = s.toLowerCase();
    return [d.device_name, d.serial_number, d.identifier].some(function (v) { return String(v || '').toLowerCase().indexOf(s) >= 0; });
  }

  // ---------------------------------------------------------------------
  // Dashboard

  function viewDashboard(ctx) {
    return Promise.all([
      get('/devices', { limit: 500 }),
      fetchPending(),
      soft(get('/audit', { limit: 8 })),
      // Summary only (score, device count, top risks): a few KB, not the fleet.
      get('/posture/summary').catch(function () { return null; })
    ]).then(function (r) {
      var posture = r[3];
      var all = items(r[0]);
      var more = r[0] && r[0].next_offset != null;
      var plus = more ? '+' : '';
      var pending = r[1];
      var audit = items(r[2]);
      var now = Date.now();
      var count = function (f) { return all.filter(f).length; };
      var mac = count(function (d) { return d.platform === 'macos'; });
      var win = count(function (d) { return d.platform === 'windows'; });
      var managed = count(function (d) { return d.status === 'enrolled'; });
      var seen24 = count(function (d) { var t = parseTime(d.last_seen_at); return t !== null && now - t < 86400 * 1000; });
      var stale = count(function (d) { var t = parseTime(d.last_seen_at); return d.status === 'enrolled' && (t === null || now - t > 7 * 86400 * 1000); });

      var encSlot = h('section', { class: 'card', 'aria-labelledby': 'dash-enc' },
        h('h2', { id: 'dash-enc', text: 'Disk encryption' }), h('p', { class: 'muted', role: 'status', text: 'Loading inventory…' }));
      var encTile = h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: 'Disk encryption on' }),
        h('div', { class: 'stat-value', text: '…' }), h('div', { class: 'stat-sub', text: 'FileVault and BitLocker' }));

      var tiles = h('div', { class: 'stats' },
        statTile('Computers', all.length + plus, mac + plus + ' macOS · ' + win + plus + ' Windows', '#/devices'),
        statTile('Managed', managed + plus, 'Enrolled and accepting commands', '#/devices?status=enrolled'),
        statTile('Checked in (24 h)', seen24 + plus, stale ? stale + ' managed not seen for 7+ days' : 'Every managed computer seen within 7 days', null),
        statTile('Pending commands', pending.failed ? '—' : pending.list.length + (pending.more ? '+' : ''), 'Queued, sent or Not now', '#/commands?status=pending'),
        encTile,
        posture ? statTile('Posture score', posture.summary && posture.summary.score != null ? posture.summary.score + ' / 100' : '—',
          posture.summary && posture.summary.devices ? plural(posture.summary.devices, 'device') + ' across all sources' : 'No devices in any source yet', '#/posture') : null);
      var riskCard = null;
      if (posture) {
        var risks = (posture.top_risks || []).slice(0, 5);
        riskCard = h('section', { class: 'card', 'aria-labelledby': 'dash-risk' },
          h('div', { class: 'card-head' }, h('h2', { id: 'dash-risk', text: 'Top risks' }), h('a', { href: '#/posture', text: 'Open posture' })),
          risks.length ? h('ul', { class: 'bars' }, risks.map(function (rk) {
            var max = Math.max.apply(null, risks.map(function (x) { return x.count; }).concat([1]));
            var pct = Math.max(5, Math.round((rk.count / max) * 20) * 5);
            return h('li', { class: 'bar-row' }, h('a', { href: '#/posture?issue=' + enc(rk.id), text: rk.title }),
              h('span', { class: 'bar bar-' + sevColor(rk.severity), 'aria-hidden': 'true' }, h('span', { class: 'w' + pct })),
              h('span', { class: 'bar-num', text: String(rk.count) }));
          })) : h('p', { class: 'muted', text: 'No open risks.' }));
      }

      var total = all.length || 1;
      function bars(rows) {
        return h('ul', { class: 'bars' }, rows.map(function (b) {
          var pct = Math.round((b[1] / total) * 20) * 5;
          if (b[1] > 0 && pct === 0) pct = 5;
          return h('li', { class: 'bar-row' },
            b[2] ? h('a', { href: b[2], text: b[0] }) : h('span', { text: b[0] }),
            h('span', { class: 'bar ' + (b[3] || ''), 'aria-hidden': 'true' }, h('span', { class: 'w' + pct })),
            h('span', { class: 'bar-num', text: String(b[1]) }));
        }));
      }

      var platCard = h('section', { class: 'card', 'aria-labelledby': 'dash-plat' }, h('h2', { id: 'dash-plat', text: 'Computers by platform' }),
        all.length ? bars([['macOS', mac, '#/devices?platform=macos'], ['Windows', win, '#/devices?platform=windows']]) : emptyComputers());
      var statusCard = h('section', { class: 'card', 'aria-labelledby': 'dash-status' }, h('h2', { id: 'dash-status', text: 'Computers by status' }),
        all.length ? bars([
          ['Managed', managed, '#/devices?status=enrolled', 'bar-green'],
          ['Enrolling', count(function (d) { return d.status === 'pending'; }), '#/devices?status=pending', 'bar-orange'],
          ['Unenrolling', count(function (d) { return d.status === 'unenrolling'; }), '#/devices?status=unenrolling', 'bar-red'],
          ['Unenrolled', count(function (d) { return d.status === 'unenrolled'; }), '#/devices?status=unenrolled', 'bar-gray'],
          ['Agent only', count(function (d) { return d.status === 'unmanaged'; }), '#/devices?status=unmanaged', 'bar-gray']
        ]) : emptyComputers());

      var actCard = h('section', { class: 'table-card span-all', 'aria-labelledby': 'dash-act' },
        h('div', { class: 'card-head toolbar' }, h('h2', { id: 'dash-act', class: 'panel-title', text: 'Recent activity' }), h('a', { href: '#/audit', text: 'View audit log' })),
        h('div', { class: 'scroll-x' }, table('tbl-min-560', 'Recent activity', ['Time', 'Actor', 'Action', 'Target'], audit.map(function (e) {
          return h('tr', null, h('td', null, timeEl(e.time, true)), h('td', { text: actorLabel(e.actor) }),
            h('td', { class: 'mono' }, h('span', { class: 'st', text: e.action })), h('td', { text: (e.target_type || '').replace('_', ' ') + ' ' + short(e.target_id) }));
        }), 'No activity yet.')));

      ctx.mount(pageHead('Dashboard', more ? 'Counts cover the first 500 computers.' : null),
        tiles, h('div', { class: 'dash-grid' }, platCard, statusCard, encSlot, riskCard, actCard));

      // Disk encryption needs each computer's newest inventory: one call
      // per computer, capped so large fleets do not flood the server.
      var CAP = 100;
      var targets = all.filter(function (d) { return d.status !== 'unenrolled'; }).slice(0, CAP);
      var res = { macos: { on: 0, off: 0, unknown: 0 }, windows: { on: 0, off: 0, unknown: 0 } };
      var idx = 0;
      function worker() {
        if (idx >= targets.length || !ctx.alive()) return Promise.resolve();
        var d = targets[idx++];
        return get('/devices/' + enc(d.id) + '/inventory', { limit: 25 }).then(function (inv) {
          var snaps = items(inv);
          var v = latest(snaps, 'disk_encryption_enabled');
          if (v === undefined && d.platform === 'macos') v = latest(snaps, 'filevault_enabled');
          var bucket = res[d.platform] || res.windows;
          if (v === true) bucket.on++; else if (v === false) bucket.off++; else bucket.unknown++;
        }, function () { (res[d.platform] || res.windows).unknown++; }).then(worker);
      }
      var workers = [];
      for (var w = 0; w < 6; w++) workers.push(worker());
      return Promise.all(workers).then(function () {
        if (!ctx.alive()) return;
        var on = res.macos.on + res.windows.on, off = res.macos.off + res.windows.off;
        var unknown = res.macos.unknown + res.windows.unknown;
        encTile.querySelector('.stat-value').textContent = targets.length ? String(on) : '—';
        encTile.querySelector('.stat-sub').textContent = targets.length ? 'of ' + targets.length + ' computers' + (unknown ? ' (' + unknown + ' not reported)' : '') : 'No computers yet';
        total = targets.length || 1;
        clear(encSlot);
        encSlot.append(h('h2', { id: 'dash-enc', text: 'Disk encryption' }));
        if (!targets.length) { encSlot.append(emptyComputers()); return; }
        encSlot.append(bars([
          ['FileVault on', res.macos.on, null, 'bar-green'], ['FileVault off', res.macos.off, null, 'bar-red'],
          ['BitLocker on', res.windows.on, null, 'bar-green'], ['BitLocker off', res.windows.off, null, 'bar-red'],
          ['Not reported', unknown, null, 'bar-gray']
        ]));
        encSlot.append(h('p', { class: 'card-note', text: 'From each computer’s newest inventory report' +
          (all.length > targets.length && targets.length === CAP ? '; first ' + CAP + ' computers only.' : '; unenrolled computers excluded.') }));
      });
    });
  }

  // sevColor maps a severity / risk level to the console's status colours.
  function sevColor(s) {
    return s === 'critical' ? 'red' : s === 'high' ? 'orange' : s === 'medium' ? 'orange' : s === 'low' ? 'blue' : s === 'healthy' || s === 'none' ? 'green' : 'gray';
  }

  function emptyComputers() {
    return h('div', { class: 'empty-state' }, h('p', { text: 'No computers enrolled yet.' }),
      h('a', { class: 'btn btn-primary', href: '#/enrollment' }, '+ Enroll computer'));
  }

  function statTile(label, value, sub, href) {
    var kids = [h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-value', text: String(value) }), sub ? h('div', { class: 'stat-sub', text: sub }) : null];
    return href ? h('a', { class: 'stat', href: href }, kids) : h('div', { class: 'stat' }, kids);
  }

  // ---------------------------------------------------------------------
  // Computers inventory

  var DEVICE_COLUMNS = [
    { key: 'name', label: 'Computer name', val: function (d) { return deviceName(d).toLowerCase(); } },
    { key: 'platform', label: 'Platform', val: function (d) { return d.platform; } },
    { key: 'seen', label: 'Last check-in', val: function (d) { return parseTime(d.last_seen_at) || 0; } },
    { key: 'inv', label: 'Last inventory update', val: function (d, x) { return parseTime(x.lastInv[d.id]) || 0; } },
    { key: 'model', label: 'Model', val: function (d) { return (d.model || '').toLowerCase(); } },
    { key: 'os', label: 'OS version', val: function (d) { return d.os_version || ''; } },
    { key: 'serial', label: 'Serial number', val: function (d) { return d.serial_number || ''; } },
    { key: 'managed', label: 'Managed', val: function (d) { return managedState(d)[0]; } },
    { key: 'user', label: 'Username', val: function (d) { return deviceUser(d).toLowerCase(); } },
    { key: 'seenby', label: 'Seen by', val: function (d, x) { return (x.seenBy[d.id] || []).join(','); } }
  ];

  // SOURCE_LABELS names the posture sources (text only: no vendor logos).
  var SOURCE_LABELS = { mdm: 'Ordinode MDM', agent: 'Ordinode Agent', intune: 'Intune', jamf: 'Jamf', crowdstrike: 'CrowdStrike' };
  var SOURCE_SHORT = { mdm: 'MDM', agent: 'Agent', intune: 'Intune', jamf: 'Jamf', crowdstrike: 'CrowdStrike' };
  function sourceList(sources) {
    return ['mdm', 'agent', 'intune', 'jamf', 'crowdstrike'].filter(function (k) { return sources && sources[k]; });
  }

  function viewDevices(ctx) {
    var q = ctx.query;
    var platform = q.get('platform') || '';
    var search = q.get('search') || '';
    var status = q.get('status') || '';
    var limit = parseInt(q.get('limit'), 10);
    if ([25, 50, 100].indexOf(limit) < 0) limit = 50;
    var offset = Math.max(0, parseInt(q.get('offset'), 10) || 0);
    var sort = { key: q.get('sort') || 'name', dir: q.get('dir') === 'desc' ? 'desc' : 'asc' };

    return Promise.all([
      get('/devices', { platform: platform, search: search, status: status, limit: limit, offset: offset }),
      soft(get('/devices', { limit: 500 })),
      soft(get('/commands', { status: 'acknowledged', type: 'DeviceInformation', limit: 500 })),
      get('/posture').catch(function () { return null; })
    ]).then(function (res) {
      var seenBy = {};
      if (res[3]) (res[3].devices || []).forEach(function (fd) { if (fd.device_id) seenBy[fd.device_id] = sourceList(fd.sources); });
      var list = items(res[0]);
      var next = res[0] && res[0].next_offset;
      var all = items(res[1]);
      var allComplete = res[1] && res[1].next_offset == null && Array.isArray(res[1].items);
      // Newest acknowledged DeviceInformation per computer = last inventory update.
      var lastInv = {};
      items(res[2]).forEach(function (c) { if (!lastInv[c.device_id]) lastInv[c.device_id] = c.completed_at || c.updated_at; });
      var x = { lastInv: lastInv, seenBy: seenBy };

      var base = all.filter(function (d) { return (!status || d.status === status) && matchesSearch(d, search); });
      var counts = {
        '': base.length,
        macos: base.filter(function (d) { return d.platform === 'macos'; }).length,
        windows: base.filter(function (d) { return d.platform === 'windows'; }).length
      };
      var cplus = allComplete ? '' : '+';
      var total = allComplete ? counts[platform] : null;

      function go(changes, focusSel) {
        var nq = new URLSearchParams(q.toString());
        Object.keys(changes).forEach(function (k) { if (changes[k] === '' || changes[k] == null) nq.delete(k); else nq.set(k, changes[k]); });
        if (!('offset' in changes)) nq.delete('offset');
        var target = '#/devices' + (nq.toString() ? '?' + nq.toString() : '');
        if (location.hash === target) return;
        state.restoreFocus = focusSel || null;
        history.replaceState(null, '', target);
        render();
      }

      // Toolbar.
      var seg = h('div', { class: 'segmented', role: 'group', 'aria-label': 'Platform' },
        [['', 'All'], ['macos', 'macOS'], ['windows', 'Windows']].map(function (p) {
          return h('button', { type: 'button', 'aria-pressed': platform === p[0] ? 'true' : 'false', 'data-plat': p[0],
            onClick: function () { go({ platform: p[0] }, '[data-plat="' + p[0] + '"]'); } },
          p[1] + ' (' + counts[p[0]] + cplus + ')');
        }));
      var filterInput = h('input', { type: 'search', 'aria-label': 'Filter results', placeholder: 'Filter results', value: search, name: 'filter' });
      var ftimer = null;
      filterInput.addEventListener('input', function () {
        clearTimeout(ftimer);
        ftimer = setTimeout(function () { go({ search: filterInput.value.trim() }, 'input[name="filter"]'); }, 400);
      });
      filterInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { clearTimeout(ftimer); go({ search: filterInput.value.trim() }, 'input[name="filter"]'); } });
      var filterBox = h('label', { class: 'filter-box' }, svg(ICON_SEARCH, 14), filterInput);
      var statusSel = select(DEVICE_STATUSES, status, { name: 'status', 'aria-label': 'Status' });
      statusSel.addEventListener('change', function () { go({ status: statusSel.value }, 'select[name="status"]'); });

      var sel = {};
      var selCount = h('span', { class: 'sel-count', 'aria-live': 'polite', text: '0 selected' });
      var actionMenu = menuButton('Action ▾', '', function () {
        var chosen = selectedDevices();
        var macs = chosen.filter(function (d) { return d.platform === 'macos'; }).length;
        return [
          { label: 'Update inventory', onSelect: function () { massConfirm('refresh'); } },
          { label: 'Restart computers', onSelect: function () { massConfirm('restart'); } },
          // Windows lock through the agent is per computer only (no bulk / group lock until the
          // security review); this mass action stays the macOS MDM lock.
          { label: 'Lock computers (macOS only)', disabled: !macs, title: macs ? null : 'Select at least one Mac: remote lock is not supported for Windows.',
            onSelect: function () { massConfirm('lock'); } },
          { label: 'Wipe computers', danger: true, onSelect: function () { massConfirm('wipe'); } },
          { label: 'Unenroll', onSelect: function () { massConfirm('unenroll'); } }
        ];
      }, { disabled: true, 'aria-label': 'Mass actions for selected computers', 'data-write': true });
      var actionBtn = actionMenu.button;

      var shownTo = offset + list.length;
      var resultsEl = h('span', { class: 'grow' }, total != null ? [h('b', { text: String(total) }), ' ' + (total === 1 ? 'result' : 'results')] : [h('b', { text: String(shownTo) + (next != null ? '+' : '') }), ' results']);
      var toolbar = h('div', { class: 'toolbar' }, seg, filterBox, statusSel, selCount, actionMenu, resultsEl);

      // Table.
      var checkAll = h('input', { type: 'checkbox', 'aria-label': 'Select all computers on this page' });
      var headRow = h('tr', null, h('th', { scope: 'col', class: 'check' }, checkAll));
      DEVICE_COLUMNS.forEach(function (c) {
        headRow.append(h('th', { scope: 'col' },
          h('button', { type: 'button', class: 'sort-btn', 'data-sort': c.key, onClick: function () {
            sort = { key: c.key, dir: sort.key === c.key && sort.dir === 'asc' ? 'desc' : 'asc' };
            setQuery(function (sq) { sq.set('sort', sort.key); sq.set('dir', sort.dir); });
            redrawTable('[data-sort="' + c.key + '"]');
          } }, c.label)));
      });
      var tbody = h('tbody');
      var tbl = h('table', { class: 'tbl tbl-min-960' }, h('caption', { class: 'sr-only', text: 'Computers' }), h('thead', null, headRow), tbody);
      var tableBox = h('div', { class: 'scroll-x' }, tbl);

      function rowFor(d) {
        var st = managedState(d);
        var cb = h('input', { type: 'checkbox', 'aria-label': 'Select ' + deviceName(d), checked: !!sel[d.id] });
        var tr = h('tr', { class: sel[d.id] ? 'selected' : null },
          h('td', { class: 'check' }, cb),
          h('td', null, h('a', { class: 'name', href: '#/devices/' + enc(d.id), text: deviceName(d) })),
          h('td', { text: platformLabel(d.platform) }),
          h('td', null, h('span', { class: seenClass(d.last_seen_at), 'aria-hidden': 'true' }), timeEl(d.last_seen_at, true)),
          h('td', null, lastInv[d.id] ? timeEl(lastInv[d.id], true) : dash()),
          h('td', { class: 'wrap-sm' }, d.model || dash()),
          h('td', null, d.os_version || dash()),
          h('td', { class: 'mono td-trunc', title: d.serial_number || null }, d.serial_number || dash()),
          h('td', null, statusText(st[0], st[1])),
          h('td', { class: 'td-trunc', title: deviceUser(d) || null }, deviceUser(d) || dash()),
          h('td', null, seenBy[d.id] ? seenBy[d.id].map(function (k) { return SOURCE_SHORT[k]; }).join(' · ') : dash()));
        cb.addEventListener('change', function () {
          if (cb.checked) sel[d.id] = true; else delete sel[d.id];
          tr.className = cb.checked ? 'selected' : '';
          updateSel();
        });
        return tr;
      }
      function sorted() {
        var col = DEVICE_COLUMNS.filter(function (c) { return c.key === sort.key; })[0] || DEVICE_COLUMNS[0];
        var dir = sort.dir === 'desc' ? -1 : 1;
        return list.slice().sort(function (a, b) {
          var va = col.val(a, x), vb = col.val(b, x);
          if (va < vb) return -dir;
          if (va > vb) return dir;
          return 0;
        });
      }
      function redrawTable(focusSel) {
        var rows = sorted();
        clear(tbody);
        if (!rows.length) {
          var filtered = search || platform || status || offset;
          tbody.append(h('tr', null, h('td', { class: 'empty', colspan: DEVICE_COLUMNS.length + 1 },
            filtered ? 'No computers match these filters.' : 'No computers enrolled yet. Create an enrollment invitation to enroll the first one.')));
        } else rows.forEach(function (d) { tbody.append(rowFor(d)); });
        // Rebuild headers so the sort indicator follows.
        DEVICE_COLUMNS.forEach(function (c, i) {
          var th = headRow.children[i + 1];
          var active = sort.key === c.key;
          if (active) th.setAttribute('aria-sort', sort.dir === 'asc' ? 'ascending' : 'descending'); else th.removeAttribute('aria-sort');
          var b = th.firstChild;
          var ind = b.querySelector('.sort-ind');
          if (ind) ind.remove();
          if (active) b.append(h('span', { class: 'sort-ind', 'aria-hidden': 'true', text: sort.dir === 'asc' ? '▲' : '▼' }));
        });
        updateSel();
        if (focusSel) { var f = tbl.querySelector(focusSel); if (f) f.focus(); }
      }

      function selectedDevices() { return list.filter(function (d) { return sel[d.id]; }); }
      function updateSel() {
        var n = selectedDevices().length;
        selCount.textContent = n + ' selected';
        actionBtn.disabled = n === 0 || isViewer();
        actionBtn.classList.toggle('btn-active', n > 0);
        checkAll.checked = n > 0 && n === list.length;
        checkAll.indeterminate = n > 0 && n < list.length;
      }
      checkAll.addEventListener('change', function () {
        list.forEach(function (d) { if (checkAll.checked) sel[d.id] = true; else delete sel[d.id]; });
        tbody.querySelectorAll('input[type="checkbox"]').forEach(function (cb) { cb.checked = checkAll.checked; });
        tbody.querySelectorAll('tr').forEach(function (tr) { tr.className = checkAll.checked ? 'selected' : ''; });
        updateSel();
      });

      // Footer / pagination (API offset pagination).
      var limitSel = select([['25', '25'], ['50', '50'], ['100', '100']], String(limit), { 'aria-label': 'Rows per page', name: 'limit' });
      limitSel.addEventListener('change', function () { go({ limit: limitSel.value }, 'select[name="limit"]'); });
      var prev = button('‹', function () { go({ offset: offset - limit > 0 ? String(offset - limit) : '' }, '[data-page="prev"]'); }, '', { disabled: offset === 0, 'aria-label': 'Previous page', 'data-page': 'prev' });
      var nextBtn = button('›', function () { go({ offset: String(next) }, '[data-page="next"]'); }, '', { disabled: next == null, 'aria-label': 'Next page', 'data-page': 'next' });
      var showing = list.length ? 'Showing ' + (offset + 1) + '–' + shownTo + (total != null ? ' of ' + total : '') : 'Showing 0' + (total != null ? ' of ' + total : '');
      var foot = h('div', { class: 'table-foot' },
        h('span', null, showing, (offset > 0 || next != null) ? h('span', { class: 'muted', text: ' · sorting applies to this page' }) : null),
        h('div', { class: 'pager' }, h('label', { class: 'inline-field' }, 'Rows per page', limitSel), prev, nextBtn));

      var confirmSlot = h('div', { 'aria-live': 'polite' });

      // Mass actions: each selected computer gets the per-device action call.
      function massConfirm(kind) {
        var chosen = selectedDevices();
        if (!chosen.length) return;
        var macs = chosen.filter(function (d) { return d.platform === 'macos'; });
        var wins = chosen.length - macs.length;
        var n = plural(chosen.length, 'computer');
        var o;
        switch (kind) {
          case 'refresh':
            o = { title: 'Update inventory on ' + n + '?', body: 'Queues inventory commands; each computer reports at its next check-in.', confirmLabel: 'Update inventory',
              run: function (d) { return deviceAction(d, 'refresh'); } };
            break;
          case 'restart':
            o = { title: 'Restart ' + n + '?', body: 'Each computer restarts at its next check-in. Unsaved work may be lost.', confirmLabel: 'Restart',
              run: function (d) { return deviceAction(d, 'restart'); } };
            break;
          case 'lock':
            o = { title: 'Lock ' + plural(macs.length, 'Mac') + '?', confirmLabel: 'Lock', pin: true, message: true,
              body: 'Each Mac locks at its next check-in and needs this PIN to unlock.' + (wins ? ' ' + plural(wins, 'Windows computer') + ' will be skipped: remote lock is not supported for Windows in this version.' : ''),
              run: function (d, v) {
                if (d.platform !== 'macos') return Promise.reject(new Error('Skipped: remote lock is not supported for Windows.'));
                return deviceAction(d, 'lock', { pin: v.pin, message: v.message || undefined });
              } };
            break;
          case 'wipe':
            o = { title: 'Wipe ' + n + '?', confirmLabel: 'Wipe ' + n, danger: true, pin: macs.length > 0, pinLabel: '6-digit PIN (Macs)', typeToConfirm: 'ERASE',
              body: 'Erases all content and settings on every selected computer. This cannot be undone.' + (macs.length ? ' Macs need the PIN to unlock after the wipe.' : ''),
              run: function (d, v) { return deviceAction(d, 'wipe', d.platform === 'macos' ? { pin: v.pin } : undefined); } };
            break;
          case 'unenroll':
            o = { title: 'Unenroll ' + n + '?', confirmLabel: 'Unenroll',
              body: 'Each computer is told to remove management at its next check-in. When it confirms it becomes unenrolled: pending commands are canceled and its certificates revoked.',
              run: function (d) { return api('POST', '/devices/' + enc(d.id) + '/unenroll'); } };
            break;
        }
        var label = o.confirmLabel;
        o.onConfirm = function (v) {
          var results = [];
          return chosen.reduce(function (p, d) {
            return p.then(function () {
              return o.run(d, v).then(function () { results.push([d, true, '']); }, function (e) { results.push([d, false, errMsg(e)]); });
            });
          }, Promise.resolve()).then(function () {
            var ok = results.filter(function (r) { return r[1]; }).length;
            state.flash = h('section', { class: 'results', role: 'status', 'aria-label': label + ' results' },
              h('h3', { text: label + ': ' + ok + ' of ' + results.length + ' succeeded' }),
              h('ul', null, results.map(function (r) {
                return h('li', null, h('span', { class: r[1] ? 'text-green' : 'text-red', text: r[1] ? 'Queued' : 'Failed' }),
                  h('a', { href: '#/devices/' + enc(r[0].id), text: deviceName(r[0]) }), r[2] ? h('span', { class: 'muted', text: r[2] }) : null);
              })));
            toast(label + ': ' + ok + ' of ' + results.length + ' succeeded', ok < results.length);
            ctx.reload();
          });
        };
        openConfirm(confirmSlot, o);
      }

      redrawTable();
      var card = h('section', { class: 'table-card', 'aria-label': 'Computers' }, toolbar, tableBox, foot);
      ctx.mount(
        crumbs([['Computers'], ['Inventory']]),
        pageHead('Computers', null, [
          button('Export', function () { exportCSV(sorted(), lastInv); }),
          h('a', { class: 'btn btn-primary', href: '#/enrollment' }, '+ Enroll computer')
        ]),
        confirmSlot, card);
    });
  }

  // deviceAction calls the per-device action endpoints.
  function deviceAction(d, kind, body) {
    var id = enc(d.id);
    switch (kind) {
      case 'refresh': return api('POST', '/devices/' + id + '/actions/refresh-inventory');
      case 'restart': return api('POST', '/devices/' + id + '/actions/restart');
      case 'lock': return api('POST', '/devices/' + id + '/actions/lock', body);
      case 'wipe': return api('POST', '/devices/' + id + '/actions/wipe', body);
    }
    return Promise.reject(new Error('unknown action ' + kind));
  }

  function csvCell(v) {
    var s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // spreadsheet formula injection
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function exportCSV(list, lastInv) {
    var rows = [['Computer name', 'Platform', 'Managed', 'Last check-in', 'Last inventory update', 'Model', 'OS version', 'Serial number', 'Username', 'Identifier', 'Enrolled']];
    list.forEach(function (d) {
      rows.push([deviceName(d), platformLabel(d.platform), managedState(d)[0], d.last_seen_at || '', lastInv[d.id] || '', d.model, d.os_version,
        d.serial_number, deviceUser(d), d.identifier, d.enrolled_at || '']);
    });
    var csv = rows.map(function (r) { return r.map(csvCell).join(','); }).join('\r\n');
    var blob = new Blob([csv], { type: 'text/csv' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'computers.csv';
    document.body.append(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  // ---------------------------------------------------------------------
  // Computer record

  function viewDevice(ctx, id) {
    var did = enc(id);
    return get('/devices/' + did).then(function (d) {
      return Promise.all([
        soft(get('/devices/' + did + '/inventory', { limit: 25 })),
        soft(get('/devices/' + did + '/assignments')),
        get('/devices/' + did + '/commands', { limit: 50 }),
        soft(get('/profiles', { platform: d.platform, limit: 500 })),
        soft(get('/audit', { action: 'command.queued', limit: 500 })),
        soft(get('/devices/' + did + '/enrollments')),
        d.enrollment_token_id ? get('/enrollment-tokens/' + enc(d.enrollment_token_id)).catch(function () { return null; }) : Promise.resolve(null),
        // Windows: remote lock goes through the Ordinode Agent (null when there is none / feature off).
        d.platform === 'windows' ? get('/devices/' + did + '/agent').catch(function () { return null; }) : Promise.resolve(null),
        d.platform === 'windows' ? get('/devices/' + did + '/remote-lock').catch(function () { return null; }) : Promise.resolve(null)
      ]).then(function (r) {
        renderDevice(ctx, d, {
          snaps: items(r[0]), assignments: items(r[1]), cmds: items(r[2]), cmdNext: r[2] && r[2].next_offset,
          profiles: items(r[3]), audit: items(r[4]), enrollments: items(r[5]), token: r[6],
          agent: r[7] && r[7].status === 'active' ? r[7] : null, lock: r[8]
        });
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

  // kvGrid renders [label, value] pairs; empty values are dropped.
  function kvGrid(rows, cls) {
    return h('dl', { class: 'kv ' + (cls || '') }, rows.map(function (r) {
      return h('div', null, h('dt', { text: r[0] }), h('dd', { class: r[2] || null }, r[1]));
    }));
  }
  function present(rows) {
    return rows.filter(function (r) { return r[1] !== undefined && r[1] !== null && r[1] !== '' && r[1] !== '—'; });
  }

  function renderDevice(ctx, d, data) {
    var isMac = d.platform === 'macos';
    var enrolled = d.status === 'enrolled';
    var snaps = data.snaps, cmds = data.cmds;
    var st = managedState(d);
    var g = function (k) { return latest(snaps, k); };
    var queuedBy = {};
    data.audit.forEach(function (e) { if (e.target_type === 'command' && !queuedBy[e.target_id]) queuedBy[e.target_id] = e.actor; });
    var profileById = {};
    data.profiles.forEach(function (p) { profileById[p.id] = p; });
    var noun = isMac ? 'Mac' : 'PC';
    var name = deviceName(d);
    var q = ctx.query;

    // Header.
    var modelText = g('model_name') || d.model || '';
    var meta = [platformLabel(d.platform) + (d.os_version ? ' ' + d.os_version : ''), modelText || null].filter(Boolean);
    var metaEl = h('div', { class: 'record-meta' });
    meta.forEach(function (m, i) { if (i) metaEl.append(h('span', { class: 'sep', 'aria-hidden': 'true', text: '·' })); metaEl.append(m); });
    metaEl.append(h('span', { class: 'sep', 'aria-hidden': 'true', text: '·' }), statusText(st[0], st[1]),
      h('span', { class: 'sep', 'aria-hidden': 'true', text: '·' }), 'Last check-in ', timeEl(d.last_seen_at, true));
    var head = h('div', { class: 'record-head' }, h('span', { class: 'record-icon' }, svg(ICON_COMPUTER, 24)),
      h('div', null, h('h1', { text: name }), metaEl));

    // Tabs.
    var tabBtns = {}, panels = {};
    var TABS = [['inventory', 'Inventory'], ['management', 'Management'], ['history', 'History']];
    // Feature modules add record tabs (Posture, Patching, Agent). Their
    // panels are filled on first open.
    deviceTabs.forEach(function (t) {
      TABS.push([t.id, t.label]);
      var loaded = false;
      panels[t.id] = h('div', { role: 'tabpanel', id: 'panel-' + t.id, 'aria-labelledby': 'tab-' + t.id, class: 'mgmt', hidden: true });
      panels[t.id].load = function () {
        if (loaded) return;
        loaded = true;
        panels[t.id].append(h('p', { class: 'loading', role: 'status', text: 'Loading…' }));
        Promise.resolve().then(function () { return t.render(d, ctx); }).then(function (kids) {
          if (!ctx.alive()) return;
          clear(panels[t.id]);
          add(panels[t.id], kids);
          applyRole(panels[t.id]);
        }, function (e) {
          if (!ctx.alive()) return;
          clear(panels[t.id]);
          panels[t.id].append(isUnavailable(e) ? h('p', { class: 'notice', text: t.label + ' is not available on this server yet (HTTP 501).' })
            : h('p', { class: 'error-box', role: 'alert', text: errMsg(e) }));
        });
      };
    });
    var tab = q.get('tab');
    if (!TABS.some(function (t) { return t[0] === tab; })) tab = 'inventory';
    var tablist = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Record sections' });
    TABS.forEach(function (t) {
      var b = h('button', { type: 'button', role: 'tab', class: 'tab', id: 'tab-' + t[0], 'aria-controls': 'panel-' + t[0], text: t[1] });
      b.addEventListener('click', function () { selectTab(t[0], true); });
      tabBtns[t[0]] = b;
      tablist.append(b);
    });
    tablist.addEventListener('keydown', function (ev) { rovingKeys(ev, TABS.map(function (t) { return tabBtns[t[0]]; }), false); });
    function selectTab(name, focus) {
      tab = name;
      TABS.forEach(function (t) {
        var on = t[0] === name;
        tabBtns[t[0]].setAttribute('aria-selected', on ? 'true' : 'false');
        tabBtns[t[0]].setAttribute('tabindex', on ? '0' : '-1');
        panels[t[0]].hidden = !on;
        if (on && panels[t[0]].load) panels[t[0]].load();
      });
      setQuery(function (sq) { if (name === 'inventory') sq.delete('tab'); else sq.set('tab', name); });
      if (focus) tabBtns[name].focus();
    }

    // ---- Inventory tab ----
    var model = g('model_name') ? g('model_name') + (g('model') ? ' (' + g('model') + ')' : '') : (d.model || undefined);
    var diskEnc = g('disk_encryption_enabled');
    if (diskEnc === undefined && isMac) diskEnc = g('filevault_enabled');
    var free = g('storage_free_bytes'), totalB = g('storage_total_bytes');
    var apps = g('installed_apps') || [];
    var reported = g('profiles') || [];
    var tokenLabel = data.token ? (data.token.description || 'Invitation ' + short(data.token.id)) : (d.enrollment_token_id ? short(d.enrollment_token_id) : undefined);
    var extra = {};
    for (var i = snaps.length - 1; i >= 0; i--) {
      var ex = snaps[i].extra || {};
      Object.keys(ex).forEach(function (k) { extra[k] = ex[k]; });
    }
    var extraKeys = Object.keys(extra).sort();

    var cats = [
      { id: 'general', label: 'General', rows: present([
        ['Computer name', name], ['Platform', platformLabel(d.platform)], ['Managed', statusText(st[0], st[1])],
        ['Supervised', isMac ? yesNo(g('is_supervised')) : undefined],
        ['Last check-in', d.last_seen_at ? timeEl(d.last_seen_at, false) : 'Never'],
        ['Last inventory update', snaps.length ? timeEl(snaps[0].collected_at, false) : undefined],
        ['Enrolled', d.enrolled_at ? timeEl(d.enrolled_at, false) : undefined],
        ['Enrollment invitation', tokenLabel],
        ['Username', deviceUser(d) || undefined],
        ['Enrollment type', d.windows && d.windows.enrollment_type || undefined],
        [isMac ? (d.apple && !d.apple.udid && d.apple.enrollment_id ? 'Enrollment ID' : 'UDID') : 'Device ID', d.identifier, 'mono'],
        ['Ordinode ID', d.id, 'mono'],
        ['Re-enrollment allowed until', d.reenroll_allowed_until ? fmtTime(d.reenroll_allowed_until) : undefined],
        ['Unenroll requested', d.unenroll_requested_at ? fmtTime(d.unenroll_requested_at) : undefined]
      ]) },
      { id: 'hardware', label: 'Hardware', rows: present([
        ['Model', model], ['Model identifier', (d.apple && d.apple.product_name) || (isMac ? g('model') : undefined)],
        ['Manufacturer', g('manufacturer')], ['Serial number', g('serial_number') || d.serial_number, 'mono'],
        ['Hardware version', g('hardware_version')], ['Firmware version', g('firmware_version')],
        ['Memory', g('memory_bytes') ? fmtBytes(g('memory_bytes')) : undefined],
        ['Device type', d.windows && d.windows.device_type || undefined],
        ['Hardware ID', d.windows && d.windows.hw_dev_id || undefined, 'mono']
      ]) },
      { id: 'os', label: 'Operating System', rows: present([
        ['Name', g('os_name') || platformLabel(d.platform)], ['Version', g('os_version') || d.os_version],
        ['Build', g('build_version') || (d.apple && d.apple.build_version) || undefined],
        ['Edition', d.windows && d.windows.os_edition || undefined]
      ]) },
      { id: 'security', label: 'Security', rows: present([
        ['System Integrity Protection', enabled(g('sip_enabled'))], ['Firewall', onOff(g('firewall_enabled'))],
        ['Activation Lock', enabled(g('activation_lock_enabled'))], ['Passcode present', yesNo(g('passcode_present'))],
        ['Supervised', isMac ? undefined : yesNo(g('is_supervised'))]
      ]) },
      { id: 'storage', label: 'Storage', rows: present([
        ['Capacity', totalB ? fmtBytes(totalB) : undefined], ['Available', free ? fmtBytes(free) : undefined],
        ['Used', totalB && free !== undefined ? Math.round((1 - free / totalB) * 100) + '%' : undefined]
      ]) },
      { id: 'encryption', label: 'Disk Encryption', rows: present([[encryptionName(d.platform), onOff(diskEnc)]]) },
      { id: 'apps', label: 'Applications', rows: apps.length ? [['Installed apps', String(apps.length)], ['Last collected', timeEl(collectedAt(snaps, 'installed_apps'), false)]] : [],
        extra: function () { return appsTable(apps); } },
      { id: 'profiles', label: 'Configuration Profiles', always: true, rows: [], extra: function () { return profilesPanel(); } },
      { id: 'network', label: 'Network', rows: present([
        ['Wi-Fi MAC address', g('wifi_mac'), 'mono'], ['Bluetooth MAC address', g('bluetooth_mac'), 'mono'],
        ['Ethernet MAC addresses', (g('ethernet_macs') || []).join(', ') || undefined, 'mono']
      ]) },
      { id: 'reported', label: 'All reported values', rows: [], hidden: !extraKeys.length,
        extra: function () { return kvGrid(extraKeys.map(function (k) { return [k, extra[k], 'mono']; }), 'kv-1'); } }
    ].filter(function (c) { return !c.hidden && (c.always || c.rows.length || (c.extra && c.id !== 'apps') || (c.id === 'apps' && apps.length)); });

    var cat = q.get('cat');
    if (!cats.some(function (c) { return c.id === cat; })) cat = cats[0].id;
    var catBtns = [];
    var catList = h('div', { class: 'cats', role: 'tablist', 'aria-orientation': 'vertical', 'aria-label': 'Inventory categories' });
    var catPanel = h('div', { class: 'cat-panel', role: 'tabpanel', tabindex: '0' });
    cats.forEach(function (c) {
      var b = h('button', { type: 'button', role: 'tab', class: 'cat', id: 'cat-' + c.id, 'aria-controls': 'cat-panel', text: c.label });
      b.addEventListener('click', function () { selectCat(c.id, true); });
      catBtns.push(b);
      catList.append(b);
    });
    catPanel.id = 'cat-panel';
    catList.addEventListener('keydown', function (ev) { rovingKeys(ev, catBtns, true); });
    function selectCat(id, focus) {
      cat = id;
      var c = cats.filter(function (x) { return x.id === id; })[0];
      cats.forEach(function (x, i) {
        catBtns[i].setAttribute('aria-selected', x.id === id ? 'true' : 'false');
        catBtns[i].setAttribute('tabindex', x.id === id ? '0' : '-1');
      });
      catPanel.setAttribute('aria-labelledby', 'cat-' + id);
      clear(catPanel);
      catPanel.append(h('h2', { text: c.label }));
      if (c.rows.length) catPanel.append(kvGrid(c.rows));
      if (c.extra) add(catPanel, c.extra());
      if (!c.rows.length && !c.extra) catPanel.append(h('p', { class: 'muted', text: 'Not reported yet.' }));
      setQuery(function (sq) { if (id === cats[0].id) sq.delete('cat'); else sq.set('cat', id); });
      if (focus) catBtns[cats.indexOf(c)].focus();
    }
    var invNote = !snaps.length ? h('p', { class: 'notice', text: 'No inventory reported yet. Use Management › Update inventory to request it.' }) : null;
    panels.inventory = h('div', { role: 'tabpanel', id: 'panel-inventory', 'aria-labelledby': 'tab-inventory', class: 'mgmt' },
      invNote, h('section', { class: 'inv', 'aria-label': 'Inventory' }, catList, catPanel));

    function collectedAt(list, key) {
      for (var j = 0; j < list.length; j++) { var v = list[j][key]; if (v && (!Array.isArray(v) || v.length)) return list[j].collected_at; }
      return null;
    }

    // Configuration profiles: assigned (with assign/remove) + reported by the device.
    function profilesPanel() {
      var assignments = data.assignments;
      var assignedIds = {};
      assignments.forEach(function (a) { assignedIds[a.profile_id] = true; });
      var available = data.profiles.filter(function (p) { return !assignedIds[p.id]; });
      var assignSlot = h('div');
      var assignBtn = button('+ Assign profile', function () {
        clear(assignSlot);
        if (!available.length) {
          assignSlot.append(h('p', { class: 'muted', text: data.profiles.length ? 'Every ' + platformLabel(d.platform) + ' profile is already assigned.' : 'No ' + platformLabel(d.platform) + ' profiles yet. Create one under Configuration profiles.' }));
          return;
        }
        var s = select(available.map(function (p) { return [p.id, p.name]; }), available[0].id);
        var save = actionButton('Assign', 'btn-primary btn-small', function () {
          return api('PUT', '/profiles/' + enc(s.value) + '/assignments/' + enc(d.id)).then(function () { toast('Profile assigned'); ctx.reload(); });
        });
        assignSlot.append(h('div', { class: 'actions' }, field('Profile', s), save, button('Cancel', function () { clear(assignSlot); assignBtn.focus(); }, 'btn-small')));
        s.focus();
      }, 'btn-small', { 'data-write': true });
      var rows = assignments.map(function (a) {
        var p = profileById[a.profile_id];
        var color = a.status === 'installed' ? 'green' : a.status === 'failed' ? 'red' : 'orange';
        var label = a.status === 'installed' ? 'Installed' : a.status === 'failed' ? 'Failed' : 'Pending';
        if (a.status === 'installed' && p && a.installed_version && a.installed_version < p.version) { label = 'Update pending'; color = 'orange'; }
        var pname = p ? p.name : a.profile_id;
        return h('tr', null,
          h('td', null, h('a', { class: 'name', href: '#/profiles/' + enc(a.profile_id), text: pname })),
          h('td', null, statusText(label, color)),
          h('td', { text: a.installed_version ? 'v' + a.installed_version : '—' }),
          h('td', { class: 'right' }, actionButton('Remove', 'btn-link', function () {
            if (!window.confirm('Remove "' + pname + '" from this computer?')) return null;
            return api('DELETE', '/profiles/' + enc(a.profile_id) + '/assignments/' + enc(d.id)).then(function () { toast('Profile removed'); ctx.reload(); });
          }, { 'aria-label': 'Remove ' + pname })));
      });
      return [
        h('div', { class: 'card-head' }, h('h3', { text: 'Assigned by Ordinode' }), assignBtn),
        assignSlot,
        h('div', { class: 'inner-table' }, table('tbl-min-560', 'Assigned profiles', ['Profile', 'Status', 'Installed version', srOnly('Actions')], rows, 'No profiles assigned.')),
        reported.length ? [h('h3', { text: 'Reported by the computer (' + reported.length + ')' }),
          h('div', { class: 'inner-table' }, table('tbl-min-560', 'Profiles reported by the computer', ['Name', 'Identifier', 'Managed'], reported.map(function (p) {
            return h('tr', null, h('td', { text: p.display_name || p.identifier }), h('td', { class: 'mono', text: p.identifier }), h('td', { text: p.is_managed ? 'Yes' : 'No' }));
          })))] : null
      ];
    }

    // ---- Management tab ----
    var confirmSlot = h('div', { 'aria-live': 'polite' });
    function done(label) { return function () { toast(label); ctx.reload(); }; }
    // Windows: lock / unlock through the Ordinode Agent (remote lock card below).
    function winLockButton() {
      if (!data.agent) {
        return button('Lock computer', null, '', { disabled: true, title: 'Install the Ordinode Agent on this PC to lock it.', 'aria-describedby': 'winlock-note' });
      }
      if (!agentCanLock(data.agent) && !remoteLockActive(data.lock)) {
        return button('Lock computer', null, '', { disabled: true, title: 'The Ordinode Agent on this PC is too old for remote lock: update it to ' + MIN_LOCK_AGENT + ' or later.', 'aria-describedby': 'winlock-note' });
      }
      if (remoteLockActive(data.lock)) {
        return button('Unlock computer', function () { openUnlockDialog(confirmSlot, d, name, ctx); }, '', { 'data-write': true });
      }
      return button('Lock computer', function () { openLockDialog(confirmSlot, d, name, ctx); }, '', { 'data-write': true });
    }
    var cmdButtons = [
      actionButton('Update inventory', '', function () { return deviceAction(d, 'refresh').then(done('Inventory update queued')); }, { disabled: !enrolled }),
      button('Restart computer', function () {
        openConfirm(confirmSlot, {
          title: 'Restart ' + name + '?',
          body: isMac ? 'The Mac restarts at its next check-in. Unsaved work may be lost.' : 'The PC restarts at its next management session. Unsaved work may be lost.',
          confirmLabel: 'Restart',
          onConfirm: function () { return deviceAction(d, 'restart').then(done('Restart queued')); }
        });
      }, '', { disabled: !enrolled, 'data-write': true }),
      // Remote lock is macOS only: Windows has no lock command in this version.
      isMac ? button('Lock computer', function () {
        openConfirm(confirmSlot, {
          title: 'Lock ' + name + '?',
          body: name + ' locks at its next check-in. The PIN is needed to unlock it.',
          confirmLabel: 'Lock', pin: true, message: true,
          onConfirm: function (v) { return deviceAction(d, 'lock', { pin: v.pin, message: v.message || undefined }).then(done('Lock queued')); }
        });
      }, '', { disabled: !enrolled, 'data-write': true }) : winLockButton(),
      button('Wipe computer', function () {
        openConfirm(confirmSlot, {
          title: 'Wipe ' + name + '?',
          body: isMac ? 'Erases all content and settings on ' + name + '. This cannot be undone. The PIN is needed to unlock the Mac after the wipe.'
            : 'Resets the PC and removes all data, apps and settings. This cannot be undone.',
          confirmLabel: 'Wipe', danger: true,
          pin: isMac,
          typeToConfirm: isMac ? name : 'ERASE',
          onConfirm: function (v) { return deviceAction(d, 'wipe', isMac ? { pin: v.pin } : undefined).then(done('Wipe queued')); }
        });
      }, 'btn-danger-outline', { disabled: !enrolled, 'data-write': true }),
      button(isMac ? 'Remove MDM profile' : 'Unenroll computer', function () {
        openConfirm(confirmSlot, {
          title: (isMac ? 'Remove the MDM profile from ' : 'Unenroll ') + name + '?',
          body: 'The ' + noun + ' is told to remove management (managed profiles and settings are removed) at its next check-in. ' +
            'When it confirms it becomes unenrolled: pending commands are canceled and its certificates revoked.',
          confirmLabel: isMac ? 'Remove MDM profile' : 'Unenroll',
          onConfirm: function () { return api('POST', '/devices/' + enc(d.id) + '/unenroll').then(done('Unenroll requested')); }
        });
      }, '', { disabled: d.status === 'unenrolled' || d.status === 'unenrolling' || d.status === 'unmanaged', 'data-write': true }),
      button('Allow re-enrollment', function () {
        openConfirm(confirmSlot, {
          title: 'Allow re-enrollment of ' + name + '?',
          body: 'The next enrollment that presents this computer’s identifier (' + (d.identifier || d.id) + ') replaces its current certificate and takes over this record. ' +
            'The approval is used once and expires after a limited time (24 hours by default). Only do this when you are re-enrolling this computer yourself, e.g. after a reinstall.',
          confirmLabel: 'Allow re-enrollment',
          onConfirm: function () {
            return api('POST', '/devices/' + enc(d.id) + '/allow-reenroll').then(function (nd) {
              toast(nd && nd.reenroll_allowed_until ? 'Re-enrollment allowed until ' + fmtTime(nd.reenroll_allowed_until) : 'Re-enrollment allowed');
              ctx.reload();
            });
          }
        });
      }, '', { disabled: d.status === 'unenrolled' || d.status === 'unmanaged', 'data-write': true }),
      remoteLockEngaged(data.lock) ? button('Delete computer record', null, 'btn-danger-outline', {
        disabled: true, title: 'Unlock this computer first (Remote lock), and wait until it reports unlocked.', 'aria-describedby': 'rlock-delete-note'
      }) : button('Delete computer record', function () {
        openConfirm(confirmSlot, {
          title: 'Delete the record of ' + name + '?',
          body: 'Removes the record and its history immediately without contacting the computer. It can enroll again later as a new computer.',
          confirmLabel: 'Delete record', danger: true,
          onConfirm: function () { return api('DELETE', '/devices/' + enc(d.id)).then(function () { toast('Computer record deleted'); location.hash = '#/devices'; }); }
        });
      }, 'btn-danger-outline', { 'data-write': true })
    ];
    var notice = !enrolled ? h('p', { class: 'notice', text: d.status === 'pending'
      ? 'This computer is still enrolling; commands can be sent once enrollment completes.'
      : d.status === 'unmanaged'
        ? 'This computer is known only through the Ordinode Agent (agent only): it has no MDM channel, so MDM commands cannot be sent. Enroll it in MDM and the same record is adopted.'
      : d.status === 'unenrolling'
        ? 'Unenroll requested' + (d.unenroll_requested_at ? ' ' + fmtAgo(d.unenroll_requested_at) : '') + ': the computer was told to remove management and becomes unenrolled when it confirms (at its next check-in).'
        : 'This computer is unenrolled; it no longer accepts commands.' }) : null;
    var pendingCmds = cmds.filter(function (c) { return DELIVERABLE.indexOf(c.status) >= 0; });
    var pendingRows = pendingCmds.map(function (c) {
      return h('tr', null, commandCell(c), h('td', { text: queuedBy[c.id] ? actorLabel(queuedBy[c.id]) : '—' }), h('td', null, timeEl(c.created_at, false)),
        h('td', null, commandStatus(c.status)),
        h('td', { class: 'right' }, actionButton('Cancel', 'btn-link', function () {
          return api('POST', '/commands/' + enc(c.id) + '/cancel').then(function () { toast('Command canceled'); ctx.reload(); });
        }, { 'aria-label': 'Cancel ' + commandLabel(c.type) })));
    });
    panels.management = h('div', { role: 'tabpanel', id: 'panel-management', 'aria-labelledby': 'tab-management', class: 'mgmt' },
      notice,
      !isMac && (data.agent || (data.lock && (data.lock.status !== 'none' || data.lock.kept_code))) ? remoteLockCard(d, name, data.lock, ctx, data.agent) : null,
      h('section', { class: 'card', 'aria-labelledby': 'mgmt-title' },
        h('h2', { id: 'mgmt-title', text: 'Management commands' }),
        h('div', { class: 'cmd-grid' }, cmdButtons),
        !isMac && !data.agent ? h('p', { class: 'cmd-note', id: 'winlock-note', text: 'Windows PCs are locked through the Ordinode Agent (Windows MDM has no remote lock). Install the agent on this PC to lock it; use Wipe computer for a lost PC without the agent.' }) : null,
        !isMac && data.agent && !agentCanLock(data.agent) ? h('p', { class: 'cmd-note', id: 'winlock-note', text: 'Lock computer needs Ordinode Agent ' + MIN_LOCK_AGENT +
          ' or later; this PC runs ' + (data.agent.agent_version || 'an unknown version') + '. Reinstall the agent (Computers › Agents) to use remote lock.' }) : null,
        h('p', { class: 'cmd-note', text: 'A computer that is still enrolled cannot enroll again (for example after reinstalling macOS or resetting Windows) ' +
          'until you allow re-enrollment, so a leaked enrollment secret cannot take over an existing computer.' }),
        d.reenroll_allowed_until ? h('p', { class: 'notice', text: 'Re-enrollment allowed until ' + fmtTime(d.reenroll_allowed_until) + '.' }) : null,
        remoteLockEngaged(data.lock) ? h('p', { class: 'cmd-note', id: 'rlock-delete-note', text: 'This computer is remote-locked (or its unlock is not confirmed yet). ' +
          'Its record and its agent cannot be deleted or revoked until it reports unlocked, otherwise it would never receive the unlock. ' +
          'For a computer that will never come back: Unlock, then Forget lock in the Remote lock card.' }) : null,
        confirmSlot),
      tableCard('Pending commands', table('tbl-min-720', 'Pending commands', ['Command', 'Issued by', 'Date issued', 'Status', srOnly('Cancel')], pendingRows, 'No pending commands.')));

    // ---- History tab ----
    var histBody = null;
    function histRow(c) {
      return h('tr', null, commandCell(c), h('td', { text: queuedBy[c.id] ? actorLabel(queuedBy[c.id]) : '—' }),
        h('td', null, timeEl(c.created_at, false)), h('td', null, timeEl(c.completed_at, false)), h('td', null, commandStatus(c.status)));
    }
    var histTable = table('tbl-min-720', 'Management history', ['Command', 'Issued by', 'Date issued', 'Date completed', 'Status'], cmds.map(histRow), 'No commands yet.');
    histBody = histTable.querySelector('tbody');
    var histCard = tableCard('Management history', histTable);
    if (data.cmdNext != null) {
      var cmdOffset = data.cmdNext;
      var more = h('div', { class: 'table-foot' }, actionButton('Load more', '', function () {
        return get('/devices/' + enc(d.id) + '/commands', { limit: 50, offset: cmdOffset }).then(function (r) {
          items(r).forEach(function (c) { histBody.append(histRow(c)); });
          cmdOffset = r.next_offset;
          if (cmdOffset == null) more.remove();
        });
      }));
      histCard.append(more);
    }
    var enrRows = data.enrollments.map(function (e) {
      return h('tr', null, h('td', null, timeEl(e.started_at, false)), h('td', null, e.ended_at ? timeEl(e.ended_at, false) : statusText('Active', 'green')),
        h('td', { text: e.end_reason || '—' }), h('td', { class: 'mono', title: e.cert_fingerprint || null, text: e.cert_fingerprint ? short(e.cert_fingerprint) : '—' }));
    });
    panels.history = h('div', { role: 'tabpanel', id: 'panel-history', 'aria-labelledby': 'tab-history', class: 'mgmt' },
      histCard,
      tableCard('Enrollment history', table('tbl-min-560', 'Enrollment history', ['Started', 'Ended', 'End reason', 'Certificate'], enrRows, 'No enrollment history.')));

    ctx.mount(
      crumbs([['Computers', '#/devices'], ['Inventory', '#/devices'], [name]]),
      head, tablist, TABS.map(function (t) { return panels[t[0]]; }));
    selectCat(cat, false);
    selectTab(tab, false);
  }

  // rovingKeys implements arrow-key navigation within a tablist.
  function rovingKeys(ev, btns, vertical) {
    var i = btns.indexOf(document.activeElement);
    if (i < 0) return;
    var nextKey = vertical ? 'ArrowDown' : 'ArrowRight', prevKey = vertical ? 'ArrowUp' : 'ArrowLeft';
    var j = null;
    if (ev.key === nextKey) j = (i + 1) % btns.length;
    else if (ev.key === prevKey) j = (i - 1 + btns.length) % btns.length;
    else if (ev.key === 'Home') j = 0;
    else if (ev.key === 'End') j = btns.length - 1;
    if (j === null) return;
    ev.preventDefault();
    btns[j].click();
  }

  function appsTable(apps) {
    var filter = h('input', { type: 'search', class: 'input', placeholder: 'Filter applications', 'aria-label': 'Filter applications' });
    var body = h('tbody');
    var countEl = h('span', { class: 'muted small', 'aria-live': 'polite' });
    function fill() {
      clear(body);
      var q = filter.value.trim().toLowerCase();
      var shown = apps.filter(function (a) { return !q || (a.name + ' ' + (a.identifier || '')).toLowerCase().indexOf(q) >= 0; });
      shown.slice(0, 500).forEach(function (a) {
        body.append(h('tr', null, h('td', { text: a.name }), h('td', { class: 'mono', text: a.identifier || '—' }),
          h('td', { text: a.short_version || a.version || '—' }), h('td', { text: a.size_bytes ? fmtBytes(a.size_bytes) : '—' })));
      });
      if (!shown.length) body.append(h('tr', null, h('td', { class: 'empty', colspan: 4, text: 'No applications match.' })));
      countEl.textContent = shown.length === apps.length ? '' : shown.length + ' of ' + apps.length;
    }
    filter.addEventListener('input', fill);
    fill();
    return [h('div', { class: 'actions' }, filter, countEl),
      h('div', { class: 'inner-table' }, h('table', { class: 'tbl tbl-min-560' }, h('caption', { class: 'sr-only', text: 'Installed applications' }),
        h('thead', null, h('tr', null, ['Name', 'Bundle ID', 'Version', 'Size'].map(function (t) { return h('th', { scope: 'col', text: t }); }))), body))];
  }

  // Inline confirmation panel (role=dialog) with optional PIN / message /
  // type-to-confirm fields.
  // ---------------------------------------------------------------------
  // Remote lock of Windows PCs through the Ordinode Agent (issue #19,
  // docs/remote-lock-windows.md). One computer at a time: bulk / group lock
  // is deliberately not offered until the security review (Shield) has
  // looked at it — do not add it to the mass actions menu before that.

  // Remote lock needs Ordinode Agent 2.3.0 or later (the server answers 409 otherwise).
  var MIN_LOCK_AGENT = '2.3.0';
  function agentCanLock(a) {
    var v = String((a && a.agent_version) || '').split('.'), m = MIN_LOCK_AGENT.split('.');
    for (var i = 0; i < Math.max(v.length, m.length); i++) {
      var x = parseInt(v[i] || '0', 10), y = parseInt(m[i] || '0', 10);
      if (isNaN(x)) return false;
      if (x !== y) return x > y;
    }
    return true;
  }

  // remoteLockActive: locked, or a lock waiting for the agent.
  function remoteLockActive(l) { return !!(l && l.action === 'lock' && (l.status === 'sent' || l.status === 'locked')); }
  // remoteLockEngaged: the PC is (or may still be) locked; the server refuses to delete the computer or
  // revoke its agent then (409).
  function remoteLockEngaged(l) {
    return !!(l && ((l.action === 'lock' && (l.status === 'sent' || l.status === 'locked')) || (l.action === 'unlock' && (l.status === 'sent' || l.status === 'failed'))));
  }

  function remoteLockStatus(l) {
    if (!l || l.status === 'none') return statusText('Not locked', 'gray');
    if (l.action === 'lock') {
      if (l.status === 'sent') return statusText(l.delivered_at ? 'Locking…' : 'Lock queued', 'orange');
      if (l.status === 'locked') return statusText('Locked', 'red');
      if (l.status === 'failed') return statusText('Lock failed', 'red');
    } else {
      if (l.status === 'sent') return statusText(l.delivered_at ? 'Unlocking…' : 'Unlock queued', 'orange');
      if (l.status === 'unlocked') return statusText('Unlocked', 'green');
      if (l.status === 'failed') return statusText('Unlock failed', 'red');
    }
    return statusText(String(l.status), 'gray');
  }

  function unlockedViaLabel(v) {
    return v === 'break_glass' ? 'Unlock code at the sign-in screen' : v === 'local' ? 'On the computer (agent reinstalled or removed)' : v === 'console' ? 'Console' : (v || '—');
  }

  function breakGlassLabel(v) {
    return v === 'ready' ? 'Ready' : v === 'unavailable' ? 'Not available on this PC (see the error)' : v === 'used' ? 'Used' : 'Waiting for the agent';
  }

  function remoteLockCard(d, name, l, ctx, agent) {
    var slot = h('div', { 'aria-live': 'polite' });
    var codeSlot = h('div', { 'aria-live': 'polite' });
    var active = remoteLockActive(l);
    var rows = present([
      ['Status', remoteLockStatus(l)],
      ['Ordinode Agent', agent ? (agent.agent_version || 'unknown version') + (agentCanLock(agent) ? '' : ' (too old for remote lock: ' + MIN_LOCK_AGENT + ' or later needed)') : undefined],
      ['Message on the sign-in screen', l && l.status !== 'none' ? l.message : undefined],
      ['Locked by', l && l.locked_by ? actorLabel(l.locked_by) : undefined],
      ['Reason', l && l.lock_reason ? l.lock_reason : undefined],
      ['Requested', l && l.requested_at ? timeEl(l.requested_at, false) : undefined],
      ['Locked at (computer)', l && l.locked_at ? timeEl(l.locked_at, false) : undefined],
      ['Unlock requested by', l && l.unlock_requested_by ? actorLabel(l.unlock_requested_by) + (l.unlock_reason ? ': ' + l.unlock_reason : '') : undefined],
      ['Unlocked at', l && l.unlocked_at ? timeEl(l.unlocked_at, false) : undefined],
      ['Unlocked through', l && l.unlocked_via ? unlockedViaLabel(l.unlocked_via) : undefined],
      ['Unlock code (break-glass)', active ? breakGlassLabel(l.break_glass) : undefined],
      ['Error', l && l.error ? l.error : undefined],
      ['Forgotten lock', l && l.kept_code ? 'Unlock code kept until ' + fmtTime(l.kept_until) + ' (the computer may still be locked)' : undefined]
    ]);
    // Lock / Unlock of an active lock are in the Management commands grid; a failed request can be
    // unlocked (cleaned up) from here.
    var buttons = [];
    if (l && l.status === 'failed') {
      buttons.push(button('Unlock computer', function () { openUnlockDialog(slot, d, name, ctx); }, '', { 'data-write': true }));
    }
    // Break-glass could not be set up on this PC: its code would not work there, so it is not offered.
    if (l && l.code_available && l.break_glass !== 'unavailable') {
      buttons.push(actionButton('Show unlock code', 'btn-danger-outline', function () {
        return api('POST', '/devices/' + enc(d.id) + '/remote-lock/unlock-code', {}).then(function (c) { showUnlockCode(codeSlot, c); });
      }, { 'aria-describedby': 'unlock-code-note' }));
    }
    if (l && ((l.action === 'unlock' && l.status === 'sent') || l.status === 'failed')) {
      buttons.push(button('Forget lock', function () { openForgetDialog(slot, d, name, ctx); }, 'btn-danger-outline', { 'data-write': true }));
    }
    // A forgotten lock keeps its unlock code (the computer may come back still locked).
    if (l && l.kept_code) {
      buttons.push(actionButton('Show kept unlock code', 'btn-danger-outline', function () {
        return api('POST', '/devices/' + enc(d.id) + '/remote-lock/unlock-code', {}).then(function (c) { showUnlockCode(codeSlot, c); });
      }));
      buttons.push(actionButton('Delete kept code', 'btn-danger-outline', function () {
        var reason = window.prompt('Delete the kept unlock code of ' + name + '? If the computer comes back still locked, only its local Administrator account can unlock it then. Reason (audit log):');
        if (!reason || !reason.trim()) return null;
        return api('POST', '/devices/' + enc(d.id) + '/remote-lock/delete-kept-code', { reason: reason.trim() }).then(function () { toast('Kept code deleted'); ctx.reload(); });
      }));
    }
    return h('section', { class: 'card', 'aria-labelledby': 'rlock-title' },
      h('h2', { id: 'rlock-title', text: 'Remote lock' }),
      l && l.codes_encrypted === false ? h('p', { class: 'warn', text: 'Unlock codes are stored unencrypted on the Ordinode server (no MDM_SECRETS_KEYS configured). Anyone who can read the database can read them.' }) : null,
      h('p', { class: 'cmd-note', text: 'Locking signs every user out of ' + name + ' and blocks sign-in until you unlock it here, at the agent’s next check (about 2 minutes). ' +
        'It does not protect the data on the disk: Safe Mode, the recovery environment or booting from USB get around it. BitLocker is the real protection.' }),
      kvGrid(rows),
      buttons.length ? h('div', { class: 'actions' }, buttons) : null,
      l && l.code_available && l.break_glass === 'unavailable' ? h('p', { class: 'cmd-note', text: 'The unlock code could not be set up on this PC (see Error), so there is no code to read to the user. Unlock it here, or use its local Administrator account.' }) : null,
      l && l.code_available && l.break_glass !== 'unavailable' ? h('p', { class: 'cmd-note', id: 'unlock-code-note', text: 'The unlock code lets the user unlock the PC once, even offline. Only read it to a user you have verified. Showing it is recorded in the audit log.' }) : null,
      codeSlot, slot);
  }

  // codeRow: one code with its Copy button.
  function codeRow(code, label) {
    return h('div', { class: 'secret' }, h('code', { class: 'mono', 'aria-label': label, text: code }),
      button('Copy', function () { copyText(code, label); }, 'btn-small', { 'aria-label': 'Copy ' + label.toLowerCase() }));
  }

  // showUnlockCode shows the current code and, labelled, the codes of agents that were replaced
  // while the PC was locked (that PC may still be locked with one of them). onHide: after Hide.
  function showUnlockCode(slot, c, onHide) {
    clear(slot);
    var hide = button('Hide code', function () { clear(slot); if (onHide) onHide(); });
    var prev = c.previous || [];
    var panel = h('div', { class: 'confirm', role: 'group', 'aria-label': 'Unlock code' },
      c.forgotten ? h('p', { class: 'warn', text: 'This lock was forgotten. Keep the code: if the computer comes back still locked, it is the way to unlock it.' }) : null,
      c.code ? [h('h3', { text: prev.length ? 'Current unlock code' : 'Unlock code' }), codeRow(c.code, 'Unlock code')] : null,
      prev.length ? [
        h('h3', { text: 'Earlier unlock codes (' + prev.length + ')' }),
        h('p', { text: 'The lock was handed to another agent of this computer record (reinstall or a new enrollment). ' +
          'A computer that still runs the replaced agent may still be locked with one of these codes: try them if the current one is refused.' }),
        prev.map(function (p, i) { return [codeRow(p.code, 'Earlier unlock code ' + (i + 1)), h('p', { class: 'cmd-note', text: 'Replaced ' + fmtTime(p.rotated_at) + ' (agent ' + short(p.agent_id) + ')' })]; })
      ] : null,
      h('p', { text: 'On the locked PC: at the sign-in screen choose Other user, type .\\' + c.account + ' as the user name and the code as the password ' +
        '(capital letters, with the dashes). The PC unlocks within about a minute and signs that account out again; the user then signs in normally. A code works once.' }),
      h('div', { class: 'form-actions' }, hide));
    slot.append(panel);
    hide.focus();
  }

  function openLockDialog(slot, d, name, ctx) {
    clear(slot);
    var titleId = nextId('dlg');
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var msg = h('textarea', { rows: '3', maxlength: '500', placeholder: 'This computer has been locked by your IT department. Please contact IT support.' });
    var reason = h('input', { type: 'text', maxlength: '500', required: true, autocomplete: 'off' });
    var typed = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', required: true, placeholder: name });
    var prev = document.activeElement;
    function close() { clear(slot); if (prev && prev.focus && document.contains(prev)) prev.focus(); }
    var ok = button('Lock ' + name, null, 'btn-danger');
    ok.addEventListener('click', busy(ok, function () {
      errEl.textContent = '';
      if (!reason.value.trim()) { errEl.textContent = 'Enter a reason (it goes to the audit log).'; reason.focus(); return null; }
      if (typed.value.trim().toLowerCase() !== String(name).trim().toLowerCase()) { errEl.textContent = 'Type ' + name + ' to confirm.'; typed.focus(); return null; }
      return api('POST', '/devices/' + enc(d.id) + '/remote-lock', { message: msg.value.trim(), reason: reason.value.trim(), confirm_name: typed.value.trim() })
        .then(function () { clear(slot); toast('Lock queued: ' + name + ' locks at the agent’s next check'); ctx.reload(); }, function (e) { errEl.textContent = errMsg(e); });
    }));
    var panel = h('div', { class: 'confirm confirm-danger', role: 'dialog', 'aria-modal': 'false', 'aria-labelledby': titleId },
      h('h3', { id: titleId, text: 'Lock ' + name + '?' }),
      h('p', { text: 'At its next check (about 2 minutes) the Ordinode Agent signs every user out of ' + name + ' (unsaved work is lost) and signs out anyone who signs in, until you unlock it here. ' +
        'Your message is shown on the sign-in screen. You get a one-time unlock code for emergencies.' }),
      field('Message on the sign-in screen', msg, 'Optional. Up to 500 characters; a default text is used when empty.'),
      field('Reason (audit log)', reason),
      field('Type ' + name + ' to confirm', typed),
      errEl,
      h('div', { class: 'form-actions' }, ok, button('Cancel', close)));
    panel.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { ev.preventDefault(); close(); } });
    slot.append(panel);
    msg.focus();
    panel.scrollIntoView({ block: 'nearest' });
  }

  // Forget: a computer that will never come back keeps "Unlock queued" forever; forgetting the lock lets
  // its record be deleted. If it checks in again while its agent is still accepted it is told to
  // unlock; otherwise it stays locked (it never unlocks itself) and needs the kept code.
  function openForgetDialog(slot, d, name, ctx) {
    clear(slot);
    var titleId = nextId('dlg');
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var reason = h('input', { type: 'text', maxlength: '500', required: true, autocomplete: 'off' });
    var typed = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', required: true, placeholder: name });
    var prev = document.activeElement;
    function close() { clear(slot); if (prev && prev.focus && document.contains(prev)) prev.focus(); }
    var ok = button('Forget lock', null, 'btn-danger');
    ok.addEventListener('click', busy(ok, function () {
      errEl.textContent = '';
      if (!reason.value.trim()) { errEl.textContent = 'Enter a reason (it goes to the audit log).'; reason.focus(); return null; }
      if (typed.value.trim().toLowerCase() !== String(name).trim().toLowerCase()) { errEl.textContent = 'Type ' + name + ' to confirm.'; typed.focus(); return null; }
      return api('POST', '/devices/' + enc(d.id) + '/remote-lock/forget', { reason: reason.value.trim(), confirm_name: typed.value.trim() })
        .then(function (codes) {
          toast('Lock forgotten');
          // Show the kept code(s) before the page reloads: the admin should record them.
          if (codes && (codes.code || (codes.previous || []).length)) showUnlockCode(slot, codes, function () { ctx.reload(); });
          else { clear(slot); ctx.reload(); }
        }, function (e) { errEl.textContent = errMsg(e); });
    }));
    var panel = h('div', { class: 'confirm confirm-danger', role: 'dialog', 'aria-modal': 'false', 'aria-labelledby': titleId },
      h('h3', { id: titleId, text: 'Forget the lock of ' + name + '?' }),
      h('p', { text: 'Only for a computer that will not come back. Ordinode stops waiting for ' + name + ' to confirm the unlock, so its record and agent can be deleted. ' +
        'The computer itself may stay locked: if it checks in again while its agent is still accepted it is told to unlock; once its record or agent is deleted it stays ' +
        'locked for good (it never unlocks itself) until someone uses the unlock code or the local Administrator account. The code is shown next and kept for a year ' +
        '(or until you delete it) under this computer\'s ID; record it.' }),
      field('Reason (audit log)', reason),
      field('Type ' + name + ' to confirm', typed),
      errEl,
      h('div', { class: 'form-actions' }, ok, button('Cancel', close)));
    panel.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { ev.preventDefault(); close(); } });
    slot.append(panel);
    reason.focus();
    panel.scrollIntoView({ block: 'nearest' });
  }

  function openUnlockDialog(slot, d, name, ctx) {
    clear(slot);
    var titleId = nextId('dlg');
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var reason = h('input', { type: 'text', maxlength: '500', required: true, autocomplete: 'off' });
    var prev = document.activeElement;
    function close() { clear(slot); if (prev && prev.focus && document.contains(prev)) prev.focus(); }
    var ok = button('Unlock ' + name, null, 'btn-primary');
    ok.addEventListener('click', busy(ok, function () {
      errEl.textContent = '';
      if (!reason.value.trim()) { errEl.textContent = 'Enter a reason (it goes to the audit log).'; reason.focus(); return null; }
      return api('POST', '/devices/' + enc(d.id) + '/remote-lock/unlock', { reason: reason.value.trim() })
        .then(function () { clear(slot); toast('Unlock queued: ' + name + ' unlocks at the agent’s next check'); ctx.reload(); }, function (e) { errEl.textContent = errMsg(e); });
    }));
    var panel = h('div', { class: 'confirm', role: 'dialog', 'aria-modal': 'false', 'aria-labelledby': titleId },
      h('h3', { id: titleId, text: 'Unlock ' + name + '?' }),
      h('p', { text: 'At its next check the Ordinode Agent restores normal sign-in on ' + name + ' and removes the lock message and the unlock code.' }),
      field('Reason (audit log)', reason),
      errEl,
      h('div', { class: 'form-actions' }, ok, button('Cancel', close)));
    panel.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { ev.preventDefault(); close(); } });
    slot.append(panel);
    reason.focus();
    panel.scrollIntoView({ block: 'nearest' });
  }

  function openConfirm(slot, o) {
    clear(slot);
    var titleId = nextId('dlg');
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var pin = o.pin ? h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'off', placeholder: '000000', maxlength: '6', pattern: '[0-9]{6}', class: 'pin-input', required: true }) : null;
    var msg = o.message ? h('input', { type: 'text', maxlength: '200', placeholder: 'Optional, shown on the lock screen' }) : null;
    var typed = o.typeToConfirm ? h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: String(o.typeToConfirm) }) : null;
    var pw = o.password ? h('input', { type: 'password', autocomplete: 'new-password', maxlength: '256', required: true }) : null;
    var pw2 = o.password ? h('input', { type: 'password', autocomplete: 'new-password', maxlength: '256', required: true }) : null;
    var prev = document.activeElement;
    function close() { clear(slot); if (prev && prev.focus && document.contains(prev)) prev.focus(); }
    var ok = button(o.confirmLabel, null, o.danger ? 'btn-danger' : 'btn-primary');
    ok.addEventListener('click', busy(ok, function () {
      errEl.textContent = '';
      var v = {};
      if (pin) {
        v.pin = pin.value.trim();
        if (!/^[0-9]{6}$/.test(v.pin)) { errEl.textContent = 'Enter a 6-digit PIN.'; pin.focus(); return null; }
      }
      if (msg) v.message = msg.value.trim();
      if (pw) {
        var problem = passwordProblem(pw.value, o.passwordUser || '');
        if (problem) { errEl.textContent = problem; pw.focus(); return null; }
        if (pw.value !== pw2.value) { errEl.textContent = 'The passwords do not match.'; pw2.focus(); return null; }
        v.password = pw.value;
      }
      if (typed && typed.value.trim() !== String(o.typeToConfirm).trim()) { errEl.textContent = 'Type ' + o.typeToConfirm + ' to confirm.'; typed.focus(); return null; }
      return o.onConfirm(v).then(function () { clear(slot); }, function (e) { errEl.textContent = errMsg(e); });
    }));
    var panel = h('div', { class: 'confirm' + (o.danger ? ' confirm-danger' : ''), role: 'dialog', 'aria-modal': 'false', 'aria-labelledby': titleId },
      h('h3', { id: titleId, text: o.title }),
      h('p', { text: o.body }),
      pin ? field(o.pinLabel || 'PIN (6 digits)', pin) : null,
      msg ? field('Lock screen message', msg) : null,
      typed ? field('Type ' + o.typeToConfirm + ' to confirm', typed) : null,
      pw ? field('New password', pw, 'At least 12 characters') : null,
      pw ? field('Confirm new password', pw2) : null,
      errEl,
      h('div', { class: 'form-actions' }, ok, button('Cancel', close)));
    panel.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { ev.preventDefault(); close(); } });
    slot.append(panel);
    (pin || typed || pw || ok).focus();
    panel.scrollIntoView({ block: 'nearest' });
  }

  // ---------------------------------------------------------------------
  // Configuration profiles

  function newProfileMenu() {
    return menuButton('+ New', 'btn-primary', function () {
      return [
        { label: 'macOS profile (.mobileconfig)', onSelect: function () { location.hash = '#/profiles/new/macos'; } },
        { label: 'Windows profile (CSP settings)', onSelect: function () { location.hash = '#/profiles/new/windows'; } }
      ];
    }, { right: true, 'aria-label': 'New configuration profile', 'data-write': true });
  }

  function viewProfiles(ctx) {
    var platform = ctx.query.get('platform') || '';
    return Promise.all([get('/profiles', { limit: 500 })]).then(function (r) {
      var all = items(r[0]);
      var list = all.filter(function (p) { return !platform || p.platform === platform; });
      var rows = list.map(function (p) {
        return h('tr', null,
          h('td', { class: 'wrap' }, h('a', { class: 'name', href: '#/profiles/' + enc(p.id), text: p.name }),
            p.description ? h('div', { class: 'cell-sub', text: p.description }) : null),
          h('td', { text: platformLabel(p.platform) }),
          h('td', { class: p.platform === 'macos' ? 'mono' : null, text: p.platform === 'macos' ? (p.identifier || '—') : plural((p.windows_items || []).length, 'setting') }),
          h('td', { text: 'v' + p.version }),
          h('td', null, timeEl(p.updated_at, true)));
      });
      var cnt = function (pl) { return all.filter(function (p) { return !pl || p.platform === pl; }).length; };
      var seg = h('div', { class: 'segmented', role: 'group', 'aria-label': 'Platform' },
        [['', 'All'], ['macos', 'macOS'], ['windows', 'Windows']].map(function (p) {
          return h('a', { href: '#/profiles' + (p[0] ? '?platform=' + p[0] : ''), 'aria-pressed': platform === p[0] ? 'true' : 'false', role: 'button' }, p[1] + ' (' + cnt(p[0]) + ')');
        }));
      var card = h('section', { class: 'table-card', 'aria-label': 'Configuration profiles' },
        h('div', { class: 'toolbar' }, seg, h('span', { class: 'grow' }, h('b', { text: String(list.length) }), list.length === 1 ? ' profile' : ' profiles')),
        h('div', { class: 'scroll-x' }, table('tbl-min-720', 'Configuration profiles', ['Name', 'Platform', 'Identifier / settings', 'Version', 'Updated'], rows,
          platform ? 'No ' + platformLabel(platform) + ' profiles yet.' : 'No configuration profiles yet. Use + New to upload a .mobileconfig or define Windows CSP settings.')));
      ctx.mount(crumbs([['Computers'], ['Configuration profiles']]),
        pageHead('Configuration profiles', 'Settings delivered to computers', [newProfileMenu()]), card);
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
    if (p.platform === 'macos') info.splice(1, 0, ['Identifier', p.identifier || '—', 'mono']);
    if (p.description) info.splice(1, 0, ['Description', p.description]);
    var infoCard = h('section', { class: 'card', 'aria-labelledby': 'pinfo' }, h('h2', { id: 'pinfo', text: 'General' }), kvGrid(info, 'kv-1'));

    var aRows = assignments.map(function (a) {
      var d = devById[a.device_id];
      var color = a.status === 'installed' ? 'green' : a.status === 'failed' ? 'red' : 'orange';
      return h('tr', null,
        h('td', null, h('a', { class: 'name', href: '#/devices/' + enc(a.device_id), text: d ? deviceName(d) : a.device_id })),
        h('td', null, statusText(a.status === 'pending' ? 'Pending' : a.status.charAt(0).toUpperCase() + a.status.slice(1), color)),
        h('td', { text: a.installed_version ? 'v' + a.installed_version : '—' }),
        h('td', { class: 'right' }, actionButton('Unassign', 'btn-link', function () {
          return api('DELETE', '/profiles/' + enc(p.id) + '/assignments/' + enc(a.device_id)).then(function () { toast('Unassigned'); ctx.reload(); });
        }, { 'aria-label': 'Unassign ' + (d ? deviceName(d) : a.device_id) })));
    });

    var candidates = devices.filter(function (d) { return !assigned[d.id] && d.status !== 'unenrolled'; });
    var checks = candidates.map(function (d) {
      var cb = h('input', { type: 'checkbox', value: d.id });
      return { cb: cb, el: h('label', { class: 'check' }, cb, deviceName(d), d.status === 'pending' ? h('span', { class: 'muted small', text: ' (enrolling)' }) : null) };
    });
    var assignCard = h('section', { class: 'card', 'aria-labelledby': 'passign' },
      h('h2', { id: 'passign', text: 'Assign to computers' }),
      candidates.length ? h('fieldset', { class: 'items' }, h('legend', { class: 'sr-only', text: 'Computers' }), h('div', { class: 'check-list' }, checks.map(function (c) { return c.el; }))) :
        h('p', { class: 'muted', text: 'No other ' + platformLabel(p.platform) + ' computers to assign.' }),
      candidates.length ? h('div', { class: 'form-actions' }, actionButton('Assign selected', 'btn-primary', function () {
        var ids = checks.filter(function (c) { return c.cb.checked; }).map(function (c) { return c.cb.value; });
        if (!ids.length) { toast('Select at least one computer', true); return null; }
        var failed = 0;
        return ids.reduce(function (pr, did) {
          return pr.then(function () { return api('PUT', '/profiles/' + enc(p.id) + '/assignments/' + enc(did)).catch(function () { failed++; }); });
        }, Promise.resolve()).then(function () {
          toast(failed ? failed + ' of ' + ids.length + ' assignments failed' : 'Assigned to ' + plural(ids.length, 'computer'), failed > 0);
          ctx.reload();
        });
      })) : null);

    var settings = p.platform === 'windows' && (p.windows_items || []).length ?
      tableCard('Settings (' + p.windows_items.length + ')', table('tbl-min-720', 'Settings', ['LocURI', 'Format', 'Verb', 'Value'], p.windows_items.map(function (it) {
        return h('tr', null, h('td', { class: 'mono', text: it.loc_uri }), h('td', { text: it.format }), h('td', { text: it.verb || 'Replace' }), h('td', { class: 'mono', text: it.data }));
      }))) : null;

    ctx.mount(
      crumbs([['Computers'], ['Configuration profiles', '#/profiles'], [p.name]]),
      pageHead(p.name, platformLabel(p.platform) + ' configuration profile', [
        h('a', { class: 'btn', href: '#/profiles/' + enc(p.id) + '/edit', 'data-write': true }, 'Edit'),
        actionButton('Delete', 'btn-danger-outline', function () {
          if (!window.confirm('Delete "' + p.name + '"? It is removed from ' + plural(assignments.length, 'assigned computer') + '.')) return null;
          return api('DELETE', '/profiles/' + enc(p.id)).then(function () { toast('Profile deleted'); location.hash = '#/profiles'; });
        })
      ]),
      h('div', { class: 'grid-2' }, infoCard, assignCard),
      settings,
      tableCard('Assigned computers', table('tbl-min-560', 'Assigned computers', ['Computer', 'Status', 'Installed version', srOnly('Actions')], aRows, 'Not assigned to any computer.')));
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

    var back = isNew ? '#/profiles' : '#/profiles/' + enc(p.id);
    var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, isNew ? 'Create profile' : 'Save changes');
    var form = h('form', { class: 'form card', novalidate: true, 'aria-label': 'Profile' },
      h('h2', { text: 'General' }),
      h('div', { class: 'form-row' }, field('Name', name), field('Description', desc)),
      isMac ? field(isNew ? '.mobileconfig file' : 'Replace .mobileconfig (optional)', file,
        'Upload a configuration profile exported from Apple Configurator or another tool. Signed profiles are accepted.') : null,
      !isMac ? h('fieldset', { class: 'items' }, h('legend', { class: 'section-title', text: 'Settings' }),
        h('p', { class: 'muted small', text: 'Each row sets one CSP node, e.g. ./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength (int 8).' }),
        itemsBox, h('div', null, button('+ Add setting', function () { addRow().loc.focus(); }, 'btn-small'))) : null,
      !isNew ? h('p', { class: 'muted small', text: 'Saving creates version ' + (p.version + 1) + ' and re-sends it to every assigned computer.' }) : null,
      errEl,
      h('div', { class: 'form-actions' }, submit, h('a', { class: 'btn', href: back }, 'Cancel')));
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

    ctx.mount(
      crumbs([['Computers'], ['Configuration profiles', '#/profiles'], [isNew ? 'New' : p.name, isNew ? null : back]].concat(isNew ? [] : [['Edit']])),
      pageHead(isNew ? 'New ' + platformLabel(p.platform) + ' profile' : 'Edit ' + p.name,
        isMac ? 'Installed with the InstallProfile MDM command' : 'Delivered as OMA-DM Replace/Add operations'), form);
  }

  // ---------------------------------------------------------------------
  // Management commands

  var COMMAND_TYPES = ['DeviceInformation', 'SecurityInfo', 'InstalledApplicationList', 'ProfileList', 'InstallProfile',
    'RemoveProfile', 'DeviceLock', 'EraseDevice', 'RestartDevice', 'Unenroll', 'WindowsRaw'];

  function viewCommands(ctx) {
    var status = ctx.query.get('status') || '';
    var type = ctx.query.get('type') || '';
    var limit = 50;
    return Promise.all([
      get('/commands', { status: status === 'pending' ? DELIVERABLE : status, type: type, limit: limit }),
      soft(get('/devices', { limit: 500 }))
    ]).then(function (r) {
      var list = items(r[0]);
      var next = r[0] && r[0].next_offset;
      var devById = {};
      items(r[1]).forEach(function (d) { devById[d.id] = d; });

      var statusSel = select([['', 'All statuses'], ['pending', 'Pending (queued, sent, Not now)'], ['queued', 'Queued'], ['sent', 'Sent'],
        ['acknowledged', 'Completed'], ['error', 'Failed'], ['notnow', 'Not now'], ['canceled', 'Canceled']], status, { 'aria-label': 'Status', name: 'status' });
      var typeSel = select([['', 'All commands']].concat(COMMAND_TYPES.map(function (t) { return [t, commandLabel(t) + ' (' + t + ')']; })), type, { 'aria-label': 'Command type', name: 'type' });
      function apply(focusSel) {
        var q = new URLSearchParams();
        if (statusSel.value) q.set('status', statusSel.value);
        if (typeSel.value) q.set('type', typeSel.value);
        state.restoreFocus = focusSel;
        history.replaceState(null, '', '#/commands' + (q.toString() ? '?' + q.toString() : ''));
        render();
      }
      statusSel.addEventListener('change', function () { apply('select[name="status"]'); });
      typeSel.addEventListener('change', function () { apply('select[name="type"]'); });

      function rowFor(c) {
        var d = devById[c.device_id];
        return h('tr', null,
          commandCell(c),
          h('td', null, h('a', { class: 'name', href: '#/devices/' + enc(c.device_id), text: d ? deviceName(d) : short(c.device_id) })),
          h('td', { text: platformLabel(c.platform) }),
          h('td', null, commandStatus(c.status)),
          h('td', { text: String(c.attempts || 0) }),
          h('td', null, timeEl(c.created_at, false)),
          h('td', null, timeEl(c.completed_at, false)),
          h('td', { class: 'right' }, DELIVERABLE.indexOf(c.status) >= 0 ? actionButton('Cancel', 'btn-link', function () {
            return api('POST', '/commands/' + enc(c.id) + '/cancel').then(function () { toast('Command canceled'); ctx.reload(); });
          }, { 'aria-label': 'Cancel ' + commandLabel(c.type) }) : null));
      }
      var tbl = table('tbl-min-960', 'Management commands', ['Command', 'Computer', 'Platform', 'Status', 'Attempts', 'Date issued', 'Date completed', srOnly('Actions')],
        list.map(rowFor), status || type ? 'No commands match these filters.' : 'No commands yet.');
      var foot = null;
      if (next != null) {
        var offset = next;
        foot = h('div', { class: 'table-foot' }, h('span', { class: 'muted', text: 'Newest first' }), actionButton('Load more', '', function () {
          return get('/commands', { status: status === 'pending' ? DELIVERABLE : status, type: type, limit: limit, offset: offset }).then(function (d) {
            items(d).forEach(function (c) { tbl.querySelector('tbody').append(rowFor(c)); });
            offset = d.next_offset;
            if (offset == null) foot.remove();
          });
        }));
      }
      var card = h('section', { class: 'table-card', 'aria-label': 'Management commands' },
        h('div', { class: 'toolbar' }, statusSel, typeSel, h('span', { class: 'grow' }, h('b', { text: list.length + (next != null ? '+' : '') }), ' commands')),
        h('div', { class: 'scroll-x' }, tbl), foot);
      ctx.mount(crumbs([['Computers'], ['Management commands']]),
        pageHead('Management commands', 'Queued and completed commands across all computers'), card);
    });
  }

  // ---------------------------------------------------------------------
  // Enrollment invitations

  function tokenState(t) {
    if (t.revoked_at) return ['Revoked', 'gray'];
    var exp = parseTime(t.expires_at);
    if (exp !== null && exp <= Date.now()) return ['Expired', 'orange'];
    if (t.max_uses > 0 && t.uses >= t.max_uses) return ['Used up', 'gray'];
    return ['Active', 'green'];
  }

  // newToggle makes the "+ New" header button that shows a form card.
  function newToggle(card, focusEl, label) {
    var b = button(label || '+ New', function () {
      card.hidden = !card.hidden;
      b.setAttribute('aria-expanded', card.hidden ? 'false' : 'true');
      if (!card.hidden) { card.scrollIntoView({ block: 'nearest' }); focusEl.focus(); }
    }, 'btn-primary', { 'aria-expanded': card.hidden ? 'false' : 'true', 'aria-controls': card.id, 'data-write': true });
    return b;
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
      var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, 'Create invitation');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Description', desc), field('Platform', plat)),
        h('div', { class: 'form-row' }, field('Maximum computers', uses, '0 = unlimited'), field('Expires after (days)', days, '0 = never')),
        errEl, h('div', { class: 'form-actions' }, submit, button('Cancel', function () { formCard.hidden = true; newBtn.setAttribute('aria-expanded', 'false'); newBtn.focus(); })));
      var formCard = h('section', { class: 'card', id: 'new-invite', 'aria-labelledby': 'new-token', hidden: tokens.length > 0 },
        h('h2', { id: 'new-token', text: 'New enrollment invitation' }), form);
      var newBtn = newToggle(formCard, desc);
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        var maxUses = parseInt(uses.value, 10), d = parseInt(days.value, 10);
        if (isNaN(maxUses) || maxUses < 0) { errEl.textContent = 'Maximum computers must be 0 or more.'; uses.focus(); return; }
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

      var tokenWrap = h('div');
      function renderTokens(list) {
        clear(tokenWrap);
        tokenWrap.append(tableCard('Invitations', table('tbl-min-960', 'Enrollment invitations', ['Description', 'Platform', 'Uses', 'Expires', 'Last used', 'Status', srOnly('Actions')],
          list.map(function (t) {
            var s = tokenState(t);
            return h('tr', null,
              h('td', { class: 'wrap' }, t.description ? h('span', { class: 'st', text: t.description }) : h('span', { class: 'muted', text: 'No description' }), h('div', { class: 'cell-sub', text: 'Created ' + fmtDate(t.created_at) })),
              h('td', { text: platformLabel(t.platform) }),
              h('td', { text: t.uses + ' / ' + (t.max_uses || '∞') }),
              h('td', { text: t.expires_at ? fmtTime(t.expires_at) : 'Never' }),
              h('td', null, timeEl(t.last_used_at, true)),
              h('td', null, pill(s[0], s[1])),
              h('td', { class: 'right' }, !t.revoked_at ? actionButton('Revoke', 'btn-link', function () {
                if (!window.confirm('Revoke this enrollment invitation? Computers already enrolled stay enrolled.')) return null;
                return api('DELETE', '/enrollment-tokens/' + enc(t.id)).then(function () { toast('Invitation revoked'); refreshTokens(); });
              }, { 'aria-label': 'Revoke ' + (t.description || 'invitation') }) : null));
          }), 'No enrollment invitations yet. Use + New to create one.')));
      }
      function refreshTokens() {
        return get('/enrollment-tokens', { limit: 500 }).then(function (d) { renderTokens(items(d)); }, function (e) { toast(errMsg(e), true); });
      }
      renderTokens(tokens);

      var pushWarn = info.push_configured === false ? h('p', { class: 'warn', text: 'No APNs push certificate is configured, so Macs cannot enroll yet. See the README section “Apple push certificate”.' }) : null;

      ctx.mount(crumbs([['Computers'], ['Enrollment invitations']]),
        pageHead('Enrollment invitations', 'Enroll Macs with a profile download and PCs from Windows Settings', [newBtn]),
        pushWarn, formCard, revealSlot, tokenWrap);
    });
  }

  function showEnrollment(slot, res, host, info) {
    clear(slot);
    var t = res.token || {};
    var parts = [h('h2', { tabindex: '-1', text: 'Enrollment invitation created' }),
      h('p', { class: 'warn', text: 'The secret is shown only once. Copy what you need now.' }),
      h('div', null, h('div', { class: 'field-hint', text: 'Secret' }), secretBox(res.secret, 'Secret'))];
    if (res.apple_enroll_url && t.platform !== 'windows') {
      parts.push(h('div', null, h('h3', { text: 'macOS' }),
        h('ol', { class: 'steps' },
          h('li', null, 'On the Mac, open this link in Safari: ', h('a', { href: res.apple_enroll_url, rel: 'noopener noreferrer', text: 'Download enrollment profile' }), '.'),
          h('li', null, 'Open System Settings › General › Device Management (Profiles), select the downloaded profile and click Install.'),
          h('li', null, 'The Mac appears under Computers › Inventory within a minute.')),
        secretBox(res.apple_enroll_url, 'Profile download link'),
        info && info.push_configured === false ? h('p', { class: 'warn', text: 'APNs is not configured: the profile download will fail until a push certificate is set.' }) : null));
    }
    if (t.platform !== 'macos') {
      parts.push(h('div', null, h('h3', { text: 'Windows' }),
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
    var box = h('section', { class: 'reveal', 'aria-label': 'New enrollment invitation' }, parts);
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
    var limit = 50;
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
      var ttype = select([['', 'Any'], ['device', 'Computer'], ['command', 'Command'], ['profile', 'Profile'], ['enrollment_token', 'Enrollment invitation'], ['api_token', 'API token']], filters.target_type);
      var actor = h('input', { type: 'text', value: filters.actor, placeholder: 'e.g. api:bootstrap' });
      var form = h('form', { class: 'form', 'aria-label': 'Filter audit events', onSubmit: function (ev) {
        ev.preventDefault();
        var p = new URLSearchParams();
        if (action.value.trim()) p.set('action', action.value.trim());
        if (ttype.value) p.set('target_type', ttype.value);
        if (actor.value.trim()) p.set('actor', actor.value.trim());
        location.hash = '#/audit' + (p.toString() ? '?' + p.toString() : '');
      } }, h('div', { class: 'form-row' }, field('Action', action), field('Target', ttype), field('Actor', actor)),
      h('div', { class: 'form-actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Apply filters'),
        filters.action || filters.target_type || filters.actor || filters.target_id ? h('a', { class: 'btn', href: '#/audit' }, 'Clear') : null));

      function targetEl(e) {
        if (e.target_type === 'device') return h('a', { href: '#/devices/' + enc(e.target_id), text: 'computer ' + short(e.target_id) });
        if (e.target_type === 'profile') return h('a', { href: '#/profiles/' + enc(e.target_id), text: 'profile ' + short(e.target_id) });
        return h('span', { text: (e.target_type || '') + ' ' + short(e.target_id) });
      }
      function rowFor(e) {
        var det = e.details || {};
        return h('tr', null,
          h('td', null, timeEl(e.time, false)),
          h('td', null, h('span', { class: 'mono', text: e.actor || '—' }), tokenName[e.actor] ? h('div', { class: 'cell-sub', text: 'token “' + tokenName[e.actor] + '”' }) : null),
          h('td', { class: 'mono' }, h('span', { class: 'st', text: e.action })),
          h('td', null, targetEl(e)),
          h('td', { class: 'wrap' }, Object.keys(det).sort().map(function (k) { return h('div', { class: 'cell-sub' }, h('span', { class: 'mono', text: k + '=' }), det[k]); })));
      }
      var tbl = table('tbl-min-960', 'Audit log', ['Time', 'Actor', 'Action', 'Target', 'Details'], list.map(rowFor), 'No audit events match.');
      var foot = null;
      if (next != null) {
        var offset = next;
        foot = h('div', { class: 'table-foot' }, h('span', { class: 'muted', text: 'Newest first' }), actionButton('Load more', '', function () {
          return get('/audit', Object.assign({ limit: limit, offset: offset }, filters)).then(function (d) {
            items(d).forEach(function (e) { tbl.querySelector('tbody').append(rowFor(e)); });
            offset = d.next_offset;
            if (offset == null) foot.remove();
          });
        }));
      }
      ctx.mount(crumbs([['Reports'], ['Audit log']]),
        pageHead('Audit log', 'Every change made by admins, API tokens and computers'),
        h('section', { class: 'card', 'aria-label': 'Filters' }, form),
        h('section', { class: 'table-card', 'aria-label': 'Audit events' }, h('div', { class: 'scroll-x' }, tbl), foot));
    });
  }

  function short(id) { id = String(id || ''); return id.length > 12 ? id.slice(0, 8) + '…' : id; }

  // ---------------------------------------------------------------------
  // Settings: API tokens

  function viewSettings(ctx) {
    return get('/info').then(function (info) {
      info = info || {};
      state.info = info;
      updateUserChip();
      if (!info.can_manage_api_tokens) return [info, null];
      return get('/api-tokens', { limit: 500 }).then(function (t) { return [info, t]; });
    }).then(function (r) {
      var info = r[0];
      var tokens = items(r[1]);

      var infoCard = h('section', { class: 'card', 'aria-labelledby': 'srv' }, h('h2', { id: 'srv', text: 'Server' }),
        kvGrid([
          ['Version', info.version || '—'],
          ['Server URL', info.server_url || '—', 'mono'],
          ['Platforms', (info.platforms || []).map(platformLabel).join(', ') || '—'],
          ['APNs push', info.push_configured ? pill('Configured', 'green') : pill('Not configured', 'orange')],
          ['APNs topic', info.apns_topic || '—', 'mono'],
          ['Signed in as', info.actor || '—', 'mono']
        ]));
      var crumb = crumbs([['Settings'], ['API tokens']]);

      if (!info.can_manage_api_tokens) {
        ctx.mount(crumb, pageHead('API tokens', 'Admin credentials for automation and other admins'),
          h('p', { class: 'notice', text: 'API tokens can only be created, listed and revoked by admin users or with the bootstrap admin token (MDM_ADMIN_TOKEN). ' +
            (info.auth_kind === 'session' ? 'Your account has the viewer role.' : 'You are signed in with an API token.') }),
          infoCard);
        return;
      }

      var revealSlot = h('div', { 'aria-live': 'polite' });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var name = h('input', { type: 'text', required: true, maxlength: '100', placeholder: 'e.g. ci-automation' });
      var days = h('input', { type: 'number', min: '1', max: '365', step: '1', value: '90', inputmode: 'numeric' });
      var ro = h('input', { type: 'checkbox', id: 'api-ro' });
      var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, 'Create API token');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Name', name), field('Expires after (days)', days, '1 to 365 days; API tokens always expire')),
        h('label', { class: 'check', for: 'api-ro' }, ro, ' Read-only: can view and download reports, cannot change anything (use this for Power BI)'), errEl,
        h('div', { class: 'form-actions' }, submit, button('Cancel', function () { formCard.hidden = true; newBtn.setAttribute('aria-expanded', 'false'); newBtn.focus(); })));
      var formCard = h('section', { class: 'card', id: 'new-api-card', 'aria-labelledby': 'new-api', hidden: tokens.length > 0 },
        h('h2', { id: 'new-api', text: 'New API token' }), form);
      var newBtn = newToggle(formCard, name);
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        var n = name.value.trim(), d = parseInt(days.value, 10);
        if (!n) { errEl.textContent = 'Enter a name.'; name.focus(); return; }
        if (n.toLowerCase() === 'bootstrap') { errEl.textContent = 'The name “bootstrap” is reserved.'; name.focus(); return; }
        if (isNaN(d) || d < 1 || d > 365) { errEl.textContent = 'Expiry must be between 1 and 365 days.'; days.focus(); return; }
        var body = { name: n, expires_at: new Date(Date.now() + d * 86400 * 1000).toISOString(), read_only: !!ro.checked };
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

      var tokenWrap = h('div');
      function renderTokens(list) {
        clear(tokenWrap);
        tokenWrap.append(tableCard('Tokens', table('tbl-min-960', 'API tokens', ['Name', 'Prefix', 'Created', 'Last used', 'Expires', 'Status', srOnly('Actions')],
          list.map(function (t) {
            var exp = parseTime(t.expires_at);
            var s = t.revoked_at ? ['Revoked', 'gray'] : (exp !== null && exp <= Date.now()) ? ['Expired', 'orange'] : ['Active', 'green'];
            return h('tr', null,
              h('td', null, h('span', { class: 'st', text: t.name }), t.read_only ? [' ', pill('Read-only', 'blue')] : null, h('div', { class: 'cell-sub mono', text: 'api:token:' + t.id })),
              h('td', { class: 'mono', text: (t.prefix || '') + '…' }),
              h('td', { text: fmtDate(t.created_at) }),
              h('td', null, timeEl(t.last_used_at, true)),
              h('td', { text: t.expires_at ? fmtDate(t.expires_at) : 'Never' }),
              h('td', null, pill(s[0], s[1])),
              h('td', { class: 'right' }, !t.revoked_at ? actionButton('Revoke', 'btn-link', function () {
                if (!window.confirm('Revoke API token "' + t.name + '"? Anything using it stops working immediately.')) return null;
                return api('DELETE', '/api-tokens/' + enc(t.id)).then(function () {
                  toast('Token revoked');
                  return get('/api-tokens', { limit: 500 }).then(function (dd) { renderTokens(items(dd)); });
                });
              }, { 'aria-label': 'Revoke ' + t.name }) : null));
          }), 'No API tokens yet. Use + New to create one.'),
          h('p', { class: 'card-note', text: 'API tokens are for scripts and automation. They can use every admin endpoint except API token and user management. In the audit log they appear as api:token:<id>.' })));
      }
      renderTokens(tokens);

      ctx.mount(crumb, pageHead('API tokens', 'Admin credentials for automation and other admins', [newBtn]),
        formCard, revealSlot, tokenWrap, infoCard);
    });
  }

  // ---------------------------------------------------------------------
  // Settings › Users

  function userStatus(u) {
    if (u.disabled) return ['Disabled', 'gray', null];
    var lock = parseTime(u.locked_until);
    if (lock !== null && lock > Date.now()) return ['Locked', 'orange', 'Too many failed sign-ins; locked until ' + fmtTime(u.locked_until) + '. Resetting the password unlocks it.'];
    return ['Active', 'green', null];
  }

  function viewUsers(ctx) {
    var info = state.info || {};
    var crumb = crumbs([['Settings'], ['Users']]);
    if (!info.can_manage_users) {
      ctx.mount(crumb, pageHead('Users', 'People who sign in to Ordinode Console'),
        h('p', { class: 'notice', text: 'Only admins can see and manage console users.' }));
      return null;
    }
    return get('/users', { limit: 500 }).then(function (data) {
      var list = items(data);
      var me = info.user || null;
      state.userNames = state.userNames || {};
      list.forEach(function (u) { state.userNames[u.id] = u.display_name || u.username; });

      var confirmSlot = h('div', { 'aria-live': 'polite' });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var uname = h('input', { type: 'text', required: true, maxlength: '64', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', placeholder: 'e.g. jane.doe' });
      var dname = h('input', { type: 'text', maxlength: '200', autocomplete: 'off', placeholder: 'e.g. Jane Doe' });
      var role = select([['viewer', 'Viewer (read-only)'], ['admin', 'Admin']], 'viewer');
      var pw = h('input', { type: 'password', required: true, maxlength: '256', autocomplete: 'new-password' });
      var pw2 = h('input', { type: 'password', required: true, maxlength: '256', autocomplete: 'new-password' });
      var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, 'Create user');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Username', uname, '3–64 characters: a–z, 0–9 and . _ @ -'), field('Display name', dname), field('Role', role)),
        h('div', { class: 'form-row' }, field('Initial password', pw, 'At least 12 characters; share it securely'), field('Confirm password', pw2)),
        errEl,
        h('div', { class: 'form-actions' }, submit, button('Cancel', function () { formCard.hidden = true; newBtn.setAttribute('aria-expanded', 'false'); newBtn.focus(); })));
      var formCard = h('section', { class: 'card', id: 'new-user-card', 'aria-labelledby': 'new-user', hidden: true },
        h('h2', { id: 'new-user', text: 'New user' }), form);
      var newBtn = newToggle(formCard, uname, '+ New user');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        var u = uname.value.trim().toLowerCase();
        if (!USERNAME_RE.test(u)) { errEl.textContent = 'The username must be 3–64 characters: a–z, 0–9 and . _ @ -'; uname.focus(); return; }
        var problem = passwordProblem(pw.value, u);
        if (problem) { errEl.textContent = problem; pw.focus(); return; }
        if (pw.value !== pw2.value) { errEl.textContent = 'The passwords do not match.'; pw2.focus(); return; }
        submit.disabled = true;
        api('POST', '/users', { username: u, display_name: dname.value.trim(), role: role.value, password: pw.value }).then(function (nu) {
          toast('User ' + ((nu && nu.username) || u) + ' created');
          form.reset();
          formCard.hidden = true;
          newBtn.setAttribute('aria-expanded', 'false');
          ctx.reload();
        }, function (e) { errEl.textContent = e.status === 409 ? 'That username is taken.' : errMsg(e); })
          .then(function () { submit.disabled = false; pw.value = ''; pw2.value = ''; });
      });

      function after(msg) { return function () { toast(msg); ctx.reload(); }; }
      function actionsFor(u) {
        var self = me && me.id === u.id;
        var name = u.display_name || u.username;
        var selfTip = 'You cannot do this to your own account';
        return menuButton('Actions ▾', 'btn-small', function () {
          var newRole = u.role === 'admin' ? 'viewer' : 'admin';
          return [
            { label: newRole === 'admin' ? 'Change role to admin' : 'Change role to viewer', onSelect: function () {
              openConfirm(confirmSlot, {
                title: 'Make ' + name + ' ' + (newRole === 'admin' ? 'an admin' : 'a viewer') + '?',
                body: newRole === 'admin' ? 'Admins can change everything, including users and API tokens.' : 'Viewers can see everything but cannot change anything.',
                confirmLabel: 'Change role',
                onConfirm: function () { return api('PATCH', '/users/' + enc(u.id), { role: newRole }).then(after('Role changed')); }
              });
            } },
            { label: 'Reset password…', onSelect: function () {
              openConfirm(confirmSlot, {
                title: 'Reset the password of ' + name + '?',
                body: 'Signs ' + name + ' out everywhere and clears a sign-in lockout. Share the new password securely.',
                confirmLabel: 'Reset password', password: true, passwordUser: u.username,
                onConfirm: function (v) { return api('POST', '/users/' + enc(u.id) + '/password', { password: v.password }).then(after('Password reset')); }
              });
            } },
            u.disabled ? { label: 'Enable', onSelect: function () {
              openConfirm(confirmSlot, {
                title: 'Enable ' + name + '?', body: name + ' can sign in again.', confirmLabel: 'Enable',
                onConfirm: function () { return api('PATCH', '/users/' + enc(u.id), { disabled: false }).then(after('User enabled')); }
              });
            } } : { label: 'Disable', disabled: self, title: self ? selfTip : null, onSelect: function () {
              openConfirm(confirmSlot, {
                title: 'Disable ' + name + '?', body: name + ' is signed out everywhere and cannot sign in until enabled again.', confirmLabel: 'Disable', danger: true,
                onConfirm: function () { return api('PATCH', '/users/' + enc(u.id), { disabled: true }).then(after('User disabled')); }
              });
            } },
            { label: 'Delete', danger: true, disabled: self, title: self ? selfTip : null, onSelect: function () {
              openConfirm(confirmSlot, {
                title: 'Delete ' + name + '?', body: 'Removes the account and signs it out. Its entries in the audit log are kept. This cannot be undone.',
                confirmLabel: 'Delete user', danger: true, typeToConfirm: u.username,
                onConfirm: function () { return api('DELETE', '/users/' + enc(u.id)).then(after('User deleted')); }
              });
            } }
          ];
        }, { right: true, 'aria-label': 'Actions for ' + u.username, 'data-write': true });
      }

      var rows = list.map(function (u) {
        var st = userStatus(u);
        var self = me && me.id === u.id;
        return h('tr', null,
          h('td', null, h('span', { class: 'st mono', text: u.username }), self ? h('span', { class: 'muted small', text: ' (you)' }) : null),
          h('td', { text: u.display_name || '—' }),
          h('td', null, pill(roleLabel(u.role), u.role === 'admin' ? 'blue' : 'gray')),
          h('td', null, h('span', { title: st[2] || null }, pill(st[0], st[1]))),
          h('td', null, timeEl(u.last_login_at, true)),
          h('td', { class: 'right' }, actionsFor(u)));
      });
      var tbl = tableCard('Users', table('tbl-min-720', 'Console users', ['Username', 'Name', 'Role', 'Status', 'Last sign-in', srOnly('Actions')], rows, 'No users yet. Use + New user to add one.'),
        h('p', { class: 'card-note', text: 'Admins can change everything; viewers can only look. Five failed sign-ins in a row lock an account for 15 minutes (longer after further failures). Scripts should use API tokens instead of user accounts.' }));
      ctx.mount(crumb, pageHead('Users', 'People who sign in to Ordinode Console', [newBtn]), formCard, confirmSlot, tbl);
    });
  }

  // ---------------------------------------------------------------------
  // Account (change password)

  function viewAccount(ctx) {
    var info = state.info || {};
    var u = info.user;
    var crumb = crumbs([['Account']]);
    if (!u) {
      ctx.mount(crumb, pageHead('Account', 'How you are signed in'),
        h('p', { class: 'notice', text: 'You are signed in with ' + actorLabel(info.actor) + '. API tokens have no password; sign in with a user account to change one.' }));
      return null;
    }
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var cur = h('input', { type: 'password', required: true, maxlength: '256', autocomplete: 'current-password' });
    var pw = h('input', { type: 'password', required: true, maxlength: '256', autocomplete: 'new-password' });
    var pw2 = h('input', { type: 'password', required: true, maxlength: '256', autocomplete: 'new-password' });
    var submit = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Change password');
    var form = h('form', { class: 'form', novalidate: true },
      field('Current password', cur),
      field('New password', pw, 'At least 12 characters, not your username'),
      field('Confirm new password', pw2),
      errEl,
      h('div', { class: 'form-actions' }, submit));
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      if (submit.disabled) return;
      errEl.textContent = '';
      if (!cur.value) { errEl.textContent = 'Enter your current password.'; cur.focus(); return; }
      var problem = passwordProblem(pw.value, u.username);
      if (problem) { errEl.textContent = problem; pw.focus(); return; }
      if (pw.value !== pw2.value) { errEl.textContent = 'The new passwords do not match.'; pw2.focus(); return; }
      submit.disabled = true;
      api('POST', '/auth/password', { current_password: cur.value, new_password: pw.value }).then(function (res) {
        if (res && res.user) state.info.user = res.user;
        form.reset();
        toast('Password changed. Your other sessions were signed out.');
        ctx.reload();
      }, function (e) {
        errEl.textContent = e.status === 429 ? 'Too many failed attempts. Wait a few minutes and try again.' : errMsg(e);
        cur.focus();
      }).then(function () { submit.disabled = false; });
    });
    ctx.mount(crumb, pageHead('Account', 'Your Ordinode Console account'),
      h('div', { class: 'grid-2' },
        h('section', { class: 'card', 'aria-labelledby': 'acct' }, h('h2', { id: 'acct', text: 'Profile' }),
          kvGrid([
            ['Username', u.username, 'mono'],
            ['Display name', u.display_name || '—'],
            ['Role', roleLabel(u.role)],
            ['Last sign-in', fmtTime(u.last_login_at)],
            ['Password changed', fmtTime(u.password_changed_at)]
          ], 'kv-1')),
        h('section', { class: 'card', 'aria-labelledby': 'chpw' }, h('h2', { id: 'chpw', text: 'Change password' }), form)));
    return null;
  }

  // ---------------------------------------------------------------------
  // Shared helpers for the feature scripts (fleet.js, patching.js,
  // agents.js). They are loaded after this file with plain script tags and
  // register their routes and computer-record tabs here.

  window.Ordinode = Object.freeze({
    h: h, add: add, clear: clear, svg: svg, safeHref: safeHref, field: field, select: select, button: button,
    pill: pill, statusText: statusText, trunc: trunc, platformLabel: platformLabel, dash: dash, table: table, srOnly: srOnly,
    tableCard: tableCard, parseTime: parseTime, fmtTime: fmtTime, fmtDate: fmtDate, fmtAgo: fmtAgo, timeEl: timeEl,
    plural: plural, yesNo: yesNo, onOff: onOff, api: api, get: get, items: items, enc: enc, soft: soft, toast: toast, errMsg: errMsg,
    copyText: copyText, secretBox: secretBox, isViewer: isViewer, applyRole: applyRole, crumbs: crumbs,
    pageHead: pageHead, busy: busy, actionButton: actionButton, menuButton: menuButton, openConfirm: openConfirm,
    newToggle: newToggle, kvGrid: kvGrid, present: present, csvCell: csvCell, short: short, statTile: statTile,
    sevColor: sevColor, notAvailable: notAvailable, isUnavailable: isUnavailable, download: download, saveBlob: saveBlob,
    render: render, setQuery: setQuery, currentPath: currentPath, nextId: nextId, rovingKeys: rovingKeys,
    managedState: managedState, deviceName: deviceName, loadInfo: loadInfo, showUnlockCode: showUnlockCode,
    SOURCE_LABELS: SOURCE_LABELS, SOURCE_SHORT: SOURCE_SHORT, sourceList: sourceList,
    // route registers a hash route: re matches the path after "#",
    // section is the sidebar entry (data-section) to highlight, title names
    // the page in error and "not available" states.
    route: function (re, fn, section, title) { routes.push([re, fn, section, title]); },
    // deviceTab adds a computer-record tab: {id, label, render(device, ctx)
    // -> Node(s) or a Promise of them}.
    deviceTab: function (t) { deviceTabs.push(t); }
  });

  // ---------------------------------------------------------------------
  // Boot

  function boot() {
    setupLogin();
    setupShell();
    window.addEventListener('hashchange', function () { if (state.auth) render(); });
    if (sessionStorage.getItem(TOKEN_KEY)) { enter('token'); return; }
    // A console session cookie (HttpOnly) may still be valid.
    api('GET', '/auth/me', undefined, null, true).then(function (me) {
      if (me && me.kind === 'session') enter('session');
      else showLogin('');
    }, function () { showLogin(''); });
  }

  // The feature scripts (fleet.js, patching.js, agents.js) load after this
  // one with defer and register their routes before DOMContentLoaded.
  if (document.readyState !== 'complete') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
