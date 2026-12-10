// Ordinode Console: Setup (Ordinode Setup, zero-touch deployment for Macs
// and Windows PCs), the admin side. PREVIEW.
//
//   #/setup                    Workflows (list)
//   #/setup/builder[/<id>]     Builder: one workflow, ?platform=macos|windows
//   #/setup/devices            Devices: setup progress of new devices (sample data)
//   #/setup/settings           Settings: end-user branding and step defaults
//
// The workflow format lives in setupmodel.js (window.OrdinodeSetupModel);
// the server side is a temporary stub (internal/setup). Nothing here sends
// anything to a device, Jamf or Intune. Same security rules as app.js:
// data is only ever inserted as text through h(), never as HTML; no query
// language anywhere (conditions are dropdown chips).
(function () {
  'use strict';

  var O = window.Ordinode, M = window.OrdinodeSetupModel;
  if (!O || !M) return;
  var h = O.h, clear = O.clear, api = O.api, get = O.get, enc = O.enc, button = O.button, select = O.select;
  var pill = O.pill, toast = O.toast, errMsg = O.errMsg, plural = O.plural;

  var LAST_KEY = 'ordinode.setup.lastWorkflow';
  var PREVIEW_TIP = 'Preview: workflows are saved on this server, but no device runs them yet. The step library and device progress are sample data.';
  var EU = { ink: '#0B0E13' }; // the end-user screen is always dark (Night shift)

  var ICON_LAPTOP = [['rect', { x: '5', y: '5', width: '14', height: '10', rx: '1.5' }], ['path', { d: 'M3 19h18' }]];
  var ICON_WINDOWS = [['rect', { x: '4', y: '5', width: '16', height: '14', rx: '1.5' }], ['path', { d: 'M4 9h16M12 9v10' }]];
  var ICON_GRIP = [['circle', { cx: '9', cy: '6', r: '1.2' }], ['circle', { cx: '15', cy: '6', r: '1.2' }], ['circle', { cx: '9', cy: '12', r: '1.2' }], ['circle', { cx: '15', cy: '12', r: '1.2' }], ['circle', { cx: '9', cy: '18', r: '1.2' }], ['circle', { cx: '15', cy: '18', r: '1.2' }]];
  var ICON_UP = [['path', { d: 'm6 14 6-6 6 6' }]];
  var ICON_DOWN = [['path', { d: 'm6 10 6 6 6-6' }]];
  var ICON_COPY = [['rect', { x: '8', y: '8', width: '12', height: '12', rx: '2' }], ['path', { d: 'M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2' }]];
  var ICON_TRASH = [['path', { d: 'M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3' }]];
  var ICON_X = [['path', { d: 'M6 6l12 12M18 6 6 18' }]];
  var ICON_SEARCH = [['circle', { cx: '11', cy: '11', r: '7' }], ['path', { d: 'm20 20-3.5-3.5' }]];
  var ICON_PLAY = [['path', { d: 'M8 5.5v13l10-6.5z' }]];
  var ICON_PEN = [['path', { d: 'M4 20h4L19 9l-4-4L4 16v4zM13.5 6.5l4 4' }]];
  var ICON_PLUS = [['path', { d: 'M12 5v14M5 12h14' }]];
  var ICON_IMPORT = [['path', { d: 'M12 4v11m0 0 4.5-4.5M12 15l-4.5-4.5M5 19.5h14' }]];

  // put appends kids to el, skipping null (Element.append would add "null").
  function put(el) { for (var i = 1; i < arguments.length; i++) O.add(el, arguments[i]); return el; }
  function platformName(p) { return p === 'windows' ? 'Windows' : 'Mac'; }
  function osWord(p) { return p === 'windows' ? 'Windows' : 'macOS'; }
  function platIcon(p, size) { return O.svg(p === 'windows' ? ICON_WINDOWS : ICON_LAPTOP, size || 14); }
  function platChip(p) { return h('span', { class: 'su-plat' }, platIcon(p), platformName(p)); }
  function statusPill(st, version) {
    var v = M.STATUS[st] || M.STATUS.draft;
    return pill(v[0] + (version ? ' · v' + version : ''), v[1]);
  }
  function previewPill() { return h('span', { class: 'pill pill-violet su-preview', title: PREVIEW_TIP, text: 'Preview' }); }
  function tag(b, extra) { return h('span', { class: 'su-tag su-t-' + b.tone + (extra ? ' ' + extra : ''), 'aria-hidden': 'true', text: b.tag }); }
  function live(text) { var el = document.getElementById('su-live'); if (el) { el.textContent = ''; setTimeout(function () { el.textContent = text; }, 30); } }

  // head: the page title with the Preview pill next to it.
  function head(title, subtitle, actions) {
    var ph = O.pageHead(title, subtitle, actions);
    var h1 = ph.querySelector('h1');
    var line = h1.parentNode.classList.contains('title-line') ? h1.parentNode : null;
    if (!line) { line = h('div', { class: 'title-line' }); h1.parentNode.insertBefore(line, h1); put(line, h1); }
    put(line, previewPill());
    return ph;
  }

  function loadAll(paths) { return Promise.all(paths.map(function (p) { return get(p); })); }
  function groupNames() {
    return O.soft(get('/groups')).then(function (r) { return O.items(r).map(function (g) { return g.name; }).filter(Boolean).slice(0, 50); });
  }

  // ---------------------------------------------------------------------
  // Dialogs (native <dialog>: focus stays inside, Esc closes).

  function openDialog(title, body, foot, opts) {
    opts = opts || {};
    var id = O.nextId('su-dlg');
    var closeBtn = h('button', { type: 'button', class: 'icon-sq su-dlg-x', 'aria-label': 'Close', title: 'Close (Esc)' }, O.svg(ICON_X, 14));
    var dlg = h('dialog', { class: 'su-dialog' + (opts.wide ? ' su-dialog-wide' : ''), 'aria-labelledby': id },
      h('div', { class: 'su-dlg-head' }, h('div', null, h('h2', { id: id, text: title }), opts.sub ? h('p', { class: 'subtitle', text: opts.sub }) : null), closeBtn),
      h('div', { class: 'su-dlg-body' }, body),
      foot ? h('div', { class: 'su-dlg-foot' }, foot) : null);
    var back = document.activeElement;
    function close() { if (dlg.open) dlg.close(); }
    closeBtn.addEventListener('click', close);
    dlg.addEventListener('close', function () { dlg.remove(); window.removeEventListener('hashchange', close); if (back && back.isConnected) back.focus(); });
    dlg.addEventListener('click', function (e) { if (e.target === dlg) close(); });
    window.addEventListener('hashchange', close);
    document.body.append(dlg);
    dlg.showModal();
    (opts.focus || closeBtn).focus();
    return { el: dlg, close: close };
  }

  // ---------------------------------------------------------------------
  // The end-user screen in miniature (Night shift: always dark, the
  // Setup accent from Settings). Not Ordinode's look on purpose.

  function euPreview(settings, o) {
    o = o || {};
    var accent = (settings && settings.accent) || '#3DF2B0';
    var brand = (settings && settings.brand_name) || 'Setup';
    var logo = settings && settings.logo ? h('img', { class: 'su-eu-logo', src: settings.logo, alt: '' }) : h('span', { class: 'su-eu-logo su-eu-mono', 'aria-hidden': 'true', text: brand.charAt(0).toUpperCase() });
    var pct = Math.max(2, Math.min(100, Math.round(o.pct == null ? 58 : o.pct)));
    var bar = h('span', { class: 'su-eu-fill' });
    bar.style.width = pct + '%';
    var box = h('div', { class: 'su-eu' + (o.large ? ' su-eu-large' : ''), role: 'img', 'aria-label': 'Preview of the user’s setup screen: ' + (o.title || '') + ', ' + (o.meta || '') },
      h('div', { class: 'su-eu-brand' }, logo, h('span', { text: brand })),
      h('span', { class: 'su-eu-meta', text: o.meta || 'Step 4 of 6 · about 6 min left' }),
      h('span', { class: 'su-eu-title', text: o.title || 'Installing Microsoft Teams' }),
      h('span', { class: 'su-eu-track' }, bar),
      o.steps && o.steps.length ? h('ul', { class: 'su-eu-steps' }, o.steps.map(function (s) {
        return h('li', { class: 'su-eu-step is-' + s.state }, h('span', { class: 'su-eu-mark', 'aria-hidden': 'true', text: s.state === 'done' ? '✓' : '' }), h('span', { text: s.label }), s.est ? h('span', { class: 'su-eu-est', text: s.est }) : null);
      })) : null,
      o.large && settings && settings.support_text ? h('span', { class: 'su-eu-support', text: settings.support_text }) : null);
    // CSSOM (allowed by the CSP, unlike style attributes).
    box.style.setProperty('--eu-accent', /^#[0-9A-Fa-f]{6}$/.test(accent) ? accent : '#3DF2B0');
    return box;
  }

  // ---------------------------------------------------------------------
  // Condition chips: dropdowns, never typed queries.

  function condEditor(list, platform, where, onChange, ro, groups, label) {
    var wrap = h('div', { class: 'su-conds' });
    function draw(openAdd) {
      clear(wrap);
      list.forEach(function (c, i) {
        var text = M.conditionText(c, platform);
        put(wrap, h('span', { class: 'su-chip' }, h('span', { text: text }),
          ro ? null : h('button', { type: 'button', class: 'su-chip-x', 'aria-label': 'Remove condition ' + text, title: 'Remove', 'data-write': true, onClick: function () {
            list.splice(i, 1); onChange(); draw(); var b = wrap.querySelector('.su-add-cond'); if (b) b.focus();
          } }, O.svg(ICON_X, 11))));
      });
      if (ro) { if (!list.length) put(wrap, h('span', { class: 'muted small', text: 'None' })); return; }
      var fs = M.fields(platform, where).filter(function (f) { return f.field !== 'chip' || !list.some(function (c) { return c.field === 'chip'; }); });
      if (!openAdd) {
        put(wrap, h('button', { type: 'button', class: 'su-chip su-chip-add su-add-cond', 'data-write': true, onClick: function () { draw(true); }, 'aria-label': 'Add a condition' + (label ? ' to ' + label : '') }, '+ Add condition'));
        return;
      }
      var fSel = select(fs.map(function (f) { return [f.field, f.label]; }), fs[0] && fs[0].field, { 'aria-label': 'Condition', class: 'su-sel' });
      var opSel = h('select', { 'aria-label': 'Operator', class: 'su-sel' });
      var vSel = h('select', { 'aria-label': 'Value', class: 'su-sel' });
      function fill() {
        var f = M.fieldInfo(fSel.value);
        clear(opSel); f.ops.forEach(function (op) { put(opSel, h('option', { value: op, text: M.OPS[op] })); });
        clear(vSel); M.values(f.field, platform, groups).forEach(function (v) { put(vSel, h('option', { value: v[0], text: v[1] })); });
      }
      fSel.addEventListener('change', fill);
      fill();
      var add = button('Add', function () {
        list.push({ field: fSel.value, op: opSel.value, value: vSel.value });
        onChange(); draw(); var b = wrap.querySelector('.su-add-cond'); if (b) b.focus();
      }, 'btn-small btn-primary');
      var row = h('span', { class: 'su-cond-new', role: 'group', 'aria-label': 'New condition' }, fSel, opSel, vSel, add,
        button('Cancel', function () { draw(); var b = wrap.querySelector('.su-add-cond'); if (b) b.focus(); }, 'btn-small'));
      row.addEventListener('keydown', function (e) { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); draw(); var b = wrap.querySelector('.su-add-cond'); if (b) b.focus(); } });
      put(wrap, row);
      fSel.focus();
    }
    draw();
    return wrap;
  }

  // =====================================================================
  // Workflows

  function viewWorkflows(ctx) {
    return loadAll(['/setup/workflows', '/setup/devices']).then(function (r) {
      var list = O.items(r[0]), devs = O.items(r[1]);
      var ro = O.isViewer();
      var active = devs.filter(function (d) { return d.status !== 'done'; });
      var stats = h('div', { class: 'stats su-stats' },
        O.statTile('Workflows', list.length, plural(list.filter(function (w) { return w.status === 'draft'; }).length, 'draft'), null, ['apps', 'blue']),
        O.statTile('Live', list.filter(function (w) { return w.status === 'live'; }).length, 'Run on every new device in scope', null, ['check', 'green']),
        O.statTile('In pilot', list.filter(function (w) { return w.status === 'pilot'; }).length, 'Run on the pilot group only', null, ['pulse', 'blue']),
        O.statTile('Devices in setup', active.length, plural(devs.filter(function (d) { return d.status === 'failed'; }).length, 'failure') + ' · sample', '#/setup/devices', ['computer', 'amber']));

      var q = h('input', { type: 'search', placeholder: 'Search workflows', 'aria-label': 'Search workflows', value: ctx.query.get('q') || '' });
      var stSel = select([['', 'All statuses'], ['draft', 'Draft'], ['pilot', 'Pilot'], ['live', 'Live']], ctx.query.get('status') || '', { 'aria-label': 'Status' });
      var plSel = select([['', 'Mac and Windows'], ['macos', 'Mac'], ['windows', 'Windows']], ctx.query.get('platform') || '', { 'aria-label': 'Platform' });
      var tbody = h('tbody');
      var count = h('span', { class: 'grow' });
      function draw() {
        var text = q.value.trim().toLowerCase();
        var rows = list.filter(function (w) {
          if (stSel.value && w.status !== stSel.value) return false;
          if (plSel.value && (w.platforms || []).indexOf(plSel.value) < 0) return false;
          return !text || w.name.toLowerCase().indexOf(text) >= 0 || (w.scope || []).some(function (c) { return String(c.value).toLowerCase().indexOf(text) >= 0; });
        });
        O.setQuery(function (s) { ['q', 'status', 'platform'].forEach(function (k, i) { var v = [q.value.trim(), stSel.value, plSel.value][i]; if (v) s.set(k, v); else s.delete(k); }); });
        clear(tbody);
        clear(count).append(h('b', { text: String(rows.length) }), ' of ' + plural(list.length, 'workflow'));
        if (!rows.length) put(tbody, h('tr', null, h('td', { class: 'empty', colspan: 7, text: list.length ? 'No workflow matches.' : 'No workflows yet. Create one to start.' })));
        rows.forEach(function (w) {
          var href = '#/setup/builder/' + enc(w.id);
          var menu = ro ? null : O.menuButton('⋯', 'btn-small su-more', function () {
            return [{ label: 'Open in builder', onSelect: function () { location.hash = href; } },
              { label: 'Duplicate', onSelect: function () { duplicateWorkflow(w.id); } },
              { label: 'Delete…', danger: true, onSelect: function () { deleteWorkflow(w); } }];
          }, { right: true, 'aria-label': 'Actions for ' + w.name, 'data-write': true });
          put(tbody, h('tr', null,
            h('td', null, h('a', { class: 'name su-wf-name', href: href, text: w.name }), h('div', { class: 'cell-sub', text: plural(w.steps, 'step') + ' · ~' + M.fmtMin(w.essentials_min) + ' wait' })),
            h('td', null, h('span', { class: 'su-plats' }, (w.platforms || []).map(platChip))),
            h('td', { class: 'su-scope-cell' }, (w.scope || []).length ? (w.scope || []).map(function (c) { return h('span', { class: 'su-chip su-chip-sm', text: M.conditionText(c) }); }) : h('span', { class: 'muted', text: 'Every new device' })),
            h('td', null, statusPill(w.status)),
            h('td', { class: 'mono' }, 'v' + w.version),
            h('td', null, O.timeEl(w.updated_at, true), w.updated_by ? h('div', { class: 'cell-sub', text: String(w.updated_by).replace(/^user:/, '') }) : null),
            h('td', { class: 'num' }, w.devices_in_progress ? h('a', { href: '#/setup/devices?workflow=' + enc(w.id), text: String(w.devices_in_progress) }) : h('span', { class: 'muted', text: '—' })),
            h('td', { class: 'su-act' }, menu)));
        });
        O.applyRole(tbody);
      }
      [q, stSel, plSel].forEach(function (el) { el.addEventListener(el === q ? 'input' : 'change', draw); });

      function duplicateWorkflow(id) {
        get('/setup/workflows/' + enc(id)).then(function (wf) {
          var b = M.toBody(wf);
          delete b.id; b.name = wf.name + ' (copy)';
          return api('POST', '/setup/workflows', b);
        }).then(function (n) { toast('Duplicated as ' + n.name); location.hash = '#/setup/builder/' + enc(n.id); }, function (e) { toast(errMsg(e), true); });
      }
      function deleteWorkflow(w) {
        var del = button('Delete workflow', function () {
          api('DELETE', '/setup/workflows/' + enc(w.id)).then(function () { d.close(); toast('Deleted ' + w.name); ctx.reload(); }, function (e) { toast(errMsg(e), true); });
        }, 'btn-danger');
        var d = openDialog('Delete ' + w.name + '?', h('p', { text: w.status === 'draft' ? 'The draft and its steps are deleted. This cannot be undone.' : 'This workflow is ' + w.status + '. New devices in its scope stop getting it. This cannot be undone.' }),
          [button('Cancel', function () { d.close(); }), del]);
      }

      // New workflow: name + platforms.
      var nName = h('input', { type: 'text', maxlength: '120', required: true, placeholder: 'e.g. Finance · new hire' });
      var nMac = h('input', { type: 'checkbox', checked: true }), nWin = h('input', { type: 'checkbox' });
      var nErr = h('p', { class: 'form-error', role: 'alert' });
      var newCard = h('section', { class: 'card su-new', id: 'su-new', hidden: true, 'aria-labelledby': 'su-new-h' },
        h('h2', { id: 'su-new-h', text: 'New workflow' }),
        h('form', { class: 'su-new-form', novalidate: true, onSubmit: function (e) {
          e.preventDefault();
          nErr.textContent = '';
          var plats = [nMac.checked ? 'macos' : null, nWin.checked ? 'windows' : null].filter(Boolean);
          if (!nName.value.trim()) { nErr.textContent = 'Give the workflow a name.'; nName.focus(); return; }
          if (!plats.length) { nErr.textContent = 'Pick Mac, Windows or both.'; return; }
          api('POST', '/setup/workflows', M.newWorkflow(nName.value.trim(), plats)).then(function (w) { location.hash = '#/setup/builder/' + enc(w.id); }, function (e2) { nErr.textContent = errMsg(e2); });
        } },
          O.field('Name', nName),
          h('fieldset', { class: 'su-plat-pick' }, h('legend', { text: 'Runs on' }), h('label', null, nMac, ' Mac'), h('label', null, nWin, ' Windows')),
          h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, 'Create and open builder'),
            button('Cancel', function () { newCard.hidden = true; newBtn.setAttribute('aria-expanded', 'false'); newBtn.focus(); })), nErr));
      var newBtn = O.newToggle(newCard, nName, '+ New workflow');

      draw();
      ctx.mount(O.crumbs([['Setup', '#/setup'], ['Workflows']]),
        head('Setup', 'Zero-touch setup for new Macs and Windows PCs: what installs while the user waits, and what runs after.', [newBtn]),
        h('p', { class: 'notice su-note', text: PREVIEW_TIP }),
        stats, newCard,
        h('section', { class: 'table-card', 'aria-labelledby': 'su-wf-h' },
          h('div', { class: 'ar-head' }, h('h2', { id: 'su-wf-h', text: 'Workflows' })),
          h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, O.svg(ICON_SEARCH, 14), q), stSel, plSel, count),
          h('div', { class: 'scroll-x' }, h('table', { class: 'tbl su-wf-table' }, h('caption', { class: 'sr-only', text: 'Setup workflows' }),
            h('thead', null, h('tr', null, ['Workflow', 'Platform', 'Scope', 'Status', 'Version', 'Last edited', 'Devices in progress', ''].map(function (t, i) {
              return h('th', { scope: 'col', class: i === 6 ? 'num su-th-wrap' : null }, t || O.srOnly('Actions'));
            }))), tbody))));
    });
  }

  // =====================================================================
  // Builder

  function viewBuilderPick(ctx) {
    return get('/setup/workflows').then(function (r) {
      var list = O.items(r);
      var last = sessionStorage.getItem(LAST_KEY);
      var pickId = list.some(function (w) { return w.id === last; }) ? last : (list[0] && list[0].id);
      if (pickId) { location.replace('#/setup/builder/' + enc(pickId)); return; }
      ctx.mount(O.crumbs([['Setup', '#/setup'], ['Builder']]), head('Builder', null, []),
        h('section', { class: 'card empty-card' }, h('h2', { text: 'No workflow to edit' }), h('p', { class: 'muted', text: 'Create a workflow first.' }),
          h('div', null, h('a', { class: 'btn btn-primary', href: '#/setup' }, 'Go to Workflows'))));
    });
  }

  function viewBuilder(ctx, id) {
    return Promise.all([get('/setup/workflows/' + enc(id)), get('/setup/sources'), get('/setup/settings'), groupNames()]).then(function (r) {
      var wf = r[0], sources = O.items(r[1]), settings = r[2] || {}, groups = r[3];
      delete wf.checks;
      sessionStorage.setItem(LAST_KEY, wf.id);
      var ro = O.isViewer();
      var platform = ctx.query.get('platform');
      if (platform !== 'macos' && platform !== 'windows') platform = wf.macos ? 'macos' : 'windows';
      var selected = null, openDetails = false;
      var save = { timer: null, busy: false, again: false, error: '' };

      // ---- saving (autosave, half a second after the last change) ----
      var saveEl = h('span', { class: 'su-save', role: 'status' });
      function showSave() {
        clear(saveEl);
        if (ro) { put(saveEl, 'Read only'); return; }
        if (save.error) { put(saveEl, h('span', { class: 'text-red', text: 'Not saved: ' + save.error + ' ' }), button('Retry', function () { changed(true); }, 'btn-link')); return; }
        put(saveEl, save.timer || save.busy ? 'Saving…' : h('span', { title: 'Every change is saved automatically' }, '✓ Saved'));
      }
      function changed(now) {
        if (ro) return;
        clearTimeout(save.timer);
        save.error = '';
        save.timer = setTimeout(flush, now ? 0 : 500);
        showSave();
        drawChecks(); drawPreview(); drawHeadState();
      }
      function flush() {
        save.timer = null;
        if (save.busy) { save.again = true; return; }
        save.busy = true;
        showSave();
        api('PUT', '/setup/workflows/' + enc(wf.id), M.toBody(wf)).then(function (res) {
          var bumped = res.version !== wf.version || res.status !== wf.status;
          wf.status = res.status; wf.version = res.version; wf.updated_at = res.updated_at; wf.updated_by = res.updated_by;
          if (bumped) live('Started draft version ' + res.version);
        }, function (e) { save.error = errMsg(e); }).then(function () {
          save.busy = false;
          if (save.again) { save.again = false; flush(); return; }
          showSave(); drawHeadState();
        });
      }
      O.guardLeave(function () { return save.timer || save.busy ? 'Your last change is still being saved. Leave anyway?' : ''; });

      // ---- header ----
      var title = h('h1', { class: 'su-title', text: wf.name });
      var statusSlot = h('span');
      var publishSlot = h('span', { class: 'su-publish' });
      var renameBtn = ro ? null : button(O.svg(ICON_PEN, 15), function () {
        var inp = h('input', { type: 'text', class: 'input su-rename', value: wf.name, maxlength: '120', 'aria-label': 'Workflow name' });
        function done(keep) {
          if (keep && inp.value.trim() && inp.value.trim() !== wf.name) { wf.name = inp.value.trim(); changed(); }
          title.textContent = wf.name; inp.replaceWith(title); renameBtn.hidden = false; renameBtn.focus();
          document.title = wf.name + ' · Ordinode';
        }
        inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); done(true); } if (e.key === 'Escape') { e.preventDefault(); done(false); } });
        inp.addEventListener('blur', function () { if (inp.isConnected) done(true); });
        title.replaceWith(inp); renameBtn.hidden = true; inp.focus(); inp.select();
      }, 'su-icon-btn su-rename-btn', { 'data-write': true, 'aria-label': 'Rename workflow', title: 'Rename' });
      var seg = h('div', { class: 'segmented su-seg', role: 'group', 'aria-label': 'Platform' }, M.PLATFORMS.map(function (p) {
        return h('button', { type: 'button', 'aria-pressed': p[0] === platform ? 'true' : 'false', onClick: function () { setPlatform(p[0]); } }, platIcon(p[0]), p[1]);
      }));
      function setPlatform(p) {
        if (p === platform) return;
        platform = p; selected = null;
        O.setQuery(function (s) { s.set('platform', p); });
        Array.prototype.forEach.call(seg.children, function (b, i) { b.setAttribute('aria-pressed', M.PLATFORMS[i][0] === p ? 'true' : 'false'); });
        drawAll();
      }
      function drawHeadState() {
        clear(statusSlot).append(statusPill(wf.status, wf.version));
        clear(publishSlot);
        var next = wf.status === 'pilot' ? 'live' : 'pilot';
        var label = wf.status === 'live' ? 'Live' : wf.status === 'pilot' ? 'Make live' : 'Publish to pilot group';
        var b = button(label, function () { publish(next); }, 'btn-primary', { 'data-write': true });
        if (wf.status === 'live') { b.disabled = true; b.title = 'This version is live. Change a step to start draft v' + (wf.version + 1) + '.'; }
        put(publishSlot, b);
        O.applyRole(publishSlot);
      }
      var importBtn = button([O.svg(ICON_IMPORT, 14), 'Import from Jamf / Intune'], function () { openImport(); }, '', { 'data-write': true });
      var dryBtn = button([O.svg(ICON_PLAY, 14), 'Dry run'], function () { openDryRun(); });
      var headBar = h('section', { class: 'card su-head', 'aria-label': 'Workflow' },
        h('div', { class: 'su-head-main' },
          h('div', { class: 'su-head-title' }, title, renameBtn, statusSlot),
          seg),
        h('div', { class: 'su-head-actions' }, saveEl, importBtn, dryBtn, publishSlot));

      // ---- scope ("Runs on") ----
      var scopeSlot = h('div', { class: 'su-scope' });
      function drawScope() {
        clear(scopeSlot);
        var p = M.plan(wf, platform);
        var enrollChip = h('label', { class: 'su-chip su-chip-toggle' }, h('input', { type: 'checkbox', checked: !!wf.new_enrollment_only, disabled: ro, 'data-write': true, onChange: function (e) { wf.new_enrollment_only = e.target.checked; changed(); } }), 'New enrollment only');
        put(scopeSlot, h('span', { class: 'su-scope-label', text: 'Runs on' }), h('span', { class: 'su-chip su-chip-fixed' }, platIcon(platform), platformName(platform)));
        if (p) put(scopeSlot, condEditor(p.scope, platform, 'plan', changed, ro, groups, platformName(platform) + ' scope'));
        put(scopeSlot, h('span', { class: 'su-scope-sep', 'aria-hidden': 'true' }), condEditor(wf.scope, platform, 'shared', changed, ro, groups, 'the workflow scope'), enrollChip);
      }

      // ---- step library ----
      var drag = null; // {kind: 'new', type} | {kind: 'move', id}
      function addStep(type, laneName, index, src) {
        var p = M.plan(wf, platform);
        if (!p) return;
        var st = M.newStep(type, platform, src);
        var pos = M.insert(wf, platform, laneName, index, st);
        selected = st.id;
        changed(); drawLanes('card-' + st.id); drawInspector();
        live('Added ' + st.label + ' to ' + (laneName === 'essentials' ? 'Essentials' : 'Background') + ', position ' + (pos.index + 1));
      }
      var libSlot = h('aside', { class: 'su-lib', 'aria-labelledby': 'su-lib-h' });
      function drawLibrary() {
        clear(libSlot);
        put(libSlot, h('h2', { id: 'su-lib-h', class: 'su-eyebrow', text: ro ? 'Step library' : 'Add a step' }),
          ro ? null : h('p', { class: 'su-hint', text: 'Drag into a lane, or use Add.' }));
        M.TYPES.forEach(function (t) {
          var label = M.typeLabel(t.type, platform);
          var item = h('div', { class: 'su-lib-item', draggable: ro ? null : 'true' },
            tag({ tag: t.tag, tone: t.tone }),
            h('span', { class: 'su-lib-text' }, h('span', { class: 'su-lib-label', text: M.shortLabel(t.type, platform) }), h('span', { class: 'su-lib-hint', text: M.typeHint(t.type, platform) })),
            ro ? null : O.menuButton(O.svg(ICON_PLUS, 15), 'su-icon-btn su-lib-add', function () {
              return [{ label: 'Add to Essentials', onSelect: function () { addStep(t.type, 'essentials'); } },
                { label: 'Add to Background', onSelect: function () { addStep(t.type, 'background'); } }];
            }, { right: true, 'aria-label': 'Add ' + label, title: 'Add to a lane', 'data-write': true }));
          if (!ro) {
            item.addEventListener('dragstart', function (e) { drag = { kind: 'new', type: t.type }; e.dataTransfer.effectAllowed = 'copy'; e.dataTransfer.setData('text/plain', label); item.classList.add('dragging'); });
            item.addEventListener('dragend', function () { drag = null; item.classList.remove('dragging'); clearDrop(); });
          }
          put(libSlot, item);
        });
      }

      // ---- lanes ----
      var lanesSlot = h('div', { class: 'su-lanes' });
      var dropMark = h('div', { class: 'su-drop', 'aria-hidden': 'true' });
      var dropAt = null;
      function clearDrop() { dropMark.remove(); dropAt = null; Array.prototype.forEach.call(lanesSlot.querySelectorAll('.su-lane.drop-on'), function (x) { x.classList.remove('drop-on'); }); }
      function laneDrop(laneEl, listEl, laneName) {
        laneEl.addEventListener('dragover', function (e) {
          if (!drag) return;
          e.preventDefault();
          e.dataTransfer.dropEffect = drag.kind === 'new' ? 'copy' : 'move';
          var cards = Array.prototype.filter.call(listEl.children, function (c) { return c.classList.contains('su-card') && !c.classList.contains('dragging'); });
          var idx = cards.length;
          for (var i = 0; i < cards.length; i++) { var rc = cards[i].getBoundingClientRect(); if (e.clientY < rc.top + rc.height / 2) { idx = i; break; } }
          if (!dropAt || dropAt.lane !== laneName || dropAt.index !== idx) {
            clearDrop();
            dropAt = { lane: laneName, index: idx };
            laneEl.classList.add('drop-on');
            if (idx < cards.length) listEl.insertBefore(dropMark, cards[idx]); else put(listEl, dropMark);
          }
        });
        laneEl.addEventListener('dragleave', function (e) { if (!laneEl.contains(e.relatedTarget)) { laneEl.classList.remove('drop-on'); dropMark.remove(); dropAt = null; } });
        laneEl.addEventListener('drop', function (e) {
          if (!drag || !dropAt) return;
          e.preventDefault();
          var at = dropAt, d = drag;
          clearDrop(); drag = null;
          if (d.kind === 'new') { addStep(d.type, at.lane, at.index); return; }
          var st = M.find(wf, platform, d.id);
          if (!st) return;
          var pos = M.moveTo(wf, platform, d.id, at.lane, at.index);
          selected = d.id;
          changed(); drawLanes(d.id); drawInspector();
          live(M.movedText(st.step, pos, wf, platform));
        });
      }
      function stepCard(st, laneName, i, n) {
        var b = M.badge(st);
        var isSel = st.id === selected;
        var where = (laneName === 'essentials' ? 'Essentials' : 'Background') + ', step ' + (i + 1) + ' of ' + n;
        var main = h('button', { type: 'button', class: 'su-card-main', 'data-key': 'card-' + st.id, 'aria-pressed': isSel ? 'true' : 'false',
          'aria-label': st.label + '. ' + M.typeLabel(st.type, platform) + '. ' + where + (ro ? '' : '. Alt plus arrow keys move it.'), onClick: function () { selectStep(st.id); } },
          tag(b),
          h('span', { class: 'su-card-text' }, h('span', { class: 'su-card-label', text: st.label }),
            h('span', { class: 'su-card-detail' }, st.detail || (st.source && st.source.name) || M.typeHint(st.type, platform),
              (st.conditions || []).length ? h('span', { class: 'su-if', text: ' · only if ' + st.conditions.map(function (c) { return M.conditionText(c, platform); }).join(', ') }) : null)),
          st.show_user ? null : h('span', { class: 'su-hidden-tag', title: 'Not shown to the user', text: 'Hidden' }),
          h('span', { class: 'su-card-est', text: M.fmtMin(st.est_min || 0) }));
        main.addEventListener('keydown', function (e) {
          if (ro || !e.altKey || (e.key !== 'ArrowUp' && e.key !== 'ArrowDown')) return;
          e.preventDefault(); moveStep(st.id, e.key === 'ArrowUp' ? -1 : 1, 'card-');
        });
        var acts = ro ? null : h('span', { class: 'su-card-acts' },
          iconBtn(ICON_UP, 'Move ' + st.label + ' up', function () { moveStep(st.id, -1, 'up-'); }, 'up-' + st.id, laneName === 'essentials' && i === 0),
          iconBtn(ICON_DOWN, 'Move ' + st.label + ' down', function () { moveStep(st.id, 1, 'down-'); }, 'down-' + st.id, laneName === 'background' && i === n - 1),
          iconBtn(ICON_COPY, 'Duplicate ' + st.label, function () { dupStep(st.id); }, 'dup-' + st.id),
          iconBtn(ICON_TRASH, 'Remove ' + st.label, function () { removeStep(st.id); }, 'del-' + st.id, false, 'danger'));
        var card = h('li', { class: 'su-card' + (isSel ? ' selected' : ''), draggable: ro ? null : 'true', 'data-id': st.id },
          ro ? null : h('span', { class: 'su-grip', 'aria-hidden': 'true', title: 'Drag to move' }, O.svg(ICON_GRIP, 16)), main, acts);
        if (!ro) {
          card.addEventListener('dragstart', function (e) { drag = { kind: 'move', id: st.id }; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', st.label); setTimeout(function () { card.classList.add('dragging'); }, 0); });
          card.addEventListener('dragend', function () { drag = null; card.classList.remove('dragging'); clearDrop(); });
        }
        return card;
      }
      function iconBtn(icon, label, fn, key, disabled, cls) {
        return h('button', { type: 'button', class: 'su-icon-btn' + (cls ? ' ' + cls : ''), 'aria-label': label, title: label, 'data-key': key, disabled: !!disabled, 'data-write': true, onClick: fn }, O.svg(icon, 15));
      }
      function moveStep(id, delta, keyPrefix) {
        var st = M.find(wf, platform, id);
        var pos = M.move(wf, platform, id, delta);
        if (!st || !pos) return;
        changed(); drawLanes(keyPrefix + id);
        live(M.movedText(st.step, pos, wf, platform));
      }
      function dupStep(id) {
        var c = M.duplicate(wf, platform, id);
        if (!c) return;
        selected = c.id; changed(); drawLanes('card-' + c.id); drawInspector();
        live('Duplicated as ' + c.label);
      }
      function removeStep(id) {
        var at = M.find(wf, platform, id);
        if (!at) return;
        var neighbour = at.list[at.index + 1] || at.list[at.index - 1];
        var gone = M.remove(wf, platform, id);
        if (selected === id) selected = neighbour ? neighbour.id : null;
        changed(); drawLanes(neighbour ? 'card-' + neighbour.id : 'lane-' + at.lane); drawInspector();
        live('Removed ' + gone.label);
      }
      function selectStep(id) {
        selected = id;
        Array.prototype.forEach.call(lanesSlot.querySelectorAll('.su-card'), function (c) {
          var on = c.getAttribute('data-id') === id;
          c.classList.toggle('selected', on);
          c.querySelector('.su-card-main').setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        drawInspector(); drawPreview();
      }
      function drawLanes(focusKey) {
        clear(lanesSlot);
        var p = M.plan(wf, platform);
        if (!p) {
          put(lanesSlot, h('section', { class: 'card su-noplan' }, h('h2', { text: 'No ' + platformName(platform) + ' plan yet' }),
            h('p', { class: 'muted', text: 'This workflow does not run on ' + platformName(platform) + ' computers. Add a plan to give them their own steps.' }),
            ro ? null : h('div', null, button('Add a ' + platformName(platform) + ' plan', function () { wf[platform] = M.emptyPlan(); changed(); drawAll(); }, 'btn-primary', { 'data-write': true }))));
          O.applyRole(lanesSlot);
          return;
        }
        M.LANES.forEach(function (l) {
          var steps = p[l[0]];
          var mins = M.minutes(steps);
          var hid = 'su-lane-' + l[0];
          var listEl = h('ol', { class: 'su-list', 'aria-labelledby': hid });
          steps.forEach(function (st, i) { put(listEl, stepCard(st, l[0], i, steps.length)); });
          if (!steps.length) put(listEl, h('li', { class: 'su-empty', text: ro ? 'No steps.' : 'Drag a step here, or use Add in the step library.' }));
          var laneEl = h('section', { class: 'su-lane su-lane-' + l[0], 'aria-labelledby': hid, tabindex: '-1', 'data-key': 'lane-' + l[0] },
            h('div', { class: 'su-lane-head' }, h('h2', { id: hid, text: l[1] }),
              h('span', { class: 'su-lane-sub', text: l[0] === 'essentials' ? 'User waits for these · est. ' + M.fmtMin(mins) : 'Runs after the user starts working · est. ' + M.fmtMin(mins) }),
              h('span', { class: 'su-lane-count', text: plural(steps.length, 'step') })),
            listEl);
          if (!ro) laneDrop(laneEl, listEl, l[0]);
          put(lanesSlot, laneEl);
        });
        O.applyRole(lanesSlot);
        if (focusKey) {
          var f = lanesSlot.querySelector('[data-key="' + focusKey + '"]');
          if (f && f.disabled) f = f.closest('.su-card').querySelector('.su-card-main');
          if (f) f.focus();
        }
      }

      // ---- inspector ----
      var inspSlot = h('section', { class: 'card su-panel su-insp', 'aria-labelledby': 'su-insp-h' });
      function row(label, control, hint) { return O.field(label, control, hint); }
      function drawInspector() {
        clear(inspSlot);
        var at = selected ? M.find(wf, platform, selected) : null;
        put(inspSlot, h('h2', { id: 'su-insp-h', class: 'su-eyebrow', text: 'Selected step' }));
        if (!at) { put(inspSlot, h('p', { class: 'muted small', text: M.plan(wf, platform) ? 'Pick a step in a lane to see and change its settings.' : 'Add a plan first.' })); return; }
        var st = at.step;
        var b = M.badge(st);
        var n = at.list.length;
        var nameIn = h('input', { type: 'text', class: 'su-insp-name', value: st.label, maxlength: '120', disabled: ro, 'data-write': true, 'aria-label': 'Step name' });
        nameIn.addEventListener('input', function () { st.label = nameIn.value; changed(); updateCard(st); });
        var other = at.lane === 'essentials' ? 'background' : 'essentials';
        var laneBtn = ro ? null : button('Move to ' + (other === 'essentials' ? 'Essentials' : 'Background'), function () {
          var pos = M.moveTo(wf, platform, st.id, other, other === 'background' ? 0 : M.lane(wf, platform, 'essentials').length);
          changed(); drawLanes(); drawInspector(); live(M.movedText(st, pos, wf, platform));
          var x = inspSlot.querySelector('.su-lane-btn'); if (x) x.focus();
        }, 'btn-link su-lane-btn', { 'data-write': true });
        var top = h('div', { class: 'su-insp-top' }, tag(b, 'su-tag-lg'), h('div', { class: 'su-insp-head' }, nameIn,
          h('div', { class: 'muted small' }, M.typeLabel(st.type, platform) + ' · ' + (at.lane === 'essentials' ? 'Essentials' : 'Background') + ' ' + (at.index + 1) + ' of ' + n, laneBtn ? ' · ' : null, laneBtn)));
        put(inspSlot, top);

        // Source
        var kinds = M.sourceKinds(st.type, platform);
        if (kinds.length) {
          var opts = sources.filter(function (s) { return kinds.indexOf(s.kind) >= 0 && (!s.platform || s.platform === platform); });
          var srcSel = h('select', { disabled: ro, 'data-write': true });
          put(srcSel, h('option', { value: '', text: 'Choose a source…' }));
          kinds.forEach(function (k) {
            var og = h('optgroup', { label: M.SOURCE_KINDS[k] || k });
            opts.filter(function (s) { return s.kind === k; }).forEach(function (s) {
              put(og, h('option', { value: s.kind + ':' + s.ref, text: s.name + ' — ' + s.ref + (s.signed ? '' : ' (not signed)'), selected: st.source && st.source.kind === s.kind && st.source.ref === s.ref }));
            });
            if (og.children.length) put(srcSel, og);
          });
          var known = opts.some(function (s) { return st.source && s.kind === st.source.kind && s.ref === st.source.ref; });
          if (st.source && st.source.ref && !known) put(srcSel, h('option', { value: st.source.kind + ':' + st.source.ref, selected: true, text: st.source.ref + ' (missing)' }));
          var cur = opts.filter(function (s) { return st.source && s.kind === st.source.kind && s.ref === st.source.ref; })[0];
          srcSel.addEventListener('change', function () {
            var s = opts.filter(function (x) { return x.kind + ':' + x.ref === srcSel.value; })[0];
            if (s) M.setSource(st, s); else st.source = { kind: '', ref: '' };
            changed(); drawLanes(); drawInspector();
            var again = inspSlot.querySelector('select'); if (again) again.focus();
          });
          put(inspSlot, row('Source', srcSel, cur ? (cur.signed ? 'Signed' + (cur.developer ? ' by ' + cur.developer : '') : 'Not signed: publishing is blocked until it is') : 'Sample library until the Jamf and Intune import is connected'));
        } else if (st.type === 'os_update') {
          var vSel = select(M.values('os_min', platform).map(function (v) { return [v[0].replace(/^Windows 11 /, ''), v[1]]; }).concat(platform === 'windows' ? [['26H2', '26H2 (latest security update)']] : []), (st.params && st.params.min_version) || '', { disabled: ro, 'data-write': true });
          if (!vSel.value && st.params && st.params.min_version) put(vSel, h('option', { value: st.params.min_version, text: st.params.min_version, selected: true }));
          vSel.addEventListener('change', function () { st.params = st.params || {}; st.params.min_version = vSel.value; st.detail = 'Minimum ' + vSel.value; changed(); updateCard(st); });
          put(inspSlot, row('Minimum ' + osWord(platform) + ' version', vSel, platform === 'windows' ? 'Installed by PushWin, restarts once if needed' : 'Installed by PUSH, restarts once if needed'));
        } else if (st.type === 'wait') {
          st.params = st.params || {};
          var wSel = select([['app', 'An app'], ['file', 'A file'], ['profile', 'A configuration profile']], st.params.what || 'app', { disabled: ro, 'data-write': true });
          var wIn = h('input', { type: 'text', value: st.params.target || '', maxlength: '200', placeholder: platform === 'windows' ? 'e.g. C:\\Program Files\\Acme\\agent.exe' : 'e.g. /Applications/Microsoft Teams.app', disabled: ro, 'data-write': true });
          var upd = function () { st.params.what = wSel.value; st.params.target = wIn.value; st.detail = 'Until ' + (wIn.value || 'it is there'); changed(); updateCard(st); };
          wSel.addEventListener('change', upd); wIn.addEventListener('input', upd);
          put(inspSlot, h('div', { class: 'su-grid2' }, row('Wait for', wSel), row('Path or name', wIn)));
        } else {
          put(inspSlot, h('p', { class: 'su-fixed small', text: st.type === 'security_check' ? 'Ordinode checks the new device for known vulnerabilities and missing security settings and reports it under Security.' : st.type === 'restart' ? 'Restarts the device once. Keep it at the end of a lane.' : 'The next steps in this lane run only when these conditions match.' }));
        }

        // Retries, timeout, estimate
        var defR = settings.default_retries != null ? settings.default_retries : 3, defT = settings.default_timeout_min || 15;
        var rSel = select([['', 'Default (' + defR + ')']].concat([0, 1, 2, 3, 5].map(function (x) { return [String(x), x === 0 ? 'No retries' : plural(x, 'retry', 'retries')]; })), st.retries == null ? '' : String(st.retries), { disabled: ro, 'data-write': true });
        rSel.addEventListener('change', function () { st.retries = rSel.value === '' ? null : Number(rSel.value); changed(); });
        var tSel = select([['', 'Not set (' + defT + ' min)']].concat([5, 10, 15, 20, 30, 45, 60, 90, 120].map(function (x) { return [String(x), x + ' min']; })), st.timeout_min == null ? '' : String(st.timeout_min), { disabled: ro, 'data-write': true });
        if (st.timeout_min != null && !tSel.value) put(tSel, h('option', { value: String(st.timeout_min), text: st.timeout_min + ' min', selected: true }));
        tSel.addEventListener('change', function () { st.timeout_min = tSel.value === '' ? null : Number(tSel.value); changed(); });
        var eIn = h('input', { type: 'number', min: '0', max: '240', step: '1', value: String(st.est_min || 0), disabled: ro, 'data-write': true, class: 'su-num' });
        eIn.addEventListener('input', function () { var v = Math.max(0, Math.min(240, Math.round(Number(eIn.value) || 0))); st.est_min = v; changed(); updateCard(st); drawLaneHeads(); });
        var fSel = select([['', 'Continue and alert IT'], ['stop', 'Stop and show the problem screen']], st.on_failure === 'stop' ? 'stop' : '', { disabled: ro, 'data-write': true });
        fSel.addEventListener('change', function () { st.on_failure = fSel.value; changed(); });
        var show = h('input', { type: 'checkbox', checked: !!st.show_user, disabled: ro, 'data-write': true });
        var sumText = h('span', { class: 'su-sum-text' });
        function summary() {
          var r = M.retriesOf(st, settings), t = M.timeoutOf(st, settings);
          clear(sumText).append(h('span', { text: 'If it fails: ' + (r ? 'retry ' + plural(r, 'time') + ', then ' : '') + (st.on_failure === 'stop' ? 'stop and show the problem screen' : 'continue and alert IT') }),
            h('span', { text: 'Timeout: ' + t + ' min' + (st.timeout_min == null ? ' (default)' : '') + ' · Estimate: ' + M.fmtMin(st.est_min || 0) }),
            h('span', { text: 'Show to user: ' + (st.show_user ? 'yes' : 'no') }));
        }
        [rSel, tSel, fSel].forEach(function (x) { x.addEventListener('change', summary); });
        eIn.addEventListener('input', summary);
        show.addEventListener('change', function () { st.show_user = show.checked; changed(); updateCard(st); summary(); });
        summary();
        var det = h('details', { class: 'su-more-set', open: openDetails ? true : null }, h('summary', null, sumText, h('span', { class: 'su-sum-edit', 'aria-hidden': 'true', text: ro ? 'Details' : 'Change' })),
          h('div', { class: 'su-grid2' }, row('Retries', rSel), row('Timeout', tSel)),
          h('div', { class: 'su-grid2' }, row('If it still fails', fSel), row('Estimate (min)', eIn)),
          h('label', { class: 'su-check' }, show, h('span', null, 'Show to user', h('span', { class: 'field-hint', text: ' · listed on the progress screen' }))));
        det.addEventListener('toggle', function () { openDetails = det.open; });
        put(inspSlot, det);
        put(inspSlot, h('div', { class: 'field' }, h('span', { text: 'Only when' }), condEditor(st.conditions = st.conditions || [], platform, 'step', function () { changed(); updateCard(st); }, ro, groups, st.label)));
        if (!ro) put(inspSlot, h('div', { class: 'su-insp-foot' }, button([O.svg(ICON_COPY, 14), 'Duplicate'], function () { dupStep(st.id); }, 'btn-small', { 'data-write': true }),
          button([O.svg(ICON_TRASH, 14), 'Remove'], function () { removeStep(st.id); }, 'btn-small btn-danger-outline', { 'data-write': true })));
        O.applyRole(inspSlot);
      }
      function updateCard(st) {
        var card = lanesSlot.querySelector('.su-card[data-id="' + st.id + '"]');
        if (!card) return;
        var at = M.find(wf, platform, st.id);
        var fresh = stepCard(st, at.lane, at.index, at.list.length);
        card.replaceWith(fresh);
        drawLaneHeads();
      }
      function drawLaneHeads() {
        var p = M.plan(wf, platform);
        if (!p) return;
        M.LANES.forEach(function (l) {
          var sub = lanesSlot.querySelector('.su-lane-' + l[0] + ' .su-lane-sub');
          if (sub) sub.textContent = (l[0] === 'essentials' ? 'User waits for these · est. ' : 'Runs after the user starts working · est. ') + M.fmtMin(M.minutes(p[l[0]]));
        });
      }

      // ---- end-user preview ----
      var prevSlot = h('section', { class: 'card su-panel', 'aria-labelledby': 'su-prev-h' });
      function drawPreview() {
        clear(prevSlot);
        put(prevSlot, h('h2', { id: 'su-prev-h', class: 'su-eyebrow', text: 'Live preview · what the user sees' }));
        var p = M.plan(wf, platform);
        if (!p) return;
        var at = selected ? M.find(wf, platform, selected) : null;
        var ess = p.essentials.filter(function (s) { return s.show_user; });
        var cur = at && at.lane === 'essentials' && at.step.show_user ? at.step : ess[Math.min(ess.length - 1, Math.floor(ess.length / 2))];
        var note = null;
        if (at && at.lane === 'background') note = 'Background step: the user is already working. It shows only in the Details list.';
        else if (at && !at.step.show_user) note = 'Hidden from the user: the screen shows the step before it.';
        if (!cur) { put(prevSlot, h('p', { class: 'muted small', text: 'Nothing in Essentials is shown to the user.' })); return; }
        var idx = ess.indexOf(cur), total = M.minutes(ess), before = M.minutes(ess.slice(0, idx));
        var left = Math.max(1, total - before - Math.round((cur.est_min || 0) / 2));
        var verb = cur.type === 'os_update' ? 'Updating ' + osWord(platform) : cur.type === 'restart' ? 'Restarting' : cur.type === 'security_check' ? 'Checking security' : cur.type === 'wait' ? 'Waiting for ' + (cur.params && cur.params.target ? cur.params.target.split(/[\\/]/).pop() : 'the next part') : cur.type === 'condition' ? cur.label : (cur.source && cur.source.kind === 'profile' ? 'Setting up ' : 'Installing ') + cur.label;
        var steps = ess.slice(Math.max(0, idx - 1), idx + 3).map(function (s) { return { label: s.label, state: s === cur ? 'now' : ess.indexOf(s) < idx ? 'done' : 'next', est: s === cur ? '' : M.fmtMin(s.est_min || 0) }; });
        put(prevSlot, euPreview(settings, { meta: 'Step ' + (idx + 1) + ' of ' + ess.length + ' · about ' + M.fmtMin(left) + ' left', title: verb, pct: total ? ((before + (cur.est_min || 0) / 2) / total) * 100 : 50, steps: steps }),
          note ? h('p', { class: 'su-prev-note', text: note }) : null);
      }

      // ---- checks ----
      var checksSlot = h('section', { class: 'card su-panel', 'aria-labelledby': 'su-chk-h' });
      var lastChecks = [];
      function drawChecks() {
        clear(checksSlot);
        lastChecks = M.checks(wf, sources, settings);
        var mine = lastChecks.filter(function (f) { return !f.platform || f.platform === platform; });
        var other = lastChecks.filter(function (f) { return f.platform && f.platform !== platform && f.level !== 'ok'; });
        put(checksSlot, h('h2', { id: 'su-chk-h', class: 'su-eyebrow', text: 'Checks' }));
        var ul = h('ul', { class: 'su-checks' });
        mine.sort(function (a, b) { var o = { error: 0, warn: 1, ok: 2 }; return o[a.level] - o[b.level]; }).forEach(function (f) {
          var mark = f.level === 'ok' ? '✓' : f.level === 'warn' ? '!' : '✕';
          var word = f.level === 'ok' ? 'Passed: ' : f.level === 'warn' ? 'Warning: ' : 'Problem: ';
          var body = f.step_id ? h('button', { type: 'button', class: 'su-check-link', onClick: function () { selectStep(f.step_id); var c = lanesSlot.querySelector('[data-key="card-' + f.step_id + '"]'); if (c) { c.scrollIntoView({ block: 'nearest' }); c.focus(); } } }, f.text) : h('span', { text: f.text });
          put(ul, h('li', { class: 'su-chk su-chk-' + f.level }, h('span', { class: 'su-chk-mark', 'aria-hidden': 'true', text: mark }), O.srOnly(word), body));
        });
        put(checksSlot, ul);
        if (other.length) {
          var op = platform === 'macos' ? 'windows' : 'macos';
          put(checksSlot, h('p', { class: 'small' }, platformName(op) + ' plan: ' + plural(other.length, 'finding') + '. ', button('Show ' + platformName(op), function () { setPlatform(op); }, 'btn-link')));
        }
      }

      function drawAll() { drawScope(); drawLibrary(); drawLanes(); drawInspector(); drawPreview(); drawChecks(); drawHeadState(); showSave(); }

      // ---- dialogs ----
      function openDryRun() {
        var body = h('div', { class: 'su-dry' });
        var pl = platform;
        var segD = h('div', { class: 'segmented su-seg', role: 'group', 'aria-label': 'Platform' }, M.PLATFORMS.filter(function (p) { return wf[p[0]]; }).map(function (p) {
          return h('button', { type: 'button', 'aria-pressed': p[0] === pl ? 'true' : 'false', onClick: function (e) { pl = p[0]; Array.prototype.forEach.call(segD.children, function (b) { b.setAttribute('aria-pressed', b === e.currentTarget ? 'true' : 'false'); }); draw(); } }, platIcon(p[0]), p[1]);
        }));
        function draw() {
          clear(body);
          var d = M.dryRun(wf, pl, settings);
          var scale = Math.max(1, d.total);
          put(body, h('div', { class: 'su-dry-top' }, segD, h('span', { class: 'muted small', text: 'A new ' + platformName(pl) + ' with every condition met · estimates only' })));
          put(body, h('div', { class: 'stats su-dry-stats' },
            O.statTile('Essentials', M.fmtMin(d.essentials), 'The user waits', null, ['clock', 'blue']),
            O.statTile('Background', M.fmtMin(d.background), 'After the user starts working', null, ['pulse', 'gray']),
            O.statTile('Total', M.fmtMin(d.total), plural(d.steps, 'step'), null, ['chart', 'green']),
            O.statTile('Longest wait', M.fmtMin(d.worst_essentials), 'Essentials, if every timeout and retry is used', null, ['outdated', 'amber'])));
          var tb = h('tbody');
          var laneSeen = {};
          d.rows.forEach(function (rw) {
            if (!laneSeen[rw.lane]) {
              laneSeen[rw.lane] = true;
              put(tb, h('tr', { class: 'su-dry-lane' }, h('th', { scope: 'rowgroup', colspan: 5 }, rw.lane === 'essentials' ? 'Essentials · the user waits ' + M.fmtMin(d.essentials) : 'Background · ' + M.fmtMin(d.background) + ' more, while the user works (times from the end of Essentials)')));
            }
            var barEl = h('span', { class: 'su-tl-bar su-t-' + rw.tone });
            barEl.style.marginLeft = (rw.start / scale * 100) + '%';
            barEl.style.width = Math.max(0.8, rw.est / scale * 100) + '%';
            put(tb, h('tr', null,
              h('td', null, h('div', { class: 'su-dry-step' }, tag({ tag: rw.tag, tone: rw.tone }), h('span', null, h('span', { class: 'su-dry-label', text: rw.label }), rw.conditional ? h('span', { class: 'cell-sub', text: 'Only if ' + rw.conditions.join(', ') }) : null))),
              h('td', { class: 'su-tl' }, h('span', { class: 'su-tl-track' }, barEl)),
              h('td', { class: 'num', text: M.fmtMin(rw.est) }),
              h('td', { class: 'num su-eta', text: rw.lane === 'essentials' ? 'at ' + M.fmtMin(rw.end) : '+' + M.fmtMin(rw.end - d.essentials) }),
              h('td', { class: 'num muted', text: rw.timeout + ' min × ' + (rw.retries + 1) })));
          });
          if (!d.rows.length) put(tb, h('tr', null, h('td', { class: 'empty', colspan: 5, text: 'No steps.' })));
          put(body, h('div', { class: 'scroll-x' }, h('table', { class: 'tbl su-dry-table' }, h('caption', { class: 'sr-only', text: 'Dry run timeline' }),
            h('thead', null, h('tr', null, h('th', { scope: 'col', text: 'Step' }), h('th', { scope: 'col', text: 'Timeline' }), h('th', { scope: 'col', class: 'num', text: 'Takes' }), h('th', { scope: 'col', class: 'num', text: 'Done (ETA)' }), h('th', { scope: 'col', class: 'num', text: 'Timeout × tries' }))), tb)));
          var blockers = M.blocking(M.checks(wf, sources, settings)).filter(function (f) { return !f.platform || f.platform === pl; });
          put(body, blockers.length ? h('p', { class: 'warn small', text: plural(blockers.length, 'check') + ' would stop this run: ' + blockers.map(function (f) { return f.text; }).join(' ') })
            : h('p', { class: 'card-note', text: 'A dry run adds up the estimates. Nothing is sent to any device.' }));
        }
        draw();
        var dd = openDialog('Dry run · ' + wf.name, body, [button('Close', function () { dd.close(); }, 'btn-primary')], { wide: true });
      }

      function publish(target) {
        var all = M.checks(wf, sources, settings);
        var errs = M.blocking(all), warns = all.filter(function (f) { return f.level === 'warn'; });
        var go = button(target === 'live' ? 'Make live' : 'Publish to pilot group', function () {
          go.disabled = true;
          var run = function () {
            return api('POST', '/setup/workflows/' + enc(wf.id) + '/publish', { target: target }).then(function (res) {
              wf.status = res.status; wf.updated_at = res.updated_at;
              d.close(); drawHeadState(); showSave();
              toast(target === 'live' ? wf.name + ' v' + wf.version + ' is live' : wf.name + ' v' + wf.version + ' is in pilot');
            }, function (e) { go.disabled = false; toast(errMsg(e), true); });
          };
          if (save.timer) { clearTimeout(save.timer); save.timer = null; }
          (save.busy ? new Promise(function (res) { setTimeout(res, 600); }) : api('PUT', '/setup/workflows/' + enc(wf.id), M.toBody(wf)).then(function (res) { wf.version = res.version; wf.status = res.status; })).then(run, function (e) { go.disabled = false; toast(errMsg(e), true); });
        }, 'btn-primary', { disabled: errs.length > 0 });
        var body = h('div', { class: 'su-pub' },
          h('p', { text: target === 'live'
            ? 'Every new ' + (wf.macos && wf.windows ? 'Mac and Windows PC' : wf.windows ? 'Windows PC' : 'Mac') + ' in scope gets version ' + wf.version + ' during setup. Devices already set up are not changed.'
            : 'Version ' + wf.version + ' runs on new devices in the pilot group only. Everyone else keeps the live version.' }),
          h('dl', { class: 'su-pub-facts' },
            h('div', null, h('dt', { text: 'Scope' }), h('dd', { text: (wf.scope || []).map(function (c) { return M.conditionText(c); }).join(', ') || 'Every new device' })),
            h('div', null, h('dt', { text: 'Pilot group' }), h('dd', { text: target === 'live' ? '—' : 'Pilot testers (sample)' })),
            h('div', null, h('dt', { text: 'Essentials' }), h('dd', { text: M.PLATFORMS.filter(function (p) { return wf[p[0]]; }).map(function (p) { return p[1] + ' ' + M.fmtMin(M.minutes(wf[p[0]].essentials)); }).join(' · ') }))),
          errs.length ? h('div', { class: 'error-box', role: 'alert' }, h('b', { text: 'Fix these first:' }), h('ul', null, errs.map(function (f) { return h('li', { text: (f.platform ? platformName(f.platform) + ': ' : '') + f.text }); }))) : null,
          warns.length ? h('div', { class: 'warn' }, h('b', { text: plural(warns.length, 'warning') + ' (publishing still works):' }), h('ul', null, warns.map(function (f) { return h('li', { text: (f.platform ? platformName(f.platform) + ': ' : '') + f.text }); }))) : null,
          h('p', { class: 'card-note', text: 'Preview: publishing changes the status here. No device receives it yet.' }));
        var d = openDialog(target === 'live' ? 'Make ' + wf.name + ' live?' : 'Publish ' + wf.name + ' to the pilot group?', body, [button('Cancel', function () { d.close(); }), go], { focus: errs.length ? null : go });
      }

      function openImport() {
        var kinds = platform === 'windows' ? ['intune_app', 'profile', 'script', 'package'] : ['jamf_policy', 'profile', 'script', 'package'];
        var items = sources.filter(function (s) { return kinds.indexOf(s.kind) >= 0 && (!s.platform || s.platform === platform); });
        var picked = {};
        var q = h('input', { type: 'search', placeholder: 'Filter', 'aria-label': 'Filter policies and apps' });
        var laneSel = select([['background', 'Background'], ['essentials', 'Essentials']], 'background', { 'aria-label': 'Add to lane' });
        var list = h('ul', { class: 'su-imp-list' });
        var invSlot = h('div', { class: 'su-imp-inv' }, h('p', { class: 'loading small', role: 'status', text: 'Loading apps seen on your computers…' }));
        var addBtn = button('Add 0 steps', function () {
          var keys = Object.keys(picked).filter(function (k) { return picked[k]; });
          var lane = laneSel.value, firstId = null;
          keys.forEach(function (k) {
            var s = items.filter(function (x) { return x.kind + ':' + x.ref === k; })[0];
            if (!s) return;
            var type = s.kind === 'script' ? 'script' : s.kind === 'package' ? 'package' : 'app';
            var st = M.newStep(type, platform, s);
            M.insert(wf, platform, lane, null, st);
            firstId = firstId || st.id;
          });
          d.close();
          if (firstId) { selected = firstId; changed(); drawLanes('card-' + firstId); drawInspector(); live('Imported ' + plural(keys.length, 'step')); toast('Added ' + plural(keys.length, 'step') + ' to ' + (lane === 'essentials' ? 'Essentials' : 'Background')); }
        }, 'btn-primary', { disabled: true });
        function sync() {
          var n = Object.keys(picked).filter(function (k) { return picked[k]; }).length;
          addBtn.textContent = 'Add ' + plural(n, 'step');
          addBtn.disabled = !n;
        }
        function draw() {
          clear(list);
          var t = q.value.trim().toLowerCase();
          var used = {};
          M.allSteps(M.plan(wf, platform)).forEach(function (s) { if (s.source) used[s.source.kind + ':' + s.source.ref] = true; });
          items.filter(function (s) { return !t || (s.name + ' ' + s.ref).toLowerCase().indexOf(t) >= 0; }).forEach(function (s) {
            var k = s.kind + ':' + s.ref;
            var cb = h('input', { type: 'checkbox', checked: !!picked[k], onChange: function (e) { picked[k] = e.target.checked; sync(); } });
            var b = M.badge({ type: s.kind === 'script' ? 'script' : s.kind === 'package' ? 'package' : 'app', source: s });
            put(list, h('li', null, h('label', { class: 'su-imp-row' }, cb, tag(b),
              h('span', { class: 'su-imp-text' }, h('span', { class: 'su-imp-name', text: s.name }), h('span', { class: 'cell-sub', text: (M.SOURCE_KINDS[s.kind] || s.kind) + ' · ' + s.ref + (s.developer ? ' · ' + s.developer : '') })),
              s.signed ? null : pill('Not signed', 'red'), used[k] ? pill('In this workflow', 'gray') : null, h('span', { class: 'muted small', text: M.fmtMin(s.est_min || 0) }))));
          });
          if (!list.children.length) put(list, h('li', { class: 'muted small su-imp-none', text: 'Nothing matches.' }));
        }
        q.addEventListener('input', draw);
        draw();
        var sq = new URLSearchParams({ platform: platform, limit: '1' });
        get('/posture/apps?' + sq.toString()).then(function (res) {
          clear(invSlot);
          var apps = (res && res.apps) || [];
          put(invSlot, h('h3', { text: 'Apps seen on your ' + (platform === 'windows' ? 'Windows PCs' : 'Macs') }),
            h('p', { class: 'card-note', text: 'From your connected sources (read-only), for reference: pick the policy or app above that installs it.' }),
            apps.length ? h('div', { class: 'chip-list' }, apps.slice(0, 24).map(function (a) { return h('span', { class: 'su-chip su-chip-sm', title: plural(a.devices, 'computer') }, a.value, h('span', { class: 'muted', text: ' · ' + a.devices })); }))
              : h('p', { class: 'muted small', text: 'No app inventory yet.' }));
        }, function () { clear(invSlot).append(h('p', { class: 'muted small', text: 'App inventory is not available on this server.' })); });
        var body = h('div', { class: 'su-imp' },
          h('p', { class: 'notice small', text: 'Read-only: nothing changes in Jamf or Intune. Sample list: reading ' + (platform === 'windows' ? 'Intune Win32 apps and policies' : 'Jamf policies') + ' for Setup is not connected yet.' }),
          h('div', { class: 'su-imp-tools' }, h('label', { class: 'filter-box' }, O.svg(ICON_SEARCH, 14), q), h('label', { class: 'su-inline' }, 'Add to ', laneSel)),
          h('h3', { text: platform === 'windows' ? 'Intune apps, policies and scripts' : 'Jamf policies, profiles and scripts' }), list, invSlot);
        var d = openDialog('Import from ' + (platform === 'windows' ? 'Intune' : 'Jamf'), body, [button('Cancel', function () { d.close(); }), addBtn], { wide: true, sub: platformName(platform) + ' plan of ' + wf.name, focus: q });
      }

      // ---- mount ----
      drawAll();
      var side = h('aside', { class: 'su-side', 'aria-label': 'Step details, preview and checks' }, inspSlot, prevSlot, checksSlot);
      var cr = O.crumbs([['Setup', '#/setup'], ['Workflows', '#/setup'], [wf.name]]);
      put(cr, previewPill());
      ctx.mount(cr,
        headBar, scopeSlot,
        h('div', { class: 'su-builder' + (ro ? ' is-ro' : '') }, libSlot, lanesSlot, side),
        h('div', { id: 'su-live', class: 'sr-only', 'aria-live': 'polite' }));
      if (!selected) {
        var p0 = M.plan(wf, platform);
        var first = p0 && (p0.essentials[3] || p0.essentials[0] || p0.background[0]);
        if (first) selectStep(first.id);
      }
    });
  }

  // =====================================================================
  // Devices (sample progress)

  function viewDevices(ctx) {
    return loadAll(['/setup/devices', '/setup/workflows']).then(function (r) {
      var devs = O.items(r[0]), wfs = O.items(r[1]);
      var by = function (st) { return devs.filter(function (d) { return d.status === st; }).length; };
      var stats = h('div', { class: 'stats su-stats' },
        O.statTile('In progress', by('running'), 'Setting up now', null, ['pulse', 'blue']),
        O.statTile('Waiting for user', by('waiting_user'), 'Sign-in or a choice needed', null, ['clock', 'amber']),
        O.statTile('Failed', by('failed'), 'Need IT', null, ['shield', 'red']),
        O.statTile('Finished', by('done'), 'In the last 24 hours', null, ['check', 'green']));
      var stSel = select([['', 'All statuses']].concat(Object.keys(M.DEVICE_STATUS).map(function (k) { return [k, M.DEVICE_STATUS[k][0]]; })), ctx.query.get('status') || '', { 'aria-label': 'Status' });
      var wfSel = select([['', 'All workflows']].concat(wfs.map(function (w) { return [w.id, w.name]; })), ctx.query.get('workflow') || '', { 'aria-label': 'Workflow' });
      var q = h('input', { type: 'search', placeholder: 'Search device, user or serial', 'aria-label': 'Search devices', value: ctx.query.get('q') || '' });
      var tbody = h('tbody'), count = h('span', { class: 'grow' });
      function draw() {
        var t = q.value.trim().toLowerCase();
        O.setQuery(function (s) { [['status', stSel.value], ['workflow', wfSel.value], ['q', q.value.trim()]].forEach(function (kv) { if (kv[1]) s.set(kv[0], kv[1]); else s.delete(kv[0]); }); });
        var rows = devs.filter(function (d) {
          return (!stSel.value || d.status === stSel.value) && (!wfSel.value || d.workflow_id === wfSel.value) &&
            (!t || [d.device, d.user, d.serial, d.model].join(' ').toLowerCase().indexOf(t) >= 0);
        });
        clear(count).append(h('b', { text: String(rows.length) }), ' of ' + plural(devs.length, 'device'));
        clear(tbody);
        if (!rows.length) put(tbody, h('tr', null, h('td', { class: 'empty', colspan: 7, text: 'No device matches.' })));
        rows.forEach(function (d) {
          var st = M.DEVICE_STATUS[d.status] || [d.status, 'gray'];
          var pct = d.status === 'done' ? 100 : Math.round(((d.step - 1) + 0.5) / Math.max(1, d.steps) * 100);
          var fill = h('span', { class: 'su-prog-fill su-prog-' + d.status });
          fill.style.width = pct + '%';
          put(tbody, h('tr', { class: d.status === 'failed' ? 'su-row-failed' : null },
            h('td', null, h('span', { class: 'su-dev', title: d.model + ' · ' + d.serial }, platIcon(d.platform, 16), h('span', null, h('span', { class: 'name', text: d.device }), h('div', { class: 'cell-sub su-model', text: d.model })))),
            h('td', null, O.trunc(d.user, 'su-user')),
            h('td', { class: 'su-wf-cell' }, h('a', { href: '#/setup/builder/' + enc(d.workflow_id) + '?platform=' + d.platform, text: d.workflow }), h('div', { class: 'cell-sub', text: 'v' + d.version })),
            h('td', { class: 'su-prog-cell' }, h('div', { class: 'su-prog-top' }, h('b', { text: d.status === 'done' ? d.steps + '/' + d.steps : d.step + '/' + d.steps }), h('span', { class: 'su-prog-label', title: d.step_label, text: d.step_label })),
              h('span', { class: 'su-prog', role: 'img', 'aria-label': 'Step ' + d.step + ' of ' + d.steps }, fill),
              h('div', { class: 'cell-sub', text: d.phase === 'essentials' ? 'Essentials · user waits' : d.phase === 'background' ? 'Background · user working' : 'All steps done' })),
            h('td', { class: 'num', text: d.status === 'done' ? '—' : d.status === 'failed' ? 'Stopped' : '~' + M.fmtMin(d.eta_min) }),
            h('td', null, pill(st[0], st[1]), h('div', { class: 'cell-sub' }, 'started ', O.timeEl(d.started_at, true))),
            h('td', { class: 'su-fail-cell' }, (d.failures || []).length ? d.failures.map(function (f) { return h('div', { class: 'su-fail', text: f }); }) : h('span', { class: 'muted', text: '—' }))));
        });
      }
      [stSel, wfSel].forEach(function (s) { s.addEventListener('change', draw); });
      q.addEventListener('input', draw);
      draw();
      ctx.mount(O.crumbs([['Setup', '#/setup'], ['Devices']]),
        head('Setup progress', 'New devices going through Setup right now: which step they are on, how long is left, and what failed.', [button('Refresh', function () { ctx.reload(); })]),
        h('p', { class: 'notice su-note', text: 'Sample data: no device runs Setup yet. The rows follow your pilot and live workflows so the steps and names match.' }),
        stats,
        h('section', { class: 'table-card', 'aria-labelledby': 'su-dev-h' },
          h('div', { class: 'ar-head' }, h('h2', { id: 'su-dev-h', text: 'Devices in setup' })),
          h('div', { class: 'toolbar' }, h('label', { class: 'filter-box' }, O.svg(ICON_SEARCH, 14), q), stSel, wfSel, count),
          h('div', { class: 'scroll-x' }, h('table', { class: 'tbl su-dev-table' }, h('caption', { class: 'sr-only', text: 'Devices in setup' }),
            h('thead', null, h('tr', null, ['Device', 'User', 'Workflow', 'Step', 'ETA', 'Status', 'Failures'].map(function (t) { return h('th', { scope: 'col', class: t === 'ETA' ? 'num' : null, text: t }); }))), tbody))));
    });
  }

  // =====================================================================
  // Settings

  var SWATCHES = [['#3DF2B0', 'Mint'], ['#7C5CFF', 'Violet'], ['#4CC3FF', 'Sky'], ['#FFB547', 'Amber'], ['#FF6FB1', 'Pink']];

  function viewSettings(ctx) {
    return get('/setup/settings').then(function (s) {
      var ro = O.isViewer();
      var cur = JSON.parse(JSON.stringify(s || {}));
      var prev = h('div', { class: 'su-set-prev' });
      function drawPrev() {
        clear(prev).append(euPreview(cur, { large: true, meta: 'Step 4 of 6 · about 6 min left', title: 'Installing Microsoft Teams', pct: 58,
          steps: [{ label: 'Wi-Fi and VPN', state: 'done' }, { label: 'Update macOS', state: 'done' }, { label: 'Microsoft Teams', state: 'now' }, { label: 'Outlook and OneDrive', state: 'next', est: '4 min' }] }));
      }
      var brand = h('input', { type: 'text', value: cur.brand_name || '', maxlength: '60', disabled: ro, 'data-write': true });
      brand.addEventListener('input', function () { cur.brand_name = brand.value; drawPrev(); });
      var color = h('input', { type: 'color', value: cur.accent || '#3DF2B0', disabled: ro, 'data-write': true, 'aria-label': 'Accent color picker' });
      var hex = h('input', { type: 'text', value: cur.accent || '#3DF2B0', maxlength: '7', class: 'mono su-hex', disabled: ro, 'data-write': true, 'aria-label': 'Accent color (hex)', spellcheck: 'false' });
      function setColor(v, from) {
        if (!/^#[0-9A-Fa-f]{6}$/.test(v)) return;
        cur.accent = v.toUpperCase();
        if (from !== color) color.value = v; if (from !== hex) hex.value = cur.accent;
        Array.prototype.forEach.call(sw.children, function (b) { b.setAttribute('aria-pressed', b.getAttribute('data-c') === cur.accent ? 'true' : 'false'); });
        drawPrev();
      }
      color.addEventListener('input', function () { setColor(color.value, color); });
      hex.addEventListener('input', function () { setColor(hex.value.trim(), hex); });
      var sw = h('div', { class: 'su-swatches', role: 'group', 'aria-label': 'Suggested colors' }, SWATCHES.map(function (c) {
        var b = h('button', { type: 'button', class: 'su-swatch', 'data-c': c[0], 'aria-label': c[1] + ' ' + c[0], title: c[1], 'aria-pressed': c[0] === cur.accent ? 'true' : 'false', disabled: ro, 'data-write': true, onClick: function () { setColor(c[0]); } });
        b.style.setProperty('--sw', c[0]);
        return b;
      }));
      var support = h('textarea', { maxlength: '300', rows: '3', disabled: ro, 'data-write': true });
      support.value = cur.support_text || '';
      support.addEventListener('input', function () { cur.support_text = support.value; drawPrev(); });
      var logoIn = h('input', { type: 'file', accept: 'image/png,image/jpeg', disabled: ro, 'data-write': true });
      var logoErr = h('p', { class: 'form-error', role: 'alert' });
      var logoRemove = button('Remove logo', function () { cur.logo = ''; logoIn.value = ''; logoRemove.hidden = true; drawPrev(); }, 'btn-small', { 'data-write': true, hidden: !cur.logo });
      logoIn.addEventListener('change', function () {
        logoErr.textContent = '';
        var f = logoIn.files && logoIn.files[0];
        if (!f) return;
        if (!/^image\/(png|jpeg)$/.test(f.type)) { logoErr.textContent = 'Use a PNG or JPEG image.'; return; }
        if (f.size > 140 * 1024) { logoErr.textContent = 'The logo must be under 140 KB.'; return; }
        var rd = new FileReader();
        rd.onload = function () { cur.logo = String(rd.result); logoRemove.hidden = false; drawPrev(); };
        rd.readAsDataURL(f);
      });
      var defR = cur.default_retries != null ? cur.default_retries : 3;
      var rSel = select([0, 1, 2, 3, 5].map(function (x) { return [String(x), x === 0 ? 'No retries' : plural(x, 'retry', 'retries')]; }), String(defR), { disabled: ro, 'data-write': true });
      var tSel = select([5, 10, 15, 20, 30, 45, 60].map(function (x) { return [String(x), x + ' min']; }), String(cur.default_timeout_min || 15), { disabled: ro, 'data-write': true });
      var skipSel = select([['0', 'Never'], ['15', 'After 15 min'], ['30', 'After 30 min'], ['45', 'After 45 min'], ['60', 'After 1 hour']], String(cur.allow_skip_after_min || 0), { disabled: ro, 'data-write': true });
      var err = h('p', { class: 'form-error', role: 'alert' });
      var saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, 'Save settings');
      var form = h('form', { class: 'su-set', novalidate: true, onSubmit: function (e) {
        e.preventDefault();
        err.textContent = '';
        var body = { brand_name: brand.value.trim(), logo: cur.logo || '', accent: cur.accent || '#3DF2B0', support_text: support.value.trim(),
          default_retries: Number(rSel.value), default_timeout_min: Number(tSel.value), allow_skip_after_min: Number(skipSel.value) };
        if (!body.brand_name) { err.textContent = 'Give the setup screen a name.'; brand.focus(); return; }
        saveBtn.disabled = true;
        api('PUT', '/setup/settings', body).then(function () { toast('Setup settings saved'); }, function (e2) { err.textContent = errMsg(e2); }).then(function () { saveBtn.disabled = false; });
      } },
        h('section', { class: 'card', 'aria-labelledby': 'su-brand-h' }, h('h2', { id: 'su-brand-h', text: 'Branding' }),
          h('p', { class: 'card-note', text: 'What new users see while their device sets up. The screen is always dark; the accent colors the progress.' }),
          O.field('Name on the screen', brand, 'For example “Acme Setup”'),
          h('div', { class: 'field' }, h('span', { text: 'Logo' }), h('div', { class: 'su-logo-row' }, logoIn, logoRemove), h('span', { class: 'field-hint', text: 'PNG or JPEG, square, under 140 KB' }), logoErr),
          h('div', { class: 'field' }, h('span', { text: 'Accent color' }), h('div', { class: 'su-color-row' }, color, hex, sw)),
          O.field('Support text', support, 'Shown at the bottom of every screen. No passwords or links to internal tools.')),
        h('section', { class: 'card', 'aria-labelledby': 'su-def-h' }, h('h2', { id: 'su-def-h', text: 'Step defaults' }),
          h('p', { class: 'card-note', text: 'Used by every step that does not set its own.' }),
          h('div', { class: 'su-grid2' }, O.field('Retries', rSel), O.field('Timeout', tSel)),
          O.field('Let the user skip the Essentials', skipSel, 'Shows “Start working” on the progress screen after this long')),
        h('div', { class: 'actions' }, saveBtn), err);
      drawPrev();
      ctx.mount(O.crumbs([['Setup', '#/setup'], ['Settings']]),
        head('Setup settings', 'Branding of the end-user screens and the defaults of every step.', []),
        h('div', { class: 'su-set-grid' }, form, h('section', { class: 'card su-set-side', 'aria-labelledby': 'su-sp-h' }, h('h2', { id: 'su-sp-h', text: 'Preview' }), prev,
          h('p', { class: 'card-note', text: 'The Mac progress screen, as a new user sees it.' }))));
    });
  }

  O.route(/^\/setup$/, viewWorkflows, 'setup', 'Setup');
  O.route(/^\/setup\/builder$/, viewBuilderPick, 'setup-builder', 'Builder');
  O.route(/^\/setup\/builder\/([^/]+)$/, viewBuilder, 'setup-builder', 'Builder');
  O.route(/^\/setup\/devices$/, viewDevices, 'setup-devices', 'Setup progress');
  O.route(/^\/setup\/settings$/, viewSettings, 'setup-settings', 'Setup settings');
})();
