// Ordinode Console: Patch management screens (Findings, Patch catalog,
// Remediation drafts, Update plans, End-user notifications), Reports ›
// Evidence reports and the computer record's Patching tab. Ported from the
// PatchOps console. Remediation drafts and notifications are SIMULATION
// ONLY: Ordinode records them and never installs, schedules or restarts
// anything. Data is inserted as text through h(), never as HTML.
(function () {
  'use strict';

  var O = window.Ordinode;
  var F = window.OrdinodeFleet;
  if (!O || !F) return;
  var h = O.h, clear = O.clear, api = O.api, get = O.get, items = O.items, enc = O.enc;
  var button = O.button, pill = O.pill, statusText = O.statusText, table = O.table, tableCard = O.tableCard;
  var crumbs = O.crumbs, pageHead = O.pageHead, actionButton = O.actionButton, field = O.field, select = O.select;
  var timeEl = O.timeEl, plural = O.plural, toast = O.toast, errMsg = O.errMsg, dash = O.dash, fmtAgo = O.fmtAgo;
  var platformLabel = O.platformLabel, srOnly = O.srOnly, kvGrid = O.kvGrid, present = O.present;
  var sevPill = F.sevPill, nf = F.nf;
  var CR = window.OrdinodeCriteria;

  var SIM_NOTE = 'Simulation only: Ordinode records the draft for review and evidence. It never downloads, installs, elevates or restarts anything.';
  var SEVERITIES = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']];

  function simBadge() { return pill('Simulation', 'orange'); }
  function simBanner(text) { return h('p', { class: 'warn sim', role: 'note' }, h('b', { text: 'Simulation. ' }), text || SIM_NOTE); }

  function findingStatus(s) {
    return s === 'outdated' ? statusText('Outdated', 'red') : s === 'compliant' ? statusText('Compliant', 'green') : s === 'unmanaged' ? statusText('No baseline', 'gray') : statusText(s || 'Unknown', 'gray');
  }

  // A FleetDevice ID is the Ordinode Device ID unless it starts with "ext:".
  function deviceHref(id, tab) {
    id = String(id || '');
    return id.indexOf('ext:') === 0 ? '#/posture/devices/' + enc(id) : '#/devices/' + enc(id) + (tab ? '?tab=' + tab : '');
  }

  function draftButton(f, after) {
    return actionButton('Draft remediation', 'btn-small', function () {
      return api('POST', '/remediations', { device_id: f.device_id, catalog_id: f.catalog_id }).then(function () {
        toast('Remediation draft recorded (simulation: nothing is installed)');
        if (after) after();
      });
    }, { disabled: f.status !== 'outdated' || !f.catalog_id, 'aria-label': 'Draft remediation for ' + f.software_name + ' on ' + (f.hostname || f.device_id),
      title: f.status === 'outdated' ? 'Records a simulation-only draft' : 'Only outdated apps with an approved baseline can be drafted' });
  }

  function loadMore(foot, fetchPage, appendRow, offset) {
    if (offset == null) return null;
    var cur = offset;
    var b = actionButton('Load more', '', function () {
      return fetchPage(cur).then(function (d) {
        items(d).forEach(appendRow);
        cur = d && d.next_offset;
        if (cur == null) b.remove();
      });
    });
    foot.append(b);
    return b;
  }

  // ---------------------------------------------------------------------
  // Findings

  function viewFindings(ctx) {
    var q = ctx.query;
    var f = { platform: q.get('platform') || '', severity: q.get('severity') || '', status: q.get('status') || '' };
    var limit = 50;
    return get('/findings', { platform: f.platform, severity: f.severity, status: f.status, limit: limit }).then(function (data) {
      var list = items(data);
      function go(changes) {
        var nq = new URLSearchParams(q.toString());
        Object.keys(changes).forEach(function (k) { if (changes[k]) nq.set(k, changes[k]); else nq.delete(k); });
        history.replaceState(null, '', '#/findings' + (nq.toString() ? '?' + nq.toString() : ''));
        O.render();
      }
      var plat = select([['', 'All platforms'], ['macos', 'macOS'], ['windows', 'Windows']], f.platform, { 'aria-label': 'Platform' });
      var sev = select([['', 'All severities']].concat(SEVERITIES), f.severity, { 'aria-label': 'Severity' });
      var st = select([['', 'Outdated'], ['compliant', 'Compliant'], ['unmanaged', 'No approved baseline'], ['all', 'All statuses']], f.status, { 'aria-label': 'Status' });
      plat.addEventListener('change', function () { go({ platform: plat.value }); });
      sev.addEventListener('change', function () { go({ severity: sev.value }); });
      st.addEventListener('change', function () { go({ status: st.value }); });

      var tbl = table('tbl-min-960', 'Findings', ['Software', 'Computer', 'Installed', 'Approved', 'Severity', 'Status', srOnly('Actions')], [], '');
      var tbody = tbl.querySelector('tbody');
      clear(tbody);
      function row(x) {
        tbody.append(h('tr', null,
          h('td', { class: 'wrap-sm' }, h('a', { class: 'name', href: '#/findings/' + enc(x.device_id) + '/' + enc(x.identity), text: x.software_name }), h('div', { class: 'cell-sub', text: platformLabel(x.platform) })),
          h('td', null, h('a', { href: deviceHref(x.device_id, 'patching'), text: x.hostname || O.short(x.device_id) })),
          h('td', { text: x.installed_version || '—' }),
          h('td', { text: x.approved_version || '—' }),
          h('td', null, x.severity ? sevPill(x.severity) : dash()),
          h('td', null, findingStatus(x.status)),
          h('td', { class: 'right' }, x.status === 'unmanaged'
            ? h('a', { class: 'btn btn-small', 'data-write': true, href: '#/catalog?platform=' + enc(x.platform) + '&name=' + enc(x.software_name) + '&version=' + enc(x.installed_version || '') }, 'Approve baseline')
            : draftButton(x, null))));
      }
      list.forEach(row);
      if (!list.length) {
        tbody.append(h('tr', null, h('td', { class: 'empty', colspan: 7, text: f.platform || f.severity || f.status
          ? 'No findings match these filters.' : 'No outdated software. Findings compare installed apps with the approved versions in the Patch catalog.' })));
      }
      O.applyRole(tbody);
      var foot = h('div', { class: 'table-foot' }, h('span', { class: 'muted', text: 'Installed apps compared with the Patch catalog' }));
      loadMore(foot, function (off) { return get('/findings', { platform: f.platform, severity: f.severity, status: f.status, limit: limit, offset: off }); }, function (x) { row(x); O.applyRole(tbody); }, data && data.next_offset);
      ctx.mount(crumbs([['Patch management'], ['Findings']]),
        pageHead('Findings', 'Installed software below its approved version', [h('a', { class: 'btn', href: '#/catalog' }, 'Patch catalog')]),
        h('section', { class: 'table-card', 'aria-label': 'Findings' },
          h('div', { class: 'toolbar' }, plat, sev, st, h('span', { class: 'grow' }, h('b', { text: list.length + (data && data.next_offset != null ? '+' : '') }), ' findings')),
          h('div', { class: 'scroll-x' }, tbl), foot));
    });
  }

  function viewFinding(ctx, deviceId, identity) {
    return Promise.all([
      get('/findings', { device_id: deviceId, status: 'all', limit: 500 }),
      O.soft(get('/remediations', { device_id: deviceId, limit: 100 })),
      O.soft(get('/catalog'))
    ]).then(function (r) {
      var fnd = items(r[0]).filter(function (x) { return x.identity === identity; })[0];
      if (!fnd) {
        ctx.mount(crumbs([['Patch management'], ['Findings', '#/findings'], ['Not found']]), pageHead('Finding not found'),
          h('p', { class: 'notice', text: 'This software is no longer reported on that computer, or the inventory changed.' }), h('a', { class: 'btn', href: '#/findings' }, 'Back to findings'));
        return;
      }
      var entry = items(r[2]).filter(function (c) { return c.id === fnd.catalog_id; })[0];
      var drafts = items(r[1]).filter(function (x) { return !fnd.catalog_id || x.catalog_id === fnd.catalog_id; });
      ctx.mount(crumbs([['Patch management'], ['Findings', '#/findings'], [fnd.software_name]]),
        pageHead(fnd.software_name, (fnd.hostname || fnd.device_id) + ' · ' + platformLabel(fnd.platform), [
          h('a', { class: 'btn', href: deviceHref(fnd.device_id, 'patching') }, 'Open computer'),
          draftButton(fnd, function () { ctx.reload(); })]),
        h('div', { class: 'grid-2' },
          h('section', { class: 'card', 'aria-labelledby': 'fd-h' }, h('div', { class: 'card-head' }, h('h2', { id: 'fd-h', text: 'Finding' }), findingStatus(fnd.status)),
            kvGrid(present([
              ['Software', fnd.software_name], ['Identity', fnd.identity, 'mono'], ['Computer', h('a', { href: deviceHref(fnd.device_id), text: fnd.hostname || fnd.device_id })],
              ['Platform', platformLabel(fnd.platform)], ['Installed version', fnd.installed_version || '—'], ['Approved version', fnd.approved_version || 'No approved baseline'],
              ['Severity', fnd.severity ? sevPill(fnd.severity) : undefined]
            ]), 'kv-1')),
          h('section', { class: 'card', 'aria-labelledby': 'fd-c' }, h('h2', { id: 'fd-c', text: 'Approved baseline' }),
            entry ? kvGrid([['Name', entry.name], ['Identifier', entry.identifier || '—', 'mono'], ['Approved version', entry.approved_version], ['Severity', sevPill(entry.severity)], ['Updated', timeEl(entry.updated_at, false)]], 'kv-1')
              : h('div', null, h('p', { class: 'muted', text: 'No catalog entry covers this software yet.' }),
                h('a', { class: 'btn btn-small', 'data-write': true, href: '#/catalog?platform=' + enc(fnd.platform) + '&name=' + enc(fnd.software_name) + '&version=' + enc(fnd.installed_version || '') }, 'Approve a baseline')))),
        simBanner(),
        remediationTable('Remediation drafts for this computer', drafts, {}));
    });
  }

  function remediationTable(title, list, names) {
    return tableCard(title, table('tbl-min-960', title, ['Created', 'Computer', 'Software', 'Installed → target', 'Type', 'Status', 'Mode', 'Created by'], list.map(function (x) {
      return h('tr', null,
        h('td', null, timeEl(x.created_at, false)),
        h('td', null, h('a', { href: deviceHref(x.device_id, 'patching'), text: names[x.device_id] || O.short(x.device_id) })),
        h('td', { text: x.software_name }),
        h('td', { text: (x.installed_version || '?') + ' → ' + (x.target_version || '?') }),
        h('td', { class: 'mono', text: x.type === 'install_approved_package' ? 'Install approved package' : x.type }),
        h('td', null, statusText(x.status === 'draft' ? 'Draft' : x.status, 'blue')),
        h('td', null, simBadge()),
        h('td', { text: x.created_by ? x.created_by.replace(/^user:/, 'user ') : '—' }));
    }), 'No remediation drafts yet.'));
  }

  // ---------------------------------------------------------------------
  // Remediation drafts

  function viewRemediations(ctx) {
    return Promise.all([get('/remediations', { limit: 50 }), O.soft(get('/devices', { limit: 500 }))]).then(function (r) {
      var names = {};
      items(r[1]).forEach(function (d) { names[d.id] = O.deviceName(d); });
      var card = remediationTable('Drafts', items(r[0]), names);
      if (r[0] && r[0].next_offset != null) {
        var foot = h('div', { class: 'table-foot' });
        var tbody = card.querySelector('tbody');
        loadMore(foot, function (off) { return get('/remediations', { limit: 50, offset: off }); }, function (x) {
          tbody.append(remediationTable('', [x], names).querySelector('tbody tr'));
        }, r[0].next_offset);
        card.append(foot);
      }
      ctx.mount(crumbs([['Patch management'], ['Remediation drafts']]),
        pageHead('Remediation drafts', 'Typed remediation actions prepared from findings', [simBadge()]),
        simBanner('Drafts record what would be installed (the approved package for an outdated app). They are kept for review and evidence; no draft is ever executed. Create drafts from Findings or a computer’s Patching tab.'),
        card);
    });
  }

  // ---------------------------------------------------------------------
  // Patch catalog

  function viewCatalog(ctx) {
    var q = ctx.query;
    return get('/catalog').then(function (data) {
      var list = items(data);
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var plat = select([['macos', 'macOS'], ['windows', 'Windows']], q.get('platform') === 'windows' ? 'windows' : 'macos');
      var name = h('input', { type: 'text', maxlength: '120', required: true, value: q.get('name') || '', placeholder: 'e.g. Google Chrome' });
      var ident = h('input', { type: 'text', maxlength: '180', class: 'mono', spellcheck: 'false', placeholder: 'com.google.Chrome or product code (optional)' });
      var ver = h('input', { type: 'text', maxlength: '80', required: true, value: q.get('version') || '', placeholder: 'e.g. 131.0.6778.86' });
      var sev = select(SEVERITIES, 'medium');
      var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, 'Save baseline');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Platform', plat), field('Application name', name), field('Identifier', ident, 'Bundle ID (macOS) or product code (Windows)')),
        h('div', { class: 'form-row' }, field('Approved version', ver, 'Installs below this version become findings'), field('Severity', sev)),
        errEl, h('div', { class: 'form-actions' }, submit));
      var formCard = h('section', { class: 'card', id: 'cat-form', 'aria-labelledby': 'cat-new', hidden: list.length > 0 && !q.get('name') },
        h('h2', { id: 'cat-new', text: 'Approve a baseline version' }),
        h('p', { class: 'card-note', text: 'Saving an entry for an application already in the catalog updates its approved version.' }), form);
      var newBtn = O.newToggle(formCard, name, '+ New baseline');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        if (!name.value.trim()) { errEl.textContent = 'Enter the application name.'; name.focus(); return; }
        if (!ver.value.trim()) { errEl.textContent = 'Enter the approved version.'; ver.focus(); return; }
        submit.disabled = true;
        api('POST', '/catalog', { platform: plat.value, name: name.value.trim(), identifier: ident.value.trim(), approved_version: ver.value.trim(), severity: sev.value }).then(function () {
          toast('Baseline saved');
          history.replaceState(null, '', '#/catalog');
          ctx.reload();
        }, function (e) { errEl.textContent = errMsg(e); }).then(function () { submit.disabled = false; });
      });
      var rows = list.map(function (c) {
        return h('tr', null,
          h('td', { class: 'wrap-sm' }, h('b', { text: c.name }), c.identifier ? h('div', { class: 'cell-sub mono', text: c.identifier }) : null),
          h('td', { text: platformLabel(c.platform) }),
          h('td', { class: 'mono', text: c.approved_version }),
          h('td', null, sevPill(c.severity)),
          h('td', null, h('a', { href: '#/findings?status=all', text: 'Findings' })),
          h('td', null, timeEl(c.updated_at, true)),
          h('td', { class: 'right' }, actionButton('Delete', 'btn-link', function () {
            if (!window.confirm('Delete the baseline for ' + c.name + '? Its installs are no longer compared.')) return null;
            return api('DELETE', '/catalog/' + enc(c.id)).then(function () { toast('Baseline deleted'); ctx.reload(); });
          }, { 'aria-label': 'Delete ' + c.name })));
      });
      ctx.mount(crumbs([['Patch management'], ['Patch catalog']]),
        pageHead('Patch catalog', 'Administrator-approved baseline versions', [newBtn]),
        formCard,
        tableCard('Approved baselines', table('tbl-min-720', 'Approved baselines', ['Application', 'Platform', 'Approved version', 'Severity', 'Findings', 'Updated', srOnly('Actions')], rows,
          'No baselines yet. Approve a version to turn outdated installs into findings.')));
    });
  }

  // ---------------------------------------------------------------------
  // Update plans

  var PLAN_STATE = {
    draft: ['Draft', 'gray'], paused: ['Paused', 'orange'], done: ['Done', 'green'], complete: ['Complete', 'green'], overdue: ['Overdue', 'red'], on_track: ['On track', 'blue'], active: ['Active', 'blue']
  };
  var RING_STATE = { empty: ['No devices', 'gray'], done: ['Done', 'green'], overdue: ['Overdue', 'red'], upcoming: ['Upcoming', 'gray'], in_progress: ['In progress', 'blue'] };
  function planState(s) { var v = PLAN_STATE[s] || [s || 'Unknown', 'gray']; return pill(v[0], v[1]); }
  function ringState(s) { var v = RING_STATE[s] || [s || '—', 'gray']; return statusText(v[0], v[1]); }

  function progressBar(totals) {
    var t = totals || {};
    var total = t.total || 0;
    return h('div', { class: 'progress' },
      h('span', { class: 'bar bar-green', 'aria-hidden': 'true' }, h('span', { class: F.w5(total ? (t.updated || 0) / total : 0) })),
      h('span', { class: 'small', text: (t.pct != null ? Math.round(t.pct) + '%' : '—') + ' · ' + nf(t.updated) + ' updated, ' + nf(t.pending) + ' pending' + (t.no_data ? ', ' + nf(t.no_data) + ' no data' : '') }));
  }

  function planBody(p) {
    return { id: p.id, name: p.name, app: p.app, platform: p.platform || undefined, target_version: p.target_version, owner: p.owner || undefined, notes: p.notes || undefined, status: p.status,
      rings: (p.rings || []).map(function (r) { return { name: r.name, devices: r.devices || undefined, start: r.start || undefined, deadline: r.deadline || undefined }; }) };
  }

  function appClause(name) { return 'e/ Software f/ Name = "' + String(name).replace(/"/g, '') + '"'; }

  function viewPlans(ctx) {
    return get('/update-plans').then(function (data) {
      var plans = data.plans || [];
      var cards = plans.map(function (p) {
        var ringsLine = (p.rings || []).map(function (r) { return r.name + ' ' + (r.pct != null ? Math.round(r.pct) + '%' : '—'); }).join(' · ');
        return h('section', { class: 'card', 'aria-label': p.name },
          h('div', { class: 'card-head' }, h('h2', null, h('a', { href: '#/update-plans/' + enc(p.id), text: p.name })), planState(p.state || p.status)),
          h('p', { class: 'card-note', text: (p.platform ? platformLabel(p.platform) + ' · ' : '') + 'Target ' + p.target_version + (p.current_ring ? ' · current ring: ' + p.current_ring : '') + (p.owner ? ' · owner ' + p.owner : '') }),
          progressBar(p.totals),
          ringsLine ? h('p', { class: 'muted small', text: ringsLine }) : null);
      });
      var sugg = data.suggestions || [];
      var suggCard = sugg.length ? tableCard('Suggested from outdated apps', table('tbl-min-560', 'Suggestions', ['Application', 'Target', 'Behind', srOnly('Actions')], sugg.slice(0, 10).map(function (s) {
        return h('tr', null, h('td', null, s.name, h('div', { class: 'cell-sub', text: platformLabel(s.platform) })), h('td', { text: s.target_version }),
          h('td', { text: nf(s.behind) + ' of ' + nf(s.installs) }),
          h('td', { class: 'right' }, h('a', { class: 'btn btn-small', 'data-write': true, href: '#/update-plans/new?app=' + enc(s.name) + '&platform=' + enc(s.platform) + '&target=' + enc(s.target_version) }, 'Plan update')));
      }))) : null;
      ctx.mount(crumbs([['Patch management'], ['Update plans']]),
        pageHead('Update plans', 'Roll an update out in rings and track each device from inventory', [h('a', { class: 'btn btn-primary', href: '#/update-plans/new', 'data-write': true }, '+ New plan')]),
        h('p', { class: 'card-note', text: 'You deploy with your usual tools; Ordinode tracks. Devices move from pending to updated when MDM, the agent or a connected source reports the target version or newer. Nothing is installed by a plan.' }),
        plans.length ? h('div', { class: 'grid-2' }, cards) : h('section', { class: 'card' }, h('div', { class: 'empty-state' }, h('p', { text: 'No update plans yet.' }), h('p', { class: 'small', text: 'Start from a suggestion below or create one.' }))),
        suggCard);
    });
  }

  function viewPlan(ctx, id) {
    return get('/update-plans/' + enc(id), { members: 1 }).then(function (p) {
      var t = p.totals || {};
      var body = planBody(p);
      function setStatus(s, msg) { body.status = s; return api('PUT', '/update-plans/' + enc(id), body).then(function () { toast(msg); ctx.reload(); }); }
      var csvBtn = button('Export devices CSV', null);
      csvBtn.addEventListener('click', O.busy(csvBtn, function () { return O.download('/update-plans/' + enc(id) + '/devices.csv', 'plan-devices.csv'); }));
      var series = [{ label: 'Updated', count: t.updated || 0, tone: 'good' }, { label: 'Pending', count: t.pending || 0, tone: 'warn' }, { label: 'No data', count: t.no_data || 0, tone: 'neutral' }];
      var hist = (p.history || []);
      var deploySlot = h('div');
      var ringRows = (p.rings || []).map(function (r, i) {
        var dep = r.deployment;
        var depCell = h('td', { class: 'nowrap' },
          dep ? h('div', null, pill(dep.state === 'deployed' ? (dep.tool === 'intune' ? 'Deployed via Intune' : 'Deployed via Jamf') : 'Stopped', dep.state === 'deployed' ? 'green' : 'gray'),
            h('div', { class: 'cell-sub', text: dep.app_title + (dep.app_version ? ' ' + dep.app_version : '') + ' · ' + plural(dep.computers, dep.tool === 'intune' ? 'PC' : 'Mac') }),
            h('div', { class: 'cell-sub', text: (dep.by ? dep.by.replace(/^user:/, '') + ' · ' : '') + fmtAgo(dep.at) })) : null,
          p.platform === 'windows' || (dep && dep.tool === 'intune')
            ? button(dep ? 'Manage' : 'Deploy to Intune', function () { winDeployPanel(deploySlot, p, i, ctx); }, dep ? 'btn-small' : 'btn-small btn-primary', { 'data-write': true })
            : button(dep ? 'Manage' : 'Deploy to Jamf', function () { deployPanel(deploySlot, p, i, ctx); }, dep ? 'btn-small' : 'btn-small btn-primary', { 'data-write': true }));
        return h('tr', null, h('td', null, h('b', { text: (i + 1) + '. ' + r.name }), r.devices ? CR.describeInto(h('div', { class: 'cell-sub' }), r.devices) : h('div', { class: 'cell-sub', text: 'Everyone not in an earlier ring' })),
          h('td', { text: r.start || '—' }), h('td', { text: r.deadline || '—' }),
          h('td', null, progressBar(Object.assign({ total: r.total, pct: r.pct }, r.counts))),
          h('td', null, ringState(r.state), r.days_left != null ? h('div', { class: 'cell-sub', text: r.days_left >= 0 ? r.days_left + ' days left' : -r.days_left + ' days past deadline' }) : null),
          depCell);
      });
      var members = (p.rings || []).map(function (r) {
        var m = r.members || [];
        return h('details', { class: 'card' }, h('summary', { text: r.name + ' · ' + plural(m.length, 'device') }),
          h('div', { class: 'inner-table' }, table('tbl-min-720', r.name + ' devices', ['Device', 'User', 'Version', 'Status', 'Last seen'], m.map(function (x) {
            return h('tr', null, h('td', null, h('a', { href: deviceHref(x.id), text: x.hostname || x.id }), h('div', { class: 'cell-sub', text: platformLabel(x.platform) })),
              h('td', { text: x.user || '—' }), h('td', { text: x.version || '—' }),
              h('td', null, x.status === 'updated' ? statusText('Updated', 'green') : x.status === 'pending' ? statusText('Pending', 'orange') : statusText('No data', 'gray')),
              h('td', null, timeEl(x.last_seen, true)));
          }), 'No devices in this ring.')));
      });
      var stButtons = [];
      if (p.status !== 'active') stButtons.push(actionButton(p.status === 'paused' ? 'Resume' : 'Activate', '', function () { return setStatus('active', 'Plan active'); }));
      if (p.status === 'active') stButtons.push(actionButton('Pause', '', function () { return setStatus('paused', 'Plan paused'); }));
      if (p.status !== 'done') stButtons.push(actionButton('Mark done', '', function () { return setStatus('done', 'Plan marked done'); }));
      ctx.mount(crumbs([['Patch management'], ['Update plans', '#/update-plans'], [p.name]]),
        pageHead(p.name, (p.platform ? platformLabel(p.platform) + ' · ' : '') + 'Target version ' + p.target_version, [
          planState(p.state || p.status),
          h('a', { class: 'btn', 'data-write': true, href: '#/update-plans/' + enc(id) + '/edit' }, 'Edit')].concat(stButtons, [
          csvBtn,
          h('a', { class: 'btn', href: '#/reports/evidence?kind=update_plan&plan_id=' + enc(id) }, 'Evidence report'),
          actionButton('Delete', 'btn-danger-outline', function () {
            if (!window.confirm('Delete the plan "' + p.name + '"? Its progress history is removed.')) return null;
            return api('DELETE', '/update-plans/' + enc(id)).then(function () { toast('Plan deleted'); location.hash = '#/update-plans'; });
          })])),
        h('div', { class: 'dash-grid' },
          h('section', { class: 'card', 'aria-labelledby': 'pl-prog' }, h('h2', { id: 'pl-prog', text: 'Progress' }),
            h('div', { class: 'chart-row' }, F.donut(series, 'Plan progress'), F.legend(series)),
            p.current_ring ? h('p', { class: 'card-note', text: 'Current ring: ' + p.current_ring }) : null),
          h('section', { class: 'card', 'aria-labelledby': 'pl-hist' }, h('h2', { id: 'pl-hist', text: 'History' }),
            F.lineChart([{ label: 'Updated', tone: 'good', points: hist.map(function (x) { return { date: x.date, value: x.updated }; }) },
              { label: 'Pending', tone: 'warn', points: hist.map(function (x) { return { date: x.date, value: x.pending }; }) }], 'Plan history', { height: 100, min: 0 })),
          h('section', { class: 'card', 'aria-labelledby': 'pl-det' }, h('h2', { id: 'pl-det', text: 'Details' }),
            kvGrid(present([['Software', CR.describeApp(h('span'), p.app)], ['Owner', p.owner || undefined], ['Notes', p.notes || undefined], ['Updated', timeEl(p.updated_at, false)]]), 'kv-1'))),
        tableCard('Rings', table('tbl-min-960', 'Rings', ['Ring', 'Start', 'Deadline', 'Progress', 'State', 'Deployment'], ringRows, 'No rings.')),
        deploySlot,
        members);
    });
  }

  // winDeployPanel: deploy one ring to Windows through an Intune
  // Remediation (winget), assigned to an Entra group (admin only).
  function winDeployPanel(slot, p, ringIdx, ctx) {
    clear(slot);
    var ring = p.rings[ringIdx];
    var dep = ring.deployment;
    var base = '/update-plans/' + enc(p.id) + '/rings/' + (ringIdx + 1);
    var err = h('p', { class: 'form-error', role: 'alert' });
    var pkgIn = h('input', { type: 'text', class: 'mono', spellcheck: 'false', placeholder: 'e.g. Google.Chrome', 'aria-label': 'winget package ID', value: dep && dep.tool === 'intune' ? dep.app_title_id : '' });
    var pkgNote = h('p', { class: 'small muted' });
    var grpFind = h('input', { type: 'search', placeholder: 'Type the start of the group name', 'aria-label': 'Find an Entra group' });
    var grpSel = select([['', 'Search for a group…']], '', { 'aria-label': 'Entra group' });
    if (dep && dep.tool === 'intune' && dep.static_group_id) {
      clear(grpSel);
      grpSel.append(h('option', { value: dep.static_group_id, text: dep.group_name || dep.static_group_id }));
    }
    var previewEl = h('div'), statusEl = h('div');
    var confirmBox = h('input', { type: 'checkbox', id: 'wdep-ok' });
    var deployBtn = button('Deploy', null, 'btn-primary', { 'data-write': true });
    var preview = null, timer = null;
    function searchGroups() {
      var q = grpFind.value.trim();
      get('/update-plans/deploy/entra-groups', q ? { q: q } : null).then(function (r) {
        var keep = grpSel.value;
        clear(grpSel);
        var gs = items(r);
        grpSel.append(h('option', { value: '', text: gs.length ? 'Choose a group (' + gs.length + (gs.length === 25 ? '+' : '') + ')…' : 'No group starts with that' }));
        gs.forEach(function (g) { grpSel.append(h('option', { value: g.id, text: g.name })); });
        if (keep && gs.some(function (g) { return g.id === keep; })) grpSel.value = keep;
        else if (gs.length === 1) grpSel.value = gs[0].id;
      }, function (e) { err.textContent = errMsg(e); });
    }
    grpFind.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(searchGroups, 300); });
    get('/update-plans/' + enc(p.id) + '/windows-package').then(function (pk) {
      if (!pkgIn.value && pk.winget_id) pkgIn.value = pk.winget_id;
      pkgNote.textContent = pk.winget_id ? 'Suggested from Ordinode’s app catalog (' + pk.product + '). Check it on winget.run or with "winget search" if unsure.'
        : 'Ordinode does not know the winget package for "' + (pk.app_match || 'this app') + '". Find it with "winget search" and type it here.';
    }, function (e) { err.textContent = errMsg(e); });
    function loadPreview() {
      clear(previewEl);
      previewEl.append(h('p', { class: 'muted', text: 'Checking which PCs in this ring need the update…' }));
      get(base + '/deploy-windows').then(function (pv) {
        preview = pv;
        clear(previewEl);
        var skipped = Object.keys(pv.skipped || {}).map(function (k) { return plural(pv.skipped[k], 'device') + ' ' + k; });
        previewEl.append(
          h('p', null, h('b', { text: plural(pv.computers, 'PC') }), ' in ', h('b', { text: pv.ring }), ' have the app below ' + p.target_version + '.'),
          h('p', { class: 'card-note', text: 'The Remediation runs every hour on the PCs in the Entra group you choose. Each PC checks its own version and only updates if it is below ' + p.target_version + '; up-to-date PCs are left alone.' }),
          skipped.length ? h('p', { class: 'small muted', text: 'Not counted: ' + skipped.join(' · ') + '.' }) : null,
          pv.members && pv.members.length ? h('details', null, h('summary', { text: 'Show the ' + plural(pv.members.length, 'PC') }),
            h('div', { class: 'inner-table' }, table('tbl-min-560', 'PCs to update', ['PC', 'User', 'Installed'], pv.members.slice(0, 500).map(function (m) {
              return h('tr', null, h('td', null, h('a', { href: deviceHref(m.id), text: m.hostname || m.id })), h('td', { text: m.user || '—' }), h('td', { class: 'mono', text: m.version || '—' }));
            }), ''))) : null);
        deployBtn.textContent = (dep ? 'Redeploy' : 'Deploy') + ' for ' + plural(pv.computers, 'PC');
      }, function (e) { clear(previewEl); err.textContent = errMsg(e); });
    }
    function loadStatus() {
      if (!dep) return;
      get(base + '/deploy-status').then(function (st) {
        clear(statusEl);
        var keys = Object.keys(st || {});
        statusEl.append(h('p', { class: 'small' }, h('b', { text: 'Intune says: ' }), keys.length ? keys.map(function (k) { return k + ' ' + st[k]; }).join(' · ') : 'no runs yet (PCs run it within an hour of their next check-in)'));
      }, function (e) { statusEl.append(h('p', { class: 'muted small', text: 'Intune status unavailable: ' + errMsg(e) })); });
    }
    deployBtn.addEventListener('click', O.busy(deployBtn, function () {
      err.textContent = '';
      if (!pkgIn.value.trim()) { err.textContent = 'Enter the winget package ID.'; return null; }
      if (!grpSel.value) { err.textContent = 'Choose the Entra group.'; return null; }
      if (!preview) { err.textContent = 'Wait for the PC count.'; return null; }
      if (!confirmBox.checked) { err.textContent = 'Tick the confirmation box first.'; return null; }
      var gname = grpSel.options[grpSel.selectedIndex] ? grpSel.options[grpSel.selectedIndex].text : '';
      return api('POST', base + '/deploy-windows', { winget_id: pkgIn.value.trim(), group_id: grpSel.value, group_name: gname, confirm_computers: preview.computers }).then(function () {
        toast('Deployed through Intune');
        ctx.reload();
      }, function (e) { err.textContent = errMsg(e); loadPreview(); });
    }));
    var stopBtn = dep && dep.state === 'deployed' ? actionButton('Stop deployment', 'btn-danger-outline', function () {
      if (!window.confirm('Stop the Intune Remediation for "' + ring.name + '"? Its assignment is removed; PCs that already updated keep the new version.')) return null;
      return api('POST', base + '/stop').then(function () { toast('Deployment stopped'); ctx.reload(); });
    }) : null;
    slot.append(h('section', { class: 'card deploy-card', 'aria-label': 'Deploy ' + ring.name + ' through Intune' },
      h('div', { class: 'card-head' }, h('h2', { text: (dep ? 'Intune deployment · ' : 'Deploy through Intune · ') + ring.name }), button('Close', function () { clear(slot); }, 'btn-small')),
      dep ? h('div', { class: 'notice' }, (dep.state === 'deployed' ? 'Deployed ' : 'Stopped ') + fmtAgo(dep.at) + ' · winget ' + dep.app_title_id + ' · Entra group "' + (dep.group_name || dep.static_group_id) + '"') : null,
      statusEl,
      h('h3', { text: '1. Package' }), field('winget package ID', pkgIn), pkgNote,
      h('h3', { text: '2. Entra group' }), field('Find a group', grpFind), field('Group', grpSel, 'Start with a small pilot group.'),
      h('h3', { text: '3. PCs' }), previewEl,
      h('h3', { text: '4. Confirm' }),
      h('label', { class: 'check', for: 'wdep-ok' }, confirmBox, ' I understand Ordinode creates an Intune Remediation that silently updates this app with winget on PCs in the group that are below the target version.'),
      err, h('div', { class: 'form-actions' }, deployBtn, stopBtn)));
    searchGroups();
    loadPreview();
    loadStatus();
    slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // deployPanel: deploy one ring through Jamf App Installers (admin only).
  // Steps: pick the Jamf App Catalog title, review the Macs, confirm.
  function deployPanel(slot, p, ringIdx, ctx) {
    clear(slot);
    var ring = p.rings[ringIdx];
    var dep = ring.deployment;
    var base = '/update-plans/' + enc(p.id) + '/rings/' + (ringIdx + 1);
    var err = h('p', { class: 'form-error', role: 'alert' });
    var am = String(p.app || '').match(/f\/ Name \S+ (?:"([^"]+)"|'([^']+)'|([^\s)]+))/);
    var appName = am ? am[1] || am[2] || am[3] : '';
    var titleIn = h('input', { type: 'search', value: appName, placeholder: 'Google Chrome', 'aria-label': 'Jamf App Catalog search' });
    var titles = h('div', { class: 'chip-list' });
    var picked = dep && dep.state === 'deployed' ? { id: dep.app_title_id, name: dep.app_title, version: dep.app_version } : null;
    var pickedEl = h('p', { class: 'small' });
    var previewEl = h('div');
    var statusEl = h('div');
    var confirmBox = h('input', { type: 'checkbox', id: 'dep-ok' });
    var deployBtn = button('Deploy', null, 'btn-primary', { 'data-write': true });
    var preview = null;
    function drawPicked() {
      clear(pickedEl);
      pickedEl.append(picked ? [h('span', { class: 'muted', text: 'App to deploy: ' }), h('b', { text: picked.name }), picked.version ? ' ' + picked.version + ' (current version in the Jamf App Catalog)' : ''] : h('span', { class: 'muted', text: 'Search the Jamf App Catalog and pick the app.' }));
      drawButton();
    }
    function drawButton() {
      var n = preview ? preview.computers : 0;
      deployBtn.textContent = n ? (dep ? 'Redeploy to ' : 'Deploy to ') + plural(n, 'Mac') : 'Deploy';
    }
    function search() {
      err.textContent = '';
      clear(titles);
      var q = titleIn.value.trim();
      if (!q) return null;
      titles.append(h('span', { class: 'muted small', text: 'Searching Jamf…' }));
      return get('/update-plans/deploy/titles', { q: q }).then(function (r) {
        clear(titles);
        var list = items(r);
        if (!list.length) titles.append(h('span', { class: 'muted small', text: 'Not in the Jamf App Catalog. Only App Catalog titles can be deployed from Ordinode for now.' }));
        list.forEach(function (t) {
          titles.append(button((picked && picked.id === t.id ? '✓ ' : '') + t.name + (t.version ? ' · ' + t.version : ''), function () { picked = t; drawPicked(); search(); }, 'btn-small chip' + (picked && picked.id === t.id ? ' chip-on' : '')));
        });
      }, function (e) { clear(titles); err.textContent = errMsg(e); });
    }
    function loadPreview() {
      clear(previewEl);
      previewEl.append(h('p', { class: 'muted', text: 'Checking which Macs in this ring need the update…' }));
      return get(base + '/deploy').then(function (pv) {
        preview = pv;
        clear(previewEl);
        var skipped = Object.keys(pv.skipped || {}).map(function (k) { return plural(pv.skipped[k], 'device') + ' ' + k; });
        previewEl.append(
          h('p', null, h('b', { text: plural(pv.computers, 'Mac') }), ' in ', h('b', { text: pv.ring }), ' have the app below ' + p.target_version + ' and will get the update from Jamf.'),
          skipped.length ? h('p', { class: 'card-note', text: 'Not included: ' + skipped.join(' · ') + '.' }) : null,
          pv.members && pv.members.length ? h('details', null, h('summary', { text: 'Show the ' + plural(pv.members.length, 'Mac') }),
            h('div', { class: 'inner-table' }, table('tbl-min-560', 'Macs to update', ['Mac', 'User', 'Installed'], pv.members.slice(0, 500).map(function (m) {
              return h('tr', null, h('td', null, h('a', { href: deviceHref(m.id), text: m.hostname || m.id })), h('td', { text: m.user || '—' }), h('td', { class: 'mono', text: m.version || '—' }));
            }), ''))) : null);
        drawButton();
      }, function (e) { clear(previewEl); err.textContent = errMsg(e); });
    }
    function loadStatus() {
      if (!dep) return;
      clear(statusEl);
      get(base + '/deploy-status').then(function (st) {
        clear(statusEl);
        var keys = Object.keys(st || {}).filter(function (k) { return typeof st[k] === 'number' || typeof st[k] === 'string'; });
        statusEl.append(h('p', { class: 'small' }, h('b', { text: 'Jamf says: ' }), keys.length ? keys.map(function (k) { return k.replace(/([A-Z])/g, ' $1').toLowerCase() + ' ' + st[k]; }).join(' · ') : 'no installation data yet'));
      }, function (e) { clear(statusEl); statusEl.append(h('p', { class: 'muted small', text: 'Jamf status unavailable: ' + errMsg(e) })); });
    }
    deployBtn.addEventListener('click', O.busy(deployBtn, function () {
      err.textContent = '';
      if (!picked) { err.textContent = 'Pick the app from the Jamf App Catalog first.'; return null; }
      if (!preview || !preview.computers) { err.textContent = 'No Macs in this ring need the update.'; return null; }
      if (!confirmBox.checked) { err.textContent = 'Tick the confirmation box first.'; return null; }
      return api('POST', base + '/deploy', { app_title_id: picked.id, confirm_computers: preview.computers }).then(function (d) {
        toast('Deployed to ' + plural(d.computers, 'Mac') + ' through Jamf');
        ctx.reload();
      }, function (e) { err.textContent = errMsg(e); loadPreview(); });
    }));
    var stopBtn = dep && dep.state === 'deployed' ? actionButton('Stop deployment', 'btn-danger-outline', function () {
      if (!window.confirm('Stop the Jamf deployment for "' + ring.name + '"? Macs that already updated keep the app; Jamf stops installing it on the rest.')) return null;
      return api('POST', base + '/stop').then(function () { toast('Deployment stopped'); ctx.reload(); });
    }) : null;
    titleIn.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); search(); } });
    slot.append(h('section', { class: 'card deploy-card', 'aria-label': 'Deploy ' + ring.name + ' through Jamf' },
      h('div', { class: 'card-head' }, h('h2', { text: (dep ? 'Jamf deployment · ' : 'Deploy through Jamf · ') + ring.name }), button('Close', function () { clear(slot); }, 'btn-small')),
      dep ? h('div', { class: 'notice' }, (dep.state === 'deployed' ? 'Deployed ' : 'Stopped ') + fmtAgo(dep.at) + ' · ' + dep.app_title + ' · ' + plural(dep.computers, 'Mac') + ' · Jamf group "' + dep.group_name + '"') : null,
      statusEl,
      h('h3', { text: '1. App' }),
      h('div', { class: 'form-row' }, field('Jamf App Catalog', titleIn), h('div', { class: 'form-actions' }, button('Search', function () { search(); }, 'btn-small'))),
      titles, pickedEl,
      h('h3', { text: '2. Macs' }), previewEl,
      h('h3', { text: '3. Confirm' }),
      h('label', { class: 'check', for: 'dep-ok' }, confirmBox, ' I understand Jamf will install this app on these Macs automatically (Ordinode creates a group and an App Installers deployment in Jamf).'),
      err,
      h('div', { class: 'form-actions' }, deployBtn, stopBtn)));
    drawPicked();
    if (titleIn.value) search();
    loadPreview();
    loadStatus();
    slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function viewPlanNew(ctx) {
    var q = ctx.query;
    var app = q.get('app') || '';
    renderPlanForm(ctx, {
      name: app ? app + ' ' + (q.get('target') || '') : '', app: app ? appClause(app) : '', platform: q.get('platform') || '', target_version: q.get('target') || '', status: 'draft',
      rings: [{ name: 'Pilot', devices: '', start: '', deadline: '' }, { name: 'Everyone else', devices: '', start: '', deadline: '' }]
    }, true);
  }

  function viewPlanEdit(ctx, id) {
    return get('/update-plans/' + enc(id)).then(function (p) { renderPlanForm(ctx, planBody(p), false); });
  }

  function renderPlanForm(ctx, p, isNew) {
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var name = h('input', { type: 'text', maxlength: '80', value: p.name || '', required: true });
    var app = CR.appPicker({ clause: p.app || '', label: 'Software' });
    var plat = select([['', 'Any platform'], ['macos', 'macOS'], ['windows', 'Windows']], p.platform || '');
    var target = h('input', { type: 'text', maxlength: '80', value: p.target_version || '', placeholder: 'e.g. 131.0.6778.86' });
    var owner = h('input', { type: 'text', maxlength: '120', value: p.owner || '' });
    var notes = h('textarea', { class: 'input', rows: '2', maxlength: '1000' });
    notes.value = p.notes || '';
    var status = select([['draft', 'Draft'], ['active', 'Active'], ['paused', 'Paused'], ['done', 'Done']], p.status || 'draft');
    var ringsBox = h('div', { class: 'items' });
    var rings = [];
    function addRing(r) {
      if (rings.length >= 6) { toast('A plan has at most 6 rings', true); return null; }
      r = r || { name: 'Ring ' + (rings.length + 1) };
      var x = {
        name: h('input', { type: 'text', maxlength: '60', value: r.name || '' }),
        devices: CR.builder({ query: r.devices || '', compact: true, title: 'Computers in this ring', empty: 'No criteria: everyone not in an earlier ring.' }),
        start: h('input', { type: 'date', value: r.start || '' }),
        deadline: h('input', { type: 'date', value: r.deadline || '' })
      };
      x.el = h('div', { class: 'item-row ring-row', role: 'group', 'aria-label': 'Ring' },
        h('label', { class: 'field' }, 'Ring name', x.name),
        h('label', { class: 'field' }, 'Start', x.start),
        h('label', { class: 'field' }, 'Deadline', x.deadline),
        button('Remove', function () { if (rings.length <= 1) { toast('A plan needs at least one ring', true); return; } rings.splice(rings.indexOf(x), 1); x.el.remove(); }, 'btn-small'),
        h('div', { class: 'field ring-computers' }, h('span', { text: 'Computers' }), x.devices.el));
      rings.push(x);
      ringsBox.append(x.el);
      return x;
    }
    (p.rings && p.rings.length ? p.rings : [null]).forEach(function (r) { addRing(r); });
    function collect() {
      var b = { id: p.id, name: name.value.trim(), app: app.value(), platform: plat.value || undefined, target_version: target.value.trim(), owner: owner.value.trim() || undefined,
        notes: notes.value.trim() || undefined, status: status.value,
        rings: rings.map(function (x) {
          var m = x.devices.validate();
          if (m) throw new Error('Ring “' + (x.name.value.trim() || '?') + '”: ' + m);
          return { name: x.name.value.trim(), devices: x.devices.isEmpty() ? undefined : x.devices.query(), start: x.start.value || undefined, deadline: x.deadline.value || undefined };
        }) };
      if (!b.name) throw new Error('Enter a name.');
      var am = app.validate();
      if (am) throw new Error(am);
      if (!b.app) throw new Error('Name the software.');
      if (!b.target_version) throw new Error('Enter the target version.');
      if (b.rings.some(function (r) { return !r.name; })) throw new Error('Every ring needs a name.');
      return b;
    }
    var preview = h('div', { 'aria-live': 'polite' });
    var prevBtn = actionButton('Preview', '', function () {
      errEl.textContent = '';
      var b;
      try { b = collect(); } catch (e) { errEl.textContent = e.message; return null; }
      return api('POST', '/update-plans/preview', b).then(function (pr) {
        clear(preview);
        preview.append(h('div', { class: 'inner-table' }, table('tbl-min-560', 'Preview', ['Ring', 'Devices', 'Updated', 'Pending', 'No data'], (pr.rings || []).map(function (r) {
          var c = r.counts || {};
          return h('tr', null, h('td', { text: r.name }), h('td', { text: nf(r.total) }), h('td', { text: nf(c.updated) }), h('td', { text: nf(c.pending) }), h('td', { text: nf(c.no_data) }));
        }))), progressBar(pr.totals));
      }, function (e) { errEl.textContent = errMsg(e); });
    });
    var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, isNew ? 'Create plan' : 'Save plan');
    var form = h('form', { class: 'form card', novalidate: true, 'aria-label': 'Update plan' },
      h('h2', { text: 'Which software?' }),
      h('div', { class: 'form-row' }, field('Plan name', name), field('Platform', plat), field('Target version', target)),
      h('div', { class: 'field' }, h('span', { text: 'Software' }), app.el),
      h('div', { class: 'form-row' }, field('Owner', owner), field('Status', status)),
      field('Notes', notes),
      h('fieldset', { class: 'items' }, h('legend', { class: 'section-title', text: 'Rings (1–6)' }),
        h('p', { class: 'muted small', text: 'Each ring is the computers that match its criteria, e.g. User’s Entra ID group is IT Pilot. Leave the last ring without criteria for everyone else.' }),
        ringsBox, h('div', null, button('+ Add ring', function () { var x = addRing(); if (x) x.name.focus(); }, 'btn-small'))),
      errEl, preview,
      h('div', { class: 'form-actions' }, submit, prevBtn, h('a', { class: 'btn', href: isNew ? '#/update-plans' : '#/update-plans/' + enc(p.id) }, 'Cancel')));
    CR.whenReady([submit, prevBtn], [app].concat(rings.map(function (x) { return x.devices; })));
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      if (submit.disabled) return;
      errEl.textContent = '';
      var b;
      try { b = collect(); } catch (e) { errEl.textContent = e.message; return; }
      submit.disabled = true;
      (isNew ? api('POST', '/update-plans', b) : api('PUT', '/update-plans/' + enc(p.id), b)).then(function (saved) {
        toast(isNew ? 'Plan created' : 'Plan saved');
        location.hash = '#/update-plans/' + enc((saved && saved.id) || p.id);
      }, function (e) { errEl.textContent = errMsg(e); }).then(function () { submit.disabled = false; });
    });
    ctx.mount(crumbs([['Patch management'], ['Update plans', '#/update-plans'], [isNew ? 'New plan' : p.name]]),
      pageHead(isNew ? 'New update plan' : 'Edit ' + p.name, 'Rings, dates and the version every device should reach'), form);
  }

  // ---------------------------------------------------------------------
  // End-user notifications (simulation)

  var NOTIF_STATUS = { queued: ['Queued', 'orange'], delivered: ['Delivered', 'blue'], acknowledged: ['Acknowledged', 'green'] };

  function viewNotifications(ctx) {
    return Promise.all([
      get('/notifications', { limit: 100 }),
      O.soft(get('/notification-actions', { limit: 100 })),
      O.soft(get('/agents', { status: 'active', limit: 500 }))
    ]).then(function (r) {
      var notes = items(r[0]), actions = items(r[1]), agents = items(r[2]);
      var names = {};
      agents.forEach(function (a) { names[a.device_id] = a.hostname || a.serial_number; });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var dev = select(agents.map(function (a) { return [a.device_id, (a.hostname || a.serial_number || a.device_id) + ' (' + platformLabel(a.platform) + ')']; }), agents.length ? agents[0].device_id : '', { required: true });
      var title = h('input', { type: 'text', maxlength: '120', value: 'Security update available' });
      var sub = h('input', { type: 'text', maxlength: '120', placeholder: 'Optional' });
      var body = h('textarea', { class: 'input', rows: '3', maxlength: '500' });
      body.value = 'An update for your computer is ready. Save your work and choose Install Now, or postpone it.';
      var pres = select([['', 'Default (agent settings)'], ['custom', 'Custom popup'], ['system', 'System notification']], '');
      var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true, disabled: !agents.length }, 'Queue notification');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Computer (with an active agent)', dev), field('Presentation', pres)),
        h('div', { class: 'form-row' }, field('Title', title), field('Subtitle', sub)),
        field('Message', body), errEl, h('div', { class: 'form-actions' }, submit));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        if (!dev.value) { errEl.textContent = 'Choose a computer.'; return; }
        if (!title.value.trim() || !body.value.trim()) { errEl.textContent = 'Enter a title and a message.'; return; }
        submit.disabled = true;
        api('POST', '/notifications', { device_id: dev.value, title: title.value.trim(), subtitle: sub.value.trim() || undefined, body: body.value.trim(), presentation: pres.value || undefined }).then(function () {
          toast('Notification queued (simulation)');
          ctx.reload();
        }, function (e) { errEl.textContent = errMsg(e); }).then(function () { submit.disabled = false; });
      });
      var nRows = notes.map(function (n) {
        var st = NOTIF_STATUS[n.status] || [n.status, 'gray'];
        return h('tr', null, h('td', null, timeEl(n.created_at, false)), h('td', null, h('a', { href: deviceHref(n.device_id), text: names[n.device_id] || O.short(n.device_id) })),
          h('td', { class: 'wrap-sm' }, h('b', { text: n.title }), n.subtitle ? h('div', { class: 'cell-sub', text: n.subtitle }) : null),
          h('td', null, statusText(st[0], st[1])), h('td', { text: n.action ? n.action.replace(/_/g, ' ') : '—' }), h('td', null, simBadge()));
      });
      var aRows = actions.map(function (a) {
        return h('tr', null, h('td', null, timeEl(a.received_at, false)), h('td', null, h('a', { href: deviceHref(a.device_id), text: names[a.device_id] || O.short(a.device_id) })),
          h('td', { text: platformLabel(a.platform) }), h('td', { class: 'mono', text: a.action }), h('td', null, simBadge()));
      });
      ctx.mount(crumbs([['Patch management'], ['End-user notifications']]),
        pageHead('End-user notifications', 'Popups shown by the Ordinode Agent', [h('a', { class: 'btn', href: '#/settings/agent' }, 'Appearance')]),
        simBanner('Users can choose Install now, Schedule, Defer or Restart; their choice is recorded as evidence only. Nothing is installed, scheduled or restarted.'),
        h('section', { class: 'card', 'aria-labelledby': 'nt-new' }, h('h2', { id: 'nt-new', text: 'New notification' }),
          agents.length ? form : h('p', { class: 'muted', text: 'No computer has an active Ordinode Agent yet. Install the agent first (Computers › Agents).' })),
        tableCard('Notifications', table('tbl-min-720', 'Notifications', ['Created', 'Computer', 'Title', 'Status', 'User action', 'Mode'], nRows, 'No notifications yet.')),
        tableCard('User actions', table('tbl-min-560', 'User actions', ['Received', 'Computer', 'Platform', 'Action', 'Mode'], aRows, 'No user actions recorded yet.')));
    });
  }

  // ---------------------------------------------------------------------
  // Evidence reports

  function viewEvidence(ctx) {
    var q = ctx.query;
    var kind = q.get('kind') === 'update_plan' ? 'update_plan' : 'posture';
    var planId = q.get('plan_id') || '';
    return get('/update-plans').catch(function (e) { if (O.isUnavailable(e)) return { plans: [] }; throw e; }).then(function (pd) {
      var plans = (pd && pd.plans) || [];
      var kindSel = select([['posture', 'Fleet posture snapshot'], ['update_plan', 'Update plan rollout']], kind, { 'aria-label': 'Report' });
      var planSel = select(plans.map(function (p) { return [p.id, p.name]; }), planId || (plans[0] ? plans[0].id : ''), { 'aria-label': 'Update plan' });
      var planField = field('Update plan', planSel);
      planField.hidden = kind !== 'update_plan';
      kindSel.addEventListener('change', function () { planField.hidden = kindSel.value !== 'update_plan'; });
      var out = h('div', { 'aria-live': 'polite' });
      function params(fmt) { return { kind: kindSel.value, plan_id: kindSel.value === 'update_plan' ? planSel.value : '', format: fmt }; }
      function qsOf(p) { var u = new URLSearchParams(); Object.keys(p).forEach(function (k) { if (p[k]) u.set(k, p[k]); }); return '?' + u.toString(); }
      function generate() {
        if (kindSel.value === 'update_plan' && !planSel.value) { toast('Create an update plan first', true); return null; }
        O.setQuery(function (sq) { sq.set('kind', kindSel.value); if (kindSel.value === 'update_plan') sq.set('plan_id', planSel.value); else sq.delete('plan_id'); });
        clear(out);
        out.append(h('p', { class: 'loading', role: 'status', text: 'Generating…' }));
        return get('/reports/evidence', params('json')).then(function (rep) {
          clear(out);
          var jsonBtn = button('Download JSON', function () {
            O.saveBlob(new Blob([JSON.stringify(rep, null, 2)], { type: 'application/json' }), 'evidence-' + (rep.kind || 'report') + '-' + String(rep.generated_at || '').slice(0, 10) + '.json');
          });
          var csvBtn = button('Download CSV', null);
          csvBtn.addEventListener('click', O.busy(csvBtn, function () { return O.download('/reports/evidence' + qsOf(params('csv')), 'evidence.csv'); }));
          var sum = rep.summary || {};
          var notif = rep.notifications || {};
          out.append(h('section', { class: 'card', 'aria-labelledby': 'ev-h' },
            h('div', { class: 'card-head' }, h('h2', { id: 'ev-h', text: rep.title || 'Evidence report' }), h('div', { class: 'actions' }, jsonBtn, csvBtn)),
            h('p', { class: 'card-note' }, 'Generated ', timeEl(rep.generated_at, false), rep.organization ? ' for ' + rep.organization : '', rep.id ? ' · report ' + rep.id : ''),
            Object.keys(sum).length ? h('div', { class: 'stats' }, Object.keys(sum).map(function (k) { return O.statTile(k.replace(/_/g, ' '), nf(sum[k]), null, null); })) : null,
            Object.keys(notif).length ? kvGrid(Object.keys(notif).map(function (k) { return ['Notifications ' + k.replace(/_/g, ' '), nf(notif[k])]; })) : null));
          out.append(tableCard('Devices (' + (rep.rows || []).length + ')', table('tbl-min-960', 'Evidence rows', ['Device', 'Platform', 'Ring', 'Before', 'After', 'Status', 'Evidence', 'Observed'], (rep.rows || []).slice(0, 1000).map(function (x) {
            return h('tr', null, h('td', null, h('a', { href: deviceHref(x.device_id), text: x.hostname || x.device_id })), h('td', { text: platformLabel(x.platform) }), h('td', { text: x.ring || '—' }),
              h('td', { text: x.before_version || '—' }), h('td', { text: x.after_version || '—' }), h('td', { text: x.status }),
              h('td', { class: 'wrap', text: x.evidence || '—' }), h('td', null, timeEl(x.observed_at, false)));
          }), 'No devices in this report.'), (rep.rows || []).length > 1000 ? h('p', { class: 'card-note', text: 'Showing 1,000 rows; the downloads contain all of them.' }) : null));
        }, function (e) {
          clear(out);
          out.append(O.isUnavailable(e) ? h('p', { class: 'notice', text: 'Evidence reports are not available on this server yet (HTTP 501).' }) : h('p', { class: 'error-box', role: 'alert', text: errMsg(e) }));
        });
      }
      var genBtn = button('Generate report', null, 'btn-primary');
      genBtn.addEventListener('click', O.busy(genBtn, generate));
      ctx.mount(crumbs([['Reports'], ['Evidence reports']]),
        pageHead('Evidence reports', 'Audit-ready snapshots of fleet posture and update rollouts'),
        h('section', { class: 'card', 'aria-label': 'Report options' },
          h('div', { class: 'form-row' }, field('Report', kindSel), planField),
          h('p', { class: 'card-note', text: 'Posture: every device with its risk and open issues. Update plan: every ring member with the version before and after, from inventory history, and the notification actions recorded for it.' }),
          h('div', { class: 'form-actions' }, genBtn)),
        out);
      if (q.get('kind')) generate();
    });
  }

  // ---------------------------------------------------------------------
  // Computer record › Patching

  O.deviceTab({
    id: 'patching', label: 'Patching',
    render: function (d, ctx) {
      return get('/devices/' + enc(d.id) + '/patches').then(function (rep) {
        var s = rep.summary || {};
        var soft = (rep.software || []).slice().sort(function (a, b) { return (a.status === 'outdated' ? 0 : 1) - (b.status === 'outdated' ? 0 : 1) || String(a.software_name).localeCompare(b.software_name); });
        return [
          h('div', { class: 'stats' },
            O.statTile('Installed apps', nf(s.installed), null, null),
            O.statTile('With a baseline', nf(s.managed), null, null),
            O.statTile('Outdated', nf(s.outdated), s.highest_severity && s.highest_severity !== 'none' ? 'Highest severity: ' + s.highest_severity : 'Nothing outdated', null),
            O.statTile('Compliant', nf(s.compliant), null, null)),
          tableCard('Software', table('tbl-min-720', 'Software', ['Software', 'Installed', 'Approved', 'Severity', 'Status', srOnly('Actions')], soft.slice(0, 500).map(function (f) {
            return h('tr', null, h('td', { class: 'wrap-sm' }, h('a', { href: '#/findings/' + enc(f.device_id) + '/' + enc(f.identity), text: f.software_name })),
              h('td', { text: f.installed_version || '—' }), h('td', { text: f.approved_version || '—' }), h('td', null, f.severity ? sevPill(f.severity) : dash()),
              h('td', null, findingStatus(f.status)), h('td', { class: 'right' }, f.status === 'outdated' ? draftButton(f, function () { ctx.reload(); }) : null));
          }), 'No software inventory yet.')),
          simBanner(),
          remediationTable('Remediation drafts', rep.remediations || [], {})
        ];
      });
    }
  });

  // ---------------------------------------------------------------------
  // Routes

  // ---------------------------------------------------------------------
  // Patch Tuesday: saved fleet searches (stored as the "Patch Tuesday"
  // dashboard, one number widget per search), results, CSV and Power BI.

  var PT_DASHBOARD = 'Patch Tuesday';
  var PT_DEFAULT = {
    title: 'Windows 11 not on this month\'s build',
    query: 'os:windows release:11 seen:<7d intune.patch:!9911,9968,9974,10068,10075,3501,3620,7711'
  };

  function patchTuesday(year, month) {
    var d = new Date(year, month, 1);
    var offset = (2 - d.getDay() + 7) % 7; // first Tuesday
    return new Date(year, month, 1 + offset + 7);
  }
  function fmtLong(d) { return d.toLocaleDateString(undefined, { weekday: 'short', month: 'long', day: 'numeric', year: 'numeric' }); }
  function mString(s) { return '"' + String(s).replace(/"/g, '""') + '"'; }
  function userTZ() { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { return ''; } }

  // Power BI (Power Query M) for a CSV feed of this server.
  function powerBIM(relPath, params, comment) {
    var base = location.origin;
    var lines = [];
    Object.keys(params).forEach(function (k) {
      var v = params[k];
      (Array.isArray(v) ? v : [v]).forEach(function (x) { if (x !== '' && x != null) lines.push([k, x]); });
    });
    var repeated = {};
    lines.forEach(function (kv) { repeated[kv[0]] = (repeated[kv[0]] || 0) + 1; });
    var useRecord = Object.keys(repeated).every(function (k) { return repeated[k] === 1; });
    var web;
    if (useRecord) {
      web = '        Web.Contents(BaseUrl, [\n            RelativePath = ' + mString(relPath) + ',\n            Query = [' +
        lines.map(function (kv) { return kv[0] + ' = ' + mString(kv[1]); }).join(', ') + '],\n            Headers = [Authorization = "Bearer " & Token]\n        ])';
    } else {
      var qs = lines.map(function (kv) { return encodeURIComponent(kv[0]) + '=' + encodeURIComponent(kv[1]); }).join('&');
      web = '        Web.Contents(BaseUrl, [\n            RelativePath = ' + mString(relPath + '?' + qs) + ',\n            Headers = [Authorization = "Bearer " & Token]\n        ])';
    }
    return '// ' + comment + '\n// Power BI: Get data > Blank query > Advanced editor, paste this, then set Token.\n' +
      '// Use a READ-ONLY API token (Settings > API tokens). Privacy level: Organizational.\nlet\n' +
      '    BaseUrl = ' + mString(base) + ',\n    Token = "PASTE-READ-ONLY-API-TOKEN",\n    Source = Csv.Document(\n' + web + ',\n' +
      '        [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]),\n' +
      '    Promoted = Table.PromoteHeaders(Source, [PromoteAllScalars = true])\nin\n    Promoted';
  }

  function powerBIPanel(code) {
    var ta = h('textarea', { class: 'input query-text mono', rows: '14', readonly: true, spellcheck: 'false', 'aria-label': 'Power Query M code' });
    ta.value = code;
    var copy = button('Copy M code', function () {
      (navigator.clipboard ? navigator.clipboard.writeText(ta.value) : Promise.reject()).then(function () { toast('M code copied'); },
        function () { ta.select(); toast('Select the text and copy it'); });
    }, 'btn-small');
    return h('section', { class: 'card', 'aria-label': 'Power BI' },
      h('div', { class: 'card-head' }, h('h2', { text: 'Power BI (M code)' }), copy),
      h('p', { class: 'card-note', text: 'Pulls the same results into Power BI on refresh. Power BI must trust this server\'s certificate (a real domain with HTTPS), and the token should be read-only.' }),
      ta);
  }
  window.OrdinodePowerBI = Object.freeze({ m: powerBIM, panel: powerBIPanel });

  function viewPatchTuesday(ctx) {
    var now = new Date();
    var pt = patchTuesday(now.getFullYear(), now.getMonth());
    if (pt > now) { var prev = patchTuesday(now.getFullYear(), now.getMonth() - 1); var next = pt; pt = prev; } else { next = patchTuesday(now.getFullYear(), now.getMonth() + 1); }
    var daysSince = Math.floor((now - pt) / 86400000);
    var daysTo = Math.ceil((next - now) / 86400000);

    return get('/posture/dashboards').then(function (list) {
      var ref = items(list).filter(function (d) { return d.name === PT_DASHBOARD; })[0];
      return ref ? get('/posture/dashboards/' + enc(ref.id)).then(function (dd) { return { id: ref.id, data: dd }; }) : { id: null, data: null };
    }).then(function (st) {
      var dashId = st.id;
      var searches = st.data ? (st.data.widgets || []).map(function (w) {
        var s0 = (w.series || [])[0] || {};
        return { id: w.id, title: w.title, query: s0.query || '', count: s0.count };
      }) : [];
      var cur = searches[0] ? { id: searches[0].id, title: searches[0].title, query: searches[0].query } : { id: null, title: PT_DEFAULT.title, query: PT_DEFAULT.query };
      var wanted = ctx.query.get('s');
      if (wanted) searches.forEach(function (x) { if (x.id === wanted) cur = { id: x.id, title: x.title, query: x.query }; });

      var listSlot = h('div');
      var titleIn = h('input', { type: 'text', maxlength: '80', 'aria-label': 'Search name', value: cur.title });
      var runTimer = null;
      var crit = CR.builder({ query: cur.query, count: false, title: 'Patch Tuesday criteria', onChange: function () { clearTimeout(runTimer); runTimer = setTimeout(run, 450); } });
      var text = { get value() { return crit.query(); } };
      var status = h('p', { class: 'card-note', 'aria-live': 'polite' });
      var results = h('div', { 'aria-live': 'polite' });
      var biSlot = h('div');
      var seq = 0;

      function drawList() {
        clear(listSlot);
        listSlot.append(h('section', { class: 'card', 'aria-labelledby': 'pt-saved' },
          h('div', { class: 'card-head' }, h('h2', { id: 'pt-saved', text: 'Saved searches' }),
            button('New search', function () { cur = { id: null, title: 'New search', query: CR.toQuery([{ crit: 'platform', op: 'is', value: 'windows' }, { crit: 'seen', op: 'within', value: '7' }], 'all') }; load(); }, 'btn-small', { 'data-write': true })),
          searches.length ? h('ul', { class: 'ver-list' }, searches.map(function (x) {
            return h('li', null, h('button', { type: 'button', class: 'ver-row' + (x.id === cur.id ? ' is-on' : ''), onClick: function () { cur = { id: x.id, title: x.title, query: x.query }; load(); } },
              h('span', { class: 'ver-name' }, x.title), h('span'), h('span', { class: 'ver-count', text: x.count == null ? '' : nfmt(x.count) })));
          })) : h('p', { class: 'muted', text: 'None yet. The search below is a starting point; save it to keep it for every Patch Tuesday.' })));
      }
      function nfmt(n) { return (n || 0).toLocaleString(); }

      function persist(list) {
        var body = { name: PT_DASHBOARD, widgets: list.map(function (x) { return { id: x.id || undefined, title: x.title, type: 'number', series: [{ label: x.title, query: x.query, tone: 'bad' }] }; }) };
        var p = dashId ? api('PUT', '/posture/dashboards/' + enc(dashId), body) : api('POST', '/posture/dashboards', body);
        return p.then(function (d) {
          dashId = d.id || dashId;
          return get('/posture/dashboards/' + enc(dashId));
        }).then(function (dd) {
          searches = (dd.widgets || []).map(function (w) { var s0 = (w.series || [])[0] || {}; return { id: w.id, title: w.title, query: s0.query || '', count: s0.count }; });
        });
      }

      function load() {
        titleIn.value = cur.title;
        O.setQuery(function (sq) { if (cur.id) sq.set('s', cur.id); else sq.delete('s'); });
        drawList(); clear(biSlot);
        return crit.setQuery(cur.query).then(function () { clearTimeout(runTimer); return run(); });
      }

      function run() {
        var my = ++seq;
        var q = text.value.trim();
        status.textContent = 'Running…';
        clear(results);
        return get('/posture/query', { q: q, limit: 500 }).then(function (r) {
          if (my !== seq || !ctx.alive()) return;
          status.textContent = r.warning || '';
          var rows = (r.devices || []).map(function (d) {
            var src = d.sources || {};
            function sv(k) { return (src[k] && src[k].os_version) || '—'; }
            function sl(k) { return src[k] && src[k].last_check_in ? timeEl(src[k].last_check_in, true) : dash(); }
            return h('tr', null,
              h('td', { class: 'wrap-sm' }, h('a', { class: 'name', href: '#/posture/devices/' + enc(d.id), text: d.hostname || d.serial_number || d.id }),
                h('div', { class: 'cell-sub', text: [d.user && (d.user.email || d.user.name), d.serial_number].filter(Boolean).join(' · ') })),
              h('td', { text: (d.os && d.os.name) || platformLabel(d.platform) }),
              h('td', { class: 'mono', text: (d.os && d.os.version) || '—' }),
              h('td', { class: 'mono', text: sv('intune') }),
              h('td', { class: 'mono', text: sv('crowdstrike') }),
              h('td', null, d.last_check_in ? timeEl(d.last_check_in, true) : dash()),
              h('td', null, sl('intune')),
              h('td', null, sl('crowdstrike')));
          });
          if (!rows.length) rows = [h('tr', null, h('td', { class: 'empty', colspan: 8, text: 'No devices match. Everyone is patched, or the search needs adjusting.' }))];
          results.append(
            h('div', { class: 'stats' },
              h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: 'Matching devices' }), h('div', { class: 'stat-value', text: nfmt(r.count) }), h('div', { class: 'stat-sub', text: 'of ' + nfmt(r.total) + ' in the fleet' })),
              h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: 'Patch Tuesday' }), h('div', { class: 'stat-value', text: daysSince + ' d ago' }), h('div', { class: 'stat-sub', text: fmtLong(pt) })),
              h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: 'Next Patch Tuesday' }), h('div', { class: 'stat-value', text: 'in ' + daysTo + ' d' }), h('div', { class: 'stat-sub', text: fmtLong(next) }))),
            h('section', { class: 'table-card', 'aria-label': 'Results' },
              h('div', { class: 'toolbar' }, h('span', { class: 'count', role: 'status' }, h('b', { text: nfmt(r.count) }), ' devices' + (r.count > 500 ? ' (first 500 shown; the CSV has all)' : ''))),
              h('div', { class: 'scroll-x' }, h('table', { class: 'tbl tbl-min-960' }, h('caption', { class: 'sr-only', text: 'Patch Tuesday results' }),
                h('thead', null, h('tr', null, ['Computer', 'OS', 'OS version', 'Intune OS version', 'CrowdStrike OS version', 'Last seen', 'Intune check-in', 'CrowdStrike seen'].map(function (t) { return h('th', { scope: 'col', text: t }); }))),
                h('tbody', null, rows)))));
        }, function (e) {
          if (my !== seq) return;
          status.textContent = '';
          results.append(h('p', { class: 'form-error', role: 'alert', text: errMsg(e) }));
        });
      }

      var runBtn = button('Run', function () { run(); }, 'btn-primary');
      var saveBtn = button('Save', null, '', { 'data-write': true });
      saveBtn.addEventListener('click', O.busy(saveBtn, function () {
        var t = titleIn.value.trim() || 'Untitled search';
        var q = text.value.trim();
        var cm = crit.validate();
        if (cm) { toast(cm, true); return null; }
        var list = searches.map(function (x) { return { id: x.id, title: x.title, query: x.query }; });
        var i = -1;
        list.forEach(function (x, k) { if (cur.id && x.id === cur.id) i = k; });
        if (i >= 0) list[i] = { id: cur.id, title: t, query: q }; else list.push({ title: t, query: q });
        return persist(list).then(function () {
          var hit = searches.filter(function (x) { return x.title === t && x.query === q; }).pop();
          cur = { id: hit ? hit.id : null, title: t, query: q };
          toast('Search saved'); drawList();
        }, function (e) { toast(errMsg(e), true); });
      }));
      var delBtn = button('Delete', null, 'btn-link', { 'data-write': true });
      delBtn.addEventListener('click', O.busy(delBtn, function () {
        if (!cur.id) { toast('This search is not saved'); return null; }
        var list = searches.filter(function (x) { return x.id !== cur.id; }).map(function (x) { return { id: x.id, title: x.title, query: x.query }; });
        return persist(list).then(function () {
          cur = searches[0] ? { id: searches[0].id, title: searches[0].title, query: searches[0].query } : { id: null, title: PT_DEFAULT.title, query: PT_DEFAULT.query };
          toast('Search deleted'); load();
        }, function (e) { toast(errMsg(e), true); });
      }));
      CR.whenReady([saveBtn], [crit]);
      var csvBtn = button('Download CSV', null);
      csvBtn.addEventListener('click', O.busy(csvBtn, function () {
        var sq = new URLSearchParams({ q: text.value.trim(), tz: userTZ(), name: titleIn.value.trim() });
        return O.download('/posture/query.csv?' + sq.toString(), 'patch-tuesday.csv').catch(function (e) { toast(errMsg(e), true); });
      }));
      var biBtn = button('Power BI', function () {
        clear(biSlot);
        biSlot.append(powerBIPanel(powerBIM('api/v1/posture/query.csv', { q: text.value.trim(), tz: userTZ() }, 'Ordinode: ' + (titleIn.value.trim() || 'Patch Tuesday search'))));
        biSlot.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });

      var editor = h('section', { class: 'card', 'aria-labelledby': 'pt-q' },
        h('div', { class: 'card-head' }, h('h2', { id: 'pt-q', text: 'Search' })),
        field('Name', titleIn),
        crit.el,
        h('div', { class: 'form-actions' }, runBtn, saveBtn, csvBtn, biBtn, delBtn), status);

      ctx.mount(crumbs([['Patch management'], ['Patch Tuesday']]),
        pageHead('Patch Tuesday', 'Patch Tuesday was ' + fmtLong(pt) + '. Saved searches find devices that are not on this month\'s builds.', []),
        h('div', { class: 'pt-grid' }, listSlot, editor),
        results, biSlot);
      drawList();
      return crit.ready.then(run);
    });
  }

  O.route(/^\/patch-tuesday$/, viewPatchTuesday, 'patch-tuesday', 'Patch Tuesday');
  O.route(/^\/findings$/, viewFindings, 'findings', 'Findings');
  O.route(/^\/findings\/([^/]+)\/([^/]+)$/, viewFinding, 'findings', 'Finding');
  O.route(/^\/catalog$/, viewCatalog, 'catalog', 'Patch catalog');
  O.route(/^\/remediations$/, viewRemediations, 'remediations', 'Remediation drafts');
  O.route(/^\/update-plans$/, viewPlans, 'update-plans', 'Update plans');
  O.route(/^\/update-plans\/new$/, viewPlanNew, 'update-plans', 'New update plan');
  O.route(/^\/update-plans\/([^/]+)\/edit$/, viewPlanEdit, 'update-plans', 'Edit update plan');
  O.route(/^\/update-plans\/([^/]+)$/, viewPlan, 'update-plans', 'Update plan');
  O.route(/^\/notifications$/, viewNotifications, 'notifications', 'End-user notifications');
  O.route(/^\/reports\/evidence$/, viewEvidence, 'evidence', 'Evidence reports');
})();
