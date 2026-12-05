// Ordinode Console: Computers › Groups (smart = saved Ordinode search,
// static = hand-picked computers) and Computers › User popups (popup rules:
// show the signed-in user of every computer that fails a check a message
// through the Ordinode Agent). Data is inserted as text through h(), never
// as HTML.
(function () {
  'use strict';

  var O = window.Ordinode;
  if (!O) return;
  var h = O.h, clear = O.clear, api = O.api, get = O.get, items = O.items, enc = O.enc;
  var button = O.button, pill = O.pill, table = O.table, tableCard = O.tableCard;
  var crumbs = O.crumbs, pageHead = O.pageHead, actionButton = O.actionButton, field = O.field, select = O.select;
  var timeEl = O.timeEl, toast = O.toast, errMsg = O.errMsg, dash = O.dash, srOnly = O.srOnly, platformLabel = O.platformLabel;
  var C = window.OrdinodeCriteria;

  function card(id, title, body) { return h('section', { class: 'card', 'aria-labelledby': id }, h('h2', { id: id, text: title }), body); }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }
  function unavailable(e) {
    return O.isUnavailable(e) ? h('p', { class: 'notice', text: 'Not available on this server yet (HTTP 501).' }) : h('p', { class: 'error-box', role: 'alert', text: errMsg(e) });
  }

  // ---------------------------------------------------------------------
  // Groups

  function groupKind(g) { return g.kind === 'smart' ? pill('Smart', 'blue') : pill('Static', 'gray'); }

  function viewGroups(ctx) {
    return get('/groups').then(function (res) {
      var groups = items(res);
      var editor = h('div');
      var newBtn = button('+ New group', function () { openGroupEditor(editor, null); }, 'btn-primary', { 'data-write': true });
      var rows = groups.map(function (g) {
        return h('tr', null,
          h('td', null, h('a', { href: '#/groups/' + enc(g.id), text: g.name }), g.description ? h('div', { class: 'cell-sub', text: g.description }) : null),
          h('td', null, groupKind(g)),
          g.kind === 'smart' ? C.describeInto(h('td', { class: 'small wrap-sm' }), g.query) : h('td', { class: 'small wrap-sm', text: plural((g.members || []).length, 'computer') + ' picked' }),
          h('td', { class: 'num', text: g.count == null ? '—' : String(g.count) }),
          h('td', null, timeEl(g.updated_at, true)),
          h('td', { class: 'right' },
            actionButton('Edit', 'btn-link', function () { openGroupEditor(editor, g); return null; }, { 'aria-label': 'Edit ' + g.name }),
            actionButton('Delete', 'btn-link', function () {
              if (!window.confirm('Delete the group "' + g.name + '"? Computers are not affected.')) return null;
              return api('DELETE', '/groups/' + enc(g.id)).then(function () { toast('Group deleted'); O.render(); });
            }, { 'aria-label': 'Delete ' + g.name })));
      });
      ctx.mount(crumbs([['Computers'], ['Groups']]),
        pageHead('Groups', 'Smart groups follow criteria and stay up to date by themselves; static groups are computers you pick.', [newBtn]),
        editor,
        tableCard(null, table('tbl-min-720', 'Computer groups', ['Group', 'Type', 'Criteria or members', 'Computers', 'Updated', srOnly('Actions')], rows,
          'No groups yet. Create a smart group such as “Macs not restarted in 2 weeks”, or a static pilot group.')));
      if (ctx.query.get('new') === '1') openGroupEditor(editor, null);
    }, function (e) { ctx.mount(crumbs([['Computers'], ['Groups']]), pageHead('Groups'), unavailable(e)); });
  }

  // openGroupEditor shows the create / edit form in slot.
  function openGroupEditor(slot, g) {
    clear(slot);
    g = g || { kind: 'smart', name: '', description: '', query: '', members: [] };
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var name = h('input', { type: 'text', maxlength: '80', value: g.name, placeholder: 'e.g. Pilot Macs' });
    var desc = h('input', { type: 'text', maxlength: '300', value: g.description || '', placeholder: 'Optional' });
    var kind = g.kind;
    var smartBtn = h('button', { type: 'button', 'aria-pressed': String(kind === 'smart'), text: 'Smart (criteria)' });
    var staticBtn = h('button', { type: 'button', 'aria-pressed': String(kind === 'static'), text: 'Static (pick computers)' });
    var body = h('div', { class: 'form' });

    // Smart: criteria with a live count.
    var crit = C.builder({ query: g.query || '', title: 'Smart group criteria', empty: 'No criteria yet: add one, e.g. Platform is macOS.' });
    var smartPane = h('div', { class: 'form' }, crit.el);

    // Static: pick from search results, or paste names / serials.
    var chosen = {};
    (g.members || []).forEach(function (k) { chosen[k] = { key: k, hostname: k }; });
    var chosenList = h('div', { class: 'chips', 'aria-live': 'polite' });
    function renderChosen() {
      clear(chosenList);
      var keys = Object.keys(chosen);
      if (!keys.length) { chosenList.append(h('span', { class: 'muted', text: 'No computers picked yet.' })); return; }
      chosenList.append(h('b', { text: plural(keys.length, 'computer') + ': ' }));
      keys.forEach(function (k) {
        var c = chosen[k];
        chosenList.append(h('span', { class: 'pill pill-gray' }, c.hostname + ' ',
          h('button', { type: 'button', class: 'btn-link', 'aria-label': 'Remove ' + c.hostname, text: '×', onClick: function () { delete chosen[k]; renderChosen(); } })));
      });
    }
    var findIn = h('input', { type: 'search', placeholder: 'Computer name, serial number or user', 'aria-label': 'Find computers' });
    var results = h('div');
    function find() {
      var t = findIn.value.trim().replace(/["“”]/g, '');
      if (!t) { clear(results); return; }
      // A quoted word searches computer name, user and serial number.
      get('/posture/query', { q: '"' + t + '"', limit: 200 }).then(function (r) {
        clear(results);
        var list = r.devices || [];
        var all = button('Add all ' + list.length, function () { list.forEach(function (d) { chosen[d.key] = d; }); renderChosen(); }, 'btn-link');
        results.append(h('div', { class: 'toolbar' }, h('span', { class: 'grow', text: plural(r.count, 'match', 'matches') + (r.count > list.length ? ' (first ' + list.length + ')' : '') }), list.length ? all : null),
          h('div', { class: 'scroll-x' }, table('', 'Search results', ['Computer', 'Platform', 'User', srOnly('Add')], list.map(function (d) {
            return h('tr', null, h('td', { text: d.hostname }), h('td', { text: platformLabel(d.platform) }), h('td', { text: (d.user && (d.user.name || d.user.email)) || '' }),
              h('td', { class: 'right' }, button('Add', function () { chosen[d.key] = d; renderChosen(); }, 'btn-link', { 'aria-label': 'Add ' + d.hostname })));
          }), 'No computers match.')));
      }, function (e) { clear(results); results.append(h('p', { class: 'form-error', text: errMsg(e) })); });
    }
    findIn.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); find(); } });
    var paste = h('textarea', { class: 'input', rows: '3', placeholder: 'Or paste computer names or serial numbers, one per line', 'aria-label': 'Paste computer names or serial numbers' });
    var pasteBtn = button('Add pasted', function () {
      var wanted = paste.value.split(/[\n,;]+/).map(function (s) { return s.trim(); }).filter(Boolean);
      if (!wanted.length) return;
      var lower = {};
      wanted.forEach(function (w) { lower[w.toLowerCase()] = true; });
      get('/posture/query', { q: 'e/ Device', limit: 1000 }).then(function (r) {
        var found = 0;
        (r.devices || []).forEach(function (d) {
          if (lower[(d.hostname || '').toLowerCase()] || lower[(d.serial_number || '').toLowerCase()]) { chosen[d.key] = d; found++; }
        });
        renderChosen();
        toast(found + ' of ' + wanted.length + ' found');
        if (found) paste.value = '';
      }, function (e) { toast(errMsg(e), true); });
    });
    var staticPane = h('div', { class: 'form' },
      h('div', { class: 'toolbar' }, h('label', { class: 'filter-box grow' }, findIn), button('Find', find)), results,
      paste, h('div', null, pasteBtn), chosenList);
    if (g.id && g.kind === 'static') {
      get('/groups/' + enc(g.id) + '/members').then(function (r) { items(r).forEach(function (m) { chosen[m.key] = m; }); renderChosen(); });
    }

    function show() {
      smartBtn.setAttribute('aria-pressed', String(kind === 'smart'));
      staticBtn.setAttribute('aria-pressed', String(kind === 'static'));
      clear(body);
      body.append(kind === 'smart' ? smartPane : staticPane);
      if (kind !== 'smart') renderChosen();
    }
    smartBtn.addEventListener('click', function () { kind = 'smart'; show(); });
    staticBtn.addEventListener('click', function () { kind = 'static'; show(); });
    if (g.id) { smartBtn.disabled = kind !== 'smart'; staticBtn.disabled = kind !== 'static'; }

    var save = actionButton(g.id ? 'Save group' : 'Create group', 'btn-primary', function () {
      errEl.textContent = '';
      var b = { name: name.value.trim(), description: desc.value.trim(), kind: kind };
      if (!b.name) { errEl.textContent = 'Give the group a name.'; name.focus(); return null; }
      if (kind === 'smart') {
        var msg = crit.validate();
        if (!msg && crit.isEmpty()) msg = 'Add at least one criteria.';
        if (msg) { errEl.textContent = msg; return null; }
        b.query = crit.query();
      } else b.members = Object.keys(chosen);
      return api(g.id ? 'PUT' : 'POST', g.id ? '/groups/' + enc(g.id) : '/groups', b).then(function () {
        toast(g.id ? 'Group saved' : 'Group created');
        clear(slot);
        O.render();
      }, function (e) { errEl.textContent = errMsg(e); });
    });
    C.whenReady([save], [crit]);
    slot.append(card('grp-h', g.id ? 'Edit group' : 'New group', h('div', { class: 'form' },
      h('div', { class: 'form-row' }, field('Name', name), field('Description', desc)),
      h('div', { class: 'segmented', role: 'group', 'aria-label': 'Group type' }, smartBtn, staticBtn),
      body, errEl,
      h('div', { class: 'form-actions' }, save, button('Cancel', function () { clear(slot); })))));
    show();
    name.focus();
  }

  function viewGroup(ctx, id) {
    return Promise.all([get('/groups/' + enc(id)), get('/groups/' + enc(id) + '/members')]).then(function (r) {
      var g = r[0], members = items(r[1]);
      var withAgent = members.filter(function (x) { return x.has_agent; }).length;
      var rows = members.map(function (d) {
        return h('tr', null,
          h('td', null, d.id ? h('a', { href: '#/posture/devices/' + enc(d.id), text: d.hostname }) : h('span', { class: 'muted', text: d.hostname + ' (' + d.key + ')' })),
          h('td', { text: d.serial_number || '' }),
          h('td', { text: d.platform ? platformLabel(d.platform) : '' }),
          h('td', { text: d.user || '' }),
          h('td', null, d.has_agent ? pill('Agent', 'green') : h('span', { class: 'muted', text: 'No agent' })),
          h('td', null, timeEl(d.last_check_in, true)));
      });
      ctx.mount(crumbs([['Computers'], ['Groups', '#/groups'], [g.name]]),
        pageHead(g.name, g.kind === 'smart' ? 'Smart group' + (g.description ? ' · ' + g.description : '') : 'Static group' + (g.description ? ' · ' + g.description : ''),
          [h('a', { class: 'btn', href: '#/popups?group=' + enc(g.id) }, 'Popup to this group')]),
        g.kind === 'smart' ? C.describeInto(h('p', { class: 'card-note' }), g.query, 'Criteria: ') : null,
        h('p', { class: 'card-note', text: plural(members.length, 'computer') + ', ' + withAgent + ' with the Ordinode Agent (only those can show popups).' }),
        tableCard(null, table('tbl-min-720', 'Group members', ['Computer', 'Serial', 'Platform', 'User', 'Agent', 'Last seen'], rows, 'No computers in this group right now.')));
    });
  }

  // ---------------------------------------------------------------------
  // Popup rules

  var CHECKS = {
    reboot: { label: 'Not restarted for', unit: 'days', threshold: 14, desc: function (r) { return 'Not restarted for ' + r.threshold + '+ days'; } },
    crowdstrike: { label: 'CrowdStrike Falcon missing', desc: function () { return 'CrowdStrike missing or not reporting'; } },
    app_missing: { label: 'An app is missing', desc: function (r) { return '“' + r.app + '” not installed'; } },
    encryption: { label: 'Disk encryption off (FileVault / BitLocker)', desc: function () { return 'Disk encryption off'; } },
    firewall: { label: 'Firewall off', desc: function () { return 'Firewall off'; } },
    os_updates: { label: 'OS updates waiting', unit: 'updates or more', threshold: 1, desc: function (r) { return r.threshold + '+ OS updates waiting'; } },
    os_outdated: { label: 'OS out of date', desc: function () { return 'OS out of date'; } },
    compliance: { label: 'Compliance rules failing (Mac)', unit: 'failing rules or more', threshold: 1, desc: function (r) { return r.threshold + '+ compliance rules failing'; } },
    query: { label: 'Computers that match criteria', desc: function (r) { return C.describeInto(h('span'), r.query, 'Matches: '); } },
    none: { label: 'Everyone in scope (announcement)', desc: function () { return 'Announcement'; } }
  };
  var CHECK_ORDER = ['reboot', 'crowdstrike', 'app_missing', 'encryption', 'firewall', 'os_updates', 'os_outdated', 'compliance', 'query', 'none'];

  // Built-in icons are SF Symbols (drawn by macOS); the console previews
  // them with a similar glyph.
  var BUILTIN_ICONS = [
    ['sf:arrow.clockwise.circle.fill', 'Restart', '⟳'],
    ['sf:shield.lefthalf.filled', 'Security shield', '🛡'],
    ['sf:lock.shield.fill', 'Lock', '🔒'],
    ['sf:arrow.down.circle.fill', 'Update', '⬇'],
    ['sf:exclamationmark.triangle.fill', 'Warning', '⚠'],
    ['sf:bell.badge.fill', 'Bell', '🔔'],
    ['sf:info.circle.fill', 'Info', 'ℹ'],
    ['sf:building.2.fill', 'Building', '🏢'],
    ['sf:checkmark.seal.fill', 'Approved', '✔']
  ];
  var POSITIONS = [['center', 'Center'], ['top_right', 'Top right'], ['top', 'Top'], ['top_left', 'Top left'], ['right', 'Right'], ['left', 'Left'],
    ['bottom_right', 'Bottom right'], ['bottom', 'Bottom'], ['bottom_left', 'Bottom left']];

  // markdown renders a popup message as DOM nodes (never HTML): **bold**,
  // *italic*, `code`, [links](https://…), "- " bullets, "# " headings.
  var MD_INLINE = /(\*\*[^*]+\*\*|__[^_]+__|\*[^*\s][^*]*\*|_[^_\s][^_]*_|`[^`]+`|\[[^\]]+\]\([^)\s]+\))/;
  function mdInline(text) {
    var out = [];
    text.split(MD_INLINE).forEach(function (part) {
      if (!part) return;
      var m;
      if ((m = /^\*\*(.+)\*\*$/.exec(part) || /^__(.+)__$/.exec(part))) out.push(h('strong', { text: m[1] }));
      else if ((m = /^\*(.+)\*$/.exec(part) || /^_(.+)_$/.exec(part))) out.push(h('em', { text: m[1] }));
      else if ((m = /^`(.+)`$/.exec(part))) out.push(h('code', { text: m[1] }));
      else if ((m = /^\[(.+)\]\((.+)\)$/.exec(part))) out.push(h('a', { href: O.safeHref(m[2]), target: '_blank', rel: 'noopener noreferrer', text: m[1] }));
      else out.push(document.createTextNode(part));
    });
    return out;
  }
  function markdown(text) {
    var wrap = h('div', { class: 'md' });
    (text || '').replace(/\\n/g, '\n').split('\n').forEach(function (line) {
      var t = line.trim(), m;
      if (!t) { wrap.append(h('div', { class: 'md-gap' })); return; }
      if ((m = /^#{1,6}\s+(.*)$/.exec(t))) { wrap.append(h('div', { class: 'md-h' }, mdInline(m[1]))); return; }
      if ((m = /^[-*]\s+(.*)$/.exec(t))) { wrap.append(h('div', { class: 'md-li' }, '•  ', mdInline(m[1]))); return; }
      wrap.append(h('div', null, mdInline(line)));
    });
    return wrap;
  }

  // iconChoices: the select options for an icon ('' = organization logo).
  function iconChoices(icons, withLogo) {
    var o = withLogo ? [['', 'Organization logo']] : [['-', 'None (agent default)']];
    icons.forEach(function (i) { o.push(['icon:' + i.id, i.name + ' (uploaded)']); });
    BUILTIN_ICONS.forEach(function (b) { o.push([b[0], b[1]]); });
    return o;
  }
  // iconPreview draws an icon reference for the preview (img or glyph).
  function iconPreview(ref, icons, logo) {
    if (!ref) ref = logo || '';
    if (ref.indexOf('icon:') === 0) {
      var ic = icons.filter(function (i) { return 'icon:' + i.id === ref; })[0];
      if (ic) return h('img', { class: 'popup-mock-icon', src: ic.url, alt: '' });
    }
    var b = BUILTIN_ICONS.filter(function (x) { return x[0] === ref; })[0];
    return h('span', { class: 'popup-mock-icon glyph', 'aria-hidden': 'true', text: b ? b[2] : '⚠' });
  }
  function findIcon(icons, word) {
    var i = icons.filter(function (x) { return x.name.toLowerCase().indexOf(word) >= 0; })[0];
    return i ? 'icon:' + i.id : '';
  }

  var TEMPLATES = [
    { label: 'Restart reminder', rule: { name: 'Restart reminder', check: 'reboot', threshold: 14, title: 'Time to restart your computer',
      body: 'Hi {user}, {computer} hasn’t restarted in {days} days. Restarting installs security updates and keeps it running smoothly. Save your work and restart when you can.',
      action: 'restart', button: 'Restart now', repeat_hours: 24, icon: 'sf:arrow.clockwise.circle.fill' } },
    { label: 'CrowdStrike missing', rule: { name: 'CrowdStrike missing', check: 'crowdstrike', title: 'Security software needs attention',
      body: 'CrowdStrike Falcon isn’t running on {computer}. It protects you and the company from threats. Open Self Service to reinstall it, or contact IT.',
      action: 'url', button: 'Open Self Service', url: 'jamfselfservice://content', repeat_hours: 8, icon: 'falcon', style: 'toast', position: 'top_right' } },
    { label: 'FileVault / BitLocker off', rule: { name: 'Disk encryption off', check: 'encryption', title: 'Turn on disk encryption',
      body: 'Your disk isn’t encrypted. If {computer} is lost or stolen, your files could be read. Please contact IT to turn it on.', action: 'ok', button: 'OK', repeat_hours: 24, icon: 'sf:lock.shield.fill' } },
    { label: 'Updates waiting', rule: { name: 'OS updates waiting', check: 'os_updates', threshold: 1, title: 'Updates are ready to install',
      body: '{updates} update(s) are waiting on {computer}. Install them today to stay protected.', action: 'ok', button: 'OK', repeat_hours: 24, icon: 'sf:arrow.down.circle.fill', style: 'toast', position: 'top_right' } },
    { label: 'Announcement', rule: { name: 'Announcement', check: 'none', title: 'Message from IT', body: 'Type your message here.', action: 'ok', button: 'OK', repeat_hours: 720 } }
  ];

  var REPEATS = [['2', 'Every 2 hours'], ['4', 'Every 4 hours'], ['8', 'Every 8 hours'], ['24', 'Once a day'], ['72', 'Every 3 days'], ['168', 'Once a week'], ['720', 'Once (every 30 days)']];

  function viewPopups(ctx) {
    return Promise.all([get('/popup-rules'), O.soft(get('/groups')), O.soft(get('/notifications', { limit: 100 })), O.soft(get('/devices', { limit: 500 })),
      O.soft(get('/popup-icons')), O.soft(get('/notification-settings'))]).then(function (r) {
      var rules = items(r[0]), groups = items(r[1]), notes = items(r[2]).filter(function (n) { return n.mode === 'live'; }), devices = items(r[3]);
      var icons = items(r[4]), appearance = r[5] || {};
      var groupName = {};
      groups.forEach(function (g) { groupName[g.id] = g.name; });
      var devName = {};
      devices.forEach(function (d) { devName[d.id] = O.deviceName(d); });
      var editor = h('div');
      function edit(rule) { openRuleEditor(editor, rule, groups, icons, appearance); }
      var newBtn = button('+ New popup', function () { edit(null); }, 'btn-primary', { 'data-write': true });

      var rows = rules.map(function (x) {
        var c = CHECKS[x.check] || { desc: function () { return x.check; } };
        return h('tr', null,
          h('td', null, h('b', { text: x.name }), h('div', { class: 'cell-sub', text: x.title })),
          h('td', { class: 'wrap-sm' }, c.desc(x), x.platform ? ' · ' + platformLabel(x.platform) : null),
          h('td', { text: x.group_id ? (groupName[x.group_id] || 'Deleted group') : 'All computers' }),
          h('td', null, x.enabled ? pill('On', 'green') : pill('Off', 'gray')),
          h('td', { class: 'num' }, x.last_run_at ? String(x.failing) : '—', x.no_agent ? h('div', { class: 'cell-sub', text: x.no_agent + ' without agent' }) : null),
          h('td', { class: 'num', text: String(x.sent || 0) }),
          h('td', { text: (REPEATS.filter(function (p) { return p[0] === String(x.repeat_hours); })[0] || [0, 'Every ' + x.repeat_hours + ' h'])[1] }),
          h('td', { class: 'right nowrap' },
            actionButton('Edit', 'btn-link', function () { edit(x); return null; }, { 'aria-label': 'Edit ' + x.name }),
            actionButton(x.enabled ? 'Turn off' : 'Turn on', 'btn-link', function () {
              var b = Object.assign({}, x, { enabled: !x.enabled });
              return api('PUT', '/popup-rules/' + enc(x.id), b).then(function () { toast(b.enabled ? 'Popup on: it is checked every 5 minutes' : 'Popup off'); O.render(); });
            }, { 'aria-label': (x.enabled ? 'Turn off ' : 'Turn on ') + x.name }),
            actionButton('Delete', 'btn-link', function () {
              if (!window.confirm('Delete the popup "' + x.name + '"?')) return null;
              return api('DELETE', '/popup-rules/' + enc(x.id)).then(function () { toast('Popup deleted'); O.render(); });
            }, { 'aria-label': 'Delete ' + x.name })));
      });

      var ACTION_LABEL = { restart: 'Restarted', details: 'Opened link', dismiss: 'OK', defer: 'Later / ignored' };
      var histRows = notes.slice(0, 50).map(function (n) {
        var st = n.status === 'acknowledged' ? pill(ACTION_LABEL[n.action] || n.action, n.action === 'defer' ? 'orange' : 'green')
          : n.status === 'delivered' ? pill('On screen', 'blue') : pill('Waiting for agent', 'gray');
        return h('tr', null,
          h('td', null, h('a', { href: '#/devices/' + enc(n.device_id), text: devName[n.device_id] || O.short(n.device_id) })),
          h('td', { class: 'wrap-sm', text: n.title }),
          h('td', null, st),
          h('td', null, timeEl(n.created_at, true)),
          h('td', null, timeEl(n.acknowledged_at || n.delivered_at, true)));
      });

      ctx.mount(crumbs([['Computers'], ['User popups']]),
        pageHead('User popups', 'Tell people when their computer needs something: a restart, missing security software, encryption off. Shown by the Ordinode Agent to the signed-in user.', [h('a', { class: 'btn', href: '#/groups' }, 'Groups'), newBtn]),
        editor,
        guideCard(edit),
        tableCard(null, table('tbl-min-960', 'Popup rules', ['Popup', 'When', 'Who', 'Status', 'Failing now', 'Shown', 'Repeat', srOnly('Actions')], rows,
          'No popups yet. Use + New popup and start from a template such as Restart reminder.')),
        tableCard('Recent popups', table('tbl-min-720', 'Recent popups', ['Computer', 'Message', 'Answer', 'Sent', 'Seen / answered'], histRows, 'No popups sent yet.')),
        brandingCard(icons, appearance));
      var g = ctx.query.get('group');
      if (g) edit({ check: 'none', group_id: g, title: '', body: '', action: 'ok', repeat_hours: 720, name: '' });
    }, function (e) { ctx.mount(crumbs([['Computers'], ['User popups']]), pageHead('User popups'), unavailable(e)); });
  }

  // openRuleEditor shows the popup editor (with a live preview) in slot.
  function openRuleEditor(slot, rule, groups, icons, appearance) {
    clear(slot);
    icons = icons || [];
    appearance = appearance || {};
    var isNew = !rule || !rule.id;
    rule = Object.assign({ name: '', enabled: true, check: 'reboot', threshold: 14, app: '', query: '', platform: '', group_id: '', title: '', body: '', action: 'ok', button: '', url: '', repeat_hours: 24, icon: '', style: 'alert', position: 'top_right' }, rule || {});
    var errEl = h('p', { class: 'form-error', role: 'alert' });

    var name = h('input', { type: 'text', maxlength: '80', placeholder: 'e.g. Restart reminder' });
    var check = select(CHECK_ORDER.map(function (k) { return [k, CHECKS[k].label]; }), rule.check, { 'aria-label': 'Check' });
    var threshold = h('input', { type: 'number', min: '1', max: '1000', step: '1', inputmode: 'numeric' });
    var thresholdField = field('Threshold', threshold);
    var app = h('input', { type: 'text', maxlength: '120', placeholder: 'e.g. Zscaler' });
    var appField = field('App name contains', app);
    var crit = C.builder({ query: rule.query || '', count: false, compact: true, title: 'Show it to computers that match', empty: 'No criteria yet: add one, e.g. Disk encrypted is No.', onChange: function () { schedule(); } });
    var queryField = crit.el;
    var platform = select([['', 'Mac and Windows'], ['macos', 'Macs only'], ['windows', 'Windows only']], rule.platform, { 'aria-label': 'Platform' });
    var group = select([['', 'All computers']].concat(groups.map(function (g) { return [g.id, g.name + (g.count != null ? ' (' + g.count + ')' : '')]; })), rule.group_id, { 'aria-label': 'Group' });
    var title = h('input', { type: 'text', maxlength: '120' });
    var body = h('textarea', { rows: '5', maxlength: '1000' });
    var action = select([['ok', 'Just close (OK)'], ['url', 'Open a link'], ['restart', 'Restart the computer']], rule.action, { 'aria-label': 'Button action' });
    var btnLabel = h('input', { type: 'text', maxlength: '40' });
    var url = h('input', { type: 'url', maxlength: '500', placeholder: 'https://… or jamfselfservice://content or companyportal:' });
    var urlField = field('Link', url, 'https://, jamfselfservice:// (Jamf Self Service) or companyportal: (Intune Company Portal)');
    var repeat = select(REPEATS, String(rule.repeat_hours), { 'aria-label': 'Repeat' });
    var enabled = h('input', { type: 'checkbox', id: 'pr-enabled' });
    var icon = select(iconChoices(icons, true), rule.icon, { 'aria-label': 'Icon' });
    var style = select([['alert', 'Alert (window with buttons)'], ['toast', 'Toast (compact, like a notification)']], rule.style || 'alert', { 'aria-label': 'Style' });
    var position = select(POSITIONS, rule.position || 'center', { 'aria-label': 'Position' });
    var positionField = field('Position', position, 'On the display the person is working on');

    function setForm(r) {
      name.value = r.name || '';
      check.value = r.check;
      threshold.value = String(r.threshold || (CHECKS[r.check] && CHECKS[r.check].threshold) || '');
      app.value = r.app || '';
      if (r !== rule) crit.setQuery(r.query || '');
      platform.value = r.platform || '';
      if (r.group_id != null) group.value = r.group_id;
      title.value = r.title || '';
      body.value = r.body || '';
      action.value = r.action || 'ok';
      btnLabel.value = r.button || '';
      url.value = r.url || '';
      repeat.value = String(r.repeat_hours || 24);
      if (!repeat.value) repeat.value = '24';
      enabled.checked = r.enabled !== false;
      var ic = r.icon || '';
      if (ic === 'falcon') ic = findIcon(icons, 'falcon') || findIcon(icons, 'crowdstrike') || 'sf:shield.lefthalf.filled';
      icon.value = ic;
      if (icon.value !== ic) icon.value = '';
      style.value = r.style || 'alert';
      position.value = r.position || (style.value === 'toast' ? 'top_right' : 'center');
      sync();
    }

    var templates = isNew ? h('div', { class: 'toolbar' }, h('span', { class: 'muted', text: 'Start from: ' }), TEMPLATES.map(function (t) {
      return button(t.label, function () { setForm(Object.assign({ group_id: group.value, platform: platform.value }, t.rule)); }, 'btn-link');
    })) : null;

    // Live preview: a small desktop (Mac or Windows) with the popup where it
    // will appear, and who it would reach.
    var device = 'mac';
    var macBtn = h('button', { type: 'button', 'aria-pressed': 'true', text: 'Mac' });
    var winBtn = h('button', { type: 'button', 'aria-pressed': 'false', text: 'Windows' });
    var desktop = h('div', { class: 'pv-desktop mac' });
    var reach = h('div', { 'aria-live': 'polite', class: 'card-note' });
    var reachList = h('div');
    var pvNote = h('p', { class: 'card-note' });
    var sample = { title: '', body: '', computer: '' };
    var preview = h('div', { class: 'form pv-sticky' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Preview' }), h('div', { class: 'segmented', role: 'group', 'aria-label': 'Preview device' }, macBtn, winBtn)),
      desktop, pvNote, reach, reachList);
    function setDevice(d) {
      device = d;
      macBtn.setAttribute('aria-pressed', String(d === 'mac'));
      winBtn.setAttribute('aria-pressed', String(d === 'windows'));
      renderPreview();
    }
    macBtn.addEventListener('click', function () { setDevice('mac'); });
    winBtn.addEventListener('click', function () { setDevice('windows'); });

    // plainText is what the Windows popup shows (Markdown markers removed).
    function plainText(t) {
      return (t || '').replace(/\\n/g, '\n').split('\n').map(function (l) {
        return l.replace(/^\s*#{1,6}\s+/, '').replace(/^\s*[-*]\s+/, '•  ').replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '$1 ($2)')
          .replace(/\*\*([^*]+)\*\*/g, '$1').replace(/__([^_]+)__/g, '$1').replace(/(^|[^\w*])\*([^*\s][^*]*)\*/g, '$1$2').replace(/`([^`]+)`/g, '$1');
      }).join('\n');
    }

    function renderPreview() {
      var b = bodyJSON();
      var titleText = sample.title || b.title || 'Title';
      var bodyText = sample.body || b.body || 'Message';
      var primary = b.button || (b.action === 'restart' ? 'Restart now' : b.action === 'url' ? 'Open' : 'OK');
      var later = appearance.secondary_label || 'Later';
      var org = appearance.organization && appearance.organization !== 'Your Organization' ? appearance.organization : '';
      var toast = b.style === 'toast';
      clear(desktop);
      desktop.className = 'pv-desktop ' + device;
      var area = h('div', { class: 'pv-area pos-' + (b.position || 'center') });
      var popup;
      if (device === 'mac') {
        desktop.append(h('div', { class: 'pv-menubar' }, h('span', { class: 'pv-dot', 'aria-hidden': 'true' }), h('span', { text: 'Finder' }), h('span', { class: 'grow' }), h('span', { text: 'Fri 2:46 PM' })));
        popup = h('div', { class: 'pv-popup mac ' + (toast ? 'pv-toast' : 'pv-alert') },
          h('div', { class: 'pv-head' }, iconPreview(b.icon, icons, appearance.logo),
            h('div', { class: 'pv-titles' }, h('div', { class: 'pv-title', text: titleText }), toast && org ? h('div', { class: 'pv-sub', text: org }) : null),
            toast ? h('span', { class: 'pv-x', 'aria-hidden': 'true', text: '×' }) : null),
          h('div', { class: 'pv-body' }, markdown(bodyText)),
          h('div', { class: 'pv-actions' }, toast ? h('span', { class: 'pv-timer', text: (b.repeat_hours ? '59:59' : '') }) : null, h('span', { class: 'grow' }),
            h('span', { class: 'pv-btn', text: later }), h('span', { class: 'pv-btn primary', text: primary })));
        pvNote.textContent = toast ? 'On Macs with Ordinode Notifier: a toast on the screen the person is using. Without Ordinode Notifier, a standard macOS alert.' :
          'On Macs with Ordinode Notifier: an alert window on the screen the person is using. Without Ordinode Notifier, a standard macOS alert.';
      } else {
        popup = h('div', { class: 'pv-popup win' },
          h('div', { class: 'pv-wtitle' }, h('span', { text: appearance.app_name || 'Ordinode' }), h('span', { class: 'grow' }), h('span', { 'aria-hidden': 'true', text: '✕' })),
          h('div', { class: 'pv-accent' }),
          h('div', { class: 'pv-title', text: titleText }),
          h('div', { class: 'pv-body pre', text: plainText(bodyText) }),
          h('div', { class: 'pv-actions' }, h('span', { class: 'grow' }), h('span', { class: 'pv-btn', text: later }), h('span', { class: 'pv-btn primary', text: primary })));
        desktop.append(area);
        desktop.append(h('div', { class: 'pv-taskbar' }, h('span', { class: 'pv-start', 'aria-hidden': 'true' }), h('span', { class: 'grow' }), h('span', { text: '2:46 PM' })));
        area.append(popup);
        pvNote.textContent = 'On Windows: the Ordinode popup window (formatting shown as plain text) at the same position.';
        return;
      }
      area.append(popup);
      desktop.append(area);
    }

    function bodyJSON() {
      var c = check.value;
      var b = { name: name.value.trim(), enabled: enabled.checked, check: c, platform: platform.value, group_id: group.value,
        title: title.value.trim(), body: body.value.trim(), action: action.value, button: btnLabel.value.trim(), repeat_hours: parseInt(repeat.value, 10) };
      if (CHECKS[c].unit) b.threshold = parseInt(threshold.value, 10) || 0;
      if (c === 'app_missing') b.app = app.value.trim();
      if (c === 'query') b.query = crit.isEmpty() ? '' : crit.query();
      if (b.action === 'url') b.url = url.value.trim();
      b.icon = icon.value;
      b.style = style.value;
      b.position = position.value;
      return b;
    }

    var seq = 0, timer = null;
    function refreshPreview() {
      var b = bodyJSON();
      sample = { title: '', body: '' };
      renderPreview();
      if (!b.title || !b.body) { reach.textContent = 'Write a title and a message to see who it reaches.'; clear(reachList); return; }
      var my = ++seq;
      api('POST', '/popup-rules/preview', Object.assign({}, b, { name: b.name || b.title })).then(function (p) {
        if (my !== seq) return;
        if (p.failing) { sample = { title: p.title, body: p.body }; renderPreview(); }
        clear(reach);
        reach.append(p.failing ? 'Shown as ' + (p.computers[0] && p.computers[0].hostname || 'the first computer') + ' would see it. ' : '',
          h('b', { text: plural(p.failing, 'computer') }), ' match now: ', String(p.with_agent), ' will see it',
          p.no_agent ? ', ' + p.no_agent + ' have no Ordinode Agent yet (install it from Agents)' : '', '.');
        clear(reachList);
        if (p.computers.length) {
          reachList.append(h('details', null, h('summary', { text: 'Show computers' }),
            h('ul', { class: 'plain-list' }, p.computers.map(function (d) {
              return h('li', null, d.hostname + ' · ' + platformLabel(d.platform) + (d.user ? ' · ' + d.user : '') + (d.has_agent ? '' : ' (no agent)'));
            }))));
        }
      }, function (e) { if (my === seq) { reach.textContent = errMsg(e); clear(reachList); } });
    }
    function schedule() { clearTimeout(timer); timer = setTimeout(refreshPreview, 350); }

    function sync() {
      var c = CHECKS[check.value];
      thresholdField.hidden = !c.unit;
      if (c.unit) thresholdField.firstChild.textContent = 'Threshold (' + c.unit + ')';
      appField.hidden = check.value !== 'app_missing';
      queryField.hidden = check.value !== 'query';
      urlField.hidden = action.value !== 'url';
      if (style.value === 'toast' && position.value === 'center') position.value = 'top_right';
      btnLabel.placeholder = action.value === 'restart' ? 'Restart now' : action.value === 'url' ? 'Open' : 'OK';
      schedule();
    }
    [check, action, style].forEach(function (el) { el.addEventListener('change', sync); });
    [threshold, app, platform, group, title, body, btnLabel, url, repeat, icon, position].forEach(function (el) { el.addEventListener('input', schedule); el.addEventListener('change', schedule); });
    check.addEventListener('change', function () {
      var c = CHECKS[check.value];
      if (c.threshold && !threshold.value) threshold.value = String(c.threshold);
    });

    function valid(b) {
      if (!b.title || !b.body) { errEl.textContent = 'Write a title and a message.'; (b.title ? body : title).focus(); return false; }
      if (b.check === 'app_missing' && !b.app) { errEl.textContent = 'Name the app.'; app.focus(); return false; }
      if (b.check === 'query') {
        var cm = crit.validate() || (crit.isEmpty() ? 'Add at least one criteria.' : '');
        if (cm) { errEl.textContent = cm; return false; }
      }
      if (b.action === 'url' && !b.url) { errEl.textContent = 'Add the link.'; url.focus(); return false; }
      return true;
    }
    var save = actionButton(isNew ? 'Create popup' : 'Save popup', 'btn-primary', function () {
      errEl.textContent = '';
      var b = bodyJSON();
      if (!valid(b)) return null;
      if (!b.name) b.name = b.title;
      return api(isNew ? 'POST' : 'PUT', isNew ? '/popup-rules' : '/popup-rules/' + enc(rule.id), b).then(function () {
        toast(b.enabled ? 'Saved. Computers are checked every 5 minutes.' : 'Saved (off).');
        clear(slot);
        O.render();
      }, function (e) { errEl.textContent = errMsg(e); });
    });
    var sendNow = actionButton('Send now', '', function () {
      errEl.textContent = '';
      var b = bodyJSON();
      if (!valid(b)) return null;
      if (!b.name) b.name = b.title;
      if (!isNew) b.id = rule.id;
      if (!window.confirm('Show this popup now to every computer it matches (with an Ordinode Agent)?')) return null;
      return api('POST', '/popup-rules/send', b).then(function (res) {
        toast('Sent to ' + plural(res.queued, 'computer') + (res.no_agent ? ' (' + res.no_agent + ' without agent skipped)' : '') + '. It appears within 2 minutes.');
      }, function (e) { errEl.textContent = errMsg(e); });
    }, { title: 'Show it once, right away, to every computer that matches' });

    C.whenReady([save, sendNow], [crit]);
    var formEl = h('div', { class: 'form' },
      templates,
      h('div', { class: 'form-row' }, field('Name', name), field('Show when', check)),
      h('div', { class: 'form-row' }, thresholdField, appField, field('Platform', platform), field('Who', group, 'A group from Computers › Groups, or all computers')),
      queryField,
      field('Title', title),
      field('Message', body, 'Markdown: **bold**, *italic*, [link](https://…), - bullets, # heading. Placeholders: {user}, {computer}, {days}, {updates}, {app}, {failed}'),
      h('div', { class: 'form-row' }, field('Button', action), field('Button label', btnLabel), field('Show again', repeat, 'While the computer keeps failing the check')),
      urlField,
      h('div', { class: 'form-row' }, field('Icon', icon, 'Upload your own (e.g. the Falcon logo) under Icons & branding below'), field('Style', style, 'Shown by Ordinode Notifier on Macs (a plain alert where it is not installed)'), positionField),
      h('label', { class: 'check', for: 'pr-enabled' }, enabled, 'On: check computers every 5 minutes and show it automatically'),
      errEl,
      h('div', { class: 'form-actions' }, save, sendNow, button('Cancel', function () { clear(slot); })));
    slot.append(card('pr-h', isNew ? 'New popup' : 'Edit popup', h('div', { class: 'grid-2' }, formEl, preview)));
    O.applyRole(slot);
    setForm(rule);
    name.focus();
  }

  // How popups work: a short guide with ready-to-use examples.
  var USE_CASES = [
    ['Restart reminders', 'Computers not restarted for 14 days get “Time to restart” once a day with a Restart now button. Restarts install pending updates and fix most slowness.', 'Restart reminder'],
    ['Security software missing', 'When CrowdStrike Falcon (or any app) is missing or not reporting, ask the person to reinstall it from Self Service. Upload the Falcon logo as the icon.', 'CrowdStrike missing'],
    ['Encryption and firewall', 'FileVault / BitLocker or the firewall turned off: explain the risk and how to get help.', 'FileVault / BitLocker off'],
    ['Updates waiting', 'OS updates waiting for days: a toast in the corner, repeated daily until they are installed.', 'Updates waiting'],
    ['Announcements', 'Maintenance windows, new policies, outages, welcome messages for new hires: choose Everyone in scope and Send now.', 'Announcement'],
    ['Compliance', 'Macs failing CIS or NIST checks (set a baseline in Agent settings): tell people what to fix, or send them to a help page.', null]
  ];
  function guideCard(edit) {
    var open = false;
    try { open = !localStorage.getItem('ordinode.popups.guide.closed'); } catch (e) { open = true; }
    var d = h('details', { class: 'card guide' }, h('summary', { text: 'How popups work' }),
      h('div', { class: 'grid-2' },
        h('div', { class: 'form' },
          h('ol', { class: 'steps' },
            h('li', null, h('b', { text: 'Pick a check. ' }), 'Not restarted for N days, an app missing, encryption or firewall off, updates waiting, compliance failures, your own criteria, or everyone (announcements).'),
            h('li', null, h('b', { text: 'Pick who. ' }), 'All computers, a platform, or a group from Computers › Groups (smart groups follow criteria; static groups are hand-picked).'),
            h('li', null, h('b', { text: 'Write the message. ' }), 'Markdown works: **bold**, *italic*, [links](https://…), - bullets, # headings. {user}, {computer}, {days}, {updates}, {app} and {failed} are filled in for each computer.'),
            h('li', null, h('b', { text: 'Choose the look. ' }), 'Alert (a window with buttons) or toast (compact, like a notification), the position on the screen, and an icon: your logo, an uploaded icon or a built-in one.'),
            h('li', null, h('b', { text: 'Choose the button. ' }), 'Just close, open a link (a help page, Jamf Self Service, Company Portal) or restart. Nothing happens unless the person clicks it.'),
            h('li', null, h('b', { text: 'Send now or turn it on. ' }), 'Send now shows it once to every computer that matches. A rule that is On is checked every 5 minutes and repeats at the interval you choose while the computer still fails the check; fixed computers stop getting it.')),
          h('p', { class: 'card-note', text: 'Popups appear within 2 minutes on computers with the Ordinode Agent, on the screen the person is using. Every answer (OK, Later, link opened, restart, no answer) shows under Recent popups.' })),
        h('div', { class: 'form' },
          h('h3', { text: 'Ideas' }),
          h('ul', { class: 'use-cases' }, USE_CASES.map(function (u) {
            var tpl = u[2] ? TEMPLATES.filter(function (t) { return t.label === u[2]; })[0] : null;
            return h('li', null, h('b', { text: u[0] }), h('div', { class: 'muted small', text: u[1] }),
              tpl && !O.isViewer() ? button('Use this', function () { edit(Object.assign({}, tpl.rule)); }, 'btn-link') : null);
          })))));
    d.open = open;
    d.addEventListener('toggle', function () { try { if (!d.open) localStorage.setItem('ordinode.popups.guide.closed', '1'); else localStorage.removeItem('ordinode.popups.guide.closed'); } catch (e) { /* storage off */ } });
    return d;
  }

  // Icons & branding: organization name and logo, icon library.
  function brandingCard(icons, appearance) {
    var errEl = h('p', { class: 'form-error', role: 'alert' });
    var org = h('input', { type: 'text', maxlength: '200', value: appearance.organization || '', placeholder: 'e.g. Acme Corp' });
    var logo = select(iconChoices(icons, false), appearance.logo || '-', { 'aria-label': 'Organization logo' });
    var accent = h('input', { type: 'text', maxlength: '7', value: appearance.accent_color || '#2563EB', placeholder: '#2563EB', class: 'mono' });
    var saveBrand = actionButton('Save branding', 'btn-primary', function () {
      errEl.textContent = '';
      var b = Object.assign({}, appearance, { organization: org.value.trim(), logo: logo.value, accent_color: accent.value.trim() });
      return api('PUT', '/notification-settings', b).then(function () { toast('Branding saved: new popups use it'); O.render(); }, function (e) { errEl.textContent = errMsg(e); });
    });

    var upName = h('input', { type: 'text', maxlength: '80', placeholder: 'e.g. Falcon' });
    var upFile = h('input', { type: 'file', accept: 'image/png,image/jpeg', 'aria-label': 'Icon image' });
    var upErr = h('p', { class: 'form-error', role: 'alert' });
    var upload = actionButton('Upload icon', '', function () {
      upErr.textContent = '';
      var f = upFile.files && upFile.files[0];
      if (!f) { upErr.textContent = 'Choose a PNG or JPEG (512 x 512 works best, up to 256 KB).'; return null; }
      if (f.size > 256 * 1024) { upErr.textContent = 'That image is larger than 256 KB.'; return null; }
      var name = upName.value.trim() || f.name.replace(/\.[a-z]+$/i, '');
      return new Promise(function (resolve) {
        var rd = new FileReader();
        rd.onload = function () { resolve(String(rd.result)); };
        rd.onerror = function () { resolve(''); };
        rd.readAsDataURL(f);
      }).then(function (data) {
        if (!data) { upErr.textContent = 'Could not read the file.'; return null; }
        return api('POST', '/popup-icons', { name: name, data: data }).then(function () { toast('Icon uploaded'); O.render(); }, function (e) { upErr.textContent = errMsg(e); });
      });
    });
    var grid = h('div', { class: 'icon-grid' }, icons.map(function (i) {
      return h('figure', { class: 'icon-tile' }, h('img', { src: i.url, alt: '' }), h('figcaption', { text: i.name }),
        actionButton('Delete', 'btn-link', function () {
          if (!window.confirm('Delete the icon "' + i.name + '"?')) return null;
          return api('DELETE', '/popup-icons/' + enc(i.id)).then(function () { toast('Icon deleted'); O.render(); });
        }, { 'aria-label': 'Delete icon ' + i.name }));
    }));
    if (!icons.length) grid.append(h('p', { class: 'muted', text: 'No icons yet. Upload your company logo and the logos of the apps your popups mention (Falcon, Zscaler, Self Service).' }));
    return card('brand-h', 'Icons & branding', h('div', { class: 'grid-2' },
      h('div', { class: 'form' },
        h('h3', { text: 'Your organization' }),
        field('Organization name', org, 'Shown on toasts (subtitle)'),
        field('Logo', logo, 'Used by popups whose icon is “Organization logo”'),
        field('Accent color', accent, 'Hex color, e.g. #2563EB'),
        errEl, h('div', { class: 'form-actions' }, saveBrand)),
      h('div', { class: 'form' },
        h('h3', { text: 'Icon library' }), grid,
        h('div', { class: 'form-row' }, field('Name', upName), field('Image (PNG or JPEG)', upFile)),
        upErr, h('div', { class: 'form-actions' }, upload),
        h('p', { class: 'card-note', text: 'Icons are sent to agents by fingerprint and checked before they are shown. Use logos you are allowed to use.' }))));
  }

  // The popup Markdown renderer, reused by Help (help.js) for the inline
  // parts of knowledge-base articles. DOM nodes only, never HTML.
  window.OrdinodeMarkdown = Object.freeze({ inline: mdInline, render: markdown });

  O.route(/^\/groups$/, viewGroups, 'groups', 'Groups');
  O.route(/^\/groups\/([^/]+)$/, viewGroup, 'groups', 'Group');
  O.route(/^\/popups$/, viewPopups, 'popups', 'User popups');
})();
