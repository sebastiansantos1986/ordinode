// Ordinode Console: Computers › Agents (enrollment tokens, install
// commands, agent list, link review), Settings › Agent settings (policy,
// notification appearance, MDM agent deployment) and the computer record's
// Agent tab. Data is inserted as text through h(), never as HTML.
(function () {
  'use strict';

  var O = window.Ordinode;
  if (!O) return;
  var h = O.h, clear = O.clear, api = O.api, get = O.get, items = O.items, enc = O.enc;
  var button = O.button, pill = O.pill, statusText = O.statusText, table = O.table, tableCard = O.tableCard;
  var crumbs = O.crumbs, pageHead = O.pageHead, actionButton = O.actionButton, field = O.field, select = O.select;
  var timeEl = O.timeEl, fmtTime = O.fmtTime, toast = O.toast, errMsg = O.errMsg, dash = O.dash;
  var platformLabel = O.platformLabel, srOnly = O.srOnly, kvGrid = O.kvGrid, present = O.present, yesNo = O.yesNo;

  function agentState(a) {
    if (a.status === 'revoked') return ['Revoked', 'gray'];
    var exp = O.parseTime(a.cert_not_after);
    if (exp !== null && exp <= Date.now()) return ['Certificate expired', 'red'];
    var seen = O.parseTime(a.last_seen_at);
    if (seen === null) return ['Enrolled, not reporting', 'orange'];
    if (Date.now() - seen > 7 * 86400 * 1000) return ['Not reporting', 'orange'];
    return ['Active', 'green'];
  }

  function tokenState(t) {
    if (t.revoked_at) return ['Revoked', 'gray'];
    var exp = O.parseTime(t.expires_at);
    if (exp !== null && exp <= Date.now()) return ['Expired', 'orange'];
    if (t.max_uses > 0 && t.uses >= t.max_uses) return ['Used up', 'gray'];
    return ['Active', 'green'];
  }

  function fmtUptime(sec) {
    if (sec == null) return undefined;
    var d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600);
    return d ? d + ' d ' + hh + ' h' : hh + ' h ' + Math.floor((sec % 3600) / 60) + ' min';
  }

  // ---------------------------------------------------------------------
  // Agents

  var TTLS = [['1', '1 hour'], ['24', '24 hours'], ['168', '7 days'], ['720', '30 days (maximum)']];

  function viewAgents(ctx) {
    var q = ctx.query;
    var f = { platform: q.get('platform') || '', status: q.get('status') || '', search: q.get('search') || '' };
    // Link review is an admin decision: viewers get 403 on pending-links,
    // so the console does not ask.
    var admin = !O.isViewer();
    return Promise.all([
      get('/agents', { platform: f.platform, status: f.status, search: f.search, limit: 200 }),
      get('/agent-tokens', { limit: 200 }).catch(function (e) { if (O.isUnavailable(e)) return { items: [], unavailable: true }; throw e; }),
      O.soft(get('/devices', { limit: 500 })),
      admin ? get('/agents/pending-links').catch(function (e) { if (O.isUnavailable(e)) return { items: [], unavailable: true }; throw e; }) : Promise.resolve(null),
      admin ? O.soft(get('/audit', { target_type: 'agent', limit: 100 })) : Promise.resolve(null)
    ]).then(function (r) {
      var agents = items(r[0]), tokens = items(r[1]), devices = items(r[2]);
      var devById = {};
      devices.forEach(function (d) { devById[d.id] = d; });

      // New token form.
      var revealSlot = h('div', { 'aria-live': 'polite' });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var desc = h('input', { type: 'text', maxlength: '200', placeholder: 'e.g. Finance laptops rollout' });
      var plat = select([['', 'Any platform'], ['macos', 'macOS'], ['windows', 'Windows']], '');
      var bindable = devices.filter(function (d) { return d.status !== 'unenrolled'; });
      var bind = select([['', 'Not bound (any computer)']].concat(bindable.map(function (d) { return [d.id, O.deviceName(d) + ' · ' + platformLabel(d.platform)]; })), q.get('device') || '');
      var uses = h('input', { type: 'number', min: '0', step: '1', value: '0', inputmode: 'numeric' });
      var ttl = select(TTLS, '24');
      var trust = h('input', { type: 'checkbox', id: 'nat-trust' });
      var trustRow = h('label', { class: 'check', for: 'nat-trust' }, trust, h('span', null, h('b', { text: 'Match computers by serial number. ' }),
        'Agents installed with this token join the computer’s Jamf, Intune or CrowdStrike record. Use it for fleet rollouts you push yourself; anyone holding this token could claim another computer’s serial number, so keep it private and short-lived.'));
      function syncBind() { if (bind.value) { uses.value = '1'; uses.disabled = true; trust.checked = false; trust.disabled = true; } else { uses.disabled = false; trust.disabled = false; } }
      bind.addEventListener('change', syncBind);
      syncBind();
      var submit = h('button', { type: 'submit', class: 'btn btn-primary', 'data-write': true }, 'Create token');
      var form = h('form', { class: 'form', novalidate: true },
        h('div', { class: 'form-row' }, field('Description', desc), field('Platform', plat), field('Bind to computer', bind, 'Recommended for MDM-managed computers: the agent links to exactly this record')),
        h('div', { class: 'form-row' }, field('Maximum enrollments', uses, '0 = unlimited until it expires; bound tokens are single-use'), field('Expires after', ttl, 'Agent tokens are short-lived')),
        trustRow,
        errEl, h('div', { class: 'form-actions' }, submit, button('Cancel', function () { formCard.hidden = true; newBtn.setAttribute('aria-expanded', 'false'); newBtn.focus(); })));
      var formCard = h('section', { class: 'card', id: 'new-agent-token', 'aria-labelledby': 'nat-h', hidden: !q.get('device') && (tokens.length > 0 || agents.length > 0) },
        h('h2', { id: 'nat-h', text: 'New agent enrollment token' }), form);
      var newBtn = O.newToggle(formCard, desc, '+ New enrollment token');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (submit.disabled) return;
        errEl.textContent = '';
        var max = parseInt(uses.value, 10);
        if (isNaN(max) || max < 0) { errEl.textContent = 'Maximum enrollments must be 0 or more.'; uses.focus(); return; }
        var body = { description: desc.value.trim(), platform: plat.value || undefined, device_id: bind.value || undefined, max_uses: bind.value ? 1 : max, trust_serial: !bind.value && trust.checked,
          expires_at: new Date(Date.now() + parseInt(ttl.value, 10) * 3600 * 1000).toISOString() };
        submit.disabled = true;
        api('POST', '/agent-tokens', body).then(function (res) {
          showToken(revealSlot, res);
          desc.value = '';
          refreshTokens();
        }, function (e) { errEl.textContent = errMsg(e); }).then(function () { submit.disabled = false; });
      });

      // Tokens.
      var tokenWrap = h('div');
      function renderTokens(list) {
        clear(tokenWrap);
        tokenWrap.append(tableCard('Enrollment tokens', table('tbl-min-960', 'Agent enrollment tokens', ['Description', 'Platform', 'Bound to', 'Uses', 'Expires', 'Last used', 'Status', srOnly('Actions')], list.map(function (t) {
          var s = tokenState(t);
          var bd = t.device_id ? devById[t.device_id] : null;
          return h('tr', null,
            h('td', { class: 'wrap-sm' }, t.description ? h('span', { class: 'st', text: t.description }) : h('span', { class: 'muted', text: 'No description' }), h('div', { class: 'cell-sub', text: 'Created ' + O.fmtDate(t.created_at) })),
            h('td', { text: platformLabel(t.platform) }),
            h('td', null, t.device_id ? h('a', { href: '#/devices/' + enc(t.device_id), text: bd ? O.deviceName(bd) : O.short(t.device_id) }) : dash()),
            h('td', { text: t.uses + ' / ' + (t.max_uses || '∞') }),
            h('td', { text: fmtTime(t.expires_at) }),
            h('td', null, timeEl(t.last_used_at, true)),
            h('td', null, pill(s[0], s[1])),
            h('td', { class: 'right' }, s[0] === 'Active' ? actionButton('Revoke', 'btn-link', function () {
              if (!window.confirm('Revoke this agent enrollment token? Agents that already enrolled keep working.')) return null;
              return api('DELETE', '/agent-tokens/' + enc(t.id)).then(function () { toast('Token revoked'); refreshTokens(); });
            }, { 'aria-label': 'Revoke ' + (t.description || 'token') }) : null));
        }), r[1].unavailable ? 'Agent enrollment tokens are not available on this server yet.' : 'No agent enrollment tokens yet. Use + New enrollment token to create one.')));
        O.applyRole(tokenWrap);
      }
      function refreshTokens() { return get('/agent-tokens', { limit: 200 }).then(function (d) { renderTokens(items(d)); }, function (e) { toast(errMsg(e), true); }); }
      renderTokens(tokens);

      // Agents list.
      function go(changes) {
        var nq = new URLSearchParams(q.toString());
        Object.keys(changes).forEach(function (k) { if (changes[k]) nq.set(k, changes[k]); else nq.delete(k); });
        nq.delete('device');
        history.replaceState(null, '', '#/agents' + (nq.toString() ? '?' + nq.toString() : ''));
        O.render();
      }
      var pSel = select([['', 'All platforms'], ['macos', 'macOS'], ['windows', 'Windows']], f.platform, { 'aria-label': 'Platform' });
      var sSel = select([['', 'All statuses'], ['active', 'Active'], ['revoked', 'Revoked']], f.status, { 'aria-label': 'Status' });
      var sIn = h('input', { type: 'search', placeholder: 'Host name, serial or ID', 'aria-label': 'Search agents', value: f.search });
      pSel.addEventListener('change', function () { go({ platform: pSel.value }); });
      sSel.addEventListener('change', function () { go({ status: sSel.value }); });
      sIn.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') go({ search: sIn.value.trim() }); });
      var confirmSlot = h('div', { 'aria-live': 'polite' });
      var agentRows = agents.map(function (a) { return agentRow(a, devById, confirmSlot, ctx); });
      var agentsCard = h('section', { class: 'table-card', 'aria-label': 'Agents' },
        h('div', { class: 'toolbar' }, pSel, sSel, h('label', { class: 'filter-box' }, sIn), h('span', { class: 'grow' }, h('b', { text: String(agents.length) + (r[0] && r[0].next_offset != null ? '+' : '') }), ' agents')),
        h('div', { class: 'scroll-x' }, table('tbl-min-960', 'Agents', ['Computer', 'Platform', 'Agent version', 'Status', 'Last seen', 'Certificate expires', 'Enrolled', srOnly('Actions')], agentRows,
          f.platform || f.status || f.search ? 'No agents match these filters.' : 'No agents enrolled yet. Create an enrollment token and run the install command on a computer.')));

      var reviewCard = admin ? linkReviewCard(r[3], r[4], agents, devices, devById, confirmSlot, ctx) : null;

      ctx.mount(crumbs([['Computers'], ['Agents']]),
        pageHead('Agents', 'The Ordinode Agent: inventory, health and end-user notifications next to MDM', [h('a', { class: 'btn', href: '#/settings/agent' }, 'Agent settings'), newBtn]),
        formCard, revealSlot, installHelp(), reviewCard, confirmSlot, agentsCard, tokenWrap);
      if (q.get('device')) desc.focus();
    });
  }

  // ---------------------------------------------------------------------
  // Link review (admins only)
  //
  // An agent that enrolled with an unbound token and claimed the serial of
  // an existing computer reports to a separate agent-only placeholder until
  // an admin approves the link (POST /agents/{id}/link) or rejects the
  // claim (DELETE /agents/{id}/pending-link). Agents that created their own
  // agent-only record can be linked to an MDM computer by hand.

  var LINK_ACTIONS = {
    'agent.link_pending': 'Link requested',
    'agent.link_approved': 'Link approved',
    'agent.link_rejected': 'Link rejected',
    'agent.linked': 'Linked by an admin',
    'agent.replaced': 'Replaced by a newer agent'
  };

  function devLabel(d) { return O.deviceName(d) + ' · ' + platformLabel(d.platform) + (d.status === 'unmanaged' ? ' · agent only' : ''); }

  // targetSelect lists the computers an agent of platform can be linked to.
  function targetSelect(platform, exclude, value, devices, label) {
    var opts = devices.filter(function (d) { return d.platform === platform && d.id !== exclude && d.status !== 'unenrolled'; })
      .map(function (d) { return [d.id, devLabel(d)]; });
    if (value && !opts.some(function (o) { return o[0] === value; })) opts.unshift([value, O.short(value) + ' (not in the first 500 computers)']);
    if (!value) opts.unshift(['', 'Choose a computer…']);
    return select(opts, value || '', { 'aria-label': label, 'data-write': true, class: 'select-sm' });
  }

  function linkReviewCard(pendingRes, auditRes, agents, devices, devById, slot, ctx) {
    var unavailable = pendingRes && pendingRes.unavailable;
    var pending = items(pendingRes);
    var pendingIDs = {};
    pending.forEach(function (p) { pendingIDs[p.agent_id] = true; });
    // Agents on their own agent-only record (no pending claim): an MDM
    // enrollment adopts them only with a bound token or an approval.
    var orphans = agents.filter(function (a) { return a.status === 'active' && !pendingIDs[a.id] && devById[a.device_id] && devById[a.device_id].status === 'unmanaged'; });
    var recent = items(auditRes).filter(function (ev) { return LINK_ACTIONS[ev.action]; }).slice(0, 8);
    if (!pending.length && !orphans.length && !recent.length && !unavailable) return null;

    var pendingRows = pending.map(function (p) {
      var cand = devById[p.candidate_device_id];
      var target = targetSelect(p.platform, p.device_id, p.candidate_device_id, devices, 'Link ' + (p.hostname || p.agent_id) + ' to');
      var who = p.hostname || p.claimed_serial || p.agent_id;
      var approve = button('Approve', function () {
        var dev = devById[target.value];
        var name = dev ? O.deviceName(dev) : O.short(target.value);
        O.openConfirm(slot, {
          title: 'Link the agent on ' + who + ' to ' + name + '?',
          body: 'The agent then reports inventory, health and notifications for ' + name + '. An agent already active on that computer is replaced, and the agent-only placeholder record is deleted. Approve only if you know this agent runs on that computer: anyone with an unbound token can claim a serial number.',
          confirmLabel: 'Approve link',
          onConfirm: function () {
            return api('POST', '/agents/' + enc(p.agent_id) + '/link', { device_id: target.value }).then(function () { toast('Link approved'); ctx.reload(); });
          }
        });
      }, 'btn-primary btn-sm', { 'data-write': true, 'aria-label': 'Approve link of ' + who });
      var reject = button('Reject', function () {
        O.openConfirm(slot, {
          title: 'Reject the claim of ' + who + '?',
          body: 'The agent registration is revoked and deleted, its certificate stops working and its agent-only placeholder record is removed. ' + (cand ? O.deviceName(cand) + ' is not changed.' : ''),
          confirmLabel: 'Reject and remove agent', danger: true,
          onConfirm: function () { return api('DELETE', '/agents/' + enc(p.agent_id) + '/pending-link').then(function () { toast('Claim rejected'); ctx.reload(); }); }
        });
      }, 'btn-link', { 'data-write': true, 'aria-label': 'Reject link of ' + who });
      return h('tr', null,
        h('td', null, h('a', { class: 'name', href: '#/devices/' + enc(p.device_id) + '?tab=agent', text: who }),
          h('div', { class: 'cell-sub', text: platformLabel(p.platform) + ' · agent ' + O.short(p.agent_id) })),
        h('td', { class: 'mono', text: p.claimed_serial || '—' }),
        h('td', null, cand ? h('a', { href: '#/devices/' + enc(cand.id), text: O.deviceName(cand) }) : h('span', { class: 'mono', text: O.short(p.candidate_device_id) || '—' }),
          cand ? h('div', { class: 'cell-sub', text: cand.status === 'unmanaged' ? 'Agent only' : 'MDM ' + cand.status }) : null),
        h('td', null, timeEl(p.created_at, true)),
        h('td', null, target),
        h('td', { class: 'right nowrap' }, approve, reject));
    });

    var orphanRows = orphans.map(function (a) {
      var target = targetSelect(a.platform, a.device_id, '', devices, 'Link ' + (a.hostname || a.id) + ' to');
      var hasTargets = target.options.length > 1;
      var who = a.hostname || a.serial_number || a.id;
      var link = button('Link', function () {
        if (!target.value) { toast('Choose the computer to link to', true); target.focus(); return; }
        var dev = devById[target.value];
        var name = dev ? O.deviceName(dev) : O.short(target.value);
        O.openConfirm(slot, {
          title: 'Move the agent on ' + who + ' to ' + name + '?',
          body: 'The agent then reports for ' + name + ', its agent-only record is deleted once no agent uses it, and an agent already active on ' + name + ' blocks the move (revoke it first).',
          confirmLabel: 'Link agent',
          onConfirm: function () { return api('POST', '/agents/' + enc(a.id) + '/link', { device_id: target.value }).then(function () { toast('Agent linked'); ctx.reload(); }); }
        });
      }, 'btn-sm', { 'data-write': true, 'aria-label': 'Link agent on ' + who });
      return h('tr', null,
        h('td', null, h('a', { href: '#/devices/' + enc(a.device_id) + '?tab=agent', text: who }), h('div', { class: 'cell-sub', text: platformLabel(a.platform) })),
        h('td', { class: 'mono', text: a.serial_number || '—' }), h('td', null, timeEl(a.enrolled_at, true)),
        h('td', null, hasTargets ? target : h('span', { class: 'muted', text: 'No other ' + platformLabel(a.platform) + ' computer' })),
        h('td', { class: 'right nowrap' }, hasTargets ? link : null, revokeButton(a, slot, ctx)));
    });

    var historyList = recent.length ? h('div', null, h('h3', { text: 'Recent link decisions' }),
      h('ul', { class: 'audit-mini' }, recent.map(function (ev) {
        var d = ev.details || {};
        return h('li', null, timeEl(ev.time, true), ' · ', h('b', { text: LINK_ACTIONS[ev.action] }), ' · ',
          h('span', { class: 'mono', text: O.short(ev.target_id) }),
          d.device_id ? h('span', { text: ' → ' + (devById[d.device_id] ? O.deviceName(devById[d.device_id]) : O.short(d.device_id)) }) : null,
          h('span', { class: 'muted', text: ' by ' + (ev.actor || 'unknown') }));
      })), h('p', { class: 'card-note' }, h('a', { href: '#/audit?target_type=agent', text: 'Full audit log for agents' }))) : null;

    return h('section', { class: 'card', 'aria-labelledby': 'lr-h' },
      h('div', { class: 'card-head' }, h('h2', { id: 'lr-h', text: 'Link review' }), h('span', { class: 'pills' }, pending.length ? pill(pending.length + ' pending', 'orange') : null, pill('Admins only', 'gray'))),
      unavailable ? h('p', { class: 'notice', text: 'Pending links are not available on this server (HTTP 501).' }) : null,
      pending.length ? h('div', null,
        h('p', { class: 'card-note', text: 'These agents used a token that is not bound to a computer and reported the serial number of a computer that is already managed. Until you decide, each reports to a separate agent-only record, so its data cannot reach the real computer.' }),
        h('div', { class: 'inner-table scroll-x' }, table('tbl-min-960', 'Pending agent links', ['Agent', 'Claimed serial', 'Matches', 'Requested', 'Link to', srOnly('Actions')], pendingRows))) : null,
      orphans.length ? h('div', null,
        h('h3', { text: 'Agent-only computers' }),
        h('p', { class: 'card-note', text: 'These agents found no matching computer and created their own agent-only record. Link one to its MDM computer if the MDM enrollment did not adopt it, or revoke an agent you do not recognise.' }),
        h('div', { class: 'inner-table scroll-x' }, table('tbl-min-720', 'Agent-only computers', ['Computer', 'Serial number', 'Enrolled', 'Link to', srOnly('Actions')], orphanRows))) : null,
      historyList);
  }

  function agentRow(a, devById, confirmSlot, ctx) {
    var s = agentState(a);
    var d = devById[a.device_id];
    return h('tr', null,
      h('td', null, h('a', { class: 'name', href: '#/devices/' + enc(a.device_id) + '?tab=agent', text: a.hostname || (d && O.deviceName(d)) || a.serial_number || a.id }),
        h('div', { class: 'cell-sub' }, a.serial_number || '', d && d.status === 'unmanaged' ? ' · agent only' : ''),
        a.pending_link ? pill('Link pending', 'orange') : null),
      h('td', { text: platformLabel(a.platform) }),
      h('td', { class: 'mono', text: a.agent_version || '—' }),
      h('td', null, statusText(s[0], s[1])),
      h('td', null, timeEl(a.last_seen_at, true)),
      h('td', null, a.cert_not_after ? timeEl(a.cert_not_after, false) : dash()),
      h('td', null, timeEl(a.enrolled_at, true)),
      h('td', { class: 'right' }, a.status === 'active' ? revokeButton(a, confirmSlot, ctx) : deleteButton(a, confirmSlot, ctx)));
  }

  function revokeButton(a, slot, ctx) {
    return button('Revoke', function () {
      O.openConfirm(slot, {
        title: 'Revoke the agent on ' + (a.hostname || a.serial_number || a.id) + '?',
        body: 'Its certificate is revoked and every further request is refused. The computer record and its history stay. To manage it again, enroll the agent with a new token. ' +
          'A remote-locked Windows PC cannot be revoked until it reports unlocked: it would never receive the unlock.',
        confirmLabel: 'Revoke agent', danger: true,
        onConfirm: function () { return api('POST', '/agents/' + enc(a.id) + '/revoke').then(function () { toast('Agent revoked'); ctx.reload(); }); }
      });
    }, 'btn-link', { 'data-write': true, 'aria-label': 'Revoke agent on ' + (a.hostname || a.id) });
  }

  function deleteButton(a, slot, ctx) {
    return button('Delete', function () {
      O.openConfirm(slot, {
        title: 'Delete the agent registration of ' + (a.hostname || a.id) + '?',
        body: 'Removes this revoked registration from the list. The computer record is kept.',
        confirmLabel: 'Delete', danger: true,
        onConfirm: function () { return api('DELETE', '/agents/' + enc(a.id)).then(function () { toast('Agent deleted'); ctx.reload(); }); }
      });
    }, 'btn-link', { 'data-write': true, 'aria-label': 'Delete agent ' + (a.hostname || a.id) });
  }

  function installHelp() {
    return h('details', { class: 'card' }, h('summary', { text: 'How to install the agent' }),
      h('div', { class: 'grid-2' },
        h('div', null, h('h3', { text: 'macOS' }),
          h('ol', { class: 'steps' },
            h('li', { text: 'Create an enrollment token above (tick "Match computers by serial number" to join your Jamf records) and copy its macOS command.' }),
            h('li', { text: 'Run it in Terminal and paste the token when asked. Nothing to build or sign: the agent is a script that uses tools every Mac has (curl, openssl, launchd).' }),
            h('li', null, 'Or push it with Jamf: add the ', h('a', { href: '/agent/download/macos.sh', text: 'macOS agent script' }), ' to a policy with parameters: install --server <this server> --token <token>.'))),
        h('div', null, h('h3', { text: 'Windows' }),
          h('ol', { class: 'steps' },
            h('li', null, 'Download the ', h('a', { href: '/agent/download/windows.zip', text: 'Windows agent kit' }), ' and unzip it on the PC (or push it with Intune).'),
            h('li', { text: 'Create an enrollment token above and copy its Windows command.' }),
            h('li', { text: 'Run the command in an elevated PowerShell inside the kit folder. The agent creates its key and certificate in the machine store and deletes the token.' })))),
      h('p', { class: 'card-note', text: 'Agents report every hour: apps, OS version, disk encryption, firewall, Gatekeeper / SIP (Mac), Defender, Secure Boot and TPM (Windows), pending OS updates, and, when a compliance baseline is set in Settings › Agent settings, the Mac compliance check results. They never change anything on the computer.' }));
  }

  function showToken(slot, res) {
    clear(slot);
    var t = res.token || {};
    var parts = [h('h2', { tabindex: '-1', text: 'Agent enrollment token created' }),
      h('p', { class: 'warn', text: 'The secret and the commands are shown only once. Copy what you need now.' }),
      h('div', null, h('div', { class: 'field-hint', text: 'Secret' }), O.secretBox(res.secret || '', 'Secret'))];
    if (t.platform !== 'macos' && res.windows_command) {
      parts.push(h('div', null, h('h3', { text: 'Windows (elevated PowerShell)' }), O.secretBox(res.windows_command, 'Windows install command'),
        h('p', { class: 'field-hint' }, 'Run it inside the unzipped ', h('a', { href: '/agent/download/windows.zip', text: 'Windows agent kit' }), '.')));
    }
    if (t.platform !== 'windows' && res.macos_command) {
      parts.push(h('div', null, h('h3', { text: 'macOS (Terminal)' }), O.secretBox(res.macos_command, 'macOS install command'),
        h('p', { class: 'field-hint', text: 'Downloads the agent from this server, checks its fingerprint and installs it. When it asks for the token, paste the secret above (typing is hidden). For Jamf, run the same script in a policy with --token.' })));
    }
    if (t.trust_serial) parts.push(h('p', { class: 'notice', text: 'Agents enrolled with this token are matched to computers by serial number.' }));
    parts.push(h('p', { class: 'muted small', text: 'Valid until ' + fmtTime(t.expires_at) + (t.max_uses ? ' for ' + t.max_uses + ' enrollment' + (t.max_uses === 1 ? '' : 's') : ', unlimited enrollments') + (t.device_id ? ', bound to one computer.' : '.') }));
    parts.push(h('div', null, button('Done', function () { clear(slot); })));
    var box = h('section', { class: 'reveal', 'aria-label': 'New agent enrollment token' }, parts);
    slot.append(box);
    box.querySelector('h2').focus();
  }

  // ---------------------------------------------------------------------
  // Computer record › Agent

  // pendingNotice explains an agent's unconfirmed serial claim on its
  // placeholder record, with the admin decision.
  function pendingNotice(a, d, slot, ctx) {
    var pl = a.pending_link;
    var who = a.hostname || a.serial_number || a.id;
    return h('section', { class: 'card card-warn', 'aria-labelledby': 'ag-pl' },
      h('div', { class: 'card-head' }, h('h2', { id: 'ag-pl', text: 'Link pending approval' }), pill('Admin decision', 'orange')),
      h('p', null, 'This agent reported serial number ', h('span', { class: 'mono', text: pl.claimed_serial || '—' }),
        ', which belongs to ', h('a', { href: '#/devices/' + enc(pl.candidate_device_id) + '?tab=agent', text: 'another computer' }),
        '. It used a token that is not bound to a computer, so it reports to this separate agent-only record until an admin approves the link. Requested ', timeEl(pl.requested_at, true), '.'),
      h('div', { class: 'actions' },
        button('Approve link', function () {
          O.openConfirm(slot, {
            title: 'Link the agent on ' + who + ' to the computer with serial ' + (pl.claimed_serial || '?') + '?',
            body: 'The agent then reports for that computer, an agent already active there is replaced and this agent-only record is deleted.',
            confirmLabel: 'Approve link',
            onConfirm: function () { return api('POST', '/agents/' + enc(a.id) + '/link', { device_id: pl.candidate_device_id }).then(function () { toast('Link approved'); location.hash = '#/devices/' + enc(pl.candidate_device_id) + '?tab=agent'; }); }
          });
        }, 'btn-primary', { 'data-write': true }),
        button('Reject', function () {
          O.openConfirm(slot, {
            title: 'Reject the claim of ' + who + '?',
            body: 'The agent registration is revoked and deleted and this agent-only record is removed.',
            confirmLabel: 'Reject and remove agent', danger: true,
            onConfirm: function () { return api('DELETE', '/agents/' + enc(a.id) + '/pending-link').then(function () { toast('Claim rejected'); location.hash = '#/agents'; }); }
          });
        }, 'btn-danger', { 'data-write': true })));
  }

  O.deviceTab({
    id: 'agent', label: 'Agent',
    render: function (d, ctx) {
      var slot = h('div', { 'aria-live': 'polite' });
      var installBtn = button('Install agent with MDM', function () {
        O.openConfirm(slot, {
          title: 'Install the Ordinode Agent on ' + O.deviceName(d) + '?',
          body: 'Queues the agent configuration and installer commands with a single-use enrollment token bound to this computer (valid 7 days). Needs an agent package for ' + platformLabel(d.platform) + ' under Settings › Agent settings.',
          confirmLabel: 'Queue install',
          onConfirm: function () { return api('POST', '/devices/' + enc(d.id) + '/actions/install-agent').then(function (r) { toast(O.plural(items(r).length, 'command') + ' queued'); ctx.reload(); }); }
        });
      }, '', { 'data-write': true, disabled: d.status !== 'enrolled', title: d.status !== 'enrolled' ? 'Only MDM-enrolled computers can receive the installer' : null });
      var tokenLink = h('a', { class: 'btn', 'data-write': true, href: '#/agents?device=' + enc(d.id) }, 'Create a bound token');
      return get('/devices/' + enc(d.id) + '/agent').then(function (a) {
        var s = agentState(a);
        var hl = a.health || {};
        return [
          a.pending_link ? pendingNotice(a, d, slot, ctx) : null,
          h('div', { class: 'grid-2' },
            h('section', { class: 'card', 'aria-labelledby': 'ag-h' },
              h('div', { class: 'card-head' }, h('h2', { id: 'ag-h', text: 'Ordinode Agent' }), statusText(s[0], s[1])),
              kvGrid(present([
                ['Agent version', a.agent_version || undefined, 'mono'], ['Host name', a.hostname || undefined], ['Serial number', a.serial_number || undefined, 'mono'],
                ['Enrolled', timeEl(a.enrolled_at, false)], ['Last seen', a.last_seen_at ? timeEl(a.last_seen_at, true) : 'Never'],
                ['Certificate expires', a.cert_not_after ? timeEl(a.cert_not_after, false) : undefined],
                ['Certificate fingerprint', a.cert_fingerprint ? O.short(a.cert_fingerprint) : undefined, 'mono'],
                ['Agent ID', a.id, 'mono']
              ]), 'kv-1'),
              h('div', { class: 'actions' }, a.status === 'active' ? revokeButton(a, slot, ctx) : null, tokenLink)),
            h('section', { class: 'card', 'aria-labelledby': 'ag-hl' },
              h('h2', { id: 'ag-hl', text: 'Health (latest heartbeat)' }),
              kvGrid(present([
                ['Assigned user', hl.assigned_user || undefined], ['Model', hl.model || undefined], ['Architecture', hl.architecture || undefined],
                [d.platform === 'macos' ? 'FileVault' : 'BitLocker', O.onOff(hl.disk_encrypted)], ['Uptime', fmtUptime(hl.uptime_seconds)],
                ['Last reboot', hl.last_reboot_at ? timeEl(hl.last_reboot_at, false) : undefined], ['Reboot pending', yesNo(hl.reboot_pending)],
                ['Battery', hl.battery_percent != null ? hl.battery_percent + '%' : undefined], ['Online', yesNo(hl.online)],
                ['Installed KBs', hl.installed_kbs ? String(hl.installed_kbs.length) + (hl.installed_kbs_at ? ' (reported ' + O.fmtAgo(hl.installed_kbs_at) + ')' : '') : undefined]
              ]), 'kv-1'),
              hl.installed_kbs && hl.installed_kbs.length ? h('details', null, h('summary', { text: 'Installed updates' }), h('p', { class: 'mono small', text: hl.installed_kbs.join(', ') })) : null)),
          slot];
      }, function (e) {
        if (e.status !== 404) throw e;
        // Admins: agents waiting for approval that claim this computer.
        var claims = O.isViewer() ? Promise.resolve([]) : get('/agents/pending-links').then(function (r) {
          return items(r).filter(function (p) { return p.candidate_device_id === d.id; });
        }, function () { return []; });
        return claims.then(function (cl) { return [
          cl.length ? h('section', { class: 'notice', role: 'status' },
            h('b', { text: cl.length === 1 ? 'An agent claims this computer\'s serial number' : cl.length + ' agents claim this computer\'s serial number' }),
            ' and waits for approval. ', h('a', { href: '#/agents', text: 'Review it under Computers › Agents' }), '.') : null,
          h('section', { class: 'card' },
          h('h2', { text: 'Ordinode Agent' }),
          h('p', { class: 'muted', text: 'No agent is enrolled for this computer. The agent adds app inventory, health, installed updates and end-user notifications.' }),
          h('div', { class: 'actions' }, installBtn, tokenLink),
          d.status !== 'enrolled' ? h('p', { class: 'card-note', text: 'MDM installation needs an MDM-enrolled computer; otherwise install it manually with a bound token.' }) : null), slot]; });
      });
    }
  });

  // ---------------------------------------------------------------------
  // Settings › Agent settings

  function card(id, title, body) { return h('section', { class: 'card', 'aria-labelledby': id }, h('h2', { id: id, text: title }), body); }

  function unavailableNote(e) {
    return O.isUnavailable(e) ? h('p', { class: 'notice', text: 'Not available on this server yet (HTTP 501).' }) : h('p', { class: 'error-box', role: 'alert', text: errMsg(e) });
  }

  function policyCard() {
    var slot = card('pol-h', 'Agent policy', h('p', { class: 'loading', text: 'Loading…' }));
    get('/agent-policy').then(function (p) {
      var inv = h('input', { type: 'number', min: '60', max: '86400', step: '60', value: String(p.inventory_interval_seconds || 900), inputmode: 'numeric' });
      var poll = h('input', { type: 'number', min: '5', max: '300', step: '1', value: String(p.notification_poll_seconds || 15), inputmode: 'numeric' });
      var custom = h('input', { type: 'checkbox', checked: !!p.allow_custom_popups });
      var sys = h('input', { type: 'checkbox', checked: !!p.allow_system_notifications });
      var cmp = select([['', 'Off'], ['cis_lvl1', 'CIS Benchmark Level 1'], ['cis_lvl2', 'CIS Benchmark Level 2'], ['cisv8', 'CIS Controls v8'], ['800-53r5_low', 'NIST 800-53 Low'],
        ['800-53r5_moderate', 'NIST 800-53 Moderate'], ['800-53r5_high', 'NIST 800-53 High'], ['800-171', 'NIST 800-171'], ['cmmc_lvl1', 'CMMC Level 1'], ['cmmc_lvl2', 'CMMC Level 2'], ['disa_stig', 'DISA STIG']],
        p.compliance_baseline || '', { 'aria-label': 'Mac compliance checks' });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var save = actionButton('Save policy', 'btn-primary', function () {
        errEl.textContent = '';
        var b = { inventory_interval_seconds: parseInt(inv.value, 10), notification_poll_seconds: parseInt(poll.value, 10), allow_custom_popups: custom.checked, allow_system_notifications: sys.checked, compliance_baseline: cmp.value };
        if (!(b.inventory_interval_seconds >= 60 && b.inventory_interval_seconds <= 86400)) { errEl.textContent = 'Inventory interval: 60 to 86,400 seconds.'; return null; }
        if (!(b.notification_poll_seconds >= 5 && b.notification_poll_seconds <= 300)) { errEl.textContent = 'Notification poll: 5 to 300 seconds.'; return null; }
        return api('PUT', '/agent-policy', b).then(function (np) { toast('Agent policy saved (version ' + ((np && np.version) || '?') + ')'); }, function (e) { errEl.textContent = errMsg(e); });
      });
      replaceBody(slot, [
        h('div', { class: 'form-row' }, field('Inventory interval (seconds)', inv, 'How often agents upload inventory (default 900)'), field('Notification poll (seconds)', poll, 'How often agents check for popups (default 15)')),
        h('div', { class: 'actions' }, h('label', { class: 'check' }, custom, 'Allow custom popups'), h('label', { class: 'check' }, sys, 'Allow system notifications')),
        h('div', { class: 'form-row' }, field('Mac compliance checks', cmp, 'Mac agents run this baseline’s read-only check once a day; results appear on the Compliance page')),
        h('p', { class: 'card-note', text: 'Policy version ' + (p.version || '—') + '. Agents pick up changes at their next heartbeat.' }),
        errEl, h('div', { class: 'form-actions' }, save)]);
    }, function (e) { replaceBody(slot, unavailableNote(e)); });
    return slot;
  }

  function replaceBody(section, kids) {
    while (section.children.length > 1) section.removeChild(section.lastChild);
    O.add(section, kids);
    O.applyRole(section);
  }

  var APPEARANCE_FIELDS = [
    ['app_name', 'App name', 'text'], ['organization', 'Organization', 'text'], ['accent_color', 'Accent colour', 'color'], ['symbol', 'Symbol (SF Symbol name)', 'text'],
    ['primary_label', 'Primary button', 'text'], ['secondary_label', 'Secondary button', 'text'], ['sound', 'Sound', 'text'],
    ['support_email', 'Support email', 'email'], ['support_phone', 'Support phone', 'tel'], ['help_url', 'Help link', 'url']
  ];

  function appearanceCard() {
    var slot = card('app-h', 'Notification appearance', h('p', { class: 'loading', text: 'Loading…' }));
    get('/notification-settings').then(function (s) {
      var inputs = {};
      APPEARANCE_FIELDS.forEach(function (f) { inputs[f[0]] = h('input', { type: f[2], maxlength: '200', value: s[f[0]] == null ? '' : String(s[f[0]]) }); });
      var pres = select([['custom', 'Custom popup'], ['system', 'System notification']], s.presentation || 'custom');
      var pos = select([['center', 'Center'], ['top_right', 'Top right'], ['top_left', 'Top left'], ['bottom_right', 'Bottom right'], ['bottom_left', 'Bottom left']], s.position || 'center');
      var width = h('input', { type: 'number', min: '420', max: '720', step: '10', value: String(s.popup_width || 540) });
      var maxDef = h('input', { type: 'number', min: '0', max: '10', step: '1', value: String(s.max_deferrals == null ? 3 : s.max_deferrals) });
      var showClose = h('input', { type: 'checkbox', checked: !!s.show_close });
      var reqReason = h('input', { type: 'checkbox', checked: !!s.require_deferral_reason });
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var save = actionButton('Save appearance', 'btn-primary', function () {
        errEl.textContent = '';
        var b = { presentation: pres.value, position: pos.value, popup_width: parseInt(width.value, 10), max_deferrals: parseInt(maxDef.value, 10), show_close: showClose.checked, require_deferral_reason: reqReason.checked };
        APPEARANCE_FIELDS.forEach(function (f) { b[f[0]] = inputs[f[0]].value.trim(); });
        if (b.accent_color && !/^#[0-9A-Fa-f]{6}$/.test(b.accent_color)) { errEl.textContent = 'Accent colour must be #RRGGBB.'; return null; }
        return api('PUT', '/notification-settings', b).then(function () { toast('Appearance saved'); }, function (e) { errEl.textContent = errMsg(e); });
      });
      var rows = [];
      for (var i = 0; i < APPEARANCE_FIELDS.length; i += 3) {
        rows.push(h('div', { class: 'form-row' }, APPEARANCE_FIELDS.slice(i, i + 3).map(function (f) { return field(f[1], inputs[f[0]]); })));
      }
      replaceBody(slot, [
        h('p', { class: 'card-note', text: 'How the agent shows end-user notifications (white-label). Users’ choices are recorded only: notifications are a simulation.' }),
        h('div', { class: 'form-row' }, field('Presentation', pres), field('Position', pos), field('Popup width (px)', width), field('Maximum deferrals', maxDef))].concat(rows, [
        h('div', { class: 'actions' }, h('label', { class: 'check' }, showClose, 'Show a close button'), h('label', { class: 'check' }, reqReason, 'Require a reason to defer')),
        errEl, h('div', { class: 'form-actions' }, save)]));
    }, function (e) { replaceBody(slot, unavailableNote(e)); });
    return slot;
  }

  function packageFields(pkg, platform) {
    pkg = pkg || {};
    var f = {
      version: h('input', { type: 'text', maxlength: '40', value: pkg.version || '' }),
      url: h('input', { type: 'url', maxlength: '500', value: pkg.url || '', placeholder: 'https://…' }),
      sha256: h('input', { type: 'text', class: 'mono', maxlength: '64', spellcheck: 'false', value: pkg.sha256 || '' }),
      size: h('input', { type: 'number', min: '0', value: pkg.size_bytes ? String(pkg.size_bytes) : '' })
    };
    if (platform === 'macos') {
      f.bundle = h('input', { type: 'text', class: 'mono', value: pkg.bundle_identifier || '', placeholder: 'com.ordinode.agent' });
      f.team = h('input', { type: 'text', class: 'mono', maxlength: '10', value: pkg.team_id || '' });
    } else {
      f.product = h('input', { type: 'text', class: 'mono', value: pkg.product_code || '', placeholder: '{00000000-0000-0000-0000-000000000000}' });
      f.publisher = h('input', { type: 'text', value: pkg.publisher || '' });
    }
    f.el = h('fieldset', { class: 'items' }, h('legend', { class: 'section-title', text: platformLabel(platform) + (platform === 'macos' ? ' (signed .pkg)' : ' (signed MSI)') }),
      h('div', { class: 'form-row' }, field('Version', f.version), field('Download URL (https)', f.url)),
      h('div', { class: 'form-row' }, field('SHA-256', f.sha256), field('Size (bytes)', f.size)),
      platform === 'macos' ? h('div', { class: 'form-row' }, field('Bundle identifier', f.bundle), field('Developer ID Team ID', f.team))
        : h('div', { class: 'form-row' }, field('MSI ProductCode', f.product), field('Publisher', f.publisher)));
    f.collect = function () {
      if (!f.url.value.trim()) return undefined;
      var out = { platform: platform, version: f.version.value.trim(), url: f.url.value.trim(), sha256: f.sha256.value.trim().toLowerCase(), size_bytes: parseInt(f.size.value, 10) || 0 };
      if (!/^https:\/\//i.test(out.url)) throw new Error(platformLabel(platform) + ': the URL must be https.');
      if (!/^[0-9a-f]{64}$/.test(out.sha256)) throw new Error(platformLabel(platform) + ': SHA-256 must be 64 hex characters.');
      if (platform === 'macos') { out.bundle_identifier = f.bundle.value.trim(); out.team_id = f.team.value.trim(); } else { out.product_code = f.product.value.trim(); out.publisher = f.publisher.value.trim(); }
      return out;
    };
    return f;
  }

  function deploymentCard() {
    var slot = card('dep-h', 'MDM agent deployment', h('p', { class: 'loading', text: 'Loading…' }));
    get('/agent-deployment').then(function (s) {
      var auto = h('input', { type: 'checkbox', checked: !!s.auto_install });
      var mac = packageFields(s.macos, 'macos');
      var win = packageFields(s.windows, 'windows');
      var errEl = h('p', { class: 'form-error', role: 'alert' });
      var save = actionButton('Save deployment', 'btn-primary', function () {
        errEl.textContent = '';
        var b;
        try { b = { auto_install: auto.checked, macos: mac.collect(), windows: win.collect() }; } catch (e) { errEl.textContent = e.message; return null; }
        return api('PUT', '/agent-deployment', b).then(function () { toast('Deployment settings saved'); }, function (e) { errEl.textContent = errMsg(e); });
      });
      replaceBody(slot, [
        h('p', { class: 'card-note', text: 'MDM can push the agent with a single-use token bound to the computer. Packages must be signed (Developer ID .pkg, Authenticode MSI) and served over https.' }),
        h('label', { class: 'check' }, auto, 'Install automatically when a computer finishes MDM enrollment'),
        mac.el, win.el, errEl, h('div', { class: 'form-actions' }, save)]);
    }, function (e) { replaceBody(slot, unavailableNote(e)); });
    return slot;
  }

  // Kept unlock codes: forgotten remote locks (docs/remote-lock-windows.md) keep their unlock code
  // for a computer that may come back still locked; this lists them, also for deleted computers.
  // Admins only (the server answers 403 to everyone else; the card then says so). Showing or
  // deleting a code is audited and needs a reason for the delete.
  function keptCodesCard() {
    var slot = card('kept-h', 'Kept unlock codes (remote lock)', h('p', { class: 'loading', text: 'Loading…' }));
    function load() {
      get('/agents/kept-unlock-codes').then(function (r) {
        var list = items(r);
        var codeSlot = h('div', { 'aria-live': 'polite' });
        var rows = list.map(function (k) {
          var label = k.device_deleted ? 'Deleted computer ' + O.short(k.device_id) : (k.device_name || k.device_id);
          var show = actionButton('Show code', 'btn-link', function () {
            return api('POST', '/devices/' + enc(k.device_id) + '/remote-lock/unlock-code', {}).then(function (c) { O.showUnlockCode(codeSlot, c); });
          }, { 'aria-label': 'Show the kept unlock code of ' + label });
          var del = actionButton('Delete', 'btn-link', function () {
            var reason = window.prompt('Delete the kept unlock code of ' + label + '? If that computer comes back still locked, only its local Administrator account can unlock it. Reason (audit log):');
            if (!reason || !reason.trim()) return null;
            return api('POST', '/devices/' + enc(k.device_id) + '/remote-lock/delete-kept-code', { reason: reason.trim() }).then(function () { toast('Kept code deleted'); load(); });
          }, { 'aria-label': 'Delete the kept unlock code of ' + label });
          return h('tr', null,
            h('td', null, k.device_deleted ? h('span', { text: label }) : h('a', { href: '#/devices/' + enc(k.device_id), text: label })),
            h('td', null, timeEl(k.forgotten_at, false)), h('td', null, timeEl(k.kept_until, false)),
            h('td', { class: 'right' }, show, ' ', del));
        });
        replaceBody(slot, [
          h('p', { class: 'card-note', text: 'A forgotten remote lock keeps its unlock code in case the computer comes back still locked (it never unlocks itself). Showing a code is recorded in the audit log.' }),
          table('tbl-min-560', 'Kept unlock codes', ['Computer', 'Forgotten', 'Kept until', srOnly('Actions')], rows, 'No kept unlock codes.'),
          codeSlot]);
      }, function (e) {
        if (e && e.status === 403) { replaceBody(slot, h('p', { class: 'muted', text: 'Only admins can see kept unlock codes.' })); return; }
        replaceBody(slot, unavailableNote(e));
      });
    }
    load();
    return slot;
  }

  function viewAgentSettings(ctx) {
    ctx.mount(crumbs([['Settings'], ['Agent settings']]),
      pageHead('Agent settings', 'How the Ordinode Agent behaves, looks and is deployed', [h('a', { class: 'btn', href: '#/agents' }, 'Agents')]),
      policyCard(), appearanceCard(), deploymentCard(), keptCodesCard());
    return null;
  }

  O.route(/^\/agents$/, viewAgents, 'agents', 'Agents');
  O.route(/^\/settings\/agent$/, viewAgentSettings, 'agent-settings', 'Agent settings');
})();
