// Ordinode console — Ordinode Setup (zero-touch deployment), data model.
//
// window.OrdinodeSetupModel (frozen): the one place that knows the shape of
// a Setup workflow in the console: step types and their badges, condition
// chips, lane editing (add, move, duplicate, remove), estimates, the dry
// run timeline, the Checks list (with the secret detector) and the PUT
// body. No DOM here: setup.js draws the pages and calls these. Tested under
// node by web/setupmodel_test.go.
//
// PREVIEW: the workflow format is a stand-in (internal/setup is a
// temporary Go stub). Atlas designs the real format and API; when it
// lands, change this module first.
//
// Shape (JSON, as GET/PUT /setup/workflows/{id}):
//   {id, name, status: draft|pilot|live, version, new_enrollment_only,
//    scope: [Condition],               // shared: department, model, group
//    macos?: Plan, windows?: Plan,     // one plan per platform
//    created_at, updated_at, updated_by, published_at, sample}
//   Plan = {scope: [Condition] (os_min, chip), essentials: [Step], background: [Step]}
//   Step = {id, type, label, detail, source: {kind, ref, name}, est_min,
//           retries?, timeout_min?, show_user, on_failure, conditions, params}
//   Condition = {field: department|model|chip|os_min|group, op: is|is_not|at_least, value}
(function () {
  'use strict';

  var PLATFORMS = [['macos', 'Mac'], ['windows', 'Windows']];
  var LANES = [['essentials', 'Essentials'], ['background', 'Background']];

  // Step types, in the order of the step library. tag/tone: the coloured
  // badge (the tag is always shown as text, never colour alone).
  var TYPES = [
    { type: 'app', tag: 'APP', tone: 'app', label: 'Install app', hint: { macos: 'From a Jamf policy or profile', windows: 'From an Intune Win32 app' }, est: 2, kinds: { macos: ['jamf_policy', 'profile'], windows: ['intune_app', 'profile'] } },
    { type: 'package', tag: 'PKG', tone: 'pkg', label: 'Package', hint: 'Signed, pinned to a developer', est: 2, kinds: { macos: ['package'], windows: ['package'] } },
    { type: 'script', tag: 'SCR', tone: 'scr', label: 'Script', hint: 'Signed, from your library', est: 1, kinds: { macos: ['script'], windows: ['script'] } },
    { type: 'wait', tag: 'WAIT', tone: 'wait', label: 'Wait for', hint: 'App, file or profile', est: 1 },
    { type: 'os_update', tag: 'OS', tone: 'os', label: { macos: 'Update macOS (PUSH)', windows: 'Update Windows (PushWin)' }, short: { macos: 'Update macOS', windows: 'Update Windows' }, hint: { macos: 'PUSH · minimum version', windows: 'PushWin · minimum version' }, est: 6 },
    { type: 'security_check', tag: 'SEC', tone: 'sec', label: 'Security check (Ordinode)', short: 'Security check', hint: 'Ordinode scan', est: 1 },
    { type: 'condition', tag: 'IF', tone: 'if', label: 'Condition', hint: 'Department, model, chip', est: 0 },
    { type: 'restart', tag: 'RST', tone: 'rst', label: 'Restart', hint: 'Only at the end', est: 2 }
  ];
  var BY_TYPE = {};
  TYPES.forEach(function (t) { BY_TYPE[t.type] = t; });

  var SOURCE_KINDS = { jamf_policy: 'Jamf policy', intune_app: 'Intune Win32 app', package: 'Package', script: 'Script', profile: 'Configuration profile', ordinode: 'Ordinode', builtin: 'Built in' };

  function pick(v, platform) { return v && typeof v === 'object' ? v[platform] || v.macos : v; }
  function typeInfo(type) { return BY_TYPE[type] || { type: type, tag: '?', tone: 'rst', label: type, hint: '', est: 1 }; }
  function typeLabel(type, platform) { return pick(typeInfo(type).label, platform || 'macos'); }
  function typeHint(type, platform) { return pick(typeInfo(type).hint, platform || 'macos'); }
  // shortLabel: the step library's name of a type.
  function shortLabel(type, platform) { var t = typeInfo(type); return pick(t.short || t.label, platform || 'macos'); }
  function sourceKinds(type, platform) { var k = typeInfo(type).kinds; return k ? k[platform] || [] : []; }
  // badge: the tag and tone of a step card. Install-app steps that apply a
  // configuration profile show CFG (the mockup's SEC/NET cards).
  function badge(step) {
    var t = typeInfo(step && step.type);
    if (step && step.type === 'app' && step.source && step.source.kind === 'profile') return { tag: 'CFG', tone: 'cfg' };
    return { tag: t.tag, tone: t.tone };
  }

  // Conditions: chips built from dropdowns, never typed as a query.
  var DEPARTMENTS = ['Marketing', 'Sales', 'Engineering', 'Finance', 'People', 'Support', 'Design', 'Legal'];
  var MODELS = { macos: ['MacBook Air', 'MacBook Pro', 'iMac', 'Mac mini', 'Mac Studio'], windows: ['Lenovo ThinkPad T14', 'Dell Latitude 7450', 'HP EliteBook 840', 'Microsoft Surface Laptop 7'] };
  var OS_MIN = { macos: ['14.0', '15.0', '26.0', '26.1', '26.2'], windows: ['Windows 11 23H2', 'Windows 11 24H2', 'Windows 11 25H2'] };
  var CHIPS = [['apple_silicon', 'Apple silicon'], ['intel', 'Intel']];
  var FIELDS = [
    { field: 'department', label: 'Department', ops: ['is', 'is_not'], shared: true },
    { field: 'model', label: 'Model', ops: ['is', 'is_not'], shared: true },
    { field: 'group', label: 'Group', ops: ['is', 'is_not'], shared: true },
    { field: 'chip', label: 'Chip', ops: ['is'], platform: 'macos' },
    { field: 'os_min', label: 'OS', ops: ['at_least'] }
  ];
  var OPS = { is: 'is', is_not: 'is not', at_least: '≥' };

  // fields: the condition fields offered where. where: "shared" (the
  // workflow scope), "plan" (a platform's scope) or "step".
  function fields(platform, where) {
    return FIELDS.filter(function (f) {
      if (f.platform && f.platform !== platform) return false;
      if (where === 'shared') return !!f.shared;
      if (where === 'plan') return !f.shared;
      return true;
    });
  }
  function fieldInfo(field) { for (var i = 0; i < FIELDS.length; i++) if (FIELDS[i].field === field) return FIELDS[i]; return null; }
  // values: [value, label] choices of a field. groups: computer group names.
  function values(field, platform, groups) {
    var l = function (a) { return a.map(function (x) { return [x, x]; }); };
    switch (field) {
      case 'department': return l(DEPARTMENTS);
      case 'model': return platform ? l(MODELS[platform] || []) : l(MODELS.macos.concat(MODELS.windows));
      case 'group': return l(groups && groups.length ? groups : ['Front desk', 'New hires', 'Pilot testers', 'Executives']);
      case 'chip': return CHIPS.slice();
      case 'os_min': return l(OS_MIN[platform] || OS_MIN.macos);
    }
    return [];
  }
  function valueLabel(field, v) {
    if (field === 'chip') { for (var i = 0; i < CHIPS.length; i++) if (CHIPS[i][0] === v) return CHIPS[i][1]; }
    return v;
  }
  function conditionText(c, platform) {
    if (!c) return '';
    if (c.field === 'os_min') return (platform === 'windows' || /^Windows/.test(c.value) ? '' : 'macOS ') + c.value + ' or later';
    var f = fieldInfo(c.field);
    return (f ? f.label : c.field) + ' ' + (OPS[c.op] || c.op) + ' ' + valueLabel(c.field, c.value);
  }

  // ---- editing (in place on plain objects) ----

  var seq = 0;
  function newId() {
    seq += 1;
    return 's_' + Date.now().toString(36) + seq.toString(36) + Math.floor(Math.random() * 1296).toString(36);
  }
  function emptyPlan() { return { scope: [], essentials: [], background: [] }; }
  function plan(wf, platform) { return wf && wf[platform] ? wf[platform] : null; }
  function lane(wf, platform, laneName) { var p = plan(wf, platform); return p ? p[laneName] : null; }
  function allSteps(p) { return p ? (p.essentials || []).concat(p.background || []) : []; }

  // newStep: a step of type for platform, optionally from a library source.
  function newStep(type, platform, src) {
    var t = typeInfo(type);
    var s = { id: newId(), type: type, label: typeLabel(type, platform), detail: '', source: { kind: '', ref: '' }, est_min: t.est, show_user: type !== 'condition', on_failure: '', conditions: [] };
    if (type === 'os_update') { s.source = { kind: 'builtin', ref: platform === 'windows' ? 'pushwin' : 'push' }; s.params = { min_version: platform === 'windows' ? '26H2' : '26.2' }; s.detail = 'Minimum ' + s.params.min_version; }
    if (type === 'security_check') { s.source = { kind: 'ordinode', ref: 'scan' }; s.detail = 'Vulnerability scan after setup'; }
    if (type === 'restart') { s.source = { kind: 'builtin', ref: 'restart' }; s.detail = 'Once, at the end'; }
    if (type === 'wait') { s.source = { kind: 'builtin', ref: 'wait' }; s.params = { what: 'app', target: '' }; s.label = 'Wait for an app'; }
    if (type === 'condition') { s.source = { kind: 'builtin', ref: 'condition' }; s.label = 'Only when…'; s.detail = 'The steps below run only when this matches'; }
    if (src) setSource(s, src);
    return s;
  }
  // setSource points a step at a library source and fills its label,
  // detail and estimate from it.
  function setSource(step, src) {
    var old = step.source && step.source.name;
    step.source = { kind: src.kind, ref: src.ref, name: src.name };
    if (!step.label || step.label === old || step.label === typeLabel(step.type, src.platform || 'macos') || step.label === typeLabel(step.type, 'windows')) step.label = src.name;
    step.detail = (SOURCE_KINDS[src.kind] || src.kind) + ': ' + src.ref;
    if (src.est_min) step.est_min = src.est_min;
    return step;
  }
  function find(wf, platform, id) {
    var p = plan(wf, platform);
    if (!p) return null;
    for (var l = 0; l < LANES.length; l++) {
      var list = p[LANES[l][0]] || [];
      for (var i = 0; i < list.length; i++) if (list[i].id === id) return { lane: LANES[l][0], index: i, step: list[i], list: list };
    }
    return null;
  }
  function insert(wf, platform, laneName, index, step) {
    var list = lane(wf, platform, laneName);
    if (!list) return null;
    if (index == null || index < 0 || index > list.length) index = list.length;
    list.splice(index, 0, step);
    return { lane: laneName, index: index };
  }
  // moveTo moves step id to laneName at index (index counted in the list
  // without the step). Returns the new position.
  function moveTo(wf, platform, id, laneName, index) {
    var at = find(wf, platform, id);
    if (!at) return null;
    at.list.splice(at.index, 1);
    return insert(wf, platform, laneName, index, at.step);
  }
  // move: one place up (-1) or down (+1); past the end of Essentials it
  // goes to the top of Background and back.
  function move(wf, platform, id, delta) {
    var at = find(wf, platform, id);
    if (!at) return null;
    var p = plan(wf, platform);
    var to = at.index + delta;
    if (to < 0) {
      if (at.lane === 'background') return moveTo(wf, platform, id, 'essentials', p.essentials.length);
      return { lane: at.lane, index: at.index };
    }
    if (to >= at.list.length) {
      if (at.lane === 'essentials') return moveTo(wf, platform, id, 'background', 0);
      return { lane: at.lane, index: at.index };
    }
    return moveTo(wf, platform, id, at.lane, to);
  }
  function remove(wf, platform, id) {
    var at = find(wf, platform, id);
    if (!at) return null;
    at.list.splice(at.index, 1);
    return at.step;
  }
  function duplicate(wf, platform, id) {
    var at = find(wf, platform, id);
    if (!at) return null;
    var copy = JSON.parse(JSON.stringify(at.step));
    copy.id = newId();
    copy.label = at.step.label + ' (copy)';
    at.list.splice(at.index + 1, 0, copy);
    return copy;
  }
  function movedText(step, pos, wf, platform) {
    var n = (lane(wf, platform, pos.lane) || []).length;
    return 'Moved ' + step.label + ' to ' + (pos.lane === 'essentials' ? 'Essentials' : 'Background') + ', position ' + (pos.index + 1) + ' of ' + n;
  }

  // ---- estimates and the dry run ----

  function minutes(steps) { return (steps || []).reduce(function (a, s) { return a + (Number(s.est_min) || 0); }, 0); }
  function fmtMin(m) {
    m = Math.round(m);
    if (m < 60) return m + ' min';
    return Math.floor(m / 60) + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '');
  }
  function retriesOf(step, settings) { return step.retries != null ? step.retries : (settings && settings.default_retries != null ? settings.default_retries : 3); }
  function timeoutOf(step, settings) { return step.timeout_min != null ? step.timeout_min : (settings && settings.default_timeout_min) || 15; }

  // dryRun: when each step would start and end on a new device, Essentials
  // first (the user waits), then Background. worst: every step uses its
  // full timeout on every try.
  function dryRun(wf, platform, settings) {
    var p = plan(wf, platform) || emptyPlan();
    var rows = [], t = 0, worst = 0, worstEss = 0;
    LANES.forEach(function (l) {
      (p[l[0]] || []).forEach(function (s, i) {
        var est = Number(s.est_min) || 0;
        var b = badge(s);
        rows.push({ id: s.id, lane: l[0], n: i + 1, label: s.label, tag: b.tag, tone: b.tone, start: t, est: est, end: t + est,
          timeout: timeoutOf(s, settings), retries: retriesOf(s, settings), show_user: !!s.show_user,
          conditional: (s.conditions || []).length > 0, conditions: (s.conditions || []).map(function (c) { return conditionText(c, platform); }) });
        t += est;
        var w = s.type === 'condition' || s.type === 'restart' ? est : timeoutOf(s, settings) * (1 + retriesOf(s, settings));
        worst += w;
        if (l[0] === 'essentials') worstEss += w;
      });
    });
    var ess = minutes(p.essentials), bg = minutes(p.background);
    return { rows: rows, essentials: ess, background: bg, total: ess + bg, worst: worst, worst_essentials: worstEss, steps: rows.length };
  }

  // ---- checks ----

  // Secret detector. Same patterns as internal/setup/checks.go (LooksSecret);
  // web/setupmodel_test.go runs both on the same vectors. The name test is
  // the connectors' secret attribute detector (connectors.SecretAttributeName).
  var SECRET_NAME = /passw|passcode|secret|token|key|laps|recovery|pin(\b|_)/i;
  var ASSIGN = /([A-Za-z][A-Za-z0-9_.-]{1,40})\s*[:=]\s*("[^"]{4,}"|'[^']{4,}'|[^\s"',;]{4,})/g;
  var FLAG = /(?:^|\s)--?(?:password|passwd|pwd|secret|token|api-?key|client-?secret)(?:\s+|[=:])(\S{4,})/i;
  var TOKENS = [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, /\bAKIA[0-9A-Z]{16}\b/, /\bgh[pousr]_[A-Za-z0-9]{30,}\b/, /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./, /\bbearer\s+[A-Za-z0-9._~+/=-]{20,}/i, /[?&]sig=[A-Za-z0-9%+/=]{20,}/i, /:\/\/[^/\s:@]+:[^/\s@]{3,}@/];
  var BLOB = /[A-Za-z0-9+/_-]{32,}/g;
  function looksSecret(s) {
    s = s == null ? '' : String(s);
    if (!s) return '';
    for (var i = 0; i < TOKENS.length; i++) if (TOKENS[i].test(s)) return 'a key or token';
    if (FLAG.test(s)) return 'a password option';
    var m;
    ASSIGN.lastIndex = 0;
    while ((m = ASSIGN.exec(s))) { if (SECRET_NAME.test(m[1])) return 'a value for ' + m[1]; }
    var blobs = s.match(BLOB) || [];
    for (var j = 0; j < blobs.length; j++) {
      if (/[0-9]/.test(blobs[j]) && /[A-Za-z]/.test(blobs[j]) && blobs[j].indexOf('--') < 0) return 'a long key-like value';
    }
    return '';
  }

  function needsSource(type) { return type === 'app' || type === 'package' || type === 'script'; }
  function timeoutMatters(type) { return type === 'app' || type === 'package' || type === 'script' || type === 'wait'; }

  // checks: the Checks list, like internal/setup Check (same codes and
  // levels; "error" blocks publishing). sources: GET /setup/sources items.
  function checks(wf, sources, settings) {
    var out = [];
    var add = function (level, code, platform, stepId, text) { out.push({ level: level, code: code, platform: platform || '', step_id: stepId || '', text: text }); };
    var secrets = false;
    var secretIn = function (platform, stepId, what, v) {
      var why = looksSecret(v);
      if (why) { secrets = true; add('error', 'secret', platform, stepId, what + ' looks like it contains ' + why + '. Remove it: secrets never go in a workflow.'); }
    };
    secretIn('', '', 'The workflow name', wf.name);
    (wf.scope || []).forEach(function (c) { secretIn('', '', 'A scope condition', c.value); });
    var missing = 0, unsigned = 0, noTimeout = 0;
    var timeoutDefault = (settings && settings.default_timeout_min) || 15;
    PLATFORMS.forEach(function (pp) {
      var p = wf[pp[0]];
      if (!p) return;
      var lib = {};
      (sources || []).forEach(function (s) { if (!s.platform || s.platform === pp[0]) lib[s.kind + ':' + s.ref] = s; });
      var steps = allSteps(p), nEss = (p.essentials || []).length;
      steps.forEach(function (st, i) {
        var label = '“' + st.label + '”';
        secretIn(pp[0], st.id, 'Step ' + label, [st.label, st.detail || '', (st.source && st.source.ref) || ''].join('\n'));
        Object.keys(st.params || {}).forEach(function (k) { secretIn(pp[0], st.id, 'Step ' + label + ' (' + k + ')', k + '=' + st.params[k]); });
        (st.conditions || []).forEach(function (c) { secretIn(pp[0], st.id, 'A condition of ' + label, c.value); });
        if (needsSource(st.type)) {
          var ref = st.source && st.source.ref;
          var src = lib[(st.source && st.source.kind) + ':' + ref];
          if (!ref) { missing++; add('error', 'source_missing', pp[0], st.id, label + ' has no source. Pick one in the inspector.'); }
          else if (!src) { missing++; add('error', 'source_unknown', pp[0], st.id, label + ' uses ' + ref + ', which no longer exists.'); }
          else if ((st.type === 'package' || st.type === 'script' || src.kind === 'package' || src.kind === 'script') && !src.signed) { unsigned++; add('error', 'unsigned', pp[0], st.id, label + ' is not signed by a trusted developer.'); }
        }
        if (st.timeout_min == null && timeoutMatters(st.type)) { noTimeout++; add('warn', 'no_timeout', pp[0], st.id, label + ' has no timeout set (default ' + timeoutDefault + ' min).'); }
        if (st.type === 'restart' && i !== nEss - 1 && i !== steps.length - 1) add('warn', 'restart_early', pp[0], st.id, label + ' is not the last step of its lane: the steps after it wait for the restart.');
        if (st.type === 'condition' && !(st.conditions || []).length) add('warn', 'condition_empty', pp[0], st.id, label + ' has no conditions: it always runs.');
      });
      if (!nEss) add('warn', 'no_essentials', pp[0], '', 'The ' + pp[1] + ' Essentials lane is empty: the user starts working right away.');
    });
    if (!missing) add('ok', 'sources', '', '', 'Every step has a source that exists');
    if (!secrets) add('ok', 'secrets', '', '', 'No passwords or secrets in this workflow');
    if (!unsigned) add('ok', 'signed', '', '', 'Packages and scripts signed by a trusted developer');
    if (!noTimeout) add('ok', 'timeouts', '', '', 'Every step has a timeout');
    return out;
  }
  function blocking(list) { return (list || []).filter(function (f) { return f.level === 'error'; }); }

  // ---- API bodies ----

  var WF_KEYS = ['id', 'name', 'scope', 'new_enrollment_only', 'status', 'version', 'macos', 'windows', 'created_at', 'updated_at', 'updated_by', 'published_at', 'sample'];
  var STEP_KEYS = ['id', 'type', 'label', 'detail', 'source', 'est_min', 'retries', 'timeout_min', 'show_user', 'on_failure', 'conditions', 'params'];
  function pickKeys(o, keys) { var r = {}; keys.forEach(function (k) { if (o[k] !== undefined && o[k] !== null) r[k] = o[k]; }); return r; }
  function cond(c) { return { field: c.field, op: c.op, value: c.value }; }
  // toBody: the PUT/POST body of a workflow (GET adds "checks", which the
  // server refuses on PUT; it decodes strictly).
  function toBody(wf) {
    var b = pickKeys(wf, WF_KEYS);
    b.scope = (wf.scope || []).map(cond);
    PLATFORMS.forEach(function (pp) {
      var p = wf[pp[0]];
      if (!p) { delete b[pp[0]]; return; }
      b[pp[0]] = { scope: (p.scope || []).map(cond), essentials: [], background: [] };
      LANES.forEach(function (l) {
        b[pp[0]][l[0]] = (p[l[0]] || []).map(function (s) {
          var o = pickKeys(s, STEP_KEYS);
          o.source = { kind: (s.source && s.source.kind) || '', ref: (s.source && s.source.ref) || '' };
          if (s.source && s.source.name) o.source.name = s.source.name;
          o.conditions = (s.conditions || []).map(cond);
          o.est_min = Number(s.est_min) || 0;
          o.show_user = !!s.show_user;
          return o;
        });
      });
    });
    return b;
  }
  // newWorkflow: the body of "New workflow".
  function newWorkflow(name, platforms) {
    var wf = { name: name, scope: [], new_enrollment_only: true };
    (platforms || ['macos']).forEach(function (p) { wf[p] = emptyPlan(); });
    return wf;
  }

  var STATUS = { draft: ['Draft', 'amber'], pilot: ['Pilot', 'blue'], live: ['Live', 'green'] };
  var DEVICE_STATUS = { running: ['In progress', 'blue'], waiting_user: ['Waiting for user', 'amber'], failed: ['Failed', 'red'], done: ['Done', 'green'] };

  function freeze(o) { return Object.freeze(o); }
  window.OrdinodeSetupModel = freeze({
    PLATFORMS: freeze(PLATFORMS.map(freeze)), LANES: freeze(LANES.map(freeze)), TYPES: freeze(TYPES.map(freeze)), SOURCE_KINDS: freeze(SOURCE_KINDS),
    STATUS: freeze(STATUS), DEVICE_STATUS: freeze(DEVICE_STATUS), OPS: freeze(OPS),
    typeInfo: typeInfo, typeLabel: typeLabel, shortLabel: shortLabel, typeHint: typeHint, sourceKinds: sourceKinds, badge: badge,
    fields: fields, fieldInfo: fieldInfo, values: values, valueLabel: valueLabel, conditionText: conditionText,
    emptyPlan: emptyPlan, plan: plan, lane: lane, allSteps: allSteps, newStep: newStep, setSource: setSource, find: find,
    insert: insert, moveTo: moveTo, move: move, remove: remove, duplicate: duplicate, movedText: movedText,
    minutes: minutes, fmtMin: fmtMin, retriesOf: retriesOf, timeoutOf: timeoutOf, dryRun: dryRun,
    looksSecret: looksSecret, checks: checks, blocking: blocking, toBody: toBody, newWorkflow: newWorkflow
  });
})();
