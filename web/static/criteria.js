// Ordinode Console: the criteria builder (Jamf-style smart group criteria).
//
// People never type a query. They pick rows of [Criteria] [Operator]
// [Value]; the builder writes the Ordinode query (the e/ f/ r/ language of
// internal/posture/query) that the server stores and evaluates, and reads a
// saved query back into rows through GET /posture/query/parse (its
// `clauses` tree). A saved query the rows cannot show (hand-written OR
// groups, fields the builder does not offer) is shown read-only, in plain
// words, with "Replace with new criteria".
//
// Rows are joined by one choice, "all" (AND) or "any" (OR), instead of
// Jamf's per-row And/Or with parentheses: the same expressiveness for the
// smart groups people build, and no precedence puzzles ("a or b and c").
//
// Exposed as window.OrdinodeCriteria (window.Ordinode is frozen). Data is
// inserted as text through h(), never as HTML.
(function () {
  'use strict';

  var O = window.Ordinode;
  if (!O) return;
  var h = O.h, clear = O.clear, get = O.get;

  // ---------------------------------------------------------------------
  // Query tree (the JSON form of query.Node) and its text form.

  function F(field, op, v) {
    var n = { type: 'filter', field: field, op: op };
    if (Array.isArray(v)) n.values = v;
    else if (v !== undefined) n.value = String(v);
    return n;
  }
  function R(entity, items, negate) {
    var expr = !items || !items.length ? null : items.length === 1 ? items[0] : { type: 'and', items: items };
    return { type: 'relation', negate: !!negate, clause: { entity: entity, expr: expr } };
  }
  function AND(items) { return { type: 'and', items: items }; }
  function OR(items) { return { type: 'or', items: items }; }

  var UNARY = { exists: true, not_exists: true };
  // quote leaves plain words bare and quotes the rest ("…", '…' or “…”).
  function quote(v) {
    v = String(v);
    if (/^[A-Za-z0-9._@:*+\-]+$/.test(v) && !/^(or|and|not)$/i.test(v) && !/^[efr]\//i.test(v)) return v;
    if (v.indexOf('"') < 0) return '"' + v + '"';
    if (v.indexOf("'") < 0) return "'" + v + "'";
    return '“' + v.replace(/[“”]/g, '') + '”';
  }
  // nodeText writes a node; and/or nodes inside a list are parenthesised so
  // they come back from the parser as one item (one row).
  function nodeText(n, nested) {
    switch (n.type) {
      case 'filter':
        var s = 'f/ ' + n.field + ' ' + n.op;
        if (UNARY[n.op]) return s;
        if (n.values) return s + ' (' + n.values.map(quote).join(', ') + ')';
        return s + ' ' + quote(n.value);
      case 'relation':
        return (n.negate ? 'not ' : '') + 'r/ ( e/ ' + n.clause.entity + (n.clause.expr ? ' ' + nodeText(n.clause.expr, false) : '') + ' )';
      case 'and':
        var a = n.items.map(function (x) { return nodeText(x, true); }).join(' ');
        return nested ? '( ' + a + ' )' : a;
      case 'or':
        return '( ' + n.items.map(function (x) { return nodeText(x, true); }).join(' or ') + ' )';
    }
    return '';
  }

  // ---------------------------------------------------------------------
  // Criteria: plain-words rows mapped onto the query fields.
  //
  // A criterion has ops [{id, label, build(value, value2) -> node}] and a
  // value spec {kind: select|text|app|version|number|days|list|rule|none,
  // options, alias, placeholder}. Reading a saved query unifies its nodes
  // with build(S1, S2) (S1 and S2 capture the values).

  var S1 = '\u0001', S2 = '\u0002';
  var YES_NO = [['true', 'Yes'], ['false', 'No']];
  var PLATFORMS = [['macos', 'macOS'], ['windows', 'Windows']];

  function eqOps(field, which) {
    var all = {
      is: ['is', '=', 'is'], is_not: ['is not', '!=', 'is not'], contains: ['contains', 'contains', 'contains'],
      not_contains: ['does not contain', 'not_contains', 'does not contain'], starts_with: ['starts with', 'starts_with', 'starts with'],
      ends_with: ['ends with', 'ends_with', 'ends with']
    };
    return which.map(function (k) { return { id: k, label: all[k][0], build: function (v) { return F(field, all[k][1], v); } }; });
  }
  function cmpOps(field, which, fmt) {
    var all = { is: ['is', '='], lt: ['is less than', '<'], le: ['is at most', '<='], gt: ['is more than', '>'], ge: ['is at least', '>='] };
    return which.map(function (k) { return { id: k, label: all[k][0], build: function (v) { return F(field, all[k][1], fmt ? fmt(v) : v); } }; });
  }
  function dateCrit(id, label, cat, field, note) {
    return { id: id, label: label, cat: cat, note: note, value: { kind: 'days' }, ops: [
      { id: 'within', label: 'within the last', build: function (v) { return F(field, '<', v + 'd'); } },
      { id: 'over', label: 'more than', suffix: 'days ago', build: function (v) { return F(field, '>', v + 'd'); } }] };
  }
  function yesNoCrit(id, label, cat, field, note) {
    return { id: id, label: label, cat: cat, note: note, value: { kind: 'select', options: YES_NO, alias: { yes: 'true', no: 'false' } },
      ops: [{ id: 'is', label: 'is', build: function (v) { return F(field, '=', v); } }] };
  }
  function countCrit(id, label, cat, field, note) {
    return { id: id, label: label, cat: cat, note: note, value: { kind: 'number', placeholder: '0' }, ops: cmpOps(field, ['gt', 'is', 'lt']).concat([
      { id: 'known', label: 'is known', none: true, build: function () { return F(field, 'exists'); } }]) };
  }
  function appVersionCrit(id, label, nameOp) {
    function b(op) { return function (v, w) { return R('App', [F('Name', nameOp, v), F('Version', op, w)]); }; }
    return { id: id, label: label, cat: 'Applications', value: { kind: 'app' }, value2: { kind: 'version', placeholder: 'Version, e.g. 131.0' }, layout: 'value-op-value2', ops: [
      { id: 'lt', label: 'version is less than', build: b('<') }, { id: 'ge', label: 'version is at least', build: b('>=') },
      { id: 'gt', label: 'version is more than', build: b('>') }, { id: 'is', label: 'version is', build: b('=') }] };
  }
  function listOrNumber(field) {
    function list(v) { return String(v) === S1 ? [S1] : String(v).split(',').map(function (x) { return x.trim(); }).filter(Boolean); }
    return [
      { id: 'in', label: 'is any of', build: function (v) { return F(field, 'in', list(v)); } },
      { id: 'not_in', label: 'is none of', build: function (v) { return F(field, 'not_in', list(v)); } }].concat(cmpOps(field, ['is', 'lt', 'ge']));
  }

  var VULNS = [
    ['any', 'any open vulnerability', []],
    ['critical', 'a critical vulnerability', [F('Severity', '=', 'critical')]],
    ['critical_high', 'a critical or high vulnerability', [F('Severity', 'in', ['critical', 'high'])]],
    ['kev', 'a known exploited vulnerability (CISA KEV)', [F('KEV', '=', 'true')]],
    ['active', 'an actively exploited vulnerability', [F('ExploitStatus', '=', 'Actively used')]],
    ['crowdstrike', 'a vulnerability found by CrowdStrike', [F('Source', '=', 'crowdstrike')]],
    ['ordinode', 'a vulnerability found by Ordinode', [F('Source', '=', 'ordinode')]],
    ['both', 'a vulnerability found by both CrowdStrike and Ordinode', [F('Source', 'contains_all', ['crowdstrike', 'ordinode'])]]
  ];
  function vulnItems(v) { var x = VULNS.filter(function (r) { return r[0] === v; })[0]; return x ? x[2] : []; }

  var CATS = ['Computer', 'Operating system and updates', 'Security', 'Vulnerabilities', 'Applications', 'Check-ins and sources', 'Directory'];
  var CRITERIA = [
    // Computer
    { id: 'name', label: 'Computer name', cat: 'Computer', value: { kind: 'text', placeholder: 'e.g. LT-0' }, ops: eqOps('Hostname', ['is', 'is_not', 'contains', 'not_contains', 'starts_with']) },
    { id: 'serial', label: 'Serial number', cat: 'Computer', value: { kind: 'text', placeholder: 'e.g. C02' }, ops: eqOps('SerialNumber', ['is', 'is_not', 'contains', 'starts_with']) },
    { id: 'user', label: 'User (name or email)', cat: 'Computer', value: { kind: 'text', placeholder: 'e.g. alex' }, ops: [
      { id: 'contains', label: 'contains', build: function (v) { return OR([F('User', 'contains', v), F('Email', 'contains', v)]); } },
      { id: 'is', label: 'is', build: function (v) { return OR([F('User', '=', v), F('Email', '=', v)]); } },
      { id: 'not_contains', label: 'does not contain', build: function (v) { return AND([F('User', 'not_contains', v), F('Email', 'not_contains', v)]); } }] },
    { id: 'email', label: 'Email address', cat: 'Computer', value: { kind: 'text', placeholder: 'e.g. @example.com' }, ops: eqOps('Email', ['is', 'contains', 'ends_with', 'not_contains']) },
    { id: 'model', label: 'Model', cat: 'Computer', value: { kind: 'text', placeholder: 'e.g. MacBook Pro' }, ops: eqOps('Model', ['contains', 'is', 'not_contains']) },
    { id: 'maker', label: 'Manufacturer', cat: 'Computer', value: { kind: 'text', placeholder: 'e.g. Dell' }, ops: eqOps('Manufacturer', ['contains', 'is']) },
    { id: 'arch', label: 'Processor', cat: 'Computer', value: { kind: 'select', options: [['arm64', 'Apple silicon / ARM'], ['x86_64', 'Intel / AMD']] }, ops: eqOps('Architecture', ['is', 'is_not']) },
    // Operating system and updates
    { id: 'platform', label: 'Platform', cat: 'Operating system and updates', value: { kind: 'select', options: PLATFORMS, alias: { mac: 'macos', osx: 'macos', win: 'windows' } }, ops: eqOps('Platform', ['is', 'is_not']) },
    { id: 'osversion', label: 'OS version', cat: 'Operating system and updates', value: { kind: 'version', placeholder: 'e.g. 15.5 or 10.0.26100' }, ops: cmpOps('OSVersion', ['is', 'lt', 'ge', 'gt']) },
    { id: 'osrelease', label: 'OS release', cat: 'Operating system and updates', note: 'Windows 10 or 11; macOS 15, 26…', value: { kind: 'number', placeholder: 'e.g. 11', suggest: ['10', '11', '14', '15', '26'] }, ops: cmpOps('OSRelease', ['is', 'lt', 'ge']) },
    { id: 'osstatus', label: 'OS update status', cat: 'Operating system and updates', value: { kind: 'select', options: [['current', 'Up to date'], ['update_available', 'Update available'], ['older_release', 'Older release'], ['below_minimum', 'Below minimum'], ['unsupported', 'Unsupported'], ['unknown', 'Unknown']] }, ops: eqOps('OSStatus', ['is', 'is_not']) },
    { id: 'macupdate', label: 'macOS update needed', cat: 'Operating system and updates', note: 'Macs: from Apple’s security releases (SOFA); see Vulnerabilities › macOS updates', enumerate: true,
      value: { kind: 'select', options: [['security_update,major_upgrade,unsupported', 'Any update (security, major or new hardware)'], ['security_update', 'Security update (same major)'],
        ['major_upgrade', 'Major upgrade'], ['unsupported', 'Hardware unsupported (replace)'], ['up_to_date', 'None: up to date'], ['unknown', 'Unknown']] }, ops: [
        { id: 'is', label: 'is', build: function (v) { return v.indexOf(',') >= 0 ? F('MacOSUpdate', 'in', v.split(',')) : F('MacOSUpdate', '=', v); } },
        { id: 'is_not', label: 'is not', build: function (v) { return v.indexOf(',') >= 0 ? F('MacOSUpdate', 'not_in', v.split(',')) : F('MacOSUpdate', '!=', v); } }] },
    { id: 'updates', label: 'OS updates waiting to install', cat: 'Operating system and updates', note: 'Reported by the Ordinode Agent', value: { kind: 'number', placeholder: '1' }, ops: [
      { id: 'any', label: 'any', none: true, build: function () { return F('PendingUpdates', '>', '0'); } },
      { id: 'none', label: 'none', none: true, build: function () { return F('PendingUpdates', '=', '0'); } },
      { id: 'gt', label: 'more than', build: function (v) { return F('PendingUpdates', '>', v); } }] },
    { id: 'osbuild', label: 'Windows build', cat: 'Operating system and updates', value: { kind: 'number', placeholder: 'e.g. 26100', suggest: ['26100', '22631', '19045'] }, ops: cmpOps('OSBuild', ['is', 'lt', 'ge']) },
    { id: 'patch', label: 'Windows patch level', cat: 'Operating system and updates', note: 'The number after the build: 7171 in 10.0.26100.7171', value: { kind: 'list', placeholder: 'e.g. 7171 or 7171, 7262' }, ops: listOrNumber('OSRevision') },
    { id: 'intunepatch', label: 'Windows patch level (Intune)', cat: 'Operating system and updates', value: { kind: 'list', placeholder: 'e.g. 7171 or 7171, 7262' }, ops: listOrNumber('IntuneOSRevision') },
    { id: 'missingkb', label: 'Missing Windows update', cat: 'Operating system and updates', value: { kind: 'text', placeholder: 'e.g. KB5070773' }, ops: [
      { id: 'any', label: 'is missing any tracked update', none: true, build: function () { return R('MissingPatch', []); } },
      { id: 'none', label: 'is missing no tracked update', none: true, build: function () { return R('MissingPatch', [], true); } },
      { id: 'kb', label: 'is missing', build: function (v) { return R('MissingPatch', [F('UniquePatchId', '=', v)]); } }] },
    { id: 'kb', label: 'Installed Windows update (KB)', cat: 'Operating system and updates', value: { kind: 'text', placeholder: 'e.g. KB5070773' }, ops: [
      { id: 'yes', label: 'is installed', build: function (v) { return R('SecurityPatch', [F('UniquePatchId', 'contains', v)]); } },
      { id: 'no', label: 'is not installed', build: function (v) { return R('SecurityPatch', [F('UniquePatchId', 'contains', v)], true); } }] },
    dateCrit('rebooted', 'Last restart', 'Operating system and updates', 'LastRebootAt', 'Reported by the Ordinode Agent'),
    // Security
    yesNoCrit('encrypted', 'Disk encrypted', 'Security', 'Encrypted', 'FileVault on Macs, BitLocker on Windows'),
    yesNoCrit('firewall', 'Firewall on', 'Security', 'Firewall'),
    { id: 'rule', label: 'Required software (Device rules)', cat: 'Security', note: 'Security agents and other software from Posture › Device rules', value: { kind: 'rule' }, layout: 'value-op', ops: [
      { id: 'missing', label: 'is missing', build: function (v) { return R('SoftwareRule', [F('Name', '=', v), F('Status', '=', 'missing')]); } },
      { id: 'installed', label: 'is installed', build: function (v) { return R('SoftwareRule', [F('Name', '=', v), F('Status', '=', 'installed')]); } },
      { id: 'not_installed', label: 'is not installed (or no data)', build: function (v) { return R('SoftwareRule', [F('Name', '=', v), F('Status', '=', 'installed')], true); } },
      { id: 'unknown', label: 'has no data', build: function (v) { return R('SoftwareRule', [F('Name', '=', v), F('Status', '=', 'unknown')]); } }] },
    yesNoCrit('csreporting', 'CrowdStrike sensor reporting', 'Security', 'CrowdStrikeReporting', 'Seen by CrowdStrike Falcon in the last 7 days'),
    { id: 'cssensor', label: 'CrowdStrike sensor version', cat: 'Security', value: { kind: 'version', placeholder: 'e.g. 7.20' }, ops: cmpOps('CrowdStrikeSensorVersion', ['lt', 'ge', 'is']) },
    { id: 'risk', label: 'Risk level', cat: 'Security', enumerate: true, value: { kind: 'select', options: [['critical', 'Critical'], ['critical,high', 'Critical or high'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['healthy', 'Healthy']] }, ops: [
      { id: 'is', label: 'is', build: function (v) { return v.indexOf(',') >= 0 ? F('RiskLevel', 'in', v.split(',')) : F('RiskLevel', '=', v); },
        also: [function (v) { return v.indexOf(',') >= 0 ? F('RiskLevel', 'contains_any', v.split(',')) : F('RiskLevel', 'contains', v); }] },
      { id: 'is_not', label: 'is not', build: function (v) { return v.indexOf(',') >= 0 ? F('RiskLevel', 'not_in', v.split(',')) : F('RiskLevel', '!=', v); } }] },
    { id: 'compliance', label: 'Intune compliance', cat: 'Security', value: { kind: 'select', options: [['compliant', 'Compliant'], ['noncompliant', 'Not compliant'], ['ingraceperiod', 'In grace period'], ['unknown', 'Unknown']] }, ops: [
      { id: 'is', label: 'is', build: function (v) { return F('Compliance', '=', v); } },
      { id: 'is_not', label: 'is not', build: function (v) { return F('Compliance', '!=', v); } }] },
    countCrit('failing', 'Compliance rules failing (Mac)', 'Security', 'FailedComplianceRules', 'Reported by the Ordinode Agent'),
    // Vulnerabilities
    { id: 'vuln', label: 'Vulnerabilities', cat: 'Vulnerabilities', enumerate: true, value: { kind: 'select', options: VULNS.map(function (v) { return [v[0], v[1]]; }) }, ops: [
      { id: 'has', label: 'has', build: function (v) { return R('Vulnerability', vulnItems(v)); } },
      { id: 'has_not', label: 'does not have', build: function (v) { return R('Vulnerability', vulnItems(v), true); } }] },
    { id: 'cve', label: 'Vulnerability (CVE)', cat: 'Vulnerabilities', value: { kind: 'text', placeholder: 'e.g. CVE-2025-21298' }, ops: [
      { id: 'has', label: 'has CVE', build: function (v) { return R('Vulnerability', [F('CVE', '=', v)]); } },
      { id: 'contains', label: 'has a CVE containing', build: function (v) { return R('Vulnerability', [F('CVE', 'contains', v)]); } },
      { id: 'has_not', label: 'does not have CVE', build: function (v) { return R('Vulnerability', [F('CVE', '=', v)], true); } }] },
    countCrit('cves', 'Number of open vulnerabilities', 'Vulnerabilities', 'OpenCVEs'),
    countCrit('critical', 'Number of critical vulnerabilities', 'Vulnerabilities', 'CriticalCVEs'),
    countCrit('exploited', 'Number of exploited vulnerabilities', 'Vulnerabilities', 'ExploitedCVEs', 'On the CISA KEV list or actively used'),
    { id: 'maccves', label: 'macOS CVEs closed by update', cat: 'Vulnerabilities', note: 'Macs: OS vulnerabilities the macOS update closes', value: { kind: 'number', placeholder: '10' }, ops: cmpOps('MacOSCVEsClosed', ['ge', 'gt', 'is', 'lt']) },
    { id: 'macexploited', label: 'Exploited macOS CVEs closed by update', cat: 'Vulnerabilities', note: 'On the CISA KEV list or actively exploited per Apple', value: { kind: 'number', placeholder: '0' }, ops: cmpOps('MacOSExploitedClosed', ['gt', 'ge', 'is']) },
    // Applications
    // Application name: "contains" (the default, like Ordinode search's
    // app:) or "is" (exact name); each is read back only into itself.
    { id: 'app', label: 'Application', cat: 'Applications', value: { kind: 'app' }, ops: [
      { id: 'contains', label: 'installed, name contains', build: function (v) { return R('App', [F('Name', 'contains', v)]); } },
      { id: 'installed', label: 'installed, name is', build: function (v) { return R('App', [F('Name', '=', v)]); } },
      { id: 'not_contains', label: 'not installed, name contains', build: function (v) { return R('App', [F('Name', 'contains', v)], true); } },
      { id: 'not_installed', label: 'not installed, name is', build: function (v) { return R('App', [F('Name', '=', v)], true); } }] },
    appVersionCrit('appversionc', 'Application version (name contains)', 'contains'),
    appVersionCrit('appversion', 'Application version (exact name)', '='),
    countCrit('apps', 'Number of installed applications', 'Applications', 'AppCount'),
    // Check-ins and sources
    dateCrit('seen', 'Last check-in', 'Check-ins and sources', 'LastSeenAt', 'From any source'),
    { id: 'source', label: 'Seen by', cat: 'Check-ins and sources', value: { kind: 'select', options: [['Jamf', 'Jamf'], ['Intune', 'Intune'], ['CrowdStrike Falcon', 'CrowdStrike'], ['Ordinode Agent', 'Ordinode Agent'], ['Ordinode MDM', 'Ordinode MDM']],
      alias: { crowdstrike: 'CrowdStrike Falcon', falcon: 'CrowdStrike Falcon', 'ordinode agent': 'Ordinode Agent', agent: 'Ordinode Agent', 'ordinode mdm': 'Ordinode MDM', mdm: 'Ordinode MDM', 'patchops agent': 'Ordinode Agent' } }, ops: [
      { id: 'yes', label: 'includes', build: function (v) { return F('DiscoveredBy', 'contains', v); } },
      { id: 'no', label: 'does not include', build: function (v) { return F('DiscoveredBy', 'not_contains', v); } }] },
    dateCrit('intuneseen', 'Last Intune sync', 'Check-ins and sources', 'IntuneLastSeenAt'),
    dateCrit('jamfseen', 'Last Jamf check-in', 'Check-ins and sources', 'JamfLastSeenAt'),
    dateCrit('csseen', 'Last CrowdStrike report', 'Check-ins and sources', 'CrowdStrikeLastSeenAt'),
    // Directory
    { id: 'group', label: 'User’s Entra ID group', cat: 'Directory', note: 'Needs Intune connected with group read permission', value: { kind: 'text', placeholder: 'e.g. Finance' }, ops: [
      { id: 'is', label: 'is', build: function (v) { return R('User', [R('Group', [F('Name', '=', v)])]); } },
      { id: 'contains', label: 'name contains', build: function (v) { return R('User', [R('Group', [F('Name', 'contains', v)])]); } },
      { id: 'is_not', label: 'is not', build: function (v) { return R('User', [R('Group', [F('Name', '=', v)])], true); } },
      { id: 'not_contains', label: 'name does not contain', build: function (v) { return R('User', [R('Group', [F('Name', 'contains', v)])], true); } }] },
    { id: 'ea', label: 'Jamf extension attribute', cat: 'Directory', value: { kind: 'text', placeholder: 'Attribute name' }, value2: { kind: 'text', placeholder: 'Value' }, layout: 'value-op-value2', ops: [
      { id: 'is', label: 'is', build: function (v, w) { return R('ExtensionAttribute', [F('Name', '=', v), F('Value', '=', w)]); } },
      { id: 'contains', label: 'contains', build: function (v, w) { return R('ExtensionAttribute', [F('Name', '=', v), F('Value', 'contains', w)]); } }] }
  ];
  var BY_ID = {};
  CRITERIA.forEach(function (c) { BY_ID[c.id] = c; });

  function opOf(c, id) { return c.ops.filter(function (o) { return o.id === id; })[0] || c.ops[0]; }
  function needsValue(c, op) { return !op.none && c.value.kind !== 'none'; }

  // rowNode builds a row's node, or null while the row is incomplete.
  function rowNode(row) {
    var c = BY_ID[row.crit];
    if (!c) return null;
    var op = opOf(c, row.op);
    var v = String(row.value == null ? '' : row.value).trim(), w = String(row.value2 == null ? '' : row.value2).trim();
    if (needsValue(c, op)) {
      if (!v) return null;
      if ((c.value.kind === 'days' || c.value.kind === 'number') && !/^\d+$/.test(v)) return null;
      if (c.value.kind === 'list' && op.id !== 'in' && op.id !== 'not_in' && !/^\d+$/.test(v)) return null;
      if (c.value2 && !w) return null;
    }
    return op.build(v, w);
  }

  // toQuery writes rows as a query ("e/ Device" = every computer).
  function toQuery(rows, match) {
    var nodes = (rows || []).map(rowNode).filter(Boolean);
    if (!nodes.length) return 'e/ Device';
    if (nodes.length === 1) return 'e/ Device ' + nodeText(nodes[0], true);
    return 'e/ Device ' + (match === 'any' ? nodeText(OR(nodes), true) : nodes.map(function (n) { return nodeText(n, true); }).join(' '));
  }

  // ---------------------------------------------------------------------
  // Reading a parsed query back into rows.

  function esc(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function matchValue(t, v, caps) {
    t = String(t); v = String(v == null ? '' : v);
    if (t.indexOf(S1) < 0 && t.indexOf(S2) < 0) return t.toLowerCase() === v.toLowerCase();
    var order = [];
    var re = esc(t).replace(/[\u0001\u0002]/g, function (m) { order.push(m === S1 ? 1 : 2); return '(.+?)'; });
    var m = new RegExp('^' + re + '$', 'i').exec(v);
    if (!m) return false;
    for (var i = 0; i < order.length; i++) {
      var k = order[i];
      if (caps[k] !== undefined && caps[k] !== m[i + 1]) return false;
      caps[k] = m[i + 1];
    }
    return true;
  }
  function unify(t, n, caps) {
    if (!t || !n) return !t && !n;
    if (t.type !== n.type) return false;
    if (t.type === 'filter') {
      if (t.field !== n.field || t.op !== n.op) return false;
      if (UNARY[t.op]) return true;
      if (t.values && t.values.length === 1 && t.values[0] === S1) {
        if (!n.values) return false;
        var joined = n.values.join(', ');
        if (caps[1] !== undefined && caps[1] !== joined) return false;
        caps[1] = joined;
        return true;
      }
      if (!!t.values !== !!n.values) return false;
      var tv = t.values || [t.value], nv = n.values || [n.value];
      if (tv.length !== nv.length) return false;
      for (var i = 0; i < tv.length; i++) if (!matchValue(tv[i], nv[i], caps)) return false;
      return true;
    }
    if (t.type === 'relation') {
      return !!t.negate === !!n.negate && t.clause.entity === (n.clause || {}).entity && unify(t.clause.expr, n.clause.expr, caps);
    }
    if (!n.items || t.items.length !== n.items.length) return false;
    for (var j = 0; j < t.items.length; j++) if (!unify(t.items[j], n.items[j], caps)) return false;
    return true;
  }
  function canonical(spec, v) {
    if (spec.kind === 'select') {
      var low = String(v).toLowerCase();
      var hit = spec.options.filter(function (o) { return o[0].toLowerCase() === low; })[0];
      if (hit) return hit[0];
      var al = (spec.alias || {})[low];
      return al || null;
    }
    if ((spec.kind === 'days' || spec.kind === 'number') && !/^\d+$/.test(v)) return null;
    return v;
  }
  // rowFromNode finds the criterion that wrote n, or null.
  // op.also lists other ways of writing the same row (Ordinode search
  // writes "contains" where the builder writes "is"); they are only read.
  function rowFromNode(n) {
    for (var i = 0; i < CRITERIA.length; i++) {
      var c = CRITERIA[i];
      for (var j = 0; j < c.ops.length; j++) {
        var op = c.ops[j];
        var builds = [op.build].concat(op.also || []);
        for (var b = 0; b < builds.length; b++) {
          var r = rowWith(c, op, builds[b], n);
          if (r) return r;
        }
      }
    }
    return null;
  }
  function rowWith(c, op, build, n) {
    if (!needsValue(c, op)) return unify(build('', ''), n, {}) ? { crit: c.id, op: op.id, value: '', value2: '' } : null;
    if (c.enumerate) {
      for (var k = 0; k < c.value.options.length; k++) {
        if (unify(build(c.value.options[k][0], ''), n, {})) return { crit: c.id, op: op.id, value: c.value.options[k][0], value2: '' };
      }
      return null;
    }
    var caps = {};
    if (!unify(build(S1, S2), n, caps) || caps[1] === undefined) return null;
    var v = canonical(c.value, caps[1]);
    if (v === null) return null;
    var w = '';
    if (c.value2) { if (caps[2] === undefined) return null; w = canonical(c.value2, caps[2]); if (w === null) return null; }
    return { crit: c.id, op: op.id, value: v, value2: w };
  }
  function rowsFromList(list) {
    var rows = [];
    for (var i = 0; i < list.length; i++) {
      var r = rowFromNode(list[i]);
      if (!r) return null;
      rows.push(r);
    }
    return rows;
  }
  // fromClauses turns a QueryParse tree ([{join, clause}]) into
  // {match, rows}, or null when rows cannot show it.
  function fromClauses(clauses) {
    if (!Array.isArray(clauses) || !clauses.length) return null;
    var joins = {};
    clauses.slice(1).forEach(function (j) { joins[j.join || 'and'] = true; });
    if (joins.and && joins.or) return null;
    var all = [], match = joins.or ? 'any' : 'all';
    for (var i = 0; i < clauses.length; i++) {
      var c = clauses[i].clause || {};
      if (c.entity !== 'Device') return null;
      var e = c.expr;
      if (!e) { if (clauses.length > 1) return null; continue; }
      var one = rowFromNode(e);
      if (one) { all.push(one); continue; }
      if (e.type === 'and' && match === 'all') {
        var a = rowsFromList(e.items); if (!a) return null; all = all.concat(a); continue;
      }
      if (e.type === 'or' && clauses.length === 1) {
        var o = rowsFromList(e.items); if (!o) return null; all = o; match = 'any'; continue;
      }
      return null;
    }
    return { match: match, rows: all };
  }

  // ---------------------------------------------------------------------
  // Plain words

  function optLabel(spec, v) {
    var o = (spec.options || []).filter(function (x) { return x[0] === v; })[0];
    return o ? o[1] : v;
  }
  function rowText(row) {
    var c = BY_ID[row.crit];
    if (!c) return '';
    var op = opOf(c, row.op);
    var v = c.value.kind === 'select' ? optLabel(c.value, row.value) : row.value;
    if (!needsValue(c, op)) return c.label + ' ' + op.label;
    if (c.layout === 'value-op') return c.label + ' “' + v + '” ' + op.label;
    if (c.layout === 'value-op-value2') return c.label + ': “' + v + '” ' + op.label + ' ' + row.value2;
    if (c.value.kind === 'days') return c.label + ' ' + op.label + ' ' + v + ' days' + (op.suffix ? ' ago' : '');
    return c.label + ' ' + op.label + ' ' + (c.value.kind === 'select' ? v : '“' + v + '”');
  }
  function rowsText(rows, match) {
    var parts = (rows || []).filter(function (r) { return rowNode(r); }).map(rowText);
    if (!parts.length) return 'All computers';
    return parts.join(match === 'any' ? ' or ' : ' and ');
  }

  var parseCache = {};
  function parse(q) {
    if (!parseCache[q]) parseCache[q] = get('/posture/query/parse', { q: q }).catch(function (e) { delete parseCache[q]; throw e; });
    return parseCache[q];
  }
  // describe resolves a query to plain words: the rows' words when the
  // builder can show it, otherwise the server's description.
  function describe(q) {
    q = String(q || '').trim();
    if (!q) return Promise.resolve('All computers');
    return parse(q).then(function (p) {
      if (!p.ok) return 'This search no longer works: ' + (p.error || 'invalid');
      var st = fromClauses(p.clauses);
      return st ? rowsText(st.rows, st.match) : (p.description || 'Custom criteria');
    }, function () { return 'Custom criteria'; });
  }
  // describeInto fills el with the plain words of q.
  function describeInto(el, q, prefix) {
    el.textContent = '…';
    describe(q).then(function (t) { el.textContent = (prefix || '') + t; });
    return el;
  }

  var metaP = null, metaAt = 0;
  function meta() {
    if (!metaP || Date.now() - metaAt > 60000) {
      metaAt = Date.now();
      metaP = get('/posture/config').then(function (cfg) {
        var apps = [], seen = {};
        Object.keys(cfg.app_names || {}).forEach(function (p) {
          (cfg.app_names[p] || []).slice(0, 600).forEach(function (a) { if (!seen[a.name]) { seen[a.name] = true; apps.push(a.name); } });
        });
        apps.sort(function (a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : 1; });
        return { apps: apps, rules: (cfg.software_rules || []).map(function (r) { return r.name; }), config: cfg };
      }, function () { metaP = null; return { apps: [], rules: [], config: {} }; });
    }
    return metaP;
  }

  // ---------------------------------------------------------------------
  // The builder

  function critSelect(value, label) {
    var s = h('select', { 'aria-label': label, 'data-part': 'crit' });
    CATS.forEach(function (cat) {
      var g = h('optgroup', { label: cat });
      CRITERIA.forEach(function (c) { if (c.cat === cat) g.append(h('option', { value: c.id, text: c.label, selected: c.id === value })); });
      s.append(g);
    });
    return s;
  }
  function defaultValue(c, rules) {
    if (c.value.kind === 'select') return c.value.options[0][0];
    if (c.value.kind === 'rule') return rules[0] || '';
    return '';
  }

  // criteriaBuilder(opts): opts.query (saved query), opts.count (live
  // "N computers match", default true), opts.onChange(query), opts.title,
  // opts.compact, opts.empty (words for no criteria). Returns {el, query(),
  // ready, isEmpty(), validate(), setRows(rows, match), setQuery(q), text()}.
  function criteriaBuilder(opts) {
    opts = opts || {};
    var rows = [], match = 'all', legacy = null, m = { apps: [], rules: [] };
    // While the saved query is loading (config + parse), the builder
    // answers with that query unchanged, so a save cannot wipe it.
    var loading = true, original = String(opts.query || '').trim(), loadSeq = 0;
    var uid = O.nextId('crit');
    var appList = h('datalist', { id: uid + '-apps' });
    var matchSel = O.select([['all', 'all'], ['any', 'any']], 'all', { 'aria-label': 'Match all or any of the criteria' });
    var countEl = h('span', { class: 'crit-count', role: 'status', 'aria-live': 'polite' });
    var list = h('div', { class: 'crit-rows' });
    var addBtn = O.button('+ Add criteria', function () { addRow(); }, 'btn-small');
    var head = h('div', { class: 'crit-head' },
      h('label', { class: 'crit-match' }, (opts.subject || 'Computers') + ' that match ', matchSel, ' of these criteria'),
      opts.count === false ? null : countEl);
    var body = h('div', { class: 'crit-body' }, head, list, h('div', { class: 'crit-foot' }, addBtn));
    var legacyBox = h('div', { class: 'crit-legacy', hidden: true });
    var el = h('div', { class: 'crit' + (opts.compact ? ' crit-compact' : ''), role: 'group', 'aria-label': opts.title || 'Criteria' }, legacyBox, body, appList);

    matchSel.addEventListener('change', function () { match = matchSel.value; drawRows(); changed(); });

    function addRow(r) {
      var c = BY_ID.platform;
      rows.push(r || { crit: c.id, op: c.ops[0].id, value: defaultValue(c, m.rules), value2: '' });
      drawRows();
      focusPart(rows.length - 1, 'crit');
      changed();
    }
    function focusPart(i, part) {
      var t = list.querySelector('[data-row="' + i + '"] [data-part="' + part + '"]');
      if (t) t.focus();
    }
    function valueInput(spec, val, label, onIn, rowIndex, part) {
      var kind = spec.kind;
      var inp;
      if (kind === 'select' || (kind === 'rule' && m.rules.length)) {
        var opts2 = kind === 'rule' ? m.rules.map(function (n) { return [n, n]; }) : spec.options;
        if (kind === 'rule' && val && m.rules.indexOf(val) < 0) opts2 = opts2.concat([[val, val]]);
        inp = O.select(opts2, val, { 'aria-label': label });
        inp.addEventListener('change', function () { onIn(inp.value); });
      } else {
        inp = h('input', { type: 'text', value: val || '', 'aria-label': label, spellcheck: 'false', autocomplete: 'off',
          inputmode: kind === 'number' || kind === 'days' ? 'numeric' : null, class: kind === 'days' ? 'crit-days' : null,
          placeholder: kind === 'app' ? 'Application name' : kind === 'rule' ? 'Rule name' : kind === 'days' ? '7' : (spec.placeholder || ''),
          list: kind === 'app' ? appList.id : null });
        if (spec.suggest) {
          var dl = h('datalist', { id: uid + '-s' + rowIndex + part }, spec.suggest.map(function (x) { return h('option', { value: x }); }));
          inp.setAttribute('list', dl.id);
          inp = [inp, dl];
        }
        (Array.isArray(inp) ? inp[0] : inp).addEventListener('input', function (ev) { onIn(ev.target.value); });
      }
      var first = Array.isArray(inp) ? inp[0] : inp;
      first.setAttribute('data-part', part);
      return inp;
    }
    function drawRows() {
      clear(list);
      if (!rows.length) list.append(h('p', { class: 'crit-empty muted', text: opts.empty || 'No criteria: every computer matches.' }));
      rows.forEach(function (r, i) {
        var c = BY_ID[r.crit];
        var op = opOf(c, r.op);
        var n = i + 1;
        var cs = critSelect(r.crit, 'Criteria ' + n);
        cs.addEventListener('change', function () {
          var nc = BY_ID[cs.value];
          rows[i] = { crit: nc.id, op: nc.ops[0].id, value: defaultValue(nc, m.rules), value2: '' };
          drawRows(); focusPart(i, 'crit'); changed();
        });
        var os = O.select(c.ops.map(function (o) { return [o.id, o.label]; }), op.id, { 'aria-label': 'Operator ' + n, 'data-part': 'op' });
        os.addEventListener('change', function () { r.op = os.value; drawRows(); focusPart(i, 'op'); changed(); });
        var need = needsValue(c, op);
        var v1 = need ? valueInput(c.value, r.value, (c.value.kind === 'app' ? 'Application ' : 'Value ') + n, function (v) { r.value = v; changed(); }, i, 'v1') : null;
        var v2 = need && c.value2 ? valueInput(c.value2, r.value2, 'Version ' + n, function (v) { r.value2 = v; changed(); }, i, 'v2') : null;
        var suffix = need && c.value.kind === 'days' ? h('span', { class: 'crit-unit', text: op.suffix || 'days' }) : null;
        var rm = h('button', { type: 'button', class: 'icon-sq crit-rm', 'aria-label': 'Remove criteria ' + n + ': ' + c.label, title: 'Remove', onClick: function () {
          rows.splice(i, 1); drawRows();
          if (rows.length) focusPart(Math.min(i, rows.length - 1), 'crit'); else addBtn.focus();
          changed();
        } }, '✕');
        var parts = c.layout === 'value-op' ? [v1, os] : c.layout === 'value-op-value2' ? [v1, os, v2] : [os, v1, suffix];
        list.append(h('div', { class: 'crit-row', role: 'group', 'aria-label': 'Row ' + n, 'data-row': String(i), title: c.note || null },
          h('span', { class: 'crit-join', 'aria-hidden': 'true', text: i ? (match === 'any' ? 'or' : 'and') : '' }), cs,
          h('span', { class: 'crit-vals' }, parts), rm));
      });
      matchSel.disabled = rows.length < 2;
    }

    var seq = 0, timer = null;
    function changed() {
      if (opts.onChange) opts.onChange(api.query());
      if (opts.count === false) return;
      clearTimeout(timer);
      timer = setTimeout(count, 400);
    }
    function count() {
      var my = ++seq;
      var q = api.query();
      countEl.textContent = 'Counting…';
      get('/posture/query', { q: q, limit: 1 }).then(function (r) {
        if (my !== seq) return;
        var n = Number(r.count || 0);
        countEl.textContent = n.toLocaleString() + (n === 1 ? ' computer' : ' computers') + ' of ' + Number(r.total || 0).toLocaleString() + (n === 1 ? ' matches' : ' match');
      }, function (e) { if (my === seq) countEl.textContent = O.isUnavailable(e) ? '' : O.errMsg(e); });
    }

    function showLegacy(p) {
      legacy = p;
      clear(legacyBox);
      legacyBox.hidden = false;
      body.hidden = true;
      var replace = O.button('Replace with new criteria', function () {
        legacy = null; legacyBox.hidden = true; body.hidden = false;
        rows = []; match = 'all'; matchSel.value = 'all';
        addRow();
      }, 'btn-small');
      legacyBox.append(
        h('p', { class: 'crit-legacy-label', text: p.ok ? 'Current criteria (made before the criteria editor; they still work):' : 'These criteria no longer work:' }),
        h('p', { class: 'crit-legacy-text', text: p.ok ? (p.description || 'Custom criteria') : (p.error || 'They could not be read.') }),
        h('div', null, replace));
      if (opts.count !== false && p.ok) legacyBox.append(countEl);
      if (opts.count !== false && p.ok) count();
    }

    function showLoading() {
      clear(legacyBox);
      legacyBox.hidden = false;
      body.hidden = true;
      legacyBox.append(h('p', { class: 'crit-legacy-label', role: 'status', text: 'Loading criteria…' }));
    }
    function load(q) {
      q = String(q || '').trim();
      loading = true; original = q; legacy = null;
      var my = ++loadSeq;
      showLoading();
      function done() { loading = false; }
      if (!q) {
        legacyBox.hidden = true; body.hidden = false;
        rows = []; match = 'all'; matchSel.value = 'all'; drawRows(); if (opts.count !== false) count();
        done();
        return Promise.resolve();
      }
      return parse(q).then(function (p) {
        if (my !== loadSeq) return;
        done();
        var st = p.ok ? fromClauses(p.clauses) : null;
        if (!st) { showLegacy(Object.assign({ query: q }, p)); return; }
        legacyBox.hidden = true; body.hidden = false;
        rows = st.rows; match = st.match; matchSel.value = match;
        drawRows();
        if (opts.count !== false) count();
      }, function (e) {
        if (my !== loadSeq) return;
        // Could not ask the server: keep the saved criteria as they are.
        done();
        showLegacy({ ok: true, query: q, description: 'The criteria could not be loaded (' + O.errMsg(e) + '). They are kept as saved.' });
      });
    }

    var api = {
      el: el,
      // query is the saved form: the rows' query, or the untouched saved
      // query while it is shown read-only.
      query: function () { return loading ? (original || 'e/ Device') : legacy ? legacy.query : toQuery(rows, match); },
      isEmpty: function () { return loading ? !original : !legacy && !rows.some(function (r) { return rowNode(r); }); },
      isLegacy: function () { return !!legacy; },
      isReady: function () { return !loading; },
      // validate returns a message for the first incomplete row (and
      // focuses it), or ''.
      validate: function () {
        if (loading) return 'The criteria are still loading. Try again in a moment.';
        if (legacy) return legacy.ok === false ? 'Replace the criteria that no longer work.' : '';
        for (var i = 0; i < rows.length; i++) {
          if (!rowNode(rows[i])) {
            var c = BY_ID[rows[i].crit];
            focusPart(i, 'v1');
            return 'Fill in criteria ' + (i + 1) + ' (' + c.label + ')' + (c.value.kind === 'days' || c.value.kind === 'number' ? ' with a whole number.' : '.');
          }
        }
        return '';
      },
      text: function () { return loading ? 'Loading…' : legacy ? (legacy.description || 'Custom criteria') : rowsText(rows, match); },
      setRows: function (rs, mt) { loadSeq++; loading = false; legacy = null; legacyBox.hidden = true; body.hidden = false; rows = rs.map(function (r) { return Object.assign({ value: '', value2: '' }, r); }); match = mt || 'all'; matchSel.value = match; drawRows(); changed(); },
      setQuery: function (q) { return load(q).then(function () { if (opts.onChange) opts.onChange(api.query()); }); },
      ready: null
    };
    drawRows();
    showLoading();
    api.ready = meta().then(function (mm) {
      m = mm;
      clear(appList);
      mm.apps.forEach(function (n) { appList.append(h('option', { value: n })); });
    }).then(function () { if (!loadSeq) return load(opts.query); });
    return api;
  }

  // ---------------------------------------------------------------------
  // App picker: which installed app a device rule or an update plan means
  // (an App clause: "name is / contains / starts with" any of a few names,
  // optionally "version at least").

  function appFromClause(c) {
    if (!c || c.entity !== 'App' || !c.expr) return null;
    var e = c.expr, ver = null, names = e;
    if (e.type === 'and') {
      if (e.items.length !== 2 || e.items[1].type !== 'filter' || e.items[1].field !== 'Version' || ['>=', '<', '=', '>'].indexOf(e.items[1].op) < 0 || e.items[1].value == null) return null;
      ver = { op: e.items[1].op, value: e.items[1].value };
      names = e.items[0];
    }
    var list = names.type === 'or' ? names.items : [names];
    var op = null, out = [];
    for (var i = 0; i < list.length; i++) {
      var f = list[i];
      if (f.type !== 'filter' || f.field !== 'Name' || ['=', 'contains', 'starts_with'].indexOf(f.op) < 0 || f.value == null) return null;
      if (op && f.op !== op) return null;
      op = f.op; out.push(f.value);
    }
    return { op: op, names: out, version: ver };
  }
  function appClause(st) {
    var names = st.names.map(function (n) { return String(n).trim(); }).filter(Boolean);
    if (!names.length) return '';
    var nameNode = names.length === 1 ? F('Name', st.op, names[0]) : OR(names.map(function (n) { return F('Name', st.op, n); }));
    var items = [nameNode];
    if (st.version && String(st.version.value).trim()) items.push(F('Version', st.version.op, String(st.version.value).trim()));
    return 'e/ App ' + (items.length === 1 ? nodeText(items[0], false) : nodeText(AND(items), false));
  }

  // appPicker(opts): opts.clause (saved App clause), opts.label, opts.multi
  // (several names, any of them), opts.version (offer a version), opts.onChange.
  function appPicker(opts) {
    opts = opts || {};
    var st = { op: 'contains', names: [''], version: null }, legacy = null;
    var loading = true, original = String(opts.clause || '').trim();
    var uid = O.nextId('app');
    var dl = h('datalist', { id: uid + '-l' });
    var box = h('div', { class: 'app-pick' });
    var legacyBox = h('div', { class: 'crit-legacy', hidden: true });
    var el = h('div', { class: 'crit crit-compact', role: 'group', 'aria-label': opts.label || 'Application' }, legacyBox, box, dl);
    function changed() { if (opts.onChange) opts.onChange(api.value()); }
    function draw() {
      clear(box);
      var opSel = O.select([['=', 'is'], ['contains', 'contains'], ['starts_with', 'starts with']], st.op, { 'aria-label': 'Name match' });
      opSel.addEventListener('change', function () { st.op = opSel.value; changed(); });
      var namesEl = h('span', { class: 'crit-vals' });
      st.names.forEach(function (n, i) {
        var inp = h('input', { type: 'text', value: n, list: dl.id, 'aria-label': 'Application name' + (st.names.length > 1 ? ' ' + (i + 1) : ''), placeholder: 'Application name', autocomplete: 'off', spellcheck: 'false' });
        inp.addEventListener('input', function () { st.names[i] = inp.value; changed(); });
        if (i) namesEl.append(h('span', { class: 'crit-unit', text: 'or' }));
        namesEl.append(h('span', { class: 'app-name' }, inp, st.names.length > 1 ? h('button', { type: 'button', class: 'icon-sq', 'aria-label': 'Remove name ' + (i + 1), title: 'Remove', onClick: function () { st.names.splice(i, 1); draw(); changed(); } }, '✕') : null));
      });
      var row = h('div', { class: 'crit-row' }, h('span', { class: 'crit-lead', text: 'Name' }), opSel, namesEl,
        opts.multi ? O.button('+ Another name', function () { st.names.push(''); draw(); var all = box.querySelectorAll('input[list]'); all[all.length - 1].focus(); }, 'btn-small btn-link') : null);
      box.append(row);
      if (opts.version) {
        var on = h('input', { type: 'checkbox', checked: !!st.version });
        var vop = O.select([['>=', 'at least'], ['<', 'less than'], ['=', 'exactly']], st.version ? st.version.op : '>=', { 'aria-label': 'Version comparison', disabled: !st.version });
        var vin = h('input', { type: 'text', value: st.version ? st.version.value : '', 'aria-label': 'Version', placeholder: 'e.g. 9.75', disabled: !st.version, spellcheck: 'false' });
        on.addEventListener('change', function () { st.version = on.checked ? { op: vop.value, value: vin.value } : null; vop.disabled = vin.disabled = !on.checked; if (on.checked) vin.focus(); changed(); });
        vop.addEventListener('change', function () { if (st.version) st.version.op = vop.value; changed(); });
        vin.addEventListener('input', function () { if (st.version) st.version.value = vin.value; changed(); });
        box.append(h('div', { class: 'crit-row' }, h('label', { class: 'check crit-lead' }, on, 'Version'), vop, vin));
      }
    }
    var api = {
      el: el,
      // value is the saved clause unchanged while it loads or when it is
      // shown read-only.
      value: function () { return loading ? original : legacy ? legacy : appClause(st); },
      isLegacy: function () { return !!legacy; },
      isReady: function () { return !loading; },
      validate: function () { return loading ? 'The application is still loading. Try again in a moment.' : ''; },
      names: function () { return st.names.filter(Boolean); },
      setNames: function (names) { loading = false; legacy = null; legacyBox.hidden = true; box.hidden = false; st = { op: 'contains', names: names.length ? names : [''], version: null }; draw(); changed(); },
      ready: null
    };
    function showLegacy(clause, label, describe) {
      legacy = clause;
      box.hidden = true;
      legacyBox.hidden = false;
      clear(legacyBox);
      var d = h('p', { class: 'crit-legacy-text' });
      if (describe) describeInto(d, 'e/ Device r/ ( ' + clause + ' )', ''); else d.textContent = 'Kept as saved.';
      legacyBox.append(h('p', { class: 'crit-legacy-label', text: label }), d,
        h('div', null, O.button('Replace', function () { legacy = null; legacyBox.hidden = true; box.hidden = false; st = { op: 'contains', names: [''], version: null }; draw(); changed(); box.querySelector('input').focus(); }, 'btn-small')));
    }
    function load(clause) {
      clause = String(clause || '').trim();
      if (!clause) { loading = false; draw(); return Promise.resolve(); }
      box.hidden = true;
      legacyBox.hidden = false;
      clear(legacyBox);
      legacyBox.append(h('p', { class: 'crit-legacy-label', role: 'status', text: 'Loading…' }));
      return parse('e/ Device r/ ( ' + clause + ' )').then(function (p) {
        loading = false;
        var e = p.ok && p.clauses && p.clauses[0] && p.clauses[0].clause.expr;
        var got = e && e.type === 'relation' && !e.negate ? appFromClause(e.clause) : null;
        if (got && (got.names.length === 1 || opts.multi) && (!got.version || opts.version)) {
          st = got; legacyBox.hidden = true; box.hidden = false; draw(); return;
        }
        showLegacy(clause, p.ok ? 'Current match (made before this editor; it still works):' : 'This match no longer works:', true);
      }, function (e) {
        loading = false;
        showLegacy(clause, 'The match could not be loaded (' + O.errMsg(e) + ').', false);
      });
    }
    draw();
    api.ready = meta().then(function (mm) { mm.apps.forEach(function (n) { dl.append(h('option', { value: n })); }); }).then(function () { return load(original); });
    return api;
  }

  // describeApp fills el with the app an App clause names, in words.
  function describeApp(el, clause) {
    el.textContent = '…';
    clause = String(clause || '').trim();
    if (!clause) { el.textContent = '—'; return el; }
    var q = 'e/ Device r/ ( ' + clause + ' )';
    parse(q).then(function (p) {
      var e = p.ok && p.clauses && p.clauses[0] && p.clauses[0].clause.expr;
      var got = e && e.type === 'relation' && !e.negate ? appFromClause(e.clause) : null;
      if (!got) { el.textContent = p.ok ? (p.description || 'Custom match') : 'Invalid match'; return; }
      var words = { '=': 'named', contains: 'whose name contains', starts_with: 'whose name starts with' }[got.op];
      var v = got.version ? ', version ' + ({ '>=': 'at least', '<': 'less than', '=': '', '>': 'more than' }[got.version.op] + ' ' + got.version.value).trim() : '';
      el.textContent = 'Apps ' + words + ' ' + got.names.map(function (n) { return '“' + n + '”'; }).join(' or ') + v;
    }, function () { el.textContent = 'Custom match'; });
    return el;
  }

  // whenReady keeps buttons disabled until every builder / picker has
  // loaded its saved criteria (saving earlier would write them unloaded).
  function whenReady(buttons, editors) {
    buttons = buttons.filter(Boolean);
    buttons.forEach(function (b) { b.disabled = true; b.setAttribute('data-loading', ''); });
    return Promise.all(editors.map(function (e) { return e.ready; })).then(function () {
      buttons.forEach(function (b) {
        b.removeAttribute('data-loading');
        if (!(b.hasAttribute('data-write') && O.isViewer())) b.disabled = false;
      });
    });
  }

  // Device fields people can break a chart down by, in plain words.
  var GROUP_BY = [['Platform', 'Platform'], ['OSRelease', 'OS release'], ['OSVersion', 'OS version'], ['OSStatus', 'OS update status'], ['RiskLevel', 'Risk level'],
    ['Encrypted', 'Disk encrypted'], ['Firewall', 'Firewall on'], ['Model', 'Model'], ['Manufacturer', 'Manufacturer'], ['Architecture', 'Processor'], ['Compliance', 'Intune compliance'],
    ['LastSeenAt', 'Last check-in'], ['HasAgent', 'Ordinode Agent installed'], ['InMDM', 'In Ordinode MDM'], ['InIntune', 'In Intune'], ['InJamf', 'In Jamf'],
    ['InCrowdStrike', 'In CrowdStrike'], ['CrowdStrikeReporting', 'CrowdStrike sensor reporting'], ['Ownership', 'Ownership']];

  window.OrdinodeCriteria = Object.freeze({
    builder: criteriaBuilder, appPicker: appPicker, toQuery: toQuery, fromClauses: fromClauses, rowsText: rowsText,
    describe: describe, describeInto: describeInto, describeApp: describeApp, appClause: appClause, whenReady: whenReady, GROUP_BY: GROUP_BY,
    // invalidate drops the cached criteria choices (apps, device rules) and
    // parsed queries: call it after saving device rules so a new rule is
    // offered at once instead of after the 60-second cache.
    invalidate: function () { metaP = null; metaAt = 0; parseCache = {}; },
    // criteria lists the criteria (id, label, category) for tests and docs.
    criteria: function () { return CRITERIA.map(function (c) { return { id: c.id, label: c.label, cat: c.cat, ops: c.ops.map(function (o) { return { id: o.id, label: o.label, none: !!o.none }; }), value: c.value, value2: c.value2 || null }; }); }
  });
})();
