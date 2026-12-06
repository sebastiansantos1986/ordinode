// Ordinode Console: Knowledge Base search synonyms (GitHub issue #23).
// Each group lists words and phrases that mean the same thing to someone
// searching the knowledge base, including the names Jamf Pro and Microsoft
// Intune use. A search for one of them also finds the others (ranked a
// little lower than the word itself). Lower case; phrases are matched word
// by word. Keep the groups small and specific: a broad group makes every
// search find everything.
(function () {
  'use strict';
  window.OrdinodeKBSynonyms = Object.freeze([
    ['popup', 'pop-up', 'notification', 'message', 'alert', 'prompt', 'toast', 'banner'],
    ['smart group', 'smart computer group', 'dynamic group', 'criteria', 'policy scope', 'scope', 'saved search'],
    ['static group', 'static computer group', 'assigned group', 'pick computers'],
    ['assignment', 'target', 'scope', 'who'],
    ['lock', 'secure', 'lockout', 'lock computer', 'locked'],
    ['install', 'deploy', 'enroll', 'enrollment', 'package', 'installer', 'pkg', 'msi', 'rollout'],
    ['agent', 'ordinode agent', 'client', 'daemon'],
    ['dashboard', 'report', 'widget', 'chart', 'pie', 'graph'],
    ['vulnerability', 'cve', 'patch', 'exposure', 'spotlight', 'risk'],
    ['remediation', 'fix', 'fix first', 'patch', 'update'],
    ['policy', 'jamf policy', 'script', 'deploy'],
    ['extension attribute', 'device rule', 'custom inventory', 'detection'],
    ['integration', 'source', 'connector', 'connect', 'api client', 'credentials'],
    ['computer', 'device', 'mac', 'pc', 'endpoint', 'machine'],
    ['search', 'find', 'filter', 'query', 'explore'],
    ['version', 'build', 'release'],
    ['macos update', 'software update', 'os update', 'managed software update', 'upgrade', 'ddm', 'nudge']
  ].map(function (g) { return Object.freeze(g.slice()); }));
})();
