// Ordinode Console: Knowledge Base (#/help, alias #/kb). Lists the
// knowledge-base articles (docs/kb, served read-only under /ui/kb/), shows
// the selected one and searches them all (kbsearch.js, pure client-side; the
// index is built from every article in README.md the first time the page is
// opened). Articles are Markdown, rendered here as DOM nodes (never HTML):
// headings (with anchors, ?s=<anchor> scrolls to one), paragraphs, lists,
// tables, code blocks and screenshots on their own line; inline formatting
// uses the popup renderer (window.OrdinodeMarkdown.inline).
//
// It also exposes window.OrdinodeKB (frozen; window.Ordinode is frozen too):
// contextLink(path) is the small "?" next to a page title (O.pageHead) that
// opens the article and section about that page (CONTEXT, below).
(function () {
  'use strict';

  var O = window.Ordinode;
  var S = window.OrdinodeKBSearch;
  if (!O || !S) return;
  var h = O.h, clear = O.clear, crumbs = O.crumbs, pageHead = O.pageHead;

  var NAME = 'Knowledge Base';

  // KB is where the server serves docs/kb (web.KBPrefix). Absolute, because
  // O.h turns relative hrefs into '#' (safeHref).
  var KB = '/ui/kb/';
  var SLUG = /^[a-z0-9-]+$/;
  var ANCHOR = /^[a-z0-9_-]+$/;
  var IMAGE = /^images\/[a-z0-9-]+\/[a-z0-9-]+\.png$/;

  // CONTEXT maps console pages (the path after "#") to the article and
  // section that explain them: the "?" next to the page title.
  var CONTEXT = [
    [/^\/groups$/, 'smart-and-static-groups', 'which-kind-should-i-use', 'Smart groups and static groups'],
    [/^\/popups$/, 'send-user-popups', 'create-a-popup', 'Send a user popup'],
    [/^\/agents$/, 'install-the-agent', 'create-an-enrollment-token', 'Install the Ordinode Agent'],
    [/^\/enrollment$/, 'install-the-agent', '', 'Install the Ordinode Agent'],
    [/^\/settings\/sources$/, 'connect-jamf-intune-crowdstrike', 'see-what-is-connected', 'Connect Jamf, Intune and CrowdStrike'],
    [/^\/posture\/explore$/, 'search-and-save', 'search', 'Search computers and save the result'],
    [/^\/fix-first$/, 'fix-first-and-vulnerabilities', 'fix-first-what-to-patch-first', 'Fix first'],
    [/^\/posture\/vulnerabilities$/, 'fix-first-and-vulnerabilities', 'vulnerabilities-every-open-cve', 'Vulnerabilities'],
    [/^\/posture\/macos-updates$/, 'macos-updates', '1-open-macos-updates', 'Find Macs that need a macOS update'],
    [/^\/posture\/third-party-apps$/, 'third-party-apps', '1-open-3rd-party-apps', 'Find outdated and vulnerable apps'],
    [/^\/posture\/dashboards(?:\/[^/]+)?$/, 'track-a-software-rollout', 'create-the-dashboard', 'Track a software rollout'],
    [/^\/setup$/, 'ordinode-setup', 'workflows', 'Ordinode Setup (preview)'],
    [/^\/setup\/builder(?:\/[^/]+)?$/, 'ordinode-setup', 'build-a-workflow', 'Ordinode Setup (preview)'],
    [/^\/setup\/devices$/, 'ordinode-setup', 'follow-new-devices', 'Ordinode Setup (preview)'],
    [/^\/setup\/settings$/, 'ordinode-setup', 'branding-and-defaults', 'Ordinode Setup (preview)']
  ];

  function articleHref(slug, anchor) { return '#/help/' + slug + (anchor ? '?s=' + encodeURIComponent(anchor) : ''); }

  function contextLink(path) {
    for (var i = 0; i < CONTEXT.length; i++) {
      var c = CONTEXT[i];
      if (c[0].test(path)) {
        return h('a', { class: 'help-q', href: articleHref(c[1], c[2]), title: NAME + ': ' + c[3], 'aria-label': 'Help: ' + c[3] + ' (' + NAME + ')', text: '?' });
      }
    }
    return null;
  }

  window.OrdinodeKB = Object.freeze({
    contextLink: contextLink,
    context: function () { return CONTEXT.map(function (c) { return { path: String(c[0]), slug: c[1], anchor: c[2] }; }); }
  });

  // fetchText reads a knowledge-base file (same origin, no credentials
  // needed: the articles are as public as the console itself).
  function fetchText(name) {
    return window.fetch(KB + name, { credentials: 'same-origin', headers: { Accept: 'text/markdown' } }).then(function (r) {
      if (!r.ok) { var e = new Error(r.status === 404 ? 'This article does not exist.' : 'Could not load the article (HTTP ' + r.status + ').'); e.status = r.status; throw e; }
      return r.text();
    });
  }

  // inline renders one line of inline Markdown. Links to other articles
  // ("other.md", "other.md#section") become Knowledge Base links; other
  // links open in a new tab.
  function inline(text) {
    var t = text.replace(/\]\(([a-z0-9-]+)\.md(?:#([a-z0-9_-]+))?\)/g, function (_, slug, frag) { return '](' + articleHref(slug, frag) + ')'; });
    var md = window.OrdinodeMarkdown;
    var nodes = md ? md.inline(t) : [document.createTextNode(t)];
    nodes.forEach(function (n) {
      if (n.tagName === 'A' && (n.getAttribute('href') || '').charAt(0) === '#') { n.removeAttribute('target'); n.removeAttribute('rel'); }
    });
    return nodes;
  }

  function cells(line) {
    return line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(function (c) { return c.trim(); });
  }

  function sectionId(anchor) { return 'kb-s-' + anchor; }

  // render turns an article into DOM nodes; it returns {title, body}.
  // Headings get the ids of S.anchor (the search index uses the same).
  function render(text) {
    var lines = text.replace(/\r\n?/g, '\n').split('\n');
    var body = h('div', { class: 'kb-body' });
    var title = '', para = [], list = null, used = {};
    function flushPara() {
      if (!para.length) return;
      body.append(h('p', null, inline(para.join(' '))));
      para = [];
    }
    function endList() { list = null; }
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i], m;
      var t = line.trim();
      if (/^```/.test(t)) {
        flushPara(); endList();
        var code = [];
        for (i++; i < lines.length && !/^```/.test(lines[i].trim()); i++) code.push(lines[i]);
        body.append(h('pre', { class: 'code kb-code', text: code.join('\n') }));
        continue;
      }
      if (!t) { flushPara(); endList(); continue; }
      if ((m = /^(#{1,4})\s+(.*)$/.exec(t))) {
        flushPara(); endList();
        if (m[1].length === 1 && !title) { title = m[2]; continue; }
        body.append(h('h' + Math.min(4, m[1].length + 1), { class: 'kb-h', id: sectionId(S.anchor(m[2], used)), tabindex: '-1' }, inline(m[2])));
        continue;
      }
      if ((m = /^!\[([^\]]*)\]\(([^)\s]+)\)$/.exec(t))) {
        flushPara(); endList();
        if (IMAGE.test(m[2])) {
          var src = KB + m[2];
          body.append(h('figure', { class: 'kb-fig' },
            h('a', { href: src, target: '_blank', rel: 'noopener', title: 'Open full size' }, h('img', { src: src, alt: m[1], loading: 'lazy' })),
            m[1] ? h('figcaption', { text: m[1] }) : null));
        }
        continue;
      }
      if (t.charAt(0) === '|') {
        flushPara(); endList();
        var rows = [];
        for (; i < lines.length && lines[i].trim().charAt(0) === '|'; i++) rows.push(cells(lines[i]));
        i--;
        var head = rows[0] || [], rest = rows.slice(rows.length > 1 && /^[-:\s]+$/.test(rows[1].join('')) ? 2 : 1);
        body.append(h('div', { class: 'scroll-x kb-table' }, h('table', { class: 'tbl' },
          h('thead', null, h('tr', null, head.map(function (c) { return h('th', { scope: 'col' }, inline(c)); }))),
          h('tbody', null, rest.map(function (r) { return h('tr', null, r.map(function (c) { return h('td', null, inline(c)); })); })))));
        continue;
      }
      if ((m = /^(\s*)(?:[-*]|(\d+)\.)\s+(.*)$/.exec(line))) {
        flushPara();
        var ordered = !!m[2], nested = m[1].length >= 2;
        var li = h('li', null, inline(m[3]));
        if (nested && list && list.lastChild) {
          var sub = list.lastChild.lastChild;
          if (!sub || (sub.tagName !== 'UL' && sub.tagName !== 'OL')) { sub = h(ordered ? 'ol' : 'ul'); list.lastChild.append(sub); }
          sub.append(li);
        } else {
          if (!list || list.tagName !== (ordered ? 'OL' : 'UL')) { list = h(ordered ? 'ol' : 'ul', { class: 'kb-list' }); body.append(list); }
          list.append(li);
        }
        continue;
      }
      if ((m = /^>\s?(.*)$/.exec(t))) { flushPara(); endList(); body.append(h('p', { class: 'notice' }, inline(m[1]))); continue; }
      if (list && /^\s{2,}/.test(line)) { var last = list.lastChild; last.append(' '); inline(t).forEach(function (n) { last.append(n); }); continue; }
      endList();
      para.push(t);
    }
    flushPara();
    return { title: title, body: body };
  }

  // articles reads the index (README.md): every link to an article, in order.
  function articles(readme) {
    var out = [], seen = {}, re = /\[([^\]]+)\]\(([a-z0-9-]+)\.md\)/g, m;
    while ((m = re.exec(readme))) {
      if (!seen[m[2]]) { seen[m[2]] = true; out.push({ slug: m[2], title: m[1] }); }
    }
    return out;
  }

  // loadIndex builds the search index once per page load: README.md and
  // every article it lists. A failed load is retried next time.
  var indexPromise = null;
  function loadIndex(readme) {
    if (indexPromise) return indexPromise;
    indexPromise = Promise.resolve(readme || fetchText('README.md')).then(function (text) {
      return Promise.all(articles(text).map(function (a) {
        return fetchText(a.slug + '.md').then(function (md) { return { slug: a.slug, md: md }; }, function () { return null; });
      }));
    }).then(function (list) {
      return S.buildIndex(list.filter(Boolean));
    });
    indexPromise.catch(function () { indexPromise = null; });
    return indexPromise;
  }

  // marked renders text with the [start, end) ranges in <mark>.
  function marked(text, marks) {
    var out = [], at = 0;
    (marks || []).forEach(function (r) {
      if (r[0] < at) return;
      if (r[0] > at) out.push(text.slice(at, r[0]));
      out.push(h('mark', { text: text.slice(r[0], r[1]) }));
      at = r[1];
    });
    if (at < text.length) out.push(text.slice(at));
    return out;
  }

  // Searches that found nothing are reported once per query (after the
  // person stops typing) so writers know which article to add. Only when
  // signed in as a console user: the server refuses API tokens.
  var reported = {};
  var reportTimer = null;
  function reportMiss(q) {
    clearTimeout(reportTimer);
    var key = q.trim().toLowerCase();
    if (key.length < 3 || reported[key]) return;
    reportTimer = setTimeout(function () {
      reported[key] = true;
      // Only console users (a username sign-in) may report; an API token
      // would get 403.
      O.loadInfo().then(function (info) {
        if (!info || info.auth_kind !== 'session') return null;
        return O.api('POST', '/kb/unmatched-searches', { query: q.trim().slice(0, 120) });
      }).catch(function () { /* best effort */ });
    }, 1500);
  }

  var SUGGEST = ['install the agent', 'smart group', 'user popup', 'connect Intune', 'vulnerabilities'];

  // searchPanel is the search box and its results. content is hidden while
  // a search shows results.
  function searchPanel(ctx, content, readme) {
    var initial = ctx.query.get('q') || '';
    var input = h('input', {
      type: 'search', id: 'kb-q', class: 'input kb-search-input', value: initial, autocomplete: 'off', spellcheck: 'false',
      placeholder: 'Search articles, steps and screenshots, e.g. "smart group" or "install agent"',
      'aria-label': 'Search the ' + NAME, 'aria-controls': 'kb-results', 'aria-describedby': 'kb-status'
    });
    var status = h('p', { id: 'kb-status', class: 'kb-status muted small', role: 'status', 'aria-live': 'polite' });
    var results = h('div', { id: 'kb-results', class: 'kb-results', hidden: true });
    var seq = 0, timer = null;

    function suggestion(q) {
      return h('button', { type: 'button', class: 'btn-link kb-suggest', onclick: function () { input.value = q; run(); input.focus(); } }, '“' + q + '”');
    }

    function show(list, q, idx) {
      clear(results);
      content.hidden = true;
      results.hidden = false;
      if (!list.length) {
        status.textContent = 'No articles found for “' + q + '”.';
        var tries = S.suggest(idx, q, window.OrdinodeKBSynonyms || []).concat(SUGGEST.filter(function (s) { return s.toLowerCase() !== q.toLowerCase(); })).slice(0, 4);
        var kids = [];
        tries.forEach(function (s, i) { if (i) kids.push(i === tries.length - 1 ? ' or ' : ', '); kids.push(suggestion(s)); });
        results.append(h('section', { class: 'card kb-empty' },
          h('h2', { text: 'No article yet' }),
          h('p', null, 'Try ', kids, ', or ', h('a', { href: '#/help', text: 'browse all articles' }), '.'),
          h('p', { class: 'muted small', text: 'Your search was noted so the team knows which article to write next.' })));
        reportMiss(q);
        return;
      }
      clearTimeout(reportTimer);
      status.textContent = list.length + (list.length === 1 ? ' result' : ' results') + ' for “' + q + '”.';
      results.append(h('ol', { class: 'kb-hits', 'aria-label': 'Search results' }, list.map(function (r) {
        return h('li', null, h('a', { class: 'kb-hit card', href: articleHref(r.slug, r.anchor) },
          h('span', { class: 'kb-hit-title', text: r.title }),
          r.heading ? h('span', { class: 'kb-hit-heading' }, h('span', { class: 'sr-only', text: 'Section: ' }), marked(r.heading, r.headingMarks)) : null,
          r.snippet.text ? h('span', { class: 'kb-hit-snippet' }, marked(r.snippet.text, r.snippet.marks)) : null));
      })));
    }

    function run() {
      clearTimeout(timer);
      var q = input.value;
      O.setQuery(function (p) { if (q.trim()) p.set('q', q); else p.delete('q'); });
      var my = ++seq;
      if (!q.trim()) {
        clear(results); results.hidden = true; content.hidden = false; status.textContent = '';
        clearTimeout(reportTimer);
        return;
      }
      status.textContent = 'Searching…';
      loadIndex(readme).then(function (idx) {
        if (my !== seq || !ctx.alive()) return;
        show(S.search(idx, q, window.OrdinodeKBSynonyms || []), q.trim(), idx);
      }, function (e) {
        if (my !== seq) return;
        status.textContent = 'Search is not available: ' + O.errMsg(e);
      });
    }

    input.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(run, 150); });
    input.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && input.value) { ev.preventDefault(); input.value = ''; run(); }
    });
    var form = h('form', { class: 'kb-search', role: 'search', onsubmit: function (ev) { ev.preventDefault(); run(); } },
      h('label', { class: 'sr-only', for: 'kb-q', text: 'Search the ' + NAME }), input);
    if (initial.trim()) setTimeout(run, 0);
    // Start building the index now, so the first search is quick.
    loadIndex(readme).catch(function () {});
    return { nodes: [form, status, results], input: input };
  }

  // misses is the admins' list of searches that found no article.
  function misses() {
    var card = h('section', { class: 'card kb-misses', 'aria-labelledby': 'kb-misses-h', hidden: true });
    if (O.isViewer()) return card;
    O.get('/kb/unmatched-searches').then(function (data) {
      var list = O.items(data);
      card.append(h('h2', { id: 'kb-misses-h', text: 'Searches with no article' }),
        h('p', { class: 'card-note', text: 'What people searched for in the ' + NAME + ' without finding an article (newest first, the last 200; People counts different users). Only admins see this list.' }));
      if (!list.length) {
        card.append(h('p', { class: 'muted', text: 'None yet.' }));
      } else {
        card.append(h('div', { class: 'scroll-x' }, O.table('tbl', 'Searches with no article', ['Search', 'People', 'Last searched by', 'Last searched'], list.slice(0, 50).map(function (m) {
          return h('tr', null, h('td', null, h('q', { text: m.query })), h('td', { class: 'num', text: String(m.count || 1) }),
            h('td', { text: m.last_by_name || '—' }), h('td', null, O.timeEl(m.last_at)));
        }))));
        if (list.length > 50) card.append(h('p', { class: 'muted small', text: 'Showing the newest 50 of ' + list.length + '.' }));
      }
      card.hidden = false;
    }, function () { /* 403 / 501: not shown */ });
    return card;
  }

  function nav(list, current) {
    return h('nav', { class: 'kb-nav card', 'aria-label': 'Articles' },
      h('a', { class: 'kb-nav-link', href: '#/help', 'aria-current': current ? null : 'page', text: 'All articles' }),
      list.map(function (a) {
        return h('a', { class: 'kb-nav-link', href: '#/help/' + a.slug, 'aria-current': a.slug === current ? 'page' : null, text: a.title });
      }));
  }

  // goToSection scrolls to the ?s= heading and focuses it.
  function goToSection(anchor) {
    if (!anchor || !ANCHOR.test(anchor)) return false;
    var el = document.getElementById(sectionId(anchor));
    if (!el) return false;
    el.classList.add('kb-target');
    el.scrollIntoView({ block: 'start' });
    el.focus({ preventScroll: true });
    return true;
  }

  function viewHelp(ctx, slug) {
    if (slug && !SLUG.test(slug)) slug = '';
    return Promise.all([fetchText('README.md'), slug ? fetchText(slug + '.md') : Promise.resolve(null)]).then(function (r) {
      var list = articles(r[0]);
      if (!slug) {
        var idx = render(r[0].split(/\n## For writers/)[0]);
        var content = h('div', { class: 'kb-content' },
          h('div', { class: 'kb-layout' }, nav(list, ''), h('article', { class: 'card kb-article' }, idx.body)), misses());
        var sp = searchPanel(ctx, content, r[0]);
        ctx.mount(crumbs([[NAME]]), pageHead(NAME, 'How to use Ordinode: short guides with screenshots'), sp.nodes, content);
        if (ctx.query.get('q')) sp.input.focus();
        return;
      }
      var a = render(r[1]);
      var art = h('div', { class: 'kb-content' },
        h('div', { class: 'kb-layout' }, nav(list, slug), h('article', { class: 'card kb-article', 'aria-label': a.title || slug }, a.body)));
      var sp2 = searchPanel(ctx, art, r[0]);
      ctx.mount(crumbs([[NAME, '#/help'], [a.title || slug]]), pageHead(a.title || slug), sp2.nodes, art);
      if (!goToSection(ctx.query.get('s'))) window.scrollTo(0, 0);
    }, function (e) {
      ctx.mount(crumbs([[NAME, '#/help'], ['Not found']]), pageHead(NAME),
        h('p', { class: 'error-box', role: 'alert', text: e.message }), h('p', null, h('a', { href: '#/help', text: 'All articles' })));
    });
  }

  O.route(/^\/help$/, function (ctx) { return viewHelp(ctx, ''); }, 'help', NAME);
  O.route(/^\/help\/([^/]+)$/, viewHelp, 'help', NAME);
  // #/kb is an alias of #/help.
  O.route(/^\/kb$/, function (ctx) { return viewHelp(ctx, ''); }, 'help', NAME);
  O.route(/^\/kb\/([^/]+)$/, viewHelp, 'help', NAME);
})();
