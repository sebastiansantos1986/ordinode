// Ordinode Console: Help. Lists the knowledge-base articles (docs/kb,
// served read-only under /ui/kb/) and shows the selected one. Articles are
// Markdown, rendered here as DOM nodes (never HTML): headings, paragraphs,
// lists, tables, code blocks and screenshots on their own line; inline
// formatting uses the popup renderer (window.OrdinodeMarkdown.inline).
(function () {
  'use strict';

  var O = window.Ordinode;
  if (!O) return;
  var h = O.h, clear = O.clear, crumbs = O.crumbs, pageHead = O.pageHead;

  // KB is where the server serves docs/kb (web.KBPrefix). Absolute, because
  // O.h turns relative hrefs into '#' (safeHref).
  var KB = '/ui/kb/';
  var SLUG = /^[a-z0-9-]+$/;
  var IMAGE = /^images\/[a-z0-9-]+\/[a-z0-9-]+\.png$/;

  // fetchText reads a knowledge-base file (same origin, no credentials
  // needed: the articles are as public as the console itself).
  function fetchText(name) {
    return window.fetch(KB + name, { credentials: 'same-origin', headers: { Accept: 'text/markdown' } }).then(function (r) {
      if (!r.ok) { var e = new Error(r.status === 404 ? 'This article does not exist.' : 'Could not load the article (HTTP ' + r.status + ').'); e.status = r.status; throw e; }
      return r.text();
    });
  }

  // inline renders one line of inline Markdown. Links to other articles
  // ("other.md") become Help links; other links open in a new tab.
  function inline(text) {
    var t = text.replace(/\]\(([a-z0-9-]+)\.md(#[^)\s]*)?\)/g, '](#/help/$1)');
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

  // render turns an article into DOM nodes; it returns {title, body}.
  function render(text) {
    var lines = text.replace(/\r\n?/g, '\n').split('\n');
    var body = h('div', { class: 'kb-body' });
    var title = '', para = [], list = null;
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
        body.append(h('h' + Math.min(4, m[1].length + 1), { class: 'kb-h' }, inline(m[2])));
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

  function nav(list, current) {
    return h('nav', { class: 'kb-nav card', 'aria-label': 'Articles' },
      h('a', { class: 'kb-nav-link', href: '#/help', 'aria-current': current ? null : 'page', text: 'All articles' }),
      list.map(function (a) {
        return h('a', { class: 'kb-nav-link', href: '#/help/' + a.slug, 'aria-current': a.slug === current ? 'page' : null, text: a.title });
      }));
  }

  function viewHelp(ctx, slug) {
    if (slug && !SLUG.test(slug)) slug = '';
    return Promise.all([fetchText('README.md'), slug ? fetchText(slug + '.md') : Promise.resolve(null)]).then(function (r) {
      var list = articles(r[0]);
      if (!slug) {
        var idx = render(r[0].split(/\n## For writers/)[0]);
        ctx.mount(crumbs([['Help']]), pageHead('Help', 'How to use Ordinode: short guides with screenshots'),
          h('div', { class: 'kb-layout' }, nav(list, ''), h('article', { class: 'card kb-article' }, idx.body)));
        return;
      }
      var a = render(r[1]);
      ctx.mount(crumbs([['Help', '#/help'], [a.title || slug]]), pageHead(a.title || slug),
        h('div', { class: 'kb-layout' }, nav(list, slug), h('article', { class: 'card kb-article', 'aria-label': a.title || slug }, a.body)));
      window.scrollTo(0, 0);
    }, function (e) {
      ctx.mount(crumbs([['Help', '#/help'], ['Not found']]), pageHead('Help'),
        h('p', { class: 'error-box', role: 'alert', text: e.message }), h('p', null, h('a', { href: '#/help', text: 'All articles' })));
    });
  }

  O.route(/^\/help$/, function (ctx) { return viewHelp(ctx, ''); }, 'help', 'Help');
  O.route(/^\/help\/([^/]+)$/, viewHelp, 'help', 'Help');
})();
