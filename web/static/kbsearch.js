// Ordinode Console: Knowledge Base search (GitHub issue #23). Pure logic,
// no DOM and no network, so web/kbsearch_test.go can run it under node:
//
//   var S = window.OrdinodeKBSearch;
//   var idx = S.buildIndex([{slug, md}, …]);           // articles as Markdown
//   var res = S.search(idx, 'instal agnet', window.OrdinodeKBSynonyms);
//   // [{slug, title, heading, anchor, score, snippet: {text, marks}, headingMarks}]
//
// Articles are split into sections at their ## / ### headings. A search
// matches article titles, section headings and section text (steps, tables,
// code and screenshot captions), ranked title > heading > text. Words match
// exactly, by prefix ("enrol" finds "enrollment"), with one typo for words
// of 5+ letters (two for 9+), and through the synonym groups (kbsynonyms.js).
// marks are [start, end) character ranges to highlight in snippet.text and
// heading; anchor is the section's id in the rendered article (anchor()).
(function () {
  'use strict';

  var STOP = {};
  ('a an and are as at be by can do does for from how i in is it my of on or ' +
   'the to what when where which who why with you your me we our this that').split(' ').forEach(function (w) { STOP[w] = true; });
  // "who" is a synonym too; it is only dropped when other words remain.

  // fold lower-cases one character and removes its accent, keeping the
  // text the same length so token offsets point into the original.
  function fold(s) {
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var c = s.charAt(i).toLowerCase();
      if (c > '\u007f' && c.normalize) c = c.normalize('NFD').charAt(0);
      out += c;
    }
    return out;
  }

  // stem removes a plural "s" (not "ss"): groups -> group, popups -> popup.
  function stem(w) {
    return w.length > 3 && w.charAt(w.length - 1) === 's' && w.charAt(w.length - 2) !== 's' ? w.slice(0, -1) : w;
  }

  // tokens splits text into words: {w: stem, s: start, e: end}.
  function tokens(text) {
    var out = [], f = fold(text || ''), re = /[a-z0-9]+/g, m;
    while ((m = re.exec(f))) out.push({ w: stem(m[0]), s: m.index, e: m.index + m[0].length });
    return out;
  }

  // dist is the edit distance with adjacent transpositions (optimal string
  // alignment), or max+1 as soon as it is known to exceed max.
  function dist(a, b, max) {
    if (Math.abs(a.length - b.length) > max) return max + 1;
    var prev2 = null, prev = [], cur, i, j;
    for (j = 0; j <= b.length; j++) prev.push(j);
    for (i = 1; i <= a.length; i++) {
      cur = [i];
      var low = i;
      for (j = 1; j <= b.length; j++) {
        var cost = a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1;
        var v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
        if (prev2 && i > 1 && j > 1 && a.charAt(i - 1) === b.charAt(j - 2) && a.charAt(i - 2) === b.charAt(j - 1)) v = Math.min(v, prev2[j - 2] + 1);
        cur.push(v);
        if (v < low) low = v;
      }
      if (low > max) return max + 1;
      prev2 = prev; prev = cur;
    }
    return prev[b.length];
  }

  // quality says how well query word q matches document word w (0 = not).
  function quality(q, w) {
    if (q === w) return 1;
    if (q.length >= 3 && w.length > q.length && w.slice(0, q.length) === q) return 0.85;
    if (q.length >= 5) {
      var max = q.length >= 9 ? 2 : 1;
      var d = dist(q, w, max);
      if (d <= max) return d === 1 ? 0.7 : 0.6;
    }
    return 0;
  }

  // strip removes inline Markdown: images keep their caption, links their
  // text; emphasis and code marks go.
  function strip(s) {
    return String(s || '')
      .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/(\*\*|__|`)/g, '')
      .replace(/(^|[\s(])[*_]([^*_]+)[*_](?=[\s).,:;!?]|$)/g, '$1$2')
      .replace(/\s+/g, ' ').trim();
  }

  // anchor is a heading's id, as GitHub makes it ("### 1. Open Groups" ->
  // "1-open-groups"); used (per article) numbers repeats: "-1", "-2".
  function anchor(text, used) {
    var base = fold(strip(text)).replace(/[^a-z0-9 _-]/g, '').trim().replace(/ /g, '-') || 'section';
    var a = base;
    if (used) {
      if (Object.prototype.hasOwnProperty.call(used, base)) { used[base] += 1; a = base + '-' + used[base]; }
      else used[base] = 0;
    }
    return a;
  }

  // parseArticle splits one article into {slug, title, sections: [{heading,
  // anchor, body}]}. The text before the first heading is a section without
  // a heading. Headings inside code blocks are code, as in help.js.
  function parseArticle(slug, md) {
    var lines = String(md || '').replace(/\r\n?/g, '\n').split('\n');
    var title = '', used = {}, sections = [], cur = { heading: '', anchor: '', parts: [] }, inCode = false;
    function push() { if (cur.heading || cur.parts.length) sections.push({ heading: cur.heading, anchor: cur.anchor, body: cur.parts.join(' ') }); }
    lines.forEach(function (line) {
      var t = line.trim(), m;
      if (/^```/.test(t)) { inCode = !inCode; return; }
      if (inCode) { if (t) cur.parts.push(t); return; }
      if (!t) return;
      if ((m = /^(#{1,4})\s+(.*)$/.exec(t))) {
        if (m[1].length === 1 && !title) { title = strip(m[2]); return; }
        push();
        cur = { heading: strip(m[2]), anchor: anchor(m[2], used), parts: [] };
        return;
      }
      if (t.charAt(0) === '|') {
        var cells = t.replace(/^\|/, '').replace(/\|$/, '').split('|').map(function (c) { return strip(c); });
        if (/^[-:\s]*$/.test(cells.join(''))) return;
        cur.parts.push(cells.join(' · '));
        return;
      }
      t = t.replace(/^>\s?/, '').replace(/^(?:[-*]|\d+\.)\s+/, '');
      t = strip(t);
      if (t) cur.parts.push(t);
    });
    push();
    return { slug: slug, title: title || slug, sections: sections };
  }

  // buildIndex indexes articles [{slug, md}] (in the order of the index).
  function buildIndex(articles) {
    var docs = [], vocab = {}, df = {};
    function addVocab(toks) { toks.forEach(function (t) { vocab[t.w] = (vocab[t.w] || 0) + 1; }); }
    (articles || []).forEach(function (a, ai) {
      var p = parseArticle(a.slug, a.md);
      var titleToks = tokens(p.title);
      addVocab(titleToks);
      p.sections.forEach(function (s, si) {
        var d = {
          slug: p.slug, title: p.title, heading: s.heading, anchor: s.anchor, body: s.body,
          titleToks: titleToks, headingToks: tokens(s.heading), bodyToks: tokens(s.body), order: ai * 1000 + si
        };
        addVocab(d.headingToks); addVocab(d.bodyToks);
        var seen = {};
        d.headingToks.concat(d.bodyToks).forEach(function (t) { if (!seen[t.w]) { seen[t.w] = true; df[t.w] = (df[t.w] || 0) + 1; } });
        docs.push(d);
      });
    });
    return { docs: docs, vocab: vocab, df: df, words: Object.keys(vocab) };
  }

  function phraseToks(p) { return tokens(p).map(function (t) { return t.w; }); }

  // concepts turns a query into what must be found: each is a list of
  // alternatives {toks, syn}; a synonym alternative counts a little less.
  function concepts(query, synonyms) {
    var all = tokens(query).map(function (t) { return t.w; });
    var qt = all.filter(function (w) { return !STOP[w]; });
    if (!qt.length) qt = all;
    var groups = (synonyms || []).map(function (g) { return g.map(phraseToks).filter(function (p) { return p.length; }); });
    var used = qt.map(function () { return false; }), out = [];
    function groupAlts(gs, own) {
      var alts = [{ toks: own, syn: false }];
      // A shorter form of the query's own phrase ("smart group" for "smart
      // computer group") counts almost as much as the phrase itself.
      gs.forEach(function (g) {
        g.forEach(function (p) {
          if (p.join(' ') === own.join(' ')) return;
          var near = p.length > 1 && p.length < own.length && p.every(function (w) { return own.indexOf(w) >= 0; });
          alts.push({ toks: p, syn: true, near: near });
        });
      });
      return alts;
    }
    // Multi-word synonym phrases in the query first ("smart computer group").
    groups.forEach(function (g) {
      g.forEach(function (p) {
        if (p.length < 2) return;
        for (var i = 0; i + p.length <= qt.length; i++) {
          var ok = true;
          for (var k = 0; k < p.length; k++) if (used[i + k] || quality(p[k], qt[i + k]) < 0.7 && quality(qt[i + k], p[k]) < 0.7) { ok = false; break; }
          if (!ok) continue;
          for (k = 0; k < p.length; k++) used[i + k] = true;
          var alts = groupAlts([g], p);
          if (qt.slice(i, i + p.length).join(' ') !== p.join(' ')) alts.splice(1, 0, { toks: qt.slice(i, i + p.length), syn: false });
          out.push({ label: p.join(' '), alts: alts });
          return;
        }
      });
    });
    qt.forEach(function (w, i) {
      if (used[i]) return;
      var hit = groups.filter(function (g) {
        return g.some(function (p) { return p.length === 1 && (quality(w, p[0]) >= 0.7 && (w.length >= 4 || w === p[0])); });
      });
      out.push({ label: w, alts: groupAlts(hit, [w]) });
    });
    return out;
  }

  // matchField finds the best alternative of concept c in toks: {q, pos}.
  function matchField(c, toks, cache) {
    var best = { q: 0, pos: [] };
    c.alts.forEach(function (alt) {
      var n = alt.toks.length, factor = alt.syn ? (alt.near ? 0.9 : 0.6) : 1, i, k, q;
      for (i = 0; i + n <= toks.length; i++) {
        q = 1;
        for (k = 0; k < n && q > 0; k++) q = Math.min(q, cached(cache, alt.toks[k], toks[i + k].w));
        q *= factor;
        if (q > best.q) best = { q: q, pos: [], syn: !!alt.syn };
        if (q > 0 && q === best.q) for (k = 0; k < n; k++) best.pos.push(i + k);
      }
      if (n < 2 || best.q > 0) return;
      // A phrase whose words are all there, but not next to each other.
      var pos = [], low = 1;
      for (k = 0; k < n && low > 0; k++) {
        var top = 0, at = [];
        for (i = 0; i < toks.length; i++) {
          q = cached(cache, alt.toks[k], toks[i].w);
          if (q > top) { top = q; at = []; }
          if (q > 0 && q === top) at.push(i);
        }
        low = Math.min(low, top);
        pos = pos.concat(at);
      }
      q = low * factor * 0.6;
      if (q > best.q) best = { q: q, pos: pos, syn: !!alt.syn };
    });
    return best;
  }

  function cached(cache, q, w) {
    var k = q + '\u0000' + w;
    if (!(k in cache)) cache[k] = quality(q, w);
    return cache[k];
  }

  function marksFor(toks, positions, from, to, shift) {
    var seen = {}, out = [];
    positions.forEach(function (i) {
      var t = toks[i];
      if (!t || seen[i] || t.s < from || t.e > to) return;
      seen[i] = true;
      out.push([t.s - from + shift, t.e - from + shift]);
    });
    return out.sort(function (a, b) { return a[0] - b[0]; });
  }

  // snippet cuts about len characters of text around the first match.
  function snippet(text, toks, positions, len) {
    len = len || 180;
    if (!text) return { text: '', marks: [] };
    if (!positions.length) {
      var cut = text.length > len ? text.slice(0, text.lastIndexOf(' ', len) > 40 ? text.lastIndexOf(' ', len) : len) + '…' : text;
      return { text: cut, marks: [] };
    }
    var first = Math.min.apply(null, positions.map(function (i) { return toks[i].s; }));
    var from = Math.max(0, first - 60);
    if (from > 0) { var sp = text.indexOf(' ', from); from = sp >= 0 && sp < first ? sp + 1 : from; }
    var to = Math.min(text.length, from + len);
    if (to < text.length) { var sp2 = text.lastIndexOf(' ', to); if (sp2 > first) to = sp2; }
    var pre = from > 0 ? '…' : '', post = to < text.length ? '…' : '';
    return { text: pre + text.slice(from, to) + post, marks: marksFor(toks, positions, from, to, pre.length) };
  }

  // search ranks the sections of index for query. Every word (or synonym
  // phrase) of the query must match; when no section has them all, the
  // sections with the most matches are returned. At most two sections per
  // article; a match on the article title alone points at the article.
  // GENERIC words (stems) say little about what someone is looking for:
  // "how do I lock a computer" is about "lock". They still rank, but do not
  // make a section a result on their own.
  var GENERIC = {};
  // WEAK words are too common in passing (icon names, menu items) for one
  // mention to answer a search on its own.
  var WEAK = {};
  'lock alert info warning restart'.split(' ').forEach(function (w) { WEAK[w] = true; });
  ('computer device machine endpoint mac pc window maco console ordinode page user ' +
   'use get set make see open click thing way').split(' ').forEach(function (w) { GENERIC[w] = true; });

  function search(index, query, synonyms, limit) {
    if (!index || !String(query || '').trim()) return [];
    var cs = concepts(query, synonyms);
    if (!cs.length) return [];
    cs.forEach(function (c) { c.generic = !!GENERIC[c.label]; });
    var specific = cs.filter(function (c) { return !c.generic; }).length;
    if (!specific) { cs.forEach(function (c) { c.generic = false; }); specific = cs.length; }
    // Most of the meaningful words must match: 1 of 1, 2 of 2, 2 of 3...
    var need = Math.ceil(specific * 2 / 3);
    var cache = {}, scored = [], bestMatched = 0;
    index.docs.forEach(function (d) {
      var score = 0, matched = 0, local = false, hpos = [], bpos = [], allTitle = true;
      var spec = 0, strong = false, bodyHits = 0, rareHit = false;
      cs.forEach(function (c) {
        var t = matchField(c, d.titleToks, cache), hd = matchField(c, d.headingToks, cache), b = matchField(c, d.bodyToks, cache);
        if (t.q < 0.7) allTitle = false;
        if (!(t.q || hd.q || b.q)) return;
        matched++;
        if (!c.generic) {
          spec++;
          if (t.q || hd.q) strong = true;
          bodyHits += b.pos.length;
          // One mention is enough for a word the knowledge base rarely
          // uses ("FileVault", "Notifier") or when the whole query is one
          // specific word, if it is the word itself (not a synonym) and not
          // a WEAK one.
          if (b.q && !b.syn && !WEAK[c.label] && b.pos.some(function (i) {
            return (index.df[d.bodyToks[i].w] || 0) <= 2 || specific === 1;
          })) rareHit = true;
        }
        if (hd.q || b.q) local = true;
        score += Math.max(10 * t.q, 5 * hd.q, b.q) + 3 * hd.q + 0.5 * b.q + 0.05 * Math.min(b.pos.length, 6);
        hpos = hpos.concat(hd.pos); bpos = bpos.concat(b.pos);
      });
      if (!matched || spec < need) return;
      // A lone word mentioned once in passing (an icon called "Lock" in a
      // list) is not an answer: it must be in the title or a heading, or
      // the meaningful words must come up at least twice in the text.
      if (!strong && bodyHits < 2 && !rareHit) return;
      // The whole query is in the article's title: its opening section
      // (What you'll get) comes first.
      if (allTitle && d.order % 1000 === 0 && !d.heading) score += 4;
      if (matched > bestMatched) bestMatched = matched;
      scored.push({ d: d, score: score, matched: matched, local: local, hpos: hpos, bpos: bpos });
    });
    scored = scored.filter(function (s) { return s.matched === bestMatched; });
    scored.sort(function (a, b) { return b.score - a.score || a.d.order - b.d.order; });
    var perArticle = {}, titleOnly = {}, out = [];
    scored.forEach(function (s) {
      var d = s.d;
      if (!s.local) {
        if (titleOnly[d.slug] || perArticle[d.slug]) return;
        titleOnly[d.slug] = true;
        perArticle[d.slug] = (perArticle[d.slug] || 0) + 1;
        var intro = index.docs.filter(function (x) { return x.slug === d.slug; })[0] || d;
        out.push({ slug: d.slug, title: d.title, heading: '', anchor: '', score: s.score,
          snippet: snippet(intro.body, intro.bodyToks, []), headingMarks: [] });
        return;
      }
      if ((perArticle[d.slug] || 0) >= 2) return;
      perArticle[d.slug] = (perArticle[d.slug] || 0) + 1;
      var snip = snippet(d.body, d.bodyToks, s.bpos);
      if (!snip.text) {
        // A heading with no text of its own ("Create a smart group"): show
        // the start of its first step.
        var next = index.docs.filter(function (x) { return x.slug === d.slug && x.order > d.order && x.body; })[0];
        if (next) snip = snippet(next.body, next.bodyToks, []);
      }
      out.push({ slug: d.slug, title: d.title, heading: d.heading, anchor: d.anchor, score: Math.round(s.score * 100) / 100,
        snippet: snip, headingMarks: marksFor(d.headingToks, s.hpos, 0, d.heading.length, 0) });
    });
    return out.slice(0, limit || 12);
  }

  // suggest offers a corrected query: each word that matches nothing is
  // replaced by the most common indexed word within one edit (two for
  // words of 8+ letters), and only when the corrected query finds articles.
  function suggest(index, query, synonyms) {
    if (!index) return [];
    var changed = false;
    var words = tokens(query).map(function (t) {
      if (STOP[t.w] || index.vocab[t.w]) return t.w;
      if (index.words.some(function (w) { return quality(t.w, w) > 0; })) return t.w;
      var max = t.w.length >= 8 ? 2 : 1, best = '', bestN = 0, bestD = max + 1;
      if (t.w.length >= 4) {
        index.words.forEach(function (w) {
          var d = dist(t.w, w, max);
          if (d < bestD || (d === bestD && index.vocab[w] > bestN)) { best = w; bestN = index.vocab[w]; bestD = d; }
        });
      }
      if (best && bestD <= max) { changed = true; return best; }
      return t.w;
    });
    if (!changed) return [];
    var q = words.join(' ');
    return search(index, q, synonyms, 1).length ? [q] : [];
  }

  window.OrdinodeKBSearch = Object.freeze({
    tokens: tokens, strip: strip, anchor: anchor, parseArticle: parseArticle,
    buildIndex: buildIndex, search: search, suggest: suggest, dist: dist, quality: quality
  });
})();
