/* Client-side search over the JSON index the build writes (see sitegen/search.py).
   A query word matches the start of a word in the page. A question can be typed as it is
   asked: words that name no subject ("how", "do", "the") are left out when the query has
   other words, and a word in another form ("crashes", "stored", "writing") also matches
   its other forms as whole words. Every word that is left must match somewhere, except
   that a page may miss one word of a query of three or more, which costs it a title hit.
   Pages are ranked by how many query words hit the title, then by a score that prefers
   headings over the description, the description over body text, the word as typed over
   another form of it, a title word that few titles have, and a title the query covers
   whole. */
(function (root) {
  "use strict";

  function hay(text) {
    var lower = String(text || "").toLowerCase();
    return " " + lower.replace(/[^a-z0-9_.:\-\/]+/g, " ") + " " + lower.replace(/[^a-z0-9]+/g, " ") + " ";
  }

  function terms(query) {
    return String(query || "").toLowerCase().split(/\s+/).map(function (term) {
      return term.replace(/^[^a-z0-9_]+|[^a-z0-9_]+$/g, "");
    }).filter(function (term) { return term.length > 0; });
  }

  var FILLER = {};
  ("a about am an and any are as at be been being but by can could did do does doing for " +
   "from had has have how i if in into is it its many me much my of on or our should so " +
   "some than that the their them then there these they this those to up us was we were " +
   "what when where which who whom why will with would you your").split(" ")
    .forEach(function (word) { FILLER[word] = true; });
  var VERB = ["", "s", "es", "e", "ed", "ing", "ion", "ions"];

  /* The words of a query that are searched: all of them, without the filler words when
     other words are left. "where" alone is still searched as "where". */
  function asked(query) {
    var all = terms(query);
    var kept = all.filter(function (word) { return !FILLER[word]; });
    return kept.length ? kept : all;
  }

  /* "runn", what is left of "running", is "run". */
  function single(base) {
    var last = base.charAt(base.length - 1);
    return base.length > 3 && last === base.charAt(base.length - 2) && "bdgmnprt".indexOf(last) >= 0 ?
      base.slice(0, -1) : base;
  }

  /* The other forms of a query word that is inflected, to match as whole words: "crashes"
     also asks for "crash", "crashed" and "crashing". A word in its base form has few or
     none, because a query word already matches the start of its longer forms. Names with
     digits, dots or underscores are left as they are. */
  function forms(word) {
    var match;
    var base = null;
    var endings = VERB;
    if (!/^[a-z]{4,}$/.test(word)) { return []; }
    if ((match = /^(.{3,})ies$/.exec(word))) {
      return [match[1] + "y", match[1] + "ied", match[1] + "ying"];
    }
    if ((match = /^(.{2,}(?:s|x|z|ch|sh))es$/.exec(word))) { base = match[1]; }
    else if (/[^su]s$/.test(word) && !/is$/.test(word)) { return [word.slice(0, -1)]; }
    else if ((match = /^(.{4,})ing$/.exec(word))) { base = single(match[1]); }
    else if ((match = /^(.{4,})ed$/.exec(word))) { base = single(match[1]); }
    else if ((match = /^(.{4,})ions?$/.exec(word))) { base = match[1]; }
    else if ((match = /^(.{4,})e$/.exec(word))) { base = match[1]; endings = ["ing", "ion", "ions"]; }
    if (base === null) { return []; }
    return endings.map(function (ending) { return base + ending; })
      .filter(function (form) { return form !== word; });
  }

  /* 2 when the text has a word that starts with the query word, 1 when it has one of the
     word's other forms, 0 when it has neither. */
  function found(text, word) {
    if (text.indexOf(word.needle) >= 0) { return 2; }
    for (var i = 0; i < word.forms.length; i += 1) {
      if (text.indexOf(word.forms[i]) >= 0) { return 1; }
    }
    return 0;
  }

  /* Add the lower-cased haystacks to each page once. */
  function prepare(index) {
    var pages = (index && index.pages) || [];
    pages.forEach(function (page) {
      if (page._t !== undefined) { return; }
      page._t = hay(page.t);
      page._d = hay(page.d);
      page._h = (page.h || []).map(function (heading) { return hay(heading[0]); });
      page._x = " " + (page.x || "") + " ";
      page._w = String(page.t || "").toLowerCase().split(/[^a-z0-9]+/).filter(function (word) {
        return word.length > 1 && !FILLER[word];
      });
    });
    return pages;
  }

  /* True when every word of the page's title is one the query asks for. */
  function covers(page, words) {
    if (!page._w.length) { return false; }
    return page._w.every(function (titleWord) {
      return words.some(function (word) {
        return titleWord.indexOf(word.text) === 0 || word.forms.indexOf(" " + titleWord + " ") >= 0;
      });
    });
  }

  function search(index, query, limit) {
    var words = asked(query).map(function (word) {
      return { text: word, needle: " " + word,
               forms: forms(word).map(function (form) { return " " + form + " "; }) };
    });
    if (!words.length) { return []; }
    var spare = words.length >= 3 ? 1 : 0;  // a question of three words may miss one
    var results = [];
    var pages = prepare(index);
    words.forEach(function (word) {  // a word that few titles have says more about a page
      var titles = 0;
      pages.forEach(function (page) { if (found(page._t, word)) { titles += 1; } });
      word.rare = titles ? Math.round(120 / titles) : 0;
    });
    pages.forEach(function (page) {
      var score = 0;
      var titleHits = 0;
      var heading = -1;
      var missed = 0;
      for (var i = 0; i < words.length; i += 1) {
        var word = words[i];
        var gained = 0;
        var inTitle = found(page._t, word);
        if (inTitle) {
          titleHits += 1;
          gained += (inTitle === 1 ? 60 : page._t.indexOf(word.needle + " ") >= 0 ? 140 : 100) + word.rare;
        }
        var best = 0;  // the word itself in a heading counts twice what another form does
        var at = -1;
        for (var h = 0; h < page._h.length && best < 2; h += 1) {
          var kind = found(page._h[h], word);
          if (kind > best) { best = kind; at = h; }
        }
        if (best) {
          gained += best === 2 ? 30 : 15;
          if (heading < 0) { heading = at; }
        }
        var inText = found(page._d, word);
        if (inText) { gained += inText === 2 ? 10 : 5; }
        inText = found(page._x, word);
        if (inText) { gained += inText === 2 ? 3 : 1; }
        if (!gained) {
          missed += 1;
          if (missed > spare) { return; }  // every word must match somewhere
        }
        score += gained;
      }
      if (titleHits && covers(page, words)) { score += 60; }
      if (String(page.t).toLowerCase() === String(query).trim().toLowerCase()) { score += 500; }
      results.push({ page: page, score: score, titleHits: titleHits, rank: titleHits - missed,
                     heading: titleHits === words.length ? -1 : heading });
    });
    results.sort(function (a, b) {
      return b.rank - a.rank || b.score - a.score ||
        a.page.t.length - b.page.t.length || (a.page.t < b.page.t ? -1 : a.page.t > b.page.t ? 1 : 0);
    });
    return results.slice(0, limit || 12);
  }

  /* The href for a result. `rootPrefix` is data-root on <html>; a prefix that starts
     with "." means the site is being read from disk, where folders need index.html. */
  function resultUrl(rootPrefix, result) {
    var path = result.page.u;
    if (rootPrefix.charAt(0) === "." && (path === "" || path.charAt(path.length - 1) === "/")) {
      path += "index.html";
    }
    var anchor = result.heading >= 0 ? "#" + result.page.h[result.heading][1] : "";
    return rootPrefix + path + anchor;
  }

  function init(doc) {
    var dialog = doc.getElementById("search-dialog");
    var input = doc.getElementById("search-input");
    var list = doc.getElementById("search-results");
    var status = doc.getElementById("search-status");
    if (!dialog || !input || !list || typeof dialog.showModal !== "function") { return; }
    var html = doc.documentElement;
    var rootPrefix = html.getAttribute("data-root") || "/";
    var index = null;
    var loading = null;
    var active = -1;

    function load() {
      if (index) { return Promise.resolve(index); }
      if (root.__searchIndex) { index = root.__searchIndex; return Promise.resolve(index); }
      if (!loading) {
        loading = fetch(html.getAttribute("data-search-index")).then(function (response) {
          if (!response.ok) { throw new Error("HTTP " + response.status); }
          return response.json();
        }).then(function (data) { index = data; return data; });
      }
      return loading;
    }

    function setActive(position) {
      var links = list.querySelectorAll("a");
      if (!links.length) { active = -1; return; }
      active = (position + links.length) % links.length;
      Array.prototype.forEach.call(links, function (link, i) {
        link.classList.toggle("is-active", i === active);
      });
      links[active].scrollIntoView({ block: "nearest" });
    }

    function render() {
      var query = input.value;
      list.textContent = "";
      active = -1;
      if (!terms(query).length) { status.textContent = ""; return; }
      if (!index) { status.textContent = "Loading the search index"; return; }
      var results = search(index, query, 12);
      status.textContent = results.length === 0 ? "No pages match." :
        results.length + (results.length === 1 ? " result" : " results");
      results.forEach(function (result) {
        var item = doc.createElement("li");
        var link = doc.createElement("a");
        var title = doc.createElement("span");
        var meta = doc.createElement("span");
        var section = doc.createElement("span");
        link.href = resultUrl(rootPrefix, result);
        title.className = "result-title";
        title.textContent = result.page.t;
        meta.className = "result-meta";
        section.className = "result-section";
        section.textContent = result.page.s || "";
        meta.appendChild(section);
        var detail = result.heading >= 0 ? result.page.h[result.heading][0] : result.page.d;
        if (detail) { meta.appendChild(doc.createTextNode((result.page.s ? " \u00b7 " : "") + detail)); }
        link.appendChild(title);
        link.appendChild(meta);
        item.appendChild(link);
        list.appendChild(item);
      });
      if (results.length) { setActive(0); }
    }

    function open() {
      if (dialog.open) { return; }
      dialog.showModal();
      input.focus();
      input.select();
      load().then(render, function () {
        status.textContent = "The search index could not be loaded.";
      });
    }

    Array.prototype.forEach.call(doc.querySelectorAll(".search-open"), function (button) {
      button.addEventListener("click", open);
    });
    input.addEventListener("input", render);
    input.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown") { event.preventDefault(); setActive(active + 1); }
      else if (event.key === "ArrowUp") { event.preventDefault(); setActive(active - 1); }
      else if (event.key === "Enter") {
        event.preventDefault();
        var links = list.querySelectorAll("a");
        if (links.length) { root.location.href = links[Math.max(active, 0)].href; }
      }
    });
    dialog.addEventListener("click", function (event) {
      if (event.target === dialog) { dialog.close(); }  // a click on the backdrop
    });
    doc.addEventListener("keydown", function (event) {
      var target = event.target;
      var typing = target && (target.isContentEditable ||
        /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName || ""));
      var slash = event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && !typing;
      var commandK = (event.key === "k" || event.key === "K") && (event.ctrlKey || event.metaKey);
      if (slash || commandK) { event.preventDefault(); open(); }
    });
  }

  var api = { search: search, terms: terms, asked: asked, forms: forms, resultUrl: resultUrl,
              init: init };
  root.SiteKit = root.SiteKit || {};
  root.SiteKit.search = api;
  if (typeof module === "object" && module.exports) { module.exports = api; }
})(typeof window !== "undefined" ? window : globalThis);
