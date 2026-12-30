/* Client-side search over the JSON index the build writes (see sitegen/search.py).
   A query word matches the start of a word in the page. A question can be typed as it is
   asked: words that name no subject ("how", "do", "the") are left out when the query has
   other words, and a word in another form ("crashes", "stored", "writing") also matches
   its other forms as whole words. Every word that is left must match somewhere, except
   that a page may miss one word of a query of three or more.

   Pages are ranked by one score. Each searched word counts where the page is most about
   it: in its title or its address, else in the folder it is in, else in its headings, its
   description and its text. A word that few pages have counts for more than one that most
   have, so "cloudtrail" decides before "logs" does. A page whose title the question
   covers whole comes before one whose longer title only contains the words, and a title
   that has the question as it was typed, question words included, before both: that is
   what puts "What is SIEM?" first for "what is a SIEM", where the word "siem" alone is in
   the title of forty pages. */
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

  // Without a prototype: "constructor" is a word like any other, not a filler word.
  var FILLER = Object.create(null);
  ("a about am an and any are as at be been being but by can could did do does doing for " +
   "from had has have how i if in into is it its many me much my of on or our should so " +
   "some than that the their them then there these they this those to up us was we were " +
   "what when where which who whom why will with would you your " +
   "between difference differences during per through via within without " +
   "explain find get know mean means need please see show tell want").split(" ")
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
    // A short word has only its "-ing" form and back: "tune" and "tuning", "size" and
    // "sizing". "-ion" would make "notion" of "note", and "string" is no form of "stre".
    else if ((match = /^(.{3})ing$/.exec(word)) && /[aeiouy]/.test(match[1])) {
      return [match[1] + "e", match[1] + "es", match[1] + "ed"];
    }
    else if ((match = /^(.{3})e$/.exec(word))) { return [match[1] + "ing"]; }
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

  /* What one query word is worth on a page, by where it is found. The page's names (its
     title and its address) say what it is about. The three values are close on purpose: a
     name that has the word in any form is about it, and the lower ones only put the word
     as it was typed first. Each is above what a page can collect without a name (46), so
     a page named for a word comes before one that mentions it in every other place. */
  var NAME = 100;        // the word as typed, or its plural, is a word of the title or the address
  var NAME_START = 80;   // a longer word of a name starts with it ("detect" in "Detections")
  var NAME_FORM = 70;    // a name has another form of it ("writing" for "write")
  /* A folder above the page in its address ("ingestion" of "docs/ingestion/sources/okta/")
     says where the page belongs: that share of what its own names are worth. Half is
     enough to put the pages of a section before articles that mention its subject, and
     too little to pass a page that has the word in its own name. */
  var FOLDER = 0.5;
  /* Without a name, the places that mention the word add up: a heading says that the page
     has a part about it, the description that the part matters, the text only that the
     word is there. Each place is worth more than all the places after it together, so a
     heading decides before the description and the description before the text; another
     form of the word is worth about two thirds of the word as typed. */
  var HEADING = 30;
  var HEADING_FORM = 20;
  var DESCRIPTION = 12;
  var DESCRIPTION_FORM = 8;
  var BODY = 4;
  var BODY_FORM = 2;
  /* A title that the query covers whole is worth one more hit in a name; one that it
     covers in part, that part of it. This is what puts "AWS CloudTrail" before a long
     title that ends in "with AWS CloudTrail" for the query "cloudtrail". An address whose
     own name is the query, "docs/admin/mfa/" for "mfa", counts as a title covered whole. */
  var COVER = 100;
  /* A title that has the question as it was typed, question words included, or an address
     that is the question: "what is siem" for the page "What is SIEM? ...". Worth one more
     hit in a name for every word that is searched. A title that has all the searched words
     one after the other in the order they were typed, "test rule" in "Testing rules",
     counts by the share of the title that those words are, so a long title that only
     contains the question does not come before the page that is named for its subject. A
     title of two words or more that the question has whole and asks more than, as "rotate
     api keys" has "API keys", counts for its own words. */
  var PHRASE = 100;
  /* A heading or a description that has the whole question counts less than a title that
     has it: the page has a part about the question, it is not named for it. Both together
     count as a title does. Less than this, and a page with the words scattered over its
     title would come before the page with a section that is the question. */
  var PART_PHRASE = 80;
  var EXACT = 1000;      // the title is the query: nothing may come before that page
  /* A question is searched by its first words. Every word costs a pass over the text of
     every page, so a page of text pasted into the box would hold the browser for seconds
     at each key; a question that someone types has fewer words than this once the filler
     words are left out. */
  var MAX_SEARCHED = 12;

  /* The little words that join the words of a question or of a title, which a reader adds
     and leaves out freely. They are left out when the two are compared as they were
     written: "what is a SIEM" asks for the page "What is SIEM?", and "backup restore" for
     "Backup and restore". The other words stay: "metrics" and "alerts" are not next to each
     other in "SOC metrics that explain why alerts wait". */
  var LITTLE = Object.create(null);
  "a an and as at by for from in into of on or the to with".split(" ")
    .forEach(function (word) { LITTLE[word] = true; });

  function nameWords(text) {
    return String(text || "").toLowerCase().split(/[^a-z0-9]+/).filter(function (word) {
      return word.length > 1 && !FILLER[word];
    });
  }

  /* The words of a text in their order, without the little words and the punctuation. */
  function inOrder(text) {
    return String(text || "").toLowerCase().split(/[^a-z0-9]+/).filter(function (word) {
      return word.length > 0 && !LITTLE[word];
    });
  }

  /* Add the lower-cased haystacks to each page once. */
  function prepare(index) {
    var pages = (index && index.pages) || [];
    pages.forEach(function (page) {
      if (page._t !== undefined) { return; }
      // The own name of a page in its address is the last part of the path, "what-is-siem"
      // of "docs/siem/what-is-siem/"; the parts before it are the folders it is in.
      var parts = String(page.u || "").split("/").filter(function (part) { return part.length > 0; });
      var name = parts.length ? parts[parts.length - 1] : "";
      page._t = hay(page.t);
      page._a = hay(name.replace(/[^a-z0-9]+/gi, " "));
      page._f = hay(parts.slice(0, -1).join(" ").replace(/[^a-z0-9]+/gi, " "));
      page._d = hay(page.d);
      page._h = (page.h || []).map(function (heading) { return hay(heading[0]); });
      page._x = " " + (page.x || "") + " ";
      page._w = nameWords(page.t);
      page._n = nameWords(name);
      // The title, the headings and the description as they read, as lists of words to
      // hold against the words that are searched and as text to hold against the question.
      page._to = inOrder(page.t);
      page._ho = (page.h || []).map(function (heading) { return inOrder(heading[0]); });
      page._do = inOrder(page.d);
      page._tp = " " + page._to.join(" ") + " ";
      page._ap = " " + inOrder(name).join(" ") + " ";
      page._hp = page._ho.map(function (list) { return " " + list.join(" ") + " "; });
      page._dp = " " + page._do.join(" ") + " ";
    });
    return pages;
  }

  /* The share of a word of a page that a query word asks for: 1 when it is the word or
     another form of it, the share of its letters when the query has only its start
     ("back" is half of "backfill"), 0 when it is another word. */
  function shareOf(pageWord, word) {
    return pageWord === word.text + "s" || word.forms.indexOf(" " + pageWord + " ") >= 0 ? 1 :
      pageWord.indexOf(word.text) === 0 ? word.text.length / pageWord.length : 0;
  }

  /* The share of a name that the query asks for: 1 when it asks for every word of it. */
  function covered(nameOf, words) {
    if (!nameOf.length) { return 0; }
    var total = 0;
    nameOf.forEach(function (nameWord) {
      var best = 0;
      words.forEach(function (word) { best = Math.max(best, shareOf(nameWord, word)); });
      total += best;
    });
    return total / nameOf.length;
  }

  /* How many of the searched words, in the order they were typed, some words of a name, a
     heading or a description are, one after the other: 2 for "api key" in "API keys", and
     for "test rule" in "Testing rules". */
  function together(pageWords, words) {
    var best = { from: 0, length: 0 };
    for (var at = 0; at < pageWords.length; at += 1) {
      for (var i = 0; i < words.length && words.length - i > best.length; i += 1) {
        var length = 0;
        while (i + length < words.length && at + length < pageWords.length &&
               shareOf(pageWords[at + length], words[i + length]) > 0) { length += 1; }
        if (length > best.length) { best = { from: i, length: length }; }
      }
    }
    return best;
  }

  /* What a hit of kind 2 (the word) or 1 (another form) is worth in a name. */
  function inName(text, word) {
    var kind = found(text, word);
    if (!kind) { return 0; }
    return kind === 1 ? NAME_FORM :
      text.indexOf(word.needle + " ") >= 0 || text.indexOf(word.needle + "s ") >= 0 ? NAME : NAME_START;
  }

  function search(index, query, limit) {
    var words = asked(query).slice(0, MAX_SEARCHED).map(function (word) {
      return { text: word, needle: " " + word,
               forms: forms(word).map(function (form) { return " " + form + " "; }) };
    });
    if (!words.length) { return []; }
    var spare = words.length >= 3 ? 1 : 0;  // a question of three words may miss one
    var pages = prepare(index);
    var typed = inOrder(query).join(" ");
    var isPhrase = typed.indexOf(" ") > 0;  // a question of one word is no phrase
    // The question was typed with words that are not searched: a title that has it with
    // those words, "What is SIEM?" for "what is a siem", is the question.
    var isQuestion = typed.split(" ").length > words.length;
    var hits = [];
    // Where each word is found on each page, and on how many pages it is found at all.
    words.forEach(function (word) { word.pages = 0; });
    pages.forEach(function (page) {
      var row = [];
      for (var i = 0; i < words.length; i += 1) {
        var word = words[i];
        var best = 0;  // the word itself in a heading counts more than another form
        var at = -1;
        for (var h = 0; h < page._h.length && best < 2; h += 1) {
          var kind = found(page._h[h], word);
          if (kind > best) { best = kind; at = h; }
        }
        var text = found(page._d, word);
        var body = found(page._x, word);
        var own = inName(page._a, word);
        var hit = { name: Math.max(inName(page._t, word), own), own: own > 0,
                    folder: FOLDER * inName(page._f, word), at: at };
        hit.worth = Math.max(hit.name, hit.folder,
                             (best === 2 ? HEADING : best === 1 ? HEADING_FORM : 0) +
                             (text === 2 ? DESCRIPTION : text === 1 ? DESCRIPTION_FORM : 0) +
                             (body === 2 ? BODY : body === 1 ? BODY_FORM : 0));
        if (hit.worth) { word.pages += 1; }
        row.push(hit);
      }
      hits.push(row);
    });
    // A word that few pages have says more about a page than one that most have: "logs"
    // and "search" are on nearly every page, "cloudtrail" on a few. This is the usual
    // inverse document frequency; the half and the one keep it above zero for a word that
    // every page has.
    var weightOfAll = 0;
    words.forEach(function (word) {
      word.rare = word.pages ?
        Math.log((pages.length - word.pages + 0.5) / (word.pages + 0.5) + 1) : 0;
      weightOfAll += word.rare;
    });
    var results = [];
    pages.forEach(function (page, number) {
      var row = hits[number];
      var score = 0;
      var named = 0;        // how many words the title or the own name of the page has
      var weightNamed = 0;  // the weight of the words that any name of the page has
      var heading = -1;
      var missed = 0;
      var i;
      for (i = 0; i < words.length; i += 1) {
        var hit = row[i];
        if (!hit.worth) {
          missed += 1;
          if (missed > spare) { return; }  // every word must match somewhere
          continue;
        }
        if (hit.name) { named += 1; }
        if (hit.name || hit.folder) { weightNamed += words[i].rare; }
        if (heading < 0 && hit.at >= 0) { heading = hit.at; }
        score += hit.worth * words[i].rare;
      }
      if (named) {
        // An address whose own name the question asks for whole, "mfa" of "docs/admin/mfa/",
        // counts as a title that it covers whole.
        score += COVER * weightNamed *
          (covered(page._n, words) === 1 ? 1 : covered(page._w, words));
      }
      var phrase = 0;  // the share of the question that the page has as it was typed
      if (isPhrase && named && isQuestion &&
          (page._tp.indexOf(" " + typed) >= 0 || page._ap === " " + typed + " ")) {
        phrase = 1;
      } else if (words.length > 1 && named) {
        var run = together(page._to, words);
        if (run.length > 1 && run.length === words.length) {
          // The searched words are in the title in their order: they count by the share
          // of the title that they are, all of "Testing rules" for "test rule" and less
          // than half of "Who created a service account key? Check Google SecOps" for
          // "create a service account".
          phrase = covered(page._n, words) === 1 ? 1 : covered(page._w, words);
        } else if (run.length > 1 && run.length === page._to.length) {
          // The question asks for more than the title names: the title counts for its own
          // words, "API keys" for two of the three words of "rotate api keys".
          var weightRun = 0;
          for (i = run.from; i < run.from + run.length; i += 1) { weightRun += words[i].rare; }
          phrase = weightRun / weightOfAll;
        }
      }
      if (PHRASE * phrase < PART_PHRASE && (isPhrase || words.length > 1)) {
        var whole = words.length > 1 ? words.length : -1;
        var parts = 0;  // the description and the headings that have the question
        if ((isPhrase && page._dp.indexOf(" " + typed) >= 0) ||
            together(page._do, words).length === whole) {
          parts += 1;
        }
        for (i = 0; i < page._hp.length; i += 1) {
          if ((isPhrase && page._hp[i].indexOf(" " + typed) >= 0) ||
              together(page._ho[i], words).length === whole) {
            parts += 1;
            heading = i;
            break;
          }
        }
        phrase = Math.max(phrase, Math.min(1, parts * PART_PHRASE / PHRASE));
      }
      score += PHRASE * weightOfAll * phrase;
      if (String(page.t).toLowerCase() === String(query).trim().toLowerCase()) { score += EXACT; }
      results.push({ page: page, score: score, titleHits: named,
                     heading: named === words.length ? -1 : heading });
    });
    results.sort(function (a, b) {
      return b.score - a.score ||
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
