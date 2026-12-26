/* Client-side search over the JSON index the build writes (see sitegen/search.py).
   Every query word must match the start of a word in the page. Pages are ranked by how
   many query words hit the title, then by a score that prefers headings over the
   description and the description over body text. */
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

  /* Add the lower-cased haystacks to each page once. */
  function prepare(index) {
    var pages = (index && index.pages) || [];
    pages.forEach(function (page) {
      if (page._t !== undefined) { return; }
      page._t = hay(page.t);
      page._d = hay(page.d);
      page._h = (page.h || []).map(function (heading) { return hay(heading[0]); });
      page._x = " " + (page.x || "") + " ";
    });
    return pages;
  }

  function search(index, query, limit) {
    var words = terms(query);
    if (!words.length) { return []; }
    var results = [];
    prepare(index).forEach(function (page) {
      var score = 0;
      var titleHits = 0;
      var heading = -1;
      for (var i = 0; i < words.length; i += 1) {
        var needle = " " + words[i];
        var gained = 0;
        if (page._t.indexOf(needle) >= 0) {
          titleHits += 1;
          gained += page._t.indexOf(needle + " ") >= 0 ? 140 : 100;
        }
        for (var h = 0; h < page._h.length; h += 1) {
          if (page._h[h].indexOf(needle) >= 0) {
            gained += 30;
            if (heading < 0) { heading = h; }
            break;
          }
        }
        if (page._d.indexOf(needle) >= 0) { gained += 10; }
        if (page._x.indexOf(needle) >= 0) { gained += 3; }
        if (!gained) { return; }  // every word must match somewhere
        score += gained;
      }
      if (String(page.t).toLowerCase() === String(query).trim().toLowerCase()) { score += 500; }
      results.push({ page: page, score: score, titleHits: titleHits,
                     heading: titleHits === words.length ? -1 : heading });
    });
    results.sort(function (a, b) {
      return b.titleHits - a.titleHits || b.score - a.score ||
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

  var api = { search: search, terms: terms, resultUrl: resultUrl, init: init };
  root.SiteKit = root.SiteKit || {};
  root.SiteKit.search = api;
  if (typeof module === "object" && module.exports) { module.exports = api; }
})(typeof window !== "undefined" ? window : globalThis);
