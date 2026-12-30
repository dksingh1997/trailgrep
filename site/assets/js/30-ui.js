/* Page behavior: theme toggle, menus, copy buttons, the table of contents marker and
   blocks that appear as they scroll into view. */
(function (root) {
  "use strict";
  if (typeof document === "undefined") { return; }
  var doc = document;
  var html = doc.documentElement;

  function currentTheme() {
    var chosen = html.getAttribute("data-theme");
    if (chosen === "light" || chosen === "dark") { return chosen; }
    return root.matchMedia && root.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function initTheme() {
    Array.prototype.forEach.call(doc.querySelectorAll(".theme-toggle"), function (button) {
      function label() {
        button.setAttribute("aria-label", "Switch to " + (currentTheme() === "dark" ? "light" : "dark") + " theme");
      }
      label();
      button.addEventListener("click", function () {
        var next = currentTheme() === "dark" ? "light" : "dark";
        html.setAttribute("data-theme", next);
        try { root.localStorage.setItem("theme", next); } catch (error) { /* private mode */ }
        label();
      });
    });
  }

  function initToggle(buttonSelector, targetId) {
    var button = doc.querySelector(buttonSelector);
    var target = doc.getElementById(targetId);
    if (!button || !target) { return; }
    button.addEventListener("click", function () {
      var open = target.classList.toggle("is-open");
      button.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  function copyText(text) {
    if (root.navigator && root.navigator.clipboard && root.navigator.clipboard.writeText) {
      return root.navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var area = doc.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      doc.body.appendChild(area);
      area.select();
      var ok = false;
      try { ok = doc.execCommand("copy"); } catch (error) { ok = false; }
      doc.body.removeChild(area);
      if (ok) { resolve(); } else { reject(new Error("copy failed")); }
    });
  }

  function initCopy() {
    Array.prototype.forEach.call(doc.querySelectorAll(".code"), function (block) {
      var bar = block.querySelector(".code-bar");
      var code = block.querySelector("pre > code");
      if (!bar || !code) { return; }
      var button = doc.createElement("button");
      button.type = "button";
      button.className = "copy-btn";
      button.textContent = "Copy";
      button.setAttribute("aria-label", "Copy code to clipboard");
      button.addEventListener("click", function () {
        copyText(code.textContent).then(function () {
          button.textContent = "Copied";
        }, function () {
          button.textContent = "Press Ctrl+C";
        }).then(function () {
          root.setTimeout(function () { button.textContent = "Copy"; }, 1600);
        });
      });
      bar.appendChild(button);
    });
  }

  /* Mark the table-of-contents entry for the section being read. */
  function initToc() {
    var links = doc.querySelectorAll(".toc a");
    if (!links.length || !("IntersectionObserver" in root)) { return; }
    var byId = {};
    var headings = [];
    Array.prototype.forEach.call(links, function (link) {
      var id = decodeURIComponent(link.getAttribute("href").slice(1));
      var heading = doc.getElementById(id);
      if (heading) { byId[id] = link; headings.push(heading); }
    });
    var visible = {};
    var observer = new root.IntersectionObserver(function (entries) {
      entries.forEach(function (entry) { visible[entry.target.id] = entry.isIntersecting; });
      var current = null;
      for (var i = 0; i < headings.length; i += 1) {
        if (visible[headings[i].id]) { current = headings[i].id; break; }
      }
      if (!current) { return; }
      Array.prototype.forEach.call(links, function (link) { link.classList.remove("is-active"); });
      byId[current].classList.add("is-active");
    }, { rootMargin: "-64px 0px -60% 0px" });
    headings.forEach(function (heading) { observer.observe(heading); });
  }

  /* Reveal blocks marked `data-reveal` once, as they scroll into view. What is already
     on screen is marked before the start state is switched on, so nothing flashes. */
  function initReveal() {
    var blocks = doc.querySelectorAll("[data-reveal]");
    if (!blocks.length || !("IntersectionObserver" in root)) { return; }
    if (root.matchMedia && root.matchMedia("(prefers-reduced-motion: reduce)").matches) { return; }
    var height = root.innerHeight || html.clientHeight;
    var waiting = [];
    Array.prototype.forEach.call(blocks, function (block) {
      if (block.getBoundingClientRect().top < height) {
        block.classList.add("is-revealed");
      } else {
        waiting.push(block);
      }
    });
    html.classList.add("reveal");
    var observer = new root.IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) { return; }
        entry.target.classList.add("is-revealed");
        observer.unobserve(entry.target);
      });
    }, { rootMargin: "0px 0px -10% 0px" });
    waiting.forEach(function (block) { observer.observe(block); });
    /* An observer reports only when the browser paints. Where painting is paused (a
       background tab, an embedded preview) this slow timer makes the same check, and it
       stops once nothing is left to show. */
    var timer = root.setInterval(function () {
      var limit = (root.innerHeight || html.clientHeight) * 0.9;
      waiting = waiting.filter(function (block) {
        if (block.classList.contains("is-revealed")) { return false; }
        if (block.getBoundingClientRect().top >= limit) { return true; }
        block.classList.add("is-revealed");
        observer.unobserve(block);
        return false;
      });
      if (!waiting.length) { root.clearInterval(timer); }
    }, 400);
  }

  function start() {
    initTheme();
    initToggle(".nav-toggle", "site-nav");
    initToggle(".docs-nav-toggle", "docs-sidebar");
    if (root.SiteKit && root.SiteKit.highlight) { root.SiteKit.highlight.apply(doc); }
    initCopy();
    initToc();
    initReveal();
    if (root.SiteKit && root.SiteKit.search) { root.SiteKit.search.init(doc); }
  }

  if (doc.readyState === "loading") { doc.addEventListener("DOMContentLoaded", start); } else { start(); }
})(typeof window !== "undefined" ? window : globalThis);
