// The top-bar search box. Enter runs the text as a query on the Search page; the list
// under it also offers the entity page for a pasted IP, user or key, and page jumps.

import { h, clear, uid } from "../lib/dom.js";
import { store } from "../lib/state.js";
import { can, visibleNav } from "../lib/perms.js";
import { quickTargets } from "../lib/quicknav.js";
import { NAV } from "../routes.js";
import { icon } from "../components/icons.js";

export function globalSearch(opts) {
  const { router } = opts;
  const listId = uid("gs-list");
  const input = h("input", {
    type: "search",
    placeholder: "Search events, or paste an IP, user or key",
    "aria-label": "Search events",
    role: "combobox",
    "aria-expanded": "false",
    "aria-controls": listId,
    "aria-autocomplete": "list",
    autocomplete: "off",
    spellcheck: "false",
  });
  const list = h("ul", { class: "suggest-list", id: listId, role: "listbox", "aria-label": "Search options", hidden: true });
  const run = h("button", {
    type: "button", class: "composer-go", "aria-label": "Run event search", title: "Run event search",
    onClick: () => {
      const first = quickTargets(input.value, [], store.get("timeRange"), { search: can("query:run"), entity: false })[0];
      if (first) go(first);
      else input.focus();
    },
  }, icon("arrow-up"));
  // Examples fill the input. A broad scan always requires an explicit submit.
  const examples = h("div", { class: "composer-examples", hidden: true },
    [["Events by source", "* | stats count() as events by _type", "chart"],
      ["Errors", "error", "warning"],
      ["Recent events", "* | head 20", "clock"]].map(([label, value, name]) =>
      h("button", { type: "button", class: "composer-example", title: value, onClick: () => {
        input.value = value;
        active = 0;
        input.focus();
        render();
      } }, icon(name), label)),
  );
  const tools = h("div", { class: "composer-tools", hidden: true }, run);
  const bar = h("div", { class: "search-entry" }, icon("search"), input, h("kbd", { "aria-hidden": "true" }, "/"), tools, list);
  const el = h("div", { class: "topbar-search", role: "search" }, bar, examples);

  let targets = [];
  let active = 0;

  // A role that cannot run queries (ingest only) still gets the page jumps.
  function describe() {
    const text = can("query:run") ? "Search events, or paste an IP, user or key" : "Jump to a page";
    input.setAttribute("placeholder", text);
    input.setAttribute("aria-label", can("query:run") ? "Search events" : "Jump to a page");
  }
  describe();
  const offMe = store.subscribe("me", describe);

  function close() {
    list.hidden = true;
    input.setAttribute("aria-expanded", "false");
    input.removeAttribute("aria-activedescendant");
  }

  function go(target) {
    close();
    input.value = "";
    input.blur();
    if (target.kind === "entity") globalThis.window.location.hash = "#" + target.path;
    else router.navigate(target.path, target.query);
  }

  function render() {
    const me = store.get("me");
    const navItems = visibleNav(NAV, me ? me.permissions : []);
    targets = quickTargets(input.value, navItems, store.get("timeRange"), { search: can("query:run"), entity: can("entities:read") });
    clear(list);
    if (targets.length === 0) {
      close();
      return;
    }
    if (active >= targets.length) active = 0;
    targets.forEach((target, i) => {
      const id = listId + "-" + i;
      const row = h("li", { class: "suggest-item", id, role: "option", "aria-selected": String(i === active) }, icon(target.kind === "search" ? "search" : target.kind === "entity" ? "users" : "chevron-right"), h("span", { class: "truncate" }, target.label));
      // pointerdown, not click: the input must not lose focus before we act.
      row.addEventListener("pointerdown", (event) => {
        event.preventDefault();
        go(target);
      });
      list.appendChild(row);
      if (i === active) input.setAttribute("aria-activedescendant", id);
    });
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
  }

  input.addEventListener("input", () => {
    active = 0;
    render();
  });
  input.addEventListener("focus", render);
  input.addEventListener("blur", close);
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" && targets.length) {
      event.preventDefault();
      active = (active + 1) % targets.length;
      render();
    } else if (event.key === "ArrowUp" && targets.length) {
      event.preventDefault();
      active = (active - 1 + targets.length) % targets.length;
      render();
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (targets[active]) go(targets[active]);
    } else if (event.key === "Escape") {
      if (!list.hidden) {
        event.stopPropagation();
        close();
      } else {
        input.blur();
      }
    }
  });

  return {
    el,
    input,
    setHome(home, picker) {
      tools.hidden = !home;
      if (home) tools.insertBefore(picker, run);
      run.hidden = !home;
      examples.hidden = !home;
      active = 0;
      targets = [];
      close();
    },
    focus() {
      input.focus();
      input.select();
    },
    destroy() {
      offMe();
    },
  };
}
