// The application shell: navigation rail, top bar and the content area pages render in.

import { h, clear } from "../lib/dom.js";
import { store, applyTheme, nextTheme } from "../lib/state.js";
import { can, roleNames, visibleNav } from "../lib/perms.js";
import { initials } from "../lib/format.js";
import { NAV } from "../routes.js";
import { icon, logoMark } from "../components/icons.js";
import { iconButton } from "../components/button.js";
import { statusDot } from "../components/badges.js";
import { tooltip } from "../components/feedback.js";
import { menuButton } from "../components/popover.js";
import { timeRangePicker } from "../components/timepicker.js";
import { globalSearch } from "./globalsearch.js";

const THEME_ICON = { system: "monitor", light: "sun", dark: "moon" };
const THEME_LABEL = { system: "Theme: follow system", light: "Theme: light", dark: "Theme: dark" };

const HEALTH_WORDS = {
  ok: "All systems normal",
  degraded: "Something needs attention",
  down: "Part of the system is down",
  unknown: "Health unknown",
};

// createShell({router, api, onSignOut}) -> {el, main, setCurrent(navId), destroy()}
export function createShell(opts) {
  const { router } = opts;
  const offs = [];

  // Navigation rail
  const navList = h("ul", { class: "nav-list" });
  const navLinks = new Map();

  function buildNav() {
    clear(navList);
    navLinks.clear();
    const me = store.get("me");
    for (const item of visibleNav(NAV, me ? me.permissions : [])) {
      const link = h("a", { class: "nav-item", href: router.href(item.path), title: item.label }, icon(item.icon), h("span", { class: "nav-label" }, item.label));
      navLinks.set(item.id, link);
      navList.appendChild(h("li", null, link));
    }
  }

  const nav = h(
    "nav",
    { class: "nav", "aria-label": "Main" },
    h("a", { class: "nav-brand", href: router.href("/"), "aria-label": "Trailgrep home" }, logoMark(26), h("span", { class: "nav-label" }, "Trailgrep")),
    navList,
    h("div", { class: "nav-foot" }, h("span", null, "Press "), h("kbd", null, "/"), h("span", null, " to search")),
  );

  // Top bar
  const workspace = h("span", { class: "topbar-workspace truncate" });
  const search = globalSearch({ router });
  offs.push(() => search.destroy());

  const picker = timeRangePicker({
    value: store.get("timeRange"),
    onChange: (range) => store.set("timeRange", range),
  });
  offs.push(store.subscribe("timeRange", (range) => picker.setValue(range)));

  const healthLink = h("a", { class: "health-link", href: router.href("/settings/health") });
  function renderHealth() {
    // Only a caller who may read health gets the mark; the page behind it would refuse.
    healthLink.hidden = !can("health:read");
    const health = store.get("health");
    const status = health && health.status ? health.status : "unknown";
    const words = (health && health.summary) || HEALTH_WORDS[status] || HEALTH_WORDS.unknown;
    clear(healthLink);
    healthLink.appendChild(statusDot(status, { label: words, hideLabel: true }));
    const word = status === "ok" ? "Healthy" : status === "unknown" ? "Health" : status === "down" ? "Down" : "Degraded";
    healthLink.appendChild(h("span", { class: "health-word" }, word));
    // The pill leads to Settings, Health. Why it is not "Healthy" is in its name for a
    // screen reader and in a tip that shows on hover and on focus, with what to do.
    const fix = health && health.fix && status !== "ok" ? " " + String(health.fix) : "";
    const reason = String(words).replace(/[.\s]+$/, "") + "." + fix;
    healthLink.classList.toggle("is-trouble", status === "degraded" || status === "down");
    healthLink.setAttribute("aria-label", "System health: " + (status === "ok" || status === "unknown" ? "" : word + ". ") + reason + " Open Health.");
    healthLink.dataset.tip = reason;
    healthLink.removeAttribute("title");
  }
  offs.push(store.subscribe("health", renderHealth));

  const themeButton = iconButton({
    icon: THEME_ICON[store.get("theme")],
    label: THEME_LABEL[store.get("theme")],
    onClick: () => {
      const next = nextTheme(store.get("theme"));
      applyTheme(next);
      store.set("theme", next);
    },
  });
  offs.push(
    store.subscribe("theme", (theme) => {
      clear(themeButton).appendChild(icon(THEME_ICON[theme]));
      themeButton.setAttribute("aria-label", THEME_LABEL[theme]);
      themeButton.title = THEME_LABEL[theme];
    }),
  );

  const avatar = h("span", { class: "avatar", "aria-hidden": "true" });
  const userName = h("span", { class: "user-name truncate" });
  const userButton = h("button", { type: "button", class: "user-button", "aria-label": "Account menu" }, avatar, userName, icon("chevron-down"));
  menuButton(
    userButton,
    () => {
      const me = store.get("me") || {};
      const user = me.user || {};
      const items = [
        { heading: user.email || user.username || user.name || "Signed in" },
        { heading: "Roles: " + roleNames(me) },
        "divider",
        { label: "Account", icon: icon("shield"), href: router.href("/account") },
        { label: "API keys", icon: icon("key"), href: router.href("/settings/api-keys") },
      ];
      if (can("health:read")) items.push({ label: "System health", icon: icon("ok"), href: router.href("/settings/health") });
      items.push({ label: "Component gallery", icon: icon("columns"), href: router.href("/dev/components") });
      if (me.mock && Array.isArray(me.mock.roles)) {
        items.push("divider", { heading: "Demo: view as role" });
        for (const role of me.mock.roles) {
          items.push({ label: role, checked: role === me.mock.role, onSelect: () => opts.onSwitchRole && opts.onSwitchRole(role) });
        }
      }
      items.push("divider", { label: "Sign out", icon: icon("logout"), onSelect: () => opts.onSignOut && opts.onSignOut() });
      return items;
    },
    { label: "Account" },
  );

  function renderMe() {
    const me = store.get("me") || {};
    const user = me.user || {};
    workspace.textContent = (me.workspace && me.workspace.name) || "";
    workspace.title = workspace.textContent;
    const shown = user.name || user.display_name || user.email || user.username || "";
    avatar.textContent = initials(shown);
    userName.textContent = shown;
    buildNav();
    renderHealth();
  }
  offs.push(store.subscribe("me", renderMe));

  const topbar = h(
    "header",
    { class: "topbar" },
    workspace,
    search.el,
    h("div", { class: "topbar-right" }, picker, tooltip(healthLink, () => healthLink.title), themeButton, userButton),
  );

  const main = h("main", { class: "main", id: "main", tabindex: "-1" });
  const el = h("div", { class: "shell" }, nav, topbar, main);

  renderMe();
  renderHealth();

  function setCurrent(navId) {
    for (const [id, link] of navLinks) {
      if (id === navId) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
  }

  // "/" focuses the global search from anywhere that is not a text field.
  const onKey = (event) => {
    if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
    const t = event.target;
    const tag = t && t.tagName ? t.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select" || (t && t.isContentEditable)) return;
    event.preventDefault();
    search.focus();
  };
  globalThis.document.addEventListener("keydown", onKey);
  offs.push(() => globalThis.document.removeEventListener("keydown", onKey));

  return {
    el,
    main,
    setCurrent,
    search,
    destroy() {
      for (const off of offs) off();
    },
  };
}
