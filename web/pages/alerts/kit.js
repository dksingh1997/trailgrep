// Small parts the analyst pages share: Alerts, Cases, Detections, Entities, Dashboards
// and Library. Everything here follows the API as the server answers it:
//
//   lists      {"items": [...], "next": cursor}      (no total is relied on)
//   errors     {"error": {"code", "message", ...extra fields flat}}
//
// so an extra field of an error is read with errInfo(err, "field"), which looks on the
// error itself and, for older clients, under err.details.

import { h, uid } from "../../lib/dom.js";
import { formatAge } from "../../lib/format.js";
import { roleNames } from "../../lib/perms.js";
import { formatDateTime } from "../../lib/time.js";
import { badge, button, errorPanel, skeleton, toast } from "../../components/index.js";

export const ENTITY_KINDS = Object.freeze(["user", "ip", "host", "access_key", "domain", "hash", "resource"]);
export const ENTITY_KIND_LABELS = Object.freeze({ user: "User", ip: "IP address", host: "Host", access_key: "Access key", domain: "Domain", hash: "Hash", resource: "Resource" });

// An extra field of an API error: err.field, err.needs, err.tests, err.references...
export function errInfo(err, name) {
  if (!err) return undefined;
  if (err[name] !== undefined && err[name] !== null) return err[name];
  return err.details && err.details[name] !== undefined ? err.details[name] : undefined;
}

export function isForbidden(err) {
  return Boolean(err) && (err.status === 403 || err.code === "forbidden");
}

export function isNotFound(err) {
  return Boolean(err) && (err.status === 404 || err.code === "not_found");
}

// What a page shows when the caller's role does not include it. `needs` is one
// permission or a list; the sentence names it so the caller knows what to ask for.
export function noAccess(ctx, opts) {
  const o = opts || {};
  const needs = [].concat(o.needs || []).filter(Boolean);
  const me = ctx.store ? ctx.store.get("me") : null;
  return errorPanel({
    what: "Your role cannot " + (o.what || "open this"),
    why: (needs.length ? "It needs the permission " + needs.join(" or ") + ". " : "") + "Your roles (" + roleNames(me) + ") do not include it.",
    fix: "Ask an administrator to add a role with that permission under Settings, Users and roles.",
    action: o.action || { label: "Go to Home", href: ctx.href("/") },
  });
}

// The panel for a request that failed: no access, not found, or the error with a retry.
export function loadFailure(ctx, opts) {
  const o = opts || {};
  const err = o.error;
  if (isForbidden(err)) return noAccess(ctx, { what: o.forbidden || "see this", needs: errInfo(err, "needs") || o.needs, action: o.action });
  if (isNotFound(err) && o.missing) {
    return errorPanel({ what: o.missing.what, why: err.message, fix: o.missing.fix, action: o.missing.action });
  }
  return errorPanel({ what: o.what, error: err, onRetry: o.onRetry });
}

// The top of a page: optional trail of links, the title, a line under it, actions.
export function pageHead(opts) {
  const o = opts || {};
  const crumbs = (o.crumbs || []).filter(Boolean);
  const trail = crumbs.length
    ? h("nav", { class: "alerts-kit-crumbs", "aria-label": "Breadcrumb" }, h("ol", null, crumbs.map((c) => h("li", null, c.href ? h("a", { href: c.href }, c.label) : h("span", { "aria-current": "page" }, c.label)))))
    : null;
  const title = h("h1", null, o.title);
  const sub = h("p", { class: "alerts-kit-sub" }, o.subtitle || "");
  sub.hidden = !o.subtitle;
  const actions = h("div", { class: "page-actions" }, o.actions || null);
  const el = h("div", { class: "page-head alerts-kit-head" }, h("div", { class: "alerts-kit-head-text" }, trail, title, sub), actions);
  el.setTitle = (text) => {
    title.textContent = text;
  };
  el.setSubtitle = (text) => {
    sub.textContent = text || "";
    sub.hidden = !text;
  };
  el.setActions = (...nodes) => {
    actions.replaceChildren(...nodes.filter(Boolean));
  };
  return el;
}

// A region whose content is a skeleton, an error or the data. On reload the old content
// stays and is dimmed (web/README.md, "Accessibility").
export function stateSlot(opts) {
  const o = opts || {};
  const el = h("div", { class: "alerts-kit-slot" + (o.class ? " " + o.class : "") });
  let filled = false;
  el.loading = (kind) => {
    if (filled) {
      el.classList.add("is-stale");
      el.setAttribute("aria-busy", "true");
      return;
    }
    el.replaceChildren(skeleton(Object.assign({ kind: "table", rows: 6 }, kind || o.skeleton || {})));
  };
  el.show = (...nodes) => {
    filled = true;
    el.classList.remove("is-stale");
    el.removeAttribute("aria-busy");
    el.replaceChildren(...nodes.filter(Boolean));
  };
  el.fail = (node) => {
    filled = false;
    el.classList.remove("is-stale");
    el.removeAttribute("aria-busy");
    el.replaceChildren(node);
  };
  return el;
}

// <time> showing "3 hours ago" with the exact time in the title.
export function timeAgo(iso, opts) {
  if (!iso) return h("span", { class: "dim" }, "\u2013");
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return h("span", null, String(iso));
  const exact = formatDateTime(ms, { seconds: true });
  return h("time", { datetime: iso, title: exact }, opts && opts.exact ? exact : formatAge(ms));
}

export function exactTime(iso) {
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? String(iso || "") : formatDateTime(ms, { seconds: true });
}

// "true_positive" -> "True positive"
export function words(value) {
  const text = String(value === null || value === undefined ? "" : value).replace(/[_-]+/g, " ").trim();
  return text ? text[0].toUpperCase() + text.slice(1) : "";
}

const ALERT_STATUS_TONE = { open: "danger", acknowledged: "warn", closed: "neutral" };
const CASE_STATUS_TONE = { open: "danger", in_progress: "warn", resolved: "ok" };
const RULE_STATUS_TONE = { active: "ok", staging: "info", paused: "neutral" };

// The word is always there; the tone only adds to it.
export function alertStatus(status) {
  return badge(words(status || "unknown"), { tone: ALERT_STATUS_TONE[status] || "neutral" });
}

export function caseStatus(status) {
  return badge(words(status || "unknown"), { tone: CASE_STATUS_TONE[status] || "neutral" });
}

export function ruleStatus(status) {
  return badge(words(status || "unknown"), { tone: RULE_STATUS_TONE[status] || "neutral" });
}

// The entity page for a kind and value, or null when the kind has no page (an alert may
// group by a field that is not an entity).
export function entityHref(ctx, kind, value) {
  if (!ENTITY_KINDS.includes(kind) || value === null || value === undefined || value === "") return null;
  return ctx.href("/entities/" + kind + "/" + encodeURIComponent(String(value)));
}

// A link that opens Search with exactly this query and time range.
export function searchHref(ctx, query, range) {
  const q = { q: query || "" };
  if (range && range.start) {
    q.start = range.start;
    q.end = range.end || "now";
  }
  return ctx.href("/search", q);
}

// Quote a value for the query language: field="value".
export function quoteValue(value) {
  return '"' + String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

// Put a server error under the field it names. Returns true when a field took it.
export function showFieldError(fields, err) {
  const name = errInfo(err, "field");
  if (!name) return false;
  const key = String(name);
  const field = fields[key] || fields[key.split(".")[0]];
  if (!field || typeof field.setError !== "function") return false;
  field.setError(err.message);
  if (field.control && typeof field.control.focus === "function") field.control.focus();
  return true;
}

// Run an action from a button: busy while it runs, a toast when it fails.
export async function act(buttonEl, what, fn) {
  if (buttonEl && buttonEl.setBusy) buttonEl.setBusy(true);
  try {
    return await fn();
  } catch (err) {
    if (err && err.cancelled) return undefined;
    toast("Could not " + what + ": " + ((err && err.message) || "the request failed"), { kind: "error" });
    return undefined;
  } finally {
    if (buttonEl && buttonEl.setBusy) buttonEl.setBusy(false);
  }
}

// "Load more" for a cursor list. `load(cursor)` resolves {items, next}.
export function moreButton(opts) {
  const o = opts || {};
  let cursor = o.next || null;
  const el = button({ label: o.label || "Load more", size: "sm", onClick: run });
  el.hidden = !cursor;
  async function run() {
    if (!cursor) return;
    el.setBusy(true);
    try {
      const page = await o.load(cursor);
      cursor = (page && page.next) || null;
      el.hidden = !cursor;
    } catch (err) {
      if (!(err && err.cancelled)) toast("Could not load more: " + err.message, { kind: "error" });
    } finally {
      el.setBusy(false);
    }
  }
  el.setNext = (next) => {
    cursor = next || null;
    el.hidden = !cursor;
  };
  return el;
}

// A titled block of a detail page.
export function section(title, body, opts) {
  const o = opts || {};
  const id = uid("sec");
  return h(
    "section",
    { class: "card alerts-kit-section" + (o.class ? " " + o.class : ""), "aria-labelledby": id },
    h("header", { class: "alerts-kit-section-head" }, h("h2", { class: "alerts-kit-section-title", id }, title), o.meta ? h("span", { class: "alerts-kit-section-meta" }, o.meta) : null, o.actions || null),
    h("div", { class: "alerts-kit-section-body" }, body),
  );
}

// The query a page will have after ctx.setQuery(patch): the app applies it a moment
// later, so the page works from this at once and ignores the echo.
export function patchedQuery(query, patch) {
  const next = Object.assign({}, query);
  for (const key of Object.keys(patch)) {
    if (patch[key] === null || patch[key] === undefined || patch[key] === "") delete next[key];
    else next[key] = String(patch[key]);
  }
  return next;
}

// Links between the pages of one area ("Alerts | Cases"); the current one is marked.
export function areaNav(label, items, current) {
  return h(
    "nav",
    { class: "alerts-kit-nav", "aria-label": label },
    items.filter(Boolean).map((item) => h("a", { class: "alerts-kit-nav-link" + (item.id === current ? " is-current" : ""), href: item.href, "aria-current": item.id === current ? "page" : null }, item.label)),
  );
}

// form() puts a server message under the field named by err.details.field. The server
// names the field flat on the error, so copy it there before form() looks.
export function fieldError(err, rename) {
  const field = errInfo(err, "field");
  if (err && field) {
    const key = String(field);
    const name = (rename && rename[key]) || key;
    err.details = Object.assign({}, err.details, { field: name });
  }
  return err;
}

// Read a File chosen in <input type="file"> as text.
export function readFileText(file) {
  if (file && typeof file.text === "function") return file.text();
  return new Promise((resolve, reject) => {
    const reader = new globalThis.FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("The file could not be read."));
    reader.readAsText(file);
  });
}

// Hand text to the browser as a file download (case export, dashboard export).
export function saveFile(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type: type || "text/plain" }));
  const a = h("a", { download: name, hidden: true });
  a.setAttribute("href", url); // a blob: URL made here, not data from a log
  globalThis.document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// "a, b and c"
export function listWords(items) {
  const list = items.map(String);
  if (list.length <= 1) return list.join("");
  return list.slice(0, -1).join(", ") + " and " + list[list.length - 1];
}
