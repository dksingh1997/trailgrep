// Entities: find a user, address, host, access key, domain or hash and open its page.
// The search lives in the URL: ?q=text&kind=user&watched=1&sort=alerts|risk&min_risk=50.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { apiRange, rangeLabel, validateRange } from "../../lib/time.js";
import { dataOutside, jumpOffer } from "../search/jump.js";
import { badge, button, checkbox, emptyState, input, notice, select, table } from "../../components/index.js";
import { ENTITY_KINDS, ENTITY_KIND_LABELS, entityHref, loadFailure, noAccess, pageHead, patchedQuery, stateSlot, timeAgo } from "../alerts/kit.js";
import { RISK_STEPS, minRiskOf, riskCell } from "./risk.js";

export function entityFilters(query) {
  const q = query || {};
  // A period in the URL (the "jump to the data" offer puts one there) replaces the
  // server's own window, the last 7 days.
  const period = q.start && validateRange({ start: q.start, end: q.end || "now" }, Date.now()) === null ? { start: String(q.start), end: String(q.end || "now") } : { start: "", end: "" };
  return { q: String(q.q || "").trim(), kind: ENTITY_KINDS.includes(q.kind) ? q.kind : "", watched: q.watched === "1" || q.watched === "true", sort: q.sort === "alerts" || q.sort === "risk" ? q.sort : "", minRisk: minRiskOf(q.min_risk), start: period.start, end: period.end };
}

// GET /v1/entities answers one page of the ranking and, in `next`, the cursor of the
// page after it. The watch list is answered whole.
export const ENTITY_LIMIT = 100;

export function entityParams(filters, cursor) {
  const out = { limit: ENTITY_LIMIT };
  if (filters.sort && !filters.watched) out.sort = filters.sort;
  if (cursor && !filters.watched) out.cursor = cursor;
  // Only the rows with at least this risk score (1 to 100).
  if (filters.minRisk && !filters.watched) out.min_risk = filters.minRisk;
  if (filters.q) out.q = filters.q;
  if (filters.kind) out.kind = filters.kind;
  if (filters.watched) out.watched = "true";
  if (filters.start) Object.assign(out, apiRange({ start: filters.start, end: filters.end }));
  return out;
}

// The watch list carries no counts, and a role without alerts:read gets null for alerts.
function count(value) {
  return value === null || value === undefined ? h("span", { class: "dim" }, "\u2013") : formatNumber(value);
}

// What the answer says was cut short: the `what` of every entry of `capped`
// (`values`, `field`, `events`, `alerts_7d`, `risk`, `min_risk`, `sample`).
export function cappedSet(page) {
  const out = new Set();
  for (const entry of (page && Array.isArray(page.capped) ? page.capped : [])) {
    if (entry && typeof entry.what === "string") out.add(entry.what);
  }
  return out;
}

// The events of a row. When the server could not count them again (`events_exact` is
// false) the figure is an upper bound and is printed as one.
export function eventsCell(row) {
  const value = row.events === null || row.events === undefined ? row.events_7d : row.events;
  if (value === null || value === undefined) return count(value);
  if (row.events_exact === false) {
    return h("span", { class: "entities-bound", title: "At most " + formatNumber(value) + ": this value is in more than one field of the same source, so some events may be counted twice. Open the entity for the exact figure." }, "\u2264 " + formatNumber(value));
  }
  return formatNumber(value);
}

// The alerts of a row. When the week holds more alerts than the server looked through,
// a figure above zero is a lower bound.
export function alertsCell(row, capped) {
  const value = row.alerts_7d;
  if (value === null || value === undefined || !capped || !capped.has("alerts_7d") || !(value > 0)) return count(value);
  return h("span", { class: "entities-bound", title: "At least " + formatNumber(value) + ": only the newest alerts of the week were counted." }, "\u2265 " + formatNumber(value));
}

export function render(context) {
  let ctx = context;
  const head = pageHead({ title: "Entities", subtitle: "Users, addresses, hosts and keys seen in your data, each with its activity across every source." });
  const el = h("div", { class: "page entities-page" }, head);
  if (!ctx.can("entities:read")) {
    el.appendChild(noAccess(ctx, { what: "open entity pages", needs: "entities:read" }));
    return el;
  }

  let filters = entityFilters(ctx.query);
  let key = JSON.stringify(filters);
  let rows = [];
  let tableEl = null;
  let said = []; // the server's notes of every page loaded, each once
  let capped = new Set();
  let hasRisk = false;

  // The server matches words: every word whole, the last one from its beginning.
  const text = input({ label: "Find an entity", name: "q", value: filters.q, placeholder: "alice, 198.51, build-01", hint: "Whole words; the last one may be the beginning of a word: ali finds alice, 198.51 finds 198.51.100.7." });
  const kind = select({ label: "Kind", name: "kind", options: [{ value: "any", label: "Any kind" }].concat(ENTITY_KINDS.map((k) => ({ value: k, label: ENTITY_KIND_LABELS[k] }))), onChange: (value) => apply({ kind: value === "any" ? null : value }) });
  // The server ranks by events or by the alerts of the last seven days.
  const sort = ctx.can("alerts:read") ? select({ label: "Order", name: "sort", options: [{ value: "events", label: "Most events" }, { value: "alerts", label: "Most alerts, 7 d" }, { value: "risk", label: "Highest risk" }], onChange: (value) => apply({ sort: value === "alerts" || value === "risk" ? value : null }) }) : null;
  // Risk is made of alerts, so the filter is for those who may read them.
  const least = ctx.can("alerts:read") ? select({ label: "Risk at least", name: "min_risk", options: [{ value: "0", label: "Any risk" }].concat(RISK_STEPS.map((step) => ({ value: String(step.value), label: step.label }))), onChange: (value) => apply({ min_risk: Number(value) > 0 ? String(value) : null }) }) : null;
  const watched = checkbox({ label: "Watch list only", name: "watched", checked: filters.watched, onChange: (on) => apply({ watched: on ? "1" : null }) });
  const formEl = h(
    "form",
    {
      class: "entities-search",
      role: "search",
      "aria-label": "Entities",
      onSubmit: (event) => {
        event.preventDefault();
        apply({ q: text.getValue().trim() });
      },
    },
    text,
    kind,
    sort,
    least,
    watched,
    button({ label: "Search", variant: "primary", type: "submit", icon: "search" }),
  );
  const summary = h("p", { class: "entities-summary muted", "aria-live": "polite" });
  const notes = h("div", { class: "entities-notes-bar" });
  const slot = stateSlot({ class: "entities-list" });
  el.append(formEl, summary, notes, slot);

  const columns = [
    { key: "kind", label: "Kind", width: 100, render: (row) => badge(ENTITY_KIND_LABELS[row.kind] || row.kind) },
    { key: "value", label: "Entity", primary: true, render: (row) => {
        // A kind this version does not know has no page to open: its value is shown as text.
        const href = entityHref(ctx, row.kind, row.value);
        return href ? h("a", { class: "mono truncate entities-value", href, title: row.value }, row.value) : h("span", { class: "mono truncate entities-value", title: row.value }, row.value);
      },
    },
    { key: "sources", label: "Sources", optional: 2, width: 170, render: (row) => h("span", { class: "truncate", title: (row.sources || []).join(", ") }, (row.sources || []).join(", ")) },
    { key: "events", label: "Events", width: 104, align: "right", render: (row) => eventsCell(row) },
    { key: "alerts_7d", label: "Alerts, 7 d", width: 96, align: "right", render: (row) => alertsCell(row, capped) },
    // The risk score, for a caller the server scores for (it is null without alerts:read).
    { key: "risk", label: "Risk", width: 124, risk: true, render: (row) => riskCell(row) },
    { key: "first_seen_at", label: "First seen", optional: 1, width: 100, render: (row) => timeAgo(row.first_seen_at) },
    { key: "last_seen_at", label: "Last seen", width: 100, render: (row) => timeAgo(row.last_seen_at) },
    { key: "watched", label: "Watched", width: 80, render: (row) => (row.watched ? badge("Watched", { tone: "accent" }) : "") },
  ];

  function draw(page) {
    const total = page && typeof page.total === "number" && !filters.watched ? page.total : rows.length;
    // `total` counts what was found; when a field holds more values than the engine
    // lists, or the list was read from a sample, there may be more than that.
    const open = capped.has("values") || capped.has("field") || capped.has("sample") || capped.has("min_risk");
    const counted = rows.length ? plural(rows.length, "entity", "entities") + " shown" + (total > rows.length ? " of " + (open ? "at least " : "") + formatNumber(total) + ". Add to the search to narrow it." : "") : "";
    // A period from the URL is said, with the way back to the usual one.
    const period = filters.start ? rangeLabel({ start: filters.start, end: filters.end || "now" }) : "";
    const counts = rows.length && !filters.watched && !period ? (counted.endsWith(".") ? " " : ". ") + "Events are counted over the last 7 days." : "";
    replace(summary, counted + counts + (period ? (counted ? (counted.endsWith(".") ? " " : ". ") : "") + "Period: " + period + ". " : ""), period ? button({ label: "Show the last 7 days", size: "sm", variant: "ghost", onClick: () => apply({ start: null, end: null }) }) : "");
    // One banner, in the server's words only: it knows what was read and what was cut
    // short. When it says nothing, nothing is printed.
    const partial = Boolean(page && page.partial) || capped.size > 0;
    notes.replaceChildren(...(said.length ? [notice(said.join(" "), { tone: partial ? "warn" : "info" })] : []));
    if (rows.length === 0) {
      tableEl = null;
      const searched = Boolean(filters.q || filters.kind || filters.watched || filters.minRisk || filters.sort === "risk");
      // Nothing in this period, but the indexes may hold older events: offer theirs.
      if (!filters.watched) {
        const asked = key;
        const range = filters.start ? { start: filters.start, end: filters.end || "now" } : { start: "-7d", end: "now" };
        dataOutside(ctx, range, "entities-jump").then((outside) => {
          if (!outside || asked !== key || rows.length) return;
          notes.replaceChildren(jumpOffer(range, outside, { what: "No entity was seen in ", onJump: (next) => apply({ start: next.start, end: next.end }) }));
        });
      }
      const exact = filters.q && filters.kind ? { label: "Open " + filters.q + " anyway", href: entityHref(ctx, filters.kind, filters.q) } : null;
      slot.show(
        searched
          ? emptyState({ icon: "users", title: filters.watched && !filters.q ? "Nothing is on the watch list" : "No entity matches", body: filters.watched && !filters.q ? "Watch an entity from its page to keep it here." : filters.minRisk || filters.sort === "risk" ? "No entity with this risk matches. Only entities named by an alert of the last 7 days, or on the watch list, have a risk score." : "Nothing in the last 7 days matches. The search finds whole words, the last one from its beginning. Check the spelling, or choose another kind.", action: { label: "Clear the search", onClick: () => { text.setValue(""); apply({ q: null, kind: null, watched: null, min_risk: null, sort: null }); } }, secondary: exact })
          : emptyState({ icon: "users", title: "No entities seen yet", body: "Entities appear once events arrive: users, addresses, hosts and keys are read from every source.", action: ctx.can("connections:read") ? { label: "Open connections", href: ctx.href("/connections") } : null, note: ctx.can("connections:read") ? null : "Ask an administrator to connect a source." }),
      );
      return;
    }
    // The Risk column is there only when the server sent a risk for some row.
    const scored = rows.some((row) => row.risk);
    if (scored !== hasRisk) {
      hasRisk = scored;
      tableEl = null;
    }
    if (!tableEl) tableEl = table({ columns: columns.filter((column) => !column.risk || hasRisk), rows, label: "Entities", onRowClick: (row) => (entityHref(ctx, row.kind, row.value) ? ctx.navigate("/entities/" + row.kind + "/" + encodeURIComponent(row.value)) : null) });
    else tableEl.setRows(rows);
    const next = !filters.watched && page && page.next ? page.next : null;
    const more = next ? h("div", { class: "entities-more" }, button({ label: "Load more", variant: "secondary", onClick: (event) => loadMore(next, event.currentTarget) })) : null;
    slot.show(more ? h("div", { class: "entities-list-body" }, tableEl, more) : tableEl);
  }

  // The page after this one, by the server's cursor: its rows are added to the list.
  async function loadMore(cursor, buttonEl) {
    const asked = key;
    buttonEl.disabled = true;
    try {
      const page = await ctx.api.searchEntities(entityParams(filters, cursor), { cancelKey: "entities" });
      if (asked !== key) return;
      const seen = new Set(rows.map((row) => row.kind + "\u0000" + row.value));
      rows = rows.concat(((page && page.items) || []).filter((row) => !seen.has(row.kind + "\u0000" + row.value)));
      keep(page);
      draw(page);
    } catch (err) {
      if (err.cancelled) return;
      buttonEl.disabled = false;
      notes.replaceChildren(notice("Could not load more entities: " + (err.message || "the server did not answer") + " The ones above are still right.", { tone: "danger" }));
    }
  }

  // What the pages loaded so far said, each sentence once.
  function keep(page) {
    for (const what of cappedSet(page)) capped.add(what);
    for (const note of (page && Array.isArray(page.notes) ? page.notes : [])) {
      const words = String(note || "").trim();
      if (words && !said.includes(words)) said.push(words);
    }
  }

  function drawFilters() {
    if (text.getValue().trim() !== filters.q) text.setValue(filters.q);
    kind.setValue(filters.kind || "any");
    if (sort) sort.setValue(filters.sort || "events");
    if (least) {
      // A value from the URL that is not one of the steps gets its own option.
      const known = RISK_STEPS.some((step) => step.value === filters.minRisk);
      for (const extra of Array.from(least.control.querySelectorAll("option[data-extra]"))) least.control.removeChild(extra);
      if (filters.minRisk && !known) least.control.appendChild(h("option", { value: String(filters.minRisk), "data-extra": "1" }, filters.minRisk + " and above"));
      least.setValue(String(filters.minRisk || 0));
    }
    watched.setValue(filters.watched);
  }

  async function load() {
    slot.loading();
    try {
      const page = await ctx.api.searchEntities(entityParams(filters), { cancelKey: "entities" });
      rows = (page && page.items) || [];
      said = [];
      capped = new Set();
      keep(page);
      // The watch list is answered whole; the text narrows it here.
      if (filters.watched && filters.q) rows = rows.filter((row) => String(row.value).toLowerCase().includes(filters.q.toLowerCase()));
      draw(page);
    } catch (err) {
      if (err.cancelled) return;
      rows = [];
      tableEl = null;
      summary.textContent = "";
      notes.replaceChildren();
      slot.fail(loadFailure(ctx, { error: err, what: "Could not search entities", forbidden: filters.watched ? "see the watch list" : "open entity pages", needs: "entities:read", onRetry: load }));
    }
  }

  function sync(query) {
    filters = entityFilters(query);
    drawFilters();
    const next = JSON.stringify(filters);
    if (next === key) return;
    key = next;
    load();
  }

  function apply(patch) {
    const next = patchedQuery(ctx.query, patch);
    ctx.setQuery(patch, { push: true });
    sync(next);
  }

  drawFilters();
  load();
  return {
    el,
    update(next) {
      ctx = next;
      sync(ctx.query);
    },
    destroy() {
      ctx.api.cancel("entities");
    },
  };
}
