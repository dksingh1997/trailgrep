// Settings, Audit log: who did what and when, filtered by actor, action, outcome and
// period (all in the URL), with each entry's detail and a link to search the same
// entries in the _audit index.
// GET /v1/audit?start=&end=&actor=&action=&outcome=&limit=&cursor=.
//
// The log is read a screen at a time, newest first. The server says `truncated` while
// older entries match, or may, and `next` is where it goes on: a read of the events
// that still wait stops at its scan limit, so a page can hold fewer entries than were
// asked for, or none, and not be the end. The page therefore reads on by itself until
// it has a screen of entries (or the reading reaches its bound of MAX_PAGES requests),
// "Show older entries" reads the screen after, and what is shown is never called the
// whole log while the server says `truncated`.

import { h, debounce } from "../../lib/dom.js";
import { formatAge, formatNumber } from "../../lib/format.js";
import { PAGE_ROWS } from "../../lib/limits.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, drawer, emptyState, input, jsonTree, kvList, notice, select, table } from "../../components/index.js";
import { loader, settingsPage } from "./layout.js";

// The entries of one screen, unless the address names another number (`limit`).
const SCREEN = 100;

const PERIODS = [
  { value: "24h", label: "Last 24 hours", hours: 24 },
  { value: "7d", label: "Last 7 days", hours: 168 },
  { value: "30d", label: "Last 30 days", hours: 720 },
  { value: "90d", label: "Last 90 days", hours: 2160 },
];
const OUTCOMES = [
  { value: "", label: "Any outcome" },
  { value: "success", label: "Succeeded" },
  { value: "denied", label: "Denied" },
  { value: "failure", label: "Failed" },
];
const TONES = { success: "ok", denied: "warn", failure: "danger" };

export function filtersOf(query) {
  return { actor: query.actor || "", action: query.action || "", outcome: OUTCOMES.some((o) => o.value === query.outcome) ? query.outcome : "", period: PERIODS.some((p) => p.value === query.period) ? query.period : "7d", limit: Math.min(PAGE_ROWS, Number(query.limit) || SCREEN) };
}

// The same filter as a search over the _audit index, for the Search page.
export function auditSearch(f) {
  const parts = ["_index=_audit"];
  if (f.actor) parts.push('actor="' + f.actor.replace(/"/g, "") + '"');
  if (f.action) parts.push("action=" + f.action);
  if (f.outcome) parts.push("outcome=" + f.outcome);
  return { q: parts.join(" "), start: "-" + f.period, end: "now" };
}

// Show a filter's value in its control. A select is set through its options, so the
// empty choice ("Any outcome") can be chosen too.
function show(field, value) {
  for (const option of field.control.querySelectorAll("option")) option.selected = option.value === value;
  field.setValue(value);
}

function detail(entry) {
  drawer({
    title: entry.action,
    body: h(
      "div",
      { class: "stack" },
      h("p", null, entry.summary || ""),
      kvList([
        { key: "When", value: entry.at, mono: true },
        { key: "Who", value: entry.actor },
        { key: "Kind of actor", value: entry.actor_kind },
        { key: "Outcome", value: entry.outcome },
        { key: "Target", value: entry.target ? (entry.target_kind ? entry.target_kind + " " : "") + entry.target : null },
        { key: "From", value: entry.ip, mono: true },
        { key: "Request", value: entry.request_id, mono: true, copy: true },
      ]),
      entry.changed || entry.data || entry.detail ? h("div", null, h("h3", null, "Detail"), jsonTree({ changed: entry.changed, data: entry.data, detail: entry.detail }, { expandDepth: 2 })) : null,
    ),
  });
}

// How many entries are on the page, in words that do not pass a part for the whole.
export function countText(read) {
  const n = ((read && read.items) || []).length;
  if (!read || read.complete !== false) return formatNumber(n) + (n === 1 ? " entry" : " entries");
  if (!n) return "No entry found so far";
  return n === 1 ? "Only the newest entry is shown" : "The " + formatNumber(n) + " newest entries are shown";
}

// What stands under a log that is not shown to its end: that older entries match, or
// may, and the way to them where the server named one. null for a whole log.
function cutNotice(read, onMore) {
  if (!read || read.complete !== false) return null;
  const none = !read.items.length;
  const onward = Boolean(read.cursor) && !read.stuck;
  const words = !onward
    ? "Older entries match, or may, and the server gave no place to read on from. Narrow the period or the filters to see them."
    : none
      ? "The server has not reached an entry that matches yet: it has looked through a part of the log. Older entries match, or may."
      : "Older entries match, or may.";
  const el = notice(words, { tone: "warn", action: onward ? { label: none ? "Look further back" : "Show older entries", onClick: onMore } : null });
  el.setAttribute("data-list-cut", "true");
  return el;
}

export function render(ctx) {
  let state = ctx;
  let f = filtersOf(ctx.query);
  let list = null;
  let opened = null;
  // What was read of the log, the request it was read with, and whether the next load
  // goes on from there (Show older entries) or starts again at the newest entry.
  let read = null;
  let asked = null;
  let onward = false;
  const controls = {};

  const push = debounce(() => {
    state.setQuery({ actor: f.actor || null, action: f.action || null, outcome: f.outcome || null, period: f.period === "7d" ? null : f.period, limit: null });
    f.limit = SCREEN;
    list.reload();
  }, 250);

  function older() {
    onward = true;
    list.reload();
  }

  function draw(data) {
    read = data;
    const items = (data && data.items) || [];
    const whole = !data || data.complete !== false;
    // The words of the server about its last answer: where it read and why it stopped.
    const note = data && data.last && data.last.note ? String(data.last.note) : "";
    // A link from Home names one entry: show it once it is in the list.
    const wanted = state.query && state.query.entry;
    if (wanted && wanted !== opened) {
      const entry = items.find((e) => e.id === wanted);
      if (entry || whole) opened = wanted;
      if (entry) detail(entry);
    }
    const search = auditSearch(f);
    const head = h("div", { class: "row-between" }, h("p", { class: "muted small", role: "status" }, countText(data)), state.can("query:run") ? button({ label: "Search these in the _audit index", icon: "search", size: "sm", href: state.href("/search", search) }) : null);
    if (!items.length) {
      // No entry and the end of the log are two things: only the second is "nothing".
      if (whole) return h("div", { class: "stack" }, head, emptyState({ title: "Nothing was recorded that matches", body: "Widen the period or clear a filter.", action: { label: "Clear the filters", onClick: clearAll } }));
      return h("div", { class: "stack" }, head, cutNotice(data, older), note ? notice(note, { tone: "info" }) : null);
    }
    return h(
      "div",
      { class: "stack" },
      head,
      note ? notice(note, { tone: "info" }) : null,
      table({
        label: "Audit log",
        rows: items,
        rowKey: (e) => e.id,
        virtual: false,
        columns: [
          { key: "at", label: "When", width: 104, render: (e) => h("span", { title: e.at }, formatAge(e.at)) },
          { key: "actor", label: "Who", width: 140 },
          { key: "action", label: "Action", primary: true, minWidth: 170, mono: true, render: (e) => h("button", { type: "button", class: "settings-linkbtn mono", "aria-label": "Details of " + e.action + " by " + e.actor, onClick: () => detail(e) }, e.action) },
          { key: "target", label: "On", width: 150, render: (e) => e.target || "\u2013" },
          { key: "outcome", label: "Outcome", width: 90, render: (e) => badge(e.outcome === "success" ? "Succeeded" : e.outcome === "denied" ? "Denied" : e.outcome === "failure" ? "Failed" : e.outcome || "Unknown", { tone: TONES[e.outcome] || "neutral" }), value: (e) => e.outcome },
          { key: "ip", label: "From", optional: 1, mono: true, width: 120, render: (e) => e.ip || "\u2013" },
        ],
      }),
      cutNotice(data, older),
    );
  }

  function clearAll() {
    f = { actor: "", action: "", outcome: "", period: "7d", limit: SCREEN };
    for (const key of ["actor", "action", "outcome", "period"]) show(controls[key], f[key]);
    state.setQuery({ actor: null, action: null, outcome: null, period: null, limit: null });
    list.reload();
  }

  const el = settingsPage(ctx, "audit", {}, () => {
    controls.actor = input({ label: "Who", name: "actor", value: f.actor, placeholder: "ann@example.com", onInput: (v) => ((f.actor = v.trim()), push()) });
    controls.action = input({ label: "Action", name: "action", value: f.action, mono: true, placeholder: "role.update", hint: "Such as user.create, role.update or query.run.", onInput: (v) => ((f.action = v.trim()), push()) });
    controls.outcome = select({ label: "Outcome", name: "outcome", value: f.outcome, options: OUTCOMES, onChange: (v) => ((f.outcome = OUTCOMES.some((o) => o.value === v) ? v : ""), push()) });
    controls.period = select({ label: "Period", name: "period", value: f.period, options: PERIODS.map((p) => ({ value: p.value, label: p.label })), onChange: (v) => ((f.period = v), push()) });
    list = loader({
      what: "Could not load the audit log",
      noun: "the audit log",
      load: () => {
        // Older entries are read with the request of the reading they continue: the
        // cursor belongs to its period and its filters.
        const from = onward && read && asked ? read : null;
        onward = false;
        if (!from) {
          const end = new Date();
          const hours = PERIODS.find((p) => p.value === f.period).hours;
          asked = { start: new Date(end.getTime() - hours * 3600000).toISOString(), end: end.toISOString(), limit: f.limit };
          for (const key of ["actor", "action", "outcome"]) if (f[key]) asked[key] = f[key];
        }
        return everyPage((query) => state.api.getAudit(query, { cancelKey: "settings-audit" }), { query: asked, enough: asked.limit, gaps: true, key: (e) => e.id, from });
      },
      draw,
    });
    return h("div", { class: "stack" }, h("form", { class: "settings-filters", role: "search", "aria-label": "Filter the audit log", onSubmit: (event) => event.preventDefault() }, controls.actor, controls.action, controls.outcome, controls.period), list);
  });

  return {
    el,
    update(next) {
      state = next;
      const wanted = filtersOf(next.query);
      if (!list || ["actor", "action", "outcome", "period"].every((key) => wanted[key] === f[key])) return;
      f = Object.assign(wanted, { limit: f.limit });
      for (const key of ["actor", "action", "outcome", "period"]) if (controls[key].getValue() !== f[key]) show(controls[key], f[key]);
      list.reload();
    },
    destroy() {},
  };
}
