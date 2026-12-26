// Shared setup for the Search page tests: a small in-memory backend over the generator's
// events and a function that opens the page in the fake DOM.
//
// The backend understands just enough of the query language for the page tests
// (`field=value` and `field!=value` terms joined by spaces, `field:*`, `not field:*`,
// and "anything with a pipe is a table result"). Every other answer is a fixture, and
// those are what the real server answered (web/mock/README.md). The real engine is
// exercised end to end in web_app.test.mjs.

import { join } from "node:path";
import { WEB, fixture, makeCtx } from "./helpers.mjs";

const { firstLeaf } = await import(join(WEB, "lib", "jsonview.js"));

// As the server returns events: without `_index` (the index is where an event is
// stored, not a field of it).
export const EVENTS = fixture("_events.json").map((event) => {
  const copy = Object.assign({}, event);
  delete copy._index;
  return copy;
});
export const STAGE = fixture("POST_v1_query.json");
export const HISTOGRAM = fixture("POST_v1_query_histogram.json");

export function matchEvents(query) {
  const filter = String(query || "").split("|")[0].trim();
  if (filter === "" || filter === "*") return EVENTS;
  const terms = filter.replace(/\bnot\s+/g, "not\u0000").split(/\s+/);
  return EVENTS.filter((event) =>
    terms.every((term) => {
      const negated = term.startsWith("not\u0000");
      const body = negated ? term.slice(4) : term;
      let ok;
      if (body.endsWith(":*")) {
        const value = firstLeaf(event, body.slice(0, -2));
        ok = value !== undefined && value !== null;
      } else if (body.includes("!=")) {
        const [field, value] = body.split("!=");
        ok = String(firstLeaf(event, field)) !== value;
      } else {
        const [field, value] = body.split("=");
        ok = String(firstLeaf(event, field)) === value;
      }
      return negated ? !ok : ok;
    }),
  );
}

export function eventsResult(events, limit) {
  return {
    columns: null,
    rows: null,
    events: events.slice(0, limit || 200),
    meta: { exact: true, pushdown: true, approximate: false, partial: false, matched: events.length, scanned: 0, engine_ms: 3, total_ms: 5, notes: [] },
  };
}

// The api object the page talks to. `overrides` replace single calls.
export function backend(overrides) {
  const api = {
    runQuery: async (body) => (String(body.query).includes("|") ? STAGE : eventsResult(matchEvents(body.query), body.limit)),
    queryHistogram: async () => HISTOGRAM,
    validateQuery: async () => fixture("POST_v1_query_validate.json"),
    suggestQuery: async () => fixture("POST_v1_query_suggest.json"),
    // The fixture's events are days old on the day it was made and older every day after.
    // Here they are an hour old whatever the date, so the empty state does not depend on it.
    listIndexes: async () => {
      const page = fixture("GET_v1_indexes.json");
      const recent = new Date(Date.now() - 3600000).toISOString();
      return Object.assign({}, page, { items: page.items.map((item) => (item.earliest_at ? Object.assign({}, item, { earliest_at: recent, latest_at: recent }) : item)) });
    },
    listIndexFields: async () => fixture("GET_v1_indexes_NAME_fields.json"),
    getQueryHistory: async () => fixture("GET_v1_query_history.json"),
    getQueryContext: async () => fixture("GET_v1_query_context.json"),
    createSavedQuery: async (body) => Object.assign({ id: "sq_new" }, body),
    listDashboards: async () => fixture("GET_v1_dashboards.json"),
    getDashboard: async () => fixture("GET_v1_dashboards_ID.json"),
    updateDashboard: async (_id, body) => body,
    createDashboard: async (body) => Object.assign({ id: "dash_new" }, body),
    exportQuery: async () => "_time,eventName\n2026-12-24T11:41:48.661Z,AssumeRole\n",
  };
  return Object.assign(api, overrides || {});
}

// A promise the test settles by hand, for "the request is still out" moments.
export function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

export function resetDom(document) {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
  globalThis.localStorage.clear();
}

// Open the Search page. Returns the page, its context and shortcuts into its DOM.
export async function openSearch(document, options) {
  const o = options || {};
  resetDom(document);
  const search = await import(join(WEB, "pages", "search", "index.js"));
  const ctx = await makeCtx({ api: o.api || backend(), path: "/search", query: o.query || {}, me: o.me, timeRange: o.timeRange });
  const page = search.render(ctx);
  document.getElementById("app").appendChild(page.el);
  const callsTo = (name) => ctx.calls.filter((c) => c.name === name);
  return {
    ctx,
    page,
    el: page.el,
    area: page.el.querySelector("textarea"),
    callsTo,
    lastCall: (name) => callsTo(name)[callsTo(name).length - 1],
    lastPatch: () => ctx.navigations.filter((n) => n.kind === "setQuery").slice(-1)[0],
    rows: () => page.el.querySelectorAll("tr[data-index]"),
    facts: () => page.el.querySelectorAll(".search-fact").map((s) => s.textContent),
    results: () => page.el.querySelector(".search-results"),
    overlays: () => document.getElementById("overlays"),
    toasts: () => document.getElementById("toasts").querySelectorAll(".toast").map((t) => t.querySelector(".grow").textContent),
    // Open a field in the sidebar and return its row.
    field(name) {
      const find = () => page.el.querySelectorAll(".search-field").find((li) => li.querySelector(".search-field-name").textContent === name);
      const row = find();
      if (!row) throw new Error("no field '" + name + "' in the sidebar");
      if (!row.classList.contains("is-open")) row.querySelector(".search-field-toggle").click();
      return find();
    },
  };
}

// Cmd/Ctrl+Enter in the editor.
export function runKey(fire, area) {
  fire(area, "keydown", { key: "Enter", metaKey: true, ctrlKey: true });
}
