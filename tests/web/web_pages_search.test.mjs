// pages/search: loading, editing the query by click, superseded runs, errors, table
// results with a chart, and following the URL.

import test from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, tick, fire, type, findByText, same } from "./fakedom.mjs";
import { a11yProblems, fixture } from "./helpers.mjs";
import { EVENTS, STAGE, backend, deferred, eventsResult, matchEvents, openSearch, runKey } from "./searchkit.mjs";

const { document } = installDom();
const count = (query) => matchEvents(query).length;

test("the first load runs the URL's query once and shows events, facts and fields", async () => {
  const hold = deferred();
  const s = await openSearch(document, { api: backend({ runQuery: () => hold.promise }) });
  assert.ok(s.el.querySelector('[role="status"][aria-label="Loading events"]'), "a skeleton shows while the first result is out");
  assert.equal(s.results().getAttribute("aria-busy"), "true");
  assert.deepEqual(a11yProblems(document), [], "the loading state is accessible");
  hold.resolve(eventsResult(EVENTS, 200));
  await tick(10);

  // The server refuses an empty query on run and histogram: an empty editor asks for `*`.
  assert.deepEqual(s.callsTo("runQuery").map((c) => c.args), [[{ limit: 200, query: "*", start: "-24h", end: "now" }, { cancelKey: "search-run" }]]);
  assert.deepEqual(s.callsTo("queryHistogram").map((c) => c.args), [[{ query: "*", start: "-24h", end: "now" }, { cancelKey: "search-histogram" }]]);
  // Field names for autocomplete come from the busiest ordinary indexes, at most three.
  const busiest = fixture("GET_v1_indexes.json").items.filter((index) => !index.builtin).sort((a, b) => b.events - a.events).slice(0, 3).map((index) => index.name);
  assert.equal(busiest.length, 3);
  assert.deepEqual(s.callsTo("listIndexes").map((c) => c.args), [[{ limit: 100 }, { cancelKey: "search-indexes" }]]);
  assert.deepEqual(s.callsTo("listIndexFields").map((c) => c.args), busiest.map((name) => [name, { top: 8 }]));
  assert.deepEqual(s.callsTo("getQueryHistory").map((c) => c.args), [[{ limit: 50 }, { cancelKey: "search-history-recall" }]]);
  assert.deepEqual(s.ctx.navigations, [{ kind: "setQuery", patch: { q: null, start: "-24h", end: "now", view: null, display: null, cols: null, event: null }, push: false }], "the defaults go to the URL without a history entry");

  // The headline: how much, how long, how exact. How it was reached is behind "Details".
  assert.deepEqual(s.facts(), ["Showing the newest 200 of 435 events", "5 ms", "Exact"]);
  assert.equal(textOf(s.el.querySelector(".search-facts-more summary")), "Details");
  assert.deepEqual(s.el.querySelectorAll(".search-facts-detail li").map((li) => textOf(li)), ["Exact: the index answered the filter", "Pushed down to the index", "The engine took 3 ms of the 5 ms"]);
  // A list cut at the limit is not a warning: no badge, no banner, one line under it.
  assert.equal(s.el.querySelector(".search-results .truth"), null);
  assert.equal(s.el.querySelector(".search-results .notice"), null);
  assert.match(textOf(s.el.querySelector(".search-more")), /^Showing the newest 200 of 435 events\.\s*Load more$/);
  assert.equal(s.el.querySelector(".search-facts").getAttribute("role"), "status");
  assert.equal(textOf(s.el.querySelector(".search-results-count")), "200 events");
  assert.ok(s.rows().length > 0);
  assert.equal(s.results().getAttribute("aria-busy"), "false");
  assert.deepEqual(s.el.querySelectorAll("thead th").map((th) => textOf(th)).slice(0, 6), ["_time", "_type", "ecs.event.action", "ecs.user.name", "ecs.source.ip", "ecs.event.outcome"]);
  assert.ok(s.el.querySelectorAll(".search-field").length >= 20, "the sidebar lists the fields of the loaded events");
  assert.match(textOf(s.el.querySelector(".search-histogram")), /Events over time/);
  assert.equal(globalThis.localStorage.getItem("trailgrep.search.history"), null, "an empty query is not history");
  assert.deepEqual(a11yProblems(document), []);
  s.page.destroy();
});

test("include, exclude and has-field clicks edit the query text and run it", async () => {
  const s = await openSearch(document);
  await tick(10);

  s.field("eventName").querySelector('button[aria-label="Include eventName = GetObject"]').click();
  assert.equal(s.area.value, "eventName=GetObject", "the click wrote the term into the editor");
  assert.deepEqual(s.lastPatch(), { kind: "setQuery", patch: { q: "eventName=GetObject", start: "-24h", end: "now", view: null, display: null, cols: null, event: null }, push: true });
  await tick(10);
  assert.equal(s.lastCall("runQuery").args[0].query, "eventName=GetObject");
  assert.equal(s.facts()[0], count("eventName=GetObject") + " events");
  assert.ok(s.field("eventName").classList.contains("is-open"), "the field stays open across the new result");

  // The value text itself is also an include button; clicking it again changes nothing.
  const before = s.callsTo("runQuery").length;
  s.field("eventName").querySelector(".search-value-text").click();
  assert.equal(s.callsTo("runQuery").length, before, "the term is already there: no edit, no run");

  const exclude = s.field("ecs.event.outcome").querySelector('button[aria-label^="Exclude ecs.event.outcome = "]');
  const value = exclude.getAttribute("aria-label").replace("Exclude ecs.event.outcome = ", "");
  exclude.click();
  assert.equal(s.area.value, "eventName=GetObject ecs.event.outcome!=" + value);
  await tick(10);
  assert.equal(s.facts()[0].replace(/^Showing the newest \d+ of /, ""), String(count(s.area.value)) + (count(s.area.value) === 1 ? " event" : " events"));

  // Missing-field makes the result empty here; the empty state offers the way out.
  findByText(s.field("eventName"), "Missing this field", "button").click();
  assert.equal(s.area.value, "eventName=GetObject ecs.event.outcome!=" + value + " not eventName:*");
  await tick(10);
  assert.equal(s.rows().length, 0);
  const empty = s.el.querySelector(".empty");
  assert.match(textOf(empty), /No events match\s*Nothing matched this query in the last 24 hours\./);
  assert.ok(findByText(empty, "Search the last 7 days", "button"));
  findByText(empty, "Clear the query", "button").click();
  assert.equal(s.area.value, "");
  await tick(10);
  assert.equal(s.facts()[0], "Showing the newest 200 of 435 events");

  // "Search the last 7 days" widens the global range, which runs the search again.
  s.area.value = "eventName=Nothing";
  fire(s.area, "input");
  runKey(fire, s.area);
  await tick(10);
  findByText(s.el.querySelector(".empty"), "Search the last 7 days", "button").click();
  assert.deepEqual(s.ctx.store.get("timeRange"), { start: "-7d", end: "now" });
  await tick(10);
  assert.deepEqual([s.lastCall("runQuery").args[0].start, s.lastCall("runQuery").args[0].end], ["-7d", "now"]);
  assert.match(textOf(s.el.querySelector(".empty")), /Nothing matched this query in the last 7 days\./);
  assert.equal(findByText(s.el.querySelector(".empty"), "Connect a source", "a").getAttribute("href"), "#/connections", "already at 7 days: the next step is a source");
  assert.deepEqual(JSON.parse(globalThis.localStorage.getItem("trailgrep.search.history." + s.ctx.store.get("me").user.id)).slice(0, 2), ["eventName=Nothing", "eventName=GetObject ecs.event.outcome!=" + value + " not eventName:*"]);
  s.page.destroy();
});

test("typing never runs a query; a newer run replaces an older one; the old result stays visible", async () => {
  const pending = [];
  const s = await openSearch(document, { query: { q: "first" }, api: backend({ runQuery: (body) => { const d = deferred(); pending.push({ body, d }); return d.promise; } }) });
  assert.equal(pending.length, 1);
  pending[0].d.resolve(eventsResult(EVENTS.slice(0, 5)));
  await tick(10);
  assert.equal(textOf(s.el.querySelector(".search-results-count")), "5 events");

  // Typing: the editor repaints, one debounced validate call, no query.
  type(s.area, "sec");
  type(s.area, "second");
  assert.equal(pending.length, 1, "typing does not run the query");
  assert.equal(s.callsTo("validateQuery").length, 0, "validation waits for a pause in typing");
  await tick(320);
  assert.deepEqual(s.callsTo("validateQuery").map((c) => c.args), [[{ query: "second" }, { cancelKey: "search-validate" }]]);
  assert.equal(pending.length, 1);

  // Run: the previous result stays on screen, marked stale, and Run stays usable.
  runKey(fire, s.area);
  assert.equal(pending.length, 2);
  assert.ok(s.results().classList.contains("is-stale"));
  assert.equal(s.results().getAttribute("aria-busy"), "true");
  assert.equal(textOf(s.el.querySelector(".search-results-count")), "5 events", "the previous result is still shown");
  const run = findByText(s.el, "Run\u2318+Enter", "button") || s.el.querySelector(".search-run button");
  assert.equal(run.getAttribute("aria-busy"), "true");
  assert.equal(run.disabled, false, "a second Run must be able to replace the first");

  // A third run before the second answered. The second's answer arrives late: ignored.
  type(s.area, "third");
  run.click();
  assert.equal(pending.length, 3);
  assert.deepEqual(pending.map((p) => p.body.query), ["first", "second", "third"]);
  pending[2].d.resolve(eventsResult(EVENTS.slice(0, 3)));
  await tick(10);
  assert.equal(textOf(s.el.querySelector(".search-results-count")), "3 events");
  assert.ok(!s.results().classList.contains("is-stale"));
  assert.equal(run.hasAttribute("aria-busy"), false);
  pending[1].d.resolve(eventsResult(EVENTS.slice(0, 9)));
  await tick(10);
  assert.equal(textOf(s.el.querySelector(".search-results-count")), "3 events", "a superseded answer never replaces a newer one");
  pending[1].d.reject(Object.assign(new Error("late"), { code: "server_error" }));
  await tick(5);
  assert.equal(s.el.querySelector(".error-panel"), null);

  // A cancelled request (the API client aborts the superseded one) is not an error.
  runKey(fire, s.area);
  pending[3].d.reject(Object.assign(new Error("cancelled"), { cancelled: true, code: "cancelled" }));
  await tick(10);
  assert.equal(s.el.querySelector(".error-panel"), null);
  assert.equal(textOf(s.el.querySelector(".search-results-count")), "3 events");
  assert.deepEqual(s.ctx.navigations.filter((n) => n.push).map((n) => n.patch.q), ["second", "third"], "each new query text is one history entry; a re-run is none");
  s.page.destroy();
});

test("a query error is underlined at its position; other failures offer Retry", async () => {
  let mode = "invalid";
  const s = await openSearch(document, {
    query: { q: "eventName= | stats count()" },
    api: backend({
      runQuery: async (body) => {
        if (mode === "invalid") throw Object.assign(new Error("Expected a value after '='."), { code: "invalid_query", position: 10, status: 400 });
        if (mode === "down") throw Object.assign(new Error("The query engine did not answer."), { code: "server_error", status: 502 });
        return eventsResult(matchEvents(body.query));
      },
      validateQuery: async (body) => {
        if (body.query.endsWith("=")) throw Object.assign(new Error("Expected a value after '='."), { code: "invalid_query", position: body.query.length, status: 400 });
        return { valid: true };
      },
    }),
  });
  await tick(10);
  const error = s.el.querySelector(".qe-error");
  assert.equal(textOf(error), "Expected a value after '='. (at character 11)");
  assert.equal(s.area.getAttribute("aria-invalid"), "true");
  assert.ok(s.el.querySelector(".qe-layer .tok-error"), "the position is underlined in the editor");
  assert.match(textOf(s.el.querySelector(".error-panel")), /The query has an error.*Fix it at the underlined position, then run it again\./);
  assert.deepEqual(s.facts(), []);
  same(document.activeElement, s.area, "focus returns to the editor");
  assert.equal(s.results().classList.contains("is-stale"), false);

  // Validation while typing underlines too, without running anything.
  const runs = s.callsTo("runQuery").length;
  type(s.area, "eventName=");
  assert.equal(error.hidden, true, "typing clears the old underline at once");
  await tick(320);
  assert.equal(textOf(error), "Expected a value after '='. (at character 11)");
  type(s.area, "eventName=GetObject");
  await tick(320);
  assert.equal(error.hidden, true);
  assert.equal(s.callsTo("runQuery").length, runs);

  mode = "down";
  runKey(fire, s.area);
  await tick(10);
  const panel = s.el.querySelector(".error-panel");
  assert.match(textOf(panel), /Could not run the search.*The query engine did not answer\. \(server_error, HTTP 502\)/);
  mode = "ok";
  findByText(panel, "Retry", "button").click();
  await tick(10);
  assert.equal(s.facts()[0], count("eventName=GetObject") + " events");
  assert.equal(s.el.querySelector(".error-panel"), null);
  s.page.destroy();
});

test("a range that cannot be searched is explained instead of sent", async () => {
  const s = await openSearch(document, { timeRange: { start: "now", end: "-1h" } });
  await tick(10);
  assert.equal(s.callsTo("runQuery").length, 0);
  assert.match(textOf(s.el.querySelector(".error-panel")), /Could not run the search.*Choose a time range in the picker at the top of the page\./);
  s.ctx.store.set("timeRange", { start: "-1h", end: "now" });
  await tick(10);
  assert.equal(s.callsTo("runQuery").length, 1);
  assert.ok(s.rows().length > 0);
  s.page.destroy();
});

test("a table result shows a chart with a table toggle, and the choice is in the URL", async () => {
  // POST_v1_query.json is the server's answer to this query over the demo data.
  const query = "_type=aws:cloudtrail | stats count() as events by eventName | sort -events | head 8";
  const s = await openSearch(document, { query: { q: query } });
  await tick(10);
  assert.deepEqual(STAGE.columns, ["eventName", "events"]);
  assert.deepEqual(s.facts(), [STAGE.rows.length + " rows from " + STAGE.meta.matched + " events", "0 ms", "Exact"]);
  assert.equal(s.el.querySelector(".search-more"), null, "a table has no Load more");
  assert.equal(textOf(s.el.querySelector(".search-results-count")), STAGE.rows.length + " rows");
  const chart = s.el.querySelector(".search-chart");
  assert.match(textOf(chart), /events by eventName/);
  assert.ok(textOf(chart).includes(STAGE.rows[0][0]));
  assert.equal(s.el.querySelector(".search-results table"), null, "the chart is shown first");
  assert.match(textOf(s.el.querySelector(".search-fields")), /Fields appear here when a search returns events\./);

  const toggle = s.el.querySelector('.segmented[aria-label="Show the result as"]');
  assert.deepEqual(toggle.querySelectorAll("button").map((b) => [textOf(b), b.getAttribute("aria-pressed")]), [["Chart", "true"], ["Table", "false"]]);
  findByText(toggle, "Table", "button").click();
  assert.equal(s.lastPatch().patch.display, "table");
  assert.equal(s.lastPatch().push, false);
  assert.equal(s.el.querySelector(".search-chart"), null);
  assert.deepEqual(s.el.querySelectorAll(".search-results thead th").map((th) => textOf(th)), STAGE.columns);
  assert.deepEqual(s.rows().map((tr) => tr.querySelectorAll("td").map((td) => textOf(td))), STAGE.rows.map((row) => row.map(String)));
  assert.equal(s.callsTo("runQuery").length, 1, "switching the display does not run the query again");
  assert.deepEqual(a11yProblems(document), []);
  const groups = s.el.querySelectorAll('[role="group"]').map((g) => g.getAttribute("aria-label"));
  assert.equal(new Set(groups).size, groups.length, "no two control groups share a name: " + groups.join(" | "));

  // A table that cannot be charted has no toggle.
  s.page.destroy();
  const flat = await openSearch(document, { query: { q: "* | stats count()" }, api: backend({ runQuery: async () => ({ columns: ["count"], rows: [[435]], events: null, meta: STAGE.meta }) }) });
  await tick(10);
  assert.equal(flat.el.querySelector('.segmented[aria-label="Show the result as"]'), null);
  assert.deepEqual(flat.rows().map((tr) => textOf(tr)), ["435"]);
  flat.page.destroy();
});

test("the page follows the URL: Back, links and the global time range each cause one run", async () => {
  const s = await openSearch(document, { query: { q: "eventName=GetObject" } });
  await tick(10);
  assert.equal(s.callsTo("runQuery").length, 1);

  // Back to another query with another range: the page takes both from the URL...
  const next = Object.assign({}, s.ctx, { query: { q: "eventName=AssumeRole", start: "-7d", end: "now" } });
  s.page.update(next);
  assert.equal(s.area.value, "eventName=AssumeRole");
  // ...and when the app then sets the global range, nothing is new.
  s.ctx.store.set("timeRange", { start: "-7d", end: "now" });
  await tick(10);
  assert.equal(s.callsTo("runQuery").length, 2, "one run for a URL that changed the query and the range");
  assert.deepEqual(s.lastCall("runQuery").args[0], { limit: 200, query: "eventName=AssumeRole", start: "-7d", end: "now" });
  assert.equal(s.facts()[0], count("eventName=AssumeRole") + " events");

  // Only the view changed: redraw, no run.
  s.page.update(Object.assign({}, s.ctx, { query: { q: "eventName=AssumeRole", start: "-7d", end: "now", view: "json" } }));
  assert.ok(s.el.querySelector(".search-json-list"));
  assert.equal(s.callsTo("runQuery").length, 2);
  s.page.update(Object.assign({}, s.ctx, { query: { q: "eventName=AssumeRole", start: "-7d", end: "now", cols: "_time,eventName" } }));
  assert.deepEqual(s.el.querySelectorAll("thead th").map((th) => textOf(th)), ["_time", "eventName"]);
  assert.equal(s.callsTo("runQuery").length, 2);

  // The time picker (or a histogram brush) changes the global range: one run, no history entry.
  const pushes = s.ctx.navigations.filter((n) => n.push).length;
  s.ctx.store.set("timeRange", { start: "2026-12-24T09:00:00.000Z", end: "2026-12-24T10:00:00.000Z" });
  await tick(10);
  assert.equal(s.callsTo("runQuery").length, 3);
  assert.deepEqual([s.lastPatch().patch.start, s.lastPatch().patch.end], ["2026-12-24T09:00:00.000Z", "2026-12-24T10:00:00.000Z"]);
  assert.equal(s.ctx.navigations.filter((n) => n.push).length, pushes);
  s.ctx.store.set("timeRange", { start: "2026-12-24T09:00:00.000Z", end: "2026-12-24T10:00:00.000Z" });
  assert.equal(s.callsTo("runQuery").length, 3, "the same range again is not a change");
  s.page.destroy();
});

test("leaving the page cancels its requests and ignores late answers", async () => {
  const cancelled = [];
  const hold = deferred();
  const s = await openSearch(document, { api: Object.assign(backend({ runQuery: () => hold.promise }), { cancel: (key) => cancelled.push(key) }) });
  s.page.destroy();
  assert.deepEqual(cancelled.sort(), ["search-context", "search-export", "search-histogram", "search-history", "search-history-recall", "search-index-spans", "search-indexes", "search-run", "search-suggest", "search-validate"]);
  hold.resolve(eventsResult(EVENTS));
  await tick(10);
  assert.equal(s.rows().length, 0, "an answer after leaving draws nothing");
  s.ctx.store.set("timeRange", { start: "-7d", end: "now" });
  await tick(5);
  assert.equal(s.callsTo("runQuery").length, 1, "the page no longer listens to the time range");
});
