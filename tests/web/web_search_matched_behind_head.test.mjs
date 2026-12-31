// Search and its History dialog for a query that stopped at a `head`.
//
// 3,000 events match `msg=*ell*`, a filter that is checked event by event. `| head 5`
// has its five and the read stops. The server gave `matched: 5` for that run and kept
// it in the history, and the dialog printed "the filter matched 5 events" beside the
// query. The server now says that nobody counted: the answer has `matched: null` and
// `at_least: 5` with `more: false`, and the history entry `matched: null`, `more: true`
// and `at_least: 5`. The page reads both as "at least".

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, makeCtx } from "./helpers.mjs";
import { EVENTS, backend, openSearch } from "./searchkit.mjs";

const { document } = installDom();
const model = await import(join(WEB, "pages", "search", "model.js"));
const { historyFacts, openHistory } = await import(join(WEB, "pages", "search", "history.js"));

const ROWS = 5; // what `head 5` takes
const HEAD = "msg=*ell* | head 5";
const COUNT = "msg=*ell* | head 5 | stats count() as events";

// An entry as GET /v1/query/history gives it. `ran_at` is left out, so that a line does
// not depend on the day the test runs.
let made = 0;
const entry = (query, counts) => Object.assign({ id: "h_" + (made += 1), query, start: "-24h", end: null, ran_at: null, runs: 1, total_ms: 12, source: "app", how: "query" }, counts);
const facts = (query, counts) => historyFacts(model.historyRows([entry(query, counts)])[0]);
// What the server keeps for a run that stopped at a `head`, and for one it counted.
const STOPPED = { matched: null, more: true, at_least: ROWS };
const COUNTED = { matched: 3000, more: false, at_least: null };

// What POST /v1/query answers for the two queries.
const meta = (fields) => Object.assign({ matched: null, at_least: ROWS, scanned: ROWS, exact: false, more: false, partial: false, approximate: false, pushdown: false, engine_ms: 3, total_ms: 5, notes: [] }, fields);
const events = { columns: null, rows: null, events: EVENTS.slice(0, ROWS), meta: meta({}) };
const table = { columns: ["events"], rows: [[ROWS]], events: null, meta: meta({}) };
const counted = (result) => {
  const copy = Object.assign({}, result, { meta: Object.assign({}, result.meta, { matched: 3000, exact: true }) });
  delete copy.meta.at_least;
  return copy;
};

test("the history line of a run that stopped at a head says at least, not the rows of the head as a total", () => {
  for (const query of [HEAD, "msg=*ell* | eval x = 1 | head 5", COUNT]) {
    const line = facts(query, STOPPED);
    assert.equal(line, "Last 24 hours \u00b7 the filter matched at least 5 events", query);
    assert.doesNotMatch(line, /matched 5 events/, query);
  }
  assert.equal(facts(HEAD, { matched: null, more: true, at_least: 1 }), "Last 24 hours \u00b7 the filter matched at least 1 event");
});

test("the History dialog prints such a run beside one that was counted", async () => {
  const items = [entry(HEAD, STOPPED), entry("_type=t | head 5", COUNTED)];
  const ctx = await makeCtx({ api: { getQueryHistory: async () => ({ items, next: null, total: items.length }) }, path: "/search" });
  const dialog = openHistory(ctx, {});
  await tick(10);
  const lines = document.getElementById("overlays").querySelectorAll(".search-history-facts").map((line) => textOf(line));
  assert.deepEqual(lines, ["Last 24 hours \u00b7 the filter matched at least 5 events", "Last 24 hours \u00b7 the filter matched 3,000 events"]);
  dialog.close();
});

test("above a table made behind a head the page says from at least so many events", () => {
  assert.equal(model.factsLine(table, COUNT)[0], "1 row from at least 5 events");
  assert.equal(model.factsHeadline(table, COUNT)[0], "1 row from at least 5 events");
  assert.equal(model.factsLine(Object.assign({}, table, { meta: meta({ at_least: 1 }) }), COUNT)[0], "1 row from at least 1 event");
});

test("the events of a head are the whole answer, and no count stands beside them", () => {
  assert.equal(model.factsLine(events, HEAD)[0], "5 events");
  assert.equal(model.shownOf(events, HEAD), null, "nothing is said under a list that is whole");
  assert.deepEqual(model.eventsShown(events, HEAD), { whole: true, staged: true, text: "5 events" });
});

test("the page says it for both answers", async () => {
  for (const [query, result, lead] of [[HEAD, events, "5 events"], [COUNT, table, "1 row from at least 5 events"]]) {
    const s = await openSearch(document, { api: backend({ runQuery: async () => result }), query: { q: query } });
    await tick(20);
    assert.equal(s.facts()[0], lead, query);
    assert.equal(s.el.querySelector(".search-more-text"), null, query);
    s.page.destroy();
  }
});

// --- controls: a number where the server counted, and none where it gives none ------------------

test("control: a total is printed as a total", () => {
  assert.equal(facts("_type=t | head 5", COUNTED), "Last 24 hours \u00b7 the filter matched 3,000 events");
  assert.equal(model.factsLine(counted(table), COUNT)[0], "1 row from 3,000 events");
  assert.equal(model.factsLine(counted(events), HEAD)[0], "5 events");
});

test("control: an answer that gives neither number prints none, and `matched` goes before `at_least`", () => {
  const neither = Object.assign({}, table, { meta: meta({ at_least: null }) });
  assert.equal(model.factsLine(neither, COUNT)[0], "1 row");
  const both = Object.assign({}, table, { meta: meta({ matched: 3000, at_least: ROWS }) });
  assert.equal(model.factsLine(both, COUNT)[0], "1 row from 3,000 events");
  for (const odd of ["5", true, NaN, {}]) assert.equal(model.factsLine(Object.assign({}, table, { meta: meta({ at_least: odd }) }), COUNT)[0], "1 row", String(odd));
});
