// pages/search: what the page says when a search finds nothing although the index holds
// events outside the time range ("Search all time"), and how a query error is shown: the
// server's message word for word and its position underlined in the editor.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire, type, findByText } from "./fakedom.mjs";
import { WEB, fixture, a11yProblems } from "./helpers.mjs";
import { backend, openSearch, runKey } from "./searchkit.mjs";
import { boot } from "./appkit.mjs";

const { document } = installDom();
const model = await import(join(WEB, "pages", "search", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const NOW = Date.parse("2026-12-24T12:00:00Z");
const DAY = 86400000;
const OLD = [
  { name: "bots", builtin: false, earliest_at: "2018-08-10T00:00:00.500Z", latest_at: "2018-08-31T23:59:10Z" },
  { name: "_audit", builtin: true, earliest_at: "2026-12-01T00:00:00Z", latest_at: "2026-12-24T11:00:00Z" },
  { name: "empty", builtin: false, earliest_at: null, latest_at: null },
];

test("events outside the range: which indexes, and the range that holds them all", () => {
  assert.deepEqual(model.eventsOutside(OLD, ["bots"], NOW - DAY, NOW, NOW), { start: "2018-08-10T00:00:00Z", end: "now", names: ["bots"], earliest: Date.parse(OLD[0].earliest_at), latest: Date.parse(OLD[0].latest_at) });
  assert.deepEqual(model.eventsOutside(OLD, null, NOW - DAY, NOW, NOW).names, ["bots"], "built-in indexes are not counted unless they were searched");
  assert.equal(model.eventsOutside(OLD, ["empty"], NOW - DAY, NOW, NOW), null, "an index with no events");
  assert.equal(model.eventsOutside(OLD, ["bots"], Date.parse("2018-01-01T00:00:00Z"), NOW, NOW), null, "the range already holds every event");
  const ahead = model.eventsOutside([{ name: "clock", earliest_at: "2026-12-24T11:00:00Z", latest_at: "2026-12-25T09:00:30Z" }], null, NOW - DAY, NOW, NOW);
  assert.deepEqual([ahead.start, ahead.end], ["2026-12-24T11:00:00Z", "2026-12-25T09:01:00Z"], "events stamped after now are inside the offered range");
});

test("nothing in the range but old events in the index: Search all time runs over all of them", async () => {
  const api = backend({ listIndexes: async () => ({ items: OLD, next: null, total: OLD.length }), runQuery: async () => ({ events: [], meta: { exact: true, partial: false, more: false, matched: 0, notes: [], indexes: ["bots"] } }) });
  const s = await openSearch(document, { api });
  await tick(12);
  const empty = s.el.querySelector(".empty");
  assert.match(textOf(empty), /No events match\s*There are no events in the last 24 hours\. The index bots holds events from .*2018.* to .*2018/);
  assert.equal(findByText(empty, "Search the last 7 days", "button"), null, "one primary action");
  findByText(empty, "Search all time", "button").click();
  assert.deepEqual(s.ctx.store.get("timeRange"), { start: "2018-08-10T00:00:00Z", end: "now" });
  await tick(12);
  assert.deepEqual([s.lastCall("runQuery").args[0].start, s.lastCall("runQuery").args[0].end], ["2018-08-10T00:00:00Z", "now"]);
  assert.equal(findByText(s.el.querySelector(".empty"), "Search all time", "button"), null, "not offered again once the range holds everything");
  assert.deepEqual(a11yProblems(document), []);
  s.page.destroy();

  // A role that cannot list indexes gets the plain empty state and no extra request.
  const me = JSON.parse(JSON.stringify(fixture("_me.json").analyst));
  me.permissions = me.permissions.filter((p) => p !== "indexes:read");
  const plain = await openSearch(document, { api: backend({ runQuery: async () => ({ events: [], meta: { exact: true, matched: 0, notes: [] } }) }), me });
  await tick(12);
  assert.ok(findByText(plain.el.querySelector(".empty"), "Search the last 7 days", "button"));
  assert.equal(plain.callsTo("listIndexes").length, 0);
  plain.page.destroy();
});

test("a query error: the server's message as it came, and its position marked in the editor", async () => {
  const message = "`timechart` needs a bucket size first, for example `timechart span=5m count()`; found `count` (at character 33)";
  const refuse = () => Promise.reject(errorFromResponse(400, { error: { code: "invalid_query", message, position: 33 } }, "POST", "/v1/query"));
  const s = await openSearch(document, { api: backend({ runQuery: refuse, validateQuery: refuse, queryHistogram: refuse }) });
  type(s.area, "_type=aws:cloudtrail | timechart count()");
  runKey(fire, s.area);
  await tick(12);
  assert.equal(s.area.getAttribute("aria-invalid"), "true");
  const line = s.el.querySelector(".qe-error");
  assert.equal(textOf(line).trim(), message, "word for word, with no second position added");
  assert.ok(textOf(s.results().querySelector(".error-panel")).includes(message));
  const marked = s.el.querySelector(".qe-layer .qe-bad, .qe-layer .qe-err, .qe-layer [class*='error'], .qe-layer [class*='bad']");
  assert.ok(marked, "a span of the editor's layer is marked as the error");
  assert.equal("_type=aws:cloudtrail | timechart count()".indexOf(textOf(marked)), 33, "the mark starts at the server's position");
  assert.deepEqual(a11yProblems(document), []);
  s.page.destroy();
});

test("against the real server: Live polls with the cursor it was given and a query with stages turns it off; a timechart without a bucket size is underlined where the server says", async (t) => {
  const app = await boot(t, { hash: "#/search" });
  const area = await app.until(() => app.main().querySelector("textarea"), "the editor");

  // Live: the first poll has no cursor, the second carries the `next` of the first.
  type(area, "_type=aws:cloudtrail");
  findByText(app.main(), "Live", "button").click();
  await app.until(() => app.main().querySelector(".search-live-event"), "the first live events");
  await app.until(() => app.sent("POST", "/v1/query/tail").filter((p) => p.status).length >= 2, "the answer to the second poll");
  const polls = app.sent("POST", "/v1/query/tail");
  assert.deepEqual(polls.slice(0, 2).map((p) => p.status), [200, 200]);
  const firstAsk = JSON.parse(polls[0].body);
  assert.deepEqual(Object.keys(firstAsk).sort(), ["limit", "query"]);
  assert.equal(firstAsk.query, "_type=aws:cloudtrail");
  const secondAsk = JSON.parse(polls[1].body);
  assert.equal(secondAsk.after, JSON.parse(polls[0].reply).next, "the cursor of the answer before");
  assert.equal(secondAsk.query, firstAsk.query);
  assert.match(textOf(app.main().querySelector(".search-live-status")), /^Live\. \d[\d,]* events? shown, the newest last\. Events appear about \d+ s after they are ingested\.$/);

  // A text that is not a query: the server says where, the editor marks it, Live waits.
  type(area, "_type=aws:cloudtrail and (");
  runKey(fire, area);
  await app.until(() => area.getAttribute("aria-invalid") === "true", "the error of the live query");
  const unread = app.sent("POST", "/v1/query/tail").at(-1);
  assert.equal(unread.status, 400);
  assert.equal(JSON.parse(unread.reply).error.code, "invalid_query");
  assert.equal(findByText(app.main(), "Live", "button").getAttribute("aria-pressed"), "true");
  assert.ok(textOf(app.main().querySelector(".search-live-notes")).startsWith("Live cannot start: " + JSON.parse(unread.reply).error.message));

  // A query with stages cannot be tailed: the server says so, Live goes off, and the
  // search of the same text runs instead.
  const staged = "_type=aws:cloudtrail | stats count() by eventName";
  type(area, staged);
  runKey(fire, area);
  await app.until(() => findByText(app.main(), "Live", "button").getAttribute("aria-pressed") === "false", "Live to go off");
  const refusedTail = app.sent("POST", "/v1/query/tail").at(-1);
  assert.equal(refusedTail.status, 400);
  assert.equal(JSON.parse(refusedTail.reply).error.code, "unsupported_query");
  assert.ok(textOf(app.main().querySelector(".search-live-note")).startsWith("Live is off. " + JSON.parse(refusedTail.reply).error.message));
  await app.until(() => app.sent("POST", "/v1/query").filter((r) => r.status === 200 && JSON.parse(r.body).query === staged).length > 0, "the search of the staged query");
  const tailed = app.sent("POST", "/v1/query/tail").length;

  const text = "_type=aws:cloudtrail | timechart count()";
  type(area, text);
  runKey(fire, area);
  await app.until(() => area.getAttribute("aria-invalid") === "true", "the error");
  const sent = app.sent("POST", "/v1/query").at(-1);
  assert.equal(sent.status, 400);
  const error = JSON.parse(sent.reply).error;
  assert.equal(error.code, "invalid_query");
  assert.equal(typeof error.position, "number");
  assert.equal(textOf(app.main().querySelector(".qe-error")).trim(), error.message);
  const marked = app.main().querySelector(".qe-layer .qe-bad, .qe-layer .qe-err, .qe-layer [class*='error'], .qe-layer [class*='bad']");
  assert.equal(text.indexOf(textOf(marked)), error.position);
  assert.equal(app.sent("POST", "/v1/query/tail").length, tailed, "nothing is polled once Live is off");
  assert.deepEqual(app.errors, []);
});

test("Load more asks again with a higher limit, a step at a time, and leaves the chart alone", async () => {
  const many = (limit) => ({ columns: null, rows: null, events: Array.from({ length: Math.min(limit, 1200) }, (_, i) => ({ _id: "e" + i, _time: "2026-12-24T10:00:00Z", _type: "demo", _raw: "event " + i })), meta: { exact: true, pushdown: true, matched: 1200, more: limit < 1200, partial: false, indexes: ["demo-cloud"], notes: limit < 1200 ? ["Only the first " + limit + " events are shown; narrow the time range, add a filter or raise `limit`."] : [], total_ms: 4, engine_ms: 2 } });
  const s = await openSearch(document, { api: backend({ runQuery: async (body) => many(body.limit) }) });
  await tick(10);
  assert.deepEqual(s.facts(), ["Showing the newest 200 of 1,200 events", "4 ms", "Exact"]);
  // The server's note about the limit and the indexes searched are details, not a banner.
  const details = s.el.querySelectorAll(".search-facts-detail li").map((li) => textOf(li));
  assert.ok(details.includes("Searched the index demo-cloud"));
  assert.ok(details.some((line) => line.startsWith("Only the first 200 events are shown")));
  assert.equal(s.el.querySelector(".search-results .notice"), null);
  assert.equal(s.el.querySelector(".search-results .truth"), null);

  const histograms = s.callsTo("queryHistogram").length;
  findByText(s.el.querySelector(".search-more"), "Load more", "button").click();
  await tick(10);
  assert.deepEqual(s.lastCall("runQuery").args[0], { limit: 1000, query: "*", start: "-24h", end: "now" }, "nothing but the limit changes, and no unknown field is sent");
  assert.equal(s.callsTo("queryHistogram").length, histograms, "the chart is not asked for again");
  assert.deepEqual(s.facts()[0], "Showing the newest 1,000 of 1,200 events");
  findByText(s.el.querySelector(".search-more"), "Load more", "button").click();
  await tick(10);
  assert.equal(s.lastCall("runQuery").args[0].limit, 5000);
  assert.equal(s.facts()[0], "1,200 events");
  assert.equal(s.el.querySelector(".search-more"), null, "everything is shown: nothing more to load");

  // A new search starts from the first step again.
  type(s.area, "eventName=AssumeRole");
  runKey(fire, s.area);
  await tick(10);
  assert.equal(s.lastCall("runQuery").args[0].limit, 200);
  assert.deepEqual(a11yProblems(document), []);
});

test("a search that stopped early keeps its warning; the limit steps end at 10,000", async () => {
  assert.deepEqual([200, 1000, 5000, 10000].map((limit) => model.nextLimit(limit, limit)), [1000, 5000, 10000, null]);
  assert.equal(model.nextLimit(200, 120), null, "the limit did not cut this list: raising it brings nothing");
  const partial = { columns: null, rows: null, events: [{ _id: "e1", _time: "2026-12-24T10:00:00Z", _type: "demo", _raw: "one" }], meta: { exact: false, pushdown: false, matched: 1, scanned: 50000, more: true, partial: true, notes: ["The scan stopped at 50,000 events; narrow the time range."], total_ms: 900 } };
  const s = await openSearch(document, { api: backend({ runQuery: async () => partial }) });
  await tick(10);
  assert.deepEqual(s.facts(), ["Showing the newest 1 event; more match", "900 ms", "Partial"]);
  assert.deepEqual(s.el.querySelectorAll(".search-results .truth-mark").map((n) => textOf(n)), ["Partial", "More results exist"]);
  assert.match(textOf(s.el.querySelector(".search-results .notice")), /The scan stopped at 50,000 events/);
  assert.equal(findByText(s.el.querySelector(".search-more"), "Load more", "button"), null);
  assert.match(textOf(s.el.querySelector(".search-more")), /The search stopped early/);
  assert.deepEqual(a11yProblems(document), []);
});
