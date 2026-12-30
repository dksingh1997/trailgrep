// pages/search: the "Events over time" chart when its own request fails.
//
// The chart and the results are two requests. A chart that could not be loaded must not
// go on showing the bars of the search before it: they would stand above the new results
// and read as theirs.

import test from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, tick, fire, type, findByText } from "./fakedom.mjs";
import { a11yProblems } from "./helpers.mjs";
import { HISTOGRAM, backend, deferred, openSearch, runKey } from "./searchkit.mjs";

const { document } = installDom();

const card = (s) => s.el.querySelector(".search-histogram");
const bars = (s) => card(s).querySelectorAll("path.bar").length;
const summary = (s) => {
  const svg = card(s).querySelector("svg.chart-svg");
  return svg ? svg.getAttribute("aria-label") : null;
};
const toggle = (s) => card(s).querySelector(".segmented") || card(s).querySelector('[role="radiogroup"]') || card(s).querySelector('[role="group"]');
const unavailable = () => Object.assign(new Error("The search service is not available"), { code: "unavailable", status: 503 });
const ONE = { buckets: [{ t: "2026-12-24T11:00:00Z", count: 7 }], span_seconds: 3600, partial: true, more: false };

async function rerun(s, text) {
  type(s.area, text);
  runKey(fire, s.area);
  await tick(10);
}

test("a chart that could not be loaded takes the bars of the search before it away and says so", async () => {
  let fail = false;
  const s = await openSearch(document, { api: backend({ queryHistogram: async () => (fail ? Promise.reject(unavailable()) : HISTOGRAM) }) });
  await tick(10);
  assert.ok(HISTOGRAM.buckets.some((b) => b.count > 0));
  assert.ok(bars(s) > 0, "the first search has its chart");

  fail = true;
  await rerun(s, "eventName=GetObject");
  assert.ok(s.rows().length > 0, "the results of the new search are shown");
  assert.equal(bars(s), 0, "no bar of the search before stands above them");
  assert.equal(summary(s), null);
  assert.match(textOf(card(s)), /The chart could not be loaded\. The search service is not available/);
  assert.doesNotMatch(textOf(card(s)), /No events in this time range/, "a chart that failed does not say there were no events");
  assert.doesNotMatch(textOf(card(s)), /Drag across the bars/);
  assert.equal(card(s).querySelector(".search-histogram-marks").childNodes.length, 0, "nor do the marks of the old chart stay");
  assert.equal(card(s).querySelector('[role="alert"]') !== null, true, "it is said so that it is heard");
  assert.equal(card(s).querySelector(".chart-host"), null, "the chart itself is not in the card");
  assert.deepEqual(a11yProblems(document), []);

  // Try again asks for both again; the chart comes back with its own bars.
  fail = false;
  const asked = s.callsTo("queryHistogram").length;
  findByText(card(s), "Try again", "button").click();
  await tick(10);
  assert.equal(s.callsTo("queryHistogram").length, asked + 1);
  assert.ok(bars(s) > 0);
  assert.doesNotMatch(textOf(card(s)), /could not be loaded/);
  assert.match(textOf(card(s)), /Drag across the bars/);
});

test("the table of a chart that failed is not offered, and comes back with the chart", async () => {
  let fail = false;
  const s = await openSearch(document, { api: backend({ queryHistogram: async () => (fail ? Promise.reject(unavailable()) : HISTOGRAM) }) });
  await tick(10);
  const tableButton = () => findByText(card(s), "Table", "button") || findByText(card(s), "Table");
  assert.ok(tableButton(), "a chart has its table");
  assert.equal(toggle(s).hidden, false);
  fail = true;
  await rerun(s, "eventName=GetObject");
  assert.equal(toggle(s).hidden, true, "there is no table of bars that were not loaded");
  fail = false;
  await rerun(s, "eventName=AssumeRole");
  assert.equal(toggle(s).hidden, false);
});

test("a query with an error leaves no chart of the query before it", async () => {
  const refuse = () => Promise.reject(Object.assign(new Error("unexpected `|` (at character 3)"), { code: "invalid_query", status: 400, position: 3 }));
  let bad = false;
  const s = await openSearch(document, {
    api: backend({
      queryHistogram: async () => (bad ? refuse() : HISTOGRAM),
      runQuery: async (body) => (bad ? refuse() : backend().runQuery(body)),
      validateQuery: async () => (bad ? refuse() : backend().validateQuery()),
    }),
  });
  await tick(10);
  assert.ok(bars(s) > 0);
  bad = true;
  await rerun(s, "a || b");
  assert.equal(bars(s), 0);
  assert.match(textOf(card(s)), /No chart: the query has an error\./);
  // The editor and the results say what the error is: the chart does not say it a third time.
  assert.equal(card(s).querySelector('[role="alert"]'), null);
  assert.doesNotMatch(textOf(card(s)), /Try again/);
});

test("the answer for an older search never replaces the chart of a newer one, whether it worked or failed", async () => {
  const first = deferred();
  const second = deferred();
  const third = deferred();
  const waiting = [first, second, third];
  const s = await openSearch(document, { api: backend({ queryHistogram: () => waiting.shift().promise }) });
  await tick(5);
  await rerun(s, "eventName=GetObject");
  second.resolve(ONE);
  await tick(5);
  assert.match(summary(s), /^7 events in 1 buckets/);
  first.resolve(HISTOGRAM); // late, for the search that was replaced
  await tick(5);
  assert.match(summary(s), /^7 events in 1 buckets/, "the older answer is dropped");
  assert.match(textOf(card(s)), /Partial/, "and the marks stay those of the newer chart");

  // The same for an older request that fails late: it takes nothing away.
  await rerun(s, "eventName=AssumeRole");
  const fourth = deferred();
  waiting.push(fourth);
  await rerun(s, "eventName=ListBuckets");
  fourth.resolve(ONE);
  await tick(5);
  third.reject(unavailable());
  await tick(5);
  assert.match(summary(s), /^7 events in 1 buckets/);
  assert.doesNotMatch(textOf(card(s)), /could not be loaded/);
});

test("a failed chart stays said while the next search loads, and Load more leaves it as it is", async () => {
  const pending = deferred();
  let hold = false;
  const many = (limit) => ({ columns: null, rows: null, events: Array.from({ length: Math.min(limit, 1200) }, (_, i) => ({ _id: "e" + i, _time: "2026-12-24T10:00:00Z", _type: "demo", _raw: "event " + i })), meta: { exact: true, pushdown: true, matched: 1200, more: limit < 1200, partial: false, notes: [], total_ms: 4, engine_ms: 2 } });
  const s = await openSearch(document, { api: backend({ runQuery: async (body) => many(body.limit), queryHistogram: () => (hold ? pending.promise : Promise.reject(unavailable())) }) });
  await tick(10);
  // The first chart of the page failed: it does not say that there were no events.
  assert.match(textOf(card(s)), /The chart could not be loaded/);
  assert.doesNotMatch(textOf(card(s)), /No events in this time range/);
  assert.equal(bars(s), 0);

  // Load more is the same search with a higher limit: the chart is not asked for again.
  const asked = s.callsTo("queryHistogram").length;
  findByText(s.el.querySelector(".search-more"), "Load more", "button").click();
  await tick(10);
  assert.equal(s.callsTo("queryHistogram").length, asked);
  assert.match(textOf(card(s)), /The chart could not be loaded/);
  assert.equal(card(s).querySelector(".search-histogram-failed").classList.contains("is-stale"), false, "nothing is being asked for");

  hold = true;
  type(s.area, "eventName=GetObject");
  runKey(fire, s.area);
  await tick(5);
  assert.match(textOf(card(s)), /The chart could not be loaded/, "what is known stays until the answer is in");
  assert.ok(card(s).querySelector(".search-histogram-failed").classList.contains("is-stale"), "and is shown as being asked for again");
  pending.resolve(HISTOGRAM);
  await tick(10);
  assert.ok(bars(s) > 0);
  assert.equal(card(s).querySelector(".search-histogram-failed"), null);
});
