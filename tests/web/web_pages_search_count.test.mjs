// pages/search: the sentence above a result, and the one under its list, say how much of
// the answer is on the page. They are read from the answer's own fields (`more`,
// `matched`, `exact`, `partial`, `truncated`) and from the query that was run: after a
// stage (`| where`, `| dedup`, `| head 10`) `matched` is the count of the filter before
// the stage, not the size of the result.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type } from "./fakedom.mjs";
import { WEB } from "./helpers.mjs";
import { EVENTS, backend, openSearch } from "./searchkit.mjs";

const { document } = installDom();
const model = await import(join(WEB, "pages", "search", "model.js"));

const events = (count) => Array.from({ length: count }, (_, i) => Object.assign({}, EVENTS[i % EVENTS.length], { _id: "evt_" + i, n: i }));
// What POST /v1/query answers over 3,000 events of one user: the filter matched 3,000.
const meta = (fields) => Object.assign({ matched: 3000, scanned: 3000, exact: true, more: false, partial: false, approximate: false, pushdown: false, engine_ms: 3, total_ms: 5, notes: [] }, fields);
const list = (count, fields) => ({ columns: null, rows: null, events: events(count), meta: meta(fields) });
const groups = (count, fields) => ({ columns: ["action", "count"], rows: Array.from({ length: count }, (_, i) => ["action" + i, 750 - i]), events: null, meta: meta(Object.assign({ pushdown: true, scanned: 0 }, fields)) });
const without = (result, field) => {
  const copy = Object.assign({}, result, { meta: Object.assign({}, result.meta) });
  delete copy.meta[field];
  return copy;
};

// `lead` is the first fact above the result; `under` the sentence under the list (null:
// nothing is said there, the list is whole); `page` cases are also opened in the page.
const CASES = [
  // A plain filter: `matched` is the size of the answer.
  { name: "every matching event is shown", query: "who=alice", result: list(10, { matched: 10, scanned: 10 }), lead: "10 events", under: null, page: true },
  { name: "the newest 200 of exactly 3,000", query: "who=alice", result: list(200, { more: true, scanned: 200 }), lead: "Showing the newest 200 of 3,000 events", under: "Showing the newest 200 of 3,000 events", page: true },
  { name: "one event of exactly two", query: "who=alice", result: list(1, { more: true, matched: 2 }), lead: "Showing the newest 1 of 2 events", under: "Showing the newest 1 of 2 events" },
  { name: "more match, re-checked after the index: no count", query: "who=alice", result: list(200, { more: true, exact: false, matched: 200 }), lead: "Showing the newest 200 events; more match", under: "Showing the newest 200 events; more match" },
  { name: "a count that is not exact is not printed as a total", query: "who=alice", result: list(200, { more: true, exact: false, matched: 450 }), lead: "Showing the newest 200 events; more match", under: "Showing the newest 200 events; more match" },
  { name: "a read that stopped early has no total", query: "who=alice", result: list(120, { more: true, exact: false, partial: true, matched: 450 }), lead: "Showing the newest 120 events; more match", under: "Showing the newest 120 events; more match" },
  { name: "the server says this is all of it, whatever it counted", query: "who=alice", result: list(10, { more: false }), lead: "10 events", under: null },
  { name: "an empty editor is the filter `*`", query: "", result: list(200, { more: true }), lead: "Showing the newest 200 of 3,000 events", under: "Showing the newest 200 of 3,000 events" },
  { name: "nothing matches", query: "who=nobody", result: list(0, { matched: 0, scanned: 0 }), lead: "0 events", under: null },
  { name: "no event, in an answer whose read stopped early", query: "who=alice", result: list(0, { more: true, exact: false, partial: true, matched: 0 }), lead: "No events in what was read; more may match", under: "No events in what was read; more may match" },
  // An answer without `more`: a plain filter that matched more than is here is a part.
  { name: "no `more` in the answer, a plain filter", query: "who=alice", result: without(list(200, {}), "more"), lead: "Showing the newest 200 of 3,000 events", under: "Showing the newest 200 of 3,000 events" },
  { name: "no `more` in the answer, behind a stage", query: "who=alice | where n < 10", result: without(list(10, {}), "more"), lead: "10 events", under: null },
  // Behind a stage `matched` is the filter's count: it is not the total of the result.
  { name: "`| where` keeps 10 of the 3,000: the whole result", query: "who=alice | where n < 10", result: list(10, { more: false }), lead: "10 events", under: null, page: true },
  { name: "`| where` keeps 2,500, 200 are here", query: "who=alice | where n < 2500", result: list(200, { more: true, notes: ["Only the first 200 events are shown; narrow the time range, add a filter or raise `limit`."] }), lead: "Showing the first 200 events; more match", under: "Showing the first 200 events; more match", page: true },
  { name: "`| where` keeps 2,500 and all are here", query: "who=alice | where n < 2500", result: list(2500, { more: false }), lead: "2,500 events", under: null },
  { name: "`| head 10` is ten events, not ten of 3,000", query: "who=alice | head 10", result: list(10, { more: false, scanned: 10 }), lead: "10 events", under: null, page: true },
  { name: "`| head 500` under a limit of 200", query: "who=alice | head 500", result: list(200, { more: true, scanned: 200 }), lead: "Showing the first 200 events; more match", under: "Showing the first 200 events; more match" },
  { name: "`| dedup` in capitals and with no spaces", query: "who=alice|DEDUP n", result: list(7, { more: false }), lead: "7 events", under: null },
  { name: "`| sort` puts other events first than the newest", query: "who=alice | sort n", result: list(200, { more: true }), lead: "Showing the first 200 events; more match", under: "Showing the first 200 events; more match" },
  { name: "a stage behind a stage", query: "who=alice | where n < 2500 | head 300", result: list(200, { more: true }), lead: "Showing the first 200 events; more match", under: "Showing the first 200 events; more match" },
  { name: "a read that stopped early behind a stage", query: "who=alice | where n < 10", result: list(4, { more: true, exact: false, partial: true, matched: 1200 }), lead: "Showing the first 4 events; more match", under: "Showing the first 4 events; more match" },
  { name: "a `|` inside a quoted value is no stage", query: 'who="a | head 10"', result: list(200, { more: true }), lead: "Showing the newest 200 of 3,000 events", under: "Showing the newest 200 of 3,000 events" },
  // A table of groups: its rows are not events, and `matched` is what they were made from.
  { name: "a table of groups", query: "who=alice | stats count by action", result: groups(4, {}), lead: "4 rows from 3,000 events", under: null, page: true },
  { name: "one group", query: "who=alice | stats count", result: groups(1, {}), lead: "1 row from 3,000 events", under: null },
  { name: "a table cut at the most one query returns", query: "who=alice | stats count by n", result: groups(3, { more: true, truncated: true }), lead: "3 rows from 3,000 events", under: null, details: "The table is longer than this; export it for every row" },
];

test("the sentence above a result and the one under its list say what the answer's fields say", () => {
  for (const c of CASES) {
    const said = { lead: model.factsLine(c.result, c.query)[0], headline: model.factsHeadline(c.result, c.query)[0], under: model.shownOf(c.result, c.query) };
    assert.deepEqual(said, { lead: c.lead, headline: c.lead, under: c.under }, c.name + " (" + c.query + ")");
    if (c.details) assert.ok(model.factsDetails(c.result, c.query).includes(c.details), c.name + ": " + JSON.stringify(model.factsDetails(c.result, c.query)));
  }
});

test("a whole answer is never called a part, and a total is printed only for a plain filter the index counted", () => {
  for (const c of CASES) {
    const meta = c.result.meta;
    const lead = model.factsLine(c.result, c.query)[0];
    const under = model.shownOf(c.result, c.query);
    if (meta.more === false) {
      assert.equal(under, null, c.name + ": the server said `more: false` and the page says under the list: " + JSON.stringify(under));
      assert.doesNotMatch(lead, /^Showing| of /, c.name + ": a whole answer is headed: " + JSON.stringify(lead));
    }
    if (meta.more === true && Array.isArray(c.result.events)) assert.ok(under, c.name + ": more match and nothing under the list says so");
    const total = / of [\d,]+ events/.test(lead);
    const counted = !c.query.includes("|") || c.query.includes('"');
    assert.equal(total, Boolean(total && counted && meta.exact === true && !meta.partial), c.name + ": a total where the answer gives none: " + JSON.stringify(lead));
    if (!Array.isArray(c.result.events)) assert.doesNotMatch(lead, /^[\d,]+ events?$|newest|first/, c.name + ": rows of a table are not events: " + JSON.stringify(lead));
  }
});

test("the page says it: the first fact above the result and the foot of the list", async () => {
  for (const c of CASES.filter((one) => one.page)) {
    const s = await openSearch(document, { api: backend({ runQuery: async () => c.result }), query: { q: c.query } });
    await tick(20);
    const foot = s.el.querySelector(".search-more-text");
    assert.deepEqual({ lead: s.facts()[0], under: foot ? textOf(foot) : null }, { lead: c.lead, under: c.under === null ? null : c.under + "." }, c.name + " (" + c.query + ")");
    assert.equal(s.lastCall("runQuery").args[0].query, c.query);
    s.page.destroy();
  }
});

test("a cut result behind a stage can be loaded further, and at the most the way on is not \"older events\"", async () => {
  const answers = { 200: list(200, { more: true }), 1000: list(1000, { more: true }), 5000: list(2500, { more: false }) };
  const s = await openSearch(document, { api: backend({ runQuery: async (body) => answers[body.limit] }), query: { q: "who=alice | where n < 2500" } });
  await tick(20);
  assert.match(textOf(s.el.querySelector(".search-more")), /^Showing the first 200 events; more match\.\s*Load more$/);
  s.el.querySelector(".search-more button").click();
  await tick(20);
  assert.equal(s.lastCall("runQuery").args[0].limit, 1000);
  assert.equal(s.facts()[0], "Showing the first 1,000 events; more match");
  s.el.querySelector(".search-more button").click();
  await tick(20);
  assert.equal(s.lastCall("runQuery").args[0].limit, 5000);
  assert.equal(s.facts()[0], "2,500 events");
  assert.equal(s.el.querySelector(".search-more"), null, "all 2,500 are here: nothing under the list");
  s.page.destroy();

  // No further limit to ask for, and still cut: the rest is not "older", the order is the stages'.
  const most = await openSearch(document, { api: backend({ runQuery: async () => list(200, { more: true }) }), query: { q: "who=alice | sort n" } });
  await tick(20);
  most.el.querySelector(".search-more button").click();
  await tick(20);
  assert.equal(most.lastCall("runQuery").args[0].limit, 1000);
  assert.equal(most.el.querySelector(".search-more button"), null, "200 events under a limit of 1,000: the limit did not cut the list");
  assert.match(textOf(most.el.querySelector(".search-more")), /^Showing the first 200 events; more match\.\s*This is the most one search shows\. Narrow the time range or add a filter to see the rest\.$/);
  most.page.destroy();
});

test("an answer with no event whose read stopped early is not shown as \"nothing matches\"", async () => {
  const note = "The scan stopped at 200,000 events; narrow the time range.";
  const cut = list(0, { more: true, exact: false, partial: true, matched: 0, scanned: 200000, notes: [note] });
  const s = await openSearch(document, { api: backend({ runQuery: async () => cut }), query: { q: "who=alice" } });
  await tick(20);
  assert.deepEqual(s.facts(), ["No events in what was read; more may match", "5 ms", "Partial"]);
  const body = textOf(s.results());
  assert.doesNotMatch(body, /No events match|Nothing matched/, "the read stopped early; the page says: " + JSON.stringify(body));
  assert.match(body, /No events found in the part that was read/);
  assert.ok(body.includes("events that match may exist") && body.includes(note), body);
  s.page.destroy();

  // The control: an answer that is whole and empty is "nothing matches".
  const none = await openSearch(document, { api: backend({ runQuery: async () => list(0, { matched: 0, scanned: 0 }) }), query: { q: "who=nobody" } });
  await tick(20);
  assert.equal(none.facts()[0], "0 events");
  assert.match(textOf(none.results()), /No events match/);
  none.page.destroy();
});

test("History says whose count it shows for a query with a stage", async () => {
  const { historyFacts } = await import(join(WEB, "pages", "search", "history.js"));
  const row = (text, matched) => model.historyRows([{ id: "h1", query: text, start: "-24h", end: "now", runs: 1, matched, how: "query" }])[0];
  assert.equal(historyFacts(row("who=alice", 3000)), "Last 24 hours \u00b7 3,000 events");
  assert.equal(historyFacts(row("who=alice | where n < 10", 3000)), "Last 24 hours \u00b7 the filter matched 3,000 events");
  assert.equal(historyFacts(row("who=alice | head 1", 1)), "Last 24 hours \u00b7 the filter matched 1 event");
  assert.equal(historyFacts(row("who=alice | stats count by action", 3000)), "Last 24 hours \u00b7 the filter matched 3,000 events");
  assert.equal(historyFacts(row('who="a | head 10"', 12)), "Last 24 hours \u00b7 12 events");
});

test("the sentence is for the query that gave the result, not for what the editor holds since", async () => {
  // A plain filter was run; then a stage is typed and not run, and the view is switched.
  const s = await openSearch(document, { api: backend({ runQuery: async () => list(200, { more: true }) }), query: { q: "who=alice" } });
  await tick(20);
  type(s.area, "who=alice | where n < 10");
  s.el.querySelector('.segmented[aria-label="View"]').querySelectorAll("button").find((b) => textOf(b) === "JSON").click();
  assert.equal(s.callsTo("runQuery").length, 1, "typing does not run the search");
  assert.equal(s.facts()[0], "Showing the newest 200 of 3,000 events");
  s.el.querySelector('.segmented[aria-label="View"]').querySelectorAll("button").find((b) => textOf(b) === "Table").click();
  assert.equal(textOf(s.el.querySelector(".search-more-text")), "Showing the newest 200 of 3,000 events.");
  s.page.destroy();
});
