// Search: what is made from a result is made of the query that gave it.
//
// The editor can hold a text that was typed after the last run and never run. The
// result on screen is still the answer to the query before it. Its chart, a dashboard
// panel made from it, an export of it and "Load more" under it go by the query that gave
// the result. Read with the editor's text instead, a table loses its chart, a panel is
// saved with one query and the chart type of another, a file holds events nobody looked
// at, and the events of a query that was never run stand under the chart of another.
//
// The other half: a result that has left the screen (an error or the live tail stands in
// its place) is not there to draw again, to export, or to make a panel of.

import test from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, tick, fire, type, findByText } from "./fakedom.mjs";
import { fixture } from "./helpers.mjs";
import { EVENTS, STAGE, backend, deferred, eventsResult, matchEvents, openSearch, runKey } from "./searchkit.mjs";

const { document } = installDom();

const BY_NAME = "_type=aws:cloudtrail | stats count() as events by eventName | sort -events | head 8";
const COUNT = "* | stats count()";
const TYPED = "eventName=PutObject";
const ONE_NUMBER = { columns: ["count"], rows: [[12]], events: null, meta: { exact: true, matched: 12, scanned: 12, more: false, partial: false, approximate: false, notes: [] } };
const NEEDS_RESULT = ["Export as CSV", "Export as JSON lines", "Add to dashboard"];
const OTHER_QUERY = "the editor holds a different query now, and that one has no result yet";

const menu = (s) => {
  findByText(s.el, "Actions", "button").click();
  return s.overlays().querySelectorAll('[role="menuitem"]');
};
const choose = (s, label) => menu(s).find((item) => textOf(item) === label).click();
// The items of the Actions menu that cannot be chosen now.
const disabledItems = (s) => {
  const items = menu(s).filter((item) => item.getAttribute("aria-disabled") === "true" || item.disabled).map((item) => textOf(item));
  fire(document.body, "pointerdown"); // closes the menu
  return items;
};
const display = (s) => s.el.querySelector('.segmented[aria-label="Show the result as"]');
const loadMore = (s) => findByText(s.el.querySelector(".search-more"), "Load more", "button");
// The default answers, with one query held back until the test lets it go.
const holding = (query, held) => backend({ runQuery: (body) => (body.query === query ? held.promise : Promise.resolve(eventsResult(matchEvents(body.query), body.limit))) });

// Open Search. The page is put away when the test ends, also when it fails: a live tail
// or a timer left behind would keep the run alive for minutes.
async function open(t, options) {
  const s = await openSearch(document, options);
  t.after(() => s.page.destroy());
  return s;
}

// Open Search on a query, wait for its result, then type another text and do not run it.
async function typedAfter(t, query, answer) {
  const s = await open(t, { api: backend({ runQuery: async () => answer }), query: { q: query } });
  await tick(10);
  const runs = s.callsTo("runQuery").length;
  type(s.area, TYPED);
  await tick(5);
  assert.equal(s.callsTo("runQuery").length, runs, "typing runs nothing");
  return s;
}

test("the chart of a result stays its chart when the editor's text changes and is not run", async (t) => {
  const s = await typedAfter(t, BY_NAME, STAGE);
  assert.ok(s.el.querySelector(".search-chart"), "the table of counts by name is drawn as a chart");
  // Any redraw will do; switching to the table and back is one a reader makes.
  findByText(display(s), "Table", "button").click();
  await tick(5);
  assert.ok(display(s), "the switch between chart and table is still there after a redraw");
  findByText(display(s), "Chart", "button").click();
  await tick(5);
  assert.ok(s.el.querySelector(".search-chart"), "and the chart can be had back");
});

test("a dashboard panel is made of the query that gave the result, and the dialog says which", async (t) => {
  const s = await typedAfter(t, COUNT, ONE_NUMBER);
  choose(s, "Add to dashboard");
  await tick(10);
  const dialog = s.overlays().querySelector('[role="dialog"]');
  assert.equal(dialog.querySelector('input[name="title"]').value, COUNT, "the title offered is of the query that ran");
  assert.ok(textOf(dialog.querySelector("pre, code, .code")).includes(COUNT), "the dialog shows the query the panel gets");
  assert.ok(textOf(dialog).includes("The panel is made from the result on screen: " + OTHER_QUERY + ". To add that query, close this, run it, and add it then."), textOf(dialog));
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  const sent = s.lastCall("updateDashboard").args[1];
  const panel = sent.panels[sent.panels.length - 1];
  assert.deepEqual({ query: panel.query, chart: panel.chart }, { query: COUNT, chart: "stat" }, "one number is a stat panel of the query that gave it, not of the text in the editor");
});

test("an export is the result on screen, and says so when the editor holds another query", async (t) => {
  const s = await typedAfter(t, "eventName=GetObject", eventsResult(EVENTS.slice(0, 3)));
  choose(s, "Export as CSV");
  await tick(10);
  const body = s.lastCall("exportQuery").args[0];
  assert.deepEqual({ query: body.query, start: body.start, end: body.end }, { query: "eventName=GetObject", start: "-24h", end: "now" });
  assert.ok(s.toasts().includes("Export downloaded. The file is the result on screen: " + OTHER_QUERY + "."), JSON.stringify(s.toasts()));
});

test("Load more asks for more of the result on screen, not for what was typed since", async (t) => {
  const s = await open(t);
  await tick(10);
  assert.equal(s.facts()[0], "Showing the newest 200 of 435 events");
  type(s.area, TYPED);
  await tick(5);
  const before = { runs: s.callsTo("runQuery").length, charts: s.callsTo("queryHistogram").length, url: s.ctx.navigations.length };
  loadMore(s).click();
  await tick(10);
  assert.equal(s.callsTo("runQuery").length, before.runs + 1);
  assert.deepEqual(s.lastCall("runQuery").args[0], { limit: 1000, query: "*", start: "-24h", end: "now" }, "the search on screen again with a higher limit, not the text in the editor");
  assert.equal(s.facts()[0], "435 events", "under the chart of every event there is still a list of every event");
  assert.equal(s.callsTo("queryHistogram").length, before.charts, "the chart is not asked for again: it is still the chart of this search");
  assert.equal(s.area.value, TYPED, "the editor keeps what was typed");
  assert.equal(s.ctx.navigations.length, before.url, "and that text is not written to the URL as if it had run");
});

test("Load more under a result that is about to go does not take the place of the search on its way", async (t) => {
  const held = deferred();
  const s = await open(t, { api: holding(TYPED, held) });
  await tick(10);
  type(s.area, TYPED);
  runKey(fire, s.area);
  await tick(5);
  assert.equal(s.results().getAttribute("aria-busy"), "true", "the search for the new text is on its way, under the result before it");
  const runs = s.callsTo("runQuery").length;
  loadMore(s).click();
  await tick(5);
  assert.equal(s.callsTo("runQuery").length, runs, "nothing is asked in its place");
  const hits = matchEvents(TYPED);
  held.resolve(eventsResult(hits));
  await tick(10);
  assert.equal(s.results().getAttribute("aria-busy"), "false");
  assert.equal(textOf(s.el.querySelector(".search-results-count")), hits.length + " events", "its answer is the one shown");
  assert.equal(s.facts()[0], hits.length + " events");
});

test("an empty answer is said of the search that came back empty, not of the text in the editor", async (t) => {
  const nothing = "eventName=NoSuchCall";
  const held = deferred();
  const s = await open(t, { api: holding(nothing, held), query: { q: nothing } });
  await tick(5);
  // While the search is on its way the editor is emptied, and not run.
  type(s.area, "");
  await tick(5);
  held.resolve(eventsResult([]));
  await tick(10);
  const empty = textOf(s.results());
  assert.match(empty, /No events match\s*Nothing matched this query in the last 24 hours\./);
  assert.doesNotMatch(empty, /There are no events in/, "the filter found nothing: that says nothing of every event");
  const clear = findByText(s.results(), "Clear the query", "button");
  assert.ok(clear, "the way to a search without the filter is offered");
  clear.click();
  await tick(10);
  assert.equal(s.lastCall("runQuery").args[0].query, "*", "the editor is empty already, so the click runs it as it is");
  assert.ok(s.rows().length > 0);
});

test("after a search that failed, the result before it is not drawn again and nothing is made of it", async (t) => {
  const bad = "eventName=";
  const api = backend({
    runQuery: async (body) => {
      if (body.query === bad) throw Object.assign(new Error("Expected a value after '='."), { code: "invalid_query", position: bad.length, status: 400 });
      return eventsResult(matchEvents(body.query), body.limit);
    },
  });
  const s = await open(t, { api });
  await tick(10);
  assert.ok(s.rows().length > 0);
  assert.deepEqual(disabledItems(s), [], "with a result on screen everything can be chosen");
  s.field("awsRegion");

  type(s.area, bad);
  runKey(fire, s.area);
  await tick(10);
  assert.match(textOf(s.results()), /The query has an error/);
  assert.equal(s.rows().length, 0);
  // A redraw: the sidebar still lists the fields, and one is added as a column.
  findByText(s.field("awsRegion"), "Add as column", "button").click();
  await tick(5);
  assert.match(textOf(s.results()), /The query has an error/, "the error stays where it is");
  assert.equal(s.rows().length, 0, "the events of the search before are not put back under a query that failed");
  assert.ok(findByText(s.field("awsRegion"), "Remove column", "button"), "the sidebar shows what the click did");
  assert.deepEqual(disabledItems(s), NEEDS_RESULT, "nothing is on screen to export or to make a panel of");

  // A search that works: its result is there for all of it again.
  type(s.area, "eventName=GetObject");
  runKey(fire, s.area);
  await tick(10);
  assert.ok(s.rows().length > 0);
  assert.deepEqual(disabledItems(s), []);

  // A time range that cannot be searched: the same, and the line above the result goes too.
  assert.ok(s.facts().length > 0);
  s.ctx.store.set("timeRange", { start: "2026-12-25T00:00:00Z", end: "2026-12-24T00:00:00Z" });
  await tick(10);
  assert.match(textOf(s.results()), /Could not run the search.*The start must be before the end\./);
  assert.deepEqual(s.facts(), [], "the count of the result that is gone is not left above the error");
  assert.deepEqual(disabledItems(s), NEEDS_RESULT);
});

test("while the live tail is shown, no result is on screen to draw again, to export or to make a panel of", async (t) => {
  const idle = { items: [], next: "idle", more: false, poll_after_ms: 600000, lag_ms: null, settle_ms: 10000, skipped: 0, reset: false, meta: { exact: true, partial: false, notes: [] } };
  const query = "_type=aws:cloudtrail";
  const s = await open(t, { api: backend({ tailQuery: async () => idle }), query: { q: query } });
  await tick(10);
  assert.ok(s.rows().length > 0);
  const liveButton = findByText(s.el, "Live", "button");
  liveButton.click();
  await tick(5);
  assert.ok(s.el.querySelector(".search-live-status"), "the tail stands where the result was");
  assert.deepEqual(disabledItems(s), NEEDS_RESULT);
  // The view changes in the URL under the page (Back, say): the tail is not replaced by
  // the result of the search before it.
  s.page.update(Object.assign({}, s.ctx, { query: { q: query, view: "json" } }));
  await tick(5);
  assert.ok(s.el.querySelector(".search-live-status"), "the tail stays");
  assert.equal(s.el.querySelector(".search-json-list"), null);
  assert.equal(s.rows().length, 0);

  // Live off: the search runs, and its result is there to export.
  liveButton.click();
  await tick(10);
  assert.equal(s.el.querySelector(".search-live-status"), null);
  assert.ok(s.el.querySelector(".search-json-list"), "the result of the search, in the view the URL asked for");
  assert.deepEqual(disabledItems(s), []);
});

// --- control: the editor holds the query that ran ---------------------------------------------

test("control: with the query that ran in the editor, nothing is said and the same query is used", async (t) => {
  const s = await open(t, { query: { q: "eventName=GetObject" } });
  await tick(10);
  choose(s, "Export as CSV");
  await tick(10);
  assert.equal(s.lastCall("exportQuery").args[0].query, "eventName=GetObject");
  assert.ok(s.toasts().includes("Export downloaded"));
  choose(s, "Add to dashboard");
  await tick(10);
  const dialog = s.overlays().querySelector('[role="dialog"]');
  assert.doesNotMatch(textOf(dialog), /result on screen|different query/);
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  const sent = s.lastCall("updateDashboard").args[1];
  const stored = fixture("GET_v1_dashboards_ID.json");
  assert.deepEqual(sent.panels[sent.panels.length - 1], { title: "eventName=GetObject", query: "eventName=GetObject", chart: "table", x: 0, y: Math.max(...stored.panels.map((p) => p.y + p.h)), w: 6, h: 4, range: null });
});
