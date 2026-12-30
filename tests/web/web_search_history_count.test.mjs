// The History dialog of Search and a run that stopped before it had counted its events.
//
// The server keeps for each query how many events its filter matched. A run that stopped
// at its limit or at the scan limit while more events matched has no total: its entry
// carries `matched: null`, `more: true` and `at_least`, the number it had found by then.
// The dialog says "at least N events" for such a run. A line without a number reads as a
// run that had nothing to count.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, makeCtx } from "./helpers.mjs";

const { document } = installDom();
const model = await import(join(WEB, "pages", "search", "model.js"));
const { historyFacts, openHistory } = await import(join(WEB, "pages", "search", "history.js"));

// An entry as GET /v1/query/history gives it. `ran_at` is left out, so that a line does
// not depend on the day the test runs.
let made = 0;
const entry = (query, counts) => Object.assign({ id: "h_" + (made += 1), query, start: "-24h", end: null, ran_at: null, runs: 1, total_ms: 12, source: "app", how: "query" }, counts);
const facts = (query, counts) => historyFacts(model.historyRows([entry(query, counts)])[0]);

const CUT = { matched: null, more: true, at_least: 200 };
const WHOLE = { matched: 435, more: false, at_least: null };

test("a run that stopped early says how many events it had found, as at least that many", () => {
  assert.equal(facts("who=alice", CUT), "Last 24 hours \u00b7 at least 200 events");
  assert.equal(facts("who=alice", { matched: null, more: true, at_least: 1 }), "Last 24 hours \u00b7 at least 1 event");
  assert.equal(facts("who=alice | where n < 10", { matched: null, more: true, at_least: 3000 }), "Last 24 hours \u00b7 the filter matched at least 3,000 events", "behind a stage the number is the filter's");
});

test("a run that stopped early and gives no number still says that it stopped", () => {
  assert.equal(facts("who=alice", { matched: null, more: true, at_least: null }), "Last 24 hours \u00b7 stopped before every event was counted");
});

test("the History dialog prints the count of a run that stopped early beside one that was whole", async () => {
  const items = [entry("who=alice", CUT), entry("who=bob", WHOLE)];
  const ctx = await makeCtx({ api: { getQueryHistory: async () => ({ items, next: null, total: items.length }) }, path: "/search" });
  const dialog = openHistory(ctx, {});
  await tick(10);
  const lines = document.getElementById("overlays").querySelectorAll(".search-history-facts").map((line) => textOf(line));
  assert.deepEqual(lines, ["Last 24 hours \u00b7 at least 200 events", "Last 24 hours \u00b7 435 events"]);
  dialog.close();
});

// --- controls: entries that have a total, or none to give -------------------------------------

test("control: a whole run, an entry from before the two fields were kept, an export, and a stray number", () => {
  assert.equal(facts("who=alice", WHOLE), "Last 24 hours \u00b7 435 events");
  assert.equal(facts("who=alice", { matched: 12 }), "Last 24 hours \u00b7 12 events");
  assert.equal(facts("who=alice", { matched: null, more: null, at_least: null, how: "export" }), "Last 24 hours \u00b7 exported");
  assert.equal(facts("who=alice", { matched: null, more: false, at_least: 7 }), "Last 24 hours", "`at_least` counts only where the server says the run stopped");
});
