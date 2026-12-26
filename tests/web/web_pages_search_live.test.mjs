// pages/search: the Live switch. The tail is polled with a cursor; these tests hold the
// client to the rules the server asks for (src/trailgrep/queryapi/tail.py): the same query
// on every poll, the cursor always replaced by `next`, events appended in the order
// given, the wait the server names, and what each refusal means.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, findByText } from "./fakedom.mjs";
import { WEB, fixture, a11yProblems } from "./helpers.mjs";
import { backend, openSearch, runKey } from "./searchkit.mjs";
import { fire } from "./fakedom.mjs";

const { document } = installDom();
const { liveTail, delayText, LIVE_KEEP, LIVE_LIMIT } = await import(join(WEB, "pages", "search", "live.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const { ENDPOINTS } = await import(join(WEB, "lib", "endpoints.js"));

const TAIL = fixture("POST_v1_query_tail.json");

function event(n) {
  return { _id: "evt_" + n, _time: "2026-12-24T06:00:" + String(n % 60).padStart(2, "0") + "Z", _type: "aws:cloudtrail", eventName: "Call" + n, eventSource: "sts.amazonaws.com" };
}

function answer(items, extra) {
  return Object.assign({ items, next: "c" + Math.random().toString(16).slice(2), more: false, poll_after_ms: 2000, lag_ms: items.length ? 12000 : null, settle_ms: 10000, skipped: 0, reset: false, meta: { exact: true, partial: false, notes: [] } }, extra || {});
}

function refusal(status, code, message, extra) {
  return errorFromResponse(status, { error: Object.assign({ code, message }, extra || {}) }, "POST", "/v1/query/tail");
}

// A tail over a list of scripted answers (an Error is thrown), with timers held by hand.
function scripted(answers, options) {
  const sent = [];
  const timers = [];
  const offs = [];
  const opened = [];
  const doc = { visibilityState: "visible", addEventListener() {}, removeEventListener() {} };
  const api = {
    cancelled: [],
    cancel(key) {
      api.cancelled.push(key);
    },
    async tailQuery(body, opts) {
      sent.push({ body: JSON.parse(JSON.stringify(body)), opts });
      const next = answers.shift();
      if (next instanceof Error) throw next;
      if (!next) throw new Error("the script has no more answers");
      return next;
    },
  };
  const tail = liveTail(Object.assign({ api, text: "eventName=AssumeRole", doc, onOff: (message) => offs.push(message), onOpenEvent: (e) => opened.push(e), schedule: (fn, ms) => {
    const timer = { fn, ms, cancelled: false };
    timers.push(timer);
    return () => {
      timer.cancelled = true;
    };
  } }, options || {}));
  // Run the timer that is waiting, as if its time had passed.
  const elapse = async () => {
    const timer = timers.filter((t) => !t.cancelled && !t.done).slice(-1)[0];
    assert.ok(timer, "a poll is waiting");
    timer.done = true;
    timer.fn();
    await tick();
  };
  const waiting = () => timers.filter((t) => !t.cancelled && !t.done);
  const shown = () => tail.el.querySelectorAll(".search-live-event").map((li) => textOf(li.querySelector(".grow")));
  return { tail, api, sent, timers, offs, opened, doc, elapse, waiting, shown };
}

test("the endpoint is a POST, and the captured answer has the shape the page reads", () => {
  assert.deepEqual(ENDPOINTS.tailQuery, ["POST", "/v1/query/tail"]);
  for (const key of ["items", "next", "more", "poll_after_ms", "lag_ms", "settle_ms", "skipped", "reset", "meta"]) assert.ok(key in TAIL, key);
  assert.ok(Array.isArray(TAIL.items) && TAIL.items.length > 0 && typeof TAIL.next === "string");
  assert.ok(Array.isArray(TAIL.meta.notes));
});

test("every poll sends the same query and the cursor of the answer before, an empty one too", async () => {
  const first = answer([event(1), event(2)], { next: "cursor-1", poll_after_ms: 2000 });
  const empty = answer([], { next: "cursor-2", poll_after_ms: 2000 });
  const third = answer([event(3)], { next: "cursor-3", more: true, poll_after_ms: 250 });
  const s = scripted([first, empty, third, answer([], { next: "cursor-4" })]);
  s.tail.start();
  await tick();
  assert.deepEqual(s.sent[0].body, { query: "eventName=AssumeRole", limit: LIVE_LIMIT }, "the first poll has no cursor");
  assert.equal(s.sent[0].opts.cancelKey, "search-live");
  assert.deepEqual(s.shown().length, 2);
  assert.equal(s.waiting()[0].ms, 2000, "it waits what the server said");
  await s.elapse();
  assert.deepEqual(s.sent[1].body, { query: "eventName=AssumeRole", limit: LIVE_LIMIT, after: "cursor-1" });
  await s.elapse();
  assert.equal(s.sent[2].body.after, "cursor-2", "the cursor of an empty answer is kept too");
  assert.equal(s.waiting()[0].ms, 250, "more are waiting: the server asked for the next poll sooner");
  await s.elapse();
  assert.equal(s.sent[3].body.after, "cursor-3");
  assert.deepEqual(s.sent.map((c) => c.body.query), Array(4).fill("eventName=AssumeRole"));
  // Appended in the order given: the newest is last.
  const names = s.tail.el.querySelectorAll(".search-live-event").map((li) => textOf(li));
  assert.match(names[0], /Call1/);
  assert.match(names[2], /Call3/);
  assert.match(textOf(s.tail.el.querySelector(".search-live-status")), /^Live\. 3 events shown, the newest last\. Events appear about 12 s after they are ingested\.$/);
  s.tail.destroy();
  assert.deepEqual(s.api.cancelled, ["search-live"]);
  assert.equal(s.waiting().length, 0, "nothing is left waiting after the page is gone");
});

test("an empty editor tails every event; the delay comes from the settle time, then from the lag", () => {
  const s = scripted([], { text: "  " });
  s.tail.start();
  assert.equal(s.sent[0].body.query, "*");
  s.tail.destroy();
  assert.equal(delayText({ lag_ms: 86400000, settle_ms: 10000 }, true), "Events appear about 10 s after they are ingested.", "the first answer holds old events: its lag says nothing");
  assert.equal(delayText({ lag_ms: 3400, settle_ms: 10000 }, false), "Events appear about 3 s after they are ingested.");
  assert.equal(delayText({ lag_ms: null, settle_ms: 400 }, false), "Events appear about 1 s after they are ingested.");
  assert.equal(delayText({ lag_ms: null, settle_ms: null }, false), "");
});

test("notes are shown, left-out events are counted with the reason, and a reset draws a divider", async () => {
  // The server's own sentence for events that became searchable after the look-back window.
  const LATE = "40 events became searchable more than 40 seconds after they were ingested. The tail had moved on, so they are left out; a search finds them.";
  const s = scripted([
    answer([event(1)], { meta: { exact: true, partial: false, notes: ["The index main is being merged; events may arrive a little later."] } }),
    answer([event(2)], { skipped: 40, reset: true, meta: { exact: false, partial: true, notes: [LATE] } }),
    answer([]),
    answer([event(3)], { skipped: 1, meta: { exact: false, partial: true, notes: ["More than 200 events match in the last 3 seconds."] } }),
    answer([], { meta: { exact: true, partial: false, notes: ["A passing remark."] } }),
  ]);
  s.tail.start();
  await tick();
  const said = () => textOf(s.tail.el.querySelector(".search-live-notes"));
  assert.match(said(), /The index main is being merged/);
  assert.doesNotMatch(said(), /left out/);
  await s.elapse();
  assert.ok(said().includes(LATE), "the note of a partial answer is shown");
  assert.match(said(), /40 events were left out of this live view\. A search finds them\./);
  assert.doesNotMatch(said(), /being merged/, "a note that left nothing out goes with the next answer");
  const rows = s.tail.el.querySelector(".search-live-list").children;
  assert.deepEqual(rows.map((li) => li.className), ["search-live-event", "search-live-divider", "search-live-event"]);
  assert.equal(rows[1].getAttribute("role"), "separator");
  assert.match(textOf(rows[1]), /too far behind and starts again here/);
  await s.elapse();
  assert.ok(said().includes(LATE), "the reason stays in view after the next, empty answer");
  assert.match(said(), /40 events were left out of this live view/);
  await s.elapse();
  assert.match(said(), /41 events were left out of this live view/, "the count adds up");
  assert.match(said(), /More than 200 events match/);
  assert.equal(said().includes(LATE), false, "the reason is that of the last answer that left events out");
  await s.elapse();
  assert.match(said(), /A passing remark\..*More than 200 events match.*41 events were left out/);
  s.tail.destroy();
});

test("429 waits what the server asks and keeps the cursor; a bad cursor starts again without one", async () => {
  const s = scripted([
    answer([event(1)], { next: "cursor-1" }),
    refusal(429, "rate_limited", "Too many live tail requests. Try again in 7 seconds.", { retry_after: 7 }),
    answer([event(2)], { next: "cursor-2" }),
    refusal(400, "invalid_cursor", "This cursor is from another query.", { field: "after" }),
    answer([event(3)], { next: "cursor-3" }),
  ]);
  s.tail.start();
  await tick();
  await s.elapse();
  assert.equal(s.waiting()[0].ms, 7000, "retry_after is in seconds");
  assert.match(textOf(s.tail.el.querySelector(".search-live-notes")), /Live goes on in 7 s; no event is lost\./);
  await s.elapse();
  assert.equal(s.sent[2].body.after, "cursor-1", "the same cursor again after the wait");
  assert.equal(textOf(s.tail.el.querySelector(".search-live-notes")), "");
  await s.elapse();
  assert.equal(s.sent[3].body.after, "cursor-2");
  assert.equal(s.waiting()[0].ms, 0, "it starts again at once");
  await s.elapse();
  assert.equal("after" in s.sent[4].body, false, "no cursor after invalid_cursor");
  assert.match(textOf(s.tail.el.querySelector(".search-live-divider")), /could not go on from where it was/);
  assert.equal(s.shown().length, 3, "the events already shown stay");
  assert.deepEqual(s.offs, []);
  s.tail.destroy();
});

test("a query with stages turns live off with the server's words; an unreadable one waits; any other failure pauses and can be resumed", async () => {
  const words = "Live tail shows events as they arrive, so it takes a filter only: no stages after a |.";
  const off = scripted([refusal(400, "unsupported_query", words, { field: "query" })], { text: "* | stats count()" });
  off.tail.start();
  await tick();
  assert.deepEqual(off.offs, [words]);
  assert.equal(off.tail.state().ended, true);
  assert.equal(off.waiting().length, 0);

  // A text that is not a query at all: the page is told (it marks the editor), nothing
  // is asked again, and there is nothing to resume until the text changes.
  const marked = [];
  const unread = scripted([refusal(400, "invalid_query", "expected a value after `=` (at character 6)", { position: 6 })], { text: "_type=", onInvalid: (err) => marked.push(err) });
  unread.tail.start();
  await tick();
  assert.equal(marked.length, 1);
  assert.equal(marked[0].position, 6);
  assert.deepEqual(unread.offs, [], "live stays on: Run starts it again with the fixed text");
  assert.equal(unread.waiting().length, 0);
  assert.match(textOf(unread.tail.el.querySelector(".search-live-notes")), /^Live cannot start: expected a value after `=` \(at character 6\) Fix the query and run it again\.$/);
  assert.equal(findByText(unread.tail.el, "Pause", "button").hidden, true);
  unread.tail.destroy();

  const s = scripted([answer([event(1)], { next: "cursor-1" }), refusal(500, "server_error", "The index could not be read."), answer([event(2)], { next: "cursor-2" })]);
  s.tail.start();
  await tick();
  await s.elapse();
  assert.match(textOf(s.tail.el.querySelector(".search-live-notes")), /Live stopped: The index could not be read\. The events above are still right\. Resume to try again\./);
  assert.equal(s.waiting().length, 0, "it does not hammer a server that is failing");
  assert.equal(s.shown().length, 1);
  findByText(s.tail.el, "Resume", "button").click();
  await tick();
  assert.equal(s.sent[2].body.after, "cursor-1");
  assert.equal(s.shown().length, 2);
  assert.equal(textOf(s.tail.el.querySelector(".search-live-notes")), "");
  assert.deepEqual(s.offs, []);
  s.tail.destroy();
});

test("Pause stops the polling and Resume goes on from the cursor; a hidden tab asks for nothing", async () => {
  const s = scripted([answer([event(1)], { next: "cursor-1" }), answer([event(2)], { next: "cursor-2" }), answer([event(3)], { next: "cursor-3" }), answer([])]);
  s.tail.start();
  await tick();
  findByText(s.tail.el, "Pause", "button").click();
  assert.equal(s.waiting().length, 0);
  assert.match(textOf(s.tail.el.querySelector(".search-live-status")), /^Live is paused\. 1 event shown/);
  assert.equal(s.sent.length, 1);
  findByText(s.tail.el, "Resume", "button").click();
  await tick();
  assert.equal(s.sent[1].body.after, "cursor-1");
  assert.ok(findByText(s.tail.el, "Pause", "button"));

  // The tab is hidden: the waiting poll is dropped. Shown again: it polls at once.
  s.doc.visibilityState = "hidden";
  s.tail.visibilityChanged();
  assert.equal(s.waiting().length, 0);
  assert.equal(s.sent.length, 2);
  s.doc.visibilityState = "visible";
  s.tail.visibilityChanged();
  await tick();
  assert.equal(s.sent.length, 3);
  assert.equal(s.sent[2].body.after, "cursor-2");
  assert.equal(s.waiting().length, 1);
  s.tail.destroy();
});

test("the page keeps the newest events and says how many of the oldest it dropped", async () => {
  assert.equal(LIVE_KEEP, 2000);
  const s = scripted([answer([event(1), event(2), event(3)]), answer([event(4), event(5)], { reset: true }), answer([])], { keep: 3 });
  s.tail.start();
  await tick();
  await s.elapse();
  const kept = s.tail.el.querySelectorAll(".search-live-event").map((li) => textOf(li));
  assert.equal(kept.length, 3);
  assert.match(kept[0], /Call3/);
  assert.match(kept[2], /Call5/);
  assert.match(textOf(s.tail.el.querySelector(".search-live-status")), /3 events shown, the newest last\. The oldest 2 left the page: it keeps the newest 3\./);
  // "Details" opens the event the row stands for.
  s.tail.el.querySelectorAll(".search-live-event")[0].querySelector("button").click();
  assert.equal(s.opened[0]._id, "evt_3");
  s.tail.destroy();
});

test("on the page: Live replaces the search, Run restarts it, a refusal turns it off and searches again", async () => {
  const sent = [];
  let script = [];
  const api = backend({
    tailQuery: async (body) => {
      sent.push(body);
      const next = script.shift();
      if (next instanceof Error) throw next;
      // Past the script: a long wait, so nothing more is asked during the test.
      return next || answer([], { next: "idle", poll_after_ms: 600000 });
    },
  });
  script = [Object.assign({}, TAIL, { poll_after_ms: 600000 })];
  const s = await openSearch(document, { api, query: { q: "_type=aws:cloudtrail" } });
  await tick(10);
  const liveButton = findByText(s.el, "Live", "button");
  assert.equal(liveButton.getAttribute("aria-pressed"), "false");
  const searches = s.callsTo("runQuery").length;

  liveButton.click();
  await tick(5);
  assert.equal(liveButton.getAttribute("aria-pressed"), "true");
  assert.deepEqual(sent[0], { query: "_type=aws:cloudtrail", limit: LIVE_LIMIT });
  assert.equal(s.el.querySelector(".search-histogram").hidden, true, "the histogram describes a finished search");
  assert.equal(s.el.querySelectorAll(".search-live-event").length, TAIL.items.length);
  assert.match(textOf(s.el.querySelector(".search-live-status")), /^Live\. \d+ events shown, the newest last\. Events appear about \d+ s after they are ingested\.$/);
  assert.deepEqual(a11yProblems(document), []);

  // A new time range does not restart the tail, and no search runs behind it.
  s.ctx.store.set("timeRange", { start: "-7d", end: "now" });
  await tick(5);
  assert.equal(sent.length, 1);
  assert.equal(s.callsTo("runQuery").length, searches);

  // Run with a new filter: the tail starts again, without the old cursor.
  script = [answer([event(1)], { poll_after_ms: 600000 })];
  type(s.area, "eventName=AssumeRole");
  runKey(fire, s.area);
  await tick(5);
  assert.deepEqual(sent[1], { query: "eventName=AssumeRole", limit: LIVE_LIMIT });
  assert.equal(s.el.querySelectorAll(".search-live-event").length, 1);
  assert.equal(s.lastPatch().patch.q, "eventName=AssumeRole", "the address bar follows the filter");

  // A query with stages: the server says why, live goes off and the search runs.
  script = [refusal(400, "unsupported_query", "Live tail takes a filter only: remove everything from the first | on.", { field: "query" })];
  type(s.area, "eventName=AssumeRole | stats count()");
  runKey(fire, s.area);
  await tick(10);
  assert.equal(liveButton.getAttribute("aria-pressed"), "false");
  assert.match(textOf(s.el.querySelector(".search-live-note")), /^Live is off\. Live tail takes a filter only: remove everything from the first \| on\.$/);
  assert.equal(s.el.querySelector(".search-histogram").hidden, false);
  assert.equal(s.lastCall("runQuery").args[0].query, "eventName=AssumeRole | stats count()");
  assert.deepEqual([s.lastCall("runQuery").args[0].start, s.lastCall("runQuery").args[0].end], ["-7d", "now"], "the range chosen while live was on");
  assert.equal(Boolean(s.el.querySelector(".search-live")), false);
  assert.deepEqual(a11yProblems(document), []);

  // The next run clears the note. Leaving the page while live is on stops the tail.
  type(s.area, "eventName=AssumeRole");
  runKey(fire, s.area);
  await tick(10);
  assert.equal(textOf(s.el.querySelector(".search-live-note")), "");
  script = [answer([event(2)], { poll_after_ms: 1 })];
  liveButton.click();
  await tick(2);
  const before = sent.length;
  s.page.destroy();
  await tick(20);
  assert.equal(sent.length, before, "no poll after the page is left");
});

test("Stop live goes back to the search of what is in the editor", async () => {
  const api = backend({ tailQuery: async () => answer([event(1)], { poll_after_ms: 600000 }) });
  const s = await openSearch(document, { api, query: { q: "eventName=AssumeRole" } });
  await tick(10);
  findByText(s.el, "Live", "button").click();
  await tick(5);
  const searches = s.callsTo("runQuery").length;
  findByText(s.el, "Stop live", "button").click();
  await tick(10);
  assert.equal(findByText(s.el, "Live", "button").getAttribute("aria-pressed"), "false");
  assert.equal(s.callsTo("runQuery").length, searches + 1);
  assert.equal(textOf(s.el.querySelector(".search-live-note")), "");
  assert.ok(s.rows().length > 0, "the table of the search is back");
  assert.deepEqual(a11yProblems(document), []);
  s.page.destroy();
});
