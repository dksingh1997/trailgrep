// The event drawer's surrounding events, and a window in which what follows the event
// could not be read.
//
// GET /v1/query/context lists the events around one event. When so many events follow
// it that they cannot be read in order, the server lists none of them (one from further
// on would look like the next one), sets `truncated` and says why in `after_problem`.
// The drawer prints that sentence above the events it does show, where the missing ones
// would stand. Without it the list reads as everything that happened around the event,
// and a window with the event alone as "No other events share this value".

import test from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, tick, findByText } from "./fakedom.mjs";
import { a11yProblems } from "./helpers.mjs";
import { EVENTS, backend, openSearch } from "./searchkit.mjs";

const { document } = installDom();

// The sentence as the server writes it (queryapi/context.py).
const SENTENCE = "More events follow the event within one second than one query may read, so the events right after it could not be read in order and none is shown. Choose a field to keep to the related events, or ask for fewer events at a time with a narrower search.";
const ALONE = "No other events share this value in that window";
const NARROW = "narrow the window";

// What the route answers around the first event of the list: the event and the ones
// before it, newest first.
function around(events, more) {
  return Object.assign({ anchor_id: EVENTS[0]._id, index: null, fields: ["ecs.user.name"], before: "300s", after: "300s", events, event: EVENTS[0], position: 0, older: events.length - 1, newer: 0, truncated: true }, more || {});
}

// Open the first event and ask for the events around its user.
async function surrounding(answer) {
  const s = await openSearch(document, { api: backend({ getQueryContext: async () => answer }) });
  await tick(10);
  s.rows()[0].click();
  const panel = s.overlays().querySelector(".drawer");
  findByText(panel, "Around this user: alice", "button").click();
  await tick(10);
  return { s, panel, slot: panel.querySelector(".search-context-slot") };
}

test("the drawer says that the events after this one could not be read, above the events it shows", async () => {
  const { s, slot } = await surrounding(around([EVENTS[0], EVENTS[1], EVENTS[2]], { after_problem: SENTENCE }));
  const text = textOf(slot);
  assert.ok(text.includes(SENTENCE), "the server's sentence is printed; the drawer reads: " + text.slice(0, 300));
  const unread = slot.querySelector(".search-context-unread");
  const list = slot.querySelector(".search-context-list");
  assert.ok(unread && list, "the sentence and the list are both there");
  const order = Array.from(unread.parentNode.childNodes);
  assert.ok(order.indexOf(unread) < order.indexOf(list), "the sentence stands above the list, where the later events would be");
  assert.equal(slot.querySelectorAll(".search-context-row").length, 3);
  assert.ok(text.includes("3 events in the window, none of them after this event; there are more than the server returns"), text.slice(0, 200));
  assert.ok(!text.includes(NARROW), "a narrower window is not what the server advises here");
  assert.deepEqual(a11yProblems(document), []);
  s.page.destroy();
});

test("an event that stands alone because what follows it could not be read is not said to have no neighbours", async () => {
  const { s, slot } = await surrounding(around([EVENTS[0]], { after_problem: SENTENCE }));
  const text = textOf(slot);
  assert.ok(text.includes(SENTENCE), "the drawer reads: " + text);
  assert.ok(!text.includes(ALONE), "the drawer reads: " + text);
  assert.ok(text.includes("No event before this one was found"), text);
  s.page.destroy();
});

// --- controls: answers without the sentence ----------------------------------------------------

test("control: a window that was cut at its far ends, and an event that is alone, read as before", async () => {
  const cut = await surrounding(around([EVENTS[0], EVENTS[1], EVENTS[2]], { after_problem: null }));
  assert.equal(cut.slot.querySelector(".search-context-unread"), null);
  assert.ok(textOf(cut.slot).includes("3 events in the window; there are more than the server returns, so " + NARROW));
  cut.s.page.destroy();

  const alone = await surrounding(around([EVENTS[0]], { truncated: false }));
  assert.equal(alone.slot.querySelector(".search-context-unread"), null);
  assert.ok(textOf(alone.slot).includes(ALONE + ". Try a wider window."));
  alone.s.page.destroy();
});
