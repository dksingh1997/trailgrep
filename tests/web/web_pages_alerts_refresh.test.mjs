// pages/alerts: a queue left open keeps itself current. It reads itself again once a
// minute while its tab is looked at, and when the tab is shown again, with the filters
// as they are; it keeps the selection, the place in the table and the row the keyboard
// is on; and it stops when the page is left.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, key } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, mount } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const list = await import(join(WEB, "pages", "alerts", "list.js"));

const P = (name) => JSON.parse(JSON.stringify(payload("alerts", name)));
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");

// The page's timers are held, not started: a test lets a minute go by when it wants.
const timers = [];
const cleared = [];
globalThis.setInterval = (fn, ms) => {
  timers.push({ fn, ms, id: timers.length + 1 });
  return timers.length;
};
globalThis.clearInterval = (id) => {
  cleared.push(id);
};

async function open(api, options) {
  timers.length = 0;
  cleared.length = 0;
  document.visibilityState = "visible";
  const out = await mount(document, list, Object.assign({ path: "/alerts", api, role: "analyst" }, options || {}));
  await tick(5);
  const mine = timers.filter((t) => t.ms === 60000);
  assert.equal(mine.length, 1, "the queue reads itself again once a minute");
  return Object.assign(out, {
    timer: mine[0],
    minute: async () => {
      mine[0].fn();
      await tick(5);
    },
    lists: () => out.ctx.calls.filter((c) => c.name === "listAlerts"),
  });
}

// An alert the rules raised after the page was opened: the newest, so the first row.
function raised(n) {
  return Object.assign(P("alerts").items[0], { id: "alr_raised_later_" + n, title: "Raised while the page was open " + n });
}

test("an idle queue reads itself again each minute, with its filters, and shows what changed", async () => {
  let answer = P("alerts");
  const { el, page, minute, lists } = await open({ listAlerts: async () => answer }, { query: { status: "all", severity: "critical,high" } });
  assert.equal(lists().length, 1);
  const before = rowsOf(el).length;
  assert.equal(before, answer.items.length);

  answer = P("alerts");
  answer.items.unshift(raised(1));
  await minute();
  assert.equal(lists().length, 2, "one more read of the queue");
  assert.deepEqual(lists()[1].args[0], { limit: 50, severity: "critical,high" }, "with the filters of the page");
  assert.deepEqual(lists()[1].args[0], lists()[0].args[0]);
  assert.equal(lists()[1].args[1].cancelKey, "alerts-refresh", "under its own key, so it cancels no request the user made");
  assert.equal(rowsOf(el).length, before + 1, "the alert raised since is in the queue");
  assert.ok(textOf(el).includes("Raised while the page was open 1"));
  assert.ok(textOf(el).includes(before + 1 + " alerts shown"));
  assert.deepEqual(a11yProblems(document), []);
  page.destroy();
});

test("a refresh keeps the selection, the place in the table and the row the keyboard is on", async () => {
  let answer = P("alerts");
  const { el, page, minute } = await open({ listAlerts: async () => answer });
  const ids = answer.items.map((a) => a.id);
  rowsOf(el)[2].focus();
  key(rowsOf(el)[2], "x");
  assert.ok(textOf(el).includes("1 selected"));
  const table = el.querySelector(".table-wrap");
  table.scrollTop = 112;

  answer = P("alerts");
  answer.items.unshift(raised(2));
  answer.items[1].status = "acknowledged";
  await minute();
  assert.equal(rowsOf(el).length, ids.length + 1, "the queue changed");
  assert.ok(textOf(el).includes("1 selected"), "the selection is kept");
  assert.equal(el.querySelector(".alerts-bulk").hasAttribute("hidden"), false);
  assert.equal(el.querySelector(".table-wrap"), table, "the table is the one that was there");
  assert.equal(table.scrollTop, 112, "and it stays where it was scrolled to");
  const on = document.activeElement;
  assert.equal(on.tagName.toLowerCase(), "tr", "the keyboard is still in the table");
  assert.equal(on.dataset.index, "3", "on the same alert, which is one row further down now");
  assert.equal(el.querySelector(".alerts-list").hasAttribute("aria-busy"), false);

  // The alert that was selected is closed by someone else and leaves an open queue.
  answer = P("alerts");
  answer.items.splice(2, 1);
  await minute();
  assert.equal(rowsOf(el).length, ids.length - 1);
  assert.equal(el.querySelector(".alerts-bulk").hasAttribute("hidden"), true, "an alert that left the queue is not selected any more");
  page.destroy();
});

test("a refresh that finds nothing new leaves the page as it is", async () => {
  const { el, page, minute, lists } = await open({ listAlerts: async () => P("alerts") });
  const table = el.querySelector(".table-wrap");
  const first = rowsOf(el)[0];
  table.scrollTop = 56;
  await minute();
  assert.equal(lists().length, 2, "it did ask");
  assert.equal(rowsOf(el)[0], first, "the rows were not drawn again");
  assert.equal(table.scrollTop, 56);
  page.destroy();
});

test("a tab that is not looked at does not ask, and asks at once when it is shown again", async () => {
  let answer = P("alerts");
  const { el, page, minute, lists } = await open({ listAlerts: async () => answer });
  document.visibilityState = "hidden";
  fire(document, "visibilitychange");
  await minute();
  await minute();
  assert.equal(lists().length, 1, "nothing is asked while the tab is hidden");

  answer = P("alerts");
  answer.items.unshift(raised(4));
  document.visibilityState = "visible";
  fire(document, "visibilitychange");
  await tick(5);
  assert.equal(lists().length, 2, "asked when the tab is shown again, without waiting for the minute");
  assert.ok(textOf(el).includes("Raised while the page was open 4"));
  page.destroy();
});

test("every page that is shown is read again, so the rows of Load more stay", async () => {
  const seen = [];
  const { el, page, minute } = await open({
    listAlerts: async (params) => {
      seen.push(params.cursor || null);
      return params.cursor ? P("alerts_page2") : P("alerts_page1");
    },
  });
  findByText(el, "Load more", "button").click();
  await tick(5);
  const total = P("alerts_page1").items.length + P("alerts_page2").items.length;
  assert.equal(rowsOf(el).length, total);

  seen.length = 0;
  await minute();
  assert.deepEqual(seen, [null, P("alerts_page1").next], "both pages, in order");
  assert.equal(rowsOf(el).length, total, "no row is lost");
  assert.equal(findByText(el, "Load more", "button").hasAttribute("hidden"), true, "and nothing more is offered than before");
  page.destroy();
});

test("a refresh gives way to what the user asks for, and one that fails keeps the rows and says so", async () => {
  let next = async () => P("alerts");
  const { el, page, ctx, timer, minute } = await open({ listAlerts: (...args) => next(...args) });
  const note = el.querySelector(".alerts-refresh-note");
  assert.equal(note.hasAttribute("hidden"), true);

  // A refresh is still out when the user changes a filter: the filter's answer stands.
  let late;
  next = () => new Promise((resolve) => { late = resolve; });
  timer.fn();
  await tick(1);
  assert.equal(el.querySelector(".alerts-list").hasAttribute("aria-busy"), false, "a refresh does not dim the queue");
  next = async () => P("alerts_page2");
  ctx.query = { status: "all" };
  page.update(ctx);
  await tick(5);
  const shown = P("alerts_page2").items.length;
  assert.equal(rowsOf(el).length, shown);
  late(P("alerts"));
  await tick(5);
  assert.equal(rowsOf(el).length, shown, "the refresh asked before the change does not come back over it");

  next = () => Promise.reject(new Error("offline"));
  await minute();
  assert.equal(rowsOf(el).length, shown, "the rows stay when a refresh fails");
  assert.equal(note.hasAttribute("hidden"), false);
  assert.equal(textOf(note), "Could not refresh; showing the last result.");
  assert.deepEqual(a11yProblems(document), []);
  next = async () => P("alerts_page2");
  await minute();
  assert.equal(note.hasAttribute("hidden"), true, "and the note goes once a refresh worked");
  page.destroy();
});

test("leaving the page stops the refresh", async () => {
  const { page, timer, lists } = await open({ listAlerts: async () => P("alerts") });
  page.destroy();
  assert.ok(cleared.includes(timer.id), "the timer is cleared");
  fire(document, "visibilitychange");
  timer.fn();
  await tick(5);
  assert.equal(lists().length, 1, "nothing is asked for a page that was left");
});
