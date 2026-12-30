// The audit log page follows the server to the end of what it says.
//
// GET /v1/audit answers {items, next, truncated, note}. `truncated` says that older
// entries match, or may: the server reads the events that still wait from the newest
// down and stops a read at its scan limit, so a page can hold no entry at all and still
// carry a `next`. A page of the app that takes such an answer for the list says
// "Nothing was recorded that matches" over a log that holds entries, and one that asks
// again with a larger `limit` stops at the 500 entries the server gives at most.
//
// The page reads on with `next`: by itself while it has not gathered a screen of
// entries, and when asked to show older ones. It never calls a part the whole.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, buttonNamed, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const { MAX_PAGES } = await import(join(WEB, "lib", "limits.js"));
const audit = await import(join(WEB, "pages", "settings", "audit.js"));

const ENTRY = payload("audit").items[0];
const entry = (n) => Object.assign({}, ENTRY, { id: "aud_test_" + n, summary: "entry number " + n });
const NOTE = "More events wait than were looked at. `next` goes on where this read stopped.";

async function open(getAudit, options) {
  resetPage(document);
  const o = options || {};
  const ctx = await makeCtx({ api: { getAudit }, me: o.me || ME.admin, query: o.query || {}, path: "/settings/audit" });
  const view = audit.render(ctx);
  const el = view.el || view;
  document.getElementById("app").appendChild(el);
  await tick(60);
  return { ctx, el, view, asked: () => ctx.calls.filter((c) => c.name === "getAudit").map((c) => c.args[0]) };
}
const rows = (el) => el.querySelectorAll("tbody tr").length;
const cutOf = (el) => el.querySelector('[data-list-cut="true"]');
const said = (el) => textOf(el.querySelector('p[role="status"]'));

// A log of `count` entries, newest first, paged as the server pages: `limit` entries and
// the cursor of the entry after them; `truncated` while older ones are left.
function logOf(count) {
  const all = Array.from({ length: count }, (_, i) => entry(i));
  return (query) => {
    const from = query.cursor ? Number(query.cursor) : 0;
    const items = all.slice(from, from + Number(query.limit));
    const end = from + items.length;
    return Promise.resolve({ items, total: items.length, next: end < count ? String(end) : null, truncated: end < count, sources: ["index"], note: null });
  };
}

test("audit: a page with no entry that says truncated and has a next is followed to the entries after it", async () => {
  const answers = [
    { items: [], total: 0, next: "c1", truncated: true, sources: ["outbox"], note: NOTE },
    { items: [], total: 0, next: "c2", truncated: true, sources: ["outbox"], note: NOTE },
    { items: [entry(1), entry(2), entry(3)], total: 3, next: null, truncated: false, sources: ["outbox", "index"], note: null },
  ];
  let n = 0;
  const t = await open(() => Promise.resolve(answers[n++]));
  const asked = t.asked();
  assert.deepEqual(asked.map((q) => q.cursor), [undefined, "c1", "c2"], "the page reads on from each `next`");
  assert.deepEqual(asked.map((q) => [q.start, q.end, q.limit]), [0, 1, 2].map(() => [asked[0].start, asked[0].end, 100]), "with the period and the limit of the first request");
  assert.equal(rows(t.el), 3);
  assert.equal(said(t.el), "3 entries");
  assert.equal(cutOf(t.el), null);
  assert.equal(textOf(t.el).includes("Nothing was recorded"), false);
  assert.equal(textOf(t.el).includes(NOTE), false, "the note of a page that was read past is not shown");
  assert.deepEqual(a11yProblems(document), []);
});

test("audit: a page with no entry is the end of the log only when the server does not say truncated", async () => {
  const t = await open(() => Promise.resolve({ items: [], total: 0, next: null, truncated: false, sources: ["index"], note: null }));
  assert.equal(t.asked().length, 1);
  assert.ok(textOf(t.el).includes("Nothing was recorded that matches"));
  assert.equal(cutOf(t.el), null);
});

test("audit: the newest entries say that they are a part, and older ones are read from the cursor, past 500", async () => {
  const t = await open(logOf(730));
  assert.equal(t.asked().length, 1, "a full page is one request");
  assert.equal(rows(t.el), 100);
  assert.equal(said(t.el), "The 100 newest entries are shown");
  assert.ok(textOf(cutOf(t.el)).includes("Older entries match, or may."), textOf(cutOf(t.el)));
  for (let i = 0; i < 6; i += 1) {
    fire(buttonNamed(cutOf(t.el), "Show older entries"), "click");
    await tick(60);
  }
  assert.equal(rows(t.el), 700, "more than the 500 a single request can hold");
  assert.equal(said(t.el), "The 700 newest entries are shown");
  const asked = t.asked();
  assert.deepEqual(asked.map((q) => q.cursor), [undefined, "100", "200", "300", "400", "500", "600"]);
  assert.ok(asked.every((q) => q.limit === 100 && q.start === asked[0].start && q.end === asked[0].end), "the same period and limit in every request");
  fire(buttonNamed(cutOf(t.el), "Show older entries"), "click");
  await tick(60);
  assert.equal(rows(t.el), 730);
  assert.equal(said(t.el), "730 entries");
  assert.equal(cutOf(t.el), null, "at the end of the log nothing is left to say");
  assert.equal(new Set(t.el.querySelectorAll("tbody tr button").map((b) => b.getAttribute("aria-label"))).size > 0, true);
  assert.deepEqual(a11yProblems(document), []);
});

test("audit: a short page that says truncated is filled from the pages after it", async () => {
  // 30 entries, then nothing, then 90: the server stopped twice at its scan limit.
  const pages = { "": { items: Array.from({ length: 30 }, (_, i) => entry(i)), next: "a" }, a: { items: [], next: "b" }, b: { items: Array.from({ length: 90 }, (_, i) => entry(100 + i)), next: "c" }, c: { items: [entry(999)], next: null } };
  const t = await open((query) => {
    const page = pages[query.cursor || ""];
    return Promise.resolve({ items: page.items, total: page.items.length, next: page.next, truncated: page.next !== null, sources: ["outbox"], note: page.next ? NOTE : null });
  });
  assert.deepEqual(t.asked().map((q) => q.cursor), [undefined, "a", "b"], "reading stops once a screen of entries is gathered");
  assert.equal(rows(t.el), 120);
  assert.equal(said(t.el), "The 120 newest entries are shown");
  assert.ok(textOf(t.el).includes(NOTE), "what the server says about where it stopped is shown");
  fire(buttonNamed(cutOf(t.el), "Show older entries"), "click");
  await tick(60);
  assert.equal(t.asked().at(-1).cursor, "c");
  assert.equal(said(t.el), "121 entries");
});

test("audit: pages without an entry and without an end stop the reading at its bound, and the page does not say that nothing was recorded", async () => {
  let n = 0;
  const t = await open(() => ((n += 1), Promise.resolve({ items: [], total: 0, next: "c" + n, truncated: true, sources: ["outbox"], note: NOTE })));
  assert.equal(n, MAX_PAGES, "one reading asks " + MAX_PAGES + " times at most");
  assert.equal(textOf(t.el).includes("Nothing was recorded"), false);
  assert.equal(rows(t.el), 0);
  assert.equal(said(t.el), "No entry found so far");
  const note = cutOf(t.el);
  assert.ok(note && /has not reached an entry/.test(textOf(note)), note ? textOf(note) : "no notice");
  fire(buttonNamed(note, "Look further back"), "click");
  await tick(60);
  assert.equal(n, 2 * MAX_PAGES);
  assert.equal(t.asked()[MAX_PAGES].cursor, "c" + MAX_PAGES, "it goes on where the reading stopped");
  assert.deepEqual(a11yProblems(document), []);
});

test("audit: truncated without a next is not the end of the log: the page says that older entries are not shown", async () => {
  const before = payload("audit");
  assert.deepEqual([before.truncated, before.next, before.items.length], [true, null, 40], "the captured answer is cut and has no cursor");
  const t = await open(() => Promise.resolve(before));
  assert.equal(t.asked().length, 1);
  assert.equal(rows(t.el), 40);
  assert.equal(said(t.el), "The 40 newest entries are shown");
  const note = cutOf(t.el);
  assert.ok(note && /Older entries match, or may, and the server gave no place to read on from/.test(textOf(note)), note ? textOf(note) : "no notice");
  assert.equal(buttonNamed(note, "Show older entries"), null, "there is nothing to ask for");

  const none = await open(() => Promise.resolve({ items: [], total: 0, next: null, truncated: true, sources: ["index"], note: "Older audit events are not on this page, and it holds none to continue from. Narrow the time range (`start`, `end`) or the filters." }));
  assert.equal(textOf(none.el).includes("Nothing was recorded"), false);
  assert.equal(said(none.el), "No entry found so far");
  assert.ok(textOf(none.el).includes("Narrow the time range"), "the server's own words are shown");
});

test("audit: a server that answers the same page again is left, and no entry is listed twice", async () => {
  const same = { items: [entry(1), entry(2)], total: 2, next: "again", truncated: true, sources: ["index"], note: null };
  const t = await open(() => Promise.resolve(same));
  assert.equal(t.asked().length, 2, "the second answer names the place the first one named");
  assert.equal(rows(t.el), 2);
  assert.equal(said(t.el), "The 2 newest entries are shown");
  assert.equal(buttonNamed(cutOf(t.el), "Show older entries"), null);
});

test("audit: a page that fails while reading on is a failure, not a shorter log", async () => {
  let n = 0;
  const t = await open(() => ((n += 1), n === 1 ? Promise.resolve({ items: [], total: 0, next: "c1", truncated: true }) : Promise.reject(Object.assign(new Error("The audit index did not answer."), { status: 503 }))));
  assert.equal(rows(t.el), 0);
  assert.ok(textOf(t.el.querySelector(".error-panel")).includes("Could not load the audit log"));
  assert.equal(textOf(t.el).includes("Nothing was recorded"), false);
});

test("audit: a changed filter starts again at the newest entry, and the entry a link names opens once it is read", async () => {
  const log = logOf(250);
  const t = await open(log, { query: { entry: "aud_test_130" } });
  assert.equal(document.getElementById("overlays").querySelector(".drawer"), null, "entry 130 is not among the newest 100");
  fire(buttonNamed(cutOf(t.el), "Show older entries"), "click");
  await tick(60);
  const drawer = document.getElementById("overlays").querySelector(".drawer");
  assert.ok(drawer && textOf(drawer).includes("entry number 130"), "it opens when the page that holds it is read");
  t.view.update(Object.assign({}, t.ctx, { query: { action: "user.create" } }));
  await tick(60);
  const last = t.asked().at(-1);
  assert.equal(last.cursor, undefined, "a new filter is a new reading");
  assert.equal(last.action, "user.create");
  assert.equal(rows(t.el), 100);
});

// The reader the page uses, on its own: what it does with an answer that says more than
// `next` about where it ends.
test("the reader: empty pages are followed when asked, a screen is enough, a row comes once, and truncated is never the end", async () => {
  const { everyPage } = await import(join(WEB, "lib", "listing.js"));
  const serve = (answers) => {
    const asked = [];
    return { asked, ask: (query) => (asked.push(query), Promise.resolve(answers[asked.length - 1])) };
  };
  const id = (row) => row.id;

  // `gaps`: a page without a row and with a `next` is a place to go on from.
  const gaps = serve([{ items: [], next: "a", truncated: true }, { items: [{ id: 1 }], next: null, truncated: false }]);
  const whole = await everyPage(gaps.ask, { query: { limit: 10 }, gaps: true });
  assert.deepEqual([whole.items, whole.complete, whole.cursor, whole.stuck, whole.pages], [[{ id: 1 }], true, null, false, 2]);
  assert.deepEqual(gaps.asked, [{ limit: 10 }, { limit: 10, cursor: "a" }]);
  // Without it such a page leads nowhere, as for every other list.
  const strict = await everyPage(serve([{ items: [], next: "a" }]).ask, { query: { limit: 10 } });
  assert.deepEqual([strict.complete, strict.stuck, strict.pages], [false, true, 1]);

  // `enough`: reading stops once that many rows were added, and goes on from the cursor.
  const pages = [{ items: [{ id: 1 }, { id: 2 }], next: "b", truncated: true }, { items: [{ id: 3 }, { id: 4 }], next: "c", truncated: true }, { items: [{ id: 5 }], next: null, truncated: false }];
  const screens = serve(pages);
  const first = await everyPage(screens.ask, { query: { limit: 2 }, enough: 3, key: id });
  assert.deepEqual([first.items.map(id), first.complete, first.cursor, first.pages], [[1, 2, 3, 4], false, "c", 2]);
  const rest = await everyPage(screens.ask, { query: { limit: 2 }, enough: 3, key: id, from: first });
  assert.deepEqual([rest.items.map(id), rest.complete, rest.cursor, rest.pages], [[1, 2, 3, 4, 5], true, null, 1], "one more request, the rows before it kept");
  assert.equal(screens.asked[2].cursor, "c");
  assert.deepEqual(rest.last, pages[2], "the last answer as it came");

  // `key`: a row the server sends twice is listed once.
  const twice = await everyPage(serve([{ items: [{ id: 1 }, { id: 2 }], next: "d" }, { items: [{ id: 2 }, { id: 3 }], next: null }]).ask, { key: id });
  assert.deepEqual(twice.items.map(id), [1, 2, 3]);

  // `truncated` without a `next`: not the whole list, and no place to go on from.
  const cut = await everyPage(serve([{ items: [{ id: 1 }], next: null, truncated: true, note: "The read stopped." }]).ask, {});
  assert.deepEqual([cut.complete, cut.cursor, cut.stuck, cut.last.note], [false, null, true, "The read stopped."]);
  // The same answer without the word is the end, as before.
  const plain = await everyPage(serve([{ items: [{ id: 1 }], next: null }]).ask, {});
  assert.deepEqual([plain.complete, plain.cursor, plain.stuck], [true, null, false]);
});
