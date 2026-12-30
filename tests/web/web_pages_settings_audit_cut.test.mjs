// The audit log page and a read that the server says did not reach the end of the trail.
//
// An administrator looks for one action in the audit log: who changed a role, who made a
// key. The server looked at the newest 20,000 events that wait to be indexed, found none
// that match among them and said so: `truncated: true`, a `next` to go on with, and a
// note. The event is in the trail, one request further on. The page goes on from `next`
// and shows it, or says plainly that the search was cut and offers to read on. It never
// says "Nothing was recorded that matches" for a read that was cut.
//
// The promise:
//   docs/site/admin/audit.md  "`truncated` says that older events match, or may. To read
//     everything, follow `next` until `truncated` is false. A page can hold no event and
//     still have a `next`."
//   web/README.md and web_lists_whole.test.mjs  "No list of the app is its first page
//     under the name of the whole list."
//
// FIRST_READ is, key for key, what GET /v1/audit answers with 20,001 events waiting in
// the outbox and a filter that matches only the oldest one.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, makeCtx } from "./helpers.mjs";
import { ME, buttonNamed, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();

const NEXT = "WzIsMTc5ODAyMDAwMDAwMCxbXV0=";
const NOTE = "20001 audit events wait to be indexed, more than one read looks at (20000). They are indexed once the sysindex service runs. `next` goes on where this read stopped.";
const NOTHING = "Nothing was recorded that matches";
const FIRST_READ = { items: [], total: 0, next: NEXT, truncated: true, sources: ["outbox"], note: NOTE };

// The one event the filter matches, as the route gives it on the page `next` leads to.
const ENTRY = Object.assign({}, payload("audit").items[0], { id: "aud_the_one", action: "probe.rare", actor: "probe@example.com" });
const SECOND_READ = { items: [ENTRY], total: 1, next: null, truncated: false, sources: ["outbox"], note: null };

async function open(api, query) {
  resetPage(document);
  const module = await import(join(WEB, "pages", "settings", "audit.js"));
  const ctx = await makeCtx({ api, me: ME.admin, query: query || {}, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(40);
  return { ctx, el, calls: () => ctx.calls.filter((c) => c.name === "getAudit") };
}

// A server that pages the way the real one does for this search: nothing on the first
// read, the event on the read `next` leads to.
function trail() {
  return (query) => Promise.resolve(query && query.cursor === NEXT ? SECOND_READ : FIRST_READ);
}

test("an audit search whose first read found nothing among the events it looked at is not answered with 'Nothing was recorded that matches'", async () => {
  const t = await open({ getAudit: trail() }, { action: "probe.rare" });
  const text = textOf(t.el);
  const followed = t.calls().some((c) => c.args[0] && c.args[0].cursor === NEXT);
  const shownEntry = text.includes("probe.rare") && t.el.querySelectorAll("tbody tr").length === 1;
  const saysItStopped =
    text.includes("more than one read looks at") || // the server's note
    Boolean(t.el.querySelector('[data-list-cut="true"]')) ||
    Boolean(buttonNamed(t.el, "Show more") || buttonNamed(t.el, "Load more") || buttonNamed(t.el, "Read on") || buttonNamed(t.el, "Older entries"));
  assert.ok(
    (followed && shownEntry) || saysItStopped,
    "the server answered " + JSON.stringify({ items: FIRST_READ.items.length, truncated: FIRST_READ.truncated, next: FIRST_READ.next }) +
      " with the note \"" + NOTE + "\"; the page asked " + t.calls().length + " time(s) (" + JSON.stringify(t.calls().map((c) => Object.keys(c.args[0] || {}))) + "), never with the cursor, and reads: \"" + text.slice(text.indexOf("0 entr")) + "\"",
  );
  assert.ok(!text.includes(NOTHING), "a read that was cut is never answered with \"" + NOTHING + "\"");
});

test("the same search does not call the trail empty in its status line", async () => {
  const t = await open({ getAudit: trail() }, { action: "probe.rare" });
  const status = t.el.querySelectorAll('[role="status"]').map((node) => textOf(node)).filter((words) => /entr/.test(words));
  assert.ok(
    !status.includes("0 entries") || t.calls().length > 1,
    "one matching event is in the trail and the server said `truncated: true`; the status line says " + JSON.stringify(status) + " after " + t.calls().length + " request",
  );
});

// A server whose read never reaches a matching event: every answer is empty, cut, and has
// a new place to go on from. The page stops asking at its bound and says what it did.
test("a search that is still cut when the page stops asking says so, offers to read on, and does not say that nothing was recorded", async () => {
  let asked = 0;
  const t = await open({ getAudit: () => { asked += 1; return Promise.resolve(Object.assign({}, FIRST_READ, { next: "place-" + asked })); } }, { action: "probe.rare" });
  const text = textOf(t.el);
  assert.ok(t.calls().length > 1, "the page went on from `next`: " + t.calls().length + " request(s)");
  assert.ok(!text.includes(NOTHING), "the page reads: " + text);
  const cut = t.el.querySelector('[data-list-cut="true"]');
  assert.ok(cut, "the page says that it shows a part of the trail");
  assert.ok(cut.querySelector("button"), "and offers to read on: " + textOf(cut));
  const status = t.el.querySelectorAll('[role="status"]').map((node) => textOf(node)).filter((words) => /entr/.test(words));
  assert.ok(!status.includes("0 entries"), "the status line does not count a cut read as none: " + JSON.stringify(status));
});

// --- controls: the same page with answers that are whole ------------------------------------

test("control: an empty answer that is whole (`truncated: false`) says that nothing matches", async () => {
  const whole = { items: [], total: 0, next: null, truncated: false, sources: ["outbox", "index"], note: null };
  const t = await open({ getAudit: () => Promise.resolve(whole) }, { action: "probe.rare" });
  assert.ok(textOf(t.el).includes(NOTHING));
});

test("control: when the event is on the first read, the page shows it", async () => {
  const t = await open({ getAudit: () => Promise.resolve(SECOND_READ) }, { action: "probe.rare" });
  assert.equal(t.el.querySelectorAll("tbody tr").length, 1);
  assert.ok(textOf(t.el).includes("probe.rare"));
  assert.ok(textOf(t.el).includes("1 entry"));
});
