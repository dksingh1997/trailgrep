// Settings, API keys: the page shows every key, not the first page of them.
// The server gives at most 500 keys a page (GET /v1/api-keys: items, next, total). The
// page asked once, drew the 500 it got and said nothing of the rest: a workspace with
// 700 keys looked like one with 500, and key 501 could be neither found nor revoked.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, buttonNamed, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const { PAGE_ROWS, MAX_PAGES } = await import(join(WEB, "lib", "listing.js"));

async function open(api, options) {
  resetPage(document);
  const o = options || {};
  const module = await import(join(WEB, "pages", "settings", "apikeys.js"));
  const ctx = await makeCtx({ api, me: o.me || ME.admin, query: o.query || {}, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(60);
  return { ctx, el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

const FIRST = payload("api_keys").items[0];
const key = (n) => Object.assign({}, FIRST, { id: "key_" + n, name: "key number " + n, prefix: "tgk_test" + n });
const keys = (from, count) => Array.from({ length: count }, (_, i) => key(from + i));
const rows = (el) => el.querySelectorAll("tbody tr");
const cut = (el) => el.querySelector('[data-list-cut="true"]');

// A server with `count` keys that gives `size` of them a page, as GET /v1/api-keys does.
function server(count, size, asked) {
  const all = keys(0, count);
  return (query) => {
    if (asked) asked.push(Object.assign({}, query));
    const from = query && query.cursor ? Number(String(query.cursor).replace("after-", "")) : 0;
    const items = all.slice(from, from + size);
    const end = from + items.length;
    return Promise.resolve({ items, next: end < count ? "after-" + end : null, total: count });
  };
}

test("API keys: 700 keys are all on the page, read a page after another", async () => {
  const asked = [];
  const t = await open({ listApiKeys: server(700, 500, asked) });
  assert.deepEqual(asked, [{ limit: 500 }, { limit: 500, cursor: "after-500" }]);
  assert.equal(rows(t.el).length, 700);
  assert.ok(textOf(rows(t.el)[699]).includes("key number 699"), "the last key is there to be revoked");
  assert.equal(cut(t.el), null, "a whole list carries no notice");
  assert.deepEqual(a11yProblems(document), []);
});

test("API keys: 500 keys are one request and 501 are two", async () => {
  let asked = [];
  let t = await open({ listApiKeys: server(500, 500, asked) });
  assert.deepEqual(asked, [{ limit: 500 }]);
  assert.equal(rows(t.el).length, 500);
  assert.equal(cut(t.el), null);
  asked = [];
  t = await open({ listApiKeys: server(501, 500, asked) });
  assert.equal(asked.length, 2);
  assert.equal(rows(t.el).length, 501);
  assert.ok(textOf(rows(t.el)[500]).includes("key number 500"));
  assert.equal(cut(t.el), null);
});

test("API keys: no key at all is still the empty page with its action", async () => {
  const t = await open({ listApiKeys: server(0, 500) });
  assert.equal(rows(t.el).length, 0);
  assert.ok(textOf(t.el).includes("No API keys"));
  assert.ok(buttonNamed(t.el, "Create API key"));
  assert.equal(cut(t.el), null);
});

test("API keys: a list too long to read at once says how much of it is shown, and Load more reads on", async () => {
  // Three keys a page and 90,000 in all: the page stops after MAX_PAGES pages.
  const asked = [];
  const t = await open({ listApiKeys: server(90000, 3, asked) });
  assert.ok(Number.isInteger(MAX_PAGES) && MAX_PAGES >= 2 && PAGE_ROWS === 500);
  assert.equal(asked.length, MAX_PAGES, "it stops asking");
  assert.equal(rows(t.el).length, MAX_PAGES * 3);
  const note = cut(t.el);
  assert.ok(note, "a cut list says so");
  assert.ok(textOf(note).includes("The first " + MAX_PAGES * 3 + " of 90,000 API keys are shown."), textOf(note));
  const more = buttonNamed(note, "Load more");
  assert.ok(more, "and offers the rest");
  fire(more, "click");
  await tick(60);
  assert.equal(asked.length, 2 * MAX_PAGES);
  assert.equal(asked[MAX_PAGES].cursor, "after-" + MAX_PAGES * 3, "reading goes on where it stopped");
  assert.equal(rows(t.el).length, 2 * MAX_PAGES * 3);
  assert.ok(textOf(cut(t.el)).includes("The first " + 2 * MAX_PAGES * 3 + " of 90,000 API keys are shown."), textOf(cut(t.el)));
  assert.deepEqual(a11yProblems(document), []);
});

test("API keys: a later page that fails is an error, not the first page under the name of all", async () => {
  const t = await open({
    listApiKeys: (query) => (query && query.cursor ? Promise.reject(Object.assign(new Error("The server could not answer."), { status: 503 })) : Promise.resolve({ items: keys(0, 500), next: "after-500", total: 700 })),
  });
  assert.ok(textOf(t.el).includes("Could not load API keys"), textOf(t.el).slice(0, 300));
  assert.equal(rows(t.el).length, 0);
});

test("API keys: a server that sends the same cursor again is not asked for ever, and the page says the list is cut", async () => {
  let call = 0;
  const t = await open({ listApiKeys: () => ((call += 1), Promise.resolve({ items: keys(call * 10, 2), next: "again", total: 9 })) });
  assert.equal(call, 2);
  const note = cut(t.el);
  assert.ok(note && textOf(note).includes("The first 4 of 9 API keys are shown."), note ? textOf(note) : "no notice");
  assert.equal(buttonNamed(note, "Load more"), null, "nothing to load from a server that goes in a circle");
});

test("API keys: the keys nobody used are the whole answer of the server, counted as such", async () => {
  const asked = [];
  const t = await open({ listApiKeys: (query) => (asked.push(Object.assign({}, query)), Promise.resolve({ items: keys(0, 620), next: null, total: 620 })) }, { query: { unused_days: "90" } });
  assert.deepEqual(asked, [{ limit: 500, unused_days: 90 }]);
  assert.equal(rows(t.el).length, 620);
  assert.ok(textOf(t.el.querySelector('p[role="status"]')).startsWith("620 keys were not used in the last 90 days"), textOf(t.el.querySelector('p[role="status"]')));
});

test("API keys: revoking a key far down the list reloads every page again", async () => {
  const asked = [];
  const t = await open({ listApiKeys: server(700, 500, asked), deleteApiKey: () => Promise.resolve({ deleted: true }) });
  const last = rows(t.el)[699];
  fire(buttonNamed(last, "Revoke the key key number 699"), "click");
  await tick(10);
  const dialog = document.getElementById("overlays").querySelectorAll('[role="alertdialog"], [role="dialog"]').at(-1);
  fire(buttonNamed(dialog, "Revoke"), "click");
  await tick(60);
  assert.deepEqual(t.calls("deleteApiKey")[0].args, ["key_699"]);
  assert.equal(asked.length, 4, "both pages are read again");
  assert.equal(rows(t.el).length, 700);
});
