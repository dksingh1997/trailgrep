// Settings, Users: what the page says about two-step sign-in is said of every user.
// The server gives at most 500 users a page (GET /v1/users: items, next, total). The page
// read the first one and said "Everyone who signs in with a password has two-step
// sign-in on" of a workspace whose user 501 has none.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, makeCtx } from "./helpers.mjs";
import { ME, answers, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();

async function open(api) {
  resetPage(document);
  const module = await import(join(WEB, "pages", "settings", "users.js"));
  const ctx = await makeCtx({ api, me: ME.admin, query: {}, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(40);
  return { ctx, el, module, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

const base = payload("users").items[0];
const person = (n, on) => Object.assign({}, base, { id: "usr_" + n, username: "person" + n + "@example.com", name: "Person " + n, status: "active", auth: "password", type: "human", mfa: { enabled: on, methods: on ? ["totp"] : [], enrolled_at: on ? "2026-12-01T10:00:00.000000Z" : null } });
const people = (from, count, on) => Array.from({ length: count }, (_, i) => person(from + i, on));
const status = (el) => textOf(el.querySelector('p[role="status"]'));

test("users: the figure for two-step sign-in counts the users after the first page", async () => {
  const asked = [];
  const pages = { "": { items: people(0, 500, true), next: "page-2", total: 501 }, "page-2": { items: people(500, 1, false), next: null, total: 501 } };
  const t = await open({
    listUsers: (query) => (asked.push(Object.assign({}, query)), Promise.resolve(pages[(query && query.cursor) || ""])),
    listRoles: answers("roles"),
  });
  assert.deepEqual(asked, [{ limit: 500 }, { limit: 500, cursor: "page-2" }]);
  const said = status(t.el);
  assert.ok(said.startsWith("501 users, 501 active"), said);
  assert.ok(said.includes("1 person signs in with a password and no second step"), said);
  assert.equal(said.includes("Everyone"), false, said);
  assert.equal(t.el.querySelectorAll("tbody tr").length, 501);
});

test("users: everyone has it on only when every page says so", async () => {
  const pages = { "": { items: people(0, 500, true), next: "page-2", total: 503 }, "page-2": { items: people(500, 3, true), next: null, total: 503 } };
  const t = await open({ listUsers: (query) => Promise.resolve(pages[(query && query.cursor) || ""]), listRoles: answers("roles") });
  const said = status(t.el);
  assert.ok(said.startsWith("503 users, 503 active"), said);
  assert.ok(said.includes("Everyone who signs in with a password has two-step sign-in on"), said);
});

test("users: a list that was not read to its end says so and claims nothing of everyone", async () => {
  let call = 0;
  const t = await open({
    // A server that always has another page: three users a page, 90,000 in all.
    listUsers: () => ((call += 1), Promise.resolve({ items: people(call * 3, 3, true), next: "more-" + call, total: 90000 })),
    listRoles: answers("roles"),
  });
  const pagesRead = t.module.USER_PAGES;
  assert.ok(Number.isInteger(pagesRead) && pagesRead >= 2, "the page says how many pages it reads at most");
  assert.equal(call, pagesRead, "it stops asking");
  const said = status(t.el);
  assert.ok(said.startsWith("The first " + pagesRead * 3 + " of 90,000 users"), said);
  assert.equal(said.includes("Everyone"), false, said);
  assert.ok(said.includes("Of these, everyone who signs in with a password has two-step sign-in on"), said);
});

test("users: a page that fails is an error, not a figure for the users read so far", async () => {
  const t = await open({
    listUsers: (query) => (query && query.cursor ? Promise.reject(Object.assign(new Error("The server could not answer."), { status: 503 })) : Promise.resolve({ items: people(0, 500, true), next: "page-2", total: 501 })),
    listRoles: answers("roles"),
  });
  const text = textOf(t.el);
  assert.ok(text.includes("Could not load users"), text.slice(0, 300));
  assert.equal(text.includes("two-step sign-in on"), false);
  assert.equal(t.el.querySelectorAll("tbody tr").length, 0);
});

test("users: one page is one request, as before", async () => {
  const t = await open({ listUsers: answers("users"), listRoles: answers("roles") });
  assert.equal(t.calls("listUsers").length, 1);
  assert.ok(status(t.el).startsWith(payload("users").items.length + " users, "), status(t.el));
});
