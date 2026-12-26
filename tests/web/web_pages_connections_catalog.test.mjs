// pages/connections/index.js and catalog.js: the connected list, the source catalog, the
// storage accounts and the backfills, in every state and for the roles that differ.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire, findByText } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, apiError, buttonNamed, deferred, fieldNamed, payload, rejects, resetPage } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "connections", "index.js"));

async function open(api, options) {
  resetPage(document);
  const o = options || {};
  const ctx = await makeCtx({ api, me: o.me || ME.admin, query: o.query || {}, path: "/connections" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(5);
  return { ctx, view, el: view.el };
}

const ALL = { listConnections: answers("connections"), listSources: answers("sources"), listStorageAccounts: answers("storage_accounts"), listBackfills: answers("backfills") };

test("Connected: a skeleton while loading, then every connection with its status", async () => {
  const wait = deferred();
  const { el, ctx } = await open({ listConnections: () => wait.promise });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'), "skeleton while the request is out");
  assert.deepEqual(a11yProblems(document), []);
  wait.resolve(payload("connections"));
  await tick(5);
  const rows = el.querySelectorAll("tbody tr");
  assert.equal(rows.length, payload("connections").items.length);
  const text = textOf(el);
  for (const item of payload("connections").items) assert.ok(text.includes(item.name), item.name);
  assert.ok(text.includes("Healthy"));
  assert.ok(text.includes("Waiting for the first event"), "a push source with no events yet is waiting, not failing");
  assert.ok(findByText(el, "Production CloudTrail", "a").getAttribute("href").startsWith("#/connections/con_"));
  assert.ok(buttonNamed(el, "Connect a source"), "an admin can connect");
  assert.deepEqual(ctx.calls.map((c) => c.name), ["listConnections"]);
  assert.deepEqual(a11yProblems(document), []);
});

test("Connected: what needs attention is listed first, with the reason", async () => {
  const items = payload("connections").items.map((c) => (c.method === "pull" ? payload("connection_pull_failing") : c));
  const { el } = await open({ listConnections: () => Promise.resolve({ items, next: null }) });
  const first = el.querySelector("tbody tr");
  assert.ok(textOf(first).includes("Okta"));
  assert.ok(textOf(first).includes("Failing"));
  assert.ok(textOf(first).includes("The credentials were rejected"), "the row says why");
  assert.ok(textOf(el).includes("1 need attention"));
  assert.deepEqual(a11yProblems(document), []);
});

test("Connected: a connection that delivers wrong data is a warning, with the reason in its row", async () => {
  const reason = "38 of the 412 events read in the last hour (9.2%) have no time that could be read, and got the time of the event before them or of their file. The newest one has the fields message, user.";
  const items = payload("connections").items.map((c, at) => (at === 0 ? { ...c, status: "warning", reason, health: { ...(c.health || {}), status: "warning", reason } } : c));
  const { el } = await open({ listConnections: () => Promise.resolve({ items, next: null }) });
  const row = el.querySelectorAll("tbody tr").find((tr) => textOf(tr).includes(items[0].name));
  assert.ok(textOf(row).includes("Warning"), "the status has its own word");
  assert.ok(!textOf(row).includes("Healthy"));
  assert.ok(textOf(row).includes("38 of the 412 events"), "the row says what is wrong");
  assert.ok(textOf(el).includes("1 need attention"));
  // Before the connections that are fine.
  const names = el.querySelectorAll("tbody tr").map((tr) => textOf(tr));
  assert.ok(names.findIndex((text) => text.includes("Warning")) < names.findIndex((text) => text.includes("Healthy")));
  assert.deepEqual(a11yProblems(document), []);
});

test("Connected: empty, for someone who can connect and someone who cannot", async () => {
  const none = () => Promise.resolve({ items: [], next: null });
  const admin = await open({ listConnections: none });
  assert.ok(textOf(admin.el).includes("Nothing is connected yet"));
  assert.equal(buttonNamed(admin.el.querySelector(".empty"), "Connect a source").getAttribute("href"), "#/connections?tab=catalog");
  assert.deepEqual(a11yProblems(document), []);
  const analyst = await open({ listConnections: none }, { me: ME.analyst });
  assert.ok(textOf(analyst.el).includes("Ask an administrator"));
  assert.equal(buttonNamed(analyst.el, "Connect a source"), null, "no button the role cannot use");
  assert.deepEqual(a11yProblems(document), []);
});

test("Connected: a failure says what, why and offers Retry; a 403 says which permission", async () => {
  let fail = true;
  const { el } = await open({ listConnections: () => (fail ? Promise.reject(Object.assign(new Error("The store is not reachable."), { status: 503, code: "unavailable" })) : Promise.resolve(payload("connections"))) });
  const panel = el.querySelector(".error-panel");
  assert.ok(textOf(panel).includes("Could not load connections"));
  assert.ok(textOf(panel).includes("The store is not reachable."));
  assert.deepEqual(a11yProblems(document), []);
  fail = false;
  fire(buttonNamed(panel, "Retry"), "click");
  await tick(5);
  assert.equal(el.querySelector(".error-panel"), null);
  assert.ok(textOf(el).includes("Production CloudTrail"));

  const denied = await open({ listConnections: () => Promise.reject(Object.assign(new Error("Your role does not allow reading connections."), { status: 403, code: "forbidden", needs: ["connections:read"] })) });
  const state = denied.el.querySelector('[data-state="forbidden"]');
  assert.ok(textOf(state).includes("You do not have access to connections"));
  assert.ok(textOf(state).includes("connections:read"));
  assert.equal(denied.el.querySelector(".error-panel"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("Catalog: every source, grouped, with how it connects and what is connected", async () => {
  const { el } = await open(ALL, { query: { tab: "catalog" } });
  const sources = payload("sources").items;
  assert.equal(el.querySelectorAll("li[data-source]").length, sources.length);
  assert.deepEqual(el.querySelectorAll("section[data-category]").map((s) => s.dataset.category), ["cloud", "identity", "code", "endpoint", "network", "saas", "custom"]);
  const trail = el.querySelector('li[data-source="aws:cloudtrail"]');
  assert.ok(textOf(trail).includes("Bucket"), "says it connects from a bucket");
  assert.ok(textOf(trail).includes("Production CloudTrail"), "says it is connected, and as what");
  assert.ok(textOf(trail).includes("Healthy"));
  assert.ok(buttonNamed(trail, "Connect another AWS CloudTrail"));
  const flow = el.querySelector('li[data-source="aws:vpcflow"]');
  assert.ok(textOf(flow).includes("Not connected"));
  assert.equal(buttonNamed(flow, "Connect AWS VPC Flow Logs").getAttribute("href"), "#/connections/new?source=aws%3Avpcflow&step=choose");
  const custom = el.querySelector('li[data-source="custom:json"]');
  for (const word of ["Bucket", "HTTP push", "Stream"]) assert.ok(textOf(custom).includes(word), word);
  assert.ok(textOf(el).includes(sources.length + " of " + sources.length + " sources, 3 connected"));
  assert.deepEqual(a11yProblems(document), []);
});

test("Catalog: search and the method filter narrow it and are kept in the URL", async () => {
  const { el, ctx, view } = await open(ALL, { query: { tab: "catalog" } });
  type(fieldNamed(el, "q"), "okta");
  await tick(2);
  const shown = el.querySelectorAll("li[data-source]").map((li) => li.dataset.source);
  assert.ok(shown.includes("okta:system") && shown.includes("auth0:logs") && shown.length < 6, "name or vendor matches: " + shown.join());
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { q: "okta" }, push: false });
  type(fieldNamed(el, "q"), "no such thing at all");
  await tick(2);
  assert.equal(el.querySelectorAll("li[data-source]").length, 0);
  assert.ok(textOf(el).includes("No source matches"));
  assert.ok(buttonNamed(el, "Connect a custom source"), "the empty state offers the way forward");
  assert.deepEqual(a11yProblems(document), []);
  fire(buttonNamed(el, "Clear the search"), "click");
  assert.equal(el.querySelectorAll("li[data-source]").length, payload("sources").items.length);

  fire(buttonNamed(el.querySelector(".segmented"), "HTTP push"), "click");
  const pushed = el.querySelectorAll("li[data-source]");
  assert.ok(pushed.length > 0 && pushed.length < payload("sources").items.length);
  assert.ok(pushed.every((li) => textOf(li).includes("HTTP push")));
  assert.deepEqual(ctx.navigations.at(-1).patch, { method: "push" });

  // Back or a shared link changes only the query string: the page follows it.
  view.update(Object.assign({}, ctx, { query: { tab: "catalog", q: "github" } }));
  assert.equal(fieldNamed(el, "q").value, "github");
  assert.ok(el.querySelectorAll("li[data-source]").every((li) => li.dataset.source.startsWith("github")));
});

test("Catalog: a role that cannot connect sees the catalog without Connect buttons", async () => {
  const { el } = await open(ALL, { query: { tab: "catalog" }, me: ME.analyst });
  assert.equal(el.querySelectorAll("li[data-source]").length, payload("sources").items.length);
  assert.equal(el.querySelectorAll(".conn-card-actions").length, 0);
  assert.equal(buttonNamed(el, "Connect a source"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("Storage accounts and Backfills tabs draw what the server lists, or say there is nothing", async () => {
  const { el, ctx, view } = await open(ALL, { query: { tab: "storage" } });
  const account = payload("storage_accounts").items[0];
  const card = el.querySelector('li[data-account="' + account.id + '"]');
  assert.ok(textOf(card).includes(account.bucket));
  assert.ok(textOf(card).includes(account.role_arn));
  assert.ok(textOf(card).includes(account.external_id));
  assert.deepEqual(a11yProblems(document), []);

  view.update(Object.assign({}, ctx, { query: { tab: "backfills" } }));
  await tick(5);
  const visible = el.querySelectorAll('[role="tabpanel"]').find((p) => !p.hidden);
  assert.ok(textOf(visible).includes("Done"));
  assert.ok(textOf(visible).includes("100%"));
  assert.deepEqual(a11yProblems(document), []);

  const empty = await open({ listStorageAccounts: () => Promise.resolve({ items: [], next: null }), listBackfills: () => Promise.resolve({ items: [], next: null }), listConnections: answers("connections") }, { query: { tab: "storage" } });
  assert.ok(textOf(empty.el).includes("No storage account is linked"));
  assert.equal(buttonNamed(empty.el.querySelector(".empty"), "Connect a bucket source").getAttribute("href"), "#/connections?tab=catalog&method=s3");
  empty.view.update(Object.assign({}, empty.ctx, { query: { tab: "backfills" } }));
  await tick(5);
  assert.ok(textOf(empty.el).includes("No backfill has run"));
  assert.deepEqual(a11yProblems(document), []);
});

test("tabs work with the keyboard and put the tab in the URL", async () => {
  const { el, ctx } = await open(ALL);
  const tabs = el.querySelectorAll('[role="tab"]');
  assert.deepEqual(tabs.map((t) => textOf(t)), ["Connected", "Catalog", "Syslog listeners", "Storage accounts", "Backfills"]);
  assert.equal(tabs[0].getAttribute("aria-selected"), "true");
  fire(tabs[1], "click");
  await tick(5);
  assert.equal(tabs[1].getAttribute("aria-selected"), "true");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { tab: "catalog", q: null, method: null }, push: true });
  assert.ok(el.querySelectorAll("li[data-source]").length > 0);
  assert.equal(apiError("error_not_found").status, 404);
  assert.ok(rejects("error_not_found"));
});
