// No list of the app is its first page under the name of the whole list.
//
// The server pages its lists: {items, next, total}, 50 rows unless asked for more and
// never more than 500. A page of the app that asks once and draws `items` shows the
// first page and says nothing of the rest. That is how the API keys page showed 500 of
// 700 keys, and it was not the only one: single sign-on connections, SCIM tokens and
// storage accounts stopped at 50, dashboards, reports and playbooks at 200, connections
// and lookup tables at 500.
//
// Three parts: the function that reads a list to its end (lib/listing.js), the pages
// that use it, and a look through the source that fails when a page asks for a list in
// a way nobody has looked at.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { installDom, textOf, tick, fire } from "./fakedom.mjs";
import { WEB, fixture, fixtureApi, makeCtx, webFiles, a11yProblems } from "./helpers.mjs";
import { me, mount, overlays, payload as captured, reset } from "./payloads/alerts/pagekit.mjs";
import { ME, buttonNamed, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const { everyPage, cutWords, countWords, PAGE_ROWS, MAX_PAGES } = await import(join(WEB, "lib", "listing.js"));
const limits = await import(join(WEB, "lib", "limits.js"));

// A server with `count` rows made from `base`, paged the way the real one pages: `limit`
// rows (`size` when the request names none), `next` the cursor of the page after.
// `at` is where the query sits among the arguments (after the path parameters).
function serving(base, count, options) {
  const o = options || {};
  const all = Array.from({ length: count }, (_, i) => Object.assign({}, base, { id: (o.prefix || "row") + "_" + i, name: (o.prefix || "row") + " " + i }, o.each ? o.each(i) : null));
  const asked = [];
  const answer = (...args) => {
    const query = args[o.at || 0] && typeof args[o.at || 0] === "object" ? args[o.at || 0] : {};
    asked.push(Object.assign({}, query));
    const limit = Number(query.limit) || o.size || 50;
    const from = query.cursor ? Number(query.cursor) : 0;
    const items = all.slice(from, from + limit);
    const end = from + items.length;
    return Promise.resolve({ items, next: end < count ? String(end) : null, total: count });
  };
  answer.asked = asked;
  return answer;
}
const cutOf = (el) => el.querySelector('[data-list-cut="true"]');
const rowCount = (el, label) => {
  const found = el.querySelectorAll("table").find((t) => !label || t.getAttribute("aria-label") === label);
  return found ? Number(found.getAttribute("aria-rowcount")) - 1 : -1;
};

// --- the reader ---------------------------------------------------------------------------

test("everyPage: a list of one page is one request with the query the page gave", async () => {
  const ask = serving({}, 3);
  const read = await everyPage(ask, { query: { status: "open", limit: 200 } });
  assert.deepEqual(ask.asked, [{ status: "open", limit: 200 }]);
  assert.deepEqual([read.items.length, read.total, read.complete, read.cursor], [3, 3, true, null]);
  assert.equal(cutWords(read, "row"), "");
  assert.equal(countWords(read, "row"), "3 rows");
});

test("everyPage: it follows `next` to the end, with the same query and the server's largest page by default", async () => {
  const ask = serving({}, 1201);
  const read = await everyPage(ask);
  assert.deepEqual(ask.asked, [{ limit: 500 }, { limit: 500, cursor: "500" }, { limit: 500, cursor: "1000" }]);
  assert.equal(PAGE_ROWS, 500);
  assert.deepEqual([read.items.length, read.total, read.complete], [1201, 1201, true]);
  assert.deepEqual(read.items.map((row) => row.id).slice(-1), ["row_1200"]);
});

test("everyPage: exactly a full page, one more than a full page, and no rows at all", async () => {
  for (const [count, requests] of [[500, 1], [501, 2], [1000, 2], [0, 1], [1, 1]]) {
    const ask = serving({}, count);
    const read = await everyPage(ask);
    assert.equal(ask.asked.length, requests, count + " rows");
    assert.deepEqual([read.items.length, read.complete, read.total], [count, true, count], count + " rows");
  }
});

test("everyPage: it stops after its pages, says what it left, and goes on from there when asked", async () => {
  const ask = serving({}, 90000, { size: 3 });
  const first = await everyPage(ask, { limit: 3 });
  assert.equal(limits.MAX_PAGES, MAX_PAGES);
  assert.equal(ask.asked.length, MAX_PAGES);
  assert.deepEqual([first.items.length, first.complete, first.total, first.cursor], [MAX_PAGES * 3, false, 90000, String(MAX_PAGES * 3)]);
  assert.equal(cutWords(first, "API key", "API keys"), "The first " + MAX_PAGES * 3 + " of 90,000 API keys are shown.");
  assert.equal(countWords(first, "API key", "API keys"), MAX_PAGES * 3 + " of 90,000 API keys");
  const second = await everyPage(ask, { limit: 3, pages: 2, from: first });
  assert.equal(ask.asked.length, MAX_PAGES + 2);
  assert.equal(ask.asked[MAX_PAGES].cursor, String(MAX_PAGES * 3));
  assert.equal(second.items.length, MAX_PAGES * 3 + 6);
  assert.equal(second.items[0].id, "row_0", "the rows read before stay in front");
  assert.equal(new Set(second.items.map((row) => row.id)).size, second.items.length, "no row twice");
});

test("everyPage: a cut list of one row, a server without a count, and a count smaller than what was read", async () => {
  const one = await everyPage(() => Promise.resolve({ items: [{ id: 1 }], next: "more" }), { pages: 1 });
  assert.deepEqual([one.complete, one.total], [false, null]);
  assert.equal(cutWords(one, "key"), "Only the first key is shown. There are more.");
  assert.equal(countWords(one, "key"), "The first key");
  assert.equal(cutWords(Object.assign({}, one, { total: 9 }), "key"), "Only the first of 9 keys is shown.");
  assert.equal(cutWords({ items: [], complete: false, total: 9 }, "key"), "None of 9 keys could be read.");
  assert.equal(cutWords({ items: [], complete: false, total: null }, "key"), "The keys could not be read to the end of the list.");
  assert.equal(cutWords({ items: [], complete: true, total: 0 }, "key"), "");
  assert.equal(cutWords(null, "key"), "");
  let n = 0;
  const low = await everyPage(() => ((n += 1), Promise.resolve({ items: [{ id: n }, { id: -n }], next: "c" + n, total: 3 })), { pages: 4 });
  assert.deepEqual([low.items.length, low.total, low.complete], [8, 8, false], "the total is never less than the rows read");
  assert.equal(cutWords(low, "key"), "The first 8 keys are shown. There are more.");
});

test("everyPage: a server that goes in a circle or sends an empty page with a cursor is left, and the list is not called whole", async () => {
  let calls = 0;
  const circle = await everyPage(() => ((calls += 1), Promise.resolve({ items: [{ id: calls }], next: "same", total: 10 })));
  assert.equal(calls, 2);
  assert.deepEqual([circle.complete, circle.stuck, circle.items.length], [false, true, 2]);
  calls = 0;
  const empty = await everyPage(() => ((calls += 1), Promise.resolve({ items: [], next: "on-" + calls, total: 10 })));
  assert.equal(calls, 1);
  assert.deepEqual([empty.complete, empty.stuck], [false, true]);
});

test("everyPage: a page that fails rejects, and a route that takes no limit is sent none", async () => {
  let calls = 0;
  await assert.rejects(
    everyPage(() => ((calls += 1), calls === 1 ? Promise.resolve({ items: [{}], next: "2", total: 9 }) : Promise.reject(new Error("503")))),
    /503/,
  );
  const seen = [];
  const read = await everyPage((...args) => (seen.push(args), Promise.resolve(seen.length === 1 ? { items: [{}], next: "n" } : { items: [{}], next: null })), { limit: null });
  assert.deepEqual(seen, [[], [{ cursor: "n" }]], "the first request stays a request without a query");
  assert.equal(read.items.length, 2);
  const bare = await everyPage(() => Promise.resolve([{ id: 1 }, { id: 2 }]));
  assert.deepEqual([bare.items.length, bare.complete], [2, true], "an answer that is a plain list is the whole list");
  const none = await everyPage(() => Promise.resolve(null));
  assert.deepEqual([none.items.length, none.complete], [0, true]);
});

// --- the pages ----------------------------------------------------------------------------

async function settings(file, api, options) {
  resetPage(document);
  const o = options || {};
  const module = await import(join(WEB, "pages", "settings", file));
  const ctx = await makeCtx({ api, me: o.me || ME.admin, query: o.query || {}, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(60);
  return { ctx, el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

test("single sign-on: connection 51 and SCIM token 51 are on the page", async () => {
  const sso = serving(payload("sso_connections").items[0], 120, { prefix: "sso" });
  const scim = serving(payload("scim_tokens").items[0], 51, { prefix: "scim" });
  const t = await settings("sso.js", { listSsoConnections: sso, listScimTokens: scim });
  assert.equal(t.el.querySelectorAll("[data-sso]").length, 120);
  assert.equal(t.el.querySelectorAll("[data-scim]").length, 51);
  assert.deepEqual(sso.asked, [{ limit: 500 }]);
  assert.equal(cutOf(t.el), null);
});

test("single sign-on: a server that gives 50 a page whatever it is asked is still read to the end", async () => {
  const fifty = (base, count, prefix) => {
    const all = serving(base, count, { prefix });
    return (query) => all(Object.assign({}, query, { limit: 50 }));
  };
  const t = await settings("sso.js", { listSsoConnections: fifty(payload("sso_connections").items[0], 120, "sso"), listScimTokens: fifty(payload("scim_tokens").items[0], 51, "scim") });
  assert.equal(t.el.querySelectorAll("[data-sso]").length, 120);
  assert.equal(t.el.querySelectorAll("[data-scim]").length, 51);
});

test("indexes, roles, alert destinations and service accounts follow a second page when the server sends one", async () => {
  const indexes = serving(payload("indexes").items[0], 620, { prefix: "idx" });
  let t = await settings("indexes.js", { listIndexes: indexes });
  assert.equal(indexes.asked.length, 2);
  assert.equal(rowCount(t.el, "Indexes"), 620);

  const roles = serving(payload("roles").items[0], 230, { prefix: "role" });
  t = await settings("roles.js", { listRoles: roles, getPermissions: () => Promise.resolve(payload("permissions")) });
  assert.deepEqual(roles.asked, [{ limit: 200 }, { limit: 200, cursor: "200" }]);
  assert.equal(t.el.querySelectorAll("[data-role]").length, 230);

  const sinks = serving(payload("sinks").items[0], 201, { prefix: "sink" });
  t = await settings("sinks.js", { listSinks: sinks, listSinkTypes: () => Promise.resolve(payload("sink_types")) });
  assert.equal(sinks.asked.length, 2);
  assert.ok(textOf(t.el).includes("sink 200"), "destination 201 is listed");
});

test("a settings list too long to read at once says so above the list and loads more", async () => {
  const sinks = serving(payload("sinks").items[0], 5000, { prefix: "sink", size: 2 });
  const t = await settings("sinks.js", { listSinks: (query) => sinks(Object.assign({}, query, { limit: 2 })), listSinkTypes: () => Promise.resolve(payload("sink_types")) });
  const note = cutOf(t.el);
  assert.ok(note && textOf(note).includes("The first " + MAX_PAGES * 2 + " of 5,000 destinations are shown."), note ? textOf(note) : "no notice");
  fire(buttonNamed(note, "Load more"), "click");
  await tick(60);
  assert.ok(textOf(cutOf(t.el)).includes("The first " + MAX_PAGES * 4 + " of 5,000 destinations are shown."), textOf(cutOf(t.el)));
  assert.ok(textOf(t.el).includes("sink " + (MAX_PAGES * 4 - 1)));
  assert.deepEqual(a11yProblems(document), []);
});

test("your account: session 201 is listed and can be ended, and a cut list is not counted as all of them", async () => {
  const account = await import(join(WEB, "pages", "account", "index.js"));
  const who = payload("me_analyst");
  const base = Object.assign({}, payload("sessions").items[0], { user_id: who.user.id, user: who.user.username, current: false });
  const sessions = serving(base, 450, { prefix: "ses", each: (i) => ({ current: i === 0, ip: "198.51.100." + (i % 250) }) });
  const api = { getMfaStatus: async () => ({ enabled: false, methods: [] }), getAuthStatus: async () => payload("auth_status"), listSessions: sessions };
  const out = await mount(document, account, { path: "/account", me: who, api });
  await tick(60);
  assert.equal(sessions.asked.length, 3, "200 a page, three pages");
  assert.equal(sessions.asked[0].limit, 200);
  assert.equal(rowCount(out.el, "Your sessions"), 450);
  assert.ok(textOf(out.el).includes("450 sessions are signed in as you."), "the count is of every session");
  assert.equal(cutOf(out.el), null);

  let n = 0;
  const endless = { getMfaStatus: api.getMfaStatus, getAuthStatus: api.getAuthStatus, listSessions: () => ((n += 1), Promise.resolve({ items: [Object.assign({}, base, { id: "ses_x" + n, current: n === 1 })], next: "c" + n, total: 70000 })) };
  const cut = await mount(document, account, { path: "/account", me: who, api: endless });
  await tick(60);
  assert.equal(n, MAX_PAGES);
  assert.ok(textOf(cutOf(cut.el)).includes("The first " + MAX_PAGES + " of 70,000 sessions are shown."), textOf(cutOf(cut.el)));
  assert.ok(textOf(cut.el).includes("Of these, " + MAX_PAGES + " sessions are signed in as you."), textOf(cut.el).slice(0, 400));
});

test("connections: connection 501, storage account 51 and backfill 201 are listed, and the count is of all", async () => {
  const index = await import(join(WEB, "pages", "connections", "index.js"));
  const connections = serving(fixture("GET_v1_connections.json").items[0], 501, { prefix: "con" });
  const accounts = serving(fixture("GET_v1_storage-accounts.json").items[0], 51, { prefix: "sto" });
  const backfills = serving(fixture("GET_v1_backfills.json").items[0], 201, { prefix: "bf" });
  const api = await fixtureApi({ listConnections: connections, listStorageAccounts: accounts, listBackfills: backfills });
  const open = async (tab) => {
    const out = await mount(document, index, { path: "/connections", query: tab ? { tab } : {}, api });
    await tick(60);
    return out;
  };
  let out = await open();
  assert.deepEqual(connections.asked, [{ limit: 500 }, { limit: 500, cursor: "500" }]);
  assert.ok(textOf(out.el.querySelector('p[role="status"]')).startsWith("501 connected"), textOf(out.el.querySelector('p[role="status"]')));
  out = await open("storage");
  assert.deepEqual(accounts.asked, [{}, { cursor: "50" }], "the first request is the one the page always made");
  assert.ok(textOf(out.el).includes("sto 50"), "storage account 51 is listed");
  out = await open("backfills");
  assert.deepEqual(backfills.asked.map((q) => q.limit), [200, 200]);
  assert.equal(rowCount(out.el, "Backfills"), 201);
});

test("connections: a list that is not all of them does not say that all are delivering", async () => {
  const index = await import(join(WEB, "pages", "connections", "index.js"));
  const base = fixture("GET_v1_connections.json").items[0];
  let n = 0;
  const api = await fixtureApi({ listConnections: () => ((n += 1), Promise.resolve({ items: [Object.assign({}, base, { id: "con_x" + n, name: "con x" + n })], next: "c" + n, total: 60000 })) });
  const out = await mount(document, index, { path: "/connections", api });
  await tick(60);
  const said = textOf(out.el.querySelector('p[role="status"]'));
  assert.ok(said.startsWith("Of the " + MAX_PAGES + " shown"), said);
  assert.ok(textOf(cutOf(out.el)).includes("The first " + MAX_PAGES + " of 60,000 connections are shown."));
});

test("dashboards: dashboard 201 is in the list and the search box finds it", async () => {
  const index = await import(join(WEB, "pages", "dashboards", "index.js"));
  const dashboards = serving(fixture("GET_v1_dashboards.json").items[0], 201, { prefix: "board", each: (i) => ({ description: "", tags: [] }) });
  const api = await fixtureApi({ listDashboards: dashboards });
  const out = await mount(document, index, { path: "/dashboards", role: "analyst", api });
  await tick(60);
  assert.deepEqual(dashboards.asked, [{ limit: 200 }, { limit: 200, cursor: "200" }]);
  assert.equal(rowCount(out.el, "Dashboards"), 201);
  out.page.update(Object.assign({}, out.ctx, { query: { q: "board 200" } }));
  await tick(20);
  assert.equal(rowCount(out.el, "Dashboards"), 1, "the search looks through every dashboard");
  assert.ok(textOf(out.el.querySelector("tbody")).includes("board 200"));
});

test("reports, playbooks and lookup tables: the row after the first page is listed", async () => {
  const reports = serving(fixture("GET_v1_reports.json").items[0], 201, { prefix: "rep" });
  let out = await mount(document, await import(join(WEB, "pages", "reports", "index.js")), { path: "/dashboards/reports", api: await fixtureApi({ listReports: reports }) });
  await tick(60);
  assert.deepEqual(reports.asked, [{ limit: 200 }, { limit: 200, cursor: "200" }]);
  assert.equal(rowCount(out.el, "Reports"), 201);

  const playbooks = serving(fixture("GET_v1_playbooks.json").items[0], 201, { prefix: "play" });
  out = await mount(document, await import(join(WEB, "pages", "playbooks", "index.js")), { path: "/alerts/playbooks", api: await fixtureApi({ listPlaybooks: playbooks }) });
  await tick(60);
  assert.deepEqual(playbooks.asked, [{ limit: 200 }, { limit: 200, cursor: "200" }]);
  assert.equal(rowCount(out.el, "Playbooks"), 201);

  const tables = serving(fixture("GET_v1_lookup-tables.json").items[0], 501, { prefix: "tab" });
  out = await mount(document, await import(join(WEB, "pages", "library", "index.js")), { path: "/library", query: { tab: "lookups" }, api: await fixtureApi({ listLookupTables: tables }) });
  await tick(60);
  assert.equal(tables.asked.length, 2);
  assert.equal(tables.asked[1].cursor, "500");
  assert.ok(out.el.querySelectorAll("table").some((t) => Number(t.getAttribute("aria-rowcount")) === 502), "501 tables and the header row");
});

test("a report list too long to read at once says so and loads more", async () => {
  const base = fixture("GET_v1_reports.json").items[0];
  let n = 0;
  const api = await fixtureApi({ listReports: () => ((n += 1), Promise.resolve({ items: [Object.assign({}, base, { id: "rep_x" + n, name: "rep x" + n })], next: String(n), total: 300 })) });
  const out = await mount(document, await import(join(WEB, "pages", "reports", "index.js")), { path: "/dashboards/reports", api });
  await tick(60);
  assert.equal(n, MAX_PAGES);
  const note = cutOf(out.el);
  assert.ok(textOf(note).includes("The first " + MAX_PAGES + " of 300 reports are shown."), textOf(note));
  fire(buttonNamed(note, "Load more"), "click");
  await tick(60);
  assert.equal(n, 2 * MAX_PAGES);
  assert.equal(rowCount(out.el, "Reports"), 2 * MAX_PAGES);
});

test("add to a case: open case 101 is among the choices, and a list that is not all of them says so", async () => {
  const { addToCaseDialog } = await import(join(WEB, "pages", "alerts", "bulk.js"));
  const base = Object.assign({}, captured("cases", "cases").items[0], { status: "open", merged_into: null });
  const choices = () => overlays(document).querySelector('[role="dialog"]').querySelectorAll('select[name="case"] option').map(textOf);

  reset(document);
  const cases = serving(base, 101, { prefix: "case", each: (i) => ({ title: "case " + i }) });
  addToCaseDialog(await makeCtx({ api: { listCases: cases }, me: me("analyst"), path: "/alerts" }), { ids: ["alert-1"], alerts: [] });
  await tick(30);
  assert.deepEqual(cases.asked, [{ limit: 100 }, { limit: 100, cursor: "100" }]);
  assert.equal(choices().length, 102, "a new case and the 101 open ones");
  assert.ok(choices().some((label) => label.startsWith("case 100 ")), "the case after the first page can be chosen");
  assert.equal(cutOf(overlays(document)), null);

  reset(document);
  let n = 0;
  const endless = () => ((n += 1), Promise.resolve({ items: [Object.assign({}, base, { id: "case_x" + n, title: "case x" + n })], next: "c" + n, total: 9000 }));
  addToCaseDialog(await makeCtx({ api: { listCases: endless }, me: me("analyst"), path: "/alerts" }), { ids: ["alert-1"], alerts: [] });
  await tick(30);
  assert.equal(n, MAX_PAGES);
  const note = cutOf(overlays(document));
  assert.ok(note && textOf(note).includes("The first " + MAX_PAGES + " of 9,000 cases are shown."), note ? textOf(note) : "no notice");
  fire(buttonNamed(note, "Load more"), "click");
  await tick(30);
  assert.equal(n, 2 * MAX_PAGES);
  assert.equal(choices().length, 1 + 2 * MAX_PAGES);
  assert.deepEqual(a11yProblems(document), []);
});

// The lists that are the newest rows by design (the latest runs, the query history) read
// one page. They say so when the server has more, and "Load more" reads the page after.

test("playbooks: every run that waits for approval is listed, and the latest runs say when there are older ones", async () => {
  const index = await import(join(WEB, "pages", "playbooks", "index.js"));
  const base = fixture("GET_v1_playbook-runs.json").items[0];
  const none = { items: [], total: 0, next: null };
  const open = async (runs, query) => {
    const api = { listPlaybooks: async () => fixture("GET_v1_playbooks.json"), getPlaybookSettings: async () => fixture("GET_v1_playbooks_settings.json"), listAllPlaybookRuns: runs, listPlaybookTemplates: async () => none };
    const out = await mount(document, index, { path: "/alerts/playbooks", query: query || {}, api });
    await tick(60);
    return out;
  };
  const waiting = serving(Object.assign({}, base, { status: "pending_approval" }), 120, { prefix: "run" });
  let out = await open(waiting, { status: "pending_approval" });
  assert.deepEqual(waiting.asked, [{ status: "pending_approval", limit: 50 }, { status: "pending_approval", limit: 50, cursor: "50" }, { status: "pending_approval", limit: 50, cursor: "100" }]);
  assert.equal(rowCount(out.el, "Runs waiting for approval"), 120);
  assert.equal(cutOf(out.el), null);

  const latest = serving(base, 300, { prefix: "run" });
  out = await open(latest);
  assert.deepEqual(latest.asked, [{ limit: 20 }], "the latest runs are one page");
  assert.equal(rowCount(out.el, "Latest playbook runs"), 20);
  assert.ok(textOf(cutOf(out.el)).includes("The first 20 of 300 runs are shown."), textOf(cutOf(out.el)));
  fire(buttonNamed(cutOf(out.el), "Load more"), "click");
  await tick(60);
  assert.deepEqual(latest.asked[1], { limit: 20, cursor: "20" });
  assert.equal(rowCount(out.el, "Latest playbook runs"), 40);

  out = await open(serving(base, 20, { prefix: "run" }));
  assert.equal(cutOf(out.el), null, "20 runs of 20 is the whole list: nothing to say");
});

test("the runs of one playbook and of one report: 51 runs say that 50 are shown, and the last one can be loaded", async () => {
  const playbook = fixture("GET_v1_playbooks_ID.json");
  const runs = serving(fixture("GET_v1_playbook-runs.json").items[0], 51, { prefix: "run", at: 1 });
  let out = await mount(document, await import(join(WEB, "pages", "playbooks", "detail.js")), {
    path: "/alerts/playbooks/" + playbook.id,
    params: { id: playbook.id },
    api: { getPlaybook: async () => playbook, listPlaybookActions: async () => fixture("GET_v1_playbooks_actions.json"), getPlaybookSettings: async () => fixture("GET_v1_playbooks_settings.json"), listPlaybookRuns: runs },
  });
  await tick(60);
  assert.deepEqual(runs.asked, [{ limit: 50 }]);
  assert.equal(out.calls("listPlaybookRuns")[0].args[0], playbook.id);
  assert.ok(textOf(cutOf(out.el)).includes("The first 50 of 51 runs are shown."), textOf(cutOf(out.el)));
  fire(buttonNamed(cutOf(out.el), "Load more"), "click");
  await tick(60);
  assert.equal(rowCount(out.el, "Runs of this playbook"), 51);
  assert.equal(cutOf(out.el), null);

  const report = fixture("GET_v1_reports_ID.json");
  const reportRuns = serving(fixture("GET_v1_reports_ID_runs.json").items[0], 51, { prefix: "run", at: 1 });
  out = await mount(document, await import(join(WEB, "pages", "reports", "detail.js")), {
    path: "/dashboards/reports/" + report.id,
    params: { id: report.id },
    api: { getReport: async () => report, listReportRuns: reportRuns },
  });
  await tick(60);
  assert.deepEqual(reportRuns.asked, [{ limit: 50 }]);
  assert.ok(textOf(cutOf(out.el)).includes("The first 50 of 51 runs are shown."), textOf(cutOf(out.el)));
  fire(buttonNamed(cutOf(out.el), "Load more"), "click");
  await tick(60);
  assert.deepEqual(reportRuns.asked[1], { limit: 50, cursor: "50" });
  assert.equal(rowCount(out.el, "Runs of this report"), 51);
  assert.equal(cutOf(out.el), null);
});

test("the runs of one alert and the query history say when there are older ones", async () => {
  const { alertPlaybooks } = await import(join(WEB, "pages", "playbooks", "alert.js"));
  reset(document);
  const runs = serving(fixture("GET_v1_playbook-runs.json").items[0], 11, { prefix: "run" });
  const alert = captured("alerts", "alert");
  const panel = alertPlaybooks(await makeCtx({ api: { listAllPlaybookRuns: runs }, me: me("analyst"), path: "/alerts/" + alert.id }), alert);
  document.getElementById("app").appendChild(panel);
  await tick(30);
  assert.deepEqual(runs.asked, [{ alert_id: alert.id, limit: 10 }]);
  assert.equal(panel.querySelectorAll(".playbooks-alert-list li").length, 10);
  assert.ok(textOf(cutOf(panel)).includes("The first 10 of 11 runs are shown."), textOf(cutOf(panel)));
  fire(buttonNamed(cutOf(panel), "Load more"), "click");
  await tick(30);
  assert.equal(panel.querySelectorAll(".playbooks-alert-list li").length, 11);
  assert.equal(cutOf(panel), null);

  const { openHistory } = await import(join(WEB, "pages", "search", "history.js"));
  reset(document);
  const entry = fixture("GET_v1_query_history.json").items[0];
  const history = serving(entry, 230, { prefix: "q", each: (i) => ({ query: "action=login attempt=" + i, text: "action=login attempt=" + i }) });
  openHistory(await makeCtx({ api: { getQueryHistory: history }, me: me("analyst"), path: "/search" }), {});
  await tick(30);
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.deepEqual(history.asked, [{ limit: 100 }]);
  assert.ok(textOf(cutOf(dialog)).includes("The first 100 of 230 queries are shown."), textOf(cutOf(dialog)));
  fire(buttonNamed(cutOf(dialog), "Load more"), "click");
  await tick(30);
  assert.deepEqual(history.asked[1], { limit: 100, cursor: "100" });
  assert.ok(textOf(cutOf(dialog)).includes("The first 200 of 230 queries are shown."), textOf(cutOf(dialog)));
  assert.deepEqual(a11yProblems(document), []);
});

// --- the source ---------------------------------------------------------------------------

// The requests for a list that are not read with `everyPage`, each with the reason it is
// right as it is. A new one fails the test below until somebody has looked at it.
const BY_HAND = {
  "pages/alerts/list.js listAlerts": "the queue pages itself: Load more follows `next`, and the count is the server's total",
  "pages/cases/list.js listCases": "pages itself with `next`",
  "pages/detections/rules.js listRules": "pages itself with `next`",
  "pages/library/queries.js listSavedQueries": "pages itself with `next` and shows the server's total",
  "pages/connections/rejects.js listConnectionRejects": "pages itself with `next` and shows the server's total",
  "pages/settings/audit.js getAudit": "the newest entries of a period; says \u201cnewest entries shown\u201d when there are more, and the filters ask the server",
  "pages/search/index.js getQueryHistory": "not a list on screen: the last 50 queries, recalled one at a time with Alt+Up",
  "pages/entities/index.js searchEntities": "pages itself with `next`",
  "pages/entities/detail.js getEntityTimeline": "pages itself with `next`",
  "pages/library/tabledetail.js getLookupTableRows": "pages itself with `next` and says \u201cShowing N of M rows\u201d",
  "pages/settings/secrets.js getSecretsStatus": "says \u201cThere are more than the N shown.\u201d when the server cut it",
  "pages/connections/index.js listSources": "the catalogue of source types: the server answers all of it (under 100)",
  "pages/connections/setup.js listSources": "the catalogue of source types, whole",
  "pages/dashboards/index.js listSources": "the catalogue of source types, whole",
  "pages/connections/recipes.js listSourceRecipes": "the recipes of one source type, a fixed list of the server",
  "pages/connections/detail_send.js listIntakeListeners": "the server answers every listener: the route does not page",
  "pages/connections/listeners.js listIntakeListeners": "the server answers every listener: the route does not page",
  "pages/connections/detail_send.js listIntakeEndpoints": "the ways to send logs in: a fixed list of the server",
  "pages/connections/setup_send.js listIntakeEndpoints": "the ways to send logs in: a fixed list of the server",
  "pages/compliance/index.js listCompliancePacks": "the packs the server ships: a fixed list",
  "pages/dashboards/index.js listBuiltinDashboards": "the dashboards the server ships: a fixed list",
  "pages/dashboards/share.js listRoles": "GET /v1/roles answers every role: the route does not page",
  "pages/settings/users.js listRoles": "GET /v1/roles answers every role: the route does not page",
  "pages/detections/backtest.js listRulesBacktests": "the backtests the server keeps: a short list it answers whole",
  "pages/detections/detail.js listRuleExceptions": "GET /v1/rules/{id}/exceptions answers every exception of the rule",
  "pages/detections/packs.js listRulePacks": "GET /v1/rule-packs answers every pack",
  "pages/detections/tuning.js listRuleMaintenanceWindows": "the windows of one rule, answered whole",
  "pages/detections/versions.js listRuleVersions": "every kept version of one rule, answered whole (`kept` says how many are kept)",
  "pages/library/threatfeeds.js listThreatFeeds": "GET /v1/threat-feeds answers every feed",
  "pages/playbooks/alert.js listPlaybookActions": "the catalogue of actions: a fixed list",
  "pages/playbooks/detail.js listPlaybookActions": "the catalogue of actions: a fixed list",
  "pages/playbooks/editor.js listPlaybookActions": "the catalogue of actions: a fixed list",
  "pages/playbooks/run.js listPlaybookActions": "the catalogue of actions: a fixed list",
  "pages/playbooks/editor.js listPlaybookTemplates": "the templates the server ships: a fixed list",
  "pages/playbooks/templates.js listPlaybookTemplates": "the templates the server ships: a fixed list",
  "pages/settings/sinks.js listSinkTypes": "the kinds of destination: a fixed list",
  "pages/search/index.js listIndexFields": "the fields of one index with `top` values each: not a paged list",
};

// Every request for a list in the app's source: [file, method, whether everyPage reads it].
function listRequests() {
  const found = [];
  // The requests named list..., and the ones under another name that answer a paged list.
  const wanted = /\bapi\s*\.\s*((?:list[A-Z]\w*)|getAudit|getQueryHistory|searchEntities|getEntityTimeline|getLookupTableRows|getSecretsStatus)\s*\(/g;
  for (const path of webFiles([".js"])) {
    const rel = relative(WEB, path).split("\\").join("/");
    if (rel.startsWith("lib/") || rel.startsWith("pages/dev/")) continue;
    const text = readFileSync(path, "utf8");
    for (const match of text.matchAll(wanted)) {
      const line = text.slice(text.lastIndexOf("\n", match.index) + 1, text.indexOf("\n", match.index));
      if (/^\s*\/\//.test(line)) continue;
      // Read with everyPage when the call is the body of the function handed to it.
      const before = text.slice(Math.max(0, match.index - 160), match.index);
      found.push([rel, match[1], /everyPage\(\s*\((?:\.\.\.)?\w*\)\s*=>\s*[\w.]*$/.test(before)]);
    }
  }
  return found;
}

test("every request for a list is read to its end, or is on the list of those somebody looked at", () => {
  const requests = listRequests();
  assert.ok(requests.length >= 60, "the look through the source finds the requests (" + requests.length + ")");
  const whole = requests.filter((r) => r[2]);
  assert.ok(whole.length >= 25, "and the ones read with everyPage (" + whole.length + ")");
  const loose = requests.filter((r) => !r[2] && !BY_HAND[r[0] + " " + r[1]]).map((r) => r[0] + " " + r[1]);
  assert.deepEqual(loose, [], "a list that is asked for once shows its first page as the whole list: read it with everyPage (lib/listing.js), or say in BY_HAND why it is right as it is");
  const used = new Set(requests.filter((r) => !r[2]).map((r) => r[0] + " " + r[1]));
  assert.deepEqual(Object.keys(BY_HAND).filter((key) => !used.has(key)), [], "an entry of BY_HAND that names no request any more is taken out");
});

test("the numbers of the app that are a choice are in lib/limits.js and nowhere else", () => {
  assert.deepEqual([limits.PAGE_ROWS, limits.MAX_PAGES, limits.REFRESH_MS], [500, 40, 60000]);
  const again = [];
  for (const path of webFiles([".js"])) {
    const rel = relative(WEB, path).split("\\").join("/");
    if (rel === "lib/limits.js") continue;
    const text = readFileSync(path, "utf8");
    if (/\b(?:const|let)\s+(?:REFRESH_MS|MAX_PAGES|PAGE_ROWS)\s*=\s*\d/.test(text)) again.push(rel);
  }
  assert.deepEqual(again, [], "these give one of the numbers a value of their own");
});
