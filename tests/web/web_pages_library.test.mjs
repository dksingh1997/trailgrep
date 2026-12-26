// pages/library: saved queries (run, edit, share, delete), lookup tables (upload, preview
// rows, where a table is used, replace, roll back, delete) and feeds (tables fetched from
// a URL), in every state and for each role, over payloads captured from the server
// (tests/web/payloads/library/capture.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, apiError, rejects, me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "library", "index.js"));
const queries = await import(join(WEB, "pages", "library", "queries.js"));
const lookups = await import(join(WEB, "pages", "library", "lookups.js"));
const uploads = await import(join(WEB, "pages", "library", "uploads.js"));

const P = (name) => payload("library", name);
const SAVED = P("saved").items;
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const dialogOf = () => overlays(document).querySelectorAll('[role="dialog"], [role="alertdialog"]').at(-1) || null;
const fieldErrorOf = (root, name) => textOf(root.querySelector('[name="' + name + '"]').closest(".field").querySelector(".field-error"));
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

// The analyst who saved the captured queries.
function owner() {
  const who = me("analyst");
  who.user.id = SAVED[0].owner_id;
  who.user.username = SAVED[0].owner;
  return who;
}

async function open(api, options) {
  const out = await mount(document, index, Object.assign({ path: "/library", api, me: owner() }, options || {}));
  await tick(5);
  return out;
}

const tableApi = (extra) => Object.assign({ listLookupTables: async (q) => (q.builtin === "false" ? P("tables_uploaded") : P("tables")), getLookupTable: async () => P("table"), getLookupTableRows: async (name, q) => (q.q ? P("rows_search") : q.offset ? P("rows_page2") : P("rows")) }, extra || {});

test("library: tabs, filters and request bodies follow the URL and the server", () => {
  const all = () => true;
  assert.equal(index.libraryTab({}, all), "queries");
  assert.equal(index.libraryTab({ tab: "feeds" }, all), "feeds");
  assert.equal(index.libraryTab({ tab: "nonsense" }, (p) => p === "lookups:read"), "lookups", "a role without saved queries starts on lookup tables");
  assert.deepEqual(queries.queryParams(queries.queryFilters({})), { limit: 100, sort: "name" });
  assert.deepEqual(queries.queryParams(queries.queryFilters({ q: " logins ", mine: "1" }), "100"), { limit: 100, sort: "name", q: "logins", mine: "true", cursor: "100" });
  assert.deepEqual(queries.queryBody(SAVED[0], { sharing: "private" }), { name: SAVED[0].name, description: SAVED[0].description, query: SAVED[0].query, start: "-24h", end: "now", tags: ["aws"], sharing: "private", version: 1 });
  assert.deepEqual(queries.tagList(" aws, okta ,aws,, "), ["aws", "okta"]);
  assert.deepEqual(lookups.tableParams(lookups.tableFilters({}), false), { limit: 500 });
  assert.deepEqual(lookups.tableParams(lookups.tableFilters({ q: "ip", builtin: "0" }), false), { limit: 500, q: "ip", builtin: "false" });
  assert.deepEqual(lookups.tableParams(lookups.tableFilters({}), true), { limit: 500, builtin: "false" });
  assert.equal(uploads.nameFromFile("My assets (2).csv"), "My_assets_2_");
  assert.ok(uploads.NAME_PATTERN.test("vip_users") && !uploads.NAME_PATTERN.test("Bad Name"));
});

test("saved queries list with owner and sharing; a row runs the query in Search with its time range", async () => {
  let answer;
  const { el, ctx } = await open({ listSavedQueries: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(P("saved"));
  await tick(5);
  assert.deepEqual(ctx.calls[0].args[0], { limit: 100, sort: "name" });
  assert.equal(el.querySelector('.alerts-kit-nav a[aria-current="page"]').textContent, "Saved queries");
  assert.equal(findByText(el, "Lookup tables", "a").getAttribute("href"), "#/library?tab=lookups");
  const rows = rowsOf(el);
  assert.equal(rows.length, 2);
  assert.match(textOf(rows[0]), /Console logins by address\s*eventName=ConsoleLogin \| stats count\(\) by sourceIPAddress\s*-24h to now\s*aws\s*You\s*Workspace/);
  assert.match(textOf(rows[1]), /Server errors.*-7d to now.*You\s*Only you/);
  const href = decodeURIComponent(rows[0].querySelector("a").getAttribute("href"));
  assert.ok(href.startsWith("#/search?") && href.includes("q=eventName=ConsoleLogin | stats count() by sourceIPAddress") && href.includes("start=-24h") && href.includes("end=now"), href);
  fire(rows[1], "click");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/search", query: { q: "status>=500", start: "-7d", end: "now" } });
  assert.match(textOf(el.querySelector(".library-summary")), /2 saved queries shown/);
  assert.deepEqual(a11yProblems(document), []);
});

test("saved queries: search and only-mine go to the URL and the request; empty and failed states say what next", async () => {
  const { el, ctx, calls } = await open({ listSavedQueries: async (q) => (q.q === "console" ? P("saved_search") : q.q ? P("saved_empty") : q.mine ? P("saved_mine") : P("saved")) });
  type(el.querySelector('input[name="q"]'), "console");
  await tick(320);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { q: "console" }, push: false });
  assert.equal(calls("listSavedQueries").at(-1).args[0].q, "console");
  assert.equal(rowsOf(el).length, 1);
  type(el.querySelector('input[name="q"]'), "zzz");
  await tick(320);
  assert.match(textOf(el), /No saved query matches/);
  fire(findByText(el, "Show all saved queries", "button"), "click");
  await tick(5);
  assert.equal(rowsOf(el).length, 2);
  const box = el.querySelector('input[name="mine"]');
  box.checked = true;
  fire(box, "change");
  await tick(5);
  assert.equal(calls("listSavedQueries").at(-1).args[0].mine, "true");

  const empty = await open({ listSavedQueries: async () => P("saved_empty") });
  assert.match(textOf(empty.el), /No saved queries yet/);
  assert.equal(findByText(empty.el, "Open Search", "a").getAttribute("href"), "#/search");
  assert.deepEqual(a11yProblems(document), []);

  let fail = true;
  const broken = await open({ listSavedQueries: async () => { if (fail) throw Object.assign(new Error("Storage is busy."), { status: 500, code: "internal_error" }); return P("saved"); } });
  assert.match(textOf(broken.el.querySelector(".error-panel")), /Could not load saved queries.*Storage is busy\./);
  fail = false;
  fire(findByText(broken.el, "Retry", "button"), "click");
  await tick(5);
  assert.equal(rowsOf(broken.el).length, 2);
  const refused = await open({ listSavedQueries: rejects("library", "saved_forbidden") });
  assert.match(textOf(refused.el), /Your role cannot see saved queries.*dashboards:read/);
});

test("the owner edits, shares and deletes a saved query; refusals sit beside the field", async () => {
  const sent = [];
  let refuse = "saved_invalid";
  const api = {
    listSavedQueries: async () => P("saved"),
    updateSavedQuery: async (id, body) => { sent.push(["update", id, body]); if (refuse) throw apiError("library", refuse); return P("saved_updated"); },
    createSavedQuery: async (body) => { sent.push(["create", body]); if (refuse) throw apiError("library", refuse); return P("saved_created"); },
    deleteSavedQuery: async (id) => { sent.push(["delete", id]); return P("saved_deleted"); },
  };
  const { el, calls } = await open(api);
  const menuOf = (row) => { fire(row.querySelector('button[aria-haspopup="menu"]'), "click"); return document.body.querySelectorAll('[role="menuitem"]'); };
  fire(menuOf(rowsOf(el)[0]).find((i) => /Edit/.test(textOf(i))), "click");
  let dialog = dialogOf();
  assert.match(textOf(dialog), /Edit saved query/);
  assert.equal(dialog.querySelector('input[name="name"]').value, "Console logins by address");
  assert.equal(dialog.querySelector('select[name="sharing"]').value, "workspace");
  assert.deepEqual(a11yProblems(document), []);
  dialog.querySelector('input[name="name"]').value = "Console logins by source address";
  dialog.querySelector('input[name="tags"]').value = "aws, console";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["update", SAVED[0].id, { name: "Console logins by source address", description: SAVED[0].description, query: SAVED[0].query, start: "-24h", end: "now", tags: ["aws", "console"], sharing: "workspace", version: 1 }]);
  assert.match(fieldErrorOf(dialog, "name"), /`name` must be non-empty text/);
  refuse = "saved_bad_query";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "query"), /expected a value after `=`/, "a query that does not parse is reported at the query");
  refuse = null;
  const n = calls("listSavedQueries").length;
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(dialogOf(), null);
  assert.equal(calls("listSavedQueries").length, n + 1, "the list is read again");
  assert.match(textOf(toasts(document)), /Saved the changes to Console logins by source address/);

  // Share the private one, make the shared one private.
  fire(menuOf(rowsOf(el)[1]).find((i) => /Share with the workspace/.test(textOf(i))), "click");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["update", SAVED[1].id, Object.assign(queries.queryBody(SAVED[1]), { sharing: "workspace" })]);
  fire(menuOf(rowsOf(el)[0]).find((i) => /Make private/.test(textOf(i))), "click");
  await tick(5);
  assert.equal(sent.at(-1)[2].sharing, "private");

  fire(menuOf(rowsOf(el)[0]).find((i) => /Delete/.test(textOf(i))), "click");
  dialog = dialogOf();
  assert.match(textOf(dialog), /Delete Console logins by address\?.*disappears for everyone/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(dialog, "Delete the query", "button"), "click");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["delete", SAVED[0].id]);

  fire(findByText(el, "New saved query", "button"), "click");
  dialog = dialogOf();
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "name"), /required/);
  dialog.querySelector('input[name="name"]').value = "Root activity";
  dialog.querySelector('textarea[name="query"]').value = "userIdentity.type=Root";
  dialog.querySelector('input[name="start"]').value = "";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["create", { name: "Root activity", query: "userIdentity.type=Root", description: "", start: null, end: "now", tags: [], sharing: "private" }]);
  assert.equal(dialogOf(), null);
});

test("saved queries of other people can be run but not changed; a reader cannot save", async () => {
  const other = await open({ listSavedQueries: async () => P("saved_as_reader") }, { me: me("analyst") });
  const row = rowsOf(other.el)[0];
  assert.match(textOf(row), /analyst-user\s*Workspace/);
  assert.equal(row.querySelector('button[aria-haspopup="menu"]'), null, "only the owner gets the actions");
  assert.ok(findByText(other.el, "New saved query", "button"));

  const admin = await open({ listSavedQueries: async () => P("saved_as_reader") }, { me: me("admin") });
  fire(rowsOf(admin.el)[0].querySelector('button[aria-haspopup="menu"]'), "click");
  const items = document.body.querySelectorAll('[role="menuitem"]').map(textOf);
  assert.ok(items.some((t) => /Edit/.test(t)) && items.some((t) => /Delete/.test(t)));
  assert.ok(!items.some((t) => /Make private/.test(t)), "only its owner can make a shared query private");

  const reader = await open({ listSavedQueries: async () => P("saved_as_reader") }, { me: me("reader") });
  assert.equal(findByText(reader.el, "New saved query", "button"), null);
  assert.equal(rowsOf(reader.el)[0].querySelector("button"), null);
  assert.ok(rowsOf(reader.el)[0].querySelector("a"), "a reader can still run it");
  assert.deepEqual(a11yProblems(document), []);

  const none = await open({ listSavedQueries: async () => P("saved") }, { me: me("ingest") });
  assert.deepEqual(none.names(), []);
  assert.match(textOf(none.el), /Your role cannot open the library.*dashboards:read or lookups:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("lookup tables list built-in and uploaded tables; the filter leaves the built-in ones out", async () => {
  const { el, ctx, calls } = await open(tableApi(), { query: { tab: "lookups" } });
  assert.deepEqual(ctx.calls[0].args[0], { limit: 500 });
  assert.equal(el.querySelector('.alerts-kit-nav a[aria-current="page"]').textContent, "Lookup tables");
  const rows = rowsOf(el);
  assert.equal(rows.length, 8);
  assert.match(textOf(rows[0]), /assets\s*Uploaded\s*Who owns each address range\s*3\s*ip\s*addresses and ranges/);
  assert.match(textOf(rows[1]), /attack_tactics\s*Built in.*14.*Ships with it/);
  assert.match(textOf(el.querySelector(".library-summary")), /8 lookup tables/);
  const box = el.querySelector('input[name="builtin"]');
  box.checked = false;
  fire(box, "change");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { builtin: "0" }, push: false });
  assert.equal(calls("listLookupTables").at(-1).args[0].builtin, "false");
  assert.equal(rowsOf(el).length, 2);
  assert.deepEqual(a11yProblems(document), []);

  const empty = await open({ listLookupTables: async () => ({ items: [], next: null }) }, { query: { tab: "lookups" }, me: me("detection_engineer") });
  assert.match(textOf(empty.el), /No lookup tables yet/);
  assert.ok(findByText(empty.el.querySelector(".empty"), "Upload a table", "button"));
  const refused = await open({ listLookupTables: rejects("library", "tables_forbidden") }, { query: { tab: "lookups" } });
  assert.match(textOf(refused.el), /Your role cannot see lookup tables.*lookups:read/);
});

test("a table opens with its facts, a preview of its rows and where it is used", async () => {
  const { el, ctx, calls } = await open(tableApi({ getLookupTable: async () => P("table_with_references") }), { query: { tab: "lookups" } });
  fire(findByText(el, "assets", "button"), "click");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { table: "assets" }, push: true });
  assert.deepEqual(calls("getLookupTable")[0].args.slice(0, 2), ["assets", { references: "true" }]);
  assert.deepEqual(calls("getLookupTableRows")[0].args.slice(0, 2), ["assets", { limit: 50, offset: 0 }]);
  const drawer = dialogOf();
  assert.match(textOf(sectionOf(drawer, "About")), /Rows\s*2.*Columns\s*ip, owner, team.*Key column\s*ip.*Key matches\s*Addresses and ranges.*Version\s*4/);
  const rows = sectionOf(drawer, "Rows");
  assert.equal(rowsOf(rows).length, 2);
  assert.match(textOf(rows), /Showing 2 of 3 rows/);
  assert.match(textOf(rowsOf(rows)[0]), /198\.51\.100\.7\s*ana\s*web/);
  fire(findByText(rows, "Load more rows", "button"), "click");
  await tick(5);
  assert.equal(calls("getLookupTableRows").at(-1).args[1].offset, 2);
  assert.equal(rowsOf(rows).length, 3);
  assert.equal(findByText(rows, "Load more rows", "button").hidden, true);
  type(rows.querySelector('input[name="rows_q"]'), "platform");
  await tick(320);
  assert.deepEqual(calls("getLookupTableRows").at(-1).args[1], { limit: 50, offset: 0, q: "platform" });
  assert.match(textOf(rows), /Showing 1 of 1 matching rows/);

  const used = sectionOf(drawer, "Where it is used");
  assert.match(textOf(used), /1 place/);
  assert.equal(findByText(used, "Traffic from an address nobody owns", "a").getAttribute("href"), "#/detections/net.unowned-address");
  assert.deepEqual(a11yProblems(document), []);

  // An analyst reads tables but cannot change them; a built-in table is read only for everyone.
  assert.equal(findByText(drawer, "Replace the rows", "button"), null);
  const eng = await open(tableApi({ getLookupTable: async () => P("table_builtin"), getLookupTableRows: async () => P("rows_builtin") }), { query: { tab: "lookups", table: "attack_tactics" }, me: me("detection_engineer") });
  await tick(5);
  const builtin = dialogOf();
  assert.deepEqual(eng.calls("getLookupTable")[0].args[0], "attack_tactics", "the table in the URL opens with the page");
  assert.match(textOf(builtin), /Built in, read only/);
  assert.match(textOf(sectionOf(builtin, "About")), /Source\s*MITRE ATT&CK.*Licence/);
  assert.equal(findByText(builtin, "Delete", "button"), null);
  assert.match(textOf(sectionOf(builtin, "Where it is used")), /\| lookup attack_tactics tactic_id=<field>/);
  assert.equal(rowsOf(sectionOf(builtin, "Rows")).length, 5);

  const missing = await open(tableApi({ getLookupTable: rejects("library", "table_not_found") }), { query: { tab: "lookups", table: "missing" } });
  await tick(5);
  assert.match(textOf(dialogOf()), /There is no lookup table named missing/);
  assert.equal(missing.calls("getLookupTableRows").length, 0);
});

test("a detection engineer uploads a CSV; the server's refusal names the field", async () => {
  const sent = [];
  let refuse = "table_bad_name";
  const api = tableApi({ createLookupTable: async (body) => { sent.push(body); if (refuse) throw apiError("library", refuse); return P("table_created"); } });
  const { el, ctx, calls } = await open(api, { query: { tab: "lookups" }, me: me("detection_engineer") });
  fire(findByText(el, "Upload a table", "button"), "click");
  const dialog = dialogOf();
  assert.deepEqual(a11yProblems(document), []);
  dialog.querySelector('input[name="name"]').value = "assets";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "file"), /Choose a CSV file, or paste the CSV/);
  assert.equal(sent.length, 0);
  const file = dialog.querySelector('input[type="file"]');
  file.files = [{ name: "assets.csv", text: async () => "ip,owner,team\n198.51.100.7,ana,web\n" }];
  fire(file, "change");
  dialog.querySelector('input[name="key_column"]').value = "ip";
  dialog.querySelector('select[name="key_type"]').value = "cidr";
  dialog.querySelector('input[name="description"]').value = "Who owns each address range";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], { name: "assets", csv: "ip,owner,team\n198.51.100.7,ana,web\n", key_type: "cidr", key_column: "ip", description: "Who owns each address range" });
  assert.match(fieldErrorOf(dialog, "name"), /starts with a letter/);
  refuse = "table_name_taken";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "name"), /A lookup table named assets already exists/);
  refuse = "table_bad_csv";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "file"), /The table has no column 'nope'/);
  refuse = null;
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.match(textOf(toasts(document)), /Uploaded assets: 3 rows/);
  assert.ok(calls("listLookupTables").length >= 2, "the list is read again");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { table: "assets" }, push: true });
  assert.match(textOf(dialogOf()), /Who owns each address range/, "the new table opens");

  const analyst = await open(tableApi(), { query: { tab: "lookups" } });
  assert.equal(findByText(analyst.el, "Upload a table", "button"), null);
});

test("replace, roll back and delete a table; a table in use says what would break", async () => {
  const sent = [];
  let inUse = true;
  const api = tableApi({
    getLookupTable: async () => P("table_with_references"),
    updateLookupTable: async (name, body) => { sent.push(["replace", name, body]); return P("table_replaced"); },
    rollbackLookupTable: async (name) => { sent.push(["rollback", name]); return P("table_rolled_back"); },
    deleteLookupTable: async (name, q) => { sent.push(["delete", name, q]); if (inUse && !q.force) throw apiError("library", "table_in_use"); return P("table_deleted"); },
  });
  const { ctx } = await open(api, { query: { tab: "lookups", table: "assets" }, me: me("detection_engineer") });
  await tick(5);
  const drawer = dialogOf();
  fire(findByText(drawer, "Replace the rows", "button"), "click");
  let dialog = dialogOf();
  assert.match(textOf(dialog), /Replace the rows of assets/);
  dialog.querySelector('textarea[name="csv"]').value = "ip,owner,team\n198.51.100.7,dee,web\n";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["replace", "assets", { csv: "ip,owner,team\n198.51.100.7,dee,web\n" }]);
  assert.match(textOf(toasts(document)), /Replaced assets: now 2 rows, version 2/);

  fire(findByText(drawer, "Roll back to version 3", "button"), "click");
  dialog = dialogOf();
  assert.match(textOf(dialog), /Roll assets back\?.*version 3/);
  fire(findByText(dialog, "Roll back", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[1], ["rollback", "assets"]);

  fire(findByText(drawer, "Delete", "button"), "click");
  dialog = dialogOf();
  assert.match(textOf(dialog), /Delete assets\?/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(dialog, "Delete the table", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[2], ["delete", "assets", {}]);
  dialog = dialogOf();
  assert.match(textOf(dialog), /assets is still used.*Traffic from an address nobody owns/);
  fire(findByText(dialog, "Delete anyway", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[3], ["delete", "assets", { force: "true" }]);
  assert.match(textOf(toasts(document)), /Deleted assets/);
  assert.equal(dialogOf(), null, "the drawer closes with the table");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { table: null }, push: false });
});

test("feeds: tables fetched from a URL, with the last fetch, fetch now and adding one", async () => {
  const sent = [];
  let refuse = "feed_bad_url";
  let fetchFails = false;
  const api = tableApi({
    listLookupTables: async () => P("tables_with_feed"),
    getLookupTable: async () => (fetchFails ? P("feed_failed") : Object.assign({ references: [] }, P("feed_created"))),
    createLookupTable: async (body) => { sent.push(["create", body]); if (refuse) throw apiError("library", refuse); return P("feed_created"); },
    refreshLookupTable: async (name) => { sent.push(["refresh", name]); if (fetchFails) throw apiError("library", "feed_refresh_failed", 502); return P("feed_refreshed"); },
  });
  const { el, ctx } = await open(api, { query: { tab: "feeds" }, me: me("detection_engineer") });
  assert.deepEqual(ctx.calls[0].args[0], { limit: 500, builtin: "false" });
  const rows = rowsOf(el);
  assert.equal(rows.length, 1, "only the tables with a refresh URL are feeds");
  assert.match(textOf(rows[0]), /intel_example\s*Feed\s*Addresses an example feed lists as scanners\.\s*2\s*indicator.*Fetched, nothing new\s*6h/);

  fire(findByText(el, "Add a feed", "button"), "click");
  let dialog = dialogOf();
  assert.deepEqual(a11yProblems(document), []);
  dialog.querySelector('input[name="name"]').value = "intel_example";
  dialog.querySelector('input[name="url"]').value = "http://feeds.example.com/indicators.csv";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "url"), /Only https:\/\/ addresses are fetched/);
  assert.equal(sent.length, 0);
  dialog.querySelector('input[name="url"]').value = "https://feeds.example.com/indicators.csv";
  dialog.querySelector('input[name="every"]').value = "6h";
  dialog.querySelector('select[name="format"]').value = "csv";
  dialog.querySelector('input[name="key_column"]').value = "indicator";
  dialog.querySelector('select[name="key_type"]').value = "cidr";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["create", { name: "intel_example", refresh: { url: "https://feeds.example.com/indicators.csv", every: "6h", format: "csv" }, key_type: "cidr", key_column: "indicator" }]);
  assert.match(fieldErrorOf(dialog, "url"), /Only https:\/\/ URLs are fetched/, "the server's refusal of refresh.url sits at the URL");
  refuse = "feed_bad_every";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "every"), /at least 5m/);
  refuse = null;
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.match(textOf(toasts(document)), /Added the feed intel_example: 2 rows fetched/);

  const drawer = dialogOf();
  const feed = sectionOf(drawer, "Feed");
  assert.match(textOf(feed), /Fetched from\s*https:\/\/feeds\.example\.com\/indicators\.csv.*Every\s*6h.*Result\s*Fetched, content changed/);
  fire(findByText(feed, "Fetch now", "button"), "click");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["refresh", "intel_example"]);
  assert.match(textOf(toasts(document)), /Fetched intel_example: nothing new/);
  fetchFails = true;
  fire(findByText(sectionOf(dialogOf(), "Feed"), "Fetch now", "button"), "click");
  await tick(10);
  assert.match(textOf(toasts(document)), /Could not fetch intel_example.*the server answered 500/);
  assert.match(textOf(sectionOf(dialogOf(), "Feed")), /Last fetch failed.*keeps the rows of the last good fetch/);
  assert.deepEqual(a11yProblems(document), []);

  const empty = await open({ listLookupTables: async () => P("tables_uploaded") }, { query: { tab: "feeds" } });
  assert.match(textOf(empty.el), /No feeds yet.*Adding a feed needs the permission lookups:write/);
  assert.equal(findByText(empty.el, "Add a feed", "button"), null);
  assert.deepEqual(a11yProblems(document), []);
});
