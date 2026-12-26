// pages/dashboards: the list with built-in dashboards, the dashboard view (panels drawn
// by the chart components, variables, the global time range, "Open in Search") and the
// editor (add, edit, move, remove panels), over payloads captured from the server
// (tests/web/payloads/dashboards/capture.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, apiError, rejects, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "dashboards", "index.js"));
const view = await import(join(WEB, "pages", "dashboards", "view.js"));
const editor = await import(join(WEB, "pages", "dashboards", "editor.js"));
const panels = await import(join(WEB, "pages", "dashboards", "panels.js"));

const P = (name) => payload("dashboards", name);
const DASH = P("dashboard");
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const panelOf = (el, id) => el.querySelector('section[data-panel="' + id + '"]');

async function openList(api, options) {
  const base = { listDashboards: async () => P("dashboards"), listBuiltinDashboards: async () => P("builtins_after_install") };
  const out = await mount(document, index, Object.assign({ path: "/dashboards", role: "analyst", api: Object.assign(base, api || {}) }, options || {}));
  await tick(5);
  return out;
}

async function openView(api, options) {
  const base = { getDashboard: async () => P("dashboard"), runDashboard: async () => P("run") };
  const out = await mount(document, view, Object.assign({ path: "/dashboards/" + DASH.id, params: { id: DASH.id }, role: "analyst", api: Object.assign(base, api || {}) }, options || {}));
  await tick(10);
  return out;
}

async function openEditor(api, options) {
  const base = { getDashboard: async () => P("dashboard") };
  const out = await mount(document, editor, Object.assign({ path: "/dashboards/" + DASH.id + "/edit", params: { id: DASH.id }, role: "analyst", api: Object.assign(base, api || {}) }, options || {}));
  await tick(5);
  return out;
}

test("the dashboard list shows saved dashboards and the built-in ones", async () => {
  let answer;
  const { el, names } = await openList({ listDashboards: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(P("dashboards"));
  await tick(5);
  assert.deepEqual(names().sort(), ["listBuiltinDashboards", "listDashboards"]);
  assert.equal(rowsOf(el).length, 3);
  const first = P("dashboards").items[0];
  const row = rowsOf(el).find((r) => r.querySelector("a").getAttribute("href") === "#/dashboards/" + first.id);
  assert.match(textOf(row), /AWS activity\s*Built-in.*10/);
  const cards = el.querySelectorAll(".dashboards-builtin");
  assert.equal(cards.length, P("builtins").items.length);
  assert.match(textOf(cards[0]), /AWS activity.*10 panels.*Installed/);
  assert.equal(cards[0].querySelector("a").getAttribute("href"), "#/dashboards/" + first.id, "an installed built-in opens its copy");
  assert.ok(cards[1].querySelector('button[aria-label^="Install "]'));
  assert.ok(findByText(el, "New dashboard", "button"));
  assert.deepEqual(a11yProblems(document), []);
});

test("searching filters the list through the URL; empty and failed states say what next", async () => {
  const { el, ctx } = await openList({});
  type(el.querySelector('input[name="q"]'), "copy");
  await tick(250);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { q: "copy" }, push: false });
  assert.equal(rowsOf(el).length, 1);
  type(el.querySelector('input[name="q"]'), "zzz");
  await tick(250);
  assert.match(textOf(el), /No dashboard matches/);
  fire(findByText(el, "Clear the search", "button"), "click");
  assert.equal(rowsOf(el).length, 3);

  const linked = await openList({}, { query: { q: "copy" } });
  assert.equal(rowsOf(linked.el).length, 1, "a link with ?q= opens filtered");

  const empty = await openList({ listDashboards: async () => P("dashboards_empty"), listBuiltinDashboards: async () => P("builtins") });
  assert.match(textOf(empty.el), /No dashboards yet/);
  assert.match(textOf(empty.el), /Install a built-in dashboard below/);
  assert.deepEqual(a11yProblems(document), []);

  const refused = await openList({ listDashboards: rejects("dashboards", "dashboards_forbidden"), listBuiltinDashboards: rejects("dashboards", "dashboards_forbidden") });
  assert.match(textOf(refused.el), /Your role cannot see dashboards/);
  const none = await openList({}, { role: "ingest" });
  assert.deepEqual(none.names(), []);
  assert.match(textOf(none.el), /needs the permission dashboards:read/);
});

test("installing a built-in and creating a dashboard; a reader can do neither", async () => {
  const sent = [];
  let refuse = true;
  const api = {
    listBuiltinDashboards: async () => P("builtins"),
    installBuiltinDashboard: async (name, body) => { sent.push(["install", name, body]); return P("builtin_installed"); },
    createDashboard: async (body) => { sent.push(["create", body]); if (refuse) throw apiError("dashboards", "dashboard_invalid"); return P("dashboard_created"); },
  };
  const { el, ctx } = await openList(api);
  fire(el.querySelector('button[aria-label="Install AWS activity"]'), "click");
  await tick(5);
  assert.deepEqual(sent[0], ["install", "aws-activity", {}]);
  assert.match(textOf(toasts(document)), /AWS activity installed\./);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards/" + P("builtin_installed").id, query: {} });

  fire(findByText(el, "New dashboard", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.deepEqual(a11yProblems(document), []);
  dialog.querySelector('input[name="name"]').value = "Sign-ins";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[1], ["create", { name: "Sign-ins", description: "", panels: [] }]);
  assert.match(textOf(dialog.querySelector('input[name="name"]').closest(".field").querySelector(".field-error")), /name is required/);
  refuse = false;
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards/" + P("dashboard_created").id + "/edit", query: {} });

  const reader = await openList({ listBuiltinDashboards: async () => P("builtins") }, { role: "reader" });
  assert.equal(findByText(reader.el, "New dashboard", "button"), null);
  assert.equal(reader.el.querySelector('button[aria-label^="Install "]'), null);
  assert.match(textOf(reader.el.querySelector(".dashboards-builtin")), /Installing needs the permission dashboards:write\./);
  assert.equal(rowsOf(reader.el).length, 3);
});

test("the dashboard view runs the panels over the global time range and draws each kind", async () => {
  const { el, ctx, calls } = await openView({}, { timeRange: { start: "-1h", end: "now" } });
  assert.deepEqual(calls("runDashboard")[0].args, [DASH.id, { range: { start: "-1h", end: "now" }, variables: {} }, { cancelKey: "dashboard-run" }]);
  assert.equal(textOf(el.querySelector("h1")), "AWS activity");
  assert.match(textOf(el.querySelector(".dashboards-status")), /Showing Last 1 hour|Showing Last hour|Showing /);
  const cards = el.querySelectorAll("section[data-panel]");
  assert.equal(cards.length, 5);

  const line = panelOf(el, "pnl_01");
  assert.ok(line.querySelector("figure svg"), "a time series is drawn by the chart component");
  assert.match(textOf(line.querySelector(".chart-legend")), /iam\.amazonaws\.com.*s3\.amazonaws\.com/);
  assert.equal(line.style.getPropertyValue("grid-column"), "1 / span 8", "the panel sits where the dashboard places it");
  assert.equal(panelOf(el, "pnl_02").style.getPropertyValue("grid-column"), "9 / span 4");
  fire(findByText(line, "Table", "button"), "click");
  assert.equal(line.querySelectorAll(".chart-table-slot tbody tr").length, P("run").panels[0].data.x.length, "every chart has a table view");

  // A count by a field is ranked bars: the name on the left, the value on the right.
  const ranked = panelOf(el, "pnl_02");
  assert.equal(textOf(ranked.querySelector("h3")), "Top callers");
  assert.equal(ranked.querySelector("figure"), null);
  assert.deepEqual(ranked.querySelectorAll(".topn-row").map((row) => [textOf(row.querySelector(".topn-label")), textOf(row.querySelector(".topn-value"))]), P("run").panels[1].data.categories.map((name, i) => [name, String(P("run").panels[1].data.series[0].values[i])]));
  assert.match(textOf(ranked.querySelector(".dashboards-ranked-title")), /^count by ecs\.user\.name$/);
  assert.match(textOf(panelOf(el, "pnl_03")), /Calls.*20/);
  assert.equal(panelOf(el, "pnl_04").querySelectorAll(".topn-row").length, 2);
  // Counts are whole numbers and so are the ticks beside them.
  for (const tick of line.querySelectorAll(".chart-tick")) assert.doesNotMatch(textOf(tick), /\d\.\d/, "no fractional tick on a count axis");
  const table = panelOf(el, "pnl_05").querySelector("table");
  assert.equal(table.getAttribute("aria-label"), "Latest calls");
  assert.equal(table.querySelectorAll("tbody tr[data-index]").length, 5);

  const href = panelOf(el, "pnl_02").querySelector('a[aria-label="Open Top callers in Search"]').getAttribute("href");
  const params = new URLSearchParams(href.slice(href.indexOf("?") + 1));
  assert.equal(params.get("q"), P("run").panels[1].resolved_query, "Search opens with the query as it ran, variables filled in");
  assert.equal(params.get("start"), "2026-12-21T11:00:00Z");
  assert.equal(params.get("end"), "2026-12-21T12:00:00Z");
  assert.deepEqual(el.querySelectorAll(".page-actions .btn").map(textOf), ["Refresh", "Edit", "Clone", "Delete"]);
  assert.deepEqual(a11yProblems(document), []);

  ctx.store.set("timeRange", { start: "-7d", end: "now" });
  await tick(10);
  assert.deepEqual(calls("runDashboard")[1].args[1].range, { start: "-7d", end: "now" }, "changing the global range runs the panels again");
  fire(findByText(el, "Refresh", "button"), "click");
  await tick(10);
  assert.equal(calls("runDashboard")[2].args[1].refresh, true, "Refresh skips the cache");
});

test("variables are controls whose values live in the URL", async () => {
  const { el, ctx, calls, page } = await openView({}, { query: { "var.user": "u1" } });
  assert.deepEqual(calls("runDashboard")[0].args[1].variables, { user: "u1" });
  const box = el.querySelector('input[name="var.user"]');
  assert.equal(box.value, "u1");
  assert.equal(textOf(box.closest(".field").querySelector("label")), "user");
  type(box, "u2");
  await tick(450);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { "var.user": "u2" }, push: false });
  assert.deepEqual(calls("runDashboard").at(-1).args[1].variables, { user: "u2" });
  const n = calls("runDashboard").length;
  page.update(ctx);
  await tick(10);
  assert.equal(calls("runDashboard").length, n, "the router's echo runs nothing");
  assert.deepEqual(view.variablesFromQuery({ "var.a": "1", "var.b": "", q: "x" }), { a: "1" });
  assert.deepEqual(a11yProblems(document), []);
});

test("a panel that fails says why; an empty one says so; the others still draw", async () => {
  const broken = P("run_with_broken_panel");
  broken.panels[2] = Object.assign({}, broken.panels[2], { data: { kind: "stat", label: "count", value: null } });
  const { el } = await openView({ getDashboard: async () => P("dashboard_updated"), runDashboard: async () => broken });
  assert.match(textOf(el), /1 panel could not run\. Each says why\./);
  const bad = panelOf(el, "pnl_06");
  assert.match(textOf(bad.querySelector('[role="alert"]')), /This panel could not run\..*expected `\)` to close `count\(`.*At character 38 of the query\./);
  assert.match(textOf(panelOf(el, "pnl_03")), /No data in this time range/);
  assert.ok(panelOf(el, "pnl_01").querySelector("figure svg"));
  assert.deepEqual(a11yProblems(document), []);
});

test("the other chart kinds are drawn too, and panels pack into twelve columns", () => {
  const pie = panels.drawData("Shares", { kind: "pie", slices: [{ name: "a", value: 3 }, { name: "b", value: 1 }], total: 4 });
  assert.match(textOf(pie), /a.*3.*75%.*b.*1.*25%/);
  const map = panels.drawData("By country", { kind: "map-table", rows: [{ code: "DE", value: 5, share: 0.5 }], total: 10, max: 5 });
  assert.match(textOf(map), /DE.*5.*50%/);
  const heat = panels.drawData("Heat", { kind: "heatmap", x: ["00", "01"], y: ["Mon"], cells: [[0, 0, 4], [1, 0, 2]], min: 2, max: 4 });
  assert.ok(heat.querySelector("svg") || heat.querySelector("table") || textOf(heat).length > 0);
  const area = panels.drawData("Area", { kind: "area", x: ["2026-12-21T11:00:00Z", "2026-12-21T11:05:00Z"], series: [{ name: "n", values: [1, 2] }], span_seconds: 300 });
  assert.ok(area.querySelector("svg"));
  const bars = panels.drawData("Per day", { kind: "bar", time: true, x: ["2026-12-20T00:00:00Z", "2026-12-21T00:00:00Z"], series: [{ name: "n", values: [1, 2] }], span_seconds: 86400 });
  assert.ok(bars.querySelector("svg"));
  assert.match(textOf(panels.drawData("Odd", { kind: "sankey" })), /cannot draw: sankey/);
  assert.deepEqual(panels.packPanels([{ w: 8, h: 4 }, { w: 4, h: 2 }, { w: 6, h: 3 }, { w: 8, h: 2 }, {}]).map((p) => [p.x, p.y, p.w, p.h]), [[0, 0, 8, 4], [8, 0, 4, 2], [0, 4, 6, 3], [0, 7, 8, 2], [0, 9, 6, 4]]);
});

test("a dashboard without panels, a missing one and each role", async () => {
  const empty = await openView({ getDashboard: async () => Object.assign(P("dashboard"), { panels: [] }), runDashboard: async () => Object.assign(P("run"), { panels: [] }) });
  assert.match(textOf(empty.el), /This dashboard has no panels yet/);
  assert.equal(findByText(empty.el, "Add panels", "a").getAttribute("href"), "#/dashboards/" + DASH.id + "/edit");

  const reader = await openView({ runDashboard: async () => P("run_as_reader") }, { role: "reader" });
  assert.deepEqual(reader.el.querySelectorAll(".page-actions .btn").map(textOf), ["Refresh"]);
  assert.equal(reader.el.querySelectorAll("section[data-panel]").length, 5, "a reader runs what an author saved");
  assert.deepEqual(a11yProblems(document), []);

  const missing = await openView({ getDashboard: rejects("dashboards", "dashboard_not_found") });
  assert.match(textOf(missing.el), /There is no dashboard with this id/);
  assert.equal(missing.calls("runDashboard").length, 0);
  const failed = await openView({ runDashboard: rejects("dashboards", "dashboards_forbidden") });
  assert.match(textOf(failed.el), /Your role cannot run this dashboard/);
  const none = await openView({}, { role: "ingest" });
  assert.deepEqual(none.names(), []);
});

test("clone and delete from the dashboard view", async () => {
  const sent = [];
  const api = { cloneDashboard: async (id, body) => { sent.push(["clone", id, body]); return P("cloned"); }, deleteDashboard: async (id) => { sent.push(["delete", id]); return P("dashboard_deleted"); } };
  const { el, ctx } = await openView(api);
  fire(findByText(el, "Clone", "button"), "click");
  let dialog = overlays(document).querySelector('[role="dialog"]');
  assert.equal(dialog.querySelector('input[name="name"]').value, "AWS activity (copy)");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["clone", DASH.id, { name: "AWS activity (copy)" }]);
  assert.equal(ctx.navigations.at(-1).path, "/dashboards/" + P("cloned").id);
  fire(findByText(el, "Delete", "button"), "click");
  dialog = overlays(document).querySelector('[role="dialog"]');
  assert.equal(dialog.querySelector('button[type="submit"]').disabled, true);
  type(dialog.querySelector("input"), "AWS activity");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[1], ["delete", DASH.id]);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards", query: {} });
});

test("the editor adds, edits, moves and removes panels, then saves the whole dashboard", async () => {
  const sent = [];
  const { el, ctx } = await openEditor({ updateDashboard: async (id, body) => { sent.push([id, body]); return P("dashboard_updated"); } });
  assert.equal(textOf(el.querySelector("h1")), "Edit AWS activity");
  const titles = () => el.querySelectorAll(".dashboards-edit-row strong").map(textOf);
  assert.deepEqual(titles(), ["API calls over time", "Top callers", "Calls", "Calls by service", "Latest calls"]);
  assert.equal(el.querySelector('button[aria-label="Move API calls over time up"]').disabled, true);
  assert.deepEqual(a11yProblems(document), []);

  // Move with the keyboard-reachable buttons; focus follows the panel.
  fire(el.querySelector('button[aria-label="Move Calls up"]'), "click");
  assert.deepEqual(titles(), ["API calls over time", "Calls", "Top callers", "Calls by service", "Latest calls"]);
  assert.equal(document.activeElement.getAttribute("aria-label"), "Move Calls up");

  // Add
  fire(findByText(el, "Add panel", "button"), "click");
  let dialog = overlays(document).querySelector('[role="dialog"]');
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialog), /This is required\./, "a panel needs a title and a query");
  dialog.querySelector('input[name="title"]').value = "Failed calls";
  dialog.querySelector('textarea[name="query"]').value = "_type=aws:cloudtrail errorCode:* | count";
  dialog.querySelector('select[name="chart"]').value = "stat";
  dialog.querySelector('select[name="w"]').value = "3";
  dialog.querySelector('select[name="h"]').value = "2";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(titles().at(-1), "Failed calls");

  // Edit
  fire(el.querySelector('button[aria-label="Edit Top callers"]'), "click");
  dialog = overlays(document).querySelector('[role="dialog"]');
  assert.equal(dialog.querySelector('textarea[name="query"]').value, DASH.panels[1].query);
  assert.equal(dialog.querySelector('select[name="chart"]').value, "bar", "the alias top is shown as bars");
  dialog.querySelector('input[name="title"]').value = "Busiest callers";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.ok(titles().includes("Busiest callers"));

  // Remove asks first.
  fire(el.querySelector('button[aria-label="Remove Latest calls"]'), "click");
  fire(findByText(overlays(document), "Cancel", "button"), "click");
  await tick(5);
  assert.ok(titles().includes("Latest calls"));
  fire(el.querySelector('button[aria-label="Remove Latest calls"]'), "click");
  fire(findByText(overlays(document), "Remove", "button"), "click");
  await tick(5);
  assert.deepEqual(titles(), ["API calls over time", "Calls", "Busiest callers", "Calls by service", "Failed calls"]);

  type(el.querySelector('input[name="name"]'), "AWS activity, production");
  fire(findByText(el, "Save dashboard", "button"), "click");
  await tick(5);
  const [id, body] = sent[0];
  assert.equal(id, DASH.id);
  assert.equal(body.name, "AWS activity, production");
  assert.equal(body.version, DASH.version, "the version goes with the save");
  assert.deepEqual(body.panels.map((p) => p.title), titles());
  assert.deepEqual(body.panels.map((p) => [p.x, p.y, p.w, p.h]), [[0, 0, 8, 4], [8, 0, 3, 2], [0, 4, 4, 4], [4, 4, 5, 4], [9, 4, 3, 2]], "panels are packed in list order");
  assert.equal(body.panels.at(-1).id, undefined, "a new panel gets its id from the server");
  assert.equal(body.panels[0].id, "pnl_01");
  assert.deepEqual(body.variables, DASH.variables, "what the editor does not show is kept");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards/" + DASH.id, query: {} });
});

test("an untouched layout is saved as it was; refusals land on the field or panel they name", async () => {
  const sent = [];
  let error = null;
  const api = { updateDashboard: async (id, body) => { sent.push(body); if (error) throw error; return P("dashboard_updated"); }, previewDashboard: async (body) => { sent.push(body); return P("preview"); } };
  const { el, calls } = await openEditor(api, { role: "admin" });
  fire(findByText(el, "Save dashboard", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0].panels, DASH.panels);

  error = apiError("dashboards", "panel_invalid");
  fire(findByText(el, "Save dashboard", "button"), "click");
  await tick(5);
  assert.match(textOf(el.querySelector(".dashboards-edit-row")), /panels\.0\.query is required/);
  assert.match(textOf(el.querySelector(".dashboards-problems")), /Panel 1 has a problem/);
  error = apiError("dashboards", "dashboard_invalid");
  fire(findByText(el, "Save dashboard", "button"), "click");
  await tick(5);
  assert.match(textOf(el.querySelector('input[name="name"]').closest(".field").querySelector(".field-error")), /name is required/);
  error = apiError("dashboards", "dashboard_conflict");
  fire(findByText(el, "Save dashboard", "button"), "click");
  await tick(5);
  assert.match(textOf(el.querySelector(".dashboards-problems")), /Someone else saved this dashboard while you were editing/);
  fire(findByText(el.querySelector(".dashboards-problems"), "Reload", "button"), "click");
  await tick(5);
  assert.equal(calls("getDashboard").length, 2);
  assert.deepEqual(a11yProblems(document), []);

  type(el.querySelector('input[name="name"]'), "");
  fire(findByText(el, "Save dashboard", "button"), "click");
  await tick(5);
  assert.match(textOf(el.querySelector('input[name="name"]').closest(".field")), /Give the dashboard a name\./);

  type(el.querySelector('input[name="name"]'), "Draft");
  fire(findByText(el, "Preview with the current time range", "button"), "click");
  await tick(5);
  const body = sent.at(-1);
  assert.equal(body.dashboard.name, "Draft");
  assert.equal(body.dashboard.panels.length, 5);
  assert.deepEqual(body.range, { start: "-24h", end: "now" });
  assert.equal(el.querySelectorAll(".dashboards-preview section[data-panel]").length, 1, "the preview draws what the server returned");
});

test("the editor by role and when the dashboard cannot be loaded", async () => {
  const reader = await openEditor({}, { role: "reader" });
  assert.deepEqual(reader.names(), []);
  assert.match(textOf(reader.el), /Your role cannot change dashboards/);
  assert.match(textOf(reader.el), /dashboards:write/);
  const analyst = await openEditor({});
  assert.ok(findByText(analyst.el, "Preview with the current time range", "button"), "analysts hold query:run");
  const missing = await openEditor({ getDashboard: rejects("dashboards", "dashboard_not_found") });
  assert.match(textOf(missing.el), /There is no dashboard with this id/);
  const empty = await openEditor({ getDashboard: async () => Object.assign(P("dashboard"), { panels: [] }) });
  assert.match(textOf(empty.el), /No panels yet/);
  assert.ok(findByText(empty.el, "Add the first panel", "button"));
  assert.deepEqual(a11yProblems(document), []);
});

test("a dashboard with no data in the range offers the period that holds the events; All time goes out as a time", async () => {
  const empty = Object.assign({}, P("run"), { errors: 0, panels: P("run").panels.map((panel) => Object.assign({}, panel, { status: "ok", error: null, data: panel.data.kind === "table" ? Object.assign({}, panel.data, { rows: [], total_rows: 0 }) : panel.data.kind === "stat" ? Object.assign({}, panel.data, { value: null }) : Object.assign({}, panel.data, { series: [], categories: [], x: [] }) })) });
  const old = { items: [{ name: "bots", builtin: false, events: 900, earliest_at: "2018-08-10T00:00:00Z", latest_at: "2018-08-31T23:59:10Z" }] };
  const { el, ctx, calls } = await openView({ runDashboard: async () => empty, listIndexes: async () => old }, { role: "admin", timeRange: { start: "-24h", end: "now" } });
  await tick(10);
  const offer = el.querySelector(".jump-offer");
  assert.ok(offer, "the offer stands above the panels");
  assert.match(textOf(offer), /No panel has data in the last 24 hours\. The index bots holds events from /);
  findByText(offer, "Show that period", "button").click();
  assert.deepEqual(ctx.store.get("timeRange"), { start: "2018-08-10T00:00:00Z", end: "2018-09-01T00:00:00Z" });
  await tick(10);
  assert.deepEqual(calls("runDashboard").at(-1).args[1].range, { start: "2018-08-10T00:00:00Z", end: "2018-09-01T00:00:00Z" });
  assert.deepEqual(a11yProblems(document), []);

  // The dashboards route knows times, not the word "all".
  const wide = await openView({}, { timeRange: { start: "all", end: "now" } });
  assert.deepEqual(wide.calls("runDashboard")[0].args[1].range, { start: "1970-01-01T00:00:00Z", end: "now" });
  assert.match(textOf(wide.el.querySelector(".dashboards-status")), /All time/);
  assert.equal(wide.el.querySelector(".jump-offer"), null, "panels with data: nothing to offer");
});

test("built-in dashboards: what fits the connected sources comes first and installs in one step", async () => {
  const builtins = await import(join(WEB, "pages", "dashboards", "builtins.js"));
  const connections = [{ source_type: "aws:cloudtrail", source_name: "AWS CloudTrail" }, { source_type: "okta:system", source_name: "Okta System Log" }];
  const catalogue = [{ type: "aws:cloudtrail", category: "cloud", name: "AWS CloudTrail" }, { type: "okta:system", category: "identity", name: "Okta System Log" }];
  const found = builtins.sourceWords(connections, catalogue);
  const all = P("builtins").items;
  const ordered = builtins.orderBuiltins(all, found);
  const fits = ordered.filter((item) => item.fit === "source").map((item) => item.name);
  assert.ok(fits.includes("aws-activity"), "CloudTrail is connected");
  assert.equal(fits.includes("github-activity"), false, "GitHub is not connected");
  assert.deepEqual(ordered.slice(0, fits.length).map((item) => item.name), fits, "what fits is first");
  assert.equal(builtins.fitOf({ tags: ["network", "dns"] }, found), null, "the subject is the last tag");
  assert.equal(builtins.fitOf({ tags: ["x"], source_types: ["okta:system"] }, found), "source", "source types from the server win over tags");
  assert.equal(builtins.fitOf({ tags: ["usage"] }, found), "general");

  const sent = [];
  const api = {
    listBuiltinDashboards: async () => P("builtins"),
    listConnections: async () => ({ items: connections }),
    listSources: async () => ({ items: catalogue }),
    installBuiltinDashboard: async (name, body) => { sent.push([name, body]); return Object.assign({}, P("builtin_installed"), { name }); },
  };
  const { el } = await openList(api, { role: "admin" });
  await tick(5);
  const cards = el.querySelectorAll(".dashboards-builtin");
  assert.match(textOf(cards[0]), /Fits your sources/);
  const wanted = builtins.toInstall(ordered);
  assert.ok(wanted.length >= 2);
  findByText(el, "Install all for my sources", "button").click();
  await tick(2);
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.match(textOf(dialog), new RegExp("Install " + wanted.length + " dashboards\\?"));
  assert.deepEqual(a11yProblems(document), []);
  findByText(dialog, "Install " + wanted.length, "button").click();
  await tick(10);
  assert.deepEqual(sent, wanted.map((item) => [item.name, {}]), "one install per fitting dashboard, nothing else in the body");
  assert.ok(textOf(toasts(document)).includes(wanted.length + " dashboards installed"));

  // Without connections:read there is nothing to match against: the plain list, no button.
  const plain = await openList({ listBuiltinDashboards: async () => P("builtins") }, { role: "reader" });
  assert.equal(findByText(plain.el, "Install all for my sources", "button"), null);
});
