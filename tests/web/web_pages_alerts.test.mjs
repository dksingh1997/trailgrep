// pages/alerts: the queue. Filters in the URL, every state, each role, selection with
// bulk actions, keyboard movement and paging, over payloads captured from the server
// (tests/web/payloads/alerts/capture.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, key } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, rejects, me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const list = await import(join(WEB, "pages", "alerts", "list.js"));
const model = await import(join(WEB, "pages", "alerts", "model.js"));

const P = (name) => payload("alerts", name);
const META = P("_meta");
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");

async function open(api, options) {
  const out = await mount(document, list, Object.assign({ path: "/alerts", api }, options || {}));
  await tick(5);
  return out;
}

test("filters are read from the URL and become the query of GET /v1/alerts", () => {
  const analyst = me("analyst");
  analyst.user.username = "analyst-user";
  assert.deepEqual(model.apiParams(model.filtersFromQuery({}), analyst), { limit: 50, status: "open" }, "open alerts by default");
  assert.deepEqual(model.apiParams(model.filtersFromQuery({ status: "all" }), analyst), { limit: 50 });
  const f = model.filtersFromQuery({ status: "open,closed,bogus", severity: "critical,high", rule: "aws.root-login", assignee: "me", tag: "attack.persistence", start: "-7d" });
  assert.deepEqual(model.apiParams(f, analyst, "CUR"), { limit: 50, status: "open,closed", severity: "critical,high", rule_id: "aws.root-login", assignee: "analyst-user", tag: "attack.persistence", start: "-7d", end: "now", cursor: "CUR" });
  assert.equal(model.apiParams(model.filtersFromQuery({ assignee: "none" }), analyst).assignee, "none", "unassigned is assignee=none");
  assert.deepEqual(model.filtersFromQuery({ end: "now" }).start, "", "an end without a start is not a time filter");
  assert.deepEqual(model.filterChips(f).map((c) => c.label), ["Severity: Critical, High", "Rule: aws.root-login", "Assigned to: me", "Tag: attack.persistence", "Raised: Last 7 days"]);
  assert.deepEqual(model.filterChips(model.filtersFromQuery({})), [], "the default queue has no chips");
  assert.equal(model.emptyWords(model.filtersFromQuery({})).title, "No open alerts");
  assert.equal(model.emptyWords(model.filtersFromQuery({ status: "all" })).title, "No alerts yet");
  assert.equal(model.emptyWords(model.filtersFromQuery({ severity: "low" })).title, "No alerts match these filters");
});

test("the queue shows a skeleton, then one row per alert with links", async () => {
  let answer;
  const { el, ctx, names } = await open({ listAlerts: () => new Promise((resolve) => { answer = resolve; }) }, { role: "analyst" });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'), "skeleton while the request is out");
  assert.deepEqual(a11yProblems(document), []);
  answer(P("alerts"));
  await tick(5);
  assert.deepEqual(names(), ["listAlerts"]);
  assert.deepEqual(ctx.calls[0].args[0], { limit: 50, status: "open" });
  assert.equal(rowsOf(el).length, 6);
  const first = rowsOf(el)[0];
  assert.match(textOf(first), /High/, "severity is a word");
  assert.match(textOf(first), /Open/, "status is a word");
  const link = first.querySelector("a.alerts-title");
  assert.ok(link.classList.contains("table-two-lines"));
  assert.equal(el.querySelector(".alerts-list .table-wrap").style.getPropertyValue("--table-row-h"), "56px");
  assert.equal(link.getAttribute("href"), "#/alerts/" + P("alerts").items[0].id);
  const entity = first.querySelectorAll("a").find((a) => a.getAttribute("href").startsWith("#/entities/"));
  assert.equal(entity.getAttribute("href"), "#/entities/user/" + encodeURIComponent("arn:aws:iam::111122223333:user/alice"));
  assert.match(textOf(el.querySelector(".alerts-summary")), /^6 alerts shown$/);
  assert.equal(el.querySelector(".alerts-bulk").hasAttribute("hidden"), true, "no bulk bar until something is selected");
  assert.equal(findByText(el, "Cases", "a").getAttribute("href"), "#/alerts/cases");
  assert.deepEqual(a11yProblems(document), []);
});

test("filters in the URL are sent, shown as chips, and removing a chip changes the URL", async () => {
  const analyst = me("analyst");
  analyst.user.username = "analyst-user";
  const { el, ctx, calls } = await open({ listAlerts: async () => P("alerts_open") }, { me: analyst, query: { status: "all", severity: "high", rule: META.rule_id, assignee: "me", start: "-7d", end: "now" } });
  assert.deepEqual(calls("listAlerts")[0].args[0], { limit: 50, severity: "high", rule_id: META.rule_id, assignee: "analyst-user", start: "-7d", end: "now" });
  const chips = el.querySelectorAll(".alerts-chips .chip").map(textOf);
  assert.deepEqual(chips, ["Severity: High", "Rule: " + META.rule_id, "Assigned to: me", "Raised: Last 7 days"]);
  assert.equal(el.querySelector('[role="group"][aria-label="Status"] button[aria-pressed="true"]').textContent, "All");
  fire(el.querySelector('button[aria-label="Remove Severity: High"]'), "click");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { severity: null }, push: true });
  assert.equal(calls("listAlerts").length, 2);
  assert.equal(calls("listAlerts")[1].args[0].severity, undefined);
  assert.deepEqual(a11yProblems(document), []);
});

test("changing a filter writes the URL and asks once; the echo from the router asks nothing", async () => {
  const { el, ctx, page, calls } = await open({ listAlerts: async (q) => (q.status === "closed" ? P("alerts_none") : P("alerts")) });
  fire(findByText(el, "Closed", "button"), "click");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { status: "closed" }, push: true });
  assert.equal(calls("listAlerts").at(-1).args[0].status, "closed");
  page.update(ctx);
  await tick(5);
  assert.equal(calls("listAlerts").length, 2, "update() with the same URL does not load again");
  assert.match(textOf(el), /No closed alerts/);
  const severity = el.querySelector('select[name="severity"]');
  severity.value = "critical,high";
  fire(severity, "change");
  await tick(5);
  assert.equal(calls("listAlerts").at(-1).args[0].severity, "critical,high");
  // Back: the router calls update with the older URL.
  ctx.query = {};
  page.update(ctx);
  await tick(5);
  assert.deepEqual(calls("listAlerts").at(-1).args[0], { limit: 50, status: "open" });
  assert.equal(rowsOf(el).length, 6);
});

test("the global time range becomes the time filter once it is changed", async () => {
  const { ctx, calls, el, page } = await open({ listAlerts: async () => P("alerts") });
  ctx.store.set("timeRange", { start: "-7d", end: "now" });
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { start: "-7d", end: "now" }, push: true });
  assert.deepEqual(calls("listAlerts").at(-1).args[0], { limit: 50, status: "open", start: "-7d", end: "now" });
  assert.match(textOf(el.querySelector(".alerts-chips")), /Raised: Last 7 days/);
  page.destroy();
  ctx.store.set("timeRange", { start: "-1h", end: "now" });
  await tick(5);
  assert.equal(calls("listAlerts").length, 2, "nothing is asked after the page is left");
});

test("empty queue: the next step depends on what was asked for", async () => {
  const a = await open({ listAlerts: async () => P("alerts_empty") });
  assert.match(textOf(a.el), /No open alerts/);
  fire(findByText(a.el, "See all alerts", "button"), "click");
  await tick(5);
  assert.deepEqual(a.ctx.navigations.at(-1).patch, { status: "all" });
  assert.match(textOf(a.el), /No alerts yet/);
  assert.equal(findByText(a.el, "Turn on a rule pack", "a").getAttribute("href"), "#/detections?tab=packs");
  assert.deepEqual(a11yProblems(document), []);

  const b = await open({ listAlerts: async () => P("alerts_none") }, { query: { severity: "low", assignee: "none" } });
  assert.match(textOf(b.el), /No alerts match these filters/);
  fire(findByText(b.el, "Clear filters", "button"), "click");
  await tick(5);
  assert.deepEqual(b.calls("listAlerts").at(-1).args[0], { limit: 50, status: "open" });
});

test("a failed load says why and retries; a refused load names the permission", async () => {
  let fail = true;
  const a = await open({ listAlerts: async () => { if (fail) throw Object.assign(new Error("The index did not answer."), { status: 500, code: "engine_error" }); return P("alerts"); } });
  const panel = a.el.querySelector(".error-panel");
  assert.match(textOf(panel), /Could not load alerts/);
  assert.match(textOf(panel), /The index did not answer\./);
  fail = false;
  fire(findByText(panel, "Retry", "button"), "click");
  await tick(5);
  assert.equal(rowsOf(a.el).length, 6);
  assert.deepEqual(a11yProblems(document), []);

  const b = await open({ listAlerts: rejects("alerts", "alerts_forbidden") });
  assert.match(textOf(b.el), /Your role cannot see alerts/);
  assert.match(textOf(b.el), /alerts:read/);
  assert.equal(b.el.querySelector("table"), null);

  const c = await open({ listAlerts: rejects("alerts", "alerts_bad_time") }, { query: { start: "yesterday" } });
  assert.match(textOf(c.el), /`start` must be a time/);
});

test("a role without alerts:read sees why, and nothing is asked", async () => {
  const { el, names } = await open({ listAlerts: async () => P("alerts") }, { role: "ingest" });
  assert.deepEqual(names(), []);
  assert.match(textOf(el), /Your role cannot see alerts/);
  assert.match(textOf(el), /needs the permission alerts:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a reader can read the queue but has nothing to select or change", async () => {
  const { el } = await open({ listAlerts: async () => P("alerts") }, { role: "reader" });
  assert.equal(rowsOf(el).length, 6);
  assert.equal(el.querySelectorAll('input[type="checkbox"]').length, 0);
  assert.equal(findByText(el, "Acknowledge", "button"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("selecting rows shows the bulk bar; acknowledge sends one request for all", async () => {
  const sent = [];
  const { el, calls } = await open({ listAlerts: async () => P("alerts"), updateAlerts: async (body) => { sent.push(body); return P("alerts_bulk_assign"); } }, { role: "analyst" });
  const boxes = el.querySelectorAll("tbody input.alerts-check");
  assert.equal(boxes.length, 6);
  for (const box of [boxes[0], boxes[2]]) { box.checked = true; fire(box, "change"); }
  const bar = el.querySelector(".alerts-bulk");
  assert.equal(bar.hasAttribute("hidden"), false);
  assert.match(textOf(bar), /^2 selected/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(bar, "Acknowledge", "button"), "click");
  await tick(5);
  const ids = [P("alerts").items[0].id, P("alerts").items[2].id];
  assert.deepEqual(sent, [{ ids, status: "acknowledged" }]);
  assert.match(textOf(toasts(document)), /Acknowledged 1 alert\./, "the toast counts what the server changed");
  assert.equal(calls("listAlerts").length, 2, "the queue reloads");
  assert.equal(el.querySelector(".alerts-bulk").hasAttribute("hidden"), true, "the selection is cleared");

  // Select all, then assign to me.
  const all = el.querySelector('input[name="select_all"]');
  all.checked = true;
  fire(all, "change");
  assert.match(textOf(el.querySelector(".alerts-bulk")), /^6 selected/);
  fire(findByText(el, "Assign to me", "button"), "click");
  await tick(5);
  assert.equal(sent[1].ids.length, 6);
  assert.equal(typeof sent[1].assignee, "string");
});

test("a bulk change that partly fails says which alerts were refused and why", async () => {
  const { el } = await open({ listAlerts: async () => P("alerts"), updateAlerts: async () => P("alerts_bulk") }, { role: "analyst" });
  const box = el.querySelector("tbody input.alerts-check");
  box.checked = true;
  fire(box, "change");
  fire(findByText(el, "Acknowledge", "button"), "click");
  await tick(5);
  const toast = toasts(document).querySelector('[role="alert"]');
  assert.match(textOf(toast), /could not be changed: No such alert\./);
});

test("closing asks for a resolution and puts a refusal beside the field", async () => {
  const sent = [];
  let refuse = true;
  const api = {
    listAlerts: async () => P("alerts"),
    updateAlerts: async (body) => { sent.push(body); if (refuse) throw (await rejects("alerts", "alerts_bulk_invalid")().catch((e) => e)); return P("alerts_bulk_assign"); },
  };
  const { el, calls } = await open(api, { role: "analyst" });
  const box = el.querySelector("tbody input.alerts-check");
  box.checked = true;
  fire(box, "change");
  fire(findByText(el.querySelector(".alerts-bulk"), "Close", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.match(textOf(dialog), /^Close alert/);
  assert.deepEqual(dialog.querySelectorAll('select[name="verdict"] option').map((o) => o.value), ["true_positive", "false_positive", "benign", "duplicate"]);
  assert.deepEqual(a11yProblems(document), []);
  const verdict = dialog.querySelector('select[name="verdict"]');
  verdict.value = "false_positive";
  fire(verdict, "change");
  assert.match(textOf(dialog), /matched activity that is not a threat/);
  dialog.querySelector('textarea[name="note"]').value = "Expected rotation.";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], { ids: [P("alerts").items[0].id], status: "closed", verdict: "false_positive", note: "Expected rotation." });
  assert.match(textOf(dialog.querySelector(".field-error:not([hidden])")), /`status` must be one of/);
  refuse = false;
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(overlays(document).querySelector('[role="dialog"]'), null, "the dialog closes when the server accepts");
  assert.match(textOf(toasts(document)), /Closed 1 alert\./);
  assert.equal(calls("listAlerts").length, 2);
});

test("add to case: an open case or a new one around the selection", async () => {
  const made = [];
  const api = {
    listAlerts: async () => P("alerts"),
    listCases: async () => payload("cases", "cases"),
    createCase: async (body) => { made.push(["create", body]); return payload("cases", "case_created"); },
    addCaseAlerts: async (id, body) => { made.push(["add", id, body]); return payload("cases", "case_alerts_linked"); },
  };
  const { el, ctx } = await open(api, { role: "analyst" });
  const boxes = el.querySelectorAll("tbody input.alerts-check");
  boxes[1].checked = true;
  fire(boxes[1], "change");
  fire(findByText(el, "Add to case", "button"), "click");
  await tick(5);
  let dialog = overlays(document).querySelector('[role="dialog"]');
  const options = dialog.querySelectorAll('select[name="case"] option').map(textOf);
  assert.equal(options[0], "A new case");
  assert.equal(options.length, 1 + payload("cases", "cases").items.filter((c) => c.status !== "resolved").length);
  assert.deepEqual(a11yProblems(document), []);
  const title = dialog.querySelector('input[name="title"]');
  assert.equal(title.value, P("alerts").items[1].title, "the new case is named after the alert");
  title.value = "";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialog), /Give the new case a title\./);
  title.value = "Keys for deploy-bot";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(made[0], ["create", { title: "Keys for deploy-bot", severity: "high", alerts: [P("alerts").items[1].id] }]);
  const toast = toasts(document);
  assert.match(textOf(toast), /Opened "/);
  fire(findByText(toast, "Open case", "button"), "click");
  assert.equal(ctx.navigations.at(-1).path, "/alerts/cases/" + payload("cases", "case_created").id);

  // An existing case.
  const again = el.querySelectorAll("tbody input.alerts-check")[0];
  again.checked = true;
  fire(again, "change");
  fire(findByText(el, "Add to case", "button"), "click");
  await tick(5);
  dialog = overlays(document).querySelector('[role="dialog"]');
  const pick = dialog.querySelector('select[name="case"]');
  pick.value = payload("cases", "cases").items[0].id;
  fire(pick, "change");
  assert.equal(dialog.querySelector('input[name="title"]').closest(".field").hasAttribute("hidden"), true);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(made[1], ["add", payload("cases", "cases").items[0].id, { alerts: [P("alerts").items[0].id] }]);
});

test("the keyboard works the queue: j and k move, x selects, Enter opens", async () => {
  const { el, ctx } = await open({ listAlerts: async () => P("alerts") }, { role: "analyst" });
  let rows = rowsOf(el);
  assert.equal(rows[0].getAttribute("tabindex"), "0", "the first row is the tab stop");
  rows[0].focus();
  key(rows[0], "j");
  rows = rowsOf(el);
  assert.equal(rows[1].getAttribute("tabindex"), "0");
  assert.equal(document.activeElement, rows[1], "focus follows");
  key(rows[1], "x");
  rows = rowsOf(el);
  assert.equal(rows[1].querySelector("input.alerts-check").checked, true);
  assert.match(textOf(el.querySelector(".alerts-bulk")), /^1 selected/);
  assert.equal(document.activeElement, rows[1], "selecting keeps the place");
  key(rows[1], "k");
  rows = rowsOf(el);
  assert.equal(document.activeElement, rows[0]);
  key(rows[0], "ArrowDown");
  key(rowsOf(el)[1], "Enter");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/" + P("alerts").items[1].id, query: {} });
  assert.match(textOf(el.querySelector(".alerts-keys")), /k and j move, Enter opens, x selects/);
});

test("more alerts are loaded with the cursor the server gave", async () => {
  const { el, calls } = await open({ listAlerts: async (q) => (q.cursor ? P("alerts_page2") : P("alerts_page1")) });
  assert.equal(rowsOf(el).length, 4);
  assert.match(textOf(el.querySelector(".alerts-summary")), /4 alerts shown, more to load/);
  const more = findByText(el, "Load more", "button");
  assert.equal(more.hasAttribute("hidden"), false);
  fire(more, "click");
  await tick(5);
  assert.equal(calls("listAlerts")[1].args[0].cursor, P("alerts_page1").next);
  assert.equal(rowsOf(el).length, 6);
  assert.equal(findByText(el, "Load more", "button").hasAttribute("hidden"), true, "no cursor, no button");
  assert.deepEqual(a11yProblems(document), []);
});
