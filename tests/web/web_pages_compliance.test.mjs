// pages/compliance: the packs, one pack with evidence built for a period, the downloads
// and installing a pack as a scheduled report. Every state of both pages carries the
// statement that a pack is not an audit opinion. Over fixtures captured from the server,
// then against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { mount, overlays } from "./payloads/alerts/pagekit.mjs";
import { boot } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "compliance", "index.js"));
const packPage = await import(join(WEB, "pages", "compliance", "pack.js"));
const model = await import(join(WEB, "pages", "compliance", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const PACKS = fixture("GET_v1_compliance_packs.json");
const PACK = fixture("GET_v1_compliance_packs_ID.json");
const EVIDENCE = fixture("POST_v1_compliance_packs_ID_evidence.json");
const NOT_AN_OPINION = /not an audit opinion/;
const fail = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "GET", "/v1/compliance/packs"));
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

async function openPack(api, options) {
  const base = { getCompliancePack: async () => PACK };
  const out = await mount(document, packPage, Object.assign({ path: "/dashboards/compliance/" + PACK.id, params: { id: PACK.id } }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

test("the pack list says it is not an audit opinion while loading, loaded, empty and failed", async () => {
  let answer;
  const { el } = await mount(document, index, { path: "/dashboards/compliance", api: { listCompliancePacks: () => new Promise((resolve) => { answer = resolve; }) } });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.match(textOf(el.querySelector(".compliance-statement")), NOT_AN_OPINION, "before anything has loaded");
  answer(PACKS);
  await tick(5);
  const cards = el.querySelectorAll(".compliance-pack");
  assert.equal(cards.length, PACKS.items.length);
  const soc2 = cards.find((card) => /SOC 2/.test(textOf(card)));
  const item = PACKS.items.find((p) => p.id === "soc2");
  assert.match(textOf(soc2), new RegExp(item.controls + " controls.*" + item.evidence_items + " evidence items.*" + item.query_items + " from your logs, " + item.platform_items + " from Trailgrep"));
  assert.equal(soc2.querySelector("h2 a").getAttribute("href"), "#/dashboards/compliance/soc2");
  assert.equal(el.querySelector('nav[aria-label="Dashboards, reports and compliance"] a[aria-current="page"]').textContent, "Compliance");
  assert.match(textOf(el.querySelector(".compliance-statement")), NOT_AN_OPINION);
  assert.deepEqual(a11yProblems(document), []);

  const empty = await mount(document, index, { path: "/dashboards/compliance", api: { listCompliancePacks: async () => ({ items: [], total: 0, next: null }) } });
  await tick(5);
  assert.match(textOf(empty.el), /This server ships no compliance packs/);
  assert.match(textOf(empty.el.querySelector(".compliance-statement")), NOT_AN_OPINION);

  const broken = await mount(document, index, { path: "/dashboards/compliance", api: { listCompliancePacks: fail(500, "internal_error", "The pack folder could not be read.") } });
  await tick(5);
  assert.match(textOf(broken.el.querySelector(".error-panel")), /Could not load the compliance packs.*The pack folder could not be read\./);
  assert.match(textOf(broken.el.querySelector(".compliance-statement")), NOT_AN_OPINION);

  const denied = await mount(document, index, { path: "/dashboards/compliance", role: "ingest", api: {} });
  assert.match(textOf(denied.el), /needs the permission dashboards:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a pack lists its controls and names its framework in the statement", async () => {
  const { el } = await openPack({});
  assert.equal(textOf(el.querySelector("h1")), PACK.title);
  const statement = textOf(el.querySelector(".compliance-statement"));
  assert.match(statement, NOT_AN_OPINION);
  assert.ok(statement.includes(PACK.framework), "the statement names the framework");
  const controls = sectionOf(el, "Controls in this pack");
  assert.equal(controls.querySelectorAll(".compliance-control").length, PACK.controls.length);
  const first = controls.querySelector(".compliance-control");
  assert.match(textOf(first), new RegExp("^" + PACK.controls[0].id.replace(".", "\\.") + " " + PACK.controls[0].title));
  assert.equal(first.querySelectorAll(".compliance-item").length, PACK.controls[0].evidence.length);
  assert.equal(el.querySelectorAll(".btn-primary").length, 1, "one primary action: build evidence");
  assert.equal(textOf(el.querySelector(".btn-primary")), "Build evidence");
  assert.equal(el.querySelector(".compliance-evidence").hidden, true, "no evidence until it is asked for");
  assert.deepEqual(a11yProblems(document), []);

  const missing = await openPack({ getCompliancePack: fail(404, "not_found", "There is no compliance pack 'nist'.") });
  assert.match(textOf(missing.el.querySelector(".error-panel")), /There is no compliance pack with this id.*There is no compliance pack 'nist'\./);
  assert.match(textOf(missing.el.querySelector(".compliance-statement")), NOT_AN_OPINION, "also when the pack did not load");
  assert.equal(findByText(missing.el, "All packs", "a").getAttribute("href"), "#/dashboards/compliance");
});

test("evidence is built for a period and one control, shown with the server's statement, and downloaded", async () => {
  const sent = [];
  const { el } = await openPack({
    buildComplianceEvidence: async (...args) => { sent.push(["build"].concat(args)); return EVIDENCE; },
    getComplianceEvidence: async (...args) => { sent.push(["html"].concat(args)); return "<!DOCTYPE html><title>evidence</title>"; },
  });
  const period = el.querySelector('select[name="period"]');
  period.value = "-90d";
  fire(period, "change");
  const control = el.querySelector('select[name="control"]');
  assert.equal(control.querySelectorAll("option").length, PACK.controls.length + 1);
  control.value = "CC6.1";
  fire(control, "change");
  fire(findByText(el, "Build evidence", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0].slice(0, 3), ["build", PACK.id, { start: "-90d", end: "now", controls: ["CC6.1"] }]);

  const shown = el.querySelector(".compliance-evidence");
  assert.equal(shown.hidden, false);
  assert.equal(textOf(shown.querySelector(".notice")), EVIDENCE.statement, "the server's statement, as it came");
  assert.match(textOf(shown), /With the access of\s*admin@example\.com/);
  assert.ok(EVIDENCE.summary.collected > 0 && EVIDENCE.summary.empty > 0, "the demo data has items of both kinds");
  assert.match(textOf(shown), new RegExp("Items\\s*" + EVIDENCE.summary.collected + " collected, " + EVIDENCE.summary.empty + " with nothing found"));
  const items = shown.querySelectorAll(".compliance-item");
  assert.equal(items.length, EVIDENCE.controls[0].items.length);
  const collected = EVIDENCE.controls[0].items[0];
  assert.match(textOf(items[0]), new RegExp(collected.title + "\\s*Collected\\s*" + collected.rows.length + " rows"));
  assert.equal(items[0].querySelectorAll("tbody tr").length, collected.rows.length);
  assert.deepEqual(items[0].querySelectorAll("thead th").map((th) => textOf(th)), collected.columns);
  assert.equal(items[0].querySelector("details pre").textContent, collected.query);
  const none = items[1];
  assert.match(textOf(none), /Nothing found/);
  // The server's own note says why there is nothing; it is printed as it came.
  assert.equal(EVIDENCE.controls[0].items[1].status, "empty");
  assert.ok(EVIDENCE.controls[0].items[1].note.length > 20 && textOf(none).includes(EVIDENCE.controls[0].items[1].note), "empty is explained, not left blank");
  assert.equal(none.querySelector("table"), null);
  assert.deepEqual(a11yProblems(document), []);

  fire(findByText(shown, "Download as HTML", "button"), "click");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["html", PACK.id, { start: EVIDENCE.period.start, end: EVIDENCE.period.end, format: "html", controls: "CC6.1" }, { raw: true }]);
  assert.equal(model.fileName(EVIDENCE, "html"), "soc2-evidence-" + EVIDENCE.period.end.slice(0, 10) + ".html");
  assert.ok(findByText(shown, "Download as JSON", "button"));
  assert.equal(findByText(shown, "Download as PDF", "button"), null);
});

test("items the caller may not read say what they need; a failed build prints the server's words", async () => {
  const partial = JSON.parse(JSON.stringify(EVIDENCE));
  Object.assign(partial.controls[0].items[2], { status: "not_collected", note: "Not collected: the account that built this report does not hold the permission users:read.", rows: [] });
  Object.assign(partial.controls[0].items[3], { status: "error", note: "Could not be run: the field ecs.user.nam is not known.", rows: [] });
  partial.summary = Object.assign({}, partial.summary, { collected: 2, not_collected: 1, error: 1 });
  partial.controls[0].summary = { collected: 2, empty: 2, not_collected: 1, error: 1 };
  const { el } = await openPack({ buildComplianceEvidence: async () => partial });
  fire(findByText(el, "Build evidence", "button"), "click");
  await tick(5);
  const shown = el.querySelector(".compliance-evidence");
  assert.match(textOf(shown), /1 item was not collected because your role may not read what it needs/);
  assert.match(textOf(shown.querySelectorAll(".compliance-item")[2]), /Not collected.*does not hold the permission users:read/);
  assert.match(textOf(shown.querySelectorAll(".compliance-item")[3]), /Could not be run.*ecs\.user\.nam is not known/);
  assert.match(textOf(shown.querySelector(".compliance-control-summary")), /2 collected, 2 with nothing found, 1 not collected, 1 could not be run/);
  assert.deepEqual(a11yProblems(document), []);

  const broken = await openPack({ buildComplianceEvidence: fail(400, "invalid_request", "start must be before end.", { field: "start" }) });
  fire(findByText(broken.el, "Build evidence", "button"), "click");
  await tick(5);
  assert.match(textOf(broken.el.querySelector(".compliance-evidence .error-panel")), /Could not build the evidence.*start must be before end\./);
  assert.match(textOf(broken.el.querySelector(".compliance-statement")), NOT_AN_OPINION);
});

test("a pack is installed as a scheduled report by those who may write reports", async () => {
  const installed = fixture("POST_v1_compliance_packs_ID_install.json");
  const sent = [];
  const { el, ctx } = await openPack({ installCompliancePack: async (...args) => { sent.push(args); return installed; } });
  fire(findByText(el, "Schedule as a report", "button"), "click");
  await tick(5);
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.match(textOf(dialog), /on day 1 of every month for the 30 days before.*your access to data/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(dialog, "Create the report", "button"), "click");
  await tick(10);
  assert.deepEqual(sent, [[PACK.id, {}]]);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards/reports/" + installed.id, query: {} });

  const reader = await openPack({}, { role: "reader" });
  assert.equal(findByText(reader.el, "Schedule as a report", "button"), null, "installing needs dashboards:write");
  assert.ok(findByText(reader.el, "Build evidence", "button"), "building evidence is a read");
});

test("inside the app, against the real server: open a pack, build evidence for one control, install it", async (t) => {
  const app = await boot(t, { role: "analyst", hash: "#/dashboards/compliance" });
  await app.until(() => app.main().querySelectorAll(".compliance-pack").length >= 3, "the packs");
  assert.match(textOf(app.main().querySelector(".compliance-statement")), NOT_AN_OPINION);
  app.go("#/dashboards/compliance/soc2");
  await app.until(() => app.main().querySelector('select[name="control"]'), "the pack");
  assert.match(textOf(app.main().querySelector(".compliance-statement")), /SOC 2/);
  const control = app.main().querySelector('select[name="control"]');
  control.value = "CC6.1";
  fire(control, "change");
  findByText(app.main(), "Build evidence", "button").click();
  await app.until(() => app.main().querySelectorAll(".compliance-evidence .compliance-item").length > 0, "the evidence", 20000);
  const evidence = JSON.parse(app.sent("POST", "/v1/compliance/packs/soc2/evidence").at(-1).reply);
  assert.equal(textOf(app.main().querySelector(".compliance-evidence .notice")), evidence.statement);
  assert.equal(evidence.collected_by, "demo-analyst");
  // The analyst may not read users or the audit log: those items say what they need.
  assert.ok(evidence.summary.not_collected > 0);
  assert.match(textOf(app.main().querySelector(".compliance-evidence")), /not collected because your role may not read what it needs/);
  assert.deepEqual(a11yProblems(app.document), []);

  findByText(app.main(), "Schedule as a report", "button").click();
  const dialog = await app.until(() => app.document.getElementById("overlays").querySelector('[role="dialog"]'), "the confirmation");
  findByText(dialog, "Create the report", "button").click();
  await app.until(() => /^#\/dashboards\/reports\/rep_/.test(app.hash()) && /What it holds/.test(app.text()), "the report made from the pack");
  assert.match(app.text(), /The evidence of the compliance pack soc2/);
  assert.match(app.text(), /Runs as\s*demo-analyst/);
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});
