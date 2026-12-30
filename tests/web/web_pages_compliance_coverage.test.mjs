// pages/compliance: the server's own statements, packs whose file is wrong, and what
// built evidence covers (controls with something collected, sources that are connected).
// The payloads are written here in the shapes the server answers
// (src/trailgrep/compliance/packs.py `brief`, `invalid_brief`, `view`; evidence.py `build`),
// then the list runs against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount, toasts } from "./payloads/alerts/pagekit.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "compliance", "index.js"));
const packPage = await import(join(WEB, "pages", "compliance", "pack.js"));
const model = await import(join(WEB, "pages", "compliance", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

function person(permissions) {
  return { user: { id: "usr_0001", username: "ana@example.com", name: "Ana" }, roles: [{ id: "analyst", name: "analyst" }], permissions, csrf_token: "token" };
}
const refuse = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "POST", "/v1/compliance/packs/soc2/evidence"));

const LIST_STATEMENT = "These packs collect evidence that can support an audit. They are not an audit opinion, not a certification, and not a statement that your organization meets any control. Whether a control is met is for your auditor to decide. The evidence comes only from the logs and settings Trailgrep holds and that the account building it may read.";
const PACK_STATEMENT = "This pack collects evidence that can support an audit against SOC 2 (Trust Services Criteria). It is not an audit opinion, not a certification, and not a statement that your organization meets any control. Whether a control is met is for your auditor to decide. The evidence comes only from the logs and settings Trailgrep holds and that the account building it may read.";
const REASON = "iso27001.yaml: controls[2].evidence[0].query: the query does not parse: unknown command `stat` at 1:42.";

// Rows of GET /v1/compliance/packs.
const SOC2 = { id: "soc2", status: "ok", reason: null, file: "soc2.yaml", title: "SOC 2 evidence", framework: "SOC 2 (Trust Services Criteria)", version: "2017", summary: "Access, change and monitoring evidence.", controls: 2, evidence_items: 3, query_items: 2, platform_items: 1 };
const BROKEN = { id: "iso27001", status: "invalid", reason: REASON, file: "iso27001.yaml", title: "iso27001", framework: null, version: null, summary: null, controls: 0, evidence_items: 0, query_items: 0, platform_items: 0 };
const PACKS = { items: [BROKEN, SOC2], total: 2, next: null, invalid: 1, statement: LIST_STATEMENT };

// GET /v1/compliance/packs/{id}
const PACK = {
  id: "soc2", status: "ok", reason: null, file: "soc2.yaml", title: "SOC 2 evidence", framework: "SOC 2 (Trust Services Criteria)", version: "2017", summary: "Access, change and monitoring evidence.",
  evidence_items: 3, query_items: 2, platform_items: 1, control_count: 2, statement: PACK_STATEMENT,
  controls: [
    { id: "CC6.1", title: "Logical access", description: "Who can get in.", rule_tags: [], rule_ids: [], evidence: [
      { id: "admin-signins", title: "Sign-ins to administrative consoles", type: "query", why: "Shows who entered.", query: "ecs.event.action=ConsoleLogin | stats count() by ecs.user.name", source: null, sources: ["aws_cloudtrail", "okta"], needs: null },
      { id: "users", title: "People with access to Trailgrep", type: "platform", why: "Shows who can read the logs.", query: null, source: "users", sources: [], needs: "users:read" },
    ] },
    { id: "CC7.2", title: "Monitoring", description: "What is watched.", rule_tags: [], rule_ids: [], evidence: [
      { id: "vpn", title: "VPN sign-ins", type: "query", why: "Shows remote access.", query: "ecs.event.dataset=vpn | stats count()", source: null, sources: ["paloalto_vpn"], needs: null },
    ] },
  ],
};
const INVALID_PACK = Object.assign({}, BROKEN, { control_count: 0, controls: [], statement: PACK_STATEMENT.replace(" against SOC 2 (Trust Services Criteria)", "") });

// POST /v1/compliance/packs/{id}/evidence
function evidence() {
  const item = (more) => Object.assign({ why: "", query: null, source: null, note: "", columns: [], rows: [], truncated: false, meta: {}, coverage: null, sources: null }, more);
  return {
    pack: { id: "soc2", title: PACK.title, framework: PACK.framework, version: "2017", summary: PACK.summary },
    period: { start: "2026-11-24T00:00:00Z", end: "2026-12-24T00:00:00Z" }, generated_at: "2026-12-24T00:00:00Z", collected_by: "ana@example.com",
    statement: "This report collects evidence that can support an audit against SOC 2 (Trust Services Criteria). It is not an audit opinion.",
    controls: [
      { id: "CC6.1", title: "Logical access", description: "Who can get in.", rule_tags: [], rule_ids: [], summary: { collected: 1, empty: 0, not_collected: 1, error: 0 }, items: [
        item({ id: "admin-signins", title: "Sign-ins to administrative consoles", type: "query", query: "ecs.event.action=ConsoleLogin | stats count() by ecs.user.name", status: "collected", note: "Not connected: Okta System Log; activity there would not appear here.", columns: ["ecs.user.name", "count"], rows: [["ana@example.com", 4]], coverage: "partly_connected",
          sources: [{ type: "aws_cloudtrail", title: "AWS CloudTrail", connected: true, connections: 2, active: 1, since: "2026-10-01T00:00:00Z" }, { type: "okta", title: "Okta System Log", connected: false, connections: 0, active: 0, since: null }] }),
        item({ id: "users", title: "People with access to Trailgrep", type: "platform", source: "users", status: "not_collected", note: "Not collected: the account that built this report does not hold the permission users:read." }),
      ] },
      { id: "CC7.2", title: "Monitoring", description: "What is watched.", rule_tags: [], rule_ids: [], summary: { collected: 0, empty: 1, not_collected: 0, error: 0 }, items: [
        item({ id: "vpn", title: "VPN sign-ins", type: "query", query: "ecs.event.dataset=vpn | stats count()", status: "empty", note: "No Palo Alto VPN source is connected, so there are no logs it could have found events in. This says nothing about whether the activity happened.", coverage: "not_connected",
          sources: [{ type: "paloalto_vpn", title: "Palo Alto VPN", connected: false, connections: 0, active: 0, since: null }] }),
      ] },
    ],
    summary: { controls: 2, items: 3, collected: 1, empty: 1, not_collected: 1, error: 0, no_source: 1 },
  };
}

async function openPack(pack, api, permissions) {
  const out = await mount(document, packPage, { path: "/dashboards/compliance/" + pack.id, params: { id: pack.id }, me: permissions ? person(permissions) : undefined, api: Object.assign({ getCompliancePack: async () => pack }, api || {}) });
  await tick(5);
  return out;
}

test("the model counts the controls that have evidence and says what a source is", () => {
  const built = evidence();
  assert.deepEqual(model.controlCoverage(built), { covered: 1, total: 2 });
  assert.equal(model.coverageText(built), "Evidence collected for 1 of 2 controls");
  delete built.controls[0].summary;
  assert.deepEqual(model.controlCoverage(built), { covered: 1, total: 2 }, "counted from the items when a control has no summary");
  assert.equal(model.coverageText({ controls: [built.controls[0]] }), "Evidence collected for 1 of 1 control");
  assert.equal(model.sourceText(built.controls[0].items[0].sources[0]), "AWS CloudTrail: 2 connections, 1 active");
  assert.equal(model.sourceText(built.controls[0].items[0].sources[1]), "Okta System Log: not connected");
  assert.equal(model.sourceText({ type: "okta", title: "Okta System Log", connected: null }), "Okta System Log", "not checked: only the name");
  assert.equal(model.sourceCoverage("unspecified"), null);
  assert.equal(model.sourceCoverage(null), null);
  assert.equal(model.isInvalid(BROKEN), true);
  assert.equal(model.isInvalid(SOC2), false);
});

test("the list prints the server's statement and shows a pack whose file is wrong with the reason", async () => {
  const { el } = await mount(document, index, { path: "/dashboards/compliance", api: { listCompliancePacks: async () => PACKS } });
  await tick(5);
  assert.equal(textOf(el.querySelector(".compliance-statement .notice")), LIST_STATEMENT, "as it came");
  assert.match(textOf(el.querySelector(".compliance-invalid")), /1 pack file is wrong and cannot be used\. It is listed below with the reason the server gave\./);
  const cards = el.querySelectorAll(".compliance-pack");
  assert.equal(cards.length, 2);
  const broken = cards[0];
  assert.equal(textOf(broken.querySelector("h2")), "iso27001");
  assert.match(textOf(broken), /Cannot be used\s*File: iso27001\.yaml/);
  assert.ok(textOf(broken).includes(REASON), "the reason, as the server gave it");
  assert.equal(broken.querySelector("a"), null, "nothing to open");
  assert.equal(broken.querySelector("button"), null, "nothing to build");
  const good = cards[1];
  assert.equal(good.querySelector("h2 a").getAttribute("href"), "#/dashboards/compliance/soc2");
  assert.ok(findByText(good, "Check the last 30 days", "button"));
  assert.equal(good.querySelector(".compliance-pack-coverage").hidden, true, "no coverage until it is asked for");
  assert.deepEqual(a11yProblems(document), []);

  const two = await mount(document, index, { path: "/dashboards/compliance", api: { listCompliancePacks: async () => ({ items: [BROKEN, Object.assign({}, BROKEN, { id: "pci", title: "pci", file: "pci.yaml" })], total: 2, next: null, invalid: 2, statement: LIST_STATEMENT }) } });
  await tick(5);
  assert.match(textOf(two.el.querySelector(".compliance-invalid")), /2 pack files are wrong and cannot be used\. Each is listed below/);

  // An older server sends no statement with the list: the page keeps its own.
  const older = await mount(document, index, { path: "/dashboards/compliance", api: { listCompliancePacks: async () => ({ items: [SOC2], total: 1, next: null }) } });
  await tick(5);
  assert.match(textOf(older.el.querySelector(".compliance-statement")), /not an audit opinion/);
  assert.equal(older.el.querySelector(".compliance-invalid"), null);
});

test("a card says for how many controls evidence was collected in the last 30 days", async () => {
  const sent = [];
  let answer = async () => evidence();
  const { el } = await mount(document, index, { path: "/dashboards/compliance", api: { listCompliancePacks: async () => PACKS, buildComplianceEvidence: (...args) => { sent.push(args); return answer(); } } });
  await tick(5);
  const card = el.querySelectorAll(".compliance-pack")[1];
  fire(findByText(card, "Check the last 30 days", "button"), "click");
  await tick(5);
  assert.deepEqual(sent, [["soc2", { start: "-30d", end: "now" }]]);
  const line = card.querySelector(".compliance-pack-coverage");
  assert.equal(line.hidden, false);
  assert.equal(line.getAttribute("role"), "status");
  assert.match(textOf(line), /^Evidence collected for 1 of 2 controls in the last 30 days, with your access to data\. 1 item has no connected source: no logs, which is not the same as no events\. 1 item was not collected because your role may not read what it needs\.$/);
  assert.deepEqual(a11yProblems(document), []);

  answer = refuse(409, "invalid_pack", "The pack soc2 cannot be used until its file is fixed: soc2.yaml: title is missing. The other packs are not affected.");
  fire(findByText(card, "Check the last 30 days", "button"), "click");
  await tick(5);
  assert.match(textOf(toasts(document)), /Could not check SOC 2 evidence: The pack soc2 cannot be used until its file is fixed: soc2\.yaml: title is missing\./);
});

test("a pack prints the server's statement; one whose file is wrong shows the reason and nothing to run", async () => {
  const good = await openPack(PACK, {});
  assert.equal(textOf(good.el.querySelector(".compliance-statement .notice")), PACK_STATEMENT, "as it came");
  assert.ok(findByText(good.el, "Build evidence", "button"));
  assert.ok(findByText(good.el, "Schedule as a report", "button"));

  let loads = 0;
  const { el } = await openPack(INVALID_PACK, { getCompliancePack: async () => { loads += 1; return INVALID_PACK; } });
  assert.equal(textOf(el.querySelector("h1")), "iso27001");
  assert.match(textOf(el.querySelector(".alerts-kit-sub")), /This pack cannot be used/);
  assert.equal(textOf(el.querySelector(".compliance-invalid .notice")), REASON, "the reason, as the server gave it");
  assert.equal(el.querySelector(".compliance-invalid .notice").getAttribute("role"), "alert");
  assert.match(textOf(el), /File\s*iso27001\.yaml/);
  assert.equal(findByText(el, "Build evidence", "button"), null, "the server refuses to build it");
  assert.equal(findByText(el, "Schedule as a report", "button"), null, "the server refuses to install it");
  assert.equal(el.querySelector('select[name="period"]'), null);
  assert.match(textOf(el.querySelector(".compliance-statement")), /not an audit opinion/, "the statement stays");
  assert.equal(findByText(el, "All packs", "a").getAttribute("href"), "#/dashboards/compliance");
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(el, "Check again", "button"), "click");
  await tick(5);
  assert.equal(loads, 2, "the file may have been fixed since");
});

test("built evidence says what it covers: controls with evidence, and sources that are not connected", async () => {
  const { el } = await openPack(PACK, { buildComplianceEvidence: async () => evidence() }, ["dashboards:read", "connections:read"]);
  fire(findByText(el, "Build evidence", "button"), "click");
  await tick(5);
  const shown = el.querySelector(".compliance-evidence");
  assert.match(textOf(shown), /Controls\s*Evidence collected for 1 of 2 controls/);
  const gap = shown.querySelectorAll(".notice").find((n) => /no source/.test(textOf(n)));
  assert.match(textOf(gap), /1 item found nothing because no source it reads is connected\. That is no logs, which is not the same as no events\./);
  assert.equal(findByText(gap, "Connections", "a").getAttribute("href"), "#/connections");
  const items = shown.querySelectorAll(".compliance-item");
  assert.match(textOf(items[0].querySelector(".compliance-item-head")), /Collected\s*1 row\s*Some sources not connected/);
  assert.match(textOf(items[0].querySelector(".compliance-item-sources")), /^Reads: AWS CloudTrail: 2 connections, 1 active; Okta System Log: not connected\.$/);
  assert.ok(textOf(items[0]).includes("Not connected: Okta System Log; activity there would not appear here."), "the server's note, as it came");
  assert.equal(items[1].querySelector(".compliance-item-sources"), null, "a fact read from Trailgrep has no log source");
  assert.equal(items[1].querySelectorAll(".badge").length, 1);
  assert.match(textOf(items[2].querySelector(".compliance-item-head")), /Nothing found\s*No source connected/);
  assert.match(textOf(items[2]), /No Palo Alto VPN source is connected/);
  assert.match(textOf(shown.querySelector(".compliance-downloads")), /For a PDF, open the HTML file and use your browser's Print command/);
  assert.deepEqual(a11yProblems(document), []);

  // Without connections:read the page does not link to a page the role cannot open.
  const reader = await openPack(PACK, { buildComplianceEvidence: async () => evidence() }, ["dashboards:read"]);
  fire(findByText(reader.el, "Build evidence", "button"), "click");
  await tick(5);
  const plain = reader.el.querySelectorAll(".compliance-evidence .notice").find((n) => /no source/.test(textOf(n)));
  assert.ok(plain);
  assert.equal(findByText(plain, "Connections", "a"), null);
  assert.equal(findByText(reader.el, "Schedule as a report", "button"), null, "installing needs dashboards:write");
});

test("inside the app, against the real server: the list carries the server's statement and a card checks its coverage", async (t) => {
  const app = await boot(t, { hash: "#/dashboards/compliance" });
  const card = await app.until(() => app.main().querySelector(".compliance-pack"), "the packs");
  const listed = JSON.parse(app.sent("GET", "/v1/compliance/packs")[0].reply);
  assert.equal(typeof listed.statement, "string");
  assert.equal(textOf(app.main().querySelector(".compliance-statement .notice")), listed.statement);
  assert.equal(app.main().querySelectorAll(".compliance-pack").length, listed.items.length);
  assert.equal(app.main().querySelector(".compliance-invalid") !== null, listed.invalid > 0);
  findByText(card, "Check the last 30 days", "button").click();
  const line = await app.until(() => { const p = card.querySelector(".compliance-pack-coverage"); return p && !p.hidden ? p : null; }, "the coverage", SERVER_WORK_WAIT_MS);
  const first = listed.items.find((p) => p.status === "ok");
  const built = JSON.parse(app.sent("POST", "/v1/compliance/packs/" + first.id + "/evidence").at(-1).reply);
  assert.equal(built.summary.controls, first.controls);
  assert.ok(textOf(line).startsWith(model.coverageText(built) + " in the last 30 days"), textOf(line));
  assert.deepEqual(a11yProblems(app.document), []);

  app.go("#/dashboards/compliance/" + first.id);
  await app.until(() => /Controls in this pack/.test(app.text()), "the pack");
  const pack = JSON.parse(app.sent("GET", "/v1/compliance/packs/" + first.id).at(-1).reply);
  assert.equal(textOf(app.main().querySelector(".compliance-statement .notice")), pack.statement);
});
