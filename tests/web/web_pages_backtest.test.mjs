// Detections, Check past data (many rules over stored events), and what leads to it: the
// rules a connection's source ships with ("Turn on") and the notice on a finished
// backfill. Over fixtures captured from the server, then against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture, makeCtx } from "./helpers.mjs";
import { me, overlays, reset, toasts } from "./payloads/alerts/pagekit.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const { document } = installDom();
const view = await import(join(WEB, "pages", "detections", "backtest.js"));
const offer = await import(join(WEB, "pages", "connections", "rules_offer.js"));
const parts = await import(join(WEB, "pages", "connections", "detail_parts.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const DONE = fixture("POST_v1_rules_backtest.json");
const JOB = fixture("GET_v1_rules_backtest_ID.json");
const PACKS = fixture("GET_v1_rule-packs.json");
const copy = (value) => JSON.parse(JSON.stringify(value));

async function open(api, options) {
  reset(document);
  const o = options || {};
  const ctx = await makeCtx({ path: "/detections", query: Object.assign({ tab: "backtest" }, o.query || {}), me: me(o.role || "admin"), api });
  const out = view.backtestView(ctx, { pollMs: 5 });
  document.getElementById("app").appendChild(out.el);
  return { ctx, out, el: out.el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

// How long a page may take to get somewhere, and how often the test looks, in milliseconds.
const REACH_MS = 10000;
const LOOK_MS = 5;

// Wait for what the page shows and not for the clock. The page gets there in steps that
// each run on a timer, and on a busy machine one late timer is longer than a short sleep:
// the sleep is over, and the page is a step behind.
async function reached(check, label) {
  const deadline = Date.now() + REACH_MS;
  while (!check()) {
    assert.ok(Date.now() < deadline, "Timed out waiting for " + label + "; the page shows: " + textOf(document.body).slice(0, 300));
    await tick(LOOK_MS);
  }
}

async function place(node) {
  reset(document);
  document.getElementById("app").appendChild(node);
  return node;
}

test("the request holds only what was filled in", () => {
  assert.deepEqual(view.backtestBody({ start: " -30d ", end: "now" }), { start: "-30d", end: "now", wait_seconds: 5 });
  assert.deepEqual(view.backtestBody({ start: "-7d", end: "now", source_types: "aws:cloudtrail, okta:system", severity: "high", open_alerts: true, notify: true }), { start: "-7d", end: "now", wait_seconds: 5, source_types: ["aws:cloudtrail", "okta:system"], severity: ["high"], open_alerts: true, notify: true });
  assert.equal(view.backtestBody({ start: "-7d", end: "now", notify: true }).notify, undefined, "nothing is sent without opening alerts");
  assert.deepEqual(view.rowCaveats({ partial: true, lower_bound: true }).map((m) => m.label), ["Partial", "At least"]);
});

test("a quick check answers at once: what each rule would have raised", async () => {
  const t = await open({ startRulesBacktest: async () => DONE }, { query: { start: "2026-12-01T00:00:00Z", end: "2026-12-20T00:00:00Z", source_type: "aws:cloudtrail" } });
  const form = t.el.querySelector("form");
  assert.equal(form.querySelector('input[name="start"]').value, "2026-12-01T00:00:00Z", "the period of the link is filled in");
  assert.equal(form.querySelector('input[name="source_types"]').value, "aws:cloudtrail");
  fire(form, "submit");
  await tick(8);
  assert.deepEqual(t.calls("startRulesBacktest")[0].args[0], { start: "2026-12-01T00:00:00Z", end: "2026-12-20T00:00:00Z", wait_seconds: 5, source_types: ["aws:cloudtrail"] });
  const tiles = textOf(t.el.querySelector(".detections-backtest-tiles"));
  assert.match(tiles, /Rules checked\s*4\s*of 4 selected/);
  assert.match(tiles, new RegExp("Alerts they would raise\\s*" + DONE.summary.would_raise + "(?!\\d)"));
  assert.ok(!tiles.includes("Alerts opened"), "nothing was opened, so nothing says it was");
  const rows = t.el.querySelectorAll("table tbody tr");
  assert.equal(rows.length, DONE.rules.length);
  assert.equal(rows[0].querySelector("a").getAttribute("href"), "#/detections/" + encodeURIComponent(DONE.rules[0].rule_id));
  assert.ok(textOf(rows[0]).includes(DONE.rules[0].name));
  assert.deepEqual(a11yProblems(document), []);
});

test("a long check is waited for, shows how far it is and can be stopped", async () => {
  const running = Object.assign(copy(JOB), { state: "running", rules_done: 1, rules_fired: 1, would_raise: 1, finished_at: null });
  delete running.summary;
  delete running.rules;
  let asked = 0;
  const stopped = [];
  const t = await open({
    startRulesBacktest: async () => running,
    getRulesBacktest: async () => (++asked < 3 ? running : JOB),
    cancelRulesBacktest: async (id) => (stopped.push(id), running),
  });
  fire(t.el.querySelector("form"), "submit");
  await tick(4);
  const progress = t.el.querySelector(".detections-backtest-progress");
  assert.match(textOf(progress), /1 of 4 rules checked\. 1 would raise 1 alert so far\./);
  fire(findByText(progress, "Stop", "button"), "click");
  await reached(() => t.el.querySelector(".detections-backtest-progress") === null && t.el.querySelectorAll("table tbody tr").length === JOB.rules.length, "the result of the check");
  assert.deepEqual(stopped, [JOB.id]);
  assert.ok(asked >= 3, "the job was asked for until it was over");
  assert.equal(t.el.querySelector(".detections-backtest-progress"), null);
  assert.equal(t.el.querySelectorAll("table tbody tr").length, JOB.rules.length);
  t.out.destroy();
  assert.deepEqual(a11yProblems(document), []);
});

test("numbers that are not the whole truth say so; a failed check and a refusal print the server's words", async () => {
  const partial = copy(DONE);
  partial.summary.partial = true;
  partial.summary.rules_failed = 1;
  partial.rules[0].partial = true;
  partial.rules[1].error = { code: "query_failed", message: "The index demo-cloud did not answer." };
  const t = await open({ startRulesBacktest: async () => partial });
  fire(t.el.querySelector("form"), "submit");
  await tick(8);
  assert.match(textOf(t.el), /Partial: at least one rule could not read all of its events/);
  assert.match(textOf(t.el.querySelector(".detections-backtest-tiles")), new RegExp("Alerts they would raise\\s*At least " + DONE.summary.would_raise + "(?!\\d)"));
  const rows = t.el.querySelectorAll("table tbody tr");
  assert.match(textOf(rows[0]), /At least 1.*Partial/);
  assert.match(textOf(rows[1]), /Failed.*The index demo-cloud did not answer\./);

  const failed = await open({ startRulesBacktest: async () => Object.assign(copy(JOB), { state: "failed", error: { status: 500, code: "backtest_failed", message: "The engine stopped answering." } }) });
  fire(failed.el.querySelector("form"), "submit");
  await tick(8);
  assert.match(textOf(failed.el.querySelector(".error-panel")), /The check of past data failed.*The engine stopped answering\./);

  const refuse = () => Promise.reject(errorFromResponse(400, { error: { code: "invalid_backtest", message: "A backtest covers at most 366 days.", details: { field: "start" } } }, "POST", "/v1/rules/backtest"));
  const refused = await open({ startRulesBacktest: refuse });
  fire(refused.el.querySelector("form"), "submit");
  await tick(8);
  assert.equal(refused.el.querySelector('input[name="start"]').getAttribute("aria-invalid"), "true");
  assert.ok(textOf(refused.el).includes("A backtest covers at most 366 days."));

  const reader = await open({}, { role: "analyst" });
  assert.equal(reader.el.querySelector("form"), null);
  assert.match(textOf(reader.el), /needs the permission rules:write/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a connection says how many rules ship for its source and turns them on", async () => {
  const installs = [];
  let done = 0;
  const ctx = await makeCtx({ path: "/connections/con_1", me: me("admin"), api: { listRulePacks: async () => PACKS, installRulePack: async (id, body) => (installs.push([id, body]), { pack_id: id }) } });
  const el = await place(offer.rulesOffer(ctx, { id: "con_1", source_type: "auth0:logs", rules: { available: 18, active: 0 } }, { onDone: () => done++ }));
  assert.ok(textOf(el).includes("18 detection rules are available for this source. None is on yet."));
  fire(findByText(el, "Turn on", "button"), "click");
  await tick(8);
  assert.match(textOf(overlays(document)), /Turn on the rules of Auth0/i);
  fire(findByText(overlays(document), "Turn on", "button"), "click");
  await tick(8);
  assert.deepEqual(installs, [["auth0", { status: "active" }]]);
  assert.equal(done, 1);
  assert.ok(textOf(toasts(document)).includes("are on"));
  assert.deepEqual(a11yProblems(document), []);

  // The server names the pack once it can: then no list is read.
  const named = await makeCtx({ path: "/connections/con_1", me: me("admin"), api: { installRulePack: async (id, body) => (installs.push([id, body]), {}) } });
  const direct = await place(offer.rulesOffer(named, { id: "con_1", source_type: "k8s:audit", rules: { available: 57, active: 3, pack_id: "kubernetes" } }));
  assert.ok(textOf(direct).includes("57 detection rules are available for this source. 3 are on."));
  fire(findByText(direct, "Turn on", "button"), "click");
  await tick(8);
  fire(findByText(overlays(document), "Turn on", "button"), "click");
  await tick(8);
  assert.deepEqual(installs.at(-1), ["kubernetes", { status: "active" }]);
  assert.equal(named.calls.filter((c) => c.name === "listRulePacks").length, 0);

  assert.equal(offer.rulesOffer(ctx, { source_type: "x", rules: { available: 0, active: 0 } }), null, "no rules, no line");
  const on = await place(offer.rulesOffer(ctx, { source_type: "aws:cloudtrail", rules: { available: 194, active: 194 } }));
  assert.ok(textOf(on).includes("194 detection rules are on for this source."));
  assert.equal(findByText(on, "Turn on", "button"), null);
  const unknown = await place(offer.rulesOffer(ctx, { source_type: "aws:cloudtrail", rules: { available: 194, active: null } }));
  assert.equal(textOf(unknown.querySelector(".grow")), "194 detection rules are available for this source.");
  const analyst = await makeCtx({ path: "/connections/con_1", me: me("analyst"), api: {} });
  const read = await place(offer.rulesOffer(analyst, { source_type: "auth0:logs", rules: { available: 18, active: 0 } }));
  assert.equal(read.querySelector("button"), null, "no action for a role that cannot install");
  assert.equal(offer.packFor(PACKS.items, "aws:cloudtrail").id, "aws");
  assert.equal(offer.packFor(PACKS.items, "nothing:here"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("a finished backfill says rules were not run on it and leads to the check", async () => {
  const ctx = await makeCtx({ path: "/connections/con_1", me: me("admin"), api: {} });
  const el = await place(parts.notRunNotice(ctx, { id: "bf_1", status: "done", start: "2026-09-25T12:00:00Z", end: "2026-11-18T12:00:00Z" }, { source_type: "aws:cloudtrail" }));
  assert.ok(textOf(el).includes("Rules were not run on the loaded events."));
  const link = findByText(el, "Check past data", "a") || el.querySelector("a");
  assert.equal(link.getAttribute("href"), "#/detections?tab=backtest&start=2026-09-25T12%3A00%3A00Z&end=2026-11-18T12%3A00%3A00Z&source_type=aws%3Acloudtrail");
  const reader = await makeCtx({ path: "/connections/con_1", me: me("analyst"), api: {} });
  const plain = await place(parts.notRunNotice(reader, { id: "bf_1", status: "done" }, {}));
  assert.equal(plain.querySelector("a"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("against the real server: check the last week of the demo data", async (t) => {
  const app = await boot(t, { hash: "#/detections?tab=backtest&source_type=aws:cloudtrail" });
  const form = await app.until(() => app.main().querySelector("form.detections-backtest-form"), "the form");
  assert.deepEqual(app.currentNav(), ["Detections"]);
  type(form.querySelector('input[name="start"]'), "-3d");
  fire(form, "submit");
  await app.until(() => app.main().querySelector(".detections-backtest-result"), "the result", SERVER_WORK_WAIT_MS);
  const sent = app.sent("POST", "/v1/rules/backtest").at(-1);
  assert.ok([200, 202].includes(sent.status), "the server took the request: " + sent.status);
  assert.deepEqual(JSON.parse(sent.body).source_types, ["aws:cloudtrail"]);
  assert.match(textOf(app.main().querySelector(".detections-backtest-tiles")), /Rules checked\s*[1-9]/);
  // What the server refuses is said under the field it names.
  type(form.querySelector('input[name="end"]'), "-9d");
  fire(form, "submit");
  await app.until(() => form.querySelector('[aria-invalid="true"]'), "the refusal");
  assert.equal(app.sent("POST", "/v1/rules/backtest").at(-1).status, 400);
  assert.deepEqual(app.errors, []);
  assert.deepEqual(a11yProblems(document), []);
});
