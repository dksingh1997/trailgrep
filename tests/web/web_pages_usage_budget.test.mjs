// Settings, Usage: the ingest budget. What the server says about the month, and setting,
// changing and removing the budget. The answers are the real server's (web/mock).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "settings", "usage.js"));
const budget = await import(join(WEB, "pages", "settings", "budget.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const { formatVolume } = await import(join(WEB, "lib", "format.js"));

const NONE = fixture("GET_v1_usage_budget.json");
const SET = fixture("PUT_v1_usage_budget.json");
// A save carries the version the budget was read at, when the answer it was read from
// has one: these expectations hold for answers captured before and after the server
// gave it.
const versioned = (view, body) => (typeof view.version === "number" ? Object.assign(body, { version: view.version }) : body);
const conflict = () => errorFromResponse(409, { error: { code: "version_conflict", message: "setting lifecycle.budget was changed by someone else: you sent version 4, the current version is 5; read it again and retry", expected: 4, actual: 5 } }, "PUT", "/v1/usage/budget");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const errorUnder = (root, name) => { const field = root.querySelector('[name="' + name + '"]'); const p = document.getElementById(field.id + "-error"); return p.hidden ? "" : textOf(p); };

async function open(api, options) {
  const base = {
    getUsage: async () => fixture("GET_v1_usage.json"),
    getUsageEstimate: async () => fixture("GET_v1_usage_estimate.json"),
    getSetting: () => Promise.reject(errorFromResponse(404, { error: { code: "not_found", message: "No such setting." } }, "GET", "/v1/settings/pricing")),
    getUsageQuote: async () => fixture("GET_v1_usage_quote.json"),
    getUsageBudget: async () => NONE,
  };
  const out = await mount(document, page, Object.assign({ path: "/settings/usage" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(10);
  return out;
}

test("the helpers: percentages become fractions, and a save sends back what the form does not edit", () => {
  assert.deepEqual(budget.marksFromText("80, 100"), [0.8, 1]);
  assert.deepEqual(budget.marksFromText("50% 90%"), [0.5, 0.9]);
  assert.equal(budget.marksFromText("80, soon"), null);
  assert.equal(budget.marksFromText("0"), null);
  const view = { budget: { monthly_gb: 500, warn_at: [0.8, 1], on_exceed: "pause", budget_sink_id: "snk_1", connection_caps: [{ connection_id: "con_1", daily_gb: 20, today_gb: 3.5, state: "ok", paused: false }] } };
  assert.deepEqual(budget.budgetBody(view, { monthly_gb: 600 }), { monthly_gb: 600, warn_at: [0.8, 1], on_exceed: "pause", budget_sink_id: "snk_1", connection_caps: [{ connection_id: "con_1", daily_gb: 20 }] });
  assert.deepEqual(budget.budgetBody(NONE, { monthly_gb: null }), versioned(NONE, { monthly_gb: null, on_exceed: "notify", budget_sink_id: null, connection_caps: [] }));
  // The version the view was read at goes back, 0 ("no budget was saved yet") included.
  assert.equal(budget.budgetBody(Object.assign({}, view, { version: 7 }), { monthly_gb: 600 }).version, 7);
  assert.equal(budget.budgetBody({ budget: null, version: 0 }, { monthly_gb: 500 }).version, 0);
  // A server that gives none is sent none: it would refuse a field it does not know.
  assert.equal("version" in budget.budgetBody(view, { monthly_gb: 600 }), false);
  assert.equal("version" in budget.budgetBody({ budget: null, version: "7" }, { monthly_gb: 600 }), false);
});

test("no budget: the month so far is shown and an administrator can set one", async () => {
  assert.equal(NONE.budget, null);
  const sent = [];
  const t = await open({ putUsageBudget: async (body) => (sent.push(body), SET) });
  const block = sectionOf(t.el, "Budget");
  assert.match(textOf(block), /No monthly budget is set\. Nothing is announced or paused/);
  // A small month is not "0.00 GB": the figure is shown in the unit it fills.
  const soFar = formatVolume(NONE.month_to_date_gb);
  assert.ok(NONE.month_to_date_gb > 0 && NONE.month_to_date_gb < 0.005 && /^[0-9.,]+ (KB|MB)$/.test(soFar), soFar);
  assert.ok(textOf(block).includes("Ingested so far" + soFar + "Heading for"), textOf(block));
  assert.match(textOf(block), /Heading for\s*Too little ingested yet to say/);
  assert.equal(Boolean(findByText(block, "Remove the budget", "button")), false);
  fire(findByText(block, "Set a budget", "button"), "click");
  assert.equal(block.querySelector('[name="warn_at"]').value, "80, 100");
  const submit = async () => { fire(block.querySelector("form"), "submit"); await tick(8); };
  await submit();
  assert.equal(errorUnder(block, "monthly_gb"), "Enter a number of GB above 0.");
  type(block.querySelector('[name="monthly_gb"]'), "500");
  type(block.querySelector('[name="warn_at"]'), "80, later");
  await submit();
  assert.equal(errorUnder(block, "warn_at"), "Enter percentages above 0 with commas between them, for example 80, 100.");
  assert.equal(sent.length, 0);
  assert.deepEqual(a11yProblems(document), []);
  type(block.querySelector('[name="warn_at"]'), "80, 100");
  await submit();
  assert.deepEqual(sent[0], versioned(NONE, { monthly_gb: 500, warn_at: [0.8, 1], on_exceed: "notify", budget_sink_id: null, connection_caps: [] }));
  assert.match(textOf(toasts(document)), /Budget saved/);
  // The block now shows the server's answer to the save.
  assert.match(textOf(block), /Within budget/);
  assert.match(textOf(block), /Budget\s*500(\.00)? GB a month/);
  assert.match(textOf(block), /At the budget\s*People are told\. Ingest goes on\./);
  assert.deepEqual(block.querySelectorAll(".budget-marks li").map((li) => textOf(li)), ["80% (400.00 GB): not reached this month", "100% (500.00 GB): not reached this month"]);
  assert.deepEqual(a11yProblems(document), []);
});

test("a budget that is reached: the state, the marks, what was paused; a server refusal lands under its field", async () => {
  const over = Object.assign({}, SET, {
    budget: Object.assign({}, SET.budget, { on_exceed: "pause" }),
    month_to_date_gb: 512.4, projected_gb: 660, used_fraction: 1.0248, state: "exceeded",
    thresholds: [{ at: 0.8, gb: 400, crossed: true, crossed_at: "2026-12-19T04:10:00Z" }, { at: 1, gb: 500, crossed: true, crossed_at: "2026-12-23T22:40:00Z" }],
    paused_connections: ["con_a", "con_b"],
  });
  let refuse = true;
  const sent = [];
  const t = await open({
    getUsageBudget: async () => over,
    putUsageBudget: async (body) => {
      sent.push(body);
      if (refuse) throw errorFromResponse(400, { error: { code: "invalid_request", message: "`monthly_gb` must be a number of GB above 0, or null for no monthly budget.", field: "monthly_gb" } }, "PUT", "/v1/usage/budget");
      return NONE;
    },
  });
  const block = sectionOf(t.el, "Budget");
  assert.match(textOf(block), /Budget reached/);
  assert.match(textOf(block), /Ingested so far\s*512\.40 GB \(102\.5% of the budget\)/);
  assert.match(textOf(block), /Heading for\s*660\.00 GB by the end of the month/);
  assert.match(textOf(block), /every connection is paused until the month ends or the budget is raised/);
  assert.match(textOf(block), /2 connections are paused by the budget/);
  assert.equal(block.querySelectorAll(".budget-marks strong").length, 2);
  assert.deepEqual(a11yProblems(document), []);

  fire(findByText(block, "Change the budget", "button"), "click");
  assert.equal(block.querySelector('[name="monthly_gb"]').value, "500");
  assert.equal(block.querySelector('[name="on_exceed"]').value, "pause");
  type(block.querySelector('[name="monthly_gb"]'), "800");
  fire(block.querySelector("form"), "submit");
  await tick(8);
  assert.equal(sent[0].monthly_gb, 800);
  assert.equal(sent[0].on_exceed, "pause");
  assert.match(errorUnder(block, "monthly_gb"), /must be a number of GB above 0/);
  fire(findByText(block, "Cancel", "button"), "click");

  // Removing asks first, then sends the budget without its monthly figure.
  refuse = false;
  fire(findByText(block, "Remove the budget", "button"), "click");
  await tick(5);
  const dialog = overlays(document).querySelector('[role="dialog"], [role="alertdialog"]');
  assert.match(textOf(dialog), /Nothing is announced or paused for the month any more\. Connections the budget paused are resumed\./);
  assert.equal(sent.length, 1);
  fire(findByText(dialog, "Remove the budget", "button"), "click");
  await tick(8);
  assert.equal(sent[1].monthly_gb, null);
  assert.match(textOf(block), /No monthly budget is set/);
});

test("a reader of usage sees the budget and cannot change it; a failed read costs this block only", async () => {
  // The detection engineer may read usage and may not change settings.
  const who = me("detection_engineer");
  assert.ok(who.permissions.includes("usage:read") && !who.permissions.includes("settings:write"));
  const t = await open({ getUsageBudget: async () => SET }, { me: who });
  const block = sectionOf(t.el, "Budget");
  assert.match(textOf(block), /Within budget/);
  assert.equal(Boolean(findByText(block, "Change the budget", "button")), false);
  assert.equal(Boolean(findByText(block, "Remove the budget", "button")), false);
  assert.match(textOf(block), /Changing the budget needs the permission to change settings\./);
  let fail = true;
  const broken = await open({ getUsageBudget: async () => { if (fail) throw errorFromResponse(503, { error: { code: "service_unavailable", message: "The usage index is being rebuilt." } }, "GET", "/v1/usage/budget"); return NONE; } });
  const again = sectionOf(broken.el, "Budget");
  assert.match(textOf(again), /Could not read the budget: The usage index is being rebuilt\./);
  assert.ok(sectionOf(broken.el, "What will it cost?"), "the rest of the page is still there");
  fail = false;
  fire(findByText(again, "Retry", "button"), "click");
  await tick(8);
  assert.match(textOf(again), /No monthly budget is set/);
  assert.deepEqual(a11yProblems(document), []);
});

test("every save carries the version of the budget it was made from: the one read first, then the one each save answered", async () => {
  const sent = [];
  const at = (version) => Object.assign({}, SET, { version });
  const t = await open({ getUsageBudget: async () => at(4), putUsageBudget: async (body) => (sent.push(body), at(4 + sent.length)) });
  const block = sectionOf(t.el, "Budget");
  const change = async (gb) => {
    fire(findByText(block, "Change the budget", "button"), "click");
    type(block.querySelector('[name="monthly_gb"]'), String(gb));
    fire(block.querySelector("form"), "submit");
    await tick(8);
  };
  await change(600);
  await change(700);
  fire(findByText(block, "Remove the budget", "button"), "click");
  await tick(5);
  fire(findByText(overlays(document).querySelector('[role="dialog"], [role="alertdialog"]'), "Remove the budget", "button"), "click");
  await tick(8);
  assert.deepEqual(sent.map((body) => [body.monthly_gb, body.version]), [[600, 4], [700, 5], [null, 6]]);
});

test("a budget that someone else saved meanwhile is not written over: the save says so and the block shows theirs", async () => {
  const mine = Object.assign({}, SET, { version: 4 });
  const theirs = Object.assign({}, SET, { version: 5, budget: Object.assign({}, SET.budget, { monthly_gb: 750, on_exceed: "pause" }) });
  const sent = [];
  let reads = 0;
  const t = await open({
    getUsageBudget: async () => ((reads += 1), reads === 1 ? mine : theirs),
    putUsageBudget: async (body) => {
      sent.push(body);
      throw conflict();
    },
  });
  const block = sectionOf(t.el, "Budget");
  assert.match(textOf(block), /Budget\s*500(\.00)? GB a month/);
  fire(findByText(block, "Change the budget", "button"), "click");
  type(block.querySelector('[name="monthly_gb"]'), "600");
  fire(block.querySelector("form"), "submit");
  await tick(10);
  assert.equal(sent[0].version, 4);
  assert.match(textOf(toasts(document)), /Someone else changed the budget while you had it open, so nothing was saved\. This is the budget as it is now\./);
  assert.doesNotMatch(textOf(toasts(document)), /Budget saved/);
  // The form is gone and the budget was read again: what is shown is theirs, not what was typed.
  assert.equal(reads, 2);
  assert.equal(block.querySelector("form"), null);
  assert.match(textOf(block), /Budget\s*750(\.00)? GB a month/);
  assert.match(textOf(block), /every connection is paused until the month ends or the budget is raised/);
  assert.doesNotMatch(textOf(block), /version|read it again and retry/);
  assert.deepEqual(a11yProblems(document), []);

  // The next change is made from theirs and carries their version.
  fire(findByText(block, "Change the budget", "button"), "click");
  assert.equal(block.querySelector('[name="monthly_gb"]').value, "750");
  assert.equal(block.querySelector('[name="on_exceed"]').value, "pause");
  fire(block.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual([sent[1].monthly_gb, sent[1].on_exceed, sent[1].version], [750, "pause", 5]);
});

test("removing a budget that someone else changed meanwhile removes nothing", async () => {
  const mine = Object.assign({}, SET, { version: 4 });
  const theirs = Object.assign({}, SET, { version: 5, budget: Object.assign({}, SET.budget, { monthly_gb: 750 }) });
  const sent = [];
  let reads = 0;
  const t = await open({
    getUsageBudget: async () => ((reads += 1), reads === 1 ? mine : theirs),
    putUsageBudget: async (body) => {
      sent.push(body);
      throw conflict();
    },
  });
  const block = sectionOf(t.el, "Budget");
  fire(findByText(block, "Remove the budget", "button"), "click");
  await tick(5);
  fire(findByText(overlays(document).querySelector('[role="dialog"], [role="alertdialog"]'), "Remove the budget", "button"), "click");
  await tick(10);
  assert.deepEqual([sent[0].monthly_gb, sent[0].version], [null, 4]);
  assert.match(textOf(toasts(document)), /Someone else changed the budget while you had it open, so nothing was saved\./);
  assert.doesNotMatch(textOf(toasts(document)), /Budget removed|Could not remove the budget/);
  assert.equal(reads, 2);
  assert.match(textOf(block), /Budget\s*750(\.00)? GB a month/);
  assert.ok(findByText(block, "Remove the budget", "button"), "the budget is still there to be removed");
});
