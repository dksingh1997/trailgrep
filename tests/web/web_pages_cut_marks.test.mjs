// Pages that show an answer the server marked as less than whole say so next to the
// status or the number: compliance evidence (`truncated`, `meta.partial`,
// `meta.approximate`), the evidence of an analyst's triage (`queries[].partial`), the
// earlier checks of past data (`summary.partial`), the backtest of one rule (`partial`,
// `lower_bound`, `complete_from`, `approximate`, `truncated`, `by_day[].partial`), the
// estimate of a backfill (`truncated`) and the entity page (`partial_notes`). Every answer
// here is written out with the marks set, and once more without them.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture, makeCtx } from "./helpers.mjs";
import { me, mount, reset } from "./payloads/alerts/pagekit.mjs";
import { ME, buttonNamed, payload as connectionPayload, resetPage } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const complianceModel = await import(join(WEB, "pages", "compliance", "model.js"));
const packPage = await import(join(WEB, "pages", "compliance", "pack.js"));
const packsPage = await import(join(WEB, "pages", "compliance", "index.js"));
const alertActions = await import(join(WEB, "pages", "alerts", "actions.js"));
const backtest = await import(join(WEB, "pages", "detections", "backtest.js"));
const ruleRuns = await import(join(WEB, "pages", "detections", "runs.js"));
const connection = await import(join(WEB, "pages", "connections", "detail.js"));
const entity = await import(join(WEB, "pages", "entities", "detail.js"));

const copy = (value) => JSON.parse(JSON.stringify(value));
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const badges = (el) => el.querySelectorAll(".badge").map((b) => textOf(b));
const warnings = (el) => el.querySelectorAll(".notice-warn").map((n) => textOf(n));

// -- compliance evidence ----------------------------------------------------------------

const PACK = {
  id: "soc2", title: "SOC 2", framework: "SOC 2 (Trust Services Criteria)", version: "2017", summary: "Evidence for the common criteria.", status: "ok",
  statement: "This pack collects evidence that can support an audit. It is not an audit opinion.", evidence_items: 6,
  controls: [{ id: "CC6.1", title: "Logical access", description: "Who can get in.", rule_tags: [], rule_ids: [], evidence: [] }],
};
const SCAN_NOTE = "The scan limit was reached before every matching event was read, so the figures are a lower bound.";
const EMPTY_NOTE = "No matching events were found in the logs this account may read. The activity may not have happened, or its source may not be connected.";
const WAITING_NOTE = "From the product's audit trail (the _audit index). Changes whose audit events still wait to be indexed are not in this table: 3.";

// POST /v1/compliance/packs/{id}/evidence. `short` sets the marks; without it every item is whole.
function evidence(short) {
  const item = (more) => Object.assign({ type: "query", why: "", query: "ecs.event.action=ConsoleLogin | stats count() by ecs.user.name", source: null, note: "", columns: ["ecs.user.name", "count"], rows: [], truncated: false, meta: { partial: false, approximate: false }, coverage: null, sources: null }, more);
  const fact = (more) => item(Object.assign({ type: "platform", query: null, source: "rule_changes", meta: null, columns: ["rule", "change"] }, more));
  const items = [
    item({ id: "cut", title: "Sign-ins to administrative consoles", status: "collected", rows: [["ana@example.com", 4], ["ben@example.com", 2]], truncated: Boolean(short), note: short ? "Only the first 2 rows are shown." : "" }),
    item({ id: "stopped", title: "Use of the root account", status: "collected", rows: [["root", 9]], meta: { partial: Boolean(short), approximate: false }, note: short ? SCAN_NOTE : "" }),
    item({ id: "unseen", title: "Changes to MFA", status: "empty", meta: { partial: Boolean(short), approximate: false }, note: EMPTY_NOTE }),
    item({ id: "estimated", title: "Credentials created", status: "collected", rows: [["svc-deploy", 3]], meta: { partial: false, approximate: Boolean(short) } }),
    fact({ id: "waiting", title: "Changes to rules", status: "collected", rows: [["rul_001", "disabled"]], truncated: Boolean(short), note: short ? WAITING_NOTE : "From the product's audit trail (the _audit index)." }),
    fact({ id: "whole", title: "Role definitions", source: "roles", status: "collected", rows: [["admin", "all"], ["analyst", "read"]], note: "Role definitions as of the time the report was built." }),
  ];
  const counts = { collected: 5, empty: 1, not_collected: 0, error: 0 };
  return {
    pack: { id: PACK.id, title: PACK.title, framework: PACK.framework, version: PACK.version, summary: PACK.summary },
    period: { start: "2026-11-24T00:00:00Z", end: "2026-12-24T00:00:00Z" }, generated_at: "2026-12-24T00:00:00Z", collected_by: "ana@example.com",
    statement: "This report collects evidence that can support an audit. It is not an audit opinion.",
    controls: [{ id: "CC6.1", title: "Logical access", description: "Who can get in.", rule_tags: [], rule_ids: [], summary: counts, items }],
    summary: Object.assign({ controls: 1, items: items.length, no_source: 0 }, counts),
  };
}

async function builtEvidence(answer) {
  const { el } = await mount(document, packPage, { path: "/dashboards/compliance/" + PACK.id, params: { id: PACK.id }, api: { getCompliancePack: async () => PACK, buildComplianceEvidence: async () => answer } });
  await tick(5);
  fire(findByText(el, "Build evidence", "button"), "click");
  await tick(5);
  return el.querySelector(".compliance-evidence");
}

test("compliance: the model names what an evidence item does not hold", () => {
  const items = evidence(true).controls[0].items;
  assert.deepEqual(items.map((item) => complianceModel.itemMarks(item).map((mark) => mark.label)), [["Not every row"], ["Partial"], ["Partial"], ["Approximate"], ["Not every row"], []]);
  assert.deepEqual(complianceModel.itemMarks({ truncated: true, meta: { partial: true, approximate: true } }).map((mark) => mark.tone), ["warn", "warn", "info"]);
  assert.deepEqual(complianceModel.itemMarks({ truncated: false, meta: null }), []);
  assert.deepEqual(complianceModel.itemMarks(null), []);
  // An estimate is marked, and is not counted among the items that lack something.
  assert.equal(complianceModel.shortCount(evidence(true).controls), 4);
  assert.equal(complianceModel.shortCount(evidence(false).controls), 0);
  assert.equal(complianceModel.shortCount(undefined), 0);
  assert.equal(complianceModel.shortText(0), "");
  assert.equal(complianceModel.shortText(1), "1 item does not hold everything that matches.");
  assert.equal(complianceModel.shortText(4), "4 items do not hold everything that matches.");
});

test("compliance: an evidence item that is cut, partial or approximate says so next to its status", async () => {
  const shown = await builtEvidence(evidence(true));
  const items = shown.querySelectorAll(".compliance-item");
  const heads = items.map((li) => textOf(li.querySelector(".compliance-item-head")));
  assert.match(heads[0], /Collected\s*2 rows\s*Not every row$/);
  assert.match(heads[1], /Collected\s*1 row\s*Partial$/);
  assert.match(heads[2], /Nothing found\s*Partial$/);
  assert.match(heads[3], /Collected\s*1 row\s*Approximate$/);
  assert.match(heads[4], /Collected\s*1 row\s*Not every row$/);
  assert.deepEqual(badges(items[5].querySelector(".compliance-item-head")), ["Collected"], "a whole item carries its status alone");
  // The server writes why under a collected item. Under an empty one it does not, so the page does.
  assert.ok(textOf(items[0]).includes("Only the first 2 rows are shown."));
  assert.ok(textOf(items[1]).includes(SCAN_NOTE));
  assert.ok(textOf(items[4]).includes("still wait to be indexed are not in this table: 3."));
  assert.match(textOf(items[2]), /The search stopped at its scan limit before it had read every event, so matching events may exist that it did not find\./);
  assert.equal(textOf(items[1]).includes("matching events may exist that it did not find"), false, "said once, in the server's words");
  // Above the controls and on the control: how many items lack something.
  const said = warnings(shown).filter((text) => /do not hold everything/.test(text));
  assert.deepEqual(said, ["4 items do not hold everything that matches. Rows were left out of a table, or a search stopped before it had read every event. Each one is marked and says which."]);
  assert.equal(textOf(shown.querySelector(".compliance-control-summary")), "5 collected, 1 with nothing found. 4 items do not hold everything that matches.");
  assert.deepEqual(a11yProblems(document), []);
});

test("compliance: whole evidence carries no mark, and one cut item is counted as one", async () => {
  const whole = await builtEvidence(evidence(false));
  for (const li of whole.querySelectorAll(".compliance-item")) assert.equal(li.querySelectorAll(".compliance-item-head .badge").length, 1, textOf(li));
  assert.deepEqual(warnings(whole), []);
  assert.equal(textOf(whole.querySelector(".compliance-control-summary")), "5 collected, 1 with nothing found");
  assert.equal(textOf(whole).includes("scan limit"), false);

  const one = evidence(false);
  one.controls[0].items[0].truncated = true;
  const shown = await builtEvidence(one);
  assert.deepEqual(warnings(shown), ["1 item does not hold everything that matches. Rows were left out of a table, or a search stopped before it had read every event. The item is marked and says which."]);
  assert.equal(textOf(shown.querySelector(".compliance-control-summary")), "5 collected, 1 with nothing found. 1 item does not hold everything that matches.");
});

test("compliance: the check of the last 30 days on the list says when items lack something", async () => {
  const packs = { items: [Object.assign({}, PACK, { controls: 1, control_count: 1, query_items: 4, platform_items: 2 })], total: 1, next: null };
  const check = async (answer) => {
    const { el } = await mount(document, packsPage, { path: "/dashboards/compliance", api: { listCompliancePacks: async () => packs, buildComplianceEvidence: async () => answer } });
    await tick(5);
    fire(findByText(el, "Check the last 30 days", "button"), "click");
    await tick(5);
    return textOf(el.querySelector(".compliance-pack-coverage"));
  };
  assert.equal(await check(evidence(true)), "Evidence collected for 1 of 1 control in the last 30 days, with your access to data. 4 items do not hold everything that matches. Open the pack and build the evidence to see which.");
  assert.equal(await check(evidence(false)), "Evidence collected for 1 of 1 control in the last 30 days, with your access to data.");
});

// -- the analyst's triage ---------------------------------------------------------------

// POST /v1/agent/triage/{alert_id}: tool call 2 ran a query that stopped at its scan limit.
function triage(partial) {
  const query = (text, stopped) => ({ query: text, start: "2026-12-24T08:00:00Z", end: "2026-12-24T10:00:00Z", matched: stopped ? null : 10, scanned: stopped ? 500000 : 10, partial: stopped });
  return {
    id: "run_0001", kind: "triage", status: "completed", stopped_reason: "completed", model: "example-model", usage: { total_tokens: 1200 }, note_id: null,
    result: {
      verdict: "likely_true_positive", confidence: "medium", summary: "A new access key was made and used.", warnings: [],
      findings: [{ finding: "The key was used from one address only.", tool_calls: [2, 3] }, { finding: "The alert names a service account.", tool_calls: [1] }],
      next_steps: ["Ask the owner."], timeline: [],
      evidence: [
        { n: 1, tool: "get_alert", arguments: {}, queries: [], result: "alert=alr_0001", error: false, cited: true },
        { n: 2, tool: "run_query", arguments: {}, queries: [query("eventName=CreateAccessKey", false), query("eventName=GetObject", Boolean(partial))], result: "rows_total=10", error: false, cited: true },
        { n: 3, tool: "run_query", arguments: {}, queries: [query("eventName=ListBuckets", false)], result: "rows_total=3", error: false, cited: true },
      ],
    },
  };
}

test("triage: a tool call whose query stopped at the scan limit is marked, and the result says so", () => {
  const el = alertActions.triageResult(triage(true));
  assert.deepEqual(warnings(el), ["1 of the 3 tool calls read only a part of the matching events: a query stopped at its scan limit. What the analyst found with it is a lower bound. It is marked Partial under Evidence."]);
  const lines = el.querySelectorAll(".alerts-evidence li");
  assert.deepEqual(lines.map((li) => badges(li)), [[], ["Partial"], []]);
  assert.match(textOf(lines[1]), /^2\. run_query\s*Partial\s*: rows_total=10$/);
  const findings = el.querySelectorAll("ul li").map((li) => textOf(li));
  assert.ok(findings.includes("The key was used from one address only. (evidence 2, 3; partial: 2)"), findings.join(" | "));
  assert.ok(findings.includes("The alert names a service account. (evidence 1)"));

  const two = triage(true);
  two.result.evidence[2].queries[0].partial = true;
  assert.match(warnings(alertActions.triageResult(two))[0], /^2 of the 3 tool calls read only a part of the matching events: a query stopped at its scan limit\. What the analyst found with them is a lower bound\. They are marked Partial under Evidence\.$/);

  const whole = alertActions.triageResult(triage(false));
  assert.deepEqual(warnings(whole), []);
  assert.deepEqual(badges(whole.querySelector(".alerts-evidence")), []);
  assert.ok(whole.querySelectorAll("ul li").map((li) => textOf(li)).includes("The key was used from one address only. (evidence 2, 3)"));
});

// -- checks of past data ----------------------------------------------------------------

test("earlier checks: a check with a partial rule says At least before its number", async () => {
  reset(document);
  const base = fixture("GET_v1_rules_backtest.json").items[0];
  const job = (id, alerts, partial) => Object.assign(copy(base), { id, would_raise: alerts, summary: Object.assign(copy(base.summary || {}), { partial, would_raise: alerts, rules_partial: partial ? 1 : 0 }) });
  const ctx = await makeCtx({ path: "/detections", query: { tab: "backtest" }, me: me("admin"), api: { listRulesBacktests: async () => ({ items: [job("bt_cut", 17, true), job("bt_whole", 5, false)], total: 2, next: null, kept: 20, kept_days: 7 }) } });
  const out = backtest.backtestView(ctx, { pollMs: 5 });
  document.getElementById("app").appendChild(out.el);
  await tick(8);
  const rows = out.el.querySelectorAll('table[aria-label="Earlier checks"] tbody tr').filter((tr) => /Show/.test(textOf(tr)));
  assert.equal(rows.length, 2);
  const cells = rows.map((tr) => tr.querySelectorAll("td").map((td) => textOf(td)));
  assert.ok(cells[0].includes("At least 17"), cells[0].join(" | "));
  assert.ok(cells[1].includes("5"), cells[1].join(" | "));
  assert.equal(cells[1].some((text) => /At least/.test(text)), false);
  out.destroy();
});

// POST /v1/rules/{id}/backtest, as detect/views.py `backtest_view` answers it.
function ruleBacktest(partial) {
  const day = (name, alerts, cut) => Object.assign({ day: name + "T00:00:00Z", alerts, suppressed: 0 }, cut ? { partial: true } : {});
  return {
    rule_id: "rul_006", range: { start: "2026-12-10T00:00:00Z", end: "2026-12-24T00:00:00Z" }, would_raise: 7, alerts: 7, events_scanned: 500000, took_ms: 2140, dedup: "1h",
    partial: Boolean(partial), lower_bound: Boolean(partial), approximate: Boolean(partial), truncated: Boolean(partial), complete_from: partial ? "2026-12-21T06:00:00Z" : null,
    by_day: [day("2026-12-20", 0, partial), day("2026-12-21", 1, partial), day("2026-12-22", 2, false), day("2026-12-23", 4, false)],
    samples: [{ title: "Many failed sign-ins", group_value: "svc-backup", count: 24, window_end: "2026-12-23T09:08:00Z" }, { title: "Many failed sign-ins", group_value: "ana", count: 12, window_end: "2026-12-22T09:08:00Z" }],
    notes: partial ? ["Only the newest 500,000 events were read."] : [],
  };
}

test("the backtest of one rule: a lower bound reads At least, with why and which days", () => {
  const el = ruleRuns.backtestResult(ruleBacktest(true));
  const head = el.querySelector(".detections-backtest-head");
  assert.match(textOf(head), /^At least 7 alerts would have been raised between /);
  assert.equal(textOf(head.querySelector("strong")), "At least 7 alerts");
  assert.deepEqual(badges(head), ["Partial", "Approximate"]);
  const said = warnings(el);
  assert.equal(said.length, 1);
  assert.match(said[0], /^The result is complete from .*2026.* on\. Earlier events were not read, so the number of alerts is a lower bound\.$/);
  assert.ok(textOf(el).includes("Only the newest 500,000 events were read."), "the server's note stays");
  assert.equal(textOf(el.querySelector(".detections-backtest-days")), "2 days are not covered in full: 20 Dec 2026 to 21 Dec 2026.");
  assert.equal(textOf(el.querySelector(".detections-backtest-cut")), "Only the first 2 are listed. The rule would have raised more.");

  // Partial with no time to name, and one day only.
  const bare = ruleBacktest(true);
  bare.complete_from = null;
  delete bare.by_day[0].partial;
  const other = ruleRuns.backtestResult(bare);
  assert.deepEqual(warnings(other), ["The rule could not read every event of the range, so the number of alerts is a lower bound."]);
  assert.equal(textOf(other.querySelector(".detections-backtest-days")), "1 day is not covered in full: 21 Dec 2026.");

  const whole = ruleRuns.backtestResult(ruleBacktest(false));
  assert.match(textOf(whole.querySelector(".detections-backtest-head")), /^7 alerts would have been raised between /);
  assert.deepEqual(badges(whole.querySelector(".detections-backtest-head")), []);
  assert.deepEqual(warnings(whole), []);
  assert.equal(whole.querySelector(".detections-backtest-days"), null);
  assert.equal(whole.querySelector(".detections-backtest-cut"), null);
});

// -- the estimate of a backfill ---------------------------------------------------------

test("a backfill estimate that stopped counting is a lower bound, in words", async () => {
  const s3 = connectionPayload("connection_s3");
  const open = async (estimate) => {
    resetPage(document);
    const api = { getConnection: async () => s3, getConnectionHealth: async () => connectionPayload("health_s3"), listBackfills: async () => connectionPayload("backfills"), estimateConnection: async () => estimate };
    const ctx = await makeCtx({ api, me: ME.admin, query: { tab: "backfills" }, params: { id: s3.id }, path: "/connections/x" });
    const view = connection.render(ctx);
    document.getElementById("app").appendChild(view.el);
    await tick(8);
    const panel = view.el.querySelectorAll('[role="tabpanel"]').find((p) => !p.hidden);
    fire(buttonNamed(panel, "Estimate first"), "click");
    await tick(8);
    return panel;
  };
  const whole = connectionPayload("estimate");
  const cut = await open(Object.assign({}, whole, { objects: 5000, truncated: true }));
  assert.deepEqual(warnings(cut).filter((text) => /files/.test(text)).map((text) => text.replace(/, .*?\. /, ", \u2026. ")), ["At least 5,000 files, \u2026. Counting stopped there and there are more files, so these are lower bounds."]);
  assert.equal(textOf(cut).includes("About 5,000 files"), false);
  const plain = await open(Object.assign({}, whole, { truncated: false }));
  assert.ok(textOf(plain).includes("About " + whole.objects + " files"));
  assert.equal(textOf(plain).includes("lower bounds"), false);
});

// -- the entity page --------------------------------------------------------------------

const ENTITY = fixture("_entity_risk.json").page;
const ALERTS_NOTE = "Only the newest 2,000 alerts were looked through; older alerts that name this entity are not listed or counted.";
const CASES_NOTE = "Only the newest 2,000 cases were looked through; older cases about this entity are not listed.";
const EVENTS_NOTE = "Counted from the newest 500,000 events read: the read stopped at the scan limit, so the real number is higher.";
const FIRST_NOTE = "Read from activity counts that stopped at the scan limit: the entity was first seen at or before this time.";
const GENERIC = "The window holds more events than were read";

async function openEntity(answer) {
  const params = { kind: answer.kind, value: answer.value };
  const { el } = await mount(document, entity, { path: "/entities/" + params.kind + "/" + params.value, params, role: "admin", api: { getEntity: async () => answer, getEntityTimeline: async () => ({ items: [], total: 0, next: null }) } });
  await tick(8);
  return el;
}
const tile = (el, label) => {
  const found = el.querySelectorAll(".stat").find((stat) => textOf(stat.querySelector(".stat-label")) === label);
  return found ? textOf(found.querySelector(".stat-value")) : null;
};

test("the entity page: alerts and cases that were only looked through in part say so where they are listed", async () => {
  assert.ok(ENTITY.alerts.length > 0 && ENTITY.cases.length === 0 && ENTITY.partial === false, "the captured page lists alerts, no case, and is whole");
  const el = await openEntity(Object.assign({}, ENTITY, { partial: true, partial_notes: { alerts: ALERTS_NOTE, cases: CASES_NOTE } }));
  const alerts = sectionOf(el, "Related alerts");
  assert.deepEqual(warnings(alerts), [ALERTS_NOTE]);
  assert.equal(textOf(alerts.querySelector(".alerts-kit-section-meta")), "At least " + ENTITY.alerts.length + " alerts");
  assert.equal(tile(el, "Alerts, last 7 days"), "At least " + ENTITY.alerts_7d);
  const cases = sectionOf(el, "Related cases");
  assert.deepEqual(warnings(cases), [CASES_NOTE]);
  assert.match(textOf(cases), /No case that was looked through involves it/, "not a plain nothing");
  // The events were counted in full: the page does not call them a lower bound.
  assert.equal(tile(el, "Events in the window"), String(ENTITY.events));
  assert.equal(textOf(el).includes(GENERIC), false);
  assert.deepEqual(warnings(sectionOf(el, "Summary")), []);
  assert.deepEqual(a11yProblems(document), []);
});

test("the entity page: counts that stopped at the scan limit read At least, in the server's words", async () => {
  const el = await openEntity(Object.assign({}, ENTITY, { partial: true, partial_notes: { events: EVENTS_NOTE, sources: EVENTS_NOTE, events_7d: EVENTS_NOTE, activity: EVENTS_NOTE, first_seen_at: FIRST_NOTE } }));
  assert.equal(tile(el, "Events in the window"), "At least " + ENTITY.events);
  assert.equal(tile(el, "Events, last 7 days"), "At least " + ENTITY.events_7d);
  assert.equal(tile(el, "Alerts, last 7 days"), String(ENTITY.alerts_7d));
  const summary = sectionOf(el, "Summary");
  assert.deepEqual(warnings(summary), [EVENTS_NOTE], "the same sentence once");
  assert.ok(textOf(summary).includes(FIRST_NOTE));
  assert.deepEqual(warnings(sectionOf(el, "Sources")), [EVENTS_NOTE]);
  assert.deepEqual(warnings(sectionOf(el, "Activity")), [EVENTS_NOTE]);
  assert.deepEqual(warnings(sectionOf(el, "Related alerts")), []);
  assert.equal(textOf(el).includes(GENERIC), false);

  // Counts that stopped early and found no activity: the reason stands with "No activity".
  const quiet = await openEntity(Object.assign({}, ENTITY, { activity: [], partial: true, partial_notes: { activity: EVENTS_NOTE } }));
  assert.match(textOf(sectionOf(quiet, "Activity")), /No activity in this window/);
  assert.deepEqual(warnings(sectionOf(quiet, "Activity")), [EVENTS_NOTE]);

  // A server that says partial and names nothing: the page's own sentence.
  const bare = await openEntity(Object.assign({}, ENTITY, { partial: true, partial_notes: {} }));
  assert.equal(warnings(sectionOf(bare, "Summary")).length, 1);
  assert.ok(warnings(sectionOf(bare, "Summary"))[0].includes(GENERIC));
  // Whole: nothing of it.
  const whole = await openEntity(ENTITY);
  assert.deepEqual(warnings(sectionOf(whole, "Summary")), []);
  assert.equal(tile(whole, "Events in the window"), String(ENTITY.events));
  assert.equal(textOf(sectionOf(whole, "Related alerts").querySelector(".alerts-kit-section-meta")), ENTITY.alerts.length + " alerts");
  assert.match(textOf(sectionOf(whole, "Related cases")), /No case involves it/);
});

// -- an export --------------------------------------------------------------------------

// POST /v1/query/export says in X-Trailgrep-Partial that the rows of the file are made
// from a part of the events that match. It can say so with X-Trailgrep-More: false.
test("an export made from a part of the matching events says so, whatever it says about more rows", async () => {
  const model = await import(join(WEB, "pages", "search", "model.js"));
  const actions = await import(join(WEB, "pages", "search", "actions.js"));
  const part = "Export downloaded, but the file is made from a part of the events that match, so a count in it is short. ";
  const note = "The query stopped before it had read every matching event, so the table is built from part of them; narrow the time range or add a filter.";
  assert.deepEqual(model.exportVerdict("false", null, "100000", 3, "true"), { cut: true, message: part + "Narrow the time range or add a filter." });
  assert.deepEqual(model.exportVerdict("true", note, "100000", 3, "true"), { cut: true, message: part + note });
  assert.equal(model.exportVerdict("unknown", null, "100000", 3, "true").cut, true);
  for (const absent of [null, undefined, "false"]) assert.deepEqual(model.exportVerdict("false", null, "100000", 3, absent), { cut: false, message: "Export downloaded" });

  // The page reads the header, and the message stays until it is dismissed.
  const saved = [];
  const makeUrl = URL.createObjectURL;
  URL.createObjectURL = (blob) => {
    saved.push(blob);
    return "blob:test-" + saved.length;
  };
  try {
    const said = async (headers) => {
      reset(document);
      const ctx = await makeCtx({ path: "/search", me: me("admin"), api: { exportQuery: async () => ({ text: "eventName,count\r\nAssumeRole,4\r\n", header: (name) => (name in headers ? headers[name] : null) }) } });
      await actions.exportResult(ctx, { text: "eventName=AssumeRole | sort _time | head 5", range: { start: "-1h", end: "now" }, result: { events: [], meta: {} }, columns: ["_time"] }, "csv");
      return textOf(document.getElementById("toasts"));
    };
    const cut = await said({ "X-Trailgrep-More": "false", "X-Trailgrep-Row-Cap": "100000", "X-Trailgrep-Partial": "true" });
    assert.ok(cut.includes(part + "Narrow the time range or add a filter."), cut);
    assert.equal(cut.includes("Preparing the export"), false);
    const whole = await said({ "X-Trailgrep-More": "false", "X-Trailgrep-Row-Cap": "100000" });
    assert.ok(/Export downloaded$/.test(whole) || whole === "Export downloaded", whole);
    assert.equal(saved.length, 2, "both files were handed over");
  } finally {
    URL.createObjectURL = makeUrl;
  }
});
