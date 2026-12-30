// pages/detections: a first-seen rule (type: new_value) on its page and in the editor,
// the versions of a rule and "Revert to this version", an override of severity or dedup,
// maintenance windows, and on "Check past data" the check against today's threat lists
// and the checks the server keeps. Over payloads captured from the real server
// (tests/web/payloads/detections/capture_tuning.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, makeCtx } from "./helpers.mjs";
import { payload, apiError, me, mount, overlays, reset, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "detections", "detail.js"));
const editor = await import(join(WEB, "pages", "detections", "editor.js"));
const model = await import(join(WEB, "pages", "detections", "model.js"));
const tuning = await import(join(WEB, "pages", "detections", "tuning.js"));
const versions = await import(join(WEB, "pages", "detections", "versions.js"));
const firstseen = await import(join(WEB, "pages", "detections", "firstseen.js"));
const backtest = await import(join(WEB, "pages", "detections", "backtest.js"));
const { ENDPOINTS } = await import(join(WEB, "lib", "endpoints.js"));

const P = (name) => payload("detections", name);
const RULE = P("rule_first_seen");
const TUNED = P("rule_tuned");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const said = () => toasts(document).querySelectorAll(".toast").map((t) => textOf(t));

async function openRule(api, options) {
  const base = { getRule: async () => P("rule_first_seen"), listRuleExceptions: async () => P("exceptions_empty"), listRuleVersions: async () => P("versions"), listRuleMaintenanceWindows: async () => P("windows_none") };
  const out = await mount(document, detail, Object.assign({ path: "/detections/" + RULE.id, params: { id: RULE.id }, role: "detection_engineer", api: Object.assign(base, api || {}) }, options || {}));
  await tick(5);
  return out;
}

test("the client has the calls, and a first-seen rule is told from any other", () => {
  assert.deepEqual(ENDPOINTS.revertRule, ["POST", "/v1/rules/{id}/revert"]);
  assert.deepEqual(ENDPOINTS.putRuleOverrides, ["PUT", "/v1/rules/{id}/overrides"]);
  assert.deepEqual(ENDPOINTS.createRuleMaintenanceWindow, ["POST", "/v1/rules/{id}/maintenance-windows"]);
  assert.deepEqual(ENDPOINTS.deleteRuleMaintenanceWindow, ["DELETE", "/v1/rules/{id}/maintenance-windows/{wid}"]);
  assert.equal(RULE.type, "new_value");
  assert.equal(model.isFirstSeen(RULE), true);
  assert.equal(model.isFirstSeen({ fields: ["a"] }), true, "`fields` with no type is a first-seen rule too");
  assert.equal(model.isFirstSeen({ type: "correlation", fields: ["a"] }), false);
  assert.equal(model.isFirstSeen(P("rule")), false);
  assert.equal(model.ruleTypeLabel("new_value"), "First seen");
  assert.equal(model.ruleTypeLabel("threshold"), "Threshold");
  assert.ok(model.RULE_TYPES.includes("new_value"), "the list can be filtered to first-seen rules");
});

test("the form of a first-seen rule writes type, fields, scope, baseline and learning, and no group_by", () => {
  const doc = model.applyForm(model.newRuleDoc({ query: "_type=okta:system" }), Object.assign(model.formValues(model.newRuleDoc({})), { id: "custom.new-country", name: "New country", query: "_type=okta:system", kind: "new_value", fields: "client.geographicalContext.country", scope: "actor.alternateId", baseline: "", learning: "" }));
  assert.equal(doc.type, "new_value");
  assert.deepEqual(doc.fields, ["client.geographicalContext.country"]);
  assert.deepEqual(doc.scope, ["actor.alternateId"]);
  assert.deepEqual([doc.baseline, doc.learning], ["30d", "7d"], "the server's defaults are written out");
  assert.equal("group_by" in doc, false, "the server groups by scope and fields itself");
  const yaml = model.toYaml(doc);
  assert.match(yaml, /^type: new_value$/m);
  assert.match(yaml, /^fields:\n- client\.geographicalContext\.country$/m);
  assert.match(yaml, /^scope:\n- actor\.alternateId$/m);
  assert.match(yaml, /^baseline: 30d$/m);
  assert.ok(yaml.indexOf("type:") < yaml.indexOf("query:") && yaml.indexOf("query:") < yaml.indexOf("fields:"), "the keys read top to bottom");
  // No scope: new at all. And back to an ordinary rule: the four keys and the type go.
  const noScope = model.applyForm(doc, Object.assign(model.formValues(doc), { scope: " " }));
  assert.equal("scope" in noScope, false);
  const plain = model.applyForm(doc, Object.assign(model.formValues(doc), { kind: "query", group_by: "actor.alternateId" }));
  for (const key of ["type", "fields", "scope", "baseline", "learning"]) assert.equal(key in plain, false, key);
  assert.deepEqual(plain.group_by, ["actor.alternateId"]);
  // What the server read back is shown in the form as it is.
  const values = model.formValues(P("validate_first_seen").rule);
  assert.deepEqual([values.kind, values.fields, values.scope, values.baseline, values.learning], ["new_value", "client.geographicalContext.country", "actor.alternateId", "30d", "7d"]);
  assert.equal(model.formValues(P("rule")).kind, "query");
});

test("the editor: choosing first seen shows its fields, and the server's refusals sit beside them", async () => {
  const seen = [];
  let answer = P("validate_first_seen");
  const { el } = await mount(document, editor, { path: "/detections/new", role: "detection_engineer", api: { validateRule: async (body) => { seen.push(body); return answer; } } });
  await tick(5);
  const kind = el.querySelector('select[name="kind"]');
  const row = el.querySelector(".detections-first-seen");
  assert.equal(row.hidden, true, "an ordinary rule has no such fields");
  assert.equal(el.querySelector('input[name="group_by"]').closest(".field").hidden, false);
  kind.value = "new_value";
  fire(kind, "change");
  assert.equal(row.hidden, false);
  assert.equal(el.querySelector('input[name="group_by"]').closest(".field").hidden, true, "a first-seen rule is grouped by its scope and fields");
  assert.deepEqual([el.querySelector('input[name="baseline"]').value, el.querySelector('input[name="learning"]').value], ["30d", "7d"]);
  assert.match(textOf(el.querySelector(".detections-query-field .field-hint")), /as a filter: no stages after a \|/);
  type(el.querySelector('input[name="fields"]'), "client.geographicalContext.country");
  type(el.querySelector('input[name="scope"]'), "actor.alternateId");
  await tick(450);
  const sent = seen[seen.length - 1].yaml;
  assert.match(sent, /^type: new_value$/m);
  assert.match(sent, /^fields:\n- client\.geographicalContext\.country$/m);
  assert.match(sent, /^scope:\n- actor\.alternateId$/m);
  assert.doesNotMatch(sent, /^group_by:/m);
  assert.deepEqual(a11yProblems(document), []);

  answer = P("validate_first_seen_bad");
  type(el.querySelector('input[name="baseline"]'), "100d");
  await tick(450);
  const error = (name) => textOf(el.querySelector('input[name="' + name + '"]').closest(".field").querySelector(".field-error"));
  assert.equal(error("baseline"), "This may be at most 90d", "a message that opens with a verb gets a subject beside the field");
  assert.match(error("scope"), /is in `fields` too/);
  assert.match(textOf(el.querySelector(".detections-query-field .qe-error")), /a new_value rule's query is a filter only/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a first-seen rule on its page: what must be new, for whom, and what the rule remembers", async () => {
  const { el } = await openRule();
  const state = textOf(el.querySelector(".detections-state"));
  assert.match(state, /^Active Low/);
  assert.match(state, /Raises an alert the first time a value of actor_location\.country_code is seen for one actor\.$/);
  const overview = textOf(sectionOf(el, "Overview"));
  assert.match(overview, /Type\s*First seen\s*New value in\s*actor_location\.country_code\s*New for\s*actor\s*Stays known for\s*30d after it was last seen\s*Learns for\s*7d before it raises anything/);
  assert.doesNotMatch(overview, /Grouped by/);
  const seen = sectionOf(el, "What the rule remembers");
  assert.match(textOf(seen), /Nothing yet\. The first time the rule is evaluated it fills its history from the events of the last 30d/);
  assert.match(textOf(seen), /Combinations known\s*0 of at most 50,000/);
  assert.deepEqual(a11yProblems(document), []);
  // An ordinary rule has no such section.
  const plain = await openRule({ getRule: async () => P("rule") });
  assert.equal(Boolean(sectionOf(plain.el, "What the rule remembers")), false);

  // Seeded, full and not complete: each is said.
  const rule = Object.assign({}, RULE, { seen: { entries: 50000, cap: 50000, since: "2026-11-20T10:00:00.000Z", seeded: true, complete: false, quiet_until: "2026-12-27T10:00:00.000Z", covered_to: "2026-12-20T10:05:00.000Z", full: true, evicted: 12, notes: ["A dropped value will look new when it returns."] } });
  const text = textOf(firstseen.seenSection(rule));
  assert.match(text, /50,000 combinations are known, with history since /);
  assert.match(text, /holds as many combinations as it keeps \(50,000\)/);
  assert.match(text, /cannot tell new from not listed\. It raises nothing until /);
  assert.match(text, /A dropped value will look new when it returns\./);
  assert.match(text, /Dropped to make room\s*12/);
  assert.equal(firstseen.firstSeenSentence({ fields: ["user.username", "objectRef.namespace"] }), "Raises an alert the first time a combination of user.username and objectRef.namespace is seen.");
  assert.match(firstseen.firstSeenRows({ type: "new_value", fields: ["a"], baseline: "30d", learning: "0s" }).map((r) => r.key + ": " + r.value).join("; "), /New for: Anyone: new at all; .*Learns for: Not at all: it alerts from the first event/);
});

test("versions: newest first, one can be shown, and Revert asks first and says what the server noted", async () => {
  let listed = P("versions");
  const { el, calls } = await openRule({ listRuleVersions: async () => listed, getRuleVersion: async () => P("version"), revertRule: async () => { listed = P("versions_after_revert"); return P("reverted"); } });
  const section = sectionOf(el, "Versions");
  const items = section.querySelectorAll(".detections-version");
  assert.equal(items.length, 2);
  assert.match(textOf(items[0]), /^Version 2\s*Current\s*Changed by admin@example\.com .*Changed: .*learning/);
  assert.match(textOf(items[1]), /^Version 1\s*Created by demo/);
  assert.equal(Boolean(findByText(items[0], "Revert to this version", "button")), false, "the current version is what the rule is");
  assert.equal(versions.changeWords("revert to version 1"), "Reverted to version 1");

  findByText(items[1], "Show", "button").click();
  await tick(5);
  assert.deepEqual(calls("getRuleVersion")[0].args.slice(0, 2), [RULE.id, 1]);
  const shown = overlays(document).querySelector(".modal");
  assert.match(textOf(shown.querySelector("h2")), /^Version 1 of /);
  assert.equal(shown.querySelector("pre").textContent, P("version").yaml);
  assert.deepEqual(a11yProblems(document), []);
  shown.querySelector('button[aria-label="Close"]').click();

  findByText(items[1], "Revert to this version", "button").click();
  await tick(2);
  const ask = overlays(document).querySelector(".modal");
  assert.match(textOf(ask), /Revert to version 1\?.*saved as a new version, and the status of the rule is kept\..*what the rule has learned starts again\./);
  assert.equal(calls("revertRule").length, 0, "nothing is sent before the answer");
  findByText(ask, "Revert", "button").click();
  await tick(8);
  assert.deepEqual(calls("revertRule")[0].args, [RULE.id, { version: 1 }]);
  assert.ok(said().some((text) => text.includes("Reverted to version 1. Reverted to version 1. The status was kept.")), said().join(" | "));
  assert.match(textOf(sectionOf(el, "Versions").querySelector(".detections-version")), /^Version 3\s*Current\s*Reverted to version 1 by admin@example\.com/);

  // The server refuses: its words. A reader sees the versions and cannot revert.
  const refused = await openRule({ revertRule: async () => { throw apiError("detections", "revert_not_found", 404); } });
  findByText(sectionOf(refused.el, "Versions").querySelectorAll(".detections-version")[1], "Revert to this version", "button").click();
  await tick(2);
  findByText(overlays(document).querySelector(".modal"), "Revert", "button").click();
  await tick(8);
  assert.ok(said().some((text) => text.includes("Could not revert the rule: No such rule version.")));
  const reader = await openRule({}, { role: "reader" });
  assert.equal(sectionOf(reader.el, "Versions").querySelectorAll(".detections-version").length, 2);
  assert.equal(Boolean(findByText(reader.el, "Revert to this version", "button")), false);
});

test("an override: what replaces what, changed in a dialog, refused beside the field, removed with {}", async () => {
  assert.deepEqual(tuning.overrideBody({ severity: "high", dedup: " 2h " }), { severity: "high", dedup: "2h" });
  assert.deepEqual(tuning.overrideBody({ severity: "", dedup: "" }), {}, "nothing chosen removes the override");
  let rule = P("rule_first_seen");
  let fail = null;
  const { el, calls } = await openRule({
    getRule: async () => rule,
    putRuleOverrides: async (_id, body) => {
      if (fail) throw fail;
      const set = Object.keys(body).length > 0;
      rule = P(set ? "rule_tuned" : "rule_first_seen");
      return P(set ? "overrides_set" : "overrides_removed");
    },
  });
  let section = sectionOf(el, "Tuning");
  assert.match(textOf(section), /Override\s*None\. Alerts get the rule's own severity and dedup \(1d\)\./);
  findByText(section, "Override severity or dedup", "button").click();
  await tick(2);
  const dialog = overlays(document).querySelector(".modal");
  assert.match(textOf(dialog.querySelector('select[name="severity"]').querySelector("option")), /^The rule's own \(Low\)$/);
  dialog.querySelector('select[name="severity"]').value = "high";
  type(dialog.querySelector('input[name="dedup"]'), "soon");
  fail = apiError("detections", "override_invalid", 400);
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.match(textOf(dialog.querySelector('input[name="dedup"]').closest(".field").querySelector(".field-error")), /`dedup` must be a duration such as 30m, 6h or 7d/);
  assert.deepEqual(a11yProblems(document), []);
  fail = null;
  type(dialog.querySelector('input[name="dedup"]'), "2h");
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(calls("putRuleOverrides")[1].args, [RULE.id, { severity: "high", dedup: "2h" }]);
  assert.ok(said().some((text) => text.includes("Override saved.")));
  // The page is read again: the state line and the block say what replaces what.
  assert.match(textOf(el.querySelector(".detections-state")), /^Active High Overridden: the rule itself says Low\. Muted until /);
  section = sectionOf(el, "Tuning");
  assert.match(textOf(section), /Severity\s*High instead of Low\s*Dedup\s*2h instead of 1d\s*Set\s*by admin@example\.com/);
  assert.deepEqual(a11yProblems(document), []);

  findByText(section, "Remove", "button").click();
  await tick(8);
  assert.deepEqual(calls("putRuleOverrides")[2].args, [RULE.id, {}]);
  assert.match(textOf(sectionOf(el, "Tuning")), /Override\s*None\./);
});

test("maintenance windows: listed with their state, opened with a reason, ended after a confirmation", async () => {
  assert.deepEqual(tuning.windowBody({ duration: "4h", start: "", reason: " Planned. " }), { duration: "4h", reason: "Planned." });
  assert.deepEqual(tuning.windowBody({ duration: "1d", start: "2026-12-30T22:00:00Z", reason: "Later" }), { duration: "1d", reason: "Later", start: "2026-12-30T22:00:00Z" });
  let fail = apiError("detections", "window_invalid", 400);
  const asked = [];
  const { el, calls } = await openRule({
    getRule: async () => P("rule_tuned"),
    listRuleMaintenanceWindows: async (_id, query) => {
      asked.push(query);
      return query && query.ended ? P("windows_ended") : P("windows");
    },
    createRuleMaintenanceWindow: async () => {
      if (fail) throw fail;
      return P("window_created");
    },
    deleteRuleMaintenanceWindow: async () => P("window_ended"),
  });
  const section = () => sectionOf(el, "Tuning");
  const rows = () => section().querySelectorAll(".detections-window");
  assert.equal(rows().length, 2);
  assert.match(textOf(rows()[0]), /^Muted now .* to .*The identity provider is being moved\.\s*By admin@example\.com/);
  assert.match(textOf(rows()[1]), /^Scheduled .*Planned change of the audit log stream\./);
  assert.equal(asked[0], undefined, "ended windows are not asked for until they are wanted");

  findByText(section(), "Mute for a time", "button").click();
  await tick(2);
  const dialog = overlays(document).querySelector(".modal");
  assert.match(textOf(dialog), /still evaluated and what it finds is recorded, marked as muted\. No alert is opened and nothing is delivered\./);
  // The server's refusal goes under the field it names.
  type(dialog.querySelector('input[name="reason"]'), "-");
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.equal(calls("createRuleMaintenanceWindow").length, 1);
  assert.match(textOf(dialog.querySelector('input[name="reason"]').closest(".field").querySelector(".field-error")), /`reason` is required: say why alerts are not wanted then\./);
  fail = null;
  type(dialog.querySelector('input[name="reason"]'), "The identity provider is being moved.");
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(calls("createRuleMaintenanceWindow").slice(-1)[0].args, [RULE.id, { duration: "4h", reason: "The identity provider is being moved." }]);
  assert.ok(said().some((text) => /^Muted until /.test(text) || text.includes("Muted until ")), said().join(" | "));
  assert.deepEqual(a11yProblems(document), []);

  // End the one that is open now: asked first, then the window's id is sent.
  findByText(rows()[0], "End now", "button").click();
  await tick(2);
  const ask = overlays(document).querySelector(".modal");
  assert.match(textOf(ask), /End this window now\?.*What it found during the window stays muted\./);
  findByText(ask, "End now", "button").click();
  await tick(8);
  assert.deepEqual(calls("deleteRuleMaintenanceWindow")[0].args, [RULE.id, P("windows").items[0].id]);
  assert.ok(findByText(rows()[1], "Remove", "button"), "a window that has not started is removed, not ended");

  const box = section().querySelector('input[name="ended"]');
  box.checked = true;
  fire(box, "change");
  await tick(5);
  assert.deepEqual(asked[asked.length - 1], { ended: "true" });
  assert.match(textOf(rows()[0]), /^Ended /);
});

test("who may tune: an active rule needs rules:promote, a rule in staging only rules:write", async () => {
  const writer = me("analyst");
  writer.permissions = writer.permissions.concat(["rules:write"]);
  assert.equal(tuning.mayTune({ can: (p) => writer.permissions.includes(p) }, { status: "active" }), false);
  assert.equal(tuning.mayTune({ can: (p) => writer.permissions.includes(p) }, { status: "staging" }), true);
  const active = await openRule({ listRuleMaintenanceWindows: async () => P("windows") }, { me: writer });
  const section = sectionOf(active.el, "Tuning");
  assert.equal(Boolean(findByText(section, "Mute for a time", "button")), false);
  assert.equal(Boolean(findByText(section, "Override severity or dedup", "button")), false);
  assert.equal(Boolean(findByText(section, "End now", "button")), false);
  assert.match(textOf(section), /This rule is active: muting it or overriding its severity needs the permission rules:promote\./);
  const staging = await openRule({ getRule: async () => Object.assign({}, P("rule_first_seen"), { status: "staging" }) }, { me: writer });
  assert.ok(findByText(sectionOf(staging.el, "Tuning"), "Mute for a time", "button"));
  const reader = await openRule({}, { role: "reader" });
  assert.equal(Boolean(findByText(sectionOf(reader.el, "Tuning"), "Mute for a time", "button")), false);
  assert.doesNotMatch(textOf(sectionOf(reader.el, "Tuning")), /needs the permission/, "a reader is not told about a permission for something they were not about to do");
  assert.deepEqual(a11yProblems(document), []);
});

async function openChecks(api, options) {
  reset(document);
  const o = options || {};
  const ctx = await makeCtx({ path: "/detections", query: { tab: "backtest" }, me: me(o.role || "admin"), api });
  const out = backtest.backtestView(ctx, { pollMs: 5 });
  document.getElementById("app").appendChild(out.el);
  await tick(5);
  return { ctx, out, el: out.el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

test("one click checks the last 30 days against today's threat lists and says which rules are waiting", async () => {
  assert.deepEqual(backtest.threatIntelBody(), { selection: "threat_intel", start: "-30d", end: "now", wait_seconds: 5 });
  const INTEL = P("backtest_threat_intel");
  const t = await openChecks({ startRulesBacktest: async () => INTEL, listRulesBacktests: async () => P("backtests") });
  findByText(t.el, "Check the past 30 days against today's threat indicators", "button").click();
  await tick(8);
  assert.deepEqual(t.calls("startRulesBacktest")[0].args[0], { selection: "threat_intel", start: "-30d", end: "now", wait_seconds: 5 });
  const result = t.el.querySelector(".detections-backtest-result");
  assert.match(textOf(result), new RegExp("Checked the rules that read a threat list \\(" + INTEL.summary.threat_tables.join(", ") + "\\), against the lists as they are today\\."));
  assert.equal(INTEL.summary.rules_waiting > 0, true, "the demo has no threat list loaded");
  assert.match(textOf(result), /rules? (was|were) not evaluated because a list (it reads|they read) has no rows yet\. The row says which list\./);
  assert.match(textOf(result.querySelector("table")), /Not evaluated: the lookup table/);
  assert.equal(t.calls("listRulesBacktests").length, 2, "the list of earlier checks is read again when a check is over");
  assert.deepEqual(a11yProblems(document), []);
});

test("the checks the server keeps are listed; one opens again, and a running one can be stopped", async () => {
  const KEPT = P("backtests");
  const running = Object.assign({}, KEPT.items[1], { id: "bt_running", state: "running", rules_done: 1, finished_at: null });
  let page = Object.assign({}, KEPT, { items: [running].concat(KEPT.items), total: KEPT.total + 1 });
  const t = await openChecks({
    listRulesBacktests: async () => page,
    getRulesBacktest: async () => P("backtest_threat_intel"),
    cancelRulesBacktest: async () => {
      page = KEPT;
      return { cancelled: true };
    },
  });
  const earlier = t.el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === "Earlier checks");
  const rows = () => earlier.querySelectorAll("tbody tr");
  assert.equal(rows().length, 3);
  assert.match(textOf(rows()[0]), /Running/);
  assert.match(textOf(rows()[1]), /Threat indicators, 30 days\s*Done/);
  assert.match(textOf(rows()[2]), /7 days\s*Done/);
  assert.match(textOf(earlier), /The server keeps the last 50 checks, each for 7 days\./);
  assert.equal(backtest.checkWords({ request: { start: "2026-12-17T10:00:00Z", end: "2026-12-17T12:00:00Z", index: "main", open_alerts: true } }), "under a day, index main, opened alerts");
  assert.deepEqual(a11yProblems(document), []);

  findByText(rows()[1], "Show", "button").click();
  await tick(8);
  assert.equal(t.calls("getRulesBacktest")[0].args[0], KEPT.items[0].id);
  assert.equal(t.el.querySelector(".detections-backtest-result").getAttribute("data-job"), P("backtest_threat_intel").id);

  assert.equal(Boolean(findByText(rows()[1], "Stop", "button")), false, "a finished check has nothing to stop");
  findByText(rows()[0], "Stop", "button").click();
  await tick(8);
  assert.equal(t.calls("cancelRulesBacktest")[0].args[0], "bt_running");
  assert.equal(rows().length, 2, "the list is read again");

  // Nothing kept, and a failed read with a way to try again.
  const none = await openChecks({ listRulesBacktests: async () => ({ items: [], total: 0, next: null, kept: 50, kept_days: 7 }) });
  assert.match(textOf(none.el), /No earlier check is kept\. A check is kept for 7 days\./);
  let fails = true;
  const broken = await openChecks({ listRulesBacktests: async () => { if (fails) throw apiError("detections", "rules_forbidden", 403); return KEPT; } });
  assert.match(textOf(broken.el), /Could not load the earlier checks/);
  fails = false;
  findByText(broken.el, "Retry", "button").click();
  await tick(8);
  assert.equal(broken.el.querySelectorAll("tbody tr").length, KEPT.items.length);
  // Without rules:write there is no form, no one-click check and no list.
  const reader = await openChecks({}, { role: "reader" });
  assert.equal(Boolean(findByText(reader.el, "Check the past 30 days against today's threat indicators", "button")), false);
  assert.equal(reader.calls("listRulesBacktests").length, 0);
});
