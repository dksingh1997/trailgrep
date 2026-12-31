// pages/detections: one rule (detail) and the rule editor (form and YAML over the same
// document, validation beside the field, tests, backtest, staging then promote,
// exceptions), over payloads captured from the server.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, apiError, rejects, me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "detections", "detail.js"));
const editor = await import(join(WEB, "pages", "detections", "editor.js"));
const model = await import(join(WEB, "pages", "detections", "model.js"));

const P = (name) => payload("detections", name);
const RULE = P("rule");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

function writer() {
  const who = me("analyst");
  who.permissions = who.permissions.concat(["rules:write"]);
  return who;
}

async function openRule(api, options) {
  const base = { getRule: async () => P("rule"), listRuleExceptions: async () => P("exceptions"), listRuleVersions: async () => P("versions"), listRuleMaintenanceWindows: async () => P("windows_none") };
  const out = await mount(document, detail, Object.assign({ path: "/detections/" + RULE.id, params: { id: RULE.id }, role: "detection_engineer", api: Object.assign(base, api || {}) }, options || {}));
  await tick(5);
  return out;
}

async function openEditor(api, options) {
  const base = { validateRule: async () => P("validate_ok") };
  const out = await mount(document, editor, Object.assign({ path: "/detections/new", role: "detection_engineer", api: Object.assign(base, api || {}) }, options || {}));
  await tick(5);
  return out;
}

function parseYaml(text) {
  const r = spawnSync("/usr/bin/python3", ["-c", "import sys, json, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))"], { input: text, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

test("the YAML the form writes is read back by the server's YAML reader as the same rule", () => {
  const doc = P("validate_ok").rule;
  assert.deepEqual(parseYaml(model.toYaml(doc)), doc);
  const odd = { id: "custom.odd", name: "yes", query: "a=1\n| stats count() by b\n", tags: [], nested: { "a b": [1, 2.5, true, null, "", " lead", "x: y", "# c", "12:30", "2026-12-20", "two\n\nparas", "tab\there", [], {}, [["n"]], { k: [{ a: 1, b: "t\n  more\n" }] }] } };
  assert.deepEqual(parseYaml(model.toYaml(odd)), odd, "quoting holds for values YAML would read as something else");
  assert.equal(model.toYaml({}), "{}\n");

  const values = model.formValues(doc);
  assert.equal(values.group_by, "userIdentity.arn");
  assert.equal(values.alert_title, doc.alert.title);
  const edited = model.applyForm(doc, Object.assign({}, values, { name: "Renamed", group_by: "a, b ,", tags: "", alert_runbook: "" }));
  assert.equal(edited.name, "Renamed");
  assert.deepEqual(edited.group_by, ["a", "b"]);
  assert.deepEqual(edited.tags, []);
  assert.deepEqual(edited.tests, doc.tests, "what the form does not show is kept");
  assert.deepEqual(edited.alert.fields, doc.alert.fields);
  assert.equal("runbook" in edited.alert, false);
  assert.deepEqual(Object.keys(edited).slice(0, 5), ["id", "name", "description", "severity", "status"], "the rule reads top to bottom");
  assert.equal(model.suggestId("Root login, no MFA!"), "custom.root-login-no-mfa");
  assert.equal(model.newRuleDoc({ query: "a=1" }).status, "staging");

  const sorted = model.sortErrors([{ field: "severity", message: "bad" }, { field: "alert.title", message: "missing" }, { field: "tests.0.expect", message: "odd" }, { field: null, message: "not YAML" }]);
  assert.deepEqual(Object.keys(sorted.byField), ["severity", "alert_title"]);
  assert.deepEqual(sorted.other.map((e) => e.message), ["odd", "not YAML"]);
  // Beside a field nothing names it, so a message that opens with a verb gets a subject.
  assert.equal(model.besideField("is required"), "This is required");
  assert.equal(model.besideField("must be one of info, low"), "This must be one of info, low");
  assert.equal(model.besideField("does not parse: expected a value"), "This does not parse: expected a value");
  assert.equal(model.besideField("a correlation rule reads detections and has no query"), "a correlation rule reads detections and has no query");
  assert.equal(model.besideField("`fields` and `scope` may name at most 4 fields together"), "`fields` and `scope` may name at most 4 fields together");
  assert.equal(model.besideField(null), "");
  assert.match(model.withStatus(RULE.yaml, "paused"), /^status: paused$/m);
  assert.equal(parseYaml(model.withStatus(RULE.yaml, "paused")).status, "paused");
});

test("the rule page shows what the rule looks for, its health, tests, exceptions and versions", async () => {
  let answer;
  const { el, ctx } = await openRule({ getRule: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  answer(P("rule"));
  await tick(5);
  assert.equal(ctx.calls[0].args[0], RULE.id);
  assert.equal(textOf(el.querySelector("h1")), RULE.name);
  assert.match(textOf(el.querySelector(".detections-state")), /^Active High/);
  assert.match(textOf(sectionOf(el, "Overview")), /Type\s*Event.*Schedule\s*every 1m.*Window\s*5m.*Grouped by\s*userIdentity\.arn.*Tactics\s*Persistence.*T1098\.001/);
  const q = sectionOf(el, "Query");
  assert.equal(q.querySelector("pre").textContent, RULE.query.trim());
  const href = findByText(q, "Open in Search", "a").getAttribute("href");
  assert.equal(new URLSearchParams(href.slice(href.indexOf("?") + 1)).get("q"), RULE.query.trim());
  const health = sectionOf(el, "Health");
  assert.match(textOf(health), /Running/);
  assert.match(textOf(health), /Errors, 24 hours\s*0.*Alerts, 7 days\s*6.*Alerts per day\s*0\.86.*False positives\s*0% of closed alerts/);
  assert.equal(findByText(health, "Alerts of this rule", "a").getAttribute("href"), "#/alerts?status=all&rule=" + RULE.id);
  assert.match(textOf(sectionOf(el, "Tests")), /fires when the target differs 1 event, expects 1 alert.*quiet when a user rotates their own key 1 event, expects no alert/);
  const exceptions = sectionOf(el, "Exceptions");
  assert.equal(exceptions.querySelectorAll(".detections-exception").length, 2);
  assert.match(textOf(exceptions), /userIdentity\.userName=deploy-bot.*The deploy pipeline rotates keys for service users\./);
  assert.equal(Boolean(sectionOf(el, "History")), false, "the versions are the history");
  assert.match(textOf(sectionOf(el, "Versions")), /Version 2\s*Current.*Changed by admin@example\.com.*Version 1.*Created by demo.*The server keeps the last 50 versions of a rule\./);
  assert.match(textOf(sectionOf(el, "Tuning")), /Override\s*None\. Alerts get the rule's own severity.*Maintenance windows\s*No maintenance window\. The rule opens an alert for everything it finds\./);
  assert.equal(sectionOf(el, "YAML").querySelector("pre").textContent, RULE.yaml);
  assert.deepEqual(el.querySelectorAll(".page-actions .btn").map(textOf), ["Edit", "Pause", "Delete"]);
  assert.equal(findByText(el, "Edit", "a").getAttribute("href"), "#/detections/" + RULE.id + "/edit");
  assert.deepEqual(a11yProblems(document), []);
});

test("the rule page by role, and when the rule cannot be loaded", async () => {
  const reader = await openRule({}, { role: "reader" });
  assert.deepEqual(reader.el.querySelectorAll(".page-actions .btn").map(textOf), []);
  assert.equal(findByText(reader.el, "Run tests", "button"), null);
  assert.match(textOf(sectionOf(reader.el, "Tests")), /Running tests needs the permission rules:write\./);
  assert.equal(findByText(reader.el, "Add exception", "button"), null);
  assert.equal(reader.el.querySelector('button[aria-label^="Remove the exception"]'), null);
  assert.deepEqual(a11yProblems(document), []);

  const w = await openRule({ getRule: async () => P("rule_staging") }, { me: writer() });
  assert.deepEqual(w.el.querySelectorAll(".page-actions .btn").map(textOf), ["Edit", "Delete"], "promoting needs rules:promote; a staging rule can be deleted with rules:write");
  const w2 = await openRule({}, { me: writer() });
  assert.deepEqual(w2.el.querySelectorAll(".page-actions .btn").map(textOf), ["Edit"], "an active rule is paused or deleted only with rules:promote");

  const missing = await openRule({ getRule: rejects("detections", "rule_not_found") });
  assert.match(textOf(missing.el), /There is no rule with this id/);
  assert.equal(findByText(missing.el, "Back to detections", "a").getAttribute("href"), "#/detections");
  const refused = await openRule({ getRule: rejects("detections", "rules_forbidden") });
  assert.match(textOf(refused.el), /Your role cannot see this rule/);
  const none = await openRule({}, { role: "ingest" });
  assert.deepEqual(none.names(), []);
  assert.match(textOf(none.el), /needs the permission rules:read/);
});

test("inline tests and a backtest run through the API and show their results", async () => {
  const sent = [];
  let pass = false;
  const api = {
    testRule: async (body) => { sent.push(["test", body]); return pass ? P("test_passed") : P("test_failed"); },
    backtestRule: async (id, body) => { sent.push(["backtest", id, body]); if (body.days === 30) throw apiError("detections", "backtest_invalid"); return P("backtest"); },
  };
  const { el } = await openRule(api);
  const tests = sectionOf(el, "Tests");
  fire(findByText(tests, "Run tests", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0], ["test", { id: RULE.id }]);
  assert.match(textOf(tests), /1 test fails/);
  assert.match(textOf(tests), /Failed fires when the target differs expected alert, got no alert\s*expected 1 alert\(s\), got 0/);
  pass = true;
  fire(findByText(tests, "Run tests", "button"), "click");
  await tick(5);
  assert.match(textOf(tests), /All 2 tests pass/);

  const back = sectionOf(el, "Backtest");
  fire(findByText(back, "Run backtest", "button"), "click");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["backtest", RULE.id, { days: 7 }]);
  assert.match(textOf(back), /3 alerts would have been raised between/);
  assert.ok(back.querySelector("figure svg"), "alerts per day are drawn as a chart");
  assert.match(textOf(back.querySelector(".chart-legend")), /Would alert.*Held back by dedup/);
  fire(findByText(back, "Table", "button"), "click");
  const table = back.querySelector(".chart-table-slot table");
  assert.equal(table.querySelectorAll("tbody tr").length, P("backtest").by_day.length, "the chart has a table view with a row per day");
  assert.ok(back.querySelector('table[aria-label="Sample of what would have been raised"]'));
  assert.deepEqual(a11yProblems(document), []);

  const days = back.querySelector('select[name="backtest_days"]');
  days.value = "30";
  fire(findByText(back, "Run backtest", "button"), "click");
  await tick(5);
  assert.match(textOf(back.querySelector(".error-panel")), /Could not run the backtest.*`start` must be a time/);
});

test("staging then promote: tests gate it, and a refusal names the failing test", async () => {
  const sent = [];
  let refuse = true;
  const api = {
    getRule: async () => P("rule_staging"),
    promoteRule: async (id) => { sent.push(id); if (refuse) throw apiError("detections", "promote_refused"); return P("promote"); },
  };
  const { el } = await openRule(api);
  assert.match(textOf(el.querySelector(".detections-state")), /Staging.*records what it would raise and alerts nobody/);
  fire(findByText(el, "Promote to active", "button"), "click");
  let dialog = overlays(document).querySelector('[role="dialog"]');
  assert.match(textOf(dialog), /Its inline tests run first/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(dialog, "Cancel", "button"), "click");
  await tick(5);
  assert.deepEqual(sent, [], "cancel promotes nothing");
  fire(findByText(el, "Promote to active", "button"), "click");
  fire(findByText(overlays(document), "Promote", "button"), "click");
  await tick(5);
  assert.deepEqual(sent, [RULE.id], "the rule named in the address is promoted");
  assert.match(textOf(toasts(document).querySelector('[role="alert"]')), /Not promoted: fires when the target differs \(expected 0 alert\(s\), got 1\)/);
  assert.match(textOf(el.querySelector(".detections-state")), /Staging/);
  refuse = false;
  fire(findByText(el, "Promote to active", "button"), "click");
  fire(findByText(overlays(document), "Promote", "button"), "click");
  await tick(5);
  assert.match(textOf(el.querySelector(".detections-state")), /^Active/);
  assert.match(textOf(toasts(document)), /Promoted\. The rule now raises alerts\. 2 tests passed\./);
  assert.equal(findByText(el, "Promote to active", "button"), null);
  dialog = overlays(document).querySelector('[role="dialog"]');
  assert.equal(dialog, null);
});

test("pause asks first and saves the rule's YAML with the new status; delete needs the id typed", async () => {
  const sent = [];
  const paused = Object.assign({}, P("rule"), { status: "paused" });
  const api = { updateRule: async (id, body) => { sent.push([id, body]); return paused; }, deleteRule: async (id) => { sent.push(["delete", id]); return P("rule_deleted"); } };
  const { el, ctx } = await openRule(api);
  fire(findByText(el, "Pause", "button"), "click");
  fire(findByText(overlays(document), "Pause", "button"), "click");
  await tick(5);
  assert.equal(sent[0][0], RULE.id);
  assert.match(sent[0][1].yaml, /^status: paused$/m);
  assert.equal(sent[0][1].yaml.replace("status: paused", "status: active"), RULE.yaml, "nothing else in the rule changes");
  assert.match(textOf(el.querySelector(".detections-state")), /^Paused/);
  assert.ok(findByText(el, "Resume", "button"));

  fire(findByText(el, "Delete", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  const confirm = dialog.querySelector('button[type="submit"]');
  assert.equal(confirm.disabled, true, "nothing is deleted until the id is typed");
  type(dialog.querySelector("input"), RULE.id);
  assert.equal(confirm.disabled, false);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["delete", RULE.id]);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/detections", query: {} });
});

test("exceptions are added through a dialog and removed after a confirmation", async () => {
  const sent = [];
  const api = {
    createRuleException: async (id, body) => { sent.push(["create", id, body]); return P("exception_created"); },
    deleteRuleException: async (id, eid) => { sent.push(["delete", id, eid]); return P("exception_deleted"); },
  };
  const { el, calls } = await openRule(api);
  const card = sectionOf(el, "Exceptions");
  fire(findByText(card, "Add exception", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  dialog.querySelector('input[name="filter"]').value = "userIdentity.userName=deploy-bot";
  dialog.querySelector('textarea[name="reason"]').value = "Pipeline rotation.";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["create", RULE.id, { filter: "userIdentity.userName=deploy-bot", reason: "Pipeline rotation." }]);
  assert.equal(calls("listRuleExceptions").length, 2, "the list is read again");

  const first = P("exceptions").items[0];
  fire(sectionOf(el, "Exceptions").querySelector('button[aria-label="Remove the exception ' + first.filter + '"]'), "click");
  assert.match(textOf(overlays(document)), /will raise alerts for this rule again/);
  fire(findByText(overlays(document), "Remove", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[1], ["delete", RULE.id, first.id]);
  assert.match(textOf(toasts(document)), /Exception removed\./);

  const empty = await openRule({ listRuleExceptions: async () => P("exceptions_empty") });
  assert.match(textOf(sectionOf(empty.el, "Exceptions")), /No exceptions\. Every event that matches the rule raises its alert\./);
});

test("the editor: the form writes the YAML, and validation sits beside the field", async () => {
  const seen = [];
  let answer = P("validate_ok");
  const { el, ctx } = await openEditor({ validateRule: async (body) => { seen.push(body); return answer; } });
  assert.equal(textOf(el.querySelector("h1")), "New rule");
  assert.equal(el.querySelector('[role="group"][aria-label="Edit as"] button[aria-pressed="true"]').textContent, "Form");
  assert.deepEqual(a11yProblems(document), []);
  type(el.querySelector('input[name="name"]'), "Root login without MFA");
  assert.equal(el.querySelector('input[name="id"]').value, "custom.root-login-without-mfa", "the id is suggested from the name");
  const q = el.querySelector(".detections-query-field textarea");
  type(q, "eventName=ConsoleLogin\n| where mfa != \"Yes\"");
  type(el.querySelector('input[name="group_by"]'), "userIdentity.arn, sourceIPAddress");
  assert.equal(seen.length, 0, "validation waits until typing pauses");
  await tick(450);
  assert.equal(seen.length, 1);
  const sent = parseYaml(seen[0].yaml);
  assert.equal(sent.name, "Root login without MFA");
  assert.equal(sent.id, "custom.root-login-without-mfa");
  assert.equal(sent.query, "eventName=ConsoleLogin\n| where mfa != \"Yes\"");
  assert.deepEqual(sent.group_by, ["userIdentity.arn", "sourceIPAddress"]);
  assert.equal(sent.status, "staging", "a new rule starts in staging");
  assert.match(textOf(el.querySelector(".detections-plan")), /Valid\. Evaluated as events arrive \(stream shape: filter, per-event where\)\./);
  assert.match(textOf(el.querySelector(".detections-problems")), /sinks: There is no sink named secops-slack/, "warnings are shown");

  answer = P("validate_bad_severity");
  const severity = el.querySelector('select[name="severity"]');
  severity.value = "high";
  fire(severity, "change");
  await tick(450);
  assert.match(textOf(severity.closest(".field").querySelector(".field-error")), /This must be one of info, low, medium, high, critical/);
  assert.equal(severity.getAttribute("aria-invalid"), "true");
  answer = P("validate_bad_query");
  type(q, "eventName= | x");
  await tick(450);
  assert.match(textOf(el.querySelector(".detections-query-field .qe-error")), /expected a value after `=`/);
  assert.equal(severity.closest(".field").querySelector(".field-error").hasAttribute("hidden"), true, "a fixed field loses its message");
  assert.deepEqual(a11yProblems(document), []);
  assert.equal(ctx.navigations.length, 0);
});

test("the editor: YAML and form are two views of one rule", async () => {
  let answer = P("validate_ok");
  const seen = [];
  const { el, ctx } = await openEditor({ validateRule: async (body) => { seen.push(body.yaml); return answer; } });
  type(el.querySelector('input[name="name"]'), "First name");
  fire(findByText(el, "YAML", "button"), "click");
  await tick(5);
  const box = el.querySelector('textarea[name="yaml"]');
  assert.equal(box.closest(".detections-yaml").hasAttribute("hidden"), false);
  assert.equal(el.querySelector(".detections-form").hasAttribute("hidden"), true);
  assert.match(box.value, /^id: custom\.first-name\nname: First name\n/, "the YAML holds what the form held");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { view: "yaml" }, push: false });

  // Broken YAML: the form stays shut and the problem is listed.
  answer = P("validate_bad_yaml");
  type(box, "id: [unclosed");
  fire(findByText(el, "Form", "button"), "click");
  await tick(5);
  assert.equal(el.querySelector(".detections-form").hasAttribute("hidden"), true);
  assert.equal(el.querySelector('[aria-label="Edit as"] button[aria-pressed="true"]').textContent, "YAML");
  assert.match(textOf(el.querySelector(".detections-problems")), /The form opens once the YAML is a valid rule/);
  assert.match(textOf(el.querySelector(".detections-problems")), /The rule is not valid YAML/);

  // Valid YAML: the form is filled from what the server parsed.
  answer = P("validate_ok");
  type(box, P("validate_yaml") && P("rule").yaml);
  fire(findByText(el, "Form", "button"), "click");
  await tick(5);
  assert.equal(seen.at(-1), P("rule").yaml);
  assert.equal(el.querySelector(".detections-form").hasAttribute("hidden"), false);
  assert.equal(el.querySelector('input[name="name"]').value, "IAM access key created for another user");
  assert.equal(el.querySelector('input[name="group_by"]').value, "userIdentity.arn");
  assert.equal(el.querySelector('input[name="alert_runbook"]').value, "https://example.com/runbooks/iam-keys");
  // A form edit keeps the tests the form does not show.
  type(el.querySelector('input[name="dedup"]'), "2h");
  fire(findByText(el, "YAML", "button"), "click");
  await tick(5);
  const now = parseYaml(el.querySelector('textarea[name="yaml"]').value);
  assert.equal(now.dedup, "2h");
  assert.deepEqual(now.tests, P("validate_ok").rule.tests);
  assert.deepEqual(a11yProblems(document), []);
});

test("the editor saves to staging, shows a refusal beside the field, and runs tests on the unsaved text", async () => {
  const sent = [];
  let refuse = true;
  const api = {
    createRule: async (body) => { sent.push(["create", body]); if (refuse) throw apiError("detections", "rule_invalid"); return P("rule_created_without_promote"); },
    testRule: async (body) => { sent.push(["test", body]); return P("test_passed"); },
    backtestRule: async (id, body) => { sent.push(["backtest", id, body]); return P("backtest_unsaved"); },
  };
  const { el, ctx } = await openEditor(api, { me: writer(), query: { query: "eventName=CreateAccessKey", from: "search", start: "-24h", end: "now" } });
  assert.match(textOf(el), /Started from your search/);
  assert.equal(el.querySelector(".detections-query-field textarea").value, "eventName=CreateAccessKey", "the query from Search is filled in");
  type(el.querySelector('input[name="name"]'), "Key created");
  fire(findByText(el, "Save to staging", "button"), "click");
  await tick(5);
  assert.equal(parseYaml(sent[0][1].yaml).name, "Key created");
  assert.match(textOf(el.querySelector('select[name="severity"]').closest(".field").querySelector(".field-error")), /must be one of info, low, medium, high, critical/);
  assert.match(textOf(toasts(document).querySelector('[role="alert"]')), /Not saved: the rule has problems/);
  assert.equal(ctx.navigations.filter((n) => n.kind === "navigate").length, 0);

  fire(findByText(el, "Run tests", "button"), "click");
  await tick(5);
  assert.deepEqual(Object.keys(sent[1][1]), ["yaml"], "tests run on the text in the editor");
  fire(findByText(el, "Run backtest", "button"), "click");
  await tick(5);
  assert.equal(sent[2][1], "custom.key-created");
  assert.equal(sent[2][2].days, 7);
  assert.equal(sent[2][2].rule, sent[1][1].yaml, "and so does the backtest");

  refuse = false;
  fire(findByText(el, "Save to staging", "button"), "click");
  await tick(5);
  assert.match(textOf(toasts(document)), /Saved in staging\. Saved in staging\. Making a rule active needs the permission rules:promote\./);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/detections/aws.iam.key-created-copy", query: {} });
});

test("editing a saved rule loads it, keeps its id fixed and saves with PUT", async () => {
  const sent = [];
  const api = { getRule: async () => P("rule"), updateRule: async (id, body) => { sent.push([id, body]); return P("rule"); } };
  const { el, ctx, names } = await openEditor(api, { path: "/detections/" + RULE.id + "/edit", params: { id: RULE.id } });
  assert.deepEqual(names(), ["getRule", "validateRule"]);
  assert.equal(textOf(el.querySelector("h1")), "Edit " + RULE.name);
  const id = el.querySelector('input[name="id"]');
  assert.equal(id.value, RULE.id);
  assert.equal(id.hasAttribute("readonly"), true);
  assert.equal(el.querySelector('select[name="severity"]').value, "high");
  assert.equal(findByText(el, "Cancel", "a").getAttribute("href"), "#/detections/" + RULE.id);
  fire(findByText(el, "Save changes", "button"), "click");
  await tick(5);
  assert.deepEqual(sent, [[RULE.id, { yaml: RULE.yaml }]], "an untouched rule is sent back exactly as it was read");
  assert.equal(ctx.navigations.at(-1).path, "/detections/" + RULE.id);
  assert.deepEqual(a11yProblems(document), []);

  const refused = await openEditor({}, { role: "analyst" });
  assert.deepEqual(refused.names(), []);
  assert.match(textOf(refused.el), /Your role cannot create detection rules/);
  assert.match(textOf(refused.el), /rules:write/);
  const missing = await openEditor({ getRule: rejects("detections", "rule_not_found") }, { params: { id: "nope" } });
  assert.match(textOf(missing.el), /There is no rule with this id/);
});
