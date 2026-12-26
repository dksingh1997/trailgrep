// pages/alerts under a limited data scope: an alert whose parts the server withheld
// (`redacted`, `redacted_note`) says so at the top and where each part would have been,
// the list does the same in its Entity column, and an alert or case that answers 404
// reads as "not found or not visible to your role". Also the Playbooks block of the
// alert page. The withheld alert is the captured one with the parts removed the way
// trailgrep.server.visibility removes them.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { payload, mount, overlays } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "alerts", "detail.js"));
const list = await import(join(WEB, "pages", "alerts", "list.js"));
const caseDetail = await import(join(WEB, "pages", "cases", "detail.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const ALERT = payload("alerts", "alert");
const NOTE = "Some details of this alert are hidden because your role hides fields the rule uses.";
const NO_RUNS = { items: [], total: 0, next: null };
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

// What the server sends when the caller's role masks every field the rule uses.
function withheldAlert(parts) {
  const out = JSON.parse(JSON.stringify(ALERT));
  if (parts.includes("title")) out.title = out.rule_name;
  if (parts.includes("group")) Object.assign(out, { group: {}, group_field: null, group_value: null, entities: [] });
  if (parts.includes("fields")) out.fields = [];
  if (parts.includes("runbook_url")) out.runbook_url = null;
  if (parts.includes("sample_events")) out.sample_events = parts.includes("no_events") ? [] : out.sample_events.map((event) => ({ _time: event._time, _type: event._type }));
  out.redacted = parts.filter((part) => part !== "no_events");
  out.redacted_note = NOTE;
  return out;
}

async function open(alert, options) {
  const api = { getAlert: async () => alert, getAgentStatus: async () => payload("alerts", "agent_status_off"), listAllPlaybookRuns: async () => NO_RUNS };
  const out = await mount(document, detail, Object.assign({ path: "/alerts/" + ALERT.id, params: { id: ALERT.id } }, options || {}, { api: Object.assign(api, (options && options.api) || {}) }));
  await tick(5);
  return out;
}

test("an alert with every part withheld shows the note and never a blank", async () => {
  const { el } = await open(withheldAlert(["sample_events", "no_events", "group", "title", "fields", "runbook_url"]));
  assert.equal(textOf(el.querySelector(".alerts-detail > .notice")), NOTE, "the server's sentence, at the top");
  assert.equal(textOf(el.querySelector("h1")), ALERT.rule_name);
  assert.match(textOf(el.querySelector(".alerts-kit-sub")), /own title is hidden by your role/);

  const why = sectionOf(el, "Why it fired");
  assert.match(textOf(why), /Hidden by your role The link to the runbook/);
  assert.equal(findByText(why, "Runbook", "a"), null);
  const values = sectionOf(el, "Grouped values");
  assert.ok(values, "the block stays, to say what is hidden");
  assert.equal(values.querySelectorAll(".alerts-withheld").length, 2, "the group values and the rule's fields");
  const events = sectionOf(el, "Matching events");
  assert.match(textOf(events), /Hidden by your role The events that matched\./);
  assert.doesNotMatch(textOf(events), /No sample events were kept/, "hidden is not the same as none");
  assert.match(textOf(sectionOf(el, "Entities involved")), /Hidden by your role Who or what this alert is about/);
  assert.doesNotMatch(textOf(sectionOf(el, "Entities involved")), /does not group by/);

  const playbooks = sectionOf(el, "Playbooks");
  assert.equal(findByText(playbooks, "Run a playbook", "button"), null, "the server refuses a run for an alert seen in part");
  assert.match(textOf(playbooks), /cannot be run for this alert from your account, because your role hides part of it/);
  assert.deepEqual(a11yProblems(document), []);
});

test("masked fields inside the sample events are named; what is not withheld is untouched", async () => {
  const { el } = await open(withheldAlert(["sample_events"]));
  assert.equal(textOf(el.querySelector(".alerts-detail > .notice")), NOTE);
  const events = sectionOf(el, "Matching events");
  assert.match(textOf(events), /Hidden by your role Some fields of these events\. The events are shown without them\./);
  assert.equal(events.querySelectorAll("details").length, 1, "the events are still listed");
  assert.equal(sectionOf(el, "Grouped values").querySelectorAll(".alerts-withheld").length, 0);
  assert.equal(textOf(el.querySelector("h1")), ALERT.title);
  assert.equal(el.querySelector(".alerts-kit-sub").hidden, true);
  assert.ok(findByText(sectionOf(el, "Why it fired"), "Runbook", "a"));

  const noNote = withheldAlert(["group"]);
  delete noNote.redacted_note;
  const fallback = await open(noNote);
  assert.match(textOf(fallback.el.querySelector(".alerts-detail > .notice")), /hidden because your role hides fields the rule uses/, "an older server sends the list without the sentence");
  assert.deepEqual(a11yProblems(document), []);
});

test("the queue says Hidden by your role in place of a withheld group value", async () => {
  const page = payload("alerts", "alerts");
  const first = page.items[0];
  Object.assign(first, { group: {}, group_value: null, entities: [], title: first.rule_name, redacted: ["group", "title"], redacted_note: NOTE });
  const { el } = await mount(document, list, { path: "/alerts", role: "analyst", api: { listAlerts: async () => page } });
  await tick(5);
  const row = el.querySelectorAll("tbody tr[data-index]").find((r) => r.querySelector("a.alerts-title").getAttribute("href") === "#/alerts/" + first.id);
  const cell = findByText(row, "Hidden by your role", "span");
  assert.ok(cell, "not a dash");
  assert.equal(cell.getAttribute("title"), NOTE);
  assert.equal(textOf(row.querySelector("a.alerts-title")), first.rule_name);
  assert.deepEqual(a11yProblems(document), []);
});

test("an alert or a case that answers 404 is not found or not visible to your role", async () => {
  const notFound = (message) => () => Promise.reject(errorFromResponse(404, { error: { code: "not_found", message } }, "GET", "/v1/alerts/x"));
  const a = await open(null, { api: { getAlert: notFound("No such alert.") } });
  assert.match(textOf(a.el.querySelector(".error-panel")), /This alert was not found, or it is not visible to your role/);
  assert.match(textOf(a.el.querySelector(".error-panel")), /No such alert\./, "the server's own message is printed");
  assert.match(textOf(a.el.querySelector(".error-panel")), /data scope/);
  assert.equal(sectionOf(a.el, "Playbooks"), null);

  const c = await mount(document, caseDetail, { path: "/alerts/cases/case_x", params: { id: "case_x" }, api: { getCase: notFound("no case with id 'case_x'") } });
  await tick(5);
  assert.match(textOf(c.el.querySelector(".error-panel")), /This case was not found, or it is not visible to your role/);
  assert.match(textOf(c.el.querySelector(".error-panel")), /no case with id 'case_x'/);
  assert.equal(findByText(c.el, "Back to cases", "a").getAttribute("href"), "#/alerts/cases");
  assert.deepEqual(a11yProblems(document), []);
});

test("the alert page lists the playbook runs for the alert and starts one with the alert filled in", async () => {
  const runs = fixture("GET_v1_playbook-runs.json");
  const sent = [];
  const api = {
    listAllPlaybookRuns: async (query) => { sent.push(["runs", query]); return runs; },
    listPlaybooks: async (query) => { sent.push(["playbooks", query]); return fixture("GET_v1_playbooks.json"); },
    listPlaybookActions: async () => fixture("GET_v1_playbooks_actions.json"),
    getPlaybookSettings: async () => fixture("GET_v1_playbooks_settings.json"),
    dryRunPlaybook: async (id, body) => { sent.push(["dry", id, body]); return fixture("POST_v1_playbooks_ID_dry-run.json"); },
    runPlaybook: async (id, body) => { sent.push(["run", id, body]); return fixture("POST_v1_playbooks_ID_run.json"); },
  };
  const { el } = await open(ALERT, { api });
  const block = sectionOf(el, "Playbooks");
  assert.deepEqual(sent[0], ["runs", { alert_id: ALERT.id, limit: 10 }]);
  assert.equal(block.querySelectorAll("li").length, runs.items.length);
  assert.equal(block.querySelector("li a").getAttribute("href"), "#/alerts/playbooks/runs/" + runs.items[0].id);
  assert.match(textOf(block.querySelector("li")), /Record the hand-over Waiting for approval/);

  fire(findByText(block, "Run a playbook", "button"), "click");
  await tick(5);
  let dialog = overlays(document).querySelector('[role="dialog"]');
  assert.deepEqual(sent[1], ["playbooks", { limit: 200, enabled: "true" }]);
  assert.equal(dialog.querySelectorAll(".playbooks-choice").length, 1, "a disabled playbook is not offered");
  fire(dialog.querySelector('button[aria-label="Choose Record the hand-over"]'), "click");
  await tick(5);
  dialog = overlays(document).querySelector('[role="dialog"]');
  assert.match(textOf(dialog.querySelector("h2")), /Run Record the hand-over/);
  assert.equal(dialog.querySelector('input[name="alert_id"]').value, ALERT.id);
  assert.match(textOf(dialog), /waits for approval/);
  type(dialog.querySelector('input[name="input.ticket"]'), "SEC-7");
  assert.deepEqual(a11yProblems(document), []);

  fire(findByText(dialog, "Dry run", "button"), "click");
  await tick(5);
  const handOver = fixture("GET_v1_playbooks.json").items.find((p) => p.name === "Record the hand-over").id;
  assert.deepEqual(sent.at(-1), ["dry", handOver, { alert_id: ALERT.id, input: { ticket: "SEC-7" } }]);
  assert.match(textOf(dialog.querySelector(".playbooks-dry")), /Nothing was sent/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(dialog, "Ask for the run", "button"), "click");
  await tick(5);
  assert.deepEqual(sent.at(-2), ["run", handOver, { alert_id: ALERT.id, input: { ticket: "SEC-7" } }]);
  assert.equal(sent.at(-1)[0], "runs", "the block reads the runs again");
  assert.equal(overlays(document).querySelector('[role="dialog"]'), null);

  const reader = await open(ALERT, { role: "reader", api });
  assert.equal(findByText(sectionOf(reader.el, "Playbooks"), "Run a playbook", "button"), null, "starting a run needs alerts:write");
  assert.deepEqual(a11yProblems(document), []);
});
