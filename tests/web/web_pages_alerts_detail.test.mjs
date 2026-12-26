// pages/alerts/detail: one alert. Why it fired, events, timeline, entities, related
// alerts, notes, status changes, the exception dialog and the AI analyst, for each role,
// over payloads captured from the server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, apiError, rejects, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "alerts", "detail.js"));
const parts = await import(join(WEB, "pages", "alerts", "parts.js"));

const P = (name) => payload("alerts", name);
const ALERT = P("alert");

async function open(api, options) {
  const base = { getAlert: async () => P("alert"), getAgentStatus: async () => P("agent_status_off"), listAllPlaybookRuns: async () => ({ items: [], total: 0, next: null }) };
  const out = await mount(document, detail, Object.assign({ path: "/alerts/" + ALERT.id, params: { id: ALERT.id }, api: Object.assign(base, api || {}) }, options || {}));
  await tick(5);
  return out;
}

const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

test("the alert page says why it fired and links to the rule, Search and the entity", async () => {
  let answer;
  const { el, ctx } = await open({ getAlert: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(P("alert"));
  await tick(5);
  assert.equal(ctx.calls[0].name, "getAlert");
  assert.equal(ctx.calls[0].args[0], ALERT.id);
  assert.equal(textOf(el.querySelector("h1")), ALERT.title);
  assert.match(textOf(el.querySelector(".alerts-state")), /^High Open Raised/);

  const why = sectionOf(el, "Why it fired");
  assert.match(textOf(why), /1 matching event in 5m for userIdentity\.arn = arn:aws:iam::111122223333:user\/alice\./);
  assert.equal(findByText(why, ALERT.rule_name, "a").getAttribute("href"), "#/detections/" + ALERT.rule_id);
  assert.equal(why.querySelector("pre").textContent, ALERT.why.query.trim(), "the rule's query, as text");
  const search = findByText(why, "Open in Search", "a").getAttribute("href");
  const params = new URLSearchParams(search.slice(search.indexOf("?") + 1));
  assert.equal(params.get("q"), ALERT.why.query.trim(), "Search opens with exactly the rule's query");
  assert.equal(params.get("start"), ALERT.window_start);
  assert.equal(params.get("end"), ALERT.window_end);
  assert.equal(findByText(why, "Runbook", "a").getAttribute("href"), "https://example.com/runbooks/iam-keys");
  assert.equal(findByText(why, "Runbook", "a").getAttribute("rel"), "noopener noreferrer");

  assert.match(textOf(sectionOf(el, "Grouped values")), /userIdentity\.arn.*arn:aws:iam::111122223333:user\/alice.*Source IP.*198\.51\.100\.4/);
  const events = sectionOf(el, "Matching events");
  assert.equal(events.querySelectorAll("details").length, 1);
  assert.match(textOf(events), /CreateAccessKey/);
  assert.match(textOf(events), /Showing 1 of 1/);

  const entity = sectionOf(el, "Entities involved").querySelector("a");
  assert.equal(entity.getAttribute("href"), "#/entities/user/" + encodeURIComponent("arn:aws:iam::111122223333:user/alice"));
  const related = sectionOf(el, "Related alerts");
  assert.equal(related.querySelector("a").getAttribute("href"), "#/alerts/" + ALERT.earlier[0].id);
  assert.equal(findByText(related, "All alerts of this rule", "a").getAttribute("href"), "#/alerts?status=all&rule=" + encodeURIComponent(ALERT.rule_id));
  assert.match(textOf(sectionOf(el, "Details")), /Status\s*Open.*Assignee\s*Nobody.*Not in a case/);
  assert.equal(findByText(el, "Alerts", "a").getAttribute("href"), "#/alerts", "the trail leads back to the queue");
  assert.ok(findByText(sectionOf(el, "Playbooks"), "Run a playbook", "button"), "someone who may change alerts may run a playbook for one");
  assert.match(textOf(sectionOf(el, "Playbooks")), /No playbook has been run for this alert/);
  assert.equal(el.querySelector(".alerts-detail > .notice"), null, "nothing is withheld, so nothing says so");
  assert.deepEqual(a11yProblems(document), []);
});

test("the timeline orders what the alert carries: events, raised, acknowledged, notes, closed", () => {
  const items = parts.timelineItems(P("alert_closed"));
  const times = items.map((i) => Date.parse(i.at));
  assert.deepEqual(times, times.slice().sort((a, b) => a - b));
  const text = items.map((i) => i.text);
  assert.equal(text[0], "Matching event");
  assert.ok(text.includes("Acknowledged"));
  assert.ok(text.some((t) => /^Closed as /.test(t)));
  assert.ok(items.some((i) => i.who === "analyst-user"));
});

test("a missing alert, a refused one and a failed load each say what to do", async () => {
  const a = await open({ getAlert: rejects("alerts", "alert_not_found") });
  assert.match(textOf(a.el), /This alert was not found, or it is not visible to your role/);
  assert.equal(findByText(a.el, "Back to alerts", "a").getAttribute("href"), "#/alerts");
  assert.deepEqual(a11yProblems(document), []);

  const b = await open({ getAlert: rejects("alerts", "alerts_forbidden") });
  assert.match(textOf(b.el), /Your role cannot see this alert/);
  assert.match(textOf(b.el), /alerts:read/);

  let fail = true;
  const c = await open({ getAlert: async () => { if (fail) throw Object.assign(new Error("Storage is busy."), { status: 500, code: "internal_error" }); return P("alert"); } });
  assert.match(textOf(c.el.querySelector(".error-panel")), /Could not load the alert.*Storage is busy\./);
  fail = false;
  fire(findByText(c.el, "Retry", "button"), "click");
  await tick(5);
  assert.equal(textOf(c.el.querySelector("h1")), ALERT.title);

  const d = await open({}, { role: "ingest" });
  assert.deepEqual(d.names(), [], "a role without alerts:read asks nothing");
  assert.match(textOf(d.el), /needs the permission alerts:read/);
});

test("what each role can do on an alert", async () => {
  const labels = (el) => el.querySelectorAll(".page-actions button").map(textOf);
  const reader = await open({}, { role: "reader" });
  assert.deepEqual(labels(reader.el), [], "a reader has no actions");
  assert.equal(reader.el.querySelector("form"), null, "and no note box");
  assert.equal(findByText(reader.el, "Create exception", "button"), null);
  assert.equal(sectionOf(reader.el, "Ask the analyst"), null, "the analyst needs agents:use");
  assert.equal(reader.calls("getAgentStatus").length, 0);
  assert.deepEqual(a11yProblems(document), []);

  const analyst = await open({}, { role: "analyst" });
  assert.deepEqual(labels(analyst.el), ["Acknowledge", "Assign to me", "Assign", "Close", "Add to case"]);
  assert.equal(findByText(analyst.el, "Create exception", "button"), null, "exceptions need rules:write");
  assert.ok(analyst.el.querySelector('textarea[name="note"]'));

  const admin = await open({});
  assert.ok(findByText(admin.el, "Create exception", "button"));
  assert.ok(sectionOf(admin.el, "Ask the analyst"));

  const closed = await open({ getAlert: async () => P("alert_closed") }, { role: "analyst" });
  assert.deepEqual(labels(closed.el).filter((l) => ["Acknowledge", "Close", "Reopen"].includes(l)), ["Reopen"]);
  assert.match(textOf(sectionOf(closed.el, "Details")), /Status\s*Closed\s*Resolution\s*False positive/);
});

test("acknowledge, close with a resolution and a note each send one PATCH and redraw", async () => {
  const sent = [];
  const answers = { acknowledged: P("alert_acknowledged"), closed: P("alert_closed") };
  const api = {
    updateAlert: async (id, body) => {
      sent.push([id, body]);
      if (body.verdict === "benign") throw apiError("alerts", "alert_change_invalid");
      if (body.note && !body.status) return P("alert_noted");
      return answers[body.status];
    },
  };
  const { el } = await open(api, { role: "analyst" });
  fire(findByText(el, "Acknowledge", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0], [ALERT.id, { status: "acknowledged" }]);
  assert.match(textOf(el.querySelector(".alerts-state")), /Acknowledged/);
  assert.equal(findByText(el, "Acknowledge", "button"), null, "an acknowledged alert is not acknowledged twice");
  assert.match(textOf(toasts(document)), /Acknowledged\./);

  const note = el.querySelector('textarea[name="note"]');
  fire(note.closest("form"), "submit");
  await tick(5);
  assert.match(textOf(note.closest(".field")), /This is required\./, "an empty note is not sent");
  assert.equal(sent.length, 1);
  note.value = "Looking at it.";
  fire(note.closest("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[1], [ALERT.id, { note: "Looking at it." }]);
  assert.match(textOf(sectionOf(el, "Notes")), /analyst-user.*Looking at it\./);
  assert.match(textOf(sectionOf(el, "Timeline")), /Note: Looking at it\. by analyst-user/);

  fire(findByText(el.querySelector(".page-actions"), "Close", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  const verdict = dialog.querySelector('select[name="verdict"]');
  verdict.value = "benign";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[2], [ALERT.id, { status: "closed", verdict: "benign" }]);
  assert.match(textOf(verdict.closest(".field").querySelector(".field-error")), /`verdict` must be one of/, "the refusal is shown beside the field it names");
  assert.deepEqual(a11yProblems(document), []);
  verdict.value = "true_positive";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(overlays(document).querySelector('[role="dialog"]'), null);
  assert.match(textOf(el.querySelector(".alerts-state")), /Closed/);
  assert.match(textOf(toasts(document)), /Closed as true positive\./);
  assert.ok(findByText(el, "Reopen", "button"));
});

test("a change the server refuses is reported and the page stays as it was", async () => {
  const { el } = await open({ updateAlert: rejects("alerts", "alert_change_forbidden") }, { role: "analyst" });
  fire(findByText(el, "Acknowledge", "button"), "click");
  await tick(5);
  assert.match(textOf(toasts(document).querySelector('[role="alert"]')), /Could not acknowledge the alert: Your role does not allow this/);
  assert.match(textOf(el.querySelector(".alerts-state")), /Open/);
  assert.ok(findByText(el, "Acknowledge", "button"));
});

test("create exception is filled from the alert's grouped value and sent to the rule", async () => {
  const sent = [];
  let refuse = true;
  const api = {
    createRuleException: async (ruleId, body) => {
      sent.push([ruleId, body]);
      if (refuse) throw apiError("detections", "exception_invalid");
      return payload("detections", "exception_created");
    },
  };
  const { el } = await open(api);
  fire(findByText(el, "Create exception", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  const filter = dialog.querySelector('input[name="filter"]');
  assert.equal(filter.value, 'userIdentity.arn="arn:aws:iam::111122223333:user/alice"');
  assert.match(textOf(dialog), /For the rule IAM access key created for another user\./);
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0, "a reason is required");
  dialog.querySelector('textarea[name="reason"]').value = "Alice rotates keys for the pipeline.";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], [ALERT.rule_id, { filter: filter.value, reason: "Alice rotates keys for the pipeline." }]);
  assert.match(textOf(filter.closest(".field").querySelector(".field-error")), /an exception is a filter/);
  refuse = false;
  const expires = dialog.querySelector('select[name="expires"]');
  expires.value = "30";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(sent[1][1].expires_at, /^\d{4}-\d\d-\d\dT/);
  assert.equal(overlays(document).querySelector('[role="dialog"]'), null);
  assert.match(textOf(toasts(document)), /Exception created/);
});

test("ask the analyst: offered when a model is set up, explained when it is not", async () => {
  const off = await open({});
  const offCard = sectionOf(off.el, "Ask the analyst");
  assert.match(textOf(offCard), /The AI analyst is not set up on this server\./);
  assert.match(textOf(offCard), /No API credential is configured/);
  assert.equal(findByText(offCard, "Triage this alert", "button"), null);
  assert.deepEqual(a11yProblems(document), []);

  const runs = [];
  const on = await open({ getAgentStatus: async () => P("agent_status_on"), triageAlert: async (id) => { runs.push(id); return P("agent_triage"); } });
  const card = sectionOf(on.el, "Ask the analyst");
  fire(findByText(card, "Triage this alert", "button"), "click");
  await tick(5);
  assert.deepEqual(runs, [ALERT.id]);
  assert.match(textOf(card), /Likely true positive Medium confidence/);
  assert.match(textOf(card), /bob created a key for deploy-bot from an address new to him\./);
  assert.match(textOf(card), /Findings\s*The key was created for another user\. \(evidence 2\)/);
  assert.match(textOf(card), /Next steps\s*Ask bob whether he made the key\./);
  assert.match(textOf(card), /Evidence \(2 tool calls\)/);
  assert.equal(on.calls("getAlert").length, 2, "the run wrote a note, so the alert is read again");
  assert.deepEqual(a11yProblems(document), []);

  const broken = await open({ getAgentStatus: async () => P("agent_status_on"), triageAlert: rejects("alerts", "agent_not_configured") });
  fire(findByText(broken.el, "Triage this alert", "button"), "click");
  await tick(5);
  assert.match(textOf(sectionOf(broken.el, "Ask the analyst")), /No API credential is configured/);

  const refused = await open({ getAgentStatus: rejects("alerts", "agent_forbidden") });
  assert.match(textOf(sectionOf(refused.el, "Ask the analyst")), /Your role cannot use the AI analyst\. It needs the permission agents:use\./);
});
