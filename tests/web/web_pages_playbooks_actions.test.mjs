// pages/playbooks and the action catalogue (GET /v1/playbooks/actions): the editor draws
// any action the server lists, with no action known by name; each action says what it
// changes and how to undo it; a dry run shows every step and is offered for a disabled
// playbook; a run shows the tickets its steps opened.
//
// The payloads are written here in the shape the server answers (Action.describe(),
// RespondService.view/dry_run/run_view in src/trailgrep/respond), not read from web/mock.
// The Acme actions do not exist on any server: that is the point.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, key, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { mount, overlays } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "playbooks", "detail.js"));
const runPage = await import(join(WEB, "pages", "playbooks", "run.js"));
const editor = await import(join(WEB, "pages", "playbooks", "editor.js"));
const model = await import(join(WEB, "pages", "playbooks", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const param = (name, kind, required, help, more) => Object.assign({ name, kind, required, secret: kind === "secret", help }, more || {});
const action = (name, label, risk, about, more) => Object.assign({ name, label, risk, requires_approval: risk === "high", idempotent: false, about, needs_alert: false, undo: null, outputs: [], params: [] }, more || {});
const FREEZE = action("acme.widget.freeze", "Acme: freeze a widget", "high", "Freezes a widget in Acme so that nobody can change it.", {
  idempotent: true,
  undo: "acme.widget.thaw",
  outputs: ["widget_id", "frozen_at"],
  params: [
    param("host", "host", true, "your Acme host name"),
    param("api_key", "secret", true, "an API key that may freeze widgets"),
    param("widget", "template", true, "the widget, for example {{ input.widget }}"),
    param("mode", "choice", false, "how hard to freeze", { choices: ["soft", "hard"], default: "soft" }),
    param("minutes", "int", false, "thaw by itself after this many minutes"),
    param("notify_owner", "bool", false, "tell the owner of the widget"),
    param("labels", "strings", false, "labels to put on the widget"),
    param("extra", "json", false, "more fields for the request"),
  ],
});
const ACTIONS = {
  items: [
    action("acme.widget.flag", "Acme: flag a widget", "low", "Puts a flag on a widget.", { undo: "acme.widget.unflag", params: [param("widget", "template", true, "the widget")] }),
    FREEZE,
    action("acme.widget.thaw", "Acme: thaw a widget", "high", "Lets a frozen widget be changed again.", { undo: "acme.widget.freeze", outputs: ["widget_id"], params: FREEZE.params.slice(0, 3) }),
    action("add_alert_note", "Add a note to the alert", "low", "Adds a note to the thread of the alert the run is for.", { needs_alert: true, params: [param("note", "template", true, "the text of the note")] }),
    action("jira.create_issue", "Jira: create an issue", "low", "Creates an issue in a Jira project and gives its key and address back to the run.", {
      outputs: ["key", "url", "id"],
      params: [param("base_url", "text", true, "your Jira address, such as https://example.atlassian.net"), param("project", "text", true, "the project key, such as SEC"), param("api_token", "secret", true, "an API token, or a personal access token"), param("summary", "template", true, "the title of the issue")],
    }),
  ],
  total: 5,
  next: null,
};
const MARKER = { redacted: "********", has_secret: true, source: "inline" };
// GET /v1/playbooks/{id}: disabled, two approvers, a step that changes another system.
const DRAFT = {
  name: "Freeze the widget",
  description: "Freezes the widget named when the run is asked for and opens a ticket.",
  trigger: "manual",
  steps: [
    { id: "freeze", action: "acme.widget.freeze", params: { host: "acme.example.com", api_key: MARKER, widget: "{{ input.widget }}", mode: "soft" }, name: "Freeze it", timeout_seconds: 15, requires_approval: true, label: "Acme: freeze a widget", risk: "high", idempotent: true },
    { id: "ticket", action: "jira.create_issue", params: { base_url: "https://example.atlassian.net", project: "SEC", api_token: MARKER, summary: "Widget {{ steps.freeze.widget_id }} is frozen" }, name: "Open a ticket", timeout_seconds: 15, requires_approval: false, label: "Jira: create an issue", risk: "low", idempotent: false },
  ],
  enabled: false,
  max_runs_per_hour: 20,
  approvals_required: 2,
  requires_approval: true,
  updated_by: "dana",
  saved_at: "2026-12-21T12:00:00.000000Z",
  id: "pb_0009",
  version: 4,
  created_at: "2026-12-21T11:00:00.000000Z",
  updated_at: "2026-12-21T12:00:00.000000Z",
  runs_30d: 0,
};
const request = (method, url, body, more) => Object.assign({ method, url, headers: { Authorization: "[redacted]", Accept: "application/json", "Content-Type": "application/json", "User-Agent": "trailgrep-respond/1" }, body, body_bytes: body.length, sent: false }, more || {});
const stepOf = (step, name, actionName, risk, status, more) => Object.assign({ step, name, action: actionName, risk, requires_approval: risk === "high", idempotent: false, idempotency_key: null, status, attempts: 0, started_at: null, finished_at: null, summary: "", requests: [], detail: {}, error: null }, more || {});
// POST /v1/playbooks/{id}/dry-run: the first step can be built, the second cannot.
const DRY = {
  dry_run: true,
  playbook_id: DRAFT.id,
  playbook_name: DRAFT.name,
  playbook_version: DRAFT.version,
  alert_id: null,
  input: { widget: "w-17" },
  ok: false,
  requires_approval: true,
  respond_enabled: true,
  playbook_enabled: false,
  steps: [
    stepOf("freeze", "Freeze it", "acme.widget.freeze", "high", "ready", { idempotent: true, summary: "Freeze the Acme widget w-17", requests: [request("POST", "https://acme.example.com/widgets/w-17/freeze", '{"mode": "soft"}')], detail: { widget_id: "w-17" } }),
    stepOf("ticket", "Open a ticket", "jira.create_issue", "low", "error", { error: "`summary` is empty for this run. Its template is 'Widget {{ steps.freeze.widget_id }} is frozen'; check that the alert or the input has that value." }),
  ],
};
const STAMP = "2026-12-21T12:00:00.000000Z";
const done = (more) => Object.assign({ attempts: 1, started_at: STAMP, finished_at: STAMP }, more);
// GET /v1/playbook-runs/{id}: three tickets (one with no address, one with an address
// that is not a web address), a step that can be undone, and one that never ran.
const RUN = {
  playbook_id: DRAFT.id,
  playbook_name: DRAFT.name,
  playbook_version: 4,
  status: "failed",
  trigger: "manual",
  requested_by: "tomas",
  requester: { kind: "user", id: "usr_0007", user_id: "usr_0007", key_id: null, name: "tomas", behind: ["usr_0007"] },
  requested_at: STAMP,
  time: STAMP,
  touched_at: STAMP,
  alert_id: null,
  alert: null,
  input: { widget: "w-17" },
  requires_approval: false,
  approvals_required: 1,
  approvals: [],
  started_at: STAMP,
  finished_at: STAMP,
  error: "Step again (acme.widget.freeze) failed: Acme answered 500: no details",
  steps: [
    stepOf("ticket", "Open a ticket", "jira.create_issue", "low", "succeeded", done({ idempotency_key: "f54ae5b3fbc382732f0ff08039a87bcb", summary: "Create a Jira issue in SEC: Widget w-17", requests: [request("POST", "https://example.atlassian.net/rest/api/2/issue", '{"fields": {"summary": "Widget w-17"}}', { sent: true, status: 201 })], detail: { key: "SEC-24", url: "https://example.atlassian.net/browse/SEC-24", id: "10024", project: "SEC" } })),
    stepOf("issue", null, "github.create_issue", "low", "succeeded", done({ summary: "Create a GitHub issue in example/repo: Widget w-17", detail: { key: "example/repo#7", url: null, id: "9001", number: 7, repository: "example/repo" } })),
    stepOf("odd", null, "pagerduty.create_incident", "low", "succeeded", done({ summary: "Open a PagerDuty incident", detail: { key: "#1234", url: "javascript:alert(1)", id: "PABC123", service_id: "PWIXJZS" } })),
    stepOf("freeze", "Freeze it", "acme.widget.freeze", "high", "succeeded", done({ idempotent: true, summary: "Freeze the Acme widget w-17", detail: { widget_id: "w-17", frozen_at: STAMP } })),
    stepOf("again", null, "acme.widget.freeze", "high", "failed", done({ idempotent: true, attempts: 3, error: "Acme answered 500: no details" })),
    stepOf("last", null, "acme.widget.freeze", "high", "skipped", { idempotent: true }),
  ],
  id: "run_0042",
  run_id: "run_0042",
  version: 9,
  updated_at: STAMP,
  finished: true,
  approvals_remaining: 0,
  expires_at: null,
};
const SETTINGS = { enabled: true, reason: null, changed_by: null, changed_at: null, approval_expiry_hours: 168, waiting_for_approval: 0 };
const NONE = { items: [], total: 0, next: null };

const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const dialogOf = () => overlays(document).querySelector('[role="dialog"]');
const fail = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "POST", "/v1/playbooks"));

async function openEditor(api, options) {
  const base = { listPlaybookActions: async () => ACTIONS, getPlaybook: async () => DRAFT };
  const out = await mount(document, editor, Object.assign({ path: "/alerts/playbooks/new" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

async function openDetail(api, options) {
  const base = { getPlaybook: async () => DRAFT, listPlaybookActions: async () => ACTIONS, getPlaybookSettings: async () => SETTINGS, listPlaybookRuns: async () => NONE };
  const out = await mount(document, detail, Object.assign({ path: "/alerts/playbooks/" + DRAFT.id, params: { id: DRAFT.id } }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

async function openRun(api, options) {
  const base = { getPlaybookRun: async () => RUN, listPlaybookActions: async () => ACTIONS };
  const out = await mount(document, runPage, Object.assign({ path: "/alerts/playbooks/runs/" + RUN.id, params: { id: RUN.id } }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

test("no action is known to the playbook pages by name", () => {
  const names = fixture("GET_v1_playbooks_actions.json").items.map((item) => item.name).concat(ACTIONS.items.map((item) => item.name));
  assert.ok(names.length > ACTIONS.items.length, "the catalogue of the server is read");
  const dir = join(WEB, "pages", "playbooks");
  const files = readdirSync(dir).filter((name) => name.endsWith(".js"));
  assert.ok(files.includes("editor.js") && files.includes("facts.js"));
  for (const file of files) {
    const source = readFileSync(join(dir, file), "utf8");
    for (const name of names) {
      const quoted = new RegExp("[\"'`]" + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "[\"'`]");
      assert.equal(quoted.test(source), false, file + " names the action " + name);
    }
  }
});

test("the editor offers every action of the catalogue and draws the form of one it has never heard of", async () => {
  const sent = [];
  let answer = async (body) => Object.assign({ id: "pb_new", version: 1 }, body);
  const { el, ctx } = await openEditor({ createPlaybook: (body) => { sent.push(body); return answer(body); } });
  const pick = el.querySelector('select[name="steps.0.action"]');
  assert.deepEqual(pick.querySelectorAll("option").map((o) => [o.value, textOf(o)]), ACTIONS.items.map((a) => [a.name, a.label + (a.risk === "high" ? " (high risk)" : "")]));
  // The first step starts with the first action of the catalogue, whatever it is.
  assert.equal(pick.value, "acme.widget.flag");
  let step = el.querySelector(".playbooks-editor-step");
  assert.match(textOf(step), /What it does: Puts a flag on a widget\./);
  assert.match(textOf(step), /To undo it: run the action acme\.widget\.unflag\./, "an undoing action the catalogue does not list is named as it came");
  assert.doesNotMatch(textOf(step), /Gives back/);

  pick.value = "acme.widget.freeze";
  fire(pick, "change");
  step = el.querySelector(".playbooks-editor-step");
  assert.deepEqual(step.querySelectorAll("input, textarea, select").map((c) => c.getAttribute("name")), [
    "steps.0.action", "steps.0.name", "steps.0.params.host", "steps.0.params.api_key", "steps.0.params.widget", "steps.0.params.mode",
    "steps.0.params.minutes", "steps.0.params.notify_owner", "steps.0.params.labels", "steps.0.params.extra", "steps.0.timeout_seconds",
  ]);
  assert.match(textOf(step), /High risk/);
  assert.match(textOf(step), /What it changes: Freezes a widget in Acme so that nobody can change it\./);
  assert.match(textOf(step), /To undo it: run Acme: thaw a widget \(acme\.widget\.thaw\)\./);
  assert.match(textOf(step), /Gives back: widget id and frozen at\. A later step can use them, for example \{\{ steps\.step-1\.widget_id \}\}\./);
  assert.match(textOf(step), /Always waits for approval/);
  assert.equal(step.querySelector('select[name="steps.0.params.mode"]').value, "soft", "the default of the catalogue");
  assert.equal(step.querySelector('input[name="steps.0.params.api_key"]').getAttribute("type"), "password");
  assert.match(textOf(step.querySelector('input[name="steps.0.params.host"]').closest(".field")), /Your Acme host name\./);
  assert.deepEqual(a11yProblems(document), []);

  type(el.querySelector('input[name="name"]'), "Freeze a widget");
  type(step.querySelector('input[name="steps.0.params.host"]'), "acme.example.com");
  type(step.querySelector('input[name="steps.0.params.api_key"]'), "acme-key-0001");
  type(step.querySelector('textarea[name="steps.0.params.widget"]'), "{{ input.widget }}");
  type(step.querySelector('input[name="steps.0.params.minutes"]'), "30");
  const tell = step.querySelector('input[name="steps.0.params.notify_owner"]');
  tell.checked = true;
  fire(tell, "change");
  type(step.querySelector('input[name="steps.0.params.labels"]'), "frozen, soc");
  type(step.querySelector('textarea[name="steps.0.params.extra"]'), '{"reason": "{{ alert.title }}"}');
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], {
    name: "Freeze a widget",
    description: "",
    trigger: "manual",
    enabled: true,
    max_runs_per_hour: 20,
    steps: [{ action: "acme.widget.freeze", params: { host: "acme.example.com", api_key: "acme-key-0001", widget: "{{ input.widget }}", mode: "soft", minutes: 30, notify_owner: true, labels: ["frozen", "soc"], extra: { reason: "{{ alert.title }}" } }, timeout_seconds: 15 }],
  });
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/playbooks/pb_new", query: {} });

  // The server's refusal of a setting lands under that setting, in its words.
  const refusal = "steps.0.params.host must be a host name such as example.okta.com, without https:// and without a path";
  answer = fail(400, "invalid_resource", refusal, { field: "steps.0.params.host" });
  const host = step.querySelector('input[name="steps.0.params.host"]');
  type(host, "https://acme.example.com/");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(textOf(host.closest(".field").querySelector(".field-error")), refusal);
  assert.deepEqual(a11yProblems(document), []);
});

test("the editor keeps how many approvals a playbook needs, and says when the number is wrong", async () => {
  const sent = [];
  let answer = async (id, body) => Object.assign({}, DRAFT, body);
  const { el } = await openEditor({ updatePlaybook: (id, body) => { sent.push(body); return answer(id, body); } }, { path: "/alerts/playbooks/" + DRAFT.id + "/edit", params: { id: DRAFT.id } });
  const approvals = el.querySelector('input[name="approvals_required"]');
  assert.equal(approvals.value, "2");
  assert.match(textOf(el.querySelector(".playbooks-editor-step")), /\{\{ steps\.freeze\.widget_id \}\}/, "a stored step is named by its own id");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent[0].approvals_required, 2, "saving does not put a two-approver playbook back to one");
  assert.equal(sent[0].version, DRAFT.version);

  type(approvals, "9");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 1, "nothing is sent");
  assert.match(textOf(approvals.closest(".field").querySelector(".field-error")), /Write a whole number from 1 to 5\./);

  type(approvals, "1");
  answer = fail(400, "invalid_resource", "approvals_required must be a whole number from 1 to 5", { field: "approvals_required" });
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal("approvals_required" in sent[1], false, "one approval is the server's own default");
  assert.equal(textOf(approvals.closest(".field").querySelector(".field-error")), "approvals_required must be a whole number from 1 to 5");
  assert.deepEqual(a11yProblems(document), []);
});

test("a playbook says for each step what it changes, how to undo it and what it gives back", async () => {
  const { el } = await openDetail();
  const steps = sectionOf(el, "Steps").querySelectorAll(".playbooks-step");
  assert.match(textOf(steps[0]), /1\. Freeze it\s*High risk\s*Waits for approval/);
  assert.match(textOf(steps[0]), /What it changes: Freezes a widget in Acme so that nobody can change it\./);
  assert.match(textOf(steps[0]), /To undo it: run Acme: thaw a widget \(acme\.widget\.thaw\)\./);
  assert.match(textOf(steps[0]), /Gives back: widget id and frozen at\..*\{\{ steps\.freeze\.widget_id \}\}/);
  assert.match(textOf(steps[1]), /What it does: Creates an issue in a Jira project and gives its key and address back to the run\./);
  assert.doesNotMatch(textOf(steps[1]), /To undo it/, "nothing is said about undoing when the catalogue says nothing");
  assert.match(textOf(steps[1]), /Gives back: key, url and id\..*\{\{ steps\.ticket\.key \}\}/);
  assert.match(textOf(sectionOf(el, "When it runs")), /until 2 different people, none of them the requester, approve it/);
  assert.doesNotMatch(textOf(el), /\*{4}/, "a stored secret is never printed");
  assert.deepEqual(a11yProblems(document), []);

  // An action the catalogue no longer has: the step is shown without those lines.
  const gone = await openDetail({ listPlaybookActions: async () => NONE });
  assert.equal(sectionOf(gone.el, "Steps").querySelectorAll(".playbooks-step").length, 2);
  assert.doesNotMatch(textOf(gone.el), /What it changes|To undo it/);
});

test("a dry run is offered for a disabled playbook and shows every step: what it would send, what stops it, how to undo it", async () => {
  const sent = [];
  let answer = async () => DRY;
  const { el, ctx } = await openDetail({ dryRunPlaybook: (...args) => { sent.push(args); return answer(); } });
  const actions = el.querySelector(".page-actions");
  assert.deepEqual(actions.querySelectorAll("button, a").map((b) => textOf(b)), ["Dry run", "Edit", "Enable", "Delete"], "disabled: no run, a dry run all the same");
  assert.match(textOf(el), /This playbook is disabled, so it cannot be run\. A dry run still shows what each step would send\. Enable it to run it\./);
  assert.ok(findByText(sectionOf(el, "Runs"), "Dry run", "button"), "the empty list of runs offers it too");

  fire(findByText(actions, "Dry run", "button"), "click");
  await tick(5);
  const dialog = dialogOf();
  assert.equal(textOf(dialog.querySelector("h2")), "Dry run of Freeze the widget");
  assert.match(textOf(dialog), /Nothing is sent and no run is recorded\./);
  assert.deepEqual(dialog.querySelectorAll(".modal-foot button").map((b) => textOf(b)), ["Close", "Dry run"], "this dialog cannot start a run");
  assert.deepEqual(a11yProblems(document), []);

  // Enter in a field does the dry run.
  const widget = dialog.querySelector('input[name="input.widget"]');
  type(widget, "w-17");
  key(widget, "Enter");
  await tick(5);
  assert.deepEqual(sent, [[DRAFT.id, { input: { widget: "w-17" } }]]);
  const dry = dialog.querySelector(".playbooks-dry");
  assert.match(textOf(dry), /This playbook is disabled, so a real run would be refused\./);
  assert.match(textOf(dry), /At least one step cannot be built from this alert and input\. Nothing was sent\./);
  const steps = dry.querySelectorAll(".playbooks-step");
  assert.equal(steps.length, 2);
  assert.match(textOf(steps[0]), /^1\. Freeze it\s*Ready\s*High risk\s*Needs approval/);
  assert.match(textOf(steps[0]), /Freeze the Acme widget w-17/);
  assert.match(textOf(steps[0]), /widget_id\s*w-17/);
  assert.match(textOf(steps[0]), /To undo it: run Acme: thaw a widget \(acme\.widget\.thaw\)\./);
  assert.equal(textOf(steps[0].querySelector(".code-label")), "Would send");
  assert.match(steps[0].querySelector("pre").textContent, /^POST https:\/\/acme\.example\.com\/widgets\/w-17\/freeze\nAuthorization: \[redacted\]/);
  assert.match(textOf(steps[1]), /^2\. Open a ticket\s*Cannot be built\s*Low risk/);
  assert.ok(textOf(steps[1]).includes(DRY.steps[1].error), "why the step cannot be built, in the server's words");
  assert.equal(steps[1].querySelector("pre"), null);
  assert.deepEqual(a11yProblems(document), []);

  // A refusal that names the alert lands under the alert; one that names nothing is said in the dialog.
  answer = fail(400, "invalid_request", "alert_id must be the id of an alert.", { field: "alert_id" });
  fire(findByText(dialog.querySelector(".modal-foot"), "Dry run", "button"), "click");
  await tick(5);
  assert.match(textOf(dialog.querySelector('input[name="alert_id"]').closest(".field").querySelector(".field-error")), /alert_id must be the id of an alert\./);
  answer = fail(409, "secret_unreadable", "A secret of this playbook cannot be read: the environment variable TRAILGREP_SECRET_ACME is not set.");
  fire(findByText(dialog.querySelector(".modal-foot"), "Dry run", "button"), "click");
  await tick(5);
  assert.match(textOf(dialog), /Could not do the dry run: A secret of this playbook cannot be read: the environment variable TRAILGREP_SECRET_ACME is not set\./);
  assert.equal(ctx.calls.some((call) => call.name === "runPlaybook"), false, "a dry run never asks for a run");
  assert.deepEqual(a11yProblems(document), []);
});

test("a dry run needs alerts:write; switched off, playbooks can still be dry run", async () => {
  // settings:read without alerts:write: the playbook is shown, nothing can be started.
  const engineer = await openDetail({}, { role: "detection_engineer" });
  assert.equal(textOf(engineer.el.querySelector("h1")), DRAFT.name);
  assert.equal(engineer.el.querySelectorAll(".page-actions button, .page-actions a").length, 0);
  assert.equal(findByText(engineer.el, "Dry run", "button"), null);
  assert.match(textOf(engineer.el), /Starting a run or a dry run needs the permission alerts:write\. Your role does not include it\./);
  assert.deepEqual(a11yProblems(document), []);

  const live = Object.assign({}, DRAFT, { enabled: true });
  const off = await openDetail({ getPlaybook: async () => live, getPlaybookSettings: async () => Object.assign({}, SETTINGS, { enabled: false, reason: "Vendor outage", changed_by: "dana" }) });
  assert.deepEqual(off.el.querySelectorAll(".page-actions button, .page-actions a").map((b) => textOf(b)), ["Dry run", "Edit", "Disable", "Delete"]);

  // Enabled and switched on, the run dialog offers both; Enter asks for the run.
  const sent = [];
  const on = await openDetail({ getPlaybook: async () => live, runPlaybook: async (...args) => { sent.push(args); return Object.assign({}, RUN, { status: "pending_approval" }); } });
  assert.deepEqual(on.el.querySelectorAll(".page-actions button, .page-actions a").map((b) => textOf(b)), ["Ask for a run", "Dry run", "Edit", "Disable", "Delete"]);
  fire(findByText(on.el.querySelector(".page-actions"), "Ask for a run", "button"), "click");
  await tick(5);
  assert.deepEqual(dialogOf().querySelectorAll(".modal-foot button").map((b) => textOf(b)), ["Cancel", "Dry run", "Ask for the run"]);
  const widget = dialogOf().querySelector('input[name="input.widget"]');
  type(widget, "w-17");
  key(widget, "Enter");
  await tick(5);
  assert.deepEqual(sent, [[DRAFT.id, { input: { widget: "w-17" } }]]);
  assert.deepEqual(on.ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/playbooks/runs/" + RUN.id, query: {} });
});

test("a run lists the tickets its steps opened as links, and says how to undo a step that went through", async () => {
  const { el } = await openRun();
  const about = sectionOf(el, "About this run");
  assert.match(textOf(about), /Tickets\s*SEC-24, example\/repo#7, #1234/);
  const links = about.querySelectorAll("a.playbooks-ticket");
  assert.deepEqual(links.map((a) => [textOf(a), a.getAttribute("href"), a.getAttribute("target"), a.getAttribute("rel")]), [["SEC-24", "https://example.atlassian.net/browse/SEC-24", "_blank", "noopener noreferrer"]], "only a web address becomes a link");
  assert.equal(el.querySelectorAll("a").some((a) => /^javascript:/i.test(a.getAttribute("href") || "")), false);

  const steps = el.querySelectorAll(".playbooks-step");
  assert.equal(steps.length, RUN.steps.length);
  const address = steps[0].querySelectorAll("dd a");
  assert.deepEqual(address.map((a) => a.getAttribute("href")), ["https://example.atlassian.net/browse/SEC-24"]);
  assert.equal(textOf(steps[0].querySelector(".code-label")), "Sent, answered 201");
  assert.equal(steps[2].querySelectorAll("a").length, 0, "an address that is not http or https stays text");
  assert.match(textOf(steps[2]), /url\s*javascript:alert\(1\)/);
  // Undo: for the step that went through, not for the one that failed or the one that never ran.
  assert.match(textOf(steps[3]), /4\. Freeze it\s*Done\s*High risk.*To undo it: run Acme: thaw a widget \(acme\.widget\.thaw\)\./);
  assert.doesNotMatch(textOf(steps[4]), /To undo it/);
  assert.match(textOf(steps[4]), /Failed.*3 attempts.*Acme answered 500: no details/);
  assert.doesNotMatch(textOf(steps[5]), /To undo it/);
  assert.deepEqual(a11yProblems(document), []);

  // alerts:read alone: the run and its tickets, without the catalogue, which that role may not read.
  const reader = await openRun({}, { role: "reader" });
  assert.deepEqual(reader.names(), ["getPlaybookRun"]);
  assert.equal(sectionOf(reader.el, "About this run").querySelectorAll("a.playbooks-ticket").length, 1);
  assert.doesNotMatch(textOf(reader.el), /To undo it/);

  // The catalogue cannot be read: the run is shown all the same.
  const partly = await openRun({ listPlaybookActions: fail(503, "service_unavailable", "The respond service is not running.") });
  assert.equal(partly.el.querySelectorAll(".playbooks-step").length, RUN.steps.length);
  assert.equal(partly.el.querySelector(".error-panel"), null);

  const plain = await openRun({ getPlaybookRun: async () => Object.assign({}, RUN, { steps: RUN.steps.slice(3) }) });
  assert.doesNotMatch(textOf(sectionOf(plain.el, "About this run")), /Tickets/);
  assert.deepEqual(a11yProblems(document), []);
});

test("which steps opened a ticket, which action undoes another, and the id a step is read by", () => {
  assert.deepEqual(model.ticketsOf(RUN.steps), [
    { key: "SEC-24", url: "https://example.atlassian.net/browse/SEC-24", step: "ticket", action: "jira.create_issue" },
    { key: "example/repo#7", url: null, step: "issue", action: "github.create_issue" },
    { key: "#1234", url: null, step: "odd", action: "pagerduty.create_incident" },
  ]);
  assert.deepEqual(model.ticketsOf(DRY.steps), [], "a dry run opened nothing");
  assert.deepEqual(model.ticketsOf([{ step: "a", detail: { url: "https://tickets.example.com/9" } }, { detail: { key: "K-1" } }, { detail: null }, null]), [{ key: "https://tickets.example.com/9", url: "https://tickets.example.com/9", step: "a", action: "" }]);
  assert.deepEqual(model.undoOf(FREEZE, ACTIONS.items), { name: "acme.widget.thaw", label: "Acme: thaw a widget" });
  assert.deepEqual(model.undoOf(ACTIONS.items[0], ACTIONS.items), { name: "acme.widget.unflag", label: "" });
  assert.equal(model.undoOf(ACTIONS.items[3], ACTIONS.items), null);
  assert.equal(model.undoOf(null, ACTIONS.items), null);
  assert.equal(model.stepId({ id: "freeze" }, 4), "freeze");
  assert.equal(model.stepId({ id: "" }, 1), "step-2");
});
