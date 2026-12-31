// pages/playbooks: the templates that ship as starting points. The gallery on the
// Playbooks page, "Use this template" (the editor opened filled in; POST /v1/playbooks
// creates the playbook, disabled), and the same against the real server.
//
// The payloads are written here in the shape the server answers
// (src/trailgrep/respond/templates.py through RespondService.templates(), and
// Action.describe() for the catalogue), not read from web/mock.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount } from "./payloads/alerts/pagekit.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "playbooks", "index.js"));
const editor = await import(join(WEB, "pages", "playbooks", "editor.js"));
const model = await import(join(WEB, "pages", "playbooks", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const param = (name, kind, required, help, more) => Object.assign({ name, kind, required, secret: kind === "secret", help }, more || {});
const FALCON_PARAMS = [
  param("cloud", "choice", false, "the Falcon cloud your tenant is in", { choices: ["us-1", "us-2", "eu-1", "us-gov-1"], default: "us-1" }),
  param("client_id", "text", true, "the id of an API client with the Hosts write scope"),
  param("client_secret", "secret", true, "the secret of that API client"),
  param("device_id", "template", false, "the device (agent) id, 32 hex characters, for example {{ input.device_id }}"),
  param("hostname", "template", false, "or the host name; the device id is looked up, and the step stops unless exactly one device has that name"),
];
const ACTIONS = {
  items: [
    { name: "add_alert_note", label: "Add a note to the alert", risk: "low", requires_approval: false, idempotent: false, about: "Adds a note to the thread of the alert the run is for.", needs_alert: true, undo: null, outputs: [], params: [param("note", "template", true, "the text of the note")] },
    { name: "crowdstrike.host.contain", label: "CrowdStrike: contain a host", risk: "high", requires_approval: true, idempotent: false, about: "Network-contains a host through the Falcon device actions API. The host keeps its connection to CrowdStrike and loses every other one until the containment is lifted.", needs_alert: false, undo: "crowdstrike.host.lift_containment", outputs: ["device_id"], params: FALCON_PARAMS },
    { name: "crowdstrike.host.lift_containment", label: "CrowdStrike: lift the containment of a host", risk: "high", requires_approval: true, idempotent: false, about: "Gives a contained host its network back.", needs_alert: false, undo: "crowdstrike.host.contain", outputs: ["device_id"], params: FALCON_PARAMS },
  ],
  total: 3,
  next: null,
};
const note = (id, name, text) => ({ id, name, action: "add_alert_note", params: { note: text }, label: "Add a note to the alert", risk: "low", requires_approval: false, idempotent: false });
const CONTAIN = {
  id: "contain-compromised-host",
  name: "Contain a compromised host",
  description: "Cuts a host off the network with CrowdStrike Falcon, after someone approves, and leaves a note on the alert before and after. Made for alerts whose rule groups by host name.",
  for_alerts: "Rules that group by a host name, so that alert.group_value is the host. For other rules, start the run with input.hostname and change the hostname setting to {{ input.hostname }}.",
  fill_in: [
    { step: "contain", setting: "cloud", why: "the Falcon cloud your tenant is in" },
    { step: "contain", setting: "client_id", why: "the id of a Falcon API client with the Hosts write scope" },
    { step: "contain", setting: "client_secret", why: "the secret of that client, or keep the reference env:TRAILGREP_SECRET_CROWDSTRIKE and set that variable on the server" },
  ],
  undo: "Run crowdstrike.host.lift_containment for the same host, or lift the containment in the Falcon console.",
  playbook: {
    name: "Contain a compromised host",
    description: "Network-contain the host of an alert in CrowdStrike Falcon. The containment step waits for approval. To undo it, lift the containment of the host.",
    trigger: "manual",
    enabled: false,
    steps: [
      note("note", "Say on the alert that containment was requested", "Containment of the host {{ alert.group_value }} was requested by {{ run.requested_by }}."),
      { id: "contain", name: "Contain the host in CrowdStrike Falcon", action: "crowdstrike.host.contain", params: { cloud: "us-1", client_id: "your-falcon-client-id", client_secret: "env:TRAILGREP_SECRET_CROWDSTRIKE", hostname: "{{ alert.group_value }}" }, label: "CrowdStrike: contain a host", risk: "high", requires_approval: true, idempotent: false },
      note("done", "Say on the alert that the host is contained", "The host {{ alert.group_value }} is network-contained in CrowdStrike Falcon (device {{ steps.contain.device_id }}). Lift the containment when the host is clean."),
    ],
  },
  requires_approval: true,
};
// A template that asks for nothing and needs no approval: every optional part left out.
const PLAIN = { id: "say-who-has-it", name: "Say who has it", description: "Leaves a note on the alert.", fill_in: [], playbook: { name: "Say who has it", trigger: "manual", enabled: false, steps: [note("note", "Say who picked it up", "Picked up by {{ run.requested_by }}.")] }, requires_approval: false };
const TEMPLATES = { items: [CONTAIN, PLAIN], total: 2, next: null };
const NONE = { items: [], total: 0, next: null };
const SETTINGS = { enabled: true, reason: null, changed_by: null, changed_at: null, approval_expiry_hours: 168, waiting_for_approval: 0 };

const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const cardsOf = (el) => sectionOf(el, "Templates").querySelectorAll(".playbooks-template");
const fail = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "POST", "/v1/playbooks"));

async function openList(api, options) {
  const base = { listPlaybooks: async () => NONE, getPlaybookSettings: async () => SETTINGS, listAllPlaybookRuns: async () => NONE, listPlaybookTemplates: async () => TEMPLATES };
  const out = await mount(document, index, Object.assign({ path: "/alerts/playbooks" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

async function openEditor(api, options) {
  const base = { listPlaybookActions: async () => ACTIONS, listPlaybookTemplates: async () => TEMPLATES };
  const out = await mount(document, editor, Object.assign({ path: "/alerts/playbooks/new", query: { template: CONTAIN.id } }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

test("the gallery shows each template: what it does, its steps, what to fill in and how to undo it", async () => {
  let answer;
  const { el } = await openList({ listPlaybookTemplates: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(sectionOf(el, "Templates").querySelector('[role="status"][aria-label="Loading"]'), "a skeleton while the templates load");
  assert.match(textOf(el.querySelector(".playbooks-list .empty")), /No playbooks yet.*start from a template below/);
  answer(TEMPLATES);
  await tick(5);
  const cards = cardsOf(el);
  assert.equal(cards.length, 2);
  assert.match(textOf(cards[0].querySelector(".playbooks-step-head")), /^Contain a compromised host\s*3 steps\s*High risk\s*Needs approval$/);
  assert.ok(textOf(cards[0]).includes(CONTAIN.description));
  assert.deepEqual(cards[0].querySelectorAll("ol li").map((li) => textOf(li)), [
    "Say on the alert that containment was requested \u00b7 Add a note to the alert",
    "Contain the host in CrowdStrike Falcon \u00b7 CrowdStrike: contain a host",
    "Say on the alert that the host is contained \u00b7 Add a note to the alert",
  ]);
  assert.match(textOf(cards[0]), /Made for\s*Rules that group by a host name/);
  assert.match(textOf(cards[0]), /To undo it\s*Run crowdstrike\.host\.lift_containment for the same host/);
  assert.match(textOf(cards[0]), /You fill in\s*3 settings: cloud, client id and client secret/);
  const use = findByText(cards[0], "Use this template", "a");
  assert.equal(use.getAttribute("href"), "#/alerts/playbooks/new?template=contain-compromised-host");
  assert.equal(use.getAttribute("aria-label"), "Use the template Contain a compromised host");
  // A template that leaves the optional parts out shows what it has and nothing empty.
  assert.match(textOf(cards[1].querySelector(".playbooks-step-head")), /^Say who has it\s*1 step$/);
  assert.equal(cards[1].querySelector("dl"), null);
  assert.equal(el.querySelectorAll(".page-head .btn-primary").length, 1, "one main action on the page");
  assert.deepEqual(a11yProblems(document), []);
});

test("the gallery without settings:write, with no templates, and when it cannot be read", async () => {
  // An analyst may read playbooks (alerts:write) but not create them: no way in is offered, and the page says why.
  const analyst = await openList({}, { role: "analyst" });
  assert.equal(cardsOf(analyst.el).length, 2);
  assert.equal(findByText(analyst.el, "Use this template", "a"), null);
  assert.equal(analyst.el.querySelectorAll('a[href*="template="]').length, 0);
  assert.match(textOf(sectionOf(analyst.el, "Templates")), /Creating a playbook from a template needs the permission settings:write\. Your role does not include it\./);
  assert.deepEqual(a11yProblems(document), []);

  // A role with neither settings:read nor alerts:write is told so and nothing is asked of the server.
  const reader = await openList({}, { role: "reader" });
  assert.deepEqual(reader.names(), []);
  assert.equal(sectionOf(reader.el, "Templates"), null);

  const empty = await openList({ listPlaybookTemplates: async () => NONE });
  const none = sectionOf(empty.el, "Templates").querySelector(".empty");
  assert.match(textOf(none), /No templates.*This server has none\./);
  assert.equal(none.querySelector("a").getAttribute("href"), "#/alerts/playbooks/new");

  let down = true;
  const broken = await openList({ listPlaybookTemplates: () => (down ? fail(503, "service_unavailable", "The respond service is not running.")() : Promise.resolve(TEMPLATES)) });
  const panel = sectionOf(broken.el, "Templates").querySelector(".error-panel");
  assert.match(textOf(panel), /Could not load the templates.*The respond service is not running\./);
  assert.match(textOf(broken.el.querySelector(".playbooks-list")), /No playbooks yet/, "the list does not wait for the templates");
  down = false;
  fire(findByText(panel, "Retry", "button"), "click");
  await tick(5);
  assert.equal(cardsOf(broken.el).length, 2);
  assert.deepEqual(a11yProblems(document), []);
});

test("Use this template opens the editor filled in; creating sends the playbook, disabled, with its step ids", async () => {
  const sent = [];
  const { el, ctx, calls } = await openEditor({ createPlaybook: async (body) => { sent.push(body); return Object.assign({ id: "pb_new", version: 1 }, body); } });
  assert.equal(textOf(el.querySelector("h1")), "New playbook from a template");
  assert.equal(el.querySelector('input[name="name"]').value, CONTAIN.playbook.name);
  assert.equal(el.querySelector('input[name="enabled"]').checked, false, "a template starts disabled");
  assert.equal(el.querySelectorAll(".playbooks-editor-step").length, 3);
  assert.deepEqual(el.querySelectorAll(".playbooks-editor-step select").map((s) => s.value), ["add_alert_note", "crowdstrike.host.contain", "us-1", "add_alert_note"]);

  // What is still to do, by step and setting, in the template's own words.
  const from = sectionOf(el, "From the template Contain a compromised host");
  assert.match(textOf(from), /Nothing is saved until you choose Create playbook\. It is created disabled/);
  assert.deepEqual(from.querySelectorAll("li").map((li) => textOf(li)), CONTAIN.fill_in.map((item) => "Step 2, " + item.setting.replace(/_/g, " ") + ": " + item.why));
  assert.match(textOf(from), /To undo it\s*Run crowdstrike\.host\.lift_containment for the same host/);
  // ... and each of those settings is marked where it is typed.
  const id = el.querySelector('input[name="steps.1.params.client_id"]');
  assert.equal(id.value, "your-falcon-client-id");
  assert.match(textOf(id.closest(".field")), /Fill in: the id of a Falcon API client with the Hosts write scope\./);
  const secret = el.querySelector('input[name="steps.1.params.client_secret"]');
  assert.equal(secret.getAttribute("type"), "password");
  assert.match(textOf(secret.closest(".field")), /Fill in: the secret of that client, or keep the reference env:TRAILGREP_SECRET_CROWDSTRIKE/);
  assert.doesNotMatch(textOf(el.querySelector('textarea[name="steps.1.params.hostname"]').closest(".field")), /Fill in/, "a setting the template does not list is not marked");
  assert.deepEqual(a11yProblems(document), []);
  assert.equal(calls("createPlaybook").length, 0, "opening the editor saves nothing");

  type(id, "falcon-client-0001");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], {
    name: "Contain a compromised host",
    description: CONTAIN.playbook.description,
    trigger: "manual",
    enabled: false,
    max_runs_per_hour: 20,
    steps: [
      { action: "add_alert_note", params: { note: CONTAIN.playbook.steps[0].params.note }, id: "note", name: "Say on the alert that containment was requested", timeout_seconds: 15, requires_approval: false },
      { action: "crowdstrike.host.contain", params: { cloud: "us-1", client_id: "falcon-client-0001", client_secret: "env:TRAILGREP_SECRET_CROWDSTRIKE", hostname: "{{ alert.group_value }}" }, id: "contain", name: "Contain the host in CrowdStrike Falcon", timeout_seconds: 15 },
      { action: "add_alert_note", params: { note: CONTAIN.playbook.steps[2].params.note }, id: "done", name: "Say on the alert that the host is contained", timeout_seconds: 15, requires_approval: false },
    ],
  });
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/playbooks/pb_new", query: {} });
});

test("a refusal of a template's playbook lands under the setting the server names", async () => {
  const refusal = "steps.1.params.client_id is fixed text and cannot hold a placeholder";
  const { el, ctx } = await openEditor({ createPlaybook: fail(400, "invalid_resource", refusal, { field: "steps.1.params.client_id" }) });
  const id = el.querySelector('input[name="steps.1.params.client_id"]');
  type(id, "{{ input.client }}");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(textOf(id.closest(".field").querySelector(".field-error")), refusal);
  assert.equal(id.getAttribute("aria-invalid"), "true");
  assert.equal(ctx.navigations.length, 0, "the editor stays open");
  assert.deepEqual(a11yProblems(document), []);
});

test("the editor for a template: no permission, an id that does not exist, templates that cannot be read", async () => {
  const analyst = await openEditor({}, { role: "analyst" });
  assert.match(textOf(analyst.el), /Your role cannot create playbooks.*settings:write/);
  assert.deepEqual(analyst.names(), [], "nothing is read for someone who cannot create");

  const missing = await openEditor({}, { query: { template: "no-such-template" } });
  assert.match(textOf(missing.el.querySelector(".error-panel")), /This template was not found.*No template has the id no-such-template\./);
  assert.equal(missing.el.querySelector("form"), null);
  assert.equal(findByText(missing.el.querySelector(".error-panel"), "All playbooks", "a").getAttribute("href"), "#/alerts/playbooks");

  const broken = await openEditor({ listPlaybookTemplates: fail(503, "service_unavailable", "The respond service is not running.") });
  assert.match(textOf(broken.el.querySelector(".error-panel")), /Could not load the playbook.*The respond service is not running\./);

  // Without ?template= the templates are not asked for and the editor is the empty one.
  const plain = await openEditor({}, { query: {} });
  assert.equal(plain.calls("listPlaybookTemplates").length, 0);
  assert.equal(plain.el.querySelector('input[name="name"]').value, "");
  assert.equal(sectionOf(plain.el, "From the template Contain a compromised host"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("what a template asks to be filled in, by step and setting", () => {
  assert.deepEqual(model.fillIn(CONTAIN), { contain: { cloud: CONTAIN.fill_in[0].why, client_id: CONTAIN.fill_in[1].why, client_secret: CONTAIN.fill_in[2].why } });
  assert.deepEqual(model.fillIn(PLAIN), {});
  assert.deepEqual(model.fillIn(null), {});
  assert.deepEqual(model.fillIn({ fill_in: [null, { step: 3 }, { step: "a", setting: "b" }] }), { a: { b: "" } });
});

test("inside the app, against the real server: a template becomes a disabled playbook that can be dry run", async (t) => {
  const app = await boot(t, { hash: "#/alerts" });
  const first = await app.until(() => app.main().querySelector("a.alerts-title"), "the alert queue", SERVER_WORK_WAIT_MS);
  const alertId = decodeURIComponent(first.getAttribute("href").split("/").pop());

  app.go("#/alerts/playbooks");
  const card = await app.until(() => app.main().querySelector(".playbooks-template"), "the templates");
  const reply = JSON.parse(app.sent("GET", "/v1/playbooks/templates").at(-1).reply);
  assert.equal(app.main().querySelectorAll(".playbooks-template").length, reply.items.length, "every template the server ships is shown");
  const template = reply.items[0];
  assert.equal(textOf(card.querySelector("h3")), template.name);
  assert.deepEqual(a11yProblems(app.document), []);

  app.go(findByText(card, "Use this template", "a").getAttribute("href"));
  const name = await app.until(() => /From the template/.test(app.text()) && app.main().querySelector('input[name="name"]'), "the editor, filled in");
  assert.equal(name.value, template.playbook.name);
  assert.equal(app.main().querySelectorAll(".playbooks-editor-step").length, template.playbook.steps.length);
  assert.equal(app.sent("POST", "/v1/playbooks").length, 0, "nothing is created by opening the template");
  // Every setting the template lists is marked in the form.
  for (const item of template.fill_in) {
    const at = template.playbook.steps.findIndex((step) => step.id === item.step);
    const control = app.main().querySelector('[name="steps.' + at + ".params." + item.setting + '"]');
    assert.ok(control, "a field for " + item.step + "." + item.setting);
    assert.ok(textOf(control.closest(".field")).includes("Fill in: " + item.why), item.setting);
    // A secret of our own, so the dry run does not depend on the server's environment.
    if (control.getAttribute("type") === "password") type(control, "made-up-secret-0001");
  }
  assert.deepEqual(a11yProblems(app.document), []);

  fire(app.main().querySelector("form"), "submit");
  await app.until(() => /^#\/alerts\/playbooks\/pb_/.test(app.hash()) && /This playbook is disabled/.test(app.text()), "the new playbook");
  const made = app.sent("POST", "/v1/playbooks")[0];
  assert.equal(made.status, 201, made.reply);
  assert.equal(JSON.parse(made.reply).enabled, false, "the server kept it disabled");
  assert.deepEqual(JSON.parse(made.reply).steps.map((step) => step.id), template.playbook.steps.map((step) => step.id), "the step ids later steps read are kept");
  const id = app.hash().split("/").pop();

  // Disabled, it offers no run, and a dry run all the same.
  const actions = app.main().querySelector(".page-actions");
  assert.equal(findByText(actions, "Ask for a run", "button") || findByText(actions, "Run", "button"), null);
  findByText(actions, "Dry run", "button").click();
  const overlaysEl = app.document.getElementById("overlays");
  const dialog = await app.until(() => overlaysEl.querySelector('[role="dialog"] input[name="alert_id"]') && overlaysEl.querySelector('[role="dialog"]'), "the dry run dialog");
  type(dialog.querySelector('input[name="alert_id"]'), alertId);
  findByText(dialog, "Dry run", "button").click();
  await app.until(() => /Nothing was sent/.test(textOf(dialog)), "the dry run");
  const dry = app.sent("POST", "/v1/playbooks/" + id + "/dry-run")[0];
  assert.equal(dry.status, 200, dry.reply);
  assert.equal(dialog.querySelectorAll(".playbooks-dry .playbooks-step").length, template.playbook.steps.length, "one block for each step");
  assert.match(textOf(dialog), /This playbook is disabled, so a real run would be refused\./);
  assert.equal(app.sent("POST", "/v1/playbooks/" + id + "/run").length, 0);
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});
