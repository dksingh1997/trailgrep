// pages/playbooks: the list with the off switch, one playbook, one run (approve, reject,
// cancel) and the editor whose step fields come from the action catalogue. Over
// fixtures captured from the server (web/mock), then against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { me, mount, overlays } from "./payloads/alerts/pagekit.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "playbooks", "index.js"));
const detail = await import(join(WEB, "pages", "playbooks", "detail.js"));
const runPage = await import(join(WEB, "pages", "playbooks", "run.js"));
const editor = await import(join(WEB, "pages", "playbooks", "editor.js"));
const model = await import(join(WEB, "pages", "playbooks", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const LIST = fixture("GET_v1_playbooks.json");
const NOTES = LIST.items.find((p) => p.name === "Record the hand-over");
const OKTA = fixture("GET_v1_playbooks_ID.json");
const ACTIONS = fixture("GET_v1_playbooks_actions.json");
const SETTINGS = fixture("GET_v1_playbooks_settings.json");
const OFF = fixture("PUT_v1_playbooks_settings.json");
const RUNS = fixture("GET_v1_playbook-runs.json");
const RUN = fixture("GET_v1_playbook-runs_ID.json");
const PENDING = Object.assign({}, fixture("POST_v1_playbooks_ID_run.json"));
const NO_RUNS = { items: [], total: 0, next: null };
const MARKER = OKTA.steps[0].params.api_token;
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const dialogOf = () => overlays(document).querySelector('[role="dialog"]');
const fail = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "POST", "/v1/playbooks"));

async function openList(api, options) {
  // The templates block has its own tests (web_pages_playbooks_templates.test.mjs); here the server ships none.
  const base = { listPlaybooks: async () => LIST, getPlaybookSettings: async () => SETTINGS, listAllPlaybookRuns: async () => RUNS, listPlaybookTemplates: async () => NO_RUNS };
  const out = await mount(document, index, Object.assign({ path: "/alerts/playbooks" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

async function openDetail(playbook, api, options) {
  const base = { getPlaybook: async () => playbook, listPlaybookActions: async () => ACTIONS, getPlaybookSettings: async () => SETTINGS, listPlaybookRuns: async () => RUNS };
  const out = await mount(document, detail, Object.assign({ path: "/alerts/playbooks/" + playbook.id, params: { id: playbook.id } }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

async function openRun(run, api, options) {
  const out = await mount(document, runPage, Object.assign({ path: "/alerts/playbooks/runs/" + run.id, params: { id: run.id } }, options || {}, { api: Object.assign({ getPlaybookRun: async () => run }, api || {}) }));
  await tick(5);
  return out;
}

async function openEditor(api, options) {
  const base = { listPlaybookActions: async () => ACTIONS, getPlaybook: async () => OKTA };
  const out = await mount(document, editor, Object.assign({ path: "/alerts/playbooks/new" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

test("what a playbook reads, who may approve a run, and how a step's values are sent", () => {
  assert.deepEqual(model.inputNames(NOTES), ["ticket"]);
  assert.deepEqual(model.inputNames(OKTA), ["user"], "a secret marker is not searched");
  assert.equal(model.usesAlert(NOTES, ACTIONS.items), true, "add_alert_note needs an alert");
  assert.equal(model.usesAlert(OKTA, ACTIONS.items), false);
  assert.equal(model.triggerText(NOTES), "Run by hand");
  assert.equal(model.triggerText({ trigger: "alert", match: { severity: ["high", "critical"], tags: ["account-takeover"] } }), "Runs for new alerts with severity high or critical, and tag account-takeover");
  assert.equal(model.runStatus("pending_approval").label, "Waiting for approval");

  const can = (role) => (wanted) => [].concat(wanted).some((w) => me(role).permissions.includes(w) || me(role).permissions.includes("*") || me(role).permissions.includes(w.split(":")[0] + ":*"));
  assert.deepEqual(model.approval(me("admin"), PENDING, can("admin")), { allowed: true, why: "" });
  assert.match(model.approval(me("analyst"), PENDING, can("analyst")).why, /someone whose role includes settings:write/);
  const mine = Object.assign({}, PENDING, { requester: { kind: "user", user_id: me("admin").user.id }, requested_by: me("admin").user.username });
  assert.deepEqual(model.approval(me("admin"), mine, can("admin")), { allowed: false, why: "You asked for this run, so someone else must approve it." });
  assert.equal(model.approval(me("admin"), RUN, can("admin")).allowed, false, "a finished run has nothing to approve");

  const okta = ACTIONS.items.find((a) => a.name === "okta.user.suspend");
  const kept = model.stepBody(model.stepDraft(OKTA.steps[0], okta), okta);
  assert.deepEqual(kept.problems, {});
  assert.deepEqual(kept.body.params.api_token, MARKER, "an untouched secret goes back as the marker the server sent");
  assert.equal("requires_approval" in kept.body, false, "a high-risk action always waits; the server decides");
  const webhook = ACTIONS.items.find((a) => a.name === "webhook");
  const hook = model.stepDraft({ action: "webhook" }, webhook);
  assert.equal(hook.values.method, "POST", "a default from the catalogue");
  hook.values.url = "https://hooks.example.com/x";
  hook.values.headers = "not json";
  assert.match(model.stepBody(hook, webhook).problems["params.headers"], /not valid JSON/);
  hook.values.headers = '{"X-Team": "sec"}';
  hook.values.json = '{"alert": "{{ alert.id }}"}';
  const built = model.stepBody(hook, webhook).body;
  assert.deepEqual(built.params, { url: "https://hooks.example.com/x", method: "POST", headers: { "X-Team": "sec" }, json: { alert: "{{ alert.id }}" } });
  assert.deepEqual(model.runBody(" alr_1 ", { ticket: "SEC-1", empty: " " }), { alert_id: "alr_1", input: { ticket: "SEC-1" } });
});

test("the playbook list: the off switch, runs waiting for approval, the playbooks and the latest runs", async () => {
  let answer;
  const { el } = await openList({ listPlaybooks: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('.playbooks-list [role="status"][aria-label="Loading"]'));
  answer(LIST);
  await tick(5);
  const rows = rowsOf(el.querySelector(".playbooks-list"));
  assert.equal(rows.length, 2);
  assert.match(textOf(rows[0]), /Record the hand-over.*Run by hand.*2 steps.*Needs approval.*4/);
  assert.match(textOf(rows[1]), /Suspend the Okta user\s*Disabled.*2 steps, 2 high risk.*Needs approval/);
  assert.equal(rows[0].querySelector("a").getAttribute("href"), "#/alerts/playbooks/" + NOTES.id);
  assert.match(textOf(el.querySelector(".playbooks-waiting")), /1 run waits for approval/);
  assert.equal(findByText(el.querySelector(".playbooks-waiting"), "Show it", "a").getAttribute("href"), "#/alerts/playbooks?status=pending_approval");
  const runs = rowsOf(sectionOf(el, "Latest runs"));
  assert.equal(runs.length, RUNS.items.length);
  assert.match(textOf(runs[0]), /Record the hand-over.*Waiting for approval.*demo-analyst.*alr_0001/);
  assert.equal(runs[0].querySelector("a").getAttribute("href"), "#/alerts/playbooks/runs/" + RUNS.items[0].id);
  assert.equal(el.querySelector('nav[aria-label="Alerts, cases and playbooks"] a[aria-current="page"]').textContent, "Playbooks");
  assert.equal(el.querySelectorAll(".page-head .btn-primary").length, 1);
  assert.deepEqual(a11yProblems(document), []);

  const empty = await openList({ listPlaybooks: async () => NO_RUNS, listAllPlaybookRuns: async () => NO_RUNS });
  assert.match(textOf(empty.el.querySelector(".playbooks-list .empty")), /No playbooks yet/);
  assert.equal(empty.el.querySelectorAll(".playbooks-list .empty a, .playbooks-list .empty button").length, 1);
  assert.equal(empty.el.querySelector(".playbooks-list .empty a").getAttribute("href"), "#/alerts/playbooks/new");
  assert.match(textOf(sectionOf(empty.el, "Latest runs")), /No playbook has run yet/);

  const analyst = await openList({ listPlaybooks: async () => NO_RUNS }, { role: "analyst" });
  assert.equal(findByText(analyst.el, "New playbook", "a"), null);
  assert.match(textOf(analyst.el.querySelector(".playbooks-list .empty")), /needs the permission settings:write/);
  assert.equal(findByText(analyst.el, "Switch all playbooks off", "button"), null, "the off switch needs settings:write");

  const broken = await openList({ listPlaybooks: fail(503, "service_unavailable", "The respond service is not running.") });
  assert.match(textOf(broken.el.querySelector(".playbooks-list .error-panel")), /Could not load playbooks.*The respond service is not running\./);
  const reader = await openList({}, { role: "reader" });
  assert.match(textOf(reader.el), /needs the permission settings:read or alerts:write/);
  assert.deepEqual(reader.names(), []);
  assert.deepEqual(a11yProblems(document), []);
});

test("the off switch: switched off it says why and who; switching takes a reason", async () => {
  const sent = [];
  const off = await openList({ getPlaybookSettings: async () => OFF, putPlaybookSettings: async (body) => { sent.push(body); return SETTINGS; } });
  const notice = off.el.querySelector(".playbooks-switch .notice");
  assert.match(textOf(notice), /Playbooks are switched off: Paused while the on-call rota changes\. Switched off by admin@example\.com\./);
  fire(findByText(notice, "Switch on", "button"), "click");
  await tick(5);
  fire(dialogOf().querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent, [{ enabled: true, reason: null }]);
  assert.match(textOf(off.el.querySelector(".playbooks-switch")), /Playbooks are on/);

  const seen = await openList({ getPlaybookSettings: async () => OFF }, { role: "analyst" });
  assert.match(textOf(seen.el.querySelector(".playbooks-switch .notice")), /Playbooks are switched off/);
  assert.equal(findByText(seen.el, "Switch on", "button"), null);

  const on = await openList({ putPlaybookSettings: async (body) => { sent.push(body); return OFF; } });
  fire(findByText(on.el, "Switch all playbooks off", "button"), "click");
  await tick(5);
  const dialog = dialogOf();
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 1, "a reason and the tick are asked for first");
  type(dialog.querySelector('textarea[name="reason"]'), "Vendor outage");
  const sure = dialog.querySelector('input[name="sure"]');
  sure.checked = true;
  fire(sure, "change");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent.at(-1), { enabled: false, reason: "Vendor outage" });
  assert.match(textOf(on.el.querySelector(".playbooks-switch .notice")), /Playbooks are switched off/);
});

test("a playbook shows its steps with their risk and never a stored secret", async () => {
  const { el } = await openDetail(OKTA, { listPlaybookRuns: async () => NO_RUNS });
  assert.equal(textOf(el.querySelector("h1")), OKTA.name);
  const steps = sectionOf(el, "Steps").querySelectorAll(".playbooks-step");
  assert.equal(steps.length, 2);
  assert.match(textOf(steps[0]), /1\. Okta: suspend a user\s*High risk\s*Waits for approval/);
  assert.match(textOf(steps[0]), /api_token\s*Saved \(hidden\)/);
  assert.doesNotMatch(textOf(el), /\*{4}/, "the marker itself is never printed");
  assert.match(textOf(steps[1]), /safe to repeat/);
  assert.match(textOf(el), /This playbook is disabled, so it cannot be run/);
  assert.equal(findByText(el.querySelector(".page-actions"), "Ask for a run", "button"), null, "a disabled playbook offers no run");
  assert.equal(findByText(el, "Edit", "a").getAttribute("href"), "#/alerts/playbooks/" + OKTA.id + "/edit");
  assert.match(textOf(sectionOf(el, "Runs")), /This playbook has not run yet.*cannot be run while it is disabled/);
  assert.deepEqual(a11yProblems(document), []);

  const analyst = await openDetail(NOTES, {}, { role: "analyst", query: { alert: "alr_0001" } });
  const actions = analyst.el.querySelector(".page-actions");
  assert.deepEqual(actions.querySelectorAll("button, a").map((b) => textOf(b)), ["Ask for a run", "Dry run"], "an analyst may run it, not change it");
  assert.equal(rowsOf(sectionOf(analyst.el, "Runs")).length, RUNS.items.length);
  fire(findByText(actions, "Ask for a run", "button"), "click");
  await tick(5);
  assert.equal(dialogOf().querySelector('input[name="alert_id"]').value, "alr_0001", "the alert in the link is filled in");
  assert.ok(dialogOf().querySelector('input[name="input.ticket"]'));

  const off = await openDetail(NOTES, { getPlaybookSettings: async () => OFF });
  assert.equal(findByText(off.el.querySelector(".page-actions"), "Ask for a run", "button"), null);
  assert.match(textOf(off.el), /Playbooks are switched off: Paused while the on-call rota changes/);

  const missing = await openDetail(NOTES, { getPlaybook: fail(404, "not_found", "no playbook with id 'pb_x'") });
  assert.match(textOf(missing.el.querySelector(".error-panel")), /This playbook was not found.*no playbook with id 'pb_x'/);
  assert.deepEqual(a11yProblems(document), []);
});

test("the run dialog: a dry run shows what would be sent; a refusal is printed where it belongs", async () => {
  const sent = [];
  const enabled = Object.assign({}, OKTA, { enabled: true });
  const { el, ctx } = await openDetail(enabled, {
    dryRunPlaybook: async (...args) => { sent.push(["dry"].concat(args)); return fixture("POST_v1_playbooks_ID_dry-run.json"); },
    runPlaybook: (...args) => { sent.push(["run"].concat(args)); return fail(409, "respond_disabled", "Playbooks are switched off: Paused while the on-call rota changes.")(); },
  });
  fire(findByText(el.querySelector(".page-actions"), "Ask for a run", "button"), "click");
  await tick(5);
  const dialog = dialogOf();
  assert.equal(dialog.querySelector('input[name="alert_id"]').required, false, "this playbook reads no alert");
  type(dialog.querySelector('input[name="input.user"]'), "maya.patel@example.com");
  fire(findByText(dialog, "Dry run", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0], ["dry", OKTA.id, { input: { user: "maya.patel@example.com" } }]);
  const dry = dialog.querySelector(".playbooks-dry");
  assert.match(textOf(dry), /This playbook is disabled, so a real run would be refused/);
  assert.match(textOf(dry), /Nothing was sent\. Every step can be built; a real run would stop and wait for approval\./);
  assert.match(dry.querySelector("pre").textContent, /^POST https:\/\/example\.okta\.com\/api\/v1\/users\/maya\.patel%40example\.com\/lifecycle\/suspend\nAuthorization: \[redacted\]/);
  assert.match(textOf(dry.querySelector(".code-label")), /Would send/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(dialog, "Ask for the run", "button"), "click");
  await tick(5);
  assert.equal(sent.at(-1)[0], "run");
  assert.match(textOf(dialog), /Could not start the run: Playbooks are switched off: Paused while the on-call rota changes\./);
  assert.equal(ctx.navigations.length, 0, "the dialog stays open");

  const notes = await openDetail(NOTES, { runPlaybook: async () => PENDING });
  fire(findByText(notes.el.querySelector(".page-actions"), "Ask for a run", "button"), "click");
  await tick(5);
  fire(findByText(dialogOf(), "Ask for the run", "button"), "click");
  await tick(5);
  assert.match(textOf(dialogOf().querySelector('input[name="alert_id"]').closest(".field")), /This playbook needs an alert to run for/);
  type(dialogOf().querySelector('input[name="alert_id"]'), "alr_0001");
  fire(findByText(dialogOf(), "Ask for the run", "button"), "click");
  await tick(5);
  assert.deepEqual(notes.ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/playbooks/runs/" + PENDING.id, query: {} });
});

test("a run that waits is approved or rejected by someone else with settings:write, and cancelled by who may run", async () => {
  const sent = [];
  const approved = fixture("POST_v1_playbook-runs_ID_approve.json");
  const { el } = await openRun(PENDING, { approvePlaybookRun: async (...args) => { sent.push(["approve"].concat(args)); return approved; } });
  assert.match(textOf(el.querySelector("h1")), /Run of Record the hand-over/);
  assert.deepEqual(el.querySelectorAll(".page-actions button").map((b) => textOf(b)), ["Approve", "Reject", "Cancel the run"]);
  assert.match(textOf(el), /This run waits for your decision/);
  const steps = el.querySelectorAll(".playbooks-step");
  assert.match(textOf(steps[0]), /1\. Say who picked it up\s*Done\s*Low risk/);
  assert.match(textOf(steps[1]), /2\. Record the hand-over\s*Waiting for approval\s*Low risk\s*Needs approval/);
  assert.match(textOf(sectionOf(el, "About this run")), /Status\s*Waiting for approval.*Alert\s*alr_0001.*Input\s*ticket: SEC-1042/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(el.querySelector(".page-actions"), "Approve", "button"), "click");
  await tick(5);
  type(dialogOf().querySelector("textarea"), "Checked with the on-call engineer.");
  fire(dialogOf().querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent, [["approve", PENDING.id, { comment: "Checked with the on-call engineer." }]]);
  assert.match(textOf(sectionOf(el, "About this run")), /Status\s*Finished.*Approved by\s*admin@example\.com.*Checked with the on-call engineer\./);
  assert.deepEqual(el.querySelectorAll(".page-actions button").length, 0, "a finished run has no actions");

  const requester = await openRun(PENDING, {}, { role: "analyst" });
  assert.deepEqual(requester.el.querySelectorAll(".page-actions button").map((b) => textOf(b)), ["Cancel the run"]);
  assert.match(textOf(requester.el), /waits for approval by someone whose role includes settings:write/);

  const own = Object.assign({}, PENDING, { requested_by: "admin@example.com", requester: { kind: "user", id: me("admin").user.id, user_id: me("admin").user.id, name: "admin@example.com" } });
  const self = await openRun(own, {});
  assert.deepEqual(self.el.querySelectorAll(".page-actions button").map((b) => textOf(b)), ["Cancel the run"], "the requester is not offered Approve");
  assert.match(textOf(self.el), /You asked for this run, so someone else must approve it\./);

  // The server has the last word: its refusal is printed in the dialog.
  const refused = await openRun(PENDING, { rejectPlaybookRun: fail(403, "forbidden", "You asked for this run, so someone else must approve it.", { reason: "requester" }) });
  fire(findByText(refused.el.querySelector(".page-actions"), "Reject", "button"), "click");
  await tick(5);
  fire(dialogOf().querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialogOf()), /Could not reject the run.*You asked for this run, so someone else must approve it\./);

  // A run asked for by a key is not second-guessed here: Approve is offered, and the
  // server's own reason (requester_key) is shown as it comes.
  const KEY_REASON = "The key that asked for this run and the credential approving it lead back to one person: one of them was created by the other's owner. Someone else must approve it.";
  const byKey = Object.assign({}, PENDING, { requested_by: "admin@example.com", requester: { kind: "api_key", id: "key_0001", user_id: null, key_id: "key_0001", name: "admin@example.com" } });
  const keyed = await openRun(byKey, { approvePlaybookRun: fail(403, "forbidden", KEY_REASON, { reason: "requester_key" }) });
  assert.deepEqual(keyed.el.querySelectorAll(".page-actions button").map((b) => textOf(b)), ["Approve", "Reject", "Cancel the run"]);
  fire(findByText(keyed.el.querySelector(".page-actions"), "Approve", "button"), "click");
  await tick(5);
  fire(dialogOf().querySelector("form"), "submit");
  await tick(5);
  assert.ok(textOf(dialogOf()).includes(KEY_REASON), textOf(dialogOf()));

  const done = await openRun(RUN, {});
  assert.match(textOf(done.el.querySelector(".playbooks-step")), /note\s*Picked up by demo-analyst\. Ticket: SEC-1042/);
  const hidden = await openRun(RUN, { getPlaybookRun: fail(404, "not_found", "No such playbook run.") });
  assert.match(textOf(hidden.el.querySelector(".error-panel")), /This run was not found, or it is not visible to your role.*No such playbook run\./);
  const none = await openRun(RUN, {}, { role: "ingest" });
  assert.match(textOf(none.el), /needs the permission alerts:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a run that needs two approvers says how many are in; an expired run says so and is not called a failure", async () => {
  assert.equal(model.runStatus("expired").label, "Expired");
  assert.ok(model.RUN_STATUSES.includes("expired"));
  // The shapes are the server's (src/trailgrep/respond/engine.py): `approvals`, `approvals_required`,
  // `approvals_remaining`, `expires_at`, and for an expired run `expired_at` and the reason in `error`.
  const waiting = Object.assign({}, PENDING, {
    status: "pending_approval", approvals_required: 2, approvals_remaining: 1, expires_at: "2026-12-25T12:00:57Z",
    approvals: [{ by: "admin@example.com", at: "2026-12-24T12:10:00Z", comment: "Checked with the on-call engineer." }],
  });
  const two = await openRun(waiting);
  const about = textOf(sectionOf(two.el, "About this run"));
  assert.match(about, /Approvals\s*1 of 2: admin@example\.com, .*Checked with the on-call engineer\. \(1 more needed\)/);
  assert.match(about, /Waits until.*After that the run expires and its waiting steps are skipped\./);
  assert.equal(about.includes("Approved by"), false);
  assert.deepEqual(a11yProblems(document), []);

  const reason = "Nobody approved this run within 24 hours, so it expired and its remaining steps were skipped. Request a new run if it is still needed.";
  const gone = Object.assign({}, PENDING, { status: "expired", expired_at: "2026-12-25T12:00:57Z", finished_at: "2026-12-25T12:00:57Z", finished: true, error: reason, approvals_required: 1, approvals: [], approvals_remaining: 1, expires_at: null });
  const old = await openRun(gone);
  assert.ok(textOf(old.el).includes(reason));
  assert.equal(textOf(old.el).includes("The run failed"), false);
  assert.match(textOf(sectionOf(old.el, "About this run")), /Status\s*Expired/);
  assert.match(textOf(sectionOf(old.el, "About this run")), /Expired\s*\S+/);
  assert.equal(Boolean(findByText(old.el, "Approve", "button")), false);
  assert.deepEqual(a11yProblems(document), []);
});

test("the editor draws a step's fields from the catalogue and keeps a stored secret unless it is replaced", async () => {
  const sent = [];
  let answer = async (id, body) => Object.assign({}, OKTA, body);
  const { el, ctx } = await openEditor({ updatePlaybook: (id, body) => { sent.push(body); return answer(id, body); } }, { path: "/alerts/playbooks/" + OKTA.id + "/edit", params: { id: OKTA.id } });
  assert.equal(el.querySelector('input[name="name"]').value, OKTA.name);
  const steps = el.querySelectorAll(".playbooks-editor-step");
  assert.equal(steps.length, 2);
  assert.deepEqual(steps[0].querySelectorAll("input, textarea, select").map((c) => c.getAttribute("name")), ["steps.0.action", "steps.0.name", "steps.0.params.domain", "steps.0.params.api_token", "steps.0.params.user", "steps.0.timeout_seconds"]);
  const token = steps[0].querySelector('input[name="steps.0.params.api_token"]');
  assert.equal(token.getAttribute("type"), "password");
  assert.equal(token.hidden, true, "a saved secret is not put in a box");
  assert.match(textOf(token.closest(".field")), /Saved/);
  assert.match(textOf(steps[0]), /High risk.*Always waits for approval/);
  assert.equal(steps[0].querySelector('input[type="checkbox"]'), null, "nothing to tick that the server would refuse");
  assert.equal(el.querySelectorAll(".btn-primary").length, 1);
  assert.deepEqual(a11yProblems(document), []);

  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0].steps[0].params, { domain: "example.okta.com", api_token: MARKER, user: "{{ input.user }}" });
  assert.equal(sent[0].version, OKTA.version);
  assert.deepEqual(Object.keys(sent[0]).sort(), model.PLAYBOOK_FIELDS.filter((k) => k !== "match").concat("version").sort());
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/playbooks/" + OKTA.id, query: {} });

  // Replace the secret of step 2 and change where step 1 sends its own: the server
  // refuses the kept secret, and its message lands under that field.
  fire(findByText(steps[1], "Replace", "button"), "click");
  type(steps[1].querySelector('input[name="steps.1.params.api_token"]'), "00-new-token");
  type(steps[0].querySelector('input[name="steps.0.params.domain"]'), "other.okta.com");
  answer = fail(400, "invalid_resource", "Step 1 keeps a stored secret (api_token) while domain changes, which would send the secret somewhere new. Send the secret again to confirm the change.", { field: "steps.0.params.api_token" });
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.at(-1).steps[1].params.api_token, "00-new-token");
  assert.deepEqual(sent.at(-1).steps[0].params.api_token, MARKER);
  assert.match(textOf(token.closest(".field")), /keeps a stored secret \(api_token\) while domain changes/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a new playbook: steps are added, reordered and matched to alerts; what is missing is said before sending", async () => {
  const sent = [];
  const { el, ctx } = await openEditor({ createPlaybook: async (body) => { sent.push(body); return Object.assign({ id: "pb_new" }, body); } });
  assert.equal(el.querySelectorAll(".playbooks-editor-step").length, 1, "a new playbook starts with one step");
  assert.equal(el.querySelector('select[name="steps.0.action"]').value, "add_alert_note");
  assert.equal(el.querySelectorAll('select[name="steps.0.action"] option').length, ACTIONS.items.length);
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0);
  assert.match(textOf(el.querySelector('input[name="name"]').closest(".field")), /Give the playbook a name/);
  assert.match(textOf(el.querySelector('textarea[name="steps.0.params.note"]').closest(".field")), /This is required/);

  type(el.querySelector('input[name="name"]'), "Note and open a case");
  type(el.querySelector('textarea[name="steps.0.params.note"]'), "Picked up by {{ run.requested_by }}");
  const wait = el.querySelector('input[name="steps.0.requires_approval"]');
  wait.checked = true;
  fire(wait, "change");
  fire(findByText(el, "Add a step", "button"), "click");
  const action = el.querySelector('select[name="steps.1.action"]');
  action.value = "create_case";
  fire(action, "change");
  type(el.querySelector('textarea[name="steps.1.params.title"]'), "{{ alert.title }}");
  const link = el.querySelector('input[name="steps.1.params.link_alert"]');
  link.checked = true;
  fire(link, "change");
  type(el.querySelector('input[name="steps.1.params.tags"]'), "triage, handover");
  fire(el.querySelector('button[aria-label="Move step 2 up"]'), "click");
  assert.equal(el.querySelector('select[name="steps.0.action"]').value, "create_case");

  const trigger = el.querySelector('select[name="trigger"]');
  trigger.value = "alert";
  fire(trigger, "change");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0);
  assert.match(textOf(el.querySelector('input[name="rule_id"]').closest(".field")), /Say which alerts start it/);
  const high = el.querySelector('input[name="severity.high"]');
  high.checked = true;
  fire(high, "change");
  type(el.querySelector('input[name="tags"]'), "account-takeover");
  assert.deepEqual(a11yProblems(document), []);
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], {
    name: "Note and open a case",
    description: "",
    trigger: "alert",
    enabled: true,
    max_runs_per_hour: 20,
    steps: [
      { action: "create_case", params: { title: "{{ alert.title }}", tags: ["triage", "handover"], link_alert: true }, timeout_seconds: 15, requires_approval: false },
      { action: "add_alert_note", params: { note: "Picked up by {{ run.requested_by }}" }, timeout_seconds: 15, requires_approval: true },
    ],
    match: { severity: ["high"], tags: ["account-takeover"] },
  });
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/playbooks/pb_new", query: {} });

  const denied = await openEditor({}, { role: "analyst" });
  assert.match(textOf(denied.el), /Your role cannot create playbooks.*settings:write/);
  assert.deepEqual(denied.names(), []);
});

test("inside the app, against the real server: create a playbook, dry run it, ask for a run, cancel it, use the off switch", async (t) => {
  const app = await boot(t, { hash: "#/alerts" });
  const first = await app.until(() => app.main().querySelector("a.alerts-title"), "the alert queue", SERVER_WORK_WAIT_MS);
  const alertId = decodeURIComponent(first.getAttribute("href").split("/").pop());
  app.go("#/alerts/playbooks");
  await app.until(() => /No playbooks yet/.test(app.text()) && /Playbooks are on/.test(app.text()), "the empty list");
  assert.deepEqual(app.currentNav(), ["Alerts"]);
  app.go("#/alerts/playbooks/new");
  const name = await app.until(() => app.main().querySelector('input[name="name"]'), "the editor");
  type(name, "Record who picked it up");
  type(app.main().querySelector('textarea[name="steps.0.params.note"]'), "Picked up by {{ run.requested_by }}. Ticket: {{ input.ticket }}");
  const wait = app.main().querySelector('input[name="steps.0.requires_approval"]');
  wait.checked = true;
  fire(wait, "change");
  fire(app.main().querySelector("form"), "submit");
  await app.until(() => /^#\/alerts\/playbooks\/pb_/.test(app.hash()) && /This playbook has not run yet/.test(app.text()), "the new playbook");
  assert.equal(app.sent("POST", "/v1/playbooks")[0].status, 201);
  const id = app.hash().split("/").pop();
  assert.deepEqual(a11yProblems(app.document), []);

  app.go("#/alerts/playbooks/" + id + "?alert=" + encodeURIComponent(alertId));
  await app.until(() => /alert=/.test(app.hash()) && findByText(app.main().querySelector(".page-actions"), "Ask for a run", "button"), "the run button");
  await tick(30); // the page is told about the new query a moment after the address changes
  findByText(app.main().querySelector(".page-actions"), "Ask for a run", "button").click();
  const overlaysEl = app.document.getElementById("overlays");
  const dialog = await app.until(() => overlaysEl.querySelector('[role="dialog"] input[name="input.ticket"]') && overlaysEl.querySelector('[role="dialog"]'), "the run dialog");
  assert.equal(dialog.querySelector('input[name="alert_id"]').value, alertId);
  type(dialog.querySelector('input[name="input.ticket"]'), "SEC-2001");
  findByText(dialog, "Dry run", "button").click();
  await app.until(() => /Nothing was sent/.test(textOf(dialog)), "the dry run");
  assert.match(textOf(dialog.querySelector(".playbooks-dry")), /Picked up by admin@example\.com\. Ticket: SEC-2001/);
  findByText(dialog, "Ask for the run", "button").click();
  await app.until(() => /^#\/alerts\/playbooks\/runs\/run_/.test(app.hash()) && /About this run/.test(app.text()), "the run");
  const run = JSON.parse(app.sent("POST", "/v1/playbooks/" + id + "/run")[0].reply);
  assert.equal(run.status, "pending_approval");
  assert.match(app.text(), /You asked for this run, so someone else must approve it\./, "the server's requester is this account");
  assert.deepEqual(app.main().querySelectorAll(".page-actions button").map((b) => textOf(b)), ["Cancel the run"]);
  assert.deepEqual(a11yProblems(app.document), []);

  findByText(app.main().querySelector(".page-actions"), "Cancel the run", "button").click();
  const cancel = await app.until(() => overlaysEl.querySelector('[role="dialog"] form'), "the cancel dialog");
  fire(cancel, "submit");
  await app.until(() => /Status\s*Cancelled/.test(app.text()), "the cancelled run");

  app.go("#/alerts/playbooks");
  await app.until(() => findByText(app.main(), "Switch all playbooks off", "button") && /Record who picked it up/.test(app.text()), "the list");
  findByText(app.main(), "Switch all playbooks off", "button").click();
  const off = await app.until(() => overlaysEl.querySelector('[role="dialog"] form'), "the off dialog");
  type(off.querySelector('textarea[name="reason"]'), "Testing the switch");
  const sure = off.querySelector('input[name="sure"]');
  sure.checked = true;
  fire(sure, "change");
  fire(off, "submit");
  await app.until(() => /Playbooks are switched off: Testing the switch/.test(app.text()), "the off notice");
  findByText(app.main().querySelector(".playbooks-switch"), "Switch on", "button").click();
  const on = await app.until(() => overlaysEl.querySelector('[role="dialog"] form'), "the on dialog");
  fire(on, "submit");
  await app.until(() => /Playbooks are on/.test(app.text()), "playbooks on again");
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});
