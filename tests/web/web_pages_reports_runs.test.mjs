// pages/reports: delivery through any destination, a run with a period of its own, what
// the rows of the runs say (sent where, what was left out, a one-off period) and how to
// get a PDF. The payloads are written here in the shapes the server answers
// (src/trailgrep/reports/model.py `view`, api/routes/reports.py `_run_view`,
// reports/deliver.py `deliver`), then the same path runs against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, key, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";
import { api as client, boot } from "./appkit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "reports", "detail.js"));
const form = await import(join(WEB, "pages", "reports", "form.js"));
const index = await import(join(WEB, "pages", "reports", "index.js"));
const model = await import(join(WEB, "pages", "reports", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

// GET /v1/me, as far as these pages read it.
function person(permissions, username) {
  return { user: { id: "usr_0001", username: username || "ana@example.com", name: "Ana" }, roles: [{ id: "analyst", name: "analyst" }], permissions, csrf_token: "token" };
}
const WRITER = ["dashboards:read", "dashboards:write", "query:run", "sinks:read"];

// GET /v1/reports/{id}
const REPORT = {
  id: "rep_0007", name: "Weekly sign-in review", description: "For the Monday review.", schedule: "weekly monday 08:00", timezone: "UTC",
  schedule_text: "Every Monday at 08:00 UTC", format: "html", delivery: null, section_count: 1, dashboard_id: null, query: "* | stats count()",
  enabled: true, owner: "ana@example.com", created_by: "ana@example.com", last_run_at: "2026-12-21T08:00:04Z", last_status: "delivered", last_run_id: "rrun_0003",
  next_run_at: "2026-12-28T08:00:00Z", created_at: "2026-12-01T10:00:00.000000Z", updated_at: "2026-12-01T10:00:00.000000Z", version: 2,
  range: { start: "-7d", end: "now" }, sections: [{ id: "sec_01", title: "Events", query: "* | stats count()", kind: "stat", limit: 100, options: {} }],
};

// One row of GET /v1/reports/{id}/runs, and the answer of POST /v1/reports/{id}/run.
function run(more) {
  const out = Object.assign(
    {
      id: "rrun_0001", report_id: REPORT.id, report_name: REPORT.name, trigger: "manual", scheduled_for: null, started_at: "2026-12-21T08:00:00Z", finished_at: "2026-12-21T08:00:04Z",
      status: "succeeded", error: null, ran_as: "ana@example.com", period: { start: "2026-12-14T08:00:00Z", end: "2026-12-21T08:00:00Z" }, range: null, format: "html", errors: 0,
      files: [{ name: "weekly-sign-in-review-20261221-0800.html", content_type: "text/html; charset=utf-8", bytes: 7177, sha256: "0f".repeat(32) }], bytes: 7177, delivery: null, skipped: [], readable: true,
    },
    more || {},
  );
  out.run_id = out.id;
  if (out.download === undefined) out.download = out.files.length && out.readable ? "/v1/reports/" + REPORT.id + "/runs/" + out.id + "/download" : null;
  return out;
}
const listing = (items) => ({ items, total: items.length, next: null });
const SINKS = listing([
  { id: "snk_mail", name: "Security mailbox", type: "email", kind: "email", enabled: true },
  { id: "snk_chat", name: "SOC channel", type: "slack", kind: "slack", enabled: true },
  { id: "snk_hook", name: "Ticket hook", type: "webhook", kind: "webhook", enabled: false },
]);
const refuse = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "POST", "/v1/reports"));
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const dialogOf = () => overlays(document).querySelectorAll('[role="dialog"]').at(-1) || null;
const fieldOf = (root, name) => root.querySelector('[name="' + name + '"]').closest(".field");

async function openDetail(api, options) {
  const base = { getReport: async () => REPORT, listReportRuns: async () => listing([run()]) };
  const out = await mount(document, detail, Object.assign({ path: "/dashboards/reports/" + REPORT.id, params: { id: REPORT.id }, me: person(WRITER) }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

async function openForm(api, options) {
  const base = { getReport: async () => REPORT, listSinks: async () => SINKS, listDashboards: async () => listing([]), listCompliancePacks: async () => listing([]) };
  const out = await mount(document, form, Object.assign({ path: "/dashboards/reports/new", me: person(WRITER) }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

test("a delivery through any destination is read, shown and sent back as the server stores it", () => {
  const stored = { type: "sink", sink_id: "snk_chat" };
  const draft = model.draftFromReport(Object.assign({}, REPORT, { delivery: stored }));
  assert.equal(draft.deliver, "sink");
  assert.equal(draft.sink, "snk_chat");
  assert.deepEqual(model.reportBody(draft).delivery, stored, "type sink names its destination as sink_id, and carries no subject or prefix");
  assert.equal(model.deliveryText(stored), "Through the destination snk_chat");
  assert.deepEqual(model.DELIVERIES.map((d) => d.value), ["keep", "email", "objstore", "sink"], "the delivery types of reports/model.py, and keeping it only");

  assert.deepEqual(model.runBody({ period: "-30d" }, false), { range: { start: "-30d", end: "now" } });
  assert.deepEqual(model.runBody({ period: "custom", start: " 2026-12-01T00:00:00Z ", end: "" }, false), { range: { start: "2026-12-01T00:00:00Z", end: "now" } });
  assert.deepEqual(model.runBody({ period: "-24h", send: false }, true), { range: { start: "-24h", end: "now" }, deliver: false });
  assert.deepEqual(model.runBody({ period: "-24h", send: true }, true), { range: { start: "-24h", end: "now" } }, "sending is what the server does unless told not to");
  assert.equal(model.sentText(run({ status: "delivered", delivery: { type: "sink", sink: "SOC channel", sink_type: "slack", output: "linked", status: "delivered", detail: "Sent a summary to the slack sink SOC channel. It links to the download.", sent: 1 } })), "Sent a summary to the slack sink SOC channel. It links to the download.");
  assert.equal(model.sentText(run()), "");
});

test("the form offers every destination for a summary, saves type sink, and puts a refusal under the destination", async () => {
  const sent = [];
  let answer = refuse(400, "invalid_resource", "There is no sink with the id or name snk_chat. Create the sink first, or leave delivery out to keep the output for download.", { field: "delivery.sink_id" });
  const { el, ctx } = await openForm({ createReport: (body) => { sent.push(body); return answer(); } });
  const deliver = el.querySelector('select[name="deliver"]');
  assert.deepEqual(deliver.querySelectorAll("option").map((o) => o.value), ["keep", "email", "objstore", "sink"]);
  deliver.value = "sink";
  fire(deliver, "change");
  const pick = el.querySelector('select[name="sink"]');
  assert.deepEqual(pick.querySelectorAll("option").map((o) => textOf(o)), ["Security mailbox (email)", "SOC channel (slack)", "Ticket hook (webhook) (switched off)"], "any destination, each with its type");
  assert.match(textOf(fieldOf(el, "sink")), /Any other gets a short summary with a link to the download/);
  assert.equal(el.querySelector('input[name="subject"]'), null, "a summary has no subject of its own");
  pick.value = "snk_chat";
  fire(pick, "change");
  type(el.querySelector('input[name="name"]'), "Daily count");
  type(el.querySelector('textarea[name="sections.0.query"]'), "* | stats count()");
  assert.deepEqual(a11yProblems(document), []);

  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0].delivery, { type: "sink", sink_id: "snk_chat" });
  assert.match(textOf(fieldOf(el, "sink").querySelector(".field-error")), /There is no sink with the id or name snk_chat/, "the server's words, under the field it names");
  assert.equal(ctx.navigations.length, 0);

  answer = async () => Object.assign({}, REPORT, { id: "rep_0008" });
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards/reports/rep_0008", query: {} });

  // Editing a report that is delivered this way shows the destination it has.
  const edit = await openForm({ getReport: async () => Object.assign({}, REPORT, { delivery: { type: "sink", sink_id: "SOC channel" } }) }, { path: "/dashboards/reports/" + REPORT.id + "/edit", params: { id: REPORT.id } });
  assert.equal(edit.el.querySelector('select[name="deliver"]').value, "sink");
  assert.equal(edit.el.querySelector('select[name="sink"]').value, "snk_chat", "a destination stored by name is found in the list");
  assert.deepEqual(a11yProblems(document), []);
});

test("without the permission to list destinations the form asks for the id or name and does not ask the server for the list", async () => {
  const sent = [];
  const noSinks = person(["dashboards:read", "dashboards:write", "query:run"]);
  const { el, names } = await openForm({ createReport: async (body) => { sent.push(body); return Object.assign({}, REPORT, { id: "rep_0009" }); } }, { me: noSinks });
  assert.ok(!names().includes("listSinks"), "sinks:read is needed for GET /v1/sinks");
  const deliver = el.querySelector('select[name="deliver"]');
  deliver.value = "email";
  fire(deliver, "change");
  assert.equal(el.querySelector('select[name="sink"]'), null);
  assert.match(textOf(fieldOf(el, "sink")), /Your role cannot list alert destinations \(that needs the permission sinks:read\)/);
  type(el.querySelector('input[name="name"]'), "Mailed");
  type(el.querySelector('textarea[name="sections.0.query"]'), "* | stats count()");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0);
  assert.match(textOf(fieldOf(el, "sink").querySelector(".field-error")), /Choose where to send it/);
  type(el.querySelector('input[name="sink"]'), "security-mail");
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0].delivery, { type: "email", sink: "security-mail" });
  assert.deepEqual(a11yProblems(document), []);
});

test("the rows of the runs say where the output was sent, what was left out and which period was one-off", async () => {
  const sentRun = run({ id: "rrun_0003", trigger: "schedule", scheduled_for: "2026-12-21T08:00:00Z", status: "delivered", delivery: { type: "email", sink: "Security mailbox", sink_type: "email", output: "attached", status: "delivered", detail: "Sent to 2 recipients.", sent: 1 } });
  const skippedRun = run({ id: "rrun_0002", range: { start: "-30d", end: "now" }, skipped: [{ id: "sec_02", title: "AWS activity", note: "This dashboard is not visible to ana@example.com, the account this run was made as, so it was left out of this run. Ask the dashboard's owner to share it, or take the section out of the report." }] });
  const unsent = run({ id: "rrun_0001", status: "failed", errors: 0, error: "The sink Security mailbox is disabled.", delivery: { type: "email", sink: "Security mailbox", sink_type: "email", output: null, status: "failed", detail: "The sink Security mailbox is disabled.", sent: 0 } });
  const { el } = await openDetail({ getReport: async () => Object.assign({}, REPORT, { delivery: { type: "email", sink: "snk_mail" } }), listReportRuns: async () => listing([sentRun, skippedRun, unsent]) });
  const rows = rowsOf(el);
  assert.equal(rows.length, 3);
  assert.match(textOf(rows[0]), /The schedule.*Finished and sent\s*Sent to 2 recipients\./);
  assert.match(textOf(rows[1]), /Run by hand.*Finished.*One-off period/);
  assert.match(rows[1].querySelector(".badge[title]").getAttribute("title"), /its own period: -30d to now\. The report's own period did not change/);
  assert.match(textOf(rows[1]), /Left out: AWS activity\. This dashboard is not visible to ana@example\.com/, "the server's reason, as it came");
  assert.equal(rows[0].querySelector(".reports-run-period .badge"), null, "a scheduled run covers the report's own period");
  assert.match(textOf(rows[2]), /Failed.*The sink Security mailbox is disabled\./);
  assert.ok(rows[2].querySelector("button"), "a run that could not be sent still keeps its output");
  assert.doesNotMatch(textOf(rows[2]), /Sent to/);

  // No route shows a report as a page, so printing is explained, not offered as a button.
  const help = el.querySelector(".reports-print-help");
  assert.match(textOf(help), /^Print or save as PDF: download the HTML file, open it, and use your browser's Print command/);
  assert.equal(findByText(el, "Print", "button"), null);
  assert.deepEqual(a11yProblems(document), []);

  const csv = await openDetail({ listReportRuns: async () => listing([run({ format: "csv", files: [{ name: "01-events.csv", content_type: "text/csv; charset=utf-8", bytes: 120, sha256: "0a".repeat(32) }] })]) });
  assert.equal(csv.el.querySelector(".reports-print-help"), null, "only an HTML file prints as a page");
  const hidden = await openDetail({ listReportRuns: async () => listing([run({ readable: false, download: null, not_readable_reason: "This run holds a dashboard that is not shared with you, so its output is not shown to you. Run the report yourself (POST /v1/reports/rep_0007/run): a dashboard you may not see is then left out." })]) });
  assert.equal(hidden.el.querySelector(".reports-print-help"), null, "nothing to print when the output is withheld");
  assert.match(textOf(rowsOf(hidden.el)[0]), /This run holds a dashboard that is not shared with you/);

  const list = await mount(document, index, { path: "/dashboards/reports", me: person(WRITER), api: { listReports: async () => listing([Object.assign({}, REPORT, { delivery: { type: "sink", sink_id: "snk_chat" } })]) } });
  await tick(5);
  assert.match(textOf(rowsOf(list.el)[0]), /Through the destination snk_chat.*Finished and sent/);
  assert.deepEqual(a11yProblems(document), []);
});

test("Run for another period sends the period for this run only, and keeps the output unsent unless asked", async () => {
  const sent = [];
  const answer = run({ id: "rrun_0009", range: { start: "-30d", end: "now" } });
  const { el, calls } = await openDetail({ runReport: async (...args) => { sent.push(args); return answer; } });
  assert.equal(el.querySelectorAll(".page-head .btn-primary").length, 1, "Run now stays the one primary action");
  fire(findByText(el, "Run for another period", "button"), "click");
  let dialog = dialogOf();
  assert.match(textOf(dialog), /The report's own period and schedule do not change/);
  assert.match(textOf(fieldOf(dialog, "period")), /On its schedule this report covers: the 7 days before it runs\./);
  assert.equal(dialog.querySelector('select[name="period"]').value, "-24h", "the first period that is not the report's own");
  assert.equal(fieldOf(dialog, "start").hidden, true);
  assert.equal(dialog.querySelector('input[name="send"]'), null, "nothing to send for a report that is only kept");
  assert.deepEqual(a11yProblems(document), []);
  const period = dialog.querySelector('select[name="period"]');
  period.value = "-30d";
  fire(period, "change");
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual(sent, [[REPORT.id, { range: { start: "-30d", end: "now" } }]]);
  assert.equal(dialogOf(), null, "the dialog closes when the run is back");
  assert.match(textOf(toasts(document)), /The report ran\. Its output is under Runs\./);
  assert.equal(calls("listReportRuns").length, 2, "the runs are read again");

  // Escape closes it and nothing is sent.
  fire(findByText(el, "Run for another period", "button"), "click");
  key(dialogOf(), "Escape");
  assert.equal(dialogOf(), null);
  assert.equal(sent.length, 1);

  // A report that is delivered: the one-off run is not sent unless the box is ticked.
  const mailed = await openDetail({ getReport: async () => Object.assign({}, REPORT, { delivery: { type: "email", sink: "snk_mail" } }), runReport: async (...args) => { sent.push(args); return run({ status: "delivered" }); } });
  fire(findByText(mailed.el, "Run for another period", "button"), "click");
  dialog = dialogOf();
  assert.match(textOf(dialog.querySelector('input[name="send"]').closest(".field")), /Also send the output\s*Email through snk_mail\. Left off, the output is only kept for download\./);
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual(sent.at(-1), [REPORT.id, { range: { start: "-24h", end: "now" }, deliver: false }]);
  fire(findByText(mailed.el, "Run for another period", "button"), "click");
  dialog = dialogOf();
  dialog.querySelector('input[name="send"]').checked = true;
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual(sent.at(-1), [REPORT.id, { range: { start: "-24h", end: "now" } }]);
  assert.match(textOf(toasts(document)), /The report ran and was sent\./);
});

test("dates of one's own: a missing start is said before anything is sent, and the server's refusal lands under From or To", async () => {
  const sent = [];
  let answer = refuse(400, "invalid_resource", "range.start is not a time. Use RFC 3339 (2026-12-24T10:00:00Z), a relative form (-15m, -24h, -7d) or now.", { field: "range.start" });
  const { el } = await openDetail({ runReport: (...args) => { sent.push(args); return answer(); } });
  fire(findByText(el, "Run for another period", "button"), "click");
  const dialog = dialogOf();
  const period = dialog.querySelector('select[name="period"]');
  period.value = "custom";
  fire(period, "change");
  assert.equal(fieldOf(dialog, "start").hidden, false);
  assert.equal(fieldOf(dialog, "end").hidden, false);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0);
  assert.match(textOf(fieldOf(dialog, "start").querySelector(".field-error")), /Say when the period starts/);

  type(dialog.querySelector('input[name="start"]'), "last month");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], [REPORT.id, { range: { start: "last month", end: "now" } }]);
  assert.match(textOf(fieldOf(dialog, "start").querySelector(".field-error")), /range\.start is not a time/);
  assert.ok(dialogOf(), "the dialog stays open on a refusal");

  answer = refuse(400, "invalid_resource", "range.end is not a time. Use RFC 3339 (2026-12-24T10:00:00Z), a relative form (-15m, -24h, -7d) or now.", { field: "range.end" });
  type(dialog.querySelector('input[name="start"]'), "2026-12-01T00:00:00Z");
  type(dialog.querySelector('input[name="end"]'), "yesterday");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent.at(-1), [REPORT.id, { range: { start: "2026-12-01T00:00:00Z", end: "yesterday" } }]);
  assert.match(textOf(fieldOf(dialog, "end").querySelector(".field-error")), /range\.end is not a time/);
  assert.equal(fieldOf(dialog, "start").querySelector(".field-error").hidden, true);

  answer = refuse(400, "invalid_resource", "range.start must be before range.end, so the run covers a period.", { field: "range" });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(fieldOf(dialog, "start").querySelector(".field-error")), /range\.start must be before range\.end/);

  // A refusal that names no field of the dialog is printed with the server's words.
  answer = refuse(403, "forbidden", "Running a report runs its queries with your access, which needs the permission query:run.", { needs: ["query:run"] });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialog.querySelector(".form-error")), /Could not run the report.*needs the permission query:run/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a one-off run is offered only to those who may run the report", async () => {
  const noQuery = await openDetail({}, { me: person(["dashboards:read", "dashboards:write"]) });
  assert.equal(findByText(noQuery.el, "Run for another period", "button"), null, "running needs query:run");
  assert.match(textOf(noQuery.el), /Running a report uses your access to data, which needs the permission query:run/);
  const reader = await openDetail({}, { me: person(["dashboards:read", "query:run"]) });
  assert.equal(findByText(reader.el, "Run for another period", "button"), null, "running needs dashboards:write");
  assert.equal(findByText(reader.el, "Run now", "button"), null);
  assert.ok(rowsOf(reader.el)[0].querySelector("button"), "a reader still downloads a run");
  assert.deepEqual(a11yProblems(document), []);
});

test("inside the app, against the real server: a report sent through a destination, run once for another period", async (t) => {
  const app = await boot(t, { hash: "#/dashboards/reports" });
  await app.until(() => app.main().querySelector(".reports-list .empty, .reports-list table"), "the list");
  // The demo has no destination of its own: add one that is switched off, so nothing is sent.
  const sink = await client.createSink({ name: "Report test hook", type: "webhook", enabled: false, config: { url: "https://hooks.example.com/trailgrep/reports" } });
  app.go("#/dashboards/reports/new");
  const name = await app.until(() => app.main().querySelector('input[name="name"]'), "the form");
  type(name, "Events through the webhook");
  type(app.main().querySelector('textarea[name="sections.0.query"]'), "* | stats count() as events");
  const deliver = app.main().querySelector('select[name="deliver"]');
  deliver.value = "sink";
  fire(deliver, "change");
  const pick = await app.until(() => app.main().querySelector('select[name="sink"]'), "the destinations");
  pick.value = sink.id;
  fire(pick, "change");
  const sinkId = sink.id;
  fire(app.main().querySelector("form"), "submit");
  await app.until(() => /^#\/dashboards\/reports\/rep_/.test(app.hash()) && /Schedule and output/.test(app.text()), "the new report");
  const created = JSON.parse(app.sent("POST", "/v1/reports")[0].reply);
  assert.deepEqual(created.delivery, { type: "sink", sink_id: sinkId }, "the server keeps a delivery of type sink");
  assert.match(app.text(), new RegExp("Output\\s*Through the destination " + sinkId));

  findByText(app.main().querySelector(".page-actions"), "Run for another period", "button").click();
  const dialog = await app.until(() => app.document.getElementById("overlays").querySelector('[role="dialog"]'), "the dialog");
  const period = dialog.querySelector('select[name="period"]');
  period.value = "-30d";
  fire(period, "change");
  assert.deepEqual(a11yProblems(app.document), []);
  fire(dialog.querySelector("form"), "submit");
  await app.until(() => app.main().querySelector(".reports-files button"), "the finished run", 20000);
  const answer = app.sent("POST", "/v1/reports/" + created.id + "/run").at(-1);
  assert.deepEqual(JSON.parse(answer.body), { range: { start: "-30d", end: "now" }, deliver: false });
  const finished = JSON.parse(answer.reply);
  assert.equal(finished.status, "succeeded", "kept, and not sent");
  assert.deepEqual(finished.range, { start: "-30d", end: "now" });
  assert.equal(finished.delivery, null);
  assert.match(textOf(app.main().querySelector("tbody tr[data-index]")), /One-off period/);
  assert.match(textOf(app.main().querySelector(".reports-print-help")), /Print or save as PDF/);

  // What the server refuses about the period lands in the dialog, in its words.
  findByText(app.main().querySelector(".page-actions"), "Run for another period", "button").click();
  const again = await app.until(() => app.document.getElementById("overlays").querySelector('[role="dialog"]'), "the dialog again");
  const other = again.querySelector('select[name="period"]');
  other.value = "custom";
  fire(other, "change");
  type(again.querySelector('input[name="start"]'), "now");
  type(again.querySelector('input[name="end"]'), "-7d");
  fire(again.querySelector("form"), "submit");
  await app.until(() => !again.querySelector('[name="start"]').closest(".field").querySelector(".field-error").hidden, "the refusal");
  assert.match(textOf(again.querySelector('[name="start"]').closest(".field").querySelector(".field-error")), /range\.start must be before range\.end/);
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});
