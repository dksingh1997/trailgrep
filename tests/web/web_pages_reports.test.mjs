// pages/reports: the list, one report with its runs, and the form, over fixtures
// captured from the server (web/mock, built by web/mockgen/capture_more.py), then the
// whole path against the real server: create a report, run it, read the run.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";
import { boot } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "reports", "index.js"));
const detail = await import(join(WEB, "pages", "reports", "detail.js"));
const form = await import(join(WEB, "pages", "reports", "form.js"));
const model = await import(join(WEB, "pages", "reports", "model.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const LIST = fixture("GET_v1_reports.json");
const REPORT = fixture("GET_v1_reports_ID.json");
const RUNS = fixture("GET_v1_reports_ID_runs.json");
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const fail = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "GET", "/v1/reports"));
const primaries = (el) => el.querySelectorAll(".btn-primary");

// Someone who may change reports but may not run queries.
function noQuery() {
  const out = me("analyst");
  out.permissions = out.permissions.filter((p) => p !== "query:run");
  return out;
}

async function openDetail(api, options) {
  const base = { getReport: async () => REPORT, listReportRuns: async () => RUNS };
  const out = await mount(document, detail, Object.assign({ path: "/dashboards/reports/" + REPORT.id, params: { id: REPORT.id } }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

async function openForm(api, options) {
  const base = { getReport: async () => REPORT, listSinks: async () => fixture("GET_v1_sinks.json"), listDashboards: async () => fixture("GET_v1_dashboards.json"), listCompliancePacks: async () => fixture("GET_v1_compliance_packs.json") };
  const out = await mount(document, form, Object.assign({ path: "/dashboards/reports/new" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(5);
  return out;
}

test("a schedule is text plus a time zone, and a report is sent as its own keys only", () => {
  for (const text of ["daily 08:00", "weekly monday 08:00", "monthly 1 06:00", "monthly last 18:30"]) assert.equal(model.scheduleText(model.parseSchedule(text)), text);
  assert.deepEqual(model.parseSchedule("weekly mon 8:05"), { every: "weekly", day: "monday", time: "8:05" });
  assert.equal(model.scheduleText({ every: "weekly", day: "monday", time: "8:05" }), "weekly monday 08:05");
  assert.equal(model.parseSchedule("every other tuesday"), null);
  assert.equal(model.scheduleText({ every: "daily", time: "25:00" }), null);
  assert.deepEqual(model.FORMATS.map((f) => f.value), ["html", "csv", "json"], "there is no PDF");

  const body = model.reportBody(model.draftFromReport(REPORT), REPORT.version);
  assert.deepEqual(Object.keys(body).sort(), model.REPORT_FIELDS.concat("version").sort(), "nothing the server works out is sent back");
  for (const key of model.REPORT_FIELDS) assert.deepEqual(body[key], REPORT[key], key);
  assert.equal(body.version, REPORT.version);

  const emailed = model.draftFromReport(Object.assign({}, REPORT, { delivery: { type: "email", sink: "snk_1", subject: "Weekly" } }));
  assert.deepEqual(model.reportBody(emailed).delivery, { type: "email", sink: "snk_1", subject: "Weekly" });
  assert.equal(model.deliveryText({ type: "objstore", sink: "archive", prefix: "reports/weekly" }), "Object storage through archive under reports/weekly/");
  assert.equal(model.deliveryText(null), "Kept for download");
  assert.equal(model.isOwner(me("admin"), REPORT), true);
  assert.equal(model.isOwner(me("analyst"), REPORT), false);
});

test("the report list: loading, rows from the server, one way forward when empty, the server's words on failure", async () => {
  let answer;
  const { el, ctx } = await mount(document, index, { path: "/dashboards/reports", api: { listReports: () => new Promise((resolve) => { answer = resolve; }) } });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(LIST);
  await tick(5);
  assert.equal(rowsOf(el).length, LIST.items.length);
  const weekly = rowsOf(el).find((r) => /Weekly sign-in review/.test(textOf(r)));
  assert.match(textOf(weekly), /Every Monday at 08:00 Europe\/London.*HTML.*Kept for download.*demo-analyst.*Finished/);
  assert.match(textOf(rowsOf(el).find((r) => /SOC 2/.test(textOf(r)))), /Never run/);
  assert.equal(weekly.querySelector("a").getAttribute("href"), "#/dashboards/reports/rep_0002");
  assert.equal(el.querySelector('nav[aria-label="Dashboards, reports and compliance"] a[aria-current="page"]').textContent, "Reports");
  fire(weekly, "click");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards/reports/rep_0002", query: {} });
  assert.deepEqual(a11yProblems(document), []);

  const empty = await mount(document, index, { path: "/dashboards/reports", api: { listReports: async () => ({ items: [], total: 0, next: null }) } });
  await tick(5);
  assert.match(textOf(empty.el.querySelector(".empty")), /No reports yet/);
  assert.equal(empty.el.querySelectorAll(".empty a, .empty button").length, 1, "one action in the empty state");
  assert.equal(empty.el.querySelector(".empty a").getAttribute("href"), "#/dashboards/reports/new");

  const reader = await mount(document, index, { path: "/dashboards/reports", role: "reader", api: { listReports: async () => ({ items: [], total: 0, next: null }) } });
  await tick(5);
  assert.equal(findByText(reader.el, "New report", "a"), null);
  assert.match(textOf(reader.el.querySelector(".empty")), /needs the permission dashboards:write/);

  const broken = await mount(document, index, { path: "/dashboards/reports", api: { listReports: fail(500, "internal_error", "The report store did not answer.") } });
  await tick(5);
  assert.match(textOf(broken.el.querySelector(".error-panel")), /Could not load reports.*The report store did not answer\./);
  assert.ok(findByText(broken.el, "Retry", "button"));
  assert.deepEqual(a11yProblems(document), []);
});

test("a report shows its schedule, its sections and its runs; a file is downloaded by name", async () => {
  const downloads = [];
  const { el, calls } = await openDetail({ downloadReportRun: async (...args) => { downloads.push(args); return "<!DOCTYPE html>"; } });
  assert.equal(textOf(el.querySelector("h1")), REPORT.name);
  const facts = textOf(sectionOf(el, "Schedule and output"));
  assert.match(facts, /Runs\s*Every Monday at 08:00 Europe\/London/);
  assert.match(facts, /Time zone\s*Europe\/London/);
  assert.match(facts, /Covers\s*The 7 days before it runs/);
  assert.match(facts, /Format\s*HTML/);
  assert.match(facts, /Output\s*Kept for download/);
  assert.match(facts, /Runs as\s*admin@example\.com/);
  const holds = sectionOf(el, "What it holds");
  assert.equal(holds.querySelectorAll(".reports-section").length, 2);
  assert.equal(holds.querySelector("pre").textContent, REPORT.sections[0].query);

  const run = RUNS.items[0];
  const row = rowsOf(sectionOf(el, "Runs"))[0];
  assert.match(textOf(row), /Run by hand.*admin@example\.com.*Finished/);
  assert.doesNotMatch(textOf(el), /queued/i, "a run is finished when it is listed");
  const file = row.querySelector("button");
  assert.equal(textOf(file), run.files[0].name);
  fire(file, "click");
  await tick(5);
  assert.deepEqual(downloads, [[REPORT.id, run.id, { file: run.files[0].name }, { raw: true }]]);
  assert.deepEqual(calls("listReportRuns")[0].args.slice(0, 2), [REPORT.id, { limit: 50 }]);
  assert.deepEqual(a11yProblems(document), []);
});

test("a run made with another data scope shows the reason, not a download", async () => {
  const reason = "This run was made with demo-analyst's access to data, which is not the same as yours, so its output is not shown to you. Run the report yourself (POST /v1/reports/rep_0002/run) to get it with your own access.";
  const hidden = Object.assign({}, RUNS.items[0], { id: "rrun_0002", readable: false, download: null, not_readable_reason: reason, ran_as: "demo-analyst" });
  const failed = Object.assign({}, RUNS.items[0], { id: "rrun_0003", status: "failed", files: [], download: null, error: "The owner of this report no longer holds query:run." });
  const { el } = await openDetail({ listReportRuns: async () => ({ items: [hidden, failed, RUNS.items[0]], total: 3, next: null }) });
  const rows = rowsOf(sectionOf(el, "Runs"));
  assert.equal(textOf(rows[0].querySelector(".reports-withheld")), reason);
  assert.equal(rows[0].querySelector("button"), null, "no download is offered for it");
  assert.match(textOf(rows[1]), /Failed.*The owner of this report no longer holds query:run\./);
  assert.equal(rows[1].querySelector("button"), null);
  assert.ok(rows[2].querySelector("button"));
  assert.deepEqual(a11yProblems(document), []);
});

test("running needs query:run, and the answer is the finished run", async () => {
  const sent = [];
  const finished = fixture("POST_v1_reports_ID_run.json");
  const { el } = await openDetail({ runReport: async (...args) => { sent.push(args); return finished; } });
  assert.equal(primaries(el.querySelector(".page-head")).length, 1, "one primary action");
  fire(findByText(el, "Run now", "button"), "click");
  await tick(10);
  assert.deepEqual(sent, [[REPORT.id, {}, undefined]], "a report with no delivery just runs");
  assert.match(textOf(toasts(document)), /The report ran\. Its output is under Runs\./);

  const withDelivery = Object.assign({}, REPORT, { delivery: { type: "email", sink: "snk_mail" } });
  const sending = await openDetail({ getReport: async () => withDelivery, runReport: async (...args) => { sent.push(args); return finished; } });
  fire(findByText(sending.el, "Run now", "button"), "click");
  await tick(5);
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.match(textOf(dialog), /Email through snk_mail/);
  fire(findByText(dialog, "Run without sending", "button"), "click");
  await tick(10);
  assert.deepEqual(sent.at(-1), [REPORT.id, {}, { query: { deliver: "false" } }]);

  const limited = await openDetail({}, { me: noQuery() });
  assert.equal(findByText(limited.el, "Run now", "button"), null, "not offered without query:run");
  assert.match(textOf(limited.el), /Running a report uses your access to data, which needs the permission query:run/);

  const refused = await openDetail({ runReport: fail(403, "forbidden", "Running a report runs its queries with your access, which needs the permission query:run.", { needs: ["query:run"] }) });
  fire(findByText(refused.el, "Run now", "button"), "click");
  await tick(10);
  assert.match(textOf(toasts(document)), /Could not run the report: Running a report runs its queries with your access/);

  const failedRun = await openDetail({ runReport: async () => Object.assign({}, finished, { status: "failed", error: "Section 1 did not parse." }) });
  fire(findByText(failedRun.el, "Run now", "button"), "click");
  await tick(10);
  assert.match(textOf(toasts(document)), /The run failed: Section 1 did not parse\./);
  assert.deepEqual(a11yProblems(document), []);
});

test("only the owner changes a report; anyone else takes ownership first", async () => {
  const owner = await openDetail({});
  assert.equal(findByText(owner.el, "Edit", "a").getAttribute("href"), "#/dashboards/reports/" + REPORT.id + "/edit");
  assert.equal(findByText(owner.el, "Take ownership", "button"), null);

  const taken = [];
  const other = await openDetail({ takeReportOwnership: async (...args) => { taken.push(args); return Object.assign({}, REPORT, { owner: "demo-analyst" }); } }, { role: "analyst" });
  assert.equal(findByText(other.el, "Edit", "a"), null, "the edit the server would refuse is not offered");
  assert.match(textOf(other.el), /Only its owner, admin@example\.com, can change this report/);
  fire(findByText(other.el, "Take ownership", "button"), "click");
  await tick(5);
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.match(textOf(dialog), /use your access to data instead of admin@example\.com's/);
  fire(findByText(dialog, "Take ownership", "button"), "click");
  await tick(10);
  assert.deepEqual(taken, [[REPORT.id, {}]]);
  assert.equal(other.calls("getReport").length, 2, "the report is read again");

  const edit = await openForm({}, { role: "analyst", path: "/dashboards/reports/" + REPORT.id + "/edit", params: { id: REPORT.id } });
  assert.match(textOf(edit.el.querySelector(".error-panel")), /Only its owner can change this report.*take ownership/);
  assert.equal(edit.el.querySelector("form"), null);

  const reader = await openDetail({}, { role: "reader" });
  assert.deepEqual(reader.el.querySelectorAll(".page-actions button, .page-actions a").length, 0, "a reader gets no actions");
  const missing = await openDetail({ getReport: fail(404, "not_found", "no report with id 'rep_x'") });
  assert.match(textOf(missing.el.querySelector(".error-panel")), /This report was not found.*no report with id 'rep_x'/);
  assert.deepEqual(a11yProblems(document), []);
});

test("the form builds the schedule text, sends only a report's keys and puts a refusal under its field", async () => {
  const sent = [];
  const made = await openForm({ createReport: async (body) => { sent.push(body); return Object.assign({}, REPORT, { id: "rep_new" }); } });
  const el = made.el;
  assert.equal(primaries(el).length, 1);
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0, "nothing is sent while the form is incomplete");
  assert.match(textOf(el.querySelector('input[name="name"]').closest(".field")), /Give the report a name/);
  type(el.querySelector('input[name="name"]'), "Daily root use");
  const every = el.querySelector('select[name="every"]');
  every.value = "monthly";
  fire(every, "change");
  const day = el.querySelector('select[name="day"]');
  day.value = "last";
  fire(day, "change");
  type(el.querySelector('input[name="time"]'), "6:30");
  type(el.querySelector('input[name="timezone"]'), "Europe/Berlin");
  type(el.querySelector('textarea[name="sections.0.query"]'), "ecs.user.name=root | stats count() by ecs.event.action");
  assert.deepEqual(el.querySelectorAll('select[name="format"] option').map((o) => o.value), ["html", "csv", "json"]);
  assert.deepEqual(a11yProblems(document), []);
  fire(el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], {
    name: "Daily root use",
    description: "",
    schedule: "monthly last 06:30",
    timezone: "Europe/Berlin",
    range: { start: "-7d", end: "now" },
    sections: [{ title: "", query: "ecs.user.name=root | stats count() by ecs.event.action", kind: "table", limit: 100, options: {} }],
    format: "html",
    delivery: null,
    enabled: true,
  });
  assert.deepEqual(made.ctx.navigations.at(-1), { kind: "navigate", path: "/dashboards/reports/rep_new", query: {} });

  // Editing sends the version; a refusal that names a field lands under it, any other
  // is printed with the server's words.
  let answer = fail(400, "invalid_resource", "The schedule 'weekly monday 8' is not understood.", { field: "schedule" });
  const edit = await openForm({ updateReport: (...args) => { sent.push(args); return answer(); } }, { path: "/dashboards/reports/" + REPORT.id + "/edit", params: { id: REPORT.id } });
  assert.equal(edit.el.querySelector('input[name="name"]').value, REPORT.name);
  assert.equal(edit.el.querySelector('select[name="every"]').value, "weekly");
  assert.equal(edit.el.querySelector('select[name="day"]').value, "monday");
  assert.equal(edit.el.querySelectorAll(".reports-form-section").length, 2);
  fire(edit.el.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.at(-1)[0], REPORT.id);
  assert.equal(sent.at(-1)[1].version, REPORT.version);
  assert.equal(sent.at(-1)[1].section_count, undefined);
  assert.match(textOf(edit.el.querySelector('input[name="time"]').closest(".field")), /is not understood/);
  answer = fail(403, "forbidden", "Only its owner, demo-analyst, can change this report, because it runs with the owner's access. Take ownership first (POST /v1/reports/rep_0002/take-ownership); it then runs as you.");
  fire(edit.el.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(edit.el.querySelector(".form-error")), /Could not save the report.*Only its owner, demo-analyst, can change this report/);
  assert.deepEqual(a11yProblems(document), []);
});

test("delivery offers only destinations of the right kind, and says where to add one", async () => {
  const { el } = await openForm({});
  const deliver = el.querySelector('select[name="deliver"]');
  assert.deepEqual(deliver.querySelectorAll("option").map((o) => o.value), ["keep", "email", "objstore", "sink"]);
  deliver.value = "email";
  fire(deliver, "change");
  assert.match(textOf(el.querySelector(".reports-form-deliver")), /There is no email destination yet/, "the demo has only a webhook");
  assert.equal(findByText(el.querySelector(".reports-form-deliver"), "Alert destinations", "a").getAttribute("href"), "#/settings/sinks");

  const sinks = { items: [{ id: "snk_mail", name: "Security mailbox", type: "email", enabled: true }, { id: "snk_s3", name: "Archive bucket", type: "objstore", enabled: true }, { id: "snk_hook", name: "Hook", type: "webhook", enabled: true }] };
  const sent = [];
  const withSinks = await openForm({ listSinks: async () => sinks, createReport: async (body) => { sent.push(body); return Object.assign({}, REPORT, { id: "rep_new" }); }, previewReport: async (body) => { sent.push(["preview", body]); return fixture("POST_v1_reports_preview.json"); } });
  const pick = withSinks.el.querySelector('select[name="deliver"]');
  pick.value = "objstore";
  fire(pick, "change");
  assert.deepEqual(withSinks.el.querySelectorAll('select[name="sink"] option').map((o) => o.value), ["snk_s3"]);
  type(withSinks.el.querySelector('input[name="prefix"]'), "reports/weekly");
  type(withSinks.el.querySelector('input[name="name"]'), "Archive");
  type(withSinks.el.querySelector('textarea[name="sections.0.query"]'), "* | stats count()");
  fire(findByText(withSinks.el, "Preview", "button"), "click");
  await tick(5);
  assert.equal(sent[0][0], "preview");
  assert.match(textOf(withSinks.el.querySelector(".reports-preview")), /The preview ran with your access to data and was not saved/);
  assert.equal(withSinks.el.querySelectorAll(".reports-preview button").length, 1, "the preview file can be saved");
  fire(withSinks.el.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent.at(-1).delivery, { type: "objstore", sink: "snk_s3", prefix: "reports/weekly" });
  assert.deepEqual(a11yProblems(document), []);

  const denied = await openForm({}, { role: "reader" });
  assert.match(textOf(denied.el), /Your role cannot create reports.*dashboards:write/);
  assert.deepEqual(denied.names(), []);
});

test("inside the app, against the real server: create a report, run it, read the run", async (t) => {
  const app = await boot(t, { hash: "#/dashboards/reports" });
  await app.until(() => /No reports yet/.test(app.text()), "the empty list");
  assert.deepEqual(app.currentNav(), ["Dashboards"]);
  assert.equal(app.main().querySelectorAll(".empty a, .empty button").length, 1);
  app.go("#/dashboards/reports/new");
  const name = await app.until(() => app.main().querySelector('input[name="name"]'), "the form");
  type(name, "Sign-ins by outcome");
  type(app.main().querySelector('textarea[name="sections.0.query"]'), "_type=okta:system | stats count() as events by ecs.event.outcome");
  assert.deepEqual(a11yProblems(app.document), []);
  fire(app.main().querySelector("form"), "submit");
  await app.until(() => /^#\/dashboards\/reports\/rep_/.test(app.hash()) && /Schedule and output/.test(app.text()), "the new report");
  assert.match(app.text(), /Every Monday at 08:00 UTC/);
  await app.until(() => /This report has not run yet/.test(app.text()), "no runs yet");
  const created = app.sent("POST", "/v1/reports")[0];
  assert.equal(created.status, 201);
  assert.deepEqual(Object.keys(JSON.parse(created.body)).sort(), model.REPORT_FIELDS.slice().sort());

  findByText(app.main().querySelector(".page-actions"), "Run now", "button").click();
  await app.until(() => app.main().querySelector(".reports-files button"), "the finished run", 20000);
  const id = app.hash().split("/").pop();
  const run = JSON.parse(app.sent("POST", "/v1/reports/" + id + "/run").at(-1).reply);
  assert.equal(run.status, "succeeded");
  assert.equal(run.readable, true);
  assert.equal(textOf(app.main().querySelector(".reports-files button")), run.files[0].name);
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});

test("the form asks for the compliance packs with no query, which is all that route accepts", async () => {
  // GET /v1/compliance/packs refuses any query parameter (src/trailgrep/api/routes/compliance.py
  // `_only_query`), and the form treats a refused list as an empty one: with `limit` in the
  // request the pack choice was empty and nothing said why.
  const asked = {};
  const note = (name, answer) => async (query) => { asked[name] = query; return fixture(answer); };
  await openForm({
    listSinks: note("sinks", "GET_v1_sinks.json"),
    listDashboards: note("dashboards", "GET_v1_dashboards.json"),
    listCompliancePacks: note("packs", "GET_v1_compliance_packs.json"),
  });
  assert.equal(asked.packs, undefined);
  assert.deepEqual(asked.dashboards, { limit: 200 });
  assert.deepEqual(asked.sinks, { limit: 200 });
});
