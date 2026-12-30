// A report run that holds less than the report asks for is never shown as a plain success.
//
// The server says three things about a run and about a preview (reports/service.py):
//   incomplete  the parts whose query did not read every matching event; the run is failed
//   cut         the parts that keep fewer rows than their query returned; the run is not a failure
//   complete    true only when nothing failed, is incomplete, was cut or was left out
// The pages that show a run put this next to its status: the list of runs, the line of
// the last run, what is said after "Run now", and the preview of a report in the form.
// The payloads are written here in the shapes the server answers (docs/site/reports/api.md).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "reports", "detail.js"));
const form = await import(join(WEB, "pages", "reports", "form.js"));
const index = await import(join(WEB, "pages", "reports", "index.js"));
const model = await import(join(WEB, "pages", "reports", "model.js"));

function person(permissions) {
  return { user: { id: "usr_0001", username: "ana@example.com", name: "Ana" }, roles: [{ id: "analyst", name: "analyst" }], permissions, csrf_token: "token" };
}
const WRITER = ["dashboards:read", "dashboards:write", "query:run", "sinks:read"];

const REPORT = {
  id: "rep_0007", name: "Weekly sign-in review", description: "For the Monday review.", schedule: "weekly monday 08:00", timezone: "UTC",
  schedule_text: "Every Monday at 08:00 UTC", format: "html", delivery: null, section_count: 2, dashboard_id: null, query: null,
  enabled: true, owner: "ana@example.com", created_by: "ana@example.com", last_run_at: "2026-12-21T08:00:04Z", last_status: "succeeded", last_run_id: "rrun_cut",
  next_run_at: "2026-12-28T08:00:00Z", created_at: "2026-12-01T10:00:00.000000Z", updated_at: "2026-12-01T10:00:00.000000Z", version: 2,
  range: { start: "-7d", end: "now" },
  sections: [{ id: "sec_01", title: "Events", query: "action=login", kind: "table", limit: 10, options: {} }, { id: "sec_02", title: "By user", query: "* | stats count() by user", kind: "table", limit: 10, options: {} }],
};

function run(more) {
  const out = Object.assign(
    {
      id: "rrun_0001", report_id: REPORT.id, report_name: REPORT.name, trigger: "manual", scheduled_for: null, started_at: "2026-12-21T08:00:00Z", finished_at: "2026-12-21T08:00:04Z",
      status: "succeeded", error: null, ran_as: "ana@example.com", period: { start: "2026-12-14T08:00:00Z", end: "2026-12-21T08:00:00Z" }, range: null, format: "html", errors: 0,
      files: [{ name: "weekly-sign-in-review-20261221-0800.html", content_type: "text/html; charset=utf-8", bytes: 7177, sha256: "0f".repeat(32) }], bytes: 7177, delivery: null, skipped: [],
      incomplete: [], cut: [], complete: true, readable: true,
    },
    more || {},
  );
  out.run_id = out.id;
  if (out.download === undefined) out.download = out.files.length && out.readable ? "/v1/reports/" + REPORT.id + "/runs/" + out.id + "/download" : null;
  return out;
}
const listing = (items) => ({ items, total: items.length, next: null });

const REASON = "The result does not cover every matching event, so its figures are a lower bound. Read the newest 2 of 8 matching events (the scan limit is 2); the result covers those only. Narrow the time range or the filter.";
const CUT = { id: "sec_02", title: "By user", kept: 10, of: 250, at_least: false, limit: 10 };
const CUT_EVENTS = { id: "sec_01", title: "Events", kept: 10, of: 11, at_least: true, limit: 10 };
const INCOMPLETE = { id: "sec_01", title: "Events", code: "partial_result", message: REASON };
const UNVERIFIED = { id: "sec_02", title: "By user", code: "unverified_publication", message: "Segments were left out because their publication could not be verified." };

const cutRun = (more) => run(Object.assign({ id: "rrun_cut", cut: [CUT], complete: false }, more));
const incompleteRun = (more) => run(Object.assign({ id: "rrun_inc", status: "failed", errors: 1, error: "Events: " + REASON, incomplete: [INCOMPLETE], complete: false }, more));

async function openDetail(api, options) {
  const base = { getReport: async () => REPORT, listReportRuns: async () => listing([run()]) };
  const out = await mount(document, detail, Object.assign({ path: "/dashboards/reports/" + REPORT.id, params: { id: REPORT.id }, me: person(WRITER) }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(8);
  return out;
}
const rowOf = (el, id) => el.querySelectorAll("tbody tr[data-index]").find((tr) => tr.getAttribute("data-key") === id || textOf(tr).includes(id)) || null;
const resultOf = (tr) => tr.querySelector(".reports-run-result");
const marksOf = (node) => node.querySelectorAll(".badge").map((b) => textOf(b));

test("the words: what a part kept of its rows, and what a run holds less than the report asks for", () => {
  assert.equal(model.cutText(CUT), "10 of 250 rows");
  assert.equal(model.cutText(CUT_EVENTS), "10 of at least 11 rows");
  assert.equal(model.cutText({ kept: 1, of: 2500, at_least: false }), "1 of 2,500 rows");
  assert.equal(model.cutText({ kept: 5 }), "5 rows, and not all of them");

  assert.deepEqual(model.runShortfall(run()), { marks: [], lines: [], text: "" });
  assert.deepEqual(model.runShortfall(null), { marks: [], lines: [], text: "" });
  // A run made before the server said `complete` says nothing: there is nothing to go by.
  const old = run();
  delete old.incomplete;
  delete old.cut;
  delete old.complete;
  assert.deepEqual(model.runShortfall(old), { marks: [], lines: [], text: "" });

  const cut = model.runShortfall(cutRun({ cut: [CUT, CUT_EVENTS] }));
  assert.deepEqual(cut.marks, [{ label: "Rows left out", tone: "warn" }]);
  assert.deepEqual(cut.lines, [{ kind: "cut", text: "Rows left out: By user, 10 of 250 rows." }, { kind: "cut", text: "Rows left out: Events, 10 of at least 11 rows." }]);
  assert.equal(cut.text, "By user holds 10 of 250 rows; Events holds 10 of at least 11 rows.");

  const inc = model.runShortfall(incompleteRun({ incomplete: [INCOMPLETE, UNVERIFIED], errors: 2 }));
  assert.deepEqual(inc.marks, [{ label: "Incomplete result", tone: "warn" }]);
  assert.deepEqual(inc.lines.map((l) => l.kind), ["incomplete", "incomplete"]);
  assert.equal(inc.lines[0].text, "Incomplete: Events. " + REASON);
  assert.ok(inc.text.startsWith("2 parts do not cover every matching event: Events, By user."), inc.text);

  const skipped = model.runShortfall(run({ status: "delivered", skipped: [{ id: "sec_03", title: "Board", note: "Not shared with ana@example.com." }], complete: false }));
  assert.deepEqual(skipped.marks, [{ label: "Section left out", tone: "warn" }]);
  // The server says "not complete" and names nothing: the mark still stands.
  assert.deepEqual(model.runShortfall(run({ complete: false })).marks, [{ label: "Not complete", tone: "warn" }]);
  // A failed run says so already; a part that failed is not marked a second time.
  assert.deepEqual(model.runShortfall(run({ status: "failed", errors: 1, error: "Events: the query failed", complete: false })).marks, []);
});

test("the runs of a report: a run that left rows out and a run with an incomplete result say so next to their status", async () => {
  const runs = [cutRun({ status: "delivered", delivery: { status: "delivered", detail: "Sent to 2 recipients." } }), incompleteRun(), run({ id: "rrun_whole" }), run({ id: "rrun_events", cut: [CUT_EVENTS], complete: false })];
  const { el } = await openDetail({ listReportRuns: async () => listing(runs) });
  const rows = el.querySelectorAll("tbody tr[data-index]");
  assert.equal(rows.length, 4);

  const cut = rows[0];
  assert.deepEqual(marksOf(resultOf(cut)), ["Finished and sent", "Rows left out"], "the status is not alone");
  assert.ok(textOf(cut).includes("Rows left out: By user, 10 of 250 rows."), textOf(cut));

  const inc = rows[1];
  assert.deepEqual(marksOf(resultOf(inc)), ["Failed", "Incomplete result"]);
  assert.ok(textOf(inc).includes("Incomplete: Events. " + REASON), textOf(inc));
  assert.equal(textOf(inc).split(REASON).length - 1, 1, "the reason is printed once, not also as the run's error");
  assert.ok(textOf(resultOf(inc)).includes("1 part failed"));

  assert.deepEqual(marksOf(resultOf(rows[2])), ["Finished"], "a complete run carries its status and nothing else");
  assert.equal(textOf(rows[2]).includes("left out"), false);

  assert.ok(textOf(rows[3]).includes("Rows left out: Events, 10 of at least 11 rows."), textOf(rows[3]));
  assert.deepEqual(a11yProblems(document), []);
});

test("the runs of a report: a failed run without output lists every incomplete part, and a run this reader may not open keeps its mark", async () => {
  const noFiles = incompleteRun({ files: [], bytes: 0, incomplete: [INCOMPLETE, UNVERIFIED], errors: 2 });
  const withheld = cutRun({ id: "rrun_other", readable: false, download: null, not_readable_reason: "This run was made with another account's access to data, so its output is not shown to you." });
  const { el } = await openDetail({ listReportRuns: async () => listing([noFiles, withheld]) });
  const rows = el.querySelectorAll("tbody tr[data-index]");
  assert.ok(textOf(rows[0]).includes("Incomplete: Events. " + REASON));
  assert.ok(textOf(rows[0]).includes("Incomplete: By user. Segments were left out"));
  assert.ok(textOf(resultOf(rows[0])).includes("2 parts failed"));
  assert.deepEqual(marksOf(resultOf(rows[1])), ["Finished", "Rows left out"]);
  assert.equal(textOf(rows[1]).includes("10 of 250"), false, "what the run holds is not told to a reader who may not open it");
  assert.ok(textOf(rows[1]).includes("another account's access"));
});

test("the last run of a report says when it was not complete, on its page and in the list", async () => {
  const { el } = await openDetail({ listReportRuns: async () => listing([cutRun(), run({ id: "rrun_older" })]) });
  const last = el.querySelector(".reports-last");
  assert.deepEqual(marksOf(last), ["Finished", "Rows left out"], "taken from the run the report names as its last");

  const whole = await openDetail({ getReport: async () => Object.assign({}, REPORT, { last_run_id: "rrun_older" }), listReportRuns: async () => listing([cutRun(), run({ id: "rrun_older" })]) });
  assert.deepEqual(marksOf(whole.el.querySelector(".reports-last")), ["Finished"]);

  // The list has no runs to read: it shows what the report itself says of its last run.
  const reports = listing([Object.assign({}, REPORT, { id: "rep_a", name: "Cut last time", last_complete: false }), Object.assign({}, REPORT, { id: "rep_b", name: "Whole last time", last_complete: true }), Object.assign({}, REPORT, { id: "rep_c", name: "Says nothing" })]);
  const list = await mount(document, index, { path: "/dashboards/reports", me: person(WRITER), api: { listReports: async () => reports } });
  await tick(8);
  const cells = list.el.querySelectorAll(".reports-last");
  assert.deepEqual(cells.map(marksOf), [["Finished", "Not complete"], ["Finished"], ["Finished"]]);
  assert.deepEqual(a11yProblems(document), []);
});

test("Run now: a run that left rows out is not announced as a success, and an incomplete one says what is missing", async () => {
  let answer = cutRun();
  const { el } = await openDetail({ runReport: async () => answer, listReportRuns: async () => listing([answer]) });
  fire(findByText(el, "Run now", "button"), "click");
  await tick(12);
  let said = toasts(document).querySelectorAll(".toast").at(-1);
  assert.match(textOf(said), /The report ran, but it does not hold everything: By user holds 10 of 250 rows\./);
  assert.equal(said.classList.contains("toast-success"), false);

  answer = incompleteRun();
  fire(findByText(el, "Run now", "button"), "click");
  await tick(12);
  said = toasts(document).querySelectorAll(".toast").at(-1);
  assert.match(textOf(said), /^The run failed: Events: The result does not cover every matching event/);
  assert.equal(said.classList.contains("toast-error"), true);

  answer = run();
  fire(findByText(el, "Run now", "button"), "click");
  await tick(12);
  said = toasts(document).querySelectorAll(".toast").at(-1);
  assert.equal(textOf(said).includes("The report ran. Its output is under Runs."), true);
  assert.equal(said.classList.contains("toast-success"), true);
});

test("the preview of a report says when rows were left out or a result is incomplete, before the report is saved", async () => {
  const file = { name: "preview.html", content_type: "text/html; charset=utf-8", bytes: 120, text: "<html></html>" };
  const base = { format: "html", period: { start: "2026-12-14T08:00:00Z", end: "2026-12-21T08:00:00Z" }, ran_as: "ana@example.com", errors: 0, error: null, incomplete: [], cut: [], complete: true, files: [file] };
  let answer = Object.assign({}, base, { cut: [CUT], complete: false });
  const { el } = await mount(document, form, { path: "/dashboards/reports/new", me: person(WRITER), api: { listSinks: async () => listing([]), listDashboards: async () => listing([]), listCompliancePacks: async () => listing([]), previewReport: async () => answer } });
  await tick(8);
  type(el.querySelector('input[name="name"]'), "Weekly");
  type(el.querySelector('textarea[name="sections.0.query"]'), "* | stats count() by user");
  const preview = async () => {
    fire(findByText(el, "Preview", "button"), "click");
    await tick(8);
    return el.querySelector(".reports-preview .notice");
  };
  let note = await preview();
  assert.equal(note.classList.contains("notice-warn"), true, "a preview that left rows out is not an all-clear");
  assert.match(textOf(note), /Not every row is in it: By user holds 10 of 250 rows\./);

  answer = Object.assign({}, base, { errors: 1, error: "Events: " + REASON, incomplete: [INCOMPLETE], complete: false });
  note = await preview();
  assert.equal(note.classList.contains("notice-warn"), true);
  assert.match(textOf(note), /^The preview failed: Events: The result does not cover every matching event/);
  assert.match(textOf(note), /A report with such a result fails when it runs and is not sent\./);

  answer = Object.assign({}, base, { complete: false });
  note = await preview();
  assert.equal(note.classList.contains("notice-warn"), true);
  assert.match(textOf(note), /holds less than the report asks for/);

  answer = base;
  note = await preview();
  assert.equal(note.classList.contains("notice-ok"), true);
  assert.equal(/left out|incomplete|less than/i.test(textOf(note)), false);
  assert.deepEqual(a11yProblems(document), []);
});
