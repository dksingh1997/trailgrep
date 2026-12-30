// The list of reports and a last run that left something out.
//
// A list of reports has no runs to read. The report itself says how its last run went:
// `last_status`, and what that run does not hold: `last_complete` (false when anything
// is missing) and how many of its parts kept fewer rows than their query returned
// (`last_cut`), did not read every matching event (`last_incomplete`) or were left out
// (`last_skipped`). The list puts that beside the status with the marks a run gets, so
// "Finished" is never all that is said of a run that left rows out. A report that says
// none of it gets no mark: a reader who may not read the run is not told, and an answer
// without the fields says nothing either way.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "reports", "detail.js"));
const index = await import(join(WEB, "pages", "reports", "index.js"));
const model = await import(join(WEB, "pages", "reports", "model.js"));

const ME = { user: { id: "usr_0001", username: "ana@example.com", name: "Ana" }, roles: [{ id: "analyst", name: "analyst" }], permissions: ["dashboards:read", "dashboards:write", "query:run", "sinks:read"], csrf_token: "token" };

const REPORT = {
  id: "rep_0007", name: "Weekly sign-in review", description: "For the Monday review.", schedule: "weekly monday 08:00", timezone: "UTC",
  schedule_text: "Every Monday at 08:00 UTC", format: "html", delivery: null, section_count: 2, dashboard_id: null, query: null,
  enabled: true, owner: "ana@example.com", created_by: "ana@example.com", last_run_at: "2026-12-21T08:00:04Z", last_status: "succeeded", last_run_id: "rrun_0001",
  next_run_at: "2026-12-28T08:00:00Z", created_at: "2026-12-01T10:00:00.000000Z", updated_at: "2026-12-01T10:00:00.000000Z", version: 2,
  range: { start: "-7d", end: "now" },
  sections: [{ id: "sec_01", title: "Events", query: "action=login", kind: "table", limit: 10, options: {} }, { id: "sec_02", title: "By user", query: "* | stats count() by user", kind: "table", limit: 10, options: {} }],
};
let made = 0;
const report = (name, last) => Object.assign({}, REPORT, { id: "rep_" + (made += 1), name }, last);
const listing = (items) => ({ items, total: items.length, next: null });
const marksOf = (node) => node.querySelectorAll(".badge").map((b) => textOf(b));
const WHOLE = { last_complete: true, last_cut: 0, last_incomplete: 0, last_skipped: 0 };
const short = (counts) => Object.assign({ last_complete: false, last_cut: 0, last_incomplete: 0, last_skipped: 0 }, counts);

// The list of reports as it shows `reports`: the marks of the "Last run" cell, row by row.
async function lastRuns(reports) {
  const list = await mount(document, index, { path: "/dashboards/reports", me: ME, api: { listReports: async () => listing(reports) } });
  await tick(8);
  return { list, cells: list.el.querySelectorAll(".reports-last").map(marksOf) };
}

test("the list marks a last run that left something out with the marks a run gets", async () => {
  const { cells } = await lastRuns([
    report("Rows cut", short({ last_cut: 2 })),
    report("One section left out", short({ last_skipped: 1 })),
    report("Rows cut and sections left out", short({ last_cut: 1, last_skipped: 3 })),
    report("Failed, not every event read", short({ last_status: "failed", last_incomplete: 1 })),
    report("Sent with rows cut", short({ last_status: "delivered", last_cut: 1 })),
  ]);
  assert.deepEqual(cells, [
    ["Finished", "Rows left out"],
    ["Finished", "Section left out"],
    ["Finished", "Rows left out", "Sections left out"],
    ["Failed", "Incomplete result"],
    [model.runWord("delivered"), "Rows left out"],
  ]);
  assert.deepEqual(a11yProblems(document), []);
});

test("the report's own page goes by the same fields when its last run is not among the runs it read", async () => {
  const api = { getReport: async () => Object.assign({}, REPORT, { last_run_id: "rrun_gone" }, short({ last_cut: 1 })), listReportRuns: async () => listing([]) };
  const page = await mount(document, detail, { path: "/dashboards/reports/" + REPORT.id, params: { id: REPORT.id }, me: ME, api });
  await tick(8);
  assert.deepEqual(marksOf(page.el.querySelector(".reports-last")), ["Finished", "Rows left out"]);
});

test("the words for what a report says of its last run", () => {
  const labels = (last) => model.lastShortfall(Object.assign({ last_status: "succeeded" }, last)).map((mark) => mark.label);
  assert.deepEqual(labels(short({ last_incomplete: 2, last_cut: 1, last_skipped: 1 })), ["Incomplete result", "Rows left out", "Section left out"]);
  assert.deepEqual(labels(short({ last_skipped: 2 })), ["Sections left out"]);
  assert.deepEqual(labels(short({ last_status: "failed", last_skipped: 2 })), [], "a failed run says so itself");
  assert.deepEqual(labels(WHOLE), []);
  assert.deepEqual(labels({}), []);
});

// --- controls: what the list said before, and what it must not guess ---------------------------

test("control: a run that says only that it is not complete, a whole one, and reports that do not say", async () => {
  const { list, cells } = await lastRuns([
    report("Only says not complete", { last_complete: false }),
    report("Not complete, numbers unknown", { last_complete: false, last_cut: null, last_incomplete: null, last_skipped: null }),
    report("Failed and says no more", { last_status: "failed", last_complete: false }),
    report("Whole", WHOLE),
    report("Says nothing", {}),
    report("Does not know", { last_complete: null, last_cut: null, last_incomplete: null, last_skipped: null }),
    report("Never ran", { last_status: null, last_run_at: null, last_run_id: null }),
  ]);
  assert.deepEqual(cells, [["Finished", "Not complete"], ["Finished", "Not complete"], ["Failed"], ["Finished"], ["Finished"], ["Finished"]]);
  assert.ok(textOf(list.el).includes("Never run"));
});
