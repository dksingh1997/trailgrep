// pages/cases: the case figures at the top of the Cases page (pages/cases/metrics.js),
// drawn from GET /v1/cases/metrics: opened, resolved, open now by status and severity,
// the time to resolve, per owner and per resolution; the period in the URL; a failed
// read; each role; and the same inside the app against the real server.
//
// The payloads are written here in the shape the server answers
// (src/trailgrep/cases/metrics.py through get_metrics in src/trailgrep/api/routes/cases.py),
// not read from web/mock.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount } from "./payloads/alerts/pagekit.mjs";
import { boot } from "./appkit.mjs";

const { document } = installDom();
const list = await import(join(WEB, "pages", "cases", "list.js"));
const metrics = await import(join(WEB, "pages", "cases", "metrics.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const { formatNumber } = await import(join(WEB, "lib", "format.js"));

const copy = (value) => JSON.parse(JSON.stringify(value));
// Seven cases and one merged pointer: four open (one with a severity the server does
// not know), three resolved in the period after 2 hours, 3 hours and 2 days.
const FIGURES = {
  window: { start: "2026-11-24T00:00:01Z", end: "2026-12-24T00:00:01Z" },
  cases: 7,
  merged: 1,
  opened: 6,
  resolved: 3,
  open_now: { total: 4, by_status: { open: 3, in_progress: 1 }, by_severity: { critical: 1, high: 2, medium: 0, low: 0, info: 0, unknown: 1 } },
  time_to_resolve: { cases: 3, median_seconds: 10800, p90_seconds: 172800 },
  by_owner: [
    { owner: "mira", opened: 2, resolved: 1, open_now: 2, median_seconds_to_resolve: 172800 },
    { owner: "sam", opened: 3, resolved: 2, open_now: 1, median_seconds_to_resolve: 9000 },
    { owner: null, opened: 1, resolved: 0, open_now: 1, median_seconds_to_resolve: null },
  ],
  by_resolution: [
    { resolution: "False alarm", cases: 2 },
    { resolution: null, cases: 1 },
  ],
  other_resolutions: 0,
  partial: false,
  note: null,
};
const NONE = {
  window: FIGURES.window,
  cases: 0,
  merged: 0,
  opened: 0,
  resolved: 0,
  open_now: { total: 0, by_status: { open: 0, in_progress: 0 }, by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
  time_to_resolve: { cases: 0, median_seconds: null, p90_seconds: null },
  by_owner: [],
  by_resolution: [],
  other_resolutions: 0,
  partial: false,
  note: null,
};
// GET /v1/cases as the server answers it when nothing matches.
const NO_CASES = { items: [], total: 0, next: null };

const block = (el) => el.querySelector("section.cases-metrics");
const tile = (el, label) => {
  const found = block(el).querySelectorAll(".stat").find((node) => textOf(node.querySelector(".stat-label")) === label);
  return found ? { value: textOf(found.querySelector(".stat-value")), hint: textOf(found.querySelector(".stat-hint")) } : null;
};
const counts = (el, label) => block(el).querySelector('ul[aria-label="' + label + '"]').querySelectorAll("li").map((li) => textOf(li).replace(/\s+/g, " ").trim());
const tableRows = (el, label) => block(el).querySelector('table[aria-label="' + label + '"]').querySelectorAll("tbody tr[data-index]").map((tr) => tr.querySelectorAll("td").map((td) => textOf(td)));
const pressed = (el) => block(el).querySelectorAll('.segmented button[aria-pressed="true"]').map((b) => textOf(b));

async function open(api, options) {
  const out = await mount(document, list, Object.assign({ path: "/alerts/cases", role: "analyst", api: Object.assign({ listCases: async () => NO_CASES, getCaseMetrics: async () => copy(FIGURES) }, api || {}) }, options || {}));
  await tick(5);
  return out;
}

test("the period is read from the URL and sent as the start of the window", () => {
  assert.equal(metrics.periodOf({}), "30d");
  assert.equal(metrics.periodOf(null), "30d");
  assert.equal(metrics.periodOf({ period: "7d" }), "7d");
  assert.equal(metrics.periodOf({ period: "all" }), "all");
  assert.equal(metrics.periodOf({ period: "1y" }), "30d", "a period the page does not offer is the default");
  assert.deepEqual(metrics.PERIODS.map((p) => [p.value, metrics.metricsParams(p.value)]), [["7d", { start: "-7d" }], ["30d", { start: "-30d" }], ["90d", { start: "-90d" }], ["all", { start: "all" }]]);
});

test("the Cases page starts with the figures the server counted", async () => {
  const { el, calls } = await open();
  assert.deepEqual(calls("getCaseMetrics").map((c) => c.args), [[{ start: "-30d" }, { cancelKey: "case-metrics" }]]);
  assert.equal(textOf(block(el).querySelector("h2")), "Case figures");
  assert.deepEqual(pressed(el), ["30 days"]);

  assert.deepEqual(tile(el, "Open now"), { value: "4", hint: "Not resolved, whenever they were opened" });
  assert.deepEqual(tile(el, "Opened"), { value: "6", hint: "In the last 30 days" });
  assert.deepEqual(tile(el, "Resolved"), { value: "3", hint: "In the last 30 days" });
  assert.deepEqual(tile(el, "Median time to resolve"), { value: "3h 0m", hint: "From 3 resolved cases, 9 in 10 within 2d 0h" });

  assert.deepEqual(counts(el, "Open cases by status"), ["Open 3", "In progress 1"]);
  assert.deepEqual(counts(el, "Open cases by severity"), ["Critical 1", "High 2", "Medium 0", "Low 0", "Info 0", "Unknown 1"]);
  // A count leads to those cases in the list below; nothing to follow for none, or for
  // a severity the list cannot filter by.
  const links = block(el).querySelectorAll("a.cases-metrics-count");
  assert.deepEqual(links.map((a) => [a.getAttribute("href"), a.getAttribute("aria-label")]), [
    ["#/alerts/cases?severity=critical", "Show the 1 open case of severity critical"],
    ["#/alerts/cases?severity=high", "Show the 2 open cases of severity high"],
  ]);

  assert.deepEqual(tableRows(el, "Case figures by owner"), [
    ["mira", "2", "2", "1", "2d 0h"],
    ["sam", "1", "3", "2", "2h 30m"],
    ["Nobody", "1", "1", "0", "\u2013"],
  ]);
  assert.deepEqual(tableRows(el, "Resolved cases by resolution"), [["False alarm", "2"], ["No resolution written", "1"]]);
  assert.deepEqual(block(el).querySelectorAll("details summary").map((s) => textOf(s)), ["By owner", "How cases were resolved"]);
  assert.match(textOf(block(el)), /1 case merged into another case is left out, so no investigation is counted twice\./);
  assert.equal(block(el).querySelector(".truth"), null, "nothing is marked partial when the server read every case");
  assert.deepEqual(a11yProblems(document), []);
});

test("one resolved case, many resolutions and big numbers are worded as they are", async () => {
  const one = copy(FIGURES);
  Object.assign(one, { merged: 3, opened: 12345, other_resolutions: 4, time_to_resolve: { cases: 1, median_seconds: 5400, p90_seconds: 5400 } });
  const { el } = await open({ getCaseMetrics: async () => one });
  assert.deepEqual(tile(el, "Opened"), { value: formatNumber(12345), hint: "In the last 30 days" });
  assert.deepEqual(tile(el, "Median time to resolve"), { value: "1h 30m", hint: "From 1 resolved case" });
  assert.match(textOf(block(el)), /4 more cases had other resolutions\./);
  assert.match(textOf(block(el)), /3 cases merged into another case are left out/);

  const none = copy(FIGURES);
  Object.assign(none, { resolved: 0, time_to_resolve: { cases: 0, median_seconds: null, p90_seconds: null }, by_resolution: [] });
  const quiet = await open({ getCaseMetrics: async () => none }, { query: { period: "all" } });
  assert.deepEqual(tile(quiet.el, "Median time to resolve"), { value: "\u2013", hint: "No case was resolved since the first case" });
  assert.deepEqual(block(quiet.el).querySelectorAll("details summary").map((s) => textOf(s)), ["By owner"]);
  assert.deepEqual(a11yProblems(document), []);
});

test("choosing a period reads the figures again and puts the period in the URL", async () => {
  const { el, ctx, calls, page } = await open();
  const lists = calls("listCases").length;
  fire(findByText(block(el), "7 days", "button"), "click");
  await tick(5);
  assert.deepEqual(calls("getCaseMetrics").at(-1).args, [{ start: "-7d" }, { cancelKey: "case-metrics" }]);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { period: "7d" }, push: true });
  assert.deepEqual(pressed(el), ["7 days"]);
  assert.equal(tile(el, "Opened").hint, "In the last 7 days");
  assert.equal(block(el).querySelector("a.cases-metrics-count").getAttribute("href"), "#/alerts/cases?severity=critical&period=7d", "a count keeps the period");
  assert.equal(calls("listCases").length, lists, "the list is not read again for a period");

  // The app answers setQuery with update(): nothing new to read.
  const reads = calls("getCaseMetrics").length;
  page.update(ctx);
  await tick(5);
  assert.equal(calls("getCaseMetrics").length, reads);

  // Back: the URL has no period again.
  delete ctx.query.period;
  page.update(ctx);
  await tick(5);
  assert.deepEqual(calls("getCaseMetrics").at(-1).args[0], { start: "-30d" });
  assert.deepEqual(pressed(el), ["30 days"]);

  fire(findByText(block(el), "All time", "button"), "click");
  await tick(5);
  assert.deepEqual(calls("getCaseMetrics").at(-1).args[0], { start: "all" });
  assert.equal(tile(el, "Resolved").hint, "Since the first case");
  fire(findByText(block(el), "30 days", "button"), "click");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { period: null }, push: true }, "the default period leaves the URL");

  const shared = await open(null, { query: { period: "90d", severity: "high" } });
  assert.deepEqual(shared.calls("getCaseMetrics")[0].args[0], { start: "-90d" });
  assert.deepEqual(pressed(shared.el), ["90 days"]);
  assert.equal(shared.calls("listCases")[0].args[0].severity, "high");
  assert.deepEqual(a11yProblems(document), []);
});

test("a slow answer for an earlier period does not replace the later one", async () => {
  const waiting = {};
  const { el } = await open({ getCaseMetrics: (params) => new Promise((resolve) => { waiting[params.start] = resolve; }) });
  assert.match(textOf(block(el)), /Reading the case figures/);
  assert.equal(block(el).querySelector(".stat"), null);
  fire(findByText(block(el), "90 days", "button"), "click");
  await tick(2);
  waiting["-90d"](Object.assign(copy(FIGURES), { opened: 90 }));
  await tick(5);
  waiting["-30d"](Object.assign(copy(FIGURES), { opened: 30 }));
  await tick(5);
  assert.deepEqual(tile(el, "Opened"), { value: "90", hint: "In the last 90 days" });
});

test("figures that cannot be read say so in the server's words, and the list is still there", async () => {
  let fail = true;
  const busy = () => errorFromResponse(503, { error: { code: "unavailable", message: "The case store is busy. Try again in a moment." } }, "GET", "/v1/cases/metrics");
  const cases = { items: [{ id: "case_01", title: "Keys for deploy-bot", status: "open", severity: "high", owner: null, alert_count: 1, task_count: 0, tasks_done: 0, opened_at: "2026-12-20T10:00:00Z", updated_at: "2026-12-20T10:00:00Z" }], total: 1, next: null };
  const { el, calls } = await open({ listCases: async () => cases, getCaseMetrics: async () => { if (fail) throw busy(); return copy(FIGURES); } });
  const note = block(el).querySelector(".notice");
  assert.equal(textOf(note.querySelector(".grow")), "Could not read the case figures. The case store is busy. Try again in a moment.");
  assert.equal(block(el).querySelector(".stat"), null);
  assert.equal(el.querySelectorAll(".cases-list tbody tr[data-index]").length, 1, "the list does not wait for the figures");
  assert.equal(el.querySelector(".error-panel"), null);
  assert.deepEqual(a11yProblems(document), []);

  fail = false;
  fire(findByText(note, "Retry", "button"), "click");
  await tick(5);
  assert.equal(calls("getCaseMetrics").length, 2);
  assert.equal(tile(el, "Open now").value, "4");
  assert.equal(block(el).querySelector(".notice"), null);

  // The server refuses a window it cannot read: its sentence is shown as it is.
  const refused = await open({ getCaseMetrics: async () => { throw errorFromResponse(400, { error: { code: "invalid_request", message: "`start` must be before `end`.", field: "start" } }, "GET", "/v1/cases/metrics"); } });
  assert.equal(textOf(block(refused.el).querySelector(".notice .grow")), "Could not read the case figures. `start` must be before `end`.");
  const silent = await open({ getCaseMetrics: async () => { throw new Error(""); } });
  assert.equal(textOf(block(silent.el).querySelector(".notice .grow")), "Could not read the case figures. The server did not answer.");
});

test("with no case yet the block says so; a partial read is marked with the server's note", async () => {
  const empty = await open({ getCaseMetrics: async () => copy(NONE) });
  assert.match(textOf(block(empty.el)), /No case has been opened yet, so there is nothing to count\. The figures fill in with the first case\./);
  assert.equal(block(empty.el).querySelector(".stat"), null);
  assert.ok(findByText(block(empty.el), "7 days", "button"), "the period can still be chosen");
  // The page's own empty state offers the first action.
  assert.match(textOf(empty.el), /No open cases/);
  assert.ok(findByText(empty.el, "New case", "button"));
  assert.deepEqual(a11yProblems(document), []);

  const note = "Only the newest 5,000 cases were read; older cases are not in these figures.";
  const partial = await open({ getCaseMetrics: async () => Object.assign(copy(FIGURES), { partial: true, note }) });
  const mark = block(partial.el).querySelector(".truth");
  assert.equal(mark.getAttribute("data-partial"), "true");
  assert.match(textOf(mark), /Partial/);
  assert.ok(textOf(mark).includes(note));
  assert.deepEqual(a11yProblems(document), []);
});

test("a reader sees the figures; a role without cases:read sees none and nothing is asked", async () => {
  const reader = await open(null, { role: "reader" });
  assert.equal(tile(reader.el, "Open now").value, "4");
  assert.equal(findByText(reader.el, "New case", "button"), null);
  assert.ok(findByText(block(reader.el), "90 days", "button"), "choosing a period needs no more than reading");

  const none = await open(null, { role: "ingest" });
  assert.deepEqual(none.names(), []);
  assert.equal(block(none.el), null);
  assert.match(textOf(none.el), /needs the permission cases:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("inside the app, against the real server: the figures are the server's, for the period chosen", async (t) => {
  const app = await boot(t, { hash: "#/alerts/cases", role: "analyst" });
  const section = () => app.main().querySelector("section.cases-metrics");
  await app.until(() => section() && !/Reading the case figures/.test(textOf(section())) && app.sent("GET", "/v1/cases/metrics").length, "the case figures");
  const first = app.sent("GET", "/v1/cases/metrics").at(-1);
  assert.equal(first.status, 200, first.reply);
  assert.match(decodeURIComponent(first.target), /\?start=-30d$/);
  const said = (found) => {
    const tiles = section().querySelectorAll(".stat").map((node) => [textOf(node.querySelector(".stat-label")), textOf(node.querySelector(".stat-value"))]);
    if (!found.cases) {
      assert.match(textOf(section()), /No case has been opened yet/);
      return;
    }
    assert.deepEqual(tiles.slice(0, 3), [["Open now", formatNumber(found.open_now.total)], ["Opened", formatNumber(found.opened)], ["Resolved", formatNumber(found.resolved)]]);
    const shown = section().querySelector('ul[aria-label="Open cases by severity"]').querySelectorAll("li").map((li) => textOf(li.querySelector(".cases-metrics-count")));
    assert.deepEqual(shown, Object.keys(found.open_now.by_severity).map((name) => formatNumber(found.open_now.by_severity[name])));
    assert.equal(section().querySelectorAll('table[aria-label="Case figures by owner"] tbody tr[data-index]').length, found.by_owner.length);
  };
  said(JSON.parse(first.reply));
  assert.deepEqual(a11yProblems(app.document), []);

  findByText(section(), "All time", "button").click();
  await app.until(() => /period=all/.test(app.hash()) && app.sent("GET", "/v1/cases/metrics").length > 1 && !/Reading the case figures/.test(textOf(section())), "the figures of all time");
  const all = app.sent("GET", "/v1/cases/metrics").at(-1);
  assert.equal(all.status, 200, all.reply);
  assert.match(decodeURIComponent(all.target), /\?start=all$/);
  said(JSON.parse(all.reply));
  assert.equal(app.sent("GET", "/v1/cases").length, 1, "the list was read once");
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});
