// Running a rule without raising anything: its inline tests (POST /v1/rules/test) and a
// backtest over history (POST /v1/rules/{id}/backtest). Both take the stored rule or the
// unsaved YAML from the editor.

import { h } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { badge, button, chartFrame, errorPanel, notice, select, stackedBars, statusDot, table } from "../../components/index.js";
import { errInfo, exactTime, words } from "../alerts/kit.js";

// What POST /v1/rules/test answered: a line per test with what was expected and seen.
export function testResults(result) {
  const tests = (result && result.tests) || [];
  if (tests.length === 0) return notice("This rule has no inline tests. Add a test under `tests:` in the YAML: a few events and how many alerts they should raise.", { tone: "info" });
  const failed = result.failed || 0;
  return h(
    "div",
    { class: "detections-tests" },
    h("p", { class: "detections-tests-summary" }, statusDot(failed ? "failing" : "ok", { label: failed ? plural(failed, "test fails", "tests fail") : "All " + plural(tests.length, "test passes", "tests pass") })),
    h(
      "ul",
      { class: "detections-tests-list" },
      tests.map((t) =>
        h(
          "li",
          { class: t.passed ? "detections-test" : "detections-test is-failed" },
          badge(t.passed ? "Passed" : "Failed", { tone: t.passed ? "ok" : "danger" }),
          " ",
          h("span", { class: "detections-test-name" }, t.name),
          h("span", { class: "muted" }, " expected " + words(t.expected).toLowerCase() + ", got " + words(t.actual).toLowerCase()),
          t.message ? h("p", { class: "detections-test-message" }, t.message) : null,
        ),
      ),
    ),
  );
}

// The rule's tests as the rule view lists them, a button to run them, the results.
// `body()` gives what to send: {id} for the stored rule or {yaml} for an edit.
export function testsPanel(ctx, opts) {
  const o = opts || {};
  const out = h("div", { class: "detections-run-out", "aria-live": "polite" });
  const summaries = o.summaries || [];
  const list = summaries.length
    ? h(
        "ul",
        { class: "detections-tests-list" },
        summaries.map((t) => h("li", { class: "detections-test" }, h("span", { class: "detections-test-name" }, t.name), h("span", { class: "muted" }, " " + plural(t.events || 0, "event", "events") + ", expects " + (t.expect === "alert" ? plural(t.expected_alerts || 1, "alert", "alerts") : "no alert")))),
      )
    : o.summaries
      ? h("p", { class: "muted" }, "This rule has no inline tests.")
      : null;
  const run = button({
    label: "Run tests",
    icon: "play",
    size: "sm",
    onClick: async () => {
      run.setBusy(true);
      try {
        const result = await ctx.api.testRule(o.body());
        out.replaceChildren(testResults(result));
        if (o.onResult) o.onResult(result);
      } catch (err) {
        if (err.cancelled) return;
        out.replaceChildren(errorPanel({ what: "Could not run the tests", error: err, compact: true }));
      } finally {
        run.setBusy(false);
      }
    },
  });
  const el = h("div", { class: "detections-run" }, list, ctx.can("rules:write") ? run : h("p", { class: "muted" }, "Running tests needs the permission rules:write."), out);
  el.run = run;
  return el;
}

function dayLabel(iso) {
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? String(iso) : formatDateTime(ms, { utc: true }).split(",")[0];
}

// What a backtest found: the count, alerts per day as a chart with a table view, and a
// sample of what would have been raised. A backtest that could not read every event
// (`partial`, `lower_bound`) says "At least" before its number, from when the result is
// complete (`complete_from`) and which days are not covered in full (`by_day[].partial`);
// `approximate` and a list of samples that was cut (`truncated`) are said as well.
export function backtestResult(report) {
  const days = report.by_day || [];
  const range = report.range || {};
  const lower = report.partial === true || report.lower_bound === true;
  const cutDays = days.filter((d) => d.partial === true);
  const chart = stackedBars({
    categories: days.map((d) => dayLabel(d.day)),
    series: [
      { name: "Would alert", values: days.map((d) => d.alerts || 0) },
      { name: "Held back by dedup", values: days.map((d) => d.suppressed || 0) },
    ],
    palette: "categorical",
    height: 180,
    integer: true,
    label: "Alerts the rule would have raised per day",
    valueFormat: formatNumber,
  });
  const samples = report.samples || [];
  const sampleTable = samples.length
    ? table({
        label: "Sample of what would have been raised",
        virtual: false,
        columns: [
          { key: "title", label: "Alert" },
          { key: "group_value", label: "Grouped value", mono: true, render: (row) => (row.group_value === null || row.group_value === undefined ? "" : String(row.group_value)) },
          { key: "count", label: "Events", width: 80, align: "right" },
          { key: "window_end", label: "When", width: 190, render: (row) => exactTime(row.window_end || row.last_event_at) },
        ],
        rows: samples,
      })
    : null;
  return h(
    "div",
    { class: "detections-backtest" },
    h(
      "p",
      { class: "detections-backtest-head" },
      h("strong", null, (lower ? "At least " : "") + plural(report.would_raise === undefined ? report.alerts || 0 : report.would_raise, "alert", "alerts")),
      " would have been raised",
      range.start ? " between " + exactTime(range.start) + " and " + exactTime(range.end) : "",
      ". ",
      h("span", { class: "muted" }, formatNumber(report.events_scanned || 0) + " events scanned in " + formatNumber(report.took_ms || 0) + " ms" + (report.dedup ? ", dedup " + report.dedup : "") + "."),
      lower ? [" ", badge("Partial", { tone: "warn" })] : null,
      report.approximate ? [" ", badge("Approximate", { tone: "warn" })] : null,
    ),
    lower
      ? notice(report.complete_from ? "The result is complete from " + exactTime(report.complete_from) + " on. Earlier events were not read, so the number of alerts is a lower bound." : "The rule could not read every event of the range, so the number of alerts is a lower bound.", { tone: "warn" })
      : null,
    (report.notes || []).map((note) => notice(String(note), { tone: "info" })),
    days.length ? chartFrame({ title: "Backtest: alerts per day", subtitle: "UTC days", chart, legend: chart.legendItems(), tableData: chart.tableData() }) : null,
    cutDays.length
      ? h("p", { class: "muted small detections-backtest-days" }, plural(cutDays.length, "day is", "days are") + " not covered in full: " + dayLabel(cutDays[0].day) + (cutDays.length > 1 ? " to " + dayLabel(cutDays[cutDays.length - 1].day) : "") + ".")
      : null,
    sampleTable,
    sampleTable && report.truncated ? h("p", { class: "muted small detections-backtest-cut" }, "Only the first " + formatNumber(samples.length) + " are listed. The rule would have raised more.") : null,
  );
}

const RANGES = [
  { value: "1", label: "Last 24 hours" },
  { value: "7", label: "Last 7 days" },
  { value: "30", label: "Last 30 days" },
];

// `ruleId` (a value or a function) names the rule in the path; `rule()` gives the
// unsaved YAML, or null to backtest the stored rule.
export function backtestPanel(ctx, opts) {
  const o = opts || {};
  const out = h("div", { class: "detections-run-out", "aria-live": "polite" });
  const days = select({ label: "Over", name: "backtest_days", value: "7", options: RANGES });
  const run = button({
    label: "Run backtest",
    icon: "history",
    size: "sm",
    onClick: async () => {
      run.setBusy(true);
      out.replaceChildren(h("p", { class: "muted" }, "Running the rule over past events."));
      try {
        const body = { days: Number(days.getValue()) || 7 };
        const text = o.rule ? o.rule() : null;
        if (text) body.rule = text;
        const ruleId = typeof o.ruleId === "function" ? o.ruleId() : o.ruleId;
        const report = await ctx.api.backtestRule(ruleId || "new", body, { cancelKey: "backtest" });
        out.replaceChildren(backtestResult(report));
      } catch (err) {
        if (err.cancelled) return;
        const field = errInfo(err, "field");
        out.replaceChildren(errorPanel({ what: "Could not run the backtest", error: err, fix: field ? "Correct `" + field + "` in the rule and run it again." : null, compact: true }));
      } finally {
        run.setBusy(false);
      }
    },
  });
  if (!ctx.can("rules:write")) return h("div", { class: "detections-run" }, h("p", { class: "muted" }, "A backtest needs the permission rules:write."));
  const el = h("div", { class: "detections-run" }, h("div", { class: "detections-run-controls" }, days, run), out);
  el.run = run;
  return el;
}
