// The kept runs of a report, as rows: when, who started it, with whose access, how it
// went, what it covers and its output.
//
// A run is finished when it is listed (reports/service.py): `succeeded` (kept),
// `delivered` (also sent: `delivery.detail` says where) or `failed` with `error`.
// `skipped` lists the dashboards a run left out because the account it ran as may not
// see them; `range` is set when the run was given a period of its own.
//
// A run can hold less than the report asks for and not be a failure: a part kept its
// limit of rows (`cut`), or a section was left out. And a failed run can fail because a
// result does not cover every matching event (`incomplete`). The row says each next to
// the status and names the parts with the output, so "Finished" is never the whole of
// what is said about such a run.

import { h } from "../../lib/dom.js";
import { formatBytes, plural } from "../../lib/format.js";
import { badge, button } from "../../components/index.js";
import { act, exactTime, saveFile, timeAgo } from "../alerts/kit.js";
import { isHtmlFile, lastShortfall, runShortfall, runTone, runWord, sentText } from "./model.js";

function fileButton(ctx, report, run, file) {
  return button({
    label: file.name,
    icon: "download",
    size: "sm",
    title: "Download " + file.name + " (" + formatBytes(file.bytes) + ")",
    onClick: (event) =>
      act(event.currentTarget, "download the file", async () => {
        const text = await ctx.api.downloadReportRun(report.id, run.id, { file: file.name }, { raw: true });
        saveFile(file.name, text, file.content_type);
      }),
  });
}

// The sections a run left out on purpose, each with the server's reason.
function leftOut(run) {
  const skipped = (run.skipped || []).filter(Boolean);
  if (!skipped.length) return null;
  return skipped.map((item) => h("span", { class: "reports-run-note" }, "Left out: " + (item.title || item.id || "a section") + ". " + (item.note || "The server did not say why.")));
}

// The parts of a run that hold less than the report asks for, one line each: an
// incomplete result in the color of a failure, rows left out as a note.
function shortfallLines(run) {
  return runShortfall(run).lines.map((line) => h("span", { class: line.kind === "incomplete" ? "reports-run-error" : "reports-run-note" }, line.text));
}

// The error of a run, unless the line of its first incomplete part says the same: the
// server names that part and its reason as the run's error.
function runError(run) {
  if (!run.error) return null;
  const first = (Array.isArray(run.incomplete) ? run.incomplete : [])[0];
  if (first && String(run.error) === (first.title || first.id) + ": " + first.message) return null;
  return h("span", { class: "reports-run-error" }, run.error);
}

// What a run's "Output" cell holds: its files, or the reason there is nothing to take.
export function runOutput(ctx, report, run) {
  if (run.readable === false) return h("span", { class: "reports-withheld" }, run.not_readable_reason || "This run was made with another account's access to data, so its output is not shown to you.");
  const short = shortfallLines(run);
  if (run.status === "failed" && !(run.files || []).length) {
    if (!short.length) return h("span", { class: "reports-run-error" }, run.error || "The run failed and the server did not say why.");
    return h("span", { class: "reports-files" }, runError(run), short);
  }
  const files = run.files || [];
  if (!files.length || !run.download) return short.length ? h("span", { class: "reports-files" }, h("span", { class: "muted" }, "No output was kept."), short) : h("span", { class: "muted" }, "No output was kept.");
  return h("span", { class: "reports-files" }, files.map((file) => fileButton(ctx, report, run, file)), runError(run), short, leftOut(run));
}

// The marks of a run that is not all the report asks for, to stand next to its status.
export function runMarks(run) {
  return runShortfall(run).marks.map((mark) => badge(mark.label, { tone: mark.tone }));
}

// The "Result" cell: the word, what the run holds less than the report asks for, and
// where the output was sent when it was.
function runResult(run) {
  const sent = sentText(run);
  const failedParts = run.status === "failed" && Number(run.errors) > 0 ? plural(run.errors, "part", "parts") + " failed" : "";
  return h("span", { class: "reports-run-result" }, badge(runWord(run.status), { tone: runTone(run.status) }), runMarks(run), sent ? h("span", { class: "reports-run-note" }, sent) : null, failedParts ? h("span", { class: "reports-run-note" }, failedParts) : null);
}

function runPeriod(run) {
  if (!run.period) return "";
  return h("span", { class: "reports-run-period" }, h("span", { class: "muted" }, exactTime(run.period.start) + " to " + exactTime(run.period.end)), run.range ? badge("One-off period", { title: "This run was given its own period: " + run.range.start + " to " + (run.range.end || "now") + ". The report's own period did not change." }) : null);
}

// How the last run of a report went: its status, what it held less than the report asks
// for, and when. `run` is that run when the page has read it; a list of reports has no
// runs and goes by what the report says of its last run (`last_complete`, `last_cut`,
// `last_incomplete`, `last_skipped`: model.js lastShortfall), with the marks a run gets.
// null for a report that never ran.
export function lastRun(report, run) {
  if (!report || !report.last_status) return null;
  const marks = run ? runMarks(run) : lastShortfall(report).map((mark) => badge(mark.label, { tone: mark.tone }));
  return h("span", { class: "reports-last" }, badge(runWord(report.last_status), { tone: runTone(report.last_status) }), marks, timeAgo(report.last_run_at));
}

// `report` is a function: the page reads the report again after a run.
export function runColumns(ctx, report) {
  return [
    { key: "started_at", label: "Ran", width: 130, render: (run) => timeAgo(run.started_at) },
    { key: "trigger", label: "Started by", width: 120, render: (run) => (run.trigger === "schedule" ? "The schedule" : "Run by hand") },
    { key: "ran_as", label: "With the access of", optional: 1, width: 150, render: (run) => h("span", { class: "truncate", title: run.ran_as || "" }, run.ran_as || "") },
    { key: "status", label: "Result", width: 170, render: runResult },
    { key: "period", label: "Covers", width: 220, render: runPeriod },
    { key: "files", label: "Output", primary: true, minWidth: 200, render: (run) => runOutput(ctx, report(), run) },
  ];
}

// How to get a PDF. The server has no PDF format and sends a report only as a file, never
// as a page of this site (it holds text from logs), so there is nothing here to open and
// print: the downloaded HTML file is laid out for paper and says the same at its top.
export function printHelp(runs) {
  const printable = (runs || []).some((run) => run.readable !== false && run.download && (run.files || []).some(isHtmlFile));
  if (!printable) return null;
  return h(
    "p",
    { class: "reports-print-help" },
    h("strong", null, "Print or save as PDF: "),
    "download the HTML file, open it, and use your browser's Print command (Ctrl+P, or Cmd+P on a Mac) with Save as PDF as the destination. The file is laid out for A4 and Letter paper.",
  );
}
