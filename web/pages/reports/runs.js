// The kept runs of a report, as rows: when, who started it, with whose access, how it
// went, what it covers and its output.
//
// A run is finished when it is listed (reports/service.py): `succeeded` (kept),
// `delivered` (also sent: `delivery.detail` says where) or `failed` with `error`.
// `skipped` lists the dashboards a run left out because the account it ran as may not
// see them; `range` is set when the run was given a period of its own.

import { h } from "../../lib/dom.js";
import { formatBytes, plural } from "../../lib/format.js";
import { badge, button } from "../../components/index.js";
import { act, exactTime, saveFile, timeAgo } from "../alerts/kit.js";
import { isHtmlFile, runTone, runWord, sentText } from "./model.js";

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

// What a run's "Output" cell holds: its files, or the reason there is nothing to take.
export function runOutput(ctx, report, run) {
  if (run.readable === false) return h("span", { class: "reports-withheld" }, run.not_readable_reason || "This run was made with another account's access to data, so its output is not shown to you.");
  if (run.status === "failed" && !(run.files || []).length) return h("span", { class: "reports-run-error" }, run.error || "The run failed and the server did not say why.");
  const files = run.files || [];
  if (!files.length || !run.download) return h("span", { class: "muted" }, "No output was kept.");
  return h("span", { class: "reports-files" }, files.map((file) => fileButton(ctx, report, run, file)), run.error ? h("span", { class: "reports-run-error" }, run.error) : null, leftOut(run));
}

// The "Result" cell: the word, and where the output was sent when it was.
function runResult(run) {
  const sent = sentText(run);
  const failedParts = run.status === "failed" && Number(run.errors) > 0 ? plural(run.errors, "part", "parts") + " failed" : "";
  return h("span", { class: "reports-run-result" }, badge(runWord(run.status), { tone: runTone(run.status) }), sent ? h("span", { class: "reports-run-note" }, sent) : null, failedParts ? h("span", { class: "reports-run-note" }, failedParts) : null);
}

function runPeriod(run) {
  if (!run.period) return "";
  return h("span", { class: "reports-run-period" }, h("span", { class: "muted" }, exactTime(run.period.start) + " to " + exactTime(run.period.end)), run.range ? badge("One-off period", { title: "This run was given its own period: " + run.range.start + " to " + (run.range.end || "now") + ". The report's own period did not change." }) : null);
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
