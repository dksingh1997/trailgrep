// One report: what it runs, when, as whom, where the output goes, and its kept runs.
//
// A run happens while the request waits and comes back finished, so there is no queue to
// watch. "Run now" covers the report's own period; "Run for another period" gives one
// run a period of its own (rundialog.js). The rows of the runs are in runs.js. A scheduled run uses the owner's access to data: only the owner can change the
// report, and anyone else with dashboards:write takes ownership first. A run made with
// another data scope than the caller's is listed but its output is not offered; the row
// says why (`not_readable_reason`).

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { button, codeBlock, confirmDialog, emptyState, kvList, listCut, modal, notice, table, toast } from "../../components/index.js";
import { act, exactTime, isForbidden, loadFailure, noAccess, pageHead, section, stateSlot, timeAgo } from "../alerts/kit.js";
import { dashboardsNav } from "../dashboards/nav.js";
import { deliveryText, isOwner, periodText, runShortfall } from "./model.js";
import { runDialog } from "./rundialog.js";
import { lastRun, printHelp, runColumns, runOutput } from "./runs.js";

export { runOutput };

function sectionCard(ctx, item, number) {
  const title = item.title || "Section " + number;
  let body;
  if (item.dashboard_id) body = h("p", null, "Every panel of the dashboard ", h("a", { href: ctx.href("/dashboards/" + encodeURIComponent(item.dashboard_id)) }, item.dashboard_id), ".");
  else if (item.pack) body = h("p", null, "The evidence of the compliance pack ", h("a", { href: ctx.href("/dashboards/compliance/" + encodeURIComponent(item.pack)) }, item.pack), ".");
  else body = [codeBlock(item.query, { label: "Query", wrap: true }), h("p", { class: "muted" }, "Shown as " + (item.kind || "table") + ", up to " + plural(item.limit || 100, "row", "rows") + ".")];
  return h("li", { class: "reports-section" }, h("h3", { class: "reports-section-title" }, title), body);
}

export function render(ctx) {
  const id = ctx.params.id;
  const canWrite = ctx.can("dashboards:write");
  const canRun = canWrite && ctx.can("query:run");
  const listHref = ctx.href("/dashboards/reports");
  const head = pageHead({ crumbs: [{ label: "Reports", href: listHref }, { label: "Report" }], title: "Report" });
  const el = h("div", { class: "page reports-page" }, head, dashboardsNav(ctx, "reports"));
  if (!ctx.can("dashboards:read")) {
    el.appendChild(noAccess(ctx, { what: "see reports", needs: "dashboards:read" }));
    return el;
  }
  const slot = stateSlot({ class: "reports-detail", skeleton: { kind: "text", lines: 6 } });
  const runsSlot = stateSlot({ class: "reports-runs", skeleton: { kind: "table", rows: 3 } });
  el.appendChild(slot);
  const me = ctx.store.get("me");
  let report = null;
  // The runs that were read, and the line of the report's last run, which is drawn from
  // that run once it is among them: the report itself only names its status.
  let runsRead = [];
  const lastSlot = h("span", { class: "reports-last-run" });

  function drawLast() {
    if (!report) return;
    const line = lastRun(report, runsRead.find((run) => run.id === report.last_run_id) || null);
    if (line) lastSlot.replaceChildren(line);
    else lastSlot.textContent = "Never run";
  }

  // A run comes back finished: say how it went, then read the report and its runs again.
  // A run that holds less than the report asks for is not announced as a success.
  async function ran(run) {
    const short = runShortfall(run);
    if (run.status === "failed") toast("The run failed: " + (run.error || "the server did not say why"), { kind: "error" });
    else if (short.marks.length) toast("The report ran" + (run.status === "delivered" ? " and was sent" : "") + ", but it does not hold everything: " + short.text + " Its output is under Runs.", { timeout: 0 });
    else toast(run.status === "delivered" ? "The report ran and was sent." : "The report ran. Its output is under Runs.", { kind: "success" });
    await Promise.all([load(), loadRuns()]);
  }

  async function runNow(buttonEl, deliver) {
    await act(buttonEl, "run the report", async () => {
      await ran(await ctx.api.runReport(id, {}, deliver ? undefined : { query: { deliver: "false" } }));
    });
  }

  function askRun(event) {
    const trigger = event.currentTarget;
    if (!report.delivery) {
      runNow(trigger, true);
      return;
    }
    const dialog = modal({
      title: "Run this report now",
      size: "sm",
      body: h("p", null, "The run uses your access to data. Its output is kept for download either way. This report also sends its output: " + deliveryText(report.delivery) + "."),
      footer: [
        button({ label: "Run without sending", onClick: () => { dialog.close(); runNow(trigger, false); } }),
        button({ label: "Run and send", variant: "primary", onClick: () => { dialog.close(); runNow(trigger, true); } }),
      ],
    });
  }

  function takeOwnership(event) {
    return act(event.currentTarget, "take ownership", async () => {
      const ok = await confirmDialog({
        title: "Take ownership of this report",
        body: "From now on its scheduled runs use your access to data instead of " + (report.owner || "the current owner") + "'s. You can then change it.",
        actionLabel: "Take ownership",
      });
      if (!ok) return;
      await ctx.api.takeReportOwnership(id, {});
      toast("You own this report now.", { kind: "success" });
      await load();
    });
  }

  function remove(event) {
    return act(event.currentTarget, "delete the report", async () => {
      const ok = await confirmDialog({ title: "Delete this report", body: "The report and the output of its kept runs are removed. This cannot be undone.", actionLabel: "Delete", danger: true });
      if (!ok) return;
      await ctx.api.deleteReport(id);
      toast("Report deleted.", { kind: "success" });
      ctx.navigate("/dashboards/reports");
    });
  }

  function setEnabled(event, enabled) {
    return act(event.currentTarget, enabled ? "switch the schedule on" : "switch the schedule off", async () => {
      await ctx.api.patchReport(id, { enabled, version: report.version });
      toast(enabled ? "The schedule is on." : "The schedule is off. The report can still be run by hand.", { kind: "success" });
      await load();
    });
  }

  function draw() {
    const mine = isOwner(me, report);
    head.setTitle(report.name);
    head.setSubtitle(report.description || "");
    const actions = [];
    if (canRun) {
      actions.push(button({ label: "Run now", icon: "play", variant: "primary", onClick: askRun }));
      actions.push(button({ label: "Run for another period", onClick: () => runDialog(ctx, report, { onDone: ran }) }));
    }
    if (canWrite && mine) {
      actions.push(button({ label: "Edit", href: ctx.href("/dashboards/reports/" + encodeURIComponent(id) + "/edit") }));
      actions.push(button({ label: report.enabled === false ? "Switch the schedule on" : "Switch the schedule off", onClick: (event) => setEnabled(event, report.enabled === false) }));
    }
    if (canWrite && !mine) actions.push(button({ label: "Take ownership", onClick: takeOwnership }));
    if (canWrite) actions.push(button({ label: "Delete", variant: "danger", onClick: remove }));
    head.setActions(...actions);

    const notes = [];
    if (canWrite && !mine) notes.push(notice("Only its owner, " + (report.owner || "another account") + ", can change this report, because scheduled runs use the owner's access to data. Take ownership to change it; it then runs as you.", { tone: "info" }));
    if (canWrite && !ctx.can("query:run")) notes.push(notice("Running a report uses your access to data, which needs the permission query:run. Your role does not include it.", { tone: "info" }));
    const facts = kvList(
      [
        { key: "Runs", value: report.enabled === false ? "The schedule is off" : report.schedule_text || report.schedule },
        { key: "Time zone", value: report.timezone },
        { key: "Covers", value: periodText(report.range) },
        { key: "Format", value: String(report.format || "").toUpperCase() },
        { key: "Output", value: deliveryText(report.delivery) },
        { key: "Runs as", value: report.owner },
        { key: "Next run", value: report.enabled === false ? null : timeAgo(report.next_run_at) },
        { key: "Last run", value: lastSlot },
      ],
      { columns: 2 },
    );
    drawLast();
    const sections = report.sections || [];
    slot.show(
      ...notes,
      section("Schedule and output", facts),
      section("What it holds", h("ol", { class: "reports-sections" }, sections.map((item, index) => sectionCard(ctx, item, index + 1))), { meta: plural(sections.length, "section", "sections") }),
      section("Runs", runsSlot, { meta: "Newest first" }),
    );
  }

  const columns = runColumns(ctx, () => report);

  // The newest runs; when there are more, the notice says so and reads the page after.
  async function loadRuns(from) {
    if (!from) runsSlot.loading();
    try {
      const read = await everyPage((query) => ctx.api.listReportRuns(id, query, { cancelKey: "report-runs" }), { limit: 50, pages: 1, from });
      const runs = read.items;
      runsRead = runs;
      drawLast();
      if (!runs.length) {
        runsSlot.show(
          emptyState({
            compact: true,
            title: "This report has not run yet",
            body: report && report.enabled !== false && report.next_run_at ? "Its first scheduled run is " + exactTime(report.next_run_at) + "." : "Its schedule is off.",
            action: canRun ? { label: "Run now", onClick: askRun } : null,
            note: canRun ? null : "Running a report needs the permissions dashboards:write and query:run.",
          }),
        );
        return;
      }
      runsSlot.show(listCut(read, "run", "runs", { onMore: () => loadRuns(read) }), table({ columns, rows: runs, rowKey: "id", label: "Runs of this report" }), printHelp(runs));
    } catch (err) {
      if (err.cancelled) return;
      runsSlot.fail(loadFailure(ctx, { error: err, what: "Could not load the runs", forbidden: "see the runs of a report", needs: "dashboards:read", onRetry: () => loadRuns() }));
    }
  }

  async function load() {
    slot.loading();
    try {
      report = await ctx.api.getReport(id, undefined, { cancelKey: "report" });
      draw();
      return true;
    } catch (err) {
      if (err.cancelled) return false;
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the report",
          forbidden: "see this report",
          needs: "dashboards:read",
          onRetry: start,
          missing: { what: "This report was not found", fix: "It may have been deleted. Open the list to see the reports that exist.", action: { label: "All reports", href: listHref } },
        }),
      );
      if (isForbidden(err)) head.setActions();
      return false;
    }
  }

  async function start() {
    if (await load()) await loadRuns();
  }

  start();
  return {
    el,
    destroy() {
      ctx.api.cancel("report");
      ctx.api.cancel("report-runs");
    },
  };
}
