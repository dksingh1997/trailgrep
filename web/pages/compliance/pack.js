// One compliance pack: its controls, and evidence built for a period.
//
// Building evidence runs the pack's queries with the caller's access to data and reads
// the facts it lists from Trailgrep itself, one permission each. An item the caller may not
// read comes back as "not collected" with what it needs. Nothing here says that a
// control is met: the statement stays on the page in every state, and the pack and the
// built evidence show the server's own statement as it came.
//
// An item whose table lacks rows, or whose search stopped early, says so beside its
// status (`truncated`, `meta.partial`, `meta.approximate`), and the evidence and each
// control say how many such items they hold: "Collected" alone means the whole answer.
//
// A pack whose file is wrong comes back with `status: "invalid"` and the reason: the
// page prints the reason and offers nothing to build or schedule (the server refuses
// both with 409). Built evidence says for how many controls something was collected and,
// for each item read from logs, whether a source it reads is connected at all.

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { printable } from "../../lib/safe.js";
import { badge, button, codeBlock, confirmDialog, kvList, notice, select, toast } from "../../components/index.js";
import { act, exactTime, loadFailure, noAccess, pageHead, saveFile, section, stateSlot } from "../alerts/kit.js";
import { dashboardsNav } from "../dashboards/nav.js";
import { PERIODS, coverageText, evidenceBody, fileName, isInvalid, itemMarks, itemStatus, shortCount, shortText, sourceCoverage, sourceText, statement, summaryText, unseenNote } from "./model.js";

const SHOWN_ROWS = 20;

function rowsTable(item) {
  const columns = item.columns || [];
  const rows = item.rows || [];
  const shown = rows.slice(0, SHOWN_ROWS);
  return h(
    "div",
    { class: "compliance-rows", tabindex: "0", role: "region", "aria-label": "Rows of " + item.title },
    h(
      "table",
      { class: "chart-table" },
      h("caption", { class: "sr-only" }, item.title),
      h("thead", null, h("tr", null, columns.map((name) => h("th", { scope: "col" }, printable(name))))),
      h("tbody", null, shown.map((row) => h("tr", null, (Array.isArray(row) ? row : columns.map((name) => row[name])).map((cell) => h("td", null, cell === null || cell === undefined ? "" : printable(cell, 300)))))),
    ),
    rows.length > shown.length || item.truncated ? h("p", { class: "muted" }, "Showing the first " + shown.length + " of " + (item.truncated ? "more than " : "") + rows.length + " rows. The download holds every row that was collected.") : null,
  );
}

function evidenceItem(item) {
  const status = itemStatus(item.status);
  const rows = item.rows || [];
  const reads = sourceCoverage(item.coverage);
  const sources = Array.isArray(item.sources) ? item.sources : [];
  const unseen = unseenNote(item);
  return h(
    "li",
    { class: "compliance-item" },
    h(
      "div",
      { class: "compliance-item-head" },
      h("h4", { class: "compliance-item-title" }, item.title),
      badge(status.label, { tone: status.tone }),
      item.status === "collected" ? h("span", { class: "muted" }, plural(rows.length, "row", "rows")) : null,
      itemMarks(item).map((mark) => badge(mark.label, { tone: mark.tone })),
      reads ? badge(reads.label, { tone: reads.tone }) : null,
    ),
    item.why ? h("p", { class: "compliance-item-why" }, item.why) : null,
    item.note ? h("p", { class: "compliance-item-note" }, item.note) : null,
    unseen ? h("p", { class: "compliance-item-note compliance-item-unseen" }, unseen) : null,
    sources.length ? h("p", { class: "compliance-item-sources" }, "Reads: " + sources.map(sourceText).join("; ") + ".") : null,
    rows.length ? rowsTable(item) : null,
    item.query ? h("details", { class: "compliance-item-query" }, h("summary", null, "The query"), codeBlock(item.query, { label: "Query", wrap: true })) : null,
  );
}

function evidenceControl(control) {
  return h(
    "li",
    { class: "compliance-control" },
    h("h3", { class: "compliance-control-title" }, h("span", { class: "mono" }, control.id), " ", control.title),
    control.description ? h("p", { class: "muted" }, control.description) : null,
    h("p", { class: "compliance-control-summary" }, [summaryText(control.summary), shortText(shortCount([control]))].filter(Boolean).join(". ")),
    h("ul", { class: "compliance-items" }, (control.items || []).map(evidenceItem)),
  );
}

// A control as the pack lists it, before any evidence is built.
function packControl(control) {
  return h(
    "li",
    { class: "compliance-control" },
    h("h3", { class: "compliance-control-title" }, h("span", { class: "mono" }, control.id), " ", control.title),
    control.description ? h("p", { class: "muted" }, control.description) : null,
    h(
      "ul",
      { class: "compliance-items" },
      (control.evidence || []).map((item) =>
        h(
          "li",
          { class: "compliance-item" },
          h("div", { class: "compliance-item-head" }, h("h4", { class: "compliance-item-title" }, item.title), badge(item.type === "platform" ? "From Trailgrep" : "From your logs")),
          item.why ? h("p", { class: "compliance-item-why" }, item.why) : null,
          item.needs ? h("p", { class: "muted" }, "Collecting it needs the permission " + item.needs + ".") : null,
        ),
      ),
    ),
  );
}

export function render(ctx) {
  const id = ctx.params.id;
  const listHref = ctx.href("/dashboards/compliance");
  const canWrite = ctx.can("dashboards:write");
  const head = pageHead({ crumbs: [{ label: "Compliance", href: listHref }, { label: "Pack" }], title: "Compliance pack" });
  const el = h("div", { class: "page compliance-page" }, head, dashboardsNav(ctx, "compliance"));
  if (!ctx.can("dashboards:read")) {
    el.appendChild(noAccess(ctx, { what: "see compliance packs", needs: "dashboards:read" }));
    return el;
  }
  const statementSlot = h("div", { class: "compliance-statement" }, notice(statement(), { tone: "info" }));
  const slot = stateSlot({ class: "compliance-pack-slot", skeleton: { kind: "text", lines: 8 } });
  const evidenceSlot = stateSlot({ class: "compliance-evidence", skeleton: { kind: "text", lines: 6 } });
  el.append(statementSlot, slot);

  let pack = null;
  let period = "-30d";
  let control = "";
  let evidence = null;

  function install(event) {
    return act(event.currentTarget, "schedule the pack as a report", async () => {
      const ok = await confirmDialog({
        title: "Schedule this pack as a report",
        body: "This creates a report that builds the pack's evidence on day 1 of every month for the 30 days before. It runs with your access to data, and you can change its schedule on the report.",
        actionLabel: "Create the report",
      });
      if (!ok) return;
      const report = await ctx.api.installCompliancePack(id, {});
      toast("Report created: " + report.name + ".", { kind: "success" });
      ctx.navigate("/dashboards/reports/" + encodeURIComponent(report.id));
    });
  }

  function downloadHtml(event) {
    return act(event.currentTarget, "download the evidence", async () => {
      const options = { start: evidence.period.start, end: evidence.period.end, format: "html" };
      if (control) options.controls = control;
      const text = await ctx.api.getComplianceEvidence(id, options, { raw: true });
      saveFile(fileName(evidence, "html"), text, "text/html");
    });
  }

  function drawEvidence() {
    const s = evidence.summary || {};
    const short = shortCount(evidence.controls);
    evidenceSlot.show(
      notice(evidence.statement || statement(pack.framework), { tone: "info" }),
      kvList(
        [
          { key: "Period", value: exactTime(evidence.period.start) + " to " + exactTime(evidence.period.end) },
          { key: "Built", value: exactTime(evidence.generated_at) },
          { key: "With the access of", value: evidence.collected_by },
          { key: "Items", value: summaryText(s) },
          { key: "Controls", value: coverageText(evidence) },
        ],
        { columns: 2 },
      ),
      s.no_source
        ? notice(plural(s.no_source, "item", "items") + " found nothing because no source " + (s.no_source === 1 ? "it reads" : "they read") + " is connected. That is no logs, which is not the same as no events. Each one names the source it needs.", {
            tone: "warn",
            action: ctx.can("connections:read") ? { label: "Connections", href: ctx.href("/connections") } : null,
          })
        : null,
      s.not_collected ? notice(plural(s.not_collected, "item was", "items were") + " not collected because your role may not read what it needs. Each one says which permission that is.", { tone: "warn" }) : null,
      short ? notice(shortText(short) + " Rows were left out of a table, or a search stopped before it had read every event. " + (short === 1 ? "The item is marked and says which." : "Each one is marked and says which."), { tone: "warn" }) : null,
      h(
        "div",
        { class: "compliance-downloads" },
        button({ label: "Download as HTML", icon: "download", size: "sm", onClick: downloadHtml }),
        button({ label: "Download as JSON", icon: "download", size: "sm", onClick: () => saveFile(fileName(evidence, "json"), JSON.stringify(evidence, null, 2), "application/json") }),
        h("span", { class: "compliance-downloads-note" }, "For a PDF, open the HTML file and use your browser's Print command with Save as PDF as the destination."),
      ),
      h("ol", { class: "compliance-controls" }, (evidence.controls || []).map(evidenceControl)),
    );
  }

  async function build(event) {
    const trigger = event && event.currentTarget;
    if (trigger && trigger.setBusy) trigger.setBusy(true);
    evidenceSlot.hidden = false;
    evidenceSlot.loading();
    try {
      evidence = await ctx.api.buildComplianceEvidence(id, evidenceBody(period, control), { cancelKey: "compliance-evidence" });
      drawEvidence();
    } catch (err) {
      if (err.cancelled) return;
      evidence = null;
      evidenceSlot.fail(loadFailure(ctx, { error: err, what: "Could not build the evidence", forbidden: "build evidence", needs: "dashboards:read", onRetry: () => build() }));
    } finally {
      if (trigger && trigger.setBusy) trigger.setBusy(false);
    }
  }

  // A pack whose file is wrong: the reason as the server gave it, and nothing to run.
  function drawInvalid() {
    head.setTitle(pack.title || id);
    head.setSubtitle("This pack cannot be used");
    head.setActions(null);
    slot.show(
      h("div", { class: "compliance-invalid" }, notice(pack.reason || "The server gave no reason.", { tone: "danger" })),
      kvList([{ key: "Pack", value: pack.id || id }, { key: "File", value: pack.file || "Not given" }], { columns: 2 }),
      h("p", { class: "muted" }, "Evidence cannot be built from this pack, and it cannot be scheduled as a report, until its file is fixed on the server. The other packs are not affected."),
      h("div", { class: "compliance-pack-actions" }, button({ label: "All packs", size: "sm", href: listHref }), button({ label: "Check again", size: "sm", icon: "refresh", onClick: load })),
    );
  }

  function draw() {
    statementSlot.replaceChildren(notice(pack.statement || statement(pack.framework), { tone: "info" }));
    if (isInvalid(pack)) return drawInvalid();
    head.setTitle(pack.title);
    head.setSubtitle(pack.framework + (pack.version ? ", version " + pack.version : ""));
    head.setActions(canWrite ? button({ label: "Schedule as a report", onClick: install }) : null);
    const controls = pack.controls || [];
    const periodField = select({ label: "Period", name: "period", value: period, options: PERIODS, onChange: (v) => { period = v; } });
    const controlField = select({
      label: "Controls",
      name: "control",
      value: control,
      options: [{ value: "", label: "All " + controls.length + " controls" }].concat(controls.map((c) => ({ value: c.id, label: c.id + " " + c.title }))),
      onChange: (v) => { control = v; },
    });
    evidenceSlot.hidden = true;
    slot.show(
      h("p", { class: "compliance-pack-text" }, pack.summary),
      section(
        "Build evidence",
        [
          h("p", { class: "muted" }, "The queries run with your access to data, so the evidence holds what your role may read. A pack with many controls can take a while."),
          h("div", { class: "compliance-build" }, periodField, controlField, button({ label: "Build evidence", variant: "primary", icon: "play", onClick: build })),
          evidenceSlot,
        ],
      ),
      section("Controls in this pack", h("ol", { class: "compliance-controls" }, controls.map(packControl)), { meta: plural(controls.length, "control", "controls") + ", " + plural(pack.evidence_items || 0, "evidence item", "evidence items") }),
    );
  }

  async function load() {
    slot.loading();
    try {
      pack = await ctx.api.getCompliancePack(id, undefined, { cancelKey: "compliance-pack" });
      draw();
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the pack",
          forbidden: "see compliance packs",
          needs: "dashboards:read",
          onRetry: load,
          missing: { what: "There is no compliance pack with this id", fix: "Open the list to see the packs this server ships.", action: { label: "All packs", href: listHref } },
        }),
      );
    }
  }

  load();
  return {
    el,
    destroy() {
      ctx.api.cancel("compliance-pack");
      ctx.api.cancel("compliance-evidence");
    },
  };
}
