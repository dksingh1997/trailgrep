// New report and Edit report: one form for both.
//
// Where the result goes is one of the server's delivery types (reports/model.py): kept
// for download only, by email, into object storage, or through any other destination,
// which then gets a summary with a link.
//
// The schedule is built from three choices and sent as the server's text ("weekly monday
// 08:00"); the time zone is separate text. A report is sent as the keys in REPORT_FIELDS
// only: a read also returns keys the server works out, and it refuses some of them when
// they come back. Preview runs the report as it stands in the form without saving it.

import { h } from "../../lib/dom.js";
import { formatBytes, plural } from "../../lib/format.js";
import { button, checkbox, errorPanel, input, notice, select, textarea, toast } from "../../components/index.js";
import { errInfo, loadFailure, noAccess, pageHead, saveFile, section, stateSlot } from "../alerts/kit.js";
import { dashboardsNav } from "../dashboards/nav.js";
import { DELIVERIES, FORMATS, PERIODS, SECTION_KINDS, WEEKDAYS, draftFromReport, draftProblems, isOwner, monthDays, reportBody, runShortfall, sectionDraft } from "./model.js";

const WORD = (text) => text[0].toUpperCase() + text.slice(1);
const SOURCES = [
  { value: "query", label: "A query" },
  { value: "dashboard", label: "A dashboard (every panel)" },
  { value: "pack", label: "A compliance pack (its evidence)" },
];

// The server names a bad field as "delivery.sink" or "sections.1.query"; the form's
// fields are named a little differently.
const FIELD_NAMES = { schedule: "time", "delivery.sink": "sink", "delivery.sink_id": "sink", "delivery.subject": "subject", "delivery.prefix": "prefix", "delivery.type": "deliver", range: "period" };

export function render(ctx) {
  const id = ctx.params.id || null;
  const listHref = ctx.href("/dashboards/reports");
  const backHref = id ? ctx.href("/dashboards/reports/" + encodeURIComponent(id)) : listHref;
  const head = pageHead({
    crumbs: [{ label: "Reports", href: listHref }, { label: id ? "Edit" : "New report" }],
    title: id ? "Edit report" : "New report",
    subtitle: "Choose what the report holds, when it runs and where the result goes. It runs with your access to data.",
  });
  const el = h("div", { class: "page reports-page" }, head, dashboardsNav(ctx, "reports"));
  if (!ctx.can("dashboards:write")) {
    el.appendChild(noAccess(ctx, { what: id ? "change reports" : "create reports", needs: "dashboards:write", action: { label: "All reports", href: listHref } }));
    return el;
  }
  const slot = stateSlot({ class: "reports-form-slot", skeleton: { kind: "text", lines: 8 } });
  el.appendChild(slot);

  let version = null;
  let sinks = [];
  let dashboards = [];
  let packs = [];
  let draft = null;
  let fields = {};
  const sectionsEl = h("ol", { class: "reports-form-sections" });
  const errorSlot = h("div", { class: "form-error" });
  const previewSlot = h("div", { class: "reports-preview" });
  const deliverSlot = h("div", { class: "reports-form-deliver" });
  const daySlot = h("div", { class: "reports-form-day" });

  function drawDay() {
    fields.day = null;
    if (draft.every === "weekly") {
      if (!WEEKDAYS.includes(draft.day)) draft.day = "monday";
      fields.day = select({ label: "Day", name: "day", value: draft.day, options: WEEKDAYS.map((d) => ({ value: d, label: WORD(d) })), onChange: (v) => { draft.day = v; } });
    } else if (draft.every === "monthly") {
      if (draft.day !== "last" && !(Number(draft.day) >= 1 && Number(draft.day) <= 31)) draft.day = "1";
      fields.day = select({ label: "Day of the month", name: "day", value: draft.day, options: monthDays(), hint: "A month without that day runs on its last day.", onChange: (v) => { draft.day = v; } });
    }
    daySlot.replaceChildren(...(fields.day ? [fields.day] : []));
  }

  function drawDeliver() {
    fields.sink = null;
    fields.subject = null;
    fields.prefix = null;
    const nodes = [];
    if (draft.deliver === "email" || draft.deliver === "objstore" || draft.deliver === "sink") {
      const any = draft.deliver === "sink";
      const word = any ? "alert" : draft.deliver === "email" ? "email" : "object storage";
      const wanted = any ? sinks : sinks.filter((s) => (s.type || s.kind) === draft.deliver);
      const options = wanted.map((s) => ({ value: s.id, label: s.name + (any ? " (" + (s.type || s.kind) + ")" : "") + (s.enabled === false ? " (switched off)" : "") }));
      // A report saved against a sink this caller cannot list keeps it.
      if (draft.sink && !options.some((o) => o.value === draft.sink || wanted.some((s) => s.name === draft.sink))) options.unshift({ value: draft.sink, label: draft.sink });
      if (!ctx.can("sinks:read")) {
        // The list is not this caller's to read; the server takes an id or a name.
        fields.sink = input({ label: "Destination id or name", name: "sink", value: draft.sink, required: true, hint: "Your role cannot list alert destinations (that needs the permission sinks:read). Type the id or the name of the " + word + " destination; the server checks it when you save.", onInput: (v) => { draft.sink = v.trim(); } });
      } else if (!options.length) {
        nodes.push(notice("There is no " + word + " destination yet. Add one under Settings, Alert destinations, then come back; until then the report is kept for download.", { tone: "warn", action: { label: "Alert destinations", href: ctx.href("/settings/sinks") } }));
        draft.sink = "";
      } else {
        const named = wanted.find((s) => s.name === draft.sink);
        if (named) draft.sink = named.id;
        if (!draft.sink) draft.sink = options[0].value;
        fields.sink = select({ label: "Send through", name: "sink", value: draft.sink, options, hint: any ? "An email destination gets the files attached and an object storage destination gets them stored. Any other gets a short summary with a link to the download." : null, onChange: (v) => { draft.sink = v; } });
      }
      if (fields.sink) nodes.push(fields.sink);
      if (fields.sink && draft.deliver === "email") {
        fields.subject = input({ label: "Subject", name: "subject", value: draft.subject, hint: "Optional. Left empty, the subject is the report's name and the period.", onInput: (v) => { draft.subject = v; } });
        nodes.push(fields.subject);
      } else if (fields.sink && draft.deliver === "objstore") {
        fields.prefix = input({ label: "Key prefix", name: "prefix", value: draft.prefix, mono: true, placeholder: "reports", hint: "Optional. The files are written under this prefix in the bucket.", onInput: (v) => { draft.prefix = v; } });
        nodes.push(fields.prefix);
      }
    }
    deliverSlot.replaceChildren(...nodes);
  }

  function sectionRow(item, index) {
    const at = "sections." + index + ".";
    const title = input({ label: "Title", name: at + "title", value: item.title, hint: "Optional. The heading above this part of the report.", onInput: (v) => { item.title = v; } });
    const source = select({ label: "Holds", name: at + "source", value: item.source, options: SOURCES, onChange: (v) => { item.source = v; drawSections(); } });
    const nodes = [h("div", { class: "reports-form-row" }, title, source)];
    fields[at + "title"] = title;
    if (item.source === "dashboard") {
      const options = dashboards.map((d) => ({ value: d.id, label: d.name }));
      if (item.dashboard_id && !options.some((o) => o.value === item.dashboard_id)) options.unshift({ value: item.dashboard_id, label: item.dashboard_id });
      if (!item.dashboard_id && options.length) item.dashboard_id = options[0].value;
      const pick = select({ label: "Dashboard", name: at + "dashboard_id", value: item.dashboard_id, options, hint: options.length ? null : "There is no dashboard yet. Create one under Dashboards first.", onChange: (v) => { item.dashboard_id = v; } });
      fields[at + "dashboard_id"] = pick;
      nodes.push(pick);
    } else if (item.source === "pack") {
      const options = packs.map((p) => ({ value: p.id, label: p.title }));
      if (item.pack && !options.some((o) => o.value === item.pack)) options.unshift({ value: item.pack, label: item.pack });
      if (!item.pack && options.length) item.pack = options[0].value;
      const pick = select({ label: "Compliance pack", name: at + "pack", value: item.pack, options, hint: "The report then holds evidence to support an audit. It is not an audit opinion.", onChange: (v) => { item.pack = v; } });
      fields[at + "pack"] = pick;
      nodes.push(pick);
    } else {
      const query = textarea({ label: "Query", name: at + "query", value: item.query, rows: 3, mono: true, required: true, placeholder: "_type=okta:system ecs.event.outcome=failure | stats count() as failures by ecs.user.name", onInput: (v) => { item.query = v; } });
      const kind = select({ label: "Shown as", name: at + "kind", value: item.kind, options: SECTION_KINDS.concat(SECTION_KINDS.includes(item.kind) ? [] : [item.kind]).map((k) => ({ value: k, label: WORD(k) })), onChange: (v) => { item.kind = v; } });
      const limit = input({ label: "Rows at most", name: at + "limit", type: "number", min: 1, max: 5000, value: item.limit, onInput: (v) => { item.limit = v === "" ? "" : Number(v); } });
      fields[at + "query"] = query;
      fields[at + "kind"] = kind;
      fields[at + "limit"] = limit;
      nodes.push(query, h("div", { class: "reports-form-row" }, kind, limit));
    }
    const remove = button({ label: "Remove section", size: "sm", ariaLabel: "Remove section " + (index + 1), onClick: () => { draft.sections.splice(index, 1); drawSections(); } });
    return h("li", { class: "reports-form-section" }, h("div", { class: "reports-form-section-head" }, h("h3", null, "Section " + (index + 1)), draft.sections.length > 1 ? remove : null), nodes);
  }

  function drawSections() {
    for (const key of Object.keys(fields)) if (key.startsWith("sections.")) delete fields[key];
    sectionsEl.replaceChildren(...draft.sections.map(sectionRow));
  }

  function showProblems(problems) {
    let first = null;
    for (const key of Object.keys(fields)) {
      const field = fields[key];
      if (!field || !field.setError) continue;
      field.setError(problems[key] || null);
      if (problems[key] && !first) first = field;
    }
    const loose = Object.keys(problems).filter((key) => !fields[key] || !fields[key].setError);
    errorSlot.replaceChildren(...(loose.length ? [notice(loose.map((key) => problems[key]).join(" "), { tone: "danger" })] : []));
    if (first && first.control) first.control.focus();
    return Boolean(first) || loose.length > 0;
  }

  // Put a server refusal under the field it names; otherwise show it above the buttons.
  function showServerError(err, what) {
    const named = errInfo(err, "field");
    const key = named ? FIELD_NAMES[String(named)] || String(named) : null;
    const field = key ? fields[key] || fields[key.split(".").slice(0, 3).join(".")] : null;
    if (field && field.setError) {
      field.setError(err.message);
      if (field.control) field.control.focus();
      errorSlot.replaceChildren();
      return;
    }
    errorSlot.replaceChildren(errorPanel({ what, error: err, compact: true }));
  }

  async function save(event) {
    event.preventDefault();
    previewSlot.replaceChildren();
    if (showProblems(draftProblems(draft))) return;
    fields.save.setBusy(true);
    try {
      const body = reportBody(draft, version);
      const saved = id ? await ctx.api.updateReport(id, body) : await ctx.api.createReport(body);
      toast(id ? "Report saved." : "Report created. Its first run is on the schedule; run it now to see the result.", { kind: "success" });
      ctx.navigate("/dashboards/reports/" + encodeURIComponent(saved.id));
    } catch (err) {
      if (!err.cancelled) showServerError(err, id ? "Could not save the report" : "Could not create the report");
    } finally {
      fields.save.setBusy(false);
    }
  }

  async function preview(event) {
    const trigger = event.currentTarget;
    if (showProblems(draftProblems(draft))) return;
    trigger.setBusy(true);
    previewSlot.replaceChildren();
    try {
      const out = await ctx.api.previewReport(reportBody(draft));
      const files = out.files || [];
      const period = out.period ? "It covers " + out.period.start + " to " + out.period.end + "." : "";
      // The preview answers with what a run would say: a result that does not cover
      // every matching event, and rows that were left out. Neither is an all-clear.
      const short = runShortfall(out);
      const incomplete = Array.isArray(out.incomplete) ? out.incomplete.length : 0;
      const failed = out.error ? "The preview failed: " + out.error + (incomplete > 1 ? " " + short.text : "") + (incomplete ? " A report with such a result fails when it runs and is not sent." : "") : "";
      const ran = "The preview ran with your access to data and was not saved. " + period + (out.errors ? " " + plural(out.errors, "section", "sections") + " failed; the file says which." : "") + (short.text ? " " + ((out.cut || []).length ? "Not every row is in it: " : "") + short.text : "");
      previewSlot.replaceChildren(
        notice(failed || ran, { tone: out.error || out.errors || short.marks.length ? "warn" : "ok" }),
        h("div", { class: "reports-files" }, files.map((file) => button({ label: file.name, icon: "download", size: "sm", title: "Download " + file.name + " (" + formatBytes(file.bytes) + ")", onClick: () => saveFile(file.name, file.text || "", file.content_type) }))),
      );
    } catch (err) {
      if (!err.cancelled) showServerError(err, "Could not preview the report");
    } finally {
      trigger.setBusy(false);
    }
  }

  function draw() {
    fields = {};
    fields.name = input({ label: "Name", name: "name", value: draft.name, required: true, onInput: (v) => { draft.name = v; } });
    fields.description = textarea({ label: "Description", name: "description", value: draft.description, rows: 2, hint: "Optional. Who reads it and why.", onInput: (v) => { draft.description = v; } });
    fields.every = select({ label: "Runs", name: "every", value: draft.every, options: [{ value: "daily", label: "Every day" }, { value: "weekly", label: "Every week" }, { value: "monthly", label: "Every month" }], onChange: (v) => { draft.every = v; drawDay(); } });
    fields.time = input({ label: "At", name: "time", value: draft.time, placeholder: "08:00", hint: "Hours and minutes on a 24-hour clock.", required: true, onInput: (v) => { draft.time = v; } });
    fields.timezone = input({ label: "Time zone", name: "timezone", value: draft.timezone, hint: "UTC, an offset such as +02:00, or a name such as Europe/Berlin.", onInput: (v) => { draft.timezone = v; } });
    const periods = PERIODS.slice();
    if (draft.range) periods.unshift({ value: "", label: "As saved: " + (draft.range.start || "?") + " to " + (draft.range.end || "now") });
    fields.period = select({ label: "Covers", name: "period", value: draft.period, options: periods, onChange: (v) => { draft.period = v; if (v) draft.range = null; } });
    fields.format = select({ label: "Format", name: "format", value: draft.format, options: FORMATS, hint: "To get a PDF, open the HTML report and print it to PDF.", onChange: (v) => { draft.format = v; } });
    fields.deliver = select({
      label: "Output",
      name: "deliver",
      value: draft.deliver,
      options: DELIVERIES,
      onChange: (v) => { draft.deliver = v; draft.sink = ""; drawDeliver(); },
    });
    fields.enabled = checkbox({ label: "Run on the schedule", name: "enabled", checked: draft.enabled, hint: "Switched off, the report runs only when someone runs it by hand.", onChange: (v) => { draft.enabled = v; } });
    fields.save = button({ label: id ? "Save report" : "Create report", variant: "primary", type: "submit" });
    drawDay();
    drawDeliver();
    drawSections();
    const add = button({ label: "Add a section", icon: "plus", size: "sm", onClick: () => { draft.sections.push(sectionDraft({})); drawSections(); } });
    slot.show(
      h(
        "form",
        { class: "form reports-form", novalidate: true, onSubmit: save },
        section("About", [fields.name, fields.description]),
        section("When it runs", [h("div", { class: "reports-form-row" }, fields.every, daySlot, fields.time, fields.timezone), fields.period, fields.enabled]),
        section("What it holds", [sectionsEl, add], { meta: "Each section is a query, a dashboard or a compliance pack" }),
        section("Where the result goes", [fields.format, fields.deliver, deliverSlot]),
        errorSlot,
        previewSlot,
        h("div", { class: "form-actions" }, fields.save, ctx.can("query:run") ? button({ label: "Preview", onClick: preview }) : null, button({ label: "Cancel", href: backHref })),
      ),
    );
  }

  // The lists the choices come from. None of them is needed to write a query report, so
  // one that the caller's role cannot read leaves its choice empty and nothing fails.
  // `query` is what the list is asked with. The compliance packs take no query at all
  // (the route refuses a parameter it does not read), so they are asked with none.
  async function choices(name, allowed, query = { limit: 200 }) {
    if (!allowed) return [];
    try {
      const page = await ctx.api[name](query || undefined);
      return (page && page.items) || [];
    } catch (err) {
      return [];
    }
  }

  async function load() {
    slot.loading();
    try {
      const [report, sinkList, dashboardList, packList] = await Promise.all([
        id ? ctx.api.getReport(id, undefined, { cancelKey: "report-form" }) : Promise.resolve(null),
        choices("listSinks", ctx.can("sinks:read")),
        choices("listDashboards", true),
        choices("listCompliancePacks", true, null),
      ]);
      sinks = sinkList;
      dashboards = dashboardList;
      packs = packList;
      if (report && !isOwner(ctx.store.get("me"), report)) {
        slot.fail(
          errorPanel({
            what: "Only its owner can change this report",
            why: "It runs with the access to data of " + (report.owner || "its owner") + ".",
            fix: "Open the report and take ownership. It then runs as you, and you can change it.",
            action: { label: "Open the report", href: backHref },
          }),
        );
        return;
      }
      version = report ? report.version : null;
      draft = report ? draftFromReport(report) : draftFromReport({ sections: [{}] });
      if (!draft.sections.length) draft.sections.push(sectionDraft({}));
      if (report) head.setTitle("Edit " + report.name);
      draw();
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the report",
          forbidden: "change this report",
          needs: "dashboards:write",
          onRetry: load,
          missing: { what: "This report was not found", fix: "It may have been deleted. Open the list to see the reports that exist.", action: { label: "All reports", href: listHref } },
        }),
      );
    }
  }

  load();
  return {
    el,
    destroy() {
      ctx.api.cancel("report-form");
    },
  };
}
