// What you can do with a search besides read it: save it, share a link, export the
// result, turn the query into a detection rule, add it to a dashboard.
//
// Each function takes the page context and the current state
// ({text, range, view, display, columns, result}) and shows only what the caller's role
// allows; the API refuses anything else regardless.

import { h } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { button, checkbox, codeBlock, copyText, form, icon, input, menuButton, modal, notice, select, skeleton, textarea, toast, errorPanel } from "../../components/index.js";
import { dashboardPanel, exportFileName, exportRows, exportVerdict, queryText, resultKind, ruleDraftQuery, shareHash } from "./model.js";

export function saveQuery(ctx, state) {
  let dialog = null;
  const body = form({
    submitLabel: "Save query",
    failLabel: "Could not save the query",
    fields: [
      input({ label: "Name", name: "name", required: true, hint: "Shown in Library and in the search history menu." }),
      textarea({ label: "Description", name: "description", rows: 2 }),
      checkbox({ label: "Share with the workspace", name: "shared", checked: true, hint: "Off keeps it visible to you only." }),
      h("div", null, h("p", { class: "field-label" }, "Query"), codeBlock(state.text || "*", { label: "Query", wrap: true })),
    ],
    validate: (values) => (values.name.trim() === "" ? { name: "Give the query a name." } : null),
    onSubmit: async (values) => {
      const saved = await ctx.api.createSavedQuery({ name: values.name.trim(), description: values.description.trim(), query: queryText(state.text), start: state.range.start, end: state.range.end, shared: values.shared, tags: [] });
      dialog.close();
      toast("Saved \u201c" + saved.name + "\u201d", { action: { label: "Open Library", onClick: () => ctx.navigate("/library", { tab: "queries" }) } });
    },
    secondary: { label: "Cancel", onClick: () => dialog.close() },
  });
  dialog = modal({ title: "Save this query", body, size: "md" });
  return dialog;
}

export function shareSearch(ctx, state) {
  const base = globalThis.location ? globalThis.location.origin + globalThis.location.pathname : "";
  let freeze = false;
  const link = input({ label: "Link", name: "link", readOnly: true, mono: true, value: "" });
  const refresh = () => link.setValue(base + shareHash(ctx.href, state, freeze));
  const frozen = checkbox({ label: "Freeze the time range", name: "freeze", checked: false, hint: "The link then shows these exact events later, instead of \u201cthe last 24 hours\u201d at the time it is opened.", onChange: (value) => { freeze = value; refresh(); } });
  refresh();
  const copy = button({
    label: "Copy link",
    icon: "copy",
    variant: "primary",
    onClick: async () => {
      const ok = await copyText(link.getValue());
      toast(ok ? "Link copied" : "Could not copy. Select the link and copy it yourself.", { kind: ok ? "success" : "error" });
    },
  });
  const dialog = modal({
    title: "Share this search",
    size: "md",
    body: h("div", { class: "stack" }, link, frozen, h("p", { class: "muted small" }, "The link carries the query and the time range. Whoever opens it sees only what their own role allows.")),
    footer: [button({ label: "Close", onClick: () => dialog.close() }), copy],
  });
  return dialog;
}

// Hand a text body to the browser as a file download.
export function downloadText(name, text, type) {
  const doc = globalThis.document;
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { download: name, hidden: true });
  a.setAttribute("href", url); // a blob: URL made here, not data from a log
  doc.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function exportResult(ctx, state, format) {
  const working = toast("Preparing the export\u2026", { timeout: 0 });
  try {
    const body = { query: queryText(state.text), start: state.range.start, end: state.range.end, format };
    if (resultKind(state.result) === "events" && format === "csv") body.columns = state.columns;
    const found = await ctx.api.exportQuery(body, { raw: "response", cancelKey: "search-export" });
    // A stand-in for the API may answer with the text alone, and then says nothing more.
    const text = typeof found === "string" ? found : found.text;
    const header = found && typeof found.header === "function" ? found.header : () => null;
    downloadText(exportFileName(format), text, format === "jsonl" ? "application/x-ndjson" : "text/csv");
    working.dismiss();
    // The server said before the first row whether the file holds every match. A file
    // that is cut says so until the message is dismissed: it must not pass for the result.
    const verdict = exportVerdict(header("X-Trailgrep-More"), header("X-Trailgrep-Note"), header("X-Trailgrep-Row-Cap"), exportRows(text, format), header("X-Trailgrep-Partial"));
    toast(verdict.message, verdict.cut ? { timeout: 0 } : undefined);
  } catch (err) {
    working.dismiss();
    if (err && err.cancelled) return;
    if (err && err.code === "incomplete_response") {
      // The server ends a download it cannot finish without finishing it, so that half
      // a file is never taken for the file. Nothing was handed to the browser.
      toast("Could not export: the download broke off before the file was whole, so no file was saved. The server could not read every matching event. Narrow the time range or add a filter, then export again.", { kind: "error" });
      return;
    }
    toast("Could not export: " + err.message, { kind: "error" });
  }
}

export function createRule(ctx, state) {
  ctx.navigate("/detections/new", ruleDraftQuery(state.text, state.range));
}

export function addToDashboard(ctx, state) {
  const slot = h("div", null, skeleton({ lines: 3, label: "Loading dashboards" }));
  const dialog = modal({ title: "Add to a dashboard", body: slot, size: "md" });

  async function load() {
    try {
      const page = await everyPage((query) => ctx.api.listDashboards(query), { limit: 200 });
      const items = page.items || [];
      const NEW = "__new__";
      const choice = select({ label: "Dashboard", name: "dashboard", value: items.length ? items[0].id : NEW, options: items.map((d) => ({ value: d.id, label: d.name })).concat([{ value: NEW, label: "New dashboard\u2026" }]) });
      const newName = input({ label: "New dashboard name", name: "new_name", hint: "Used only when \u201cNew dashboard\u201d is chosen." });
      const body = form({
        submitLabel: "Add panel",
        failLabel: "Could not add the panel",
        fields: [input({ label: "Panel title", name: "title", required: true, value: state.text.length > 60 ? state.text.slice(0, 57) + "\u2026" : state.text || "All events" }), choice, newName],
        validate: (values) => {
          if (values.title.trim() === "") return { title: "Give the panel a title." };
          if (values.dashboard === NEW && values.new_name.trim() === "") return { new_name: "Name the new dashboard." };
          return null;
        },
        onSubmit: async (values) => {
          let dashboard;
          if (values.dashboard === NEW) {
            dashboard = await ctx.api.createDashboard({ name: values.new_name.trim(), description: "", panels: [dashboardPanel(values.title.trim(), state.text, state.result, [])] });
          } else {
            const current = await ctx.api.getDashboard(values.dashboard);
            const panels = (current.panels || []).concat([dashboardPanel(values.title.trim(), state.text, state.result, current.panels)]);
            dashboard = await ctx.api.updateDashboard(values.dashboard, Object.assign({}, current, { panels, panel_count: panels.length }));
          }
          dialog.close();
          toast("Added to \u201c" + dashboard.name + "\u201d", { action: { label: "Open dashboard", onClick: () => ctx.navigate("/dashboards/" + encodeURIComponent(dashboard.id)) } });
        },
        secondary: { label: "Cancel", onClick: () => dialog.close() },
      });
      slot.replaceChildren(notice("The panel runs this query over the dashboard's time range.", { tone: "info" }), body);
    } catch (err) {
      if (err && err.cancelled) return;
      slot.replaceChildren(errorPanel({ what: "Could not load dashboards", error: err, onRetry: load }));
    }
  }
  load();
  return dialog;
}

// The "More" menu next to Run. Items the role cannot use are left out; a result is
// needed for the ones that act on it.
export function actionItems(ctx, getState) {
  const state = getState();
  const has = Boolean(state.result);
  const items = [];
  // Saved queries are written with dashboards:write (trailgrep.auth KIND_PERMISSIONS).
  if (ctx.can("dashboards:write")) items.push({ label: "Save query", icon: icon("save"), onSelect: () => saveQuery(ctx, getState()) });
  items.push({ label: "Share link", icon: icon("share"), onSelect: () => shareSearch(ctx, getState()) });
  items.push("divider");
  items.push({ label: "Export as CSV", icon: icon("download"), disabled: !has, onSelect: () => exportResult(ctx, getState(), "csv") });
  items.push({ label: "Export as JSON lines", icon: icon("download"), disabled: !has, onSelect: () => exportResult(ctx, getState(), "jsonl") });
  if (ctx.can("rules:write") || ctx.can("dashboards:write")) items.push("divider");
  if (ctx.can("rules:write")) items.push({ label: "Create rule from this query", icon: icon("rule"), onSelect: () => createRule(ctx, getState()) });
  if (ctx.can("dashboards:write")) items.push({ label: "Add to dashboard", icon: icon("dashboard"), disabled: !has, onSelect: () => addToDashboard(ctx, getState()) });
  return items;
}

export function actionsMenu(ctx, getState) {
  const trigger = button({ label: "Actions", icon: "more" });
  menuButton(trigger, () => actionItems(ctx, getState));
  return trigger;
}
