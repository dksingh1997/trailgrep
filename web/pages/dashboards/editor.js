// The dashboard editor: name and description, and the panels. A panel is added and
// edited in a dialog (title, query, chart, size); panels are moved up and down the
// list and removed. The grid has twelve columns and panels are placed in list order
// (panels.js packPanels). Preview runs the unsaved dashboard; Save replaces the stored
// one and carries its version.

import { h } from "../../lib/dom.js";
import { apiRange } from "../../lib/time.js";
import { badge, button, confirmDialog, emptyState, errorPanel, form, input, modal, notice, select, textarea, toast } from "../../components/index.js";
import { errInfo, loadFailure, noAccess, pageHead, section, stateSlot } from "../alerts/kit.js";
import { CHART_TYPES, packPanels, panelCard } from "./panels.js";

const WIDTHS = [
  { value: "3", label: "Quarter (3 of 12)" },
  { value: "4", label: "Third (4 of 12)" },
  { value: "6", label: "Half (6 of 12)" },
  { value: "8", label: "Two thirds (8 of 12)" },
  { value: "12", label: "Full width (12 of 12)" },
];
const HEIGHTS = ["2", "3", "4", "5", "6", "8"].map((v) => ({ value: v, label: v + " rows" }));
const ALIASES = { timechart: "line", top: "bar" };

function chartLabel(chart) {
  const found = CHART_TYPES.find((c) => c.value === (ALIASES[chart] || chart));
  return found ? found.label : String(chart || "Chart");
}

export function render(context) {
  let ctx = context;
  const id = ctx.params.id;
  const head = pageHead({ title: "Edit dashboard", crumbs: [{ label: "Dashboards", href: ctx.href("/dashboards") }, { label: "Dashboard", href: ctx.href("/dashboards/" + encodeURIComponent(id)) }, { label: "Edit" }] });
  const slot = stateSlot({ class: "dashboards-editor", skeleton: { lines: 8 } });
  const el = h("div", { class: "page dashboards-page" }, head, slot);
  if (!ctx.can("dashboards:write")) {
    slot.fail(noAccess(ctx, { what: "change dashboards", needs: "dashboards:write", action: { label: "Back to the dashboard", href: ctx.href("/dashboards/" + encodeURIComponent(id)) } }));
    return el;
  }

  let dash = null;
  let panels = [];
  let panelErrors = {};
  let counter = 0;
  // The stored layout is kept until the user adds, moves, resizes or removes a panel.
  let repack = false;
  const name = input({ label: "Name", name: "name", required: true });
  const description = textarea({ label: "Description", name: "description", rows: 2 });
  const problems = h("div", { class: "dashboards-problems", "aria-live": "polite" });
  const list = h("div", { class: "dashboards-panel-list" });
  const previewOut = h("div", { class: "dashboards-preview", "aria-live": "polite" });
  const saveBtn = button({ label: "Save dashboard", variant: "primary", onClick: save });

  function panelDialog(index) {
    const editing = index !== null;
    const p = editing ? panels[index] : { title: "", query: "", chart: "line", w: 6, h: 4, description: "" };
    const title = input({ label: "Title", name: "title", value: p.title, required: true });
    const dialog = modal({
      title: editing ? "Edit panel" : "Add panel",
      size: "lg",
      body: form({
        fields: [
          title,
          textarea({ label: "Query", name: "query", rows: 4, mono: true, value: p.query, required: true, hint: "The same language as Search. Use $name for a dashboard variable." }),
          select({ label: "Chart", name: "chart", value: ALIASES[p.chart] || p.chart, options: CHART_TYPES }),
          select({ label: "Width", name: "w", value: String(WIDTHS.some((w) => w.value === String(p.w)) ? p.w : 6), options: WIDTHS }),
          select({ label: "Height", name: "h", value: String(HEIGHTS.some((x) => x.value === String(p.h)) ? p.h : 4), options: HEIGHTS }),
          input({ label: "Description", name: "description", value: p.description || "", hint: "Optional. Shown under the title." }),
        ],
        submitLabel: editing ? "Change panel" : "Add panel",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          const next = Object.assign({}, p, { title: String(values.title).trim(), query: String(values.query).trim(), chart: values.chart, w: Number(values.w), h: Number(values.h), description: String(values.description || "").trim() });
          if (editing) panels[index] = next;
          else panels.push(Object.assign({ id: "new_" + ++counter }, next));
          if (!editing || next.w !== p.w || next.h !== p.h) repack = true;
          panelErrors = {};
          dialog.close();
          drawPanels();
        },
      }),
      initialFocus: title.control,
    });
  }

  function move(index, by) {
    const to = index + by;
    if (to < 0 || to >= panels.length) return;
    const [item] = panels.splice(index, 1);
    panels.splice(to, 0, item);
    repack = true;
    panelErrors = {};
    drawPanels();
    const again = list.querySelectorAll(".dashboards-edit-row")[to];
    const control = again ? again.querySelector(by < 0 ? 'button[data-move="up"]' : 'button[data-move="down"]') : null;
    if (control && !control.disabled) control.focus();
  }

  function drawPanels() {
    if (repack) panels = packPanels(panels);
    if (panels.length === 0) {
      list.replaceChildren(emptyState({ compact: true, icon: "dashboard", title: "No panels yet", body: "A panel is a query and the chart that draws its result.", action: { label: "Add the first panel", onClick: () => panelDialog(null) } }));
      return;
    }
    list.replaceChildren(
      h(
        "ol",
        { class: "dashboards-edit-list" },
        panels.map((p, i) => {
          const label = p.title || "Untitled panel";
          const up = button({ label: "Up", size: "sm", variant: "ghost", icon: "arrow-up", ariaLabel: "Move " + label + " up", disabled: i === 0, onClick: () => move(i, -1) });
          const down = button({ label: "Down", size: "sm", variant: "ghost", icon: "arrow-down", ariaLabel: "Move " + label + " down", disabled: i === panels.length - 1, onClick: () => move(i, 1) });
          up.dataset.move = "up";
          down.dataset.move = "down";
          return h(
            "li",
            { class: "card dashboards-edit-row" },
            h("div", { class: "dashboards-edit-main" }, h("strong", null, label), " ", badge(chartLabel(p.chart)), h("span", { class: "muted" }, " " + p.w + " of 12 wide, " + p.h + " rows"), h("code", { class: "mono dashboards-edit-query" }, p.query), panelErrors[i] ? h("p", { class: "field-error", role: "alert" }, panelErrors[i]) : null),
            h(
              "div",
              { class: "dashboards-edit-actions" },
              up,
              down,
              button({ label: "Edit", size: "sm", ariaLabel: "Edit " + label, onClick: () => panelDialog(i) }),
              button({
                label: "Remove",
                size: "sm",
                variant: "ghost",
                ariaLabel: "Remove " + label,
                onClick: async () => {
                  const yes = await confirmDialog({ title: "Remove this panel?", body: label + " is taken off the dashboard when you save.", actionLabel: "Remove", danger: true });
                  if (!yes) return;
                  panels.splice(i, 1);
                  repack = true;
                  panelErrors = {};
                  drawPanels();
                },
              }),
            ),
          );
        }),
      ),
    );
  }

  function draft() {
    // New panels get their id from the server.
    const clean = (repack ? packPanels(panels) : panels).map((p) => {
      const out = Object.assign({}, p);
      if (String(out.id || "").startsWith("new_")) delete out.id;
      return out;
    });
    return Object.assign({}, dash, { name: name.getValue().trim(), description: description.getValue().trim(), panels: clean });
  }

  // A server message names its field as panels.<n>.<key>; put it on that panel's row.
  function showError(err, what) {
    const field = String(errInfo(err, "field") || "");
    const m = /^panels\.(\d+)\./.exec(field);
    name.setError(null);
    if (m) {
      panelErrors = { [Number(m[1])]: err.message };
      drawPanels();
      problems.replaceChildren(notice("Panel " + (Number(m[1]) + 1) + " has a problem: " + err.message, { tone: "danger" }));
    } else if (field === "name") {
      name.setError(err.message);
      name.control.focus();
      problems.replaceChildren();
    } else if (err.code === "version_conflict") {
      problems.replaceChildren(notice("Someone else saved this dashboard while you were editing. Reload to see their version; your changes here are not saved.", { tone: "danger", action: { label: "Reload", onClick: load } }));
    } else {
      problems.replaceChildren(errorPanel({ what, error: err, compact: true }));
    }
  }

  async function save() {
    if (!name.getValue().trim()) {
      name.setError("Give the dashboard a name.");
      name.control.focus();
      return;
    }
    saveBtn.setBusy(true);
    try {
      const saved = await ctx.api.updateDashboard(id, draft());
      toast("Dashboard saved.", { kind: "success" });
      ctx.navigate("/dashboards/" + encodeURIComponent(saved.id || id));
    } catch (err) {
      if (!err.cancelled) showError(err, "Could not save the dashboard");
    } finally {
      saveBtn.setBusy(false);
    }
  }

  async function preview(target) {
    target.setBusy(true);
    try {
      const range = ctx.store.get("timeRange") || { start: "-24h", end: "now" };
      const body = draft();
      const result = await ctx.api.previewDashboard({ dashboard: { name: body.name || "Draft", panels: body.panels, variables: body.variables || [] }, range: apiRange(range) }, { cancelKey: "dashboard-preview" });
      const placed = repack ? packPanels(panels) : panels;
      previewOut.replaceChildren(h("div", { class: "dashboards-grid" }, (result.panels || []).map((p, i) => panelCard(ctx, Object.assign({}, placed[i] || {}, p)))));
      problems.replaceChildren();
    } catch (err) {
      if (!err.cancelled) showError(err, "Could not preview the dashboard");
    } finally {
      target.setBusy(false);
    }
  }

  function draw() {
    head.setTitle("Edit " + dash.name);
    head.setActions(button({ label: "Cancel", href: ctx.href("/dashboards/" + encodeURIComponent(id)) }), saveBtn);
    name.setValue(dash.name);
    description.setValue(dash.description || "");
    drawPanels();
    slot.show(
      dash.builtin ? notice("This is your copy of a built-in dashboard. Changes stay in this workspace.", { tone: "info" }) : null,
      problems,
      h("div", { class: "dashboards-edit-fields" }, name, description),
      section("Panels", list, { actions: button({ label: "Add panel", icon: "plus", size: "sm", onClick: () => panelDialog(null) }) }),
      section("Preview", [ctx.can("query:run") ? button({ label: "Preview with the current time range", size: "sm", icon: "play", onClick: (event) => preview(event.currentTarget) }) : h("p", { class: "muted" }, "Previewing unsaved panels needs the permission query:run. Save to see them."), previewOut]),
    );
  }

  async function load() {
    slot.loading();
    problems.replaceChildren();
    try {
      dash = await ctx.api.getDashboard(id, undefined, { cancelKey: "dashboard" });
      panels = (dash.panels || []).map((p) => Object.assign({}, p));
      repack = false;
      panelErrors = {};
      draw();
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the dashboard",
          forbidden: "change this dashboard",
          needs: "dashboards:write",
          onRetry: load,
          missing: { what: "There is no dashboard with this id", fix: "It may have been deleted. Go back to the list.", action: { label: "Back to dashboards", href: ctx.href("/dashboards") } },
        }),
      );
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      ctx.api.cancel("dashboard");
      ctx.api.cancel("dashboard-preview");
    },
  };
}
