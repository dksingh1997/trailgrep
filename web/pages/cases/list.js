// Cases: investigations that group alerts, pinned events, notes and tasks. The list is
// filtered through the URL: status=active (default: open and in progress), resolved or
// all; severity; owner=me; q. Above it are the case figures (metrics.js), whose period is
// in the URL too (period=7d, 90d or all).

import { h, debounce } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { button, emptyState, form, input, modal, select, segmented, severityPill, table, textarea, toast } from "../../components/index.js";
import { caseStatus, fieldError, loadFailure, moreButton, noAccess, pageHead, patchedQuery, stateSlot, timeAgo, words } from "../alerts/kit.js";
import { alertsNav } from "../alerts/list.js";
import { ALERT_SEVERITIES, myName } from "../alerts/model.js";
import { caseMetrics } from "./metrics.js";

const STATUS_QUERY = { active: "open,in_progress", resolved: "resolved", all: null };

export function caseFilters(query) {
  const q = query || {};
  const status = Object.prototype.hasOwnProperty.call(STATUS_QUERY, q.status) ? q.status : "active";
  const severity = ALERT_SEVERITIES.includes(q.severity) ? q.severity : "";
  return { status, severity, owner: String(q.owner || "").trim(), q: String(q.q || "").trim() };
}

export function caseParams(filters, me, cursor) {
  const out = { limit: 50 };
  if (STATUS_QUERY[filters.status]) out.status = STATUS_QUERY[filters.status];
  if (filters.severity) out.severity = filters.severity;
  if (filters.owner) out.owner = filters.owner === "me" ? myName(me) : filters.owner;
  if (filters.q) out.q = filters.q;
  if (cursor) out.cursor = cursor;
  return out;
}

// Open a case: POST /v1/cases {title, severity, description}.
export function newCaseDialog(ctx, opts) {
  const o = opts || {};
  const title = input({ label: "Title", name: "title", required: true, hint: "What is being investigated." });
  const dialog = modal({
    title: "New case",
    size: "md",
    body: form({
      fields: [title, select({ label: "Severity", name: "severity", value: "medium", options: ALERT_SEVERITIES.map((s) => ({ value: s, label: words(s) })) }), textarea({ label: "Summary", name: "description", rows: 3, hint: "Optional. What is known so far." })],
      submitLabel: "Open case",
      failLabel: "Could not open the case",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      async onSubmit(values) {
        const body = { title: String(values.title).trim(), severity: values.severity };
        if (String(values.description || "").trim()) body.description = String(values.description).trim();
        try {
          const made = await ctx.api.createCase(body);
          dialog.close();
          toast("Case opened.", { kind: "success" });
          if (o.onDone) o.onDone(made);
        } catch (err) {
          throw fieldError(err);
        }
      },
    }),
    initialFocus: title.control,
  });
  return dialog;
}

export function render(context) {
  let ctx = context;
  const canWrite = ctx.can("cases:write");
  const head = pageHead({
    title: "Cases",
    subtitle: "Investigations: the alerts, events, notes and tasks that belong together.",
    actions: canWrite ? [button({ label: "New case", icon: "plus", variant: "primary", onClick: () => newCaseDialog(ctx, { onDone: (made) => ctx.navigate("/alerts/cases/" + encodeURIComponent(made.id)) }) })] : null,
  });
  const el = h("div", { class: "page cases-page" }, head, alertsNav(ctx, "cases"));
  if (!ctx.can("cases:read")) {
    el.appendChild(noAccess(ctx, { what: "see cases", needs: "cases:read", action: ctx.can("alerts:read") ? { label: "Open alerts", href: ctx.href("/alerts") } : null }));
    return el;
  }

  const me = ctx.store.get("me");
  let filters = caseFilters(ctx.query);
  let key = JSON.stringify(filters);
  let rows = [];
  let tableEl = null;

  const statusPick = segmented({ label: "Status", value: filters.status, options: [{ value: "active", label: "Open and in progress" }, { value: "resolved", label: "Resolved" }, { value: "all", label: "All" }], onChange: (value) => apply({ status: value === "active" ? null : value }, true) });
  const severityPick = select({ label: "Severity", name: "severity", options: [{ value: "any", label: "Any severity" }].concat(ALERT_SEVERITIES.map((s) => ({ value: s, label: words(s) }))), onChange: (value) => apply({ severity: value === "any" ? null : value }, true) });
  const ownerPick = select({ label: "Owner", name: "owner", options: [{ value: "any", label: "Anyone" }, { value: "me", label: "Me" }], onChange: (value) => apply({ owner: value === "any" ? null : value }, true) });
  const search = input({ label: "Search cases", name: "q", placeholder: "Title or tag", value: filters.q, onInput: debounce((value) => apply({ q: value.trim() }, false), 250) });
  const summary = h("p", { class: "cases-summary muted", "aria-live": "polite" });
  const slot = stateSlot({ class: "cases-list" });
  const more = moreButton({ load: (cursor) => load(cursor) });
  // Opened, resolved, open now and the time to resolve (GET /v1/cases/metrics). It reads
  // and fails on its own, so the list never waits for it.
  const metrics = caseMetrics(ctx);
  el.append(metrics, h("div", { class: "cases-filters", role: "group", "aria-label": "Filters" }, h("div", { class: "cases-filter-status" }, statusPick), search, severityPick, ownerPick), summary, slot, h("div", { class: "cases-more" }, more));

  const columns = [
    { key: "title", label: "Case", primary: true, render: (row) => h("a", { class: "cases-title truncate", href: ctx.href("/alerts/cases/" + encodeURIComponent(row.id)), title: row.title }, row.title) },
    { key: "status", label: "Status", width: 110, render: (row) => caseStatus(row.status) },
    { key: "severity", label: "Severity", width: 100, render: (row) => severityPill(row.severity) },
    { key: "owner", label: "Owner", width: 120, render: (row) => (row.owner ? h("span", { class: "truncate" }, row.owner) : h("span", { class: "dim" }, "Nobody")) },
    { key: "alert_count", label: "Alerts", width: 64, align: "right" },
    { key: "tasks", label: "Tasks", width: 116, align: "right", render: (row) => (row.task_count ? row.tasks_done + " of " + row.task_count + " done" : h("span", { class: "dim" }, "None")) },
    { key: "opened_at", label: "Opened", optional: 1, width: 100, render: (row) => timeAgo(row.opened_at || row.created_at) },
    { key: "updated_at", label: "Updated", width: 100, render: (row) => timeAgo(row.updated_at) },
  ];

  function filtered() {
    return Boolean(filters.severity || filters.owner || filters.q);
  }

  function draw() {
    summary.textContent = rows.length ? plural(rows.length, "case", "cases") + " shown" + (more.hidden ? "" : ", more to load") : "";
    if (rows.length === 0) {
      tableEl = null;
      const title = filtered() ? "No cases match these filters" : filters.status === "active" ? "No open cases" : filters.status === "resolved" ? "No resolved cases" : "No cases yet";
      const action = filtered()
        ? { label: "Clear filters", onClick: () => apply({ severity: null, owner: null, q: null }, true) }
        : filters.status !== "all"
          ? { label: "See all cases", onClick: () => apply({ status: "all" }, true) }
          : ctx.can("alerts:read")
            ? { label: "Open the alert queue", href: ctx.href("/alerts") }
            : null;
      slot.show(emptyState({ icon: "book", title, body: "A case is opened from an alert, or here, when something needs more than one look.", action, note: action ? null : "Cases appear here once someone opens one." }));
      return;
    }
    if (!tableEl) tableEl = table({ columns, rows, rowKey: "id", label: "Cases", onRowClick: (row) => ctx.navigate("/alerts/cases/" + encodeURIComponent(row.id)) });
    else tableEl.setRows(rows);
    slot.show(tableEl);
  }

  function drawFilters() {
    statusPick.setValue(filters.status);
    severityPick.setValue(filters.severity || "any");
    ownerPick.setValue(filters.owner === "me" ? "me" : "any");
    if (search.getValue().trim() !== filters.q) search.setValue(filters.q);
  }

  async function load(cursor) {
    if (!cursor) slot.loading();
    try {
      const page = await ctx.api.listCases(caseParams(filters, me, cursor), { cancelKey: "cases" });
      const items = (page && page.items) || [];
      rows = cursor ? rows.concat(items) : items;
      more.setNext(page && page.next);
      draw();
      return page;
    } catch (err) {
      if (err.cancelled) return null;
      if (cursor) throw err;
      rows = [];
      tableEl = null;
      summary.textContent = "";
      more.setNext(null);
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load cases", forbidden: "see cases", needs: "cases:read", onRetry: () => load(null) }));
      return null;
    }
  }

  function sync(query) {
    filters = caseFilters(query);
    drawFilters();
    const next = JSON.stringify(filters);
    if (next === key) return;
    key = next;
    load(null);
  }

  function apply(patch, push) {
    const next = patchedQuery(ctx.query, patch);
    ctx.setQuery(patch, { push: Boolean(push) });
    sync(next);
  }

  drawFilters();
  load(null);
  metrics.load();
  return {
    el,
    update(next) {
      ctx = next;
      sync(ctx.query);
      metrics.update(ctx);
    },
    destroy() {
      ctx.api.cancel("cases");
      metrics.destroy();
    },
  };
}
