// Alerts: the triage queue. Filters live in the URL (see model.js), rows are selected
// for bulk actions, and the list is worked from the keyboard: Up and Down (or k and j)
// move, Enter opens the alert, x selects it.

import { h } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { REFRESH_MS } from "../../lib/limits.js";
import { apiRange } from "../../lib/time.js";
import { button, checkbox, chip, emptyState, input, select, segmented, severityPill, table } from "../../components/index.js";
import { alertStatus, areaNav, entityHref, loadFailure, moreButton, noAccess, pageHead, patchedQuery, stateSlot, timeAgo, words } from "./kit.js";
import { ALERT_SEVERITIES, TIME_PRESETS, apiParams, emptyWords, filterChips, filtersFromQuery, myName, statusValue, timeValue } from "./model.js";
import { addToCaseDialog, assignDialog, bulkChange, closeDialog } from "./bulk.js";
import { metricsStrip, slaBadge } from "./sla.js";

export function alertsNav(ctx, current) {
  return areaNav(
    "Alerts, cases and playbooks",
    [
      ctx.can("alerts:read") ? { id: "alerts", label: "Alerts", href: ctx.href("/alerts") } : null,
      ctx.can("cases:read") ? { id: "cases", label: "Cases", href: ctx.href("/alerts/cases") } : null,
      // Reading playbooks needs settings:read, or alerts:write to be able to start one.
      ctx.can(["settings:read", "alerts:write"]) ? { id: "playbooks", label: "Playbooks", href: ctx.href("/alerts/playbooks") } : null,
    ],
    current,
  );
}

// A queue left open goes stale while other people work it and the rules raise more. It
// is read again every REFRESH_MS (lib/limits.js) while its tab is looked at, and when the
// tab is shown again.

export function render(context) {
  let ctx = context;
  const head = pageHead({ title: "Alerts", subtitle: "What the detection rules raised. Work the queue from the top." });
  const el = h("div", { class: "page alerts-page" }, head, alertsNav(ctx, "alerts"));
  if (!ctx.can("alerts:read")) {
    el.appendChild(noAccess(ctx, { what: "see alerts", needs: "alerts:read", action: ctx.can("cases:read") ? { label: "Open cases", href: ctx.href("/alerts/cases") } : null }));
    return el;
  }

  const canWrite = ctx.can("alerts:write");
  const canCase = ctx.can("cases:write");
  const canSelect = canWrite || canCase;
  const me = ctx.store.get("me");
  const selected = new Set();
  let filters = filtersFromQuery(ctx.query);
  let key = JSON.stringify(filters);
  let rows = [];
  let tableEl = null;
  let pages = 0; // pages of the queue on the page; none until a first one arrived
  let busy = 0; // loads the user started that are still out
  let refreshSeq = 0;
  let destroyed = false;

  // Filters
  const statusPick = segmented({
    label: "Status",
    value: statusValue(filters),
    options: [
      { value: "open", label: "Open" },
      { value: "acknowledged", label: "Acknowledged" },
      { value: "closed", label: "Closed" },
      { value: "all", label: "All" },
    ],
    onChange: (value) => apply({ status: value === "open" ? null : value }),
  });
  const severityPick = select({
    label: "Severity",
    name: "severity",
    options: [{ value: "any", label: "Any severity" }].concat(ALERT_SEVERITIES.map((s) => ({ value: s, label: words(s) })), [{ value: "critical,high", label: "Critical and high" }]),
    onChange: (value) => apply({ severity: value === "any" ? null : value }),
  });
  const assigneePick = select({
    label: "Assigned to",
    name: "assignee",
    options: [
      { value: "any", label: "Anyone" },
      { value: "me", label: "Me" },
      { value: "none", label: "Nobody" },
    ],
    onChange: (value) => apply({ assignee: value === "any" ? null : value }),
  });
  const timePick = select({
    label: "Raised",
    name: "time",
    options: [{ value: "any", label: "Any time" }].concat(TIME_PRESETS, [{ value: "custom", label: "The selected time range" }]),
    onChange: (value) => {
      if (value === "any") apply({ start: null, end: null });
      else if (value === "custom") {
        // The alerts route takes times, not the word "all".
        const range = apiRange(ctx.store.get("timeRange") || { start: "-24h", end: "now" });
        apply({ start: range.start, end: range.end });
      } else apply({ start: value, end: "now" });
    },
  });
  const slaPick = select({
    label: "Response time",
    name: "sla",
    options: [
      { value: "any", label: "Any" },
      { value: "breached", label: "Missed a target" },
      { value: "at_risk", label: "Close to a target" },
    ],
    onChange: (value) => apply({ sla: value === "any" ? null : value }),
  });
  const rulePick = input({ label: "Rule", name: "rule", placeholder: "Rule id", mono: true, onChange: (value) => apply({ rule: value.trim() }) });
  const chips = h("div", { class: "alerts-chips", role: "group", "aria-label": "Active filters" });
  const filterBar = h("div", { class: "alerts-filters", role: "group", "aria-label": "Filters" }, h("div", { class: "alerts-filter-status" }, statusPick), severityPick, assigneePick, slaPick, timePick, rulePick);

  // Bulk actions on the selection
  const count = h("strong", { class: "alerts-bulk-count", "aria-live": "polite" });
  const bulk = h("div", { class: "alerts-bulk", role: "group", "aria-label": "Actions on the selected alerts", hidden: true }, count);
  if (canWrite) {
    bulk.append(
      button({ label: "Assign to me", size: "sm", onClick: (event) => run(event, "assign", { assignee: myName(me) }, "Assigned") }),
      button({ label: "Assign", size: "sm", onClick: () => assignDialog(ctx, { ids: ids(), onDone: done }) }),
      button({ label: "Acknowledge", size: "sm", onClick: (event) => run(event, "acknowledge", { status: "acknowledged" }, "Acknowledged") }),
      button({ label: "Close", size: "sm", onClick: () => closeDialog(ctx, { ids: ids(), onDone: done }) }),
    );
  }
  if (canCase) bulk.append(button({ label: "Add to case", size: "sm", onClick: () => addToCaseDialog(ctx, { ids: ids(), alerts: rows.filter((r) => selected.has(r.id)), onDone: done }) }));
  bulk.append(button({ label: "Clear selection", size: "sm", variant: "ghost", onClick: () => setSelection([]) }));

  const selectAll = checkbox({ label: "Select all shown", name: "select_all", onChange: (on) => setSelection(on ? rows.map((r) => r.id) : []) });
  const summary = h("p", { class: "alerts-summary muted", "aria-live": "polite" });
  const toolbar = h("div", { class: "alerts-toolbar" }, canSelect ? selectAll : null, summary, h("p", { class: "alerts-keys muted" }, "Keys: Up and Down or k and j move, Enter opens, ", canSelect ? "x selects." : "Home and End jump."));
  const slot = stateSlot({ class: "alerts-list" });
  const more = moreButton({ load: (cursor) => load(cursor) });
  const refreshNote = h("p", { class: "alerts-refresh-note muted", role: "status" }, "Could not refresh; showing the last result.");
  refreshNote.hidden = true;
  // How the team answers alerts, above the queue; it loads and fails by itself.
  const metrics = typeof ctx.api.getAlertMetrics === "function" ? metricsStrip(ctx) : null;
  if (metrics) el.append(metrics);
  el.append(filterBar, chips, bulk, toolbar, refreshNote, slot, h("div", { class: "alerts-more" }, more));

  function ids() {
    return Array.from(selected);
  }

  function setSelection(list) {
    selected.clear();
    for (const id of list) selected.add(id);
    drawSelection();
    if (tableEl) tableEl.refresh();
  }

  function drawSelection() {
    for (const id of Array.from(selected)) if (!rows.some((r) => r.id === id)) selected.delete(id);
    bulk.hidden = selected.size === 0;
    count.textContent = selected.size + " selected";
    selectAll.setValue(rows.length > 0 && selected.size === rows.length);
  }

  async function run(event, what, change, done_word) {
    const result = await bulkChange(ctx, event.currentTarget, what, ids(), change, done_word);
    if (result) done();
  }

  function done() {
    setSelection([]);
    load(null);
  }

  const columns = [
    canSelect
      ? {
          key: "select",
          label: "Select",
          labelHidden: true,
          width: 40,
          render: (row) => {
            const box = h("input", { type: "checkbox", class: "alerts-check", "aria-label": "Select " + row.title });
            box.checked = selected.has(row.id);
            box.addEventListener("change", () => {
              if (box.checked) selected.add(row.id);
              else selected.delete(row.id);
              drawSelection();
            });
            return box;
          },
        }
      : null,
    { key: "severity", label: "Severity", width: 106, render: (row) => severityPill(row.severity) },
    { key: "title", label: "Alert", primary: true, minWidth: 244, render: (row) => h("a", { class: "alerts-title table-two-lines", href: ctx.href("/alerts/" + encodeURIComponent(row.id)), title: row.title }, row.title || row.rule_name || row.id) },
    { key: "rule_name", label: "Rule", width: 140, optional: 1, render: (row) => h("a", { class: "truncate", href: ctx.href("/alerts", patchedQuery(ctx.query, { rule: row.rule_id })), title: "Show only alerts of " + (row.rule_name || row.rule_id) }, row.rule_name || row.rule_id) },
    {
      key: "entity",
      label: "Entity",
      width: 150,
      render: (row) => {
        const entity = (row.entities || [])[0];
        // A group value the caller's role masks is withheld by the server: say so.
        if (!entity && (row.redacted || []).includes("group")) return h("span", { class: "muted", title: row.redacted_note || "Hidden because your role hides fields the rule uses." }, "Hidden by your role");
        if (!entity) return h("span", { class: "dim" }, row.group_value || "\u2013");
        const href = entityHref(ctx, entity.kind, entity.value);
        const value = String(entity.value);
        const at = value.indexOf("@");
        const label = at > 0 ? [value.slice(0, at), h("wbr"), value.slice(at)] : value;
        return h(href ? "a" : "span", { class: "table-two-lines mono", href, title: value }, label);
      },
    },
    { key: "status", label: "Status", width: 122, render: (row) => h("span", { class: "alerts-status" }, alertStatus(row.status), row.resolution ? h("span", { class: "muted" }, " " + words(row.resolution)) : null) },
    // Late or due: what the server says about the alert's response target. Nothing for a
    // severity without a target, or an alert that was answered in time.
    { key: "sla", label: "Response", width: 132, optional: 3, render: (row) => slaBadge(row, { quiet: true }) || h("span", { class: "dim" }, "\u2013") },
    { key: "assignee", label: "Assignee", width: 110, optional: 2, render: (row) => (row.assignee ? h("span", { class: "truncate" }, row.assignee) : h("span", { class: "dim" }, "Nobody")) },
    // An alert that was raised from a part of its window counted a lower bound, shown with the sign for "at least".
    { key: "count", label: "Events", width: 64, align: "right", render: (row) => (row.partial ? h("span", { title: "At least this many. The alert was raised from a part of its window." }, "\u2265\u00a0" + formatNumber(row.count || 0)) : formatNumber(row.count || 0)) },
    { key: "created_at", label: "Raised", width: 120, render: (row) => timeAgo(row.created_at) },
  ].filter(Boolean);

  function draw(quiet) {
    drawSelection();
    summary.textContent = rows.length ? plural(rows.length, "alert", "alerts") + " shown" + (more.hidden ? "" : ", more to load") : "";
    toolbar.hidden = rows.length === 0;
    if (rows.length === 0) {
      tableEl = null;
      const text = emptyWords(filters);
      const filtered = filterChips(filters).length > 0;
      slot.show(
        emptyState({
          icon: "bell",
          title: text.title,
          body: text.body,
          action: filtered ? { label: "Clear filters", onClick: () => apply({ severity: null, rule: null, assignee: null, tag: null, sla: null, start: null, end: null }) } : statusValue(filters) === "all" ? { label: "Turn on a rule pack", href: ctx.href("/detections", { tab: "packs" }) } : { label: "See all alerts", onClick: () => apply({ status: "all" }) },
        }),
      );
      return;
    }
    if (!tableEl) {
      tableEl = table({ columns, rows, rowHeight: 56, rowKey: "id", label: "Alerts", onRowClick: (row) => ctx.navigate("/alerts/" + encodeURIComponent(row.id)) });
      tableEl.addEventListener("keydown", onKey);
      slot.show(tableEl);
    } else {
      tableEl.setRows(rows);
      // Shown again, the table would lose its place; a refresh leaves it where it is.
      if (!quiet) slot.show(tableEl);
    }
  }

  // j and k move like the arrows; x selects the row that has focus.
  function onKey(event) {
    const tr = event.target && event.target.closest ? event.target.closest("tr[data-index]") : null;
    if (!tr || event.target !== tr || event.ctrlKey || event.metaKey || event.altKey) return;
    const index = Number(tr.dataset.index);
    if (event.key === "j" || event.key === "k") {
      event.preventDefault();
      tableEl.setActive(index + (event.key === "j" ? 1 : -1));
    } else if (event.key === "x" && canSelect) {
      event.preventDefault();
      const row = tableEl.getRows()[index];
      if (selected.has(row.id)) selected.delete(row.id);
      else selected.add(row.id);
      drawSelection();
      tableEl.setActive(index);
    }
  }

  function drawFilters() {
    statusPick.setValue(statusValue(filters));
    severityPick.setValue(filters.severity.join(",") || "any");
    assigneePick.setValue(["me", "none"].includes(filters.assignee) ? filters.assignee : "any");
    timePick.setValue(timeValue(filters) || "any");
    slaPick.setValue(filters.sla || "any");
    rulePick.setValue(filters.rule);
    chips.replaceChildren(...filterChips(filters).map((c) => chip(c.label, { onRemove: () => apply(c.patch) })));
    chips.hidden = chips.childNodes.length === 0;
  }

  async function load(cursor) {
    // What the user asked for goes first: a refresh that is out gives way to it.
    busy += 1;
    refreshSeq += 1;
    ctx.api.cancel("alerts-refresh");
    if (!cursor) slot.loading();
    try {
      const page = await ctx.api.listAlerts(apiParams(filters, me, cursor), { cancelKey: "alerts" });
      const items = (page && page.items) || [];
      rows = cursor ? rows.concat(items) : items;
      pages = cursor ? pages + 1 : 1;
      refreshNote.hidden = true;
      more.setNext(page && page.next);
      draw();
      return page;
    } catch (err) {
      if (err.cancelled) return null;
      if (cursor) throw err;
      rows = [];
      pages = 0;
      tableEl = null;
      toolbar.hidden = true;
      more.setNext(null);
      drawSelection();
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load alerts", forbidden: "see alerts", needs: "alerts:read", onRetry: () => load(null) }));
      return null;
    } finally {
      busy -= 1;
    }
  }

  // Reads again as many pages as are shown, with the filters as they are, and touches
  // the page only when the answer differs. The selection is kept by id, and the table
  // keeps its place and its row, which new rows would otherwise put back to the top.
  async function refresh() {
    const doc = globalThis.document;
    if (destroyed || busy || !pages) return;
    if (doc && doc.visibilityState === "hidden") return;
    refreshSeq += 1;
    const mine = refreshSeq;
    try {
      let items = [];
      let next = null;
      let read = 0;
      do {
        const page = await ctx.api.listAlerts(apiParams(filters, me, next), { cancelKey: "alerts-refresh" });
        if (mine !== refreshSeq || destroyed) return;
        items = items.concat((page && page.items) || []);
        next = (page && page.next) || null;
        read += 1;
      } while (next && read < pages);
      refreshNote.hidden = true;
      const same = JSON.stringify(items) === JSON.stringify(rows) && !next === more.hidden;
      pages = read;
      more.setNext(next);
      if (same) return;
      const top = tableEl ? tableEl.scrollTop : 0;
      const focused = tableEl && doc && doc.activeElement && doc.activeElement.closest ? doc.activeElement.closest("tr[data-index]") : null;
      const at = focused && tableEl.contains(focused) ? Number(focused.dataset.index) : -1;
      const atId = at >= 0 && rows[at] ? rows[at].id : null;
      rows = items;
      draw(true);
      if (!tableEl) return;
      if (at >= 0) {
        const index = rows.findIndex((r) => r.id === atId);
        tableEl.setActive(index >= 0 ? index : at);
      }
      tableEl.scrollTop = top;
    } catch (err) {
      if ((err && err.cancelled) || mine !== refreshSeq || destroyed) return;
      refreshNote.hidden = false;
    }
  }

  function onVisibility() {
    if (globalThis.document.visibilityState !== "hidden") refresh();
  }

  function sync(query) {
    filters = filtersFromQuery(query);
    const next = JSON.stringify(filters);
    drawFilters();
    if (next === key) return;
    key = next;
    selected.clear();
    load(null);
  }

  function apply(patch) {
    const next = patchedQuery(ctx.query, patch);
    ctx.setQuery(patch, { push: true });
    sync(next);
  }

  // The global time range filters the queue once the user changes it here.
  const unsubscribe = ctx.store.subscribe("timeRange", (picked) => {
    if (!picked) return;
    const range = apiRange(picked);
    if (range.start === filters.start && range.end === (filters.end || "now")) return;
    apply({ start: range.start, end: range.end });
  });

  drawFilters();
  load(null);
  const timer = setInterval(refresh, REFRESH_MS);
  if (globalThis.document && globalThis.document.addEventListener) globalThis.document.addEventListener("visibilitychange", onVisibility);

  return {
    el,
    update(next) {
      ctx = next;
      sync(ctx.query);
    },
    destroy() {
      destroyed = true;
      clearInterval(timer);
      if (globalThis.document && globalThis.document.removeEventListener) globalThis.document.removeEventListener("visibilitychange", onVisibility);
      unsubscribe();
      ctx.api.cancel("alerts");
      ctx.api.cancel("alerts-refresh");
      ctx.api.cancel("alert-metrics");
    },
  };
}
