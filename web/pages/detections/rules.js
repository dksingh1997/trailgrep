// Detections, Rules tab: every rule with its status, severity and health (last run,
// errors, alert volume), searched and filtered through the URL.

import { h, debounce } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { badge, button, emptyState, input, notice, select, severityPill, statusDot, table } from "../../components/index.js";
import { loadFailure, moreButton, patchedQuery, ruleStatus, stateSlot, timeAgo, words } from "../alerts/kit.js";
import { RULE_SEVERITIES, RULE_STATUSES, RULE_TYPES, ruleHealth, ruleTypeLabel, rulesFilters, rulesParams } from "./model.js";

const HEALTH_DOT = { ok: "ok", error: "error", paused: "paused", unknown: "unknown" };

function anyOption(label, values) {
  return [{ value: "any", label }].concat(values.map((v) => ({ value: v, label: words(v) })));
}

export function rulesView(context) {
  let ctx = context;
  let filters = rulesFilters(ctx.query);
  let key = JSON.stringify(filters);
  let rows = [];
  let broken = [];
  let tableEl = null;

  const search = input({ label: "Search rules", name: "q", placeholder: "Name, id, tag or technique", value: filters.q, onInput: debounce((value) => apply({ q: value.trim() }, false), 250) });
  const status = select({ label: "Status", name: "status", options: anyOption("Any status", RULE_STATUSES), onChange: (value) => apply({ status: value === "any" ? null : value }, true) });
  const severity = select({ label: "Severity", name: "severity", options: anyOption("Any severity", RULE_SEVERITIES), onChange: (value) => apply({ severity: value === "any" ? null : value }, true) });
  const type = select({ label: "Type", name: "type", options: [{ value: "any", label: "Any type" }].concat(RULE_TYPES.map((v) => ({ value: v, label: ruleTypeLabel(v) }))), onChange: (value) => apply({ type: value === "any" ? null : value }, true) });
  const summary = h("p", { class: "detections-summary muted", "aria-live": "polite" });
  const problems = h("div", { class: "detections-broken" });
  const slot = stateSlot({ class: "detections-list" });
  const more = moreButton({ load: (cursor) => load(cursor) });
  const el = h(
    "div",
    { class: "detections-rules" },
    h("div", { class: "detections-filters", role: "group", "aria-label": "Filters" }, search, status, severity, type, ctx.can("rules:write") ? button({ label: "New rule", icon: "plus", variant: "primary", href: ctx.href("/detections/new") }) : null),
    summary,
    problems,
    slot,
    h("div", { class: "detections-more" }, more),
  );

  const columns = [
    {
      key: "name",
      label: "Rule",
      primary: true,
      minWidth: 270,
      render: (row) => h("span", { class: "detections-name" }, h("a", { class: "truncate", href: ctx.href("/detections/" + encodeURIComponent(row.id)), title: row.name }, row.name || row.id), h("span", { class: "detections-id mono truncate", title: row.id }, row.id)),
    },
    { key: "status", label: "Status", width: 88, render: (row) => ruleStatus(row.status) },
    { key: "severity", label: "Severity", width: 106, render: (row) => severityPill(row.severity) },
    { key: "type", label: "Type", width: 100, render: (row) => ruleTypeLabel(row.type) },
    {
      key: "health",
      label: "Health",
      width: 150,
      render: (row) => {
        const health = ruleHealth(row);
        return h("span", { class: "detections-health", title: health.text }, statusDot(HEALTH_DOT[health.status], { label: health.word }), row.last_run_at && health.status !== "error" ? h("span", { class: "muted" }, " ran ", timeAgo(row.last_run_at)) : null, health.status === "error" ? h("span", { class: "detections-health-error truncate" }, " " + (row.last_error || health.text)) : null);
      },
    },
    { key: "hits_7d", label: "Alerts, 7 d", width: 90, optional: 2, align: "right", render: (row) => formatNumber(row.hits_7d || 0) },
    { key: "last_fired_at", label: "Last fired", width: 120, render: (row) => (row.last_fired_at ? timeAgo(row.last_fired_at) : h("span", { class: "dim" }, "Never")) },
    { key: "pack_id", label: "Pack", width: 164, optional: 1, render: (row) => (row.pack_id ? badge(row.pack_id) : h("span", { class: "dim" }, "Custom")) },
  ];

  function hasFilters() {
    return Boolean(filters.status || filters.severity || filters.type || filters.tag || filters.q);
  }

  function draw() {
    summary.textContent = rows.length ? plural(rows.length, "rule", "rules") + " shown" + (more.hidden ? "" : ", more to load") + (filters.tag ? ", tagged " + filters.tag : "") : "";
    problems.replaceChildren(
      ...broken.map((item) => notice("The rule " + item.id + " could not be read: " + item.error, { tone: "warn", action: ctx.can("rules:write") ? { label: "Open", href: ctx.href("/detections/" + encodeURIComponent(item.id)) } : null })),
    );
    if (rows.length === 0) {
      tableEl = null;
      slot.show(
        hasFilters()
          ? emptyState({ icon: "shield", title: "No rules match these filters", body: "Change the search or remove a filter.", action: { label: "Clear filters", onClick: () => apply({ status: null, severity: null, type: null, tag: null, q: null }, true) } })
          : emptyState({ icon: "shield", title: "No detection rules yet", body: "Install a rule pack for your sources, or write the first rule yourself.", action: { label: "Browse rule packs", href: ctx.href("/detections", { tab: "packs" }) }, secondary: ctx.can("rules:write") ? { label: "New rule", href: ctx.href("/detections/new") } : null }),
      );
      return;
    }
    if (!tableEl) tableEl = table({ columns, rows, rowHeight: 56, rowKey: "id", label: "Detection rules", onRowClick: (row) => ctx.navigate("/detections/" + encodeURIComponent(row.id)) });
    else tableEl.setRows(rows);
    slot.show(tableEl);
  }

  function drawFilters() {
    if (search.getValue().trim() !== filters.q) search.setValue(filters.q);
    status.setValue(filters.status || "any");
    severity.setValue(filters.severity || "any");
    type.setValue(filters.type || "any");
  }

  async function load(cursor) {
    if (!cursor) slot.loading();
    try {
      const page = await ctx.api.listRules(rulesParams(filters, cursor), { cancelKey: "rules" });
      const items = (page && page.items) || [];
      rows = cursor ? rows.concat(items) : items;
      broken = (page && page.broken) || [];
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
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load the rules", forbidden: "see detection rules", needs: "rules:read", onRetry: () => load(null) }));
      return null;
    }
  }

  function sync(query) {
    filters = rulesFilters(query);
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
  return {
    el,
    update(next) {
      ctx = next;
      sync(ctx.query);
    },
    destroy() {
      ctx.api.cancel("rules");
    },
  };
}
